//! Process-level confinement of the engine, applied before DuckDB is touched and
//! before any thread exists. It backs up the container limits and does not replace
//! them: CPU, memory and network rules belong to the container.

use crate::WorkerConfig;
use anyhow::{Context, bail};
use landlock::{
    ABI, Access, AccessFs, CompatLevel, Compatible, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus,
    path_beneath_rules,
};
use nix::sys::{prctl, resource, signal::Signal};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter, SeccompRule,
};
use std::{collections::BTreeMap, path::PathBuf};

pub fn confine(cfg: &WorkerConfig) -> anyhow::Result<()> {
    // Die with the guard, and hide memory from other processes of the same user.
    prctl::set_pdeathsig(Signal::SIGKILL)?;
    prctl::set_dumpable(false)?;
    prctl::set_no_new_privs()?;
    limit_resources(cfg)?;
    let landlock = limit_files(cfg)?;
    if landlock == RulesetStatus::NotEnforced {
        if cfg.require_landlock {
            bail!("landlock is not available in this kernel, and require_landlock is set");
        }
        eprintln!("landlock is not available in this kernel; relying on the container's file system limits");
    }
    limit_syscalls().context("seccomp")?;
    Ok(())
}

fn limit_resources(cfg: &WorkerConfig) -> anyhow::Result<()> {
    use resource::Resource::*;
    resource::setrlimit(RLIMIT_CORE, 0, 0)?;
    // No single file may outgrow the spill quota.
    let spill = cfg.spill_mb.saturating_mul(1 << 20);
    resource::setrlimit(RLIMIT_FSIZE, spill, spill)?;
    let (_, hard) = resource::getrlimit(RLIMIT_NOFILE)?;
    let files = hard.min(4096);
    resource::setrlimit(RLIMIT_NOFILE, files, files)?;
    Ok(())
}

fn limit_files(cfg: &WorkerConfig) -> anyhow::Result<RulesetStatus> {
    let abi = ABI::V5;
    let mut read: Vec<PathBuf> =
        ["/usr", "/lib", "/lib64", "/etc", "/proc", "/sys", "/dev"].iter().map(PathBuf::from).collect();
    read.extend(cfg.httpfs_extension.iter().cloned());
    let status = Ruleset::default()
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(AccessFs::from_all(abi))?
        .create()?
        .add_rules(path_beneath_rules(&read, AccessFs::from_read(abi)))?
        .add_rules(path_beneath_rules([&cfg.spill_dir], AccessFs::from_all(abi)))?
        .restrict_self()?;
    Ok(status.ruleset)
}

/// Kernels with alternate ABIs (x32 on x86_64, or 32-bit compat via int 0x80 / OABI)
/// accept every system call under a different number table. Reject any non-native
/// `audit_arch` with `KILL_PROCESS` and, on x86_64, refuse the x32 range.
fn enforce_native_arch() -> anyhow::Result<()> {
    let op = |code: u32, jt, jf, k| seccompiler::sock_filter { code: code as u16, jt, jf, k };
    // From Linux <linux/audit.h> and <linux/elf-em.h>: EM_* | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE.
    #[cfg(target_arch = "x86_64")]
    let native_arch: u32 = 62 | 0x8000_0000 | 0x4000_0000;
    #[cfg(target_arch = "aarch64")]
    let native_arch: u32 = 183 | 0x8000_0000 | 0x4000_0000;

    let mut prog = vec![
        op(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, 4), // seccomp_data.arch
        op(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 1, 0, native_arch),
        op(libc::BPF_RET | libc::BPF_K, 0, 0, libc::SECCOMP_RET_KILL_PROCESS),
    ];
    #[cfg(target_arch = "x86_64")]
    prog.extend([
        op(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0, 0), // seccomp_data.nr
        op(libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K, 0, 1, 0x4000_0000),
        op(libc::BPF_RET | libc::BPF_K, 0, 0, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32),
    ]);
    prog.push(op(libc::BPF_RET | libc::BPF_K, 0, 0, libc::SECCOMP_RET_ALLOW));
    seccompiler::apply_filter(&prog)?;
    Ok(())
}

/// Refuses starting programs, inspecting other processes, opening new Unix sockets
/// (which could reach the server as a fresh worker) and rarely needed kernel
/// interfaces with a history of vulnerabilities.
///
/// NOTE: `rust-vmm/seccompiler` is archived upstream; track replacing this denylist
/// with an allowlist filter in a follow-up hardening item.
fn limit_syscalls() -> anyhow::Result<()> {
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = [
        libc::SYS_execve,
        libc::SYS_execveat,
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_pidfd_getfd,
        libc::SYS_pidfd_open,
        libc::SYS_pidfd_send_signal,
        libc::SYS_kill,
        libc::SYS_tkill,
        libc::SYS_rt_sigqueueinfo,
        libc::SYS_rt_tgsigqueueinfo,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
        libc::SYS_userfaultfd,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_chroot,
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_open_by_handle_at,
        libc::SYS_name_to_handle_at,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_kexec_load,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_personality,
        libc::SYS_seccomp,
        libc::SYS_memfd_create,
        libc::SYS_mknodat,
        libc::SYS_symlinkat,
        libc::SYS_linkat,
        libc::SYS_open_tree,
        libc::SYS_move_mount,
        libc::SYS_fsopen,
        libc::SYS_fsconfig,
        libc::SYS_fsmount,
        libc::SYS_fspick,
        libc::SYS_mount_setattr,
        libc::SYS_setrlimit,
        libc::SYS_prlimit64,
        libc::SYS_bind,
        libc::SYS_listen,
        libc::SYS_accept,
        libc::SYS_accept4,
    ]
    .into_iter()
    .map(|nr| (nr, vec![]))
    .collect();
    #[cfg(target_arch = "x86_64")]
    // The older forms of clone, mknodat, symlinkat and linkat, which only this architecture has.
    for nr in [libc::SYS_fork, libc::SYS_vfork, libc::SYS_mknod, libc::SYS_symlink, libc::SYS_link] {
        rules.insert(nr, vec![]);
    }

    let cond = |arg, op, value| SeccompCondition::new(arg, SeccompCmpArgLen::Dword, op, value);
    // Keep PR_SET_NAME/PR_GET_NAME for thread naming, but block disabling PDEATHSIG or re-enabling dumps.
    rules.insert(
        libc::SYS_prctl,
        vec![
            SeccompRule::new(vec![cond(0, SeccompCmpOp::Eq, libc::PR_SET_PDEATHSIG as u64)?])?,
            SeccompRule::new(vec![cond(0, SeccompCmpOp::Eq, libc::PR_SET_DUMPABLE as u64)?])?,
        ],
    );
    // `abort` in the C library signals its own process. Any other one is off limits.
    let own = u64::from(std::process::id());
    rules.insert(libc::SYS_tgkill, vec![SeccompRule::new(vec![cond(0, SeccompCmpOp::Ne, own)?])?]);
    // Threads are allowed, new processes are not.
    let thread = libc::CLONE_THREAD as u64;
    rules.insert(libc::SYS_clone, vec![SeccompRule::new(vec![cond(0, SeccompCmpOp::MaskedEq(thread), 0)?])?]);
    // Only internet sockets.
    rules.insert(
        libc::SYS_socket,
        vec![SeccompRule::new(vec![
            cond(0, SeccompCmpOp::Ne, libc::AF_INET as u64)?,
            cond(0, SeccompCmpOp::Ne, libc::AF_INET6 as u64)?,
        ])?],
    );
    let arch = std::env::consts::ARCH.try_into()?;
    let filter = SeccompFilter::new(rules, SeccompAction::Allow, SeccompAction::Errno(libc::EPERM as u32), arch)?;
    // clone3 passes its flags by pointer, which seccomp cannot inspect. ENOSYS makes
    // the C library fall back to clone.
    let clone3 = SeccompFilter::new(
        BTreeMap::from([(libc::SYS_clone3, vec![])]),
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOSYS as u32),
        arch,
    )?;
    enforce_native_arch()?;
    // Install `clone3` before `filter`, since `filter` blocks subsequent `SYS_seccomp` calls.
    for f in [clone3, filter] {
        let program: BpfProgram = f.try_into()?;
        seccompiler::apply_filter(&program)?;
    }
    if std::process::Command::new("/proc/self/exe").spawn().is_ok() {
        bail!("the filter did not stop a new process");
    }
    Ok(())
}
