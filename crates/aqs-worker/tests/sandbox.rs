//! What a compromised engine can still ask of the kernel. One test, because the limits
//! stay on the process that runs it.
#![allow(unsafe_code)] // system calls that the sandbox has to refuse

use aqs_worker::{WorkerConfig, sandbox::confine};
use std::io::ErrorKind::PermissionDenied;

/// Asks the kernel itself. `/sys/kernel/security` is often not mounted, and then a look there
/// says no although Landlock works.
fn has_landlock() -> bool {
    const VERSION: libc::c_uint = 1; // LANDLOCK_CREATE_RULESET_VERSION
    unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, 0, 0, VERSION) > 0 }
}

#[test]
fn a_confined_process_is_confined() {
    let has_landlock = has_landlock(); // before the system calls are limited
    let dir = tempfile::tempdir().unwrap();
    let spill = dir.path().join("spill");
    std::fs::create_dir(&spill).unwrap();
    std::fs::write(dir.path().join("secret"), "x").unwrap();
    let cfg = WorkerConfig { spill_dir: spill.clone(), httpfs_extension: None, ..Default::default() };
    confine(&cfg).unwrap();

    let refused = |name: &str, r: i64| {
        let e = std::io::Error::last_os_error();
        assert!(r == -1 && e.raw_os_error() == Some(libc::EPERM), "{name}: {r} {e}");
    };
    unsafe {
        refused("unix socket", libc::syscall(libc::SYS_socket, libc::AF_UNIX, libc::SOCK_STREAM, 0));
        refused("netlink socket", libc::syscall(libc::SYS_socket, libc::AF_NETLINK, libc::SOCK_RAW, 0));
        refused("kill", libc::syscall(libc::SYS_kill, libc::getppid(), 0));
        refused("ptrace", libc::syscall(libc::SYS_ptrace, 0, 0, 0, 0));
        refused("bind", libc::syscall(libc::SYS_bind, 0, 0, 0));
        refused("execve", libc::syscall(libc::SYS_execve, 0, 0, 0));
        refused("clone", libc::syscall(libc::SYS_clone, libc::SIGCHLD, 0, 0, 0, 0));
        refused("io_uring", libc::syscall(libc::SYS_io_uring_setup, 1, 0));
        refused("seccomp", libc::syscall(libc::SYS_seccomp, 0, 0, 0));
        refused("memfd_create", libc::syscall(libc::SYS_memfd_create, c"x".as_ptr(), 0));
        refused("symlinkat", libc::syscall(libc::SYS_symlinkat, c"a".as_ptr(), libc::AT_FDCWD, c"b".as_ptr()));
        refused("mknodat", libc::syscall(libc::SYS_mknodat, libc::AT_FDCWD, c"b".as_ptr(), 0, 0));
        refused("setrlimit", libc::syscall(libc::SYS_setrlimit, libc::RLIMIT_NOFILE, 0));
        refused("prlimit64", libc::syscall(libc::SYS_prlimit64, 0, libc::RLIMIT_NOFILE, 0, 0));
        refused("prctl PR_SET_PDEATHSIG", libc::syscall(libc::SYS_prctl, libc::PR_SET_PDEATHSIG, 0, 0, 0, 0));
        refused("prctl PR_SET_DUMPABLE", libc::syscall(libc::SYS_prctl, libc::PR_SET_DUMPABLE, 1, 0, 0, 0));
        refused("fsmount", libc::syscall(libc::SYS_fsmount, -1, 0, 0));
        refused("fsconfig", libc::syscall(libc::SYS_fsconfig, -1, 0, 0, 0, 0));
        refused("fspick", libc::syscall(libc::SYS_fspick, -1, 0, 0));
        refused("mount_setattr", libc::syscall(libc::SYS_mount_setattr, -1, 0, 0, 0, 0));
        #[cfg(target_arch = "x86_64")]
        {
            refused("symlink", libc::syscall(libc::SYS_symlink, c"a".as_ptr(), c"b".as_ptr()));
            refused("link", libc::syscall(libc::SYS_link, c"a".as_ptr(), c"b".as_ptr()));
            refused("mknod", libc::syscall(libc::SYS_mknod, c"b".as_ptr(), libc::S_IFIFO, 0));
        }
        // The same calls through the x32 numbers. ENOSYS would mean that only the kernel
        // configuration stands in the way.
        #[cfg(target_arch = "x86_64")]
        refused("x32", libc::syscall(0x4000_0000 | libc::SYS_getpid));
        assert_eq!(libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0), 1);
        assert_eq!(libc::prctl(libc::PR_GET_DUMPABLE), 0);
    }
    std::thread::Builder::new().name("worker".into()).spawn(|| ()).unwrap().join().unwrap();
    std::fs::write(spill.join("a"), "x").unwrap();
    if has_landlock {
        assert_eq!(std::fs::read(dir.path().join("secret")).unwrap_err().kind(), PermissionDenied);
        assert_eq!(std::fs::write(dir.path().join("new"), "x").unwrap_err().kind(), PermissionDenied);
    } else {
        eprintln!("this kernel has no Landlock; file limits were not tested");
    }
}
