//! Regression test for SEC-11 in `docs/security/SECURITY_FINDINGS.md`: an engine in a kernel
//! without Landlock. One test, because some limits stay on the process that runs it.

use aqs_worker::{WorkerConfig, engine_main, sandbox::confine};
use seccompiler::{BpfProgram, SeccompAction, SeccompFilter};
use std::{env::consts::ARCH, thread};

/// Runs `f` in a thread for which the kernel has no Landlock.
fn without_landlock<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    let calls = [libc::SYS_landlock_create_ruleset, libc::SYS_landlock_add_rule, libc::SYS_landlock_restrict_self];
    let filter: BpfProgram = SeccompFilter::new(
        calls.map(|c| (c, vec![])).into(),
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOSYS as u32),
        ARCH.try_into().unwrap(),
    )
    .unwrap()
    .try_into()
    .unwrap();
    thread::scope(|s| {
        s.spawn(|| {
            seccompiler::apply_filter(&filter).unwrap();
            f()
        })
        .join()
        .unwrap()
    })
}

#[test]
fn sec_11_an_engine_that_needs_landlock_does_not_start_without_it() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = |require_landlock| WorkerConfig {
        spill_dir: dir.path().into(),
        httpfs_extension: None,
        // Landlock alone has to be enough to refuse.
        require_sandbox: false,
        require_landlock,
        ..Default::default()
    };
    let refused = without_landlock(|| engine_main::run(cfg(true))).unwrap_err();
    assert!(format!("{refused:#}").contains("landlock is not available"), "{refused:#}");
    // By default only this layer is missing.
    without_landlock(|| confine(&cfg(false))).unwrap();
}
