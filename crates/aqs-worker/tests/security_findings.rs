//! Regression test for `docs/security/SECURITY_FINDINGS.md`, see the file of the same name in
//! `aqs-cli`. One test, because the limits stay on the process that runs it.
#![allow(unsafe_code)] // system calls that the sandbox has to refuse

use aqs_worker::{WorkerConfig, sandbox::confine};

/// The engine must not signal its guard. `kill` and `tkill` are refused already; `abort` in the
/// C library needs `tgkill` for the own process, so only other targets are wrong.
#[test]
fn sec_08_no_system_call_signals_another_process() {
    let mut other = std::process::Command::new("sleep").arg("60").spawn().unwrap();
    let pid = i64::from(other.id());
    let dir = tempfile::tempdir().unwrap();
    let cfg = WorkerConfig { spill_dir: dir.path().into(), httpfs_extension: None, ..Default::default() };
    // In a thread of its own: this process still has to end the other one.
    let results = std::thread::spawn(move || {
        confine(&cfg).unwrap();
        // struct siginfo with si_code = SI_QUEUE (-1); signal 0 only asks whether it would work.
        let mut info = [0i32; 32];
        info[2] = -1;
        unsafe {
            [
                ("tgkill", libc::syscall(libc::SYS_tgkill, pid, pid, 0)),
                ("rt_sigqueueinfo", libc::syscall(libc::SYS_rt_sigqueueinfo, pid, 0, info.as_ptr())),
                ("rt_tgsigqueueinfo", libc::syscall(libc::SYS_rt_tgsigqueueinfo, pid, pid, 0, info.as_ptr())),
            ]
        }
    })
    .join()
    .unwrap();
    other.kill().unwrap();
    other.wait().unwrap();
    println!("SEC-08: {results:?}, where 0 means that the signal would have been sent");
    assert!(results.iter().all(|(_, r)| *r == -1), "{results:?}");
}
