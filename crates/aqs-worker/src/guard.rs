//! The guard: a small, trusted parent process, PID 1 of a worker container.
//!
//! Each *generation* is one engine process with fresh connections and an empty spill
//! directory. When the engine ends or the server orders a kill, the guard destroys
//! everything the generation left behind and starts the next one.
//!
//! The review proposed letting the container exit and restart instead. Measured with
//! Docker 29, repeated kills hit the restart back-off: 0.3 s for the first restart, 13 s
//! for the eighth. The spill directory is the only writable path in the container, so
//! wiping it and killing every process leaves the same clean state in milliseconds.

use crate::WorkerConfig;
use anyhow::Context;
use aqs_protocol::{Channel, EngineExited, Hello, PROTOCOL_VERSION, ToGuard, recv_control, send_control};
use std::{
    fs, os::fd::OwnedFd, os::unix::process::ExitStatusExt, path::Path, process::Stdio, time::Duration, time::Instant,
};
use tokio::{
    net::UnixStream,
    process::Command,
    time::{sleep, timeout},
};
use uuid::Uuid;

/// The guard alone uses a few megabytes. More than this belongs to an engine that has ended.
const LEFTOVER_MEMORY: u64 = 64 << 20;

pub async fn run(cfg: WorkerConfig) -> anyhow::Result<()> {
    nix::sys::prctl::set_dumpable(false)?;
    fs::create_dir_all(&cfg.spill_dir).context("spill directory")?;
    let mut waiting = false;
    loop {
        clean_spill(&cfg.spill_dir)?;
        if alone() {
            memory_released().await;
        }
        let started = Instant::now();
        let ordered = match generation(&cfg).await {
            Ok(ordered) => {
                waiting = false;
                ordered
            }
            Err(e) => {
                if !waiting {
                    tracing::warn!(error = %format!("{e:#}"), "cannot start an engine, retrying");
                }
                waiting = true;
                false
            }
        };
        // Engines that keep failing must not keep a CPU busy. An order to start a new one
        // means that a project is waiting for it.
        if !ordered && started.elapsed() < Duration::from_millis(200) {
            sleep(Duration::from_millis(200)).await;
        }
    }
}

async fn connect(cfg: &WorkerConfig, worker_id: Uuid, channel: Channel) -> anyhow::Result<UnixStream> {
    let mut s = UnixStream::connect(&cfg.socket).await.context("connect to the server")?;
    send_control(&mut s, &Hello { version: PROTOCOL_VERSION, worker_id, channel }).await?;
    Ok(s)
}

/// Returns whether the server ordered the end.
async fn generation(cfg: &WorkerConfig) -> anyhow::Result<bool> {
    let worker_id = Uuid::new_v4();
    let mut control = connect(cfg, worker_id, Channel::Guard).await?;
    let data = connect(cfg, worker_id, Channel::Engine).await?.into_std()?;
    data.set_nonblocking(false)?;

    let mut engine_cfg = cfg.clone();
    engine_cfg.spill_dir = cfg.spill_dir.join(worker_id.to_string());
    fs::create_dir(&engine_cfg.spill_dir)?;

    let oom_before = oom_kills();
    // No inherited environment: the engine has no secrets to find.
    let mut command = Command::new("/proc/self/exe");
    command.arg("worker-engine").arg(serde_json::to_string(&engine_cfg)?).env_clear();
    #[cfg(coverage)] // only in builds by scripts/coverage.sh
    command.envs(std::env::var_os("LLVM_PROFILE_FILE").map(|f| ("LLVM_PROFILE_FILE", f)));
    let mut child = command
        .stdin(Stdio::from(OwnedFd::from(data)))
        .stdout(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .context("start the engine process")?;

    let (status, ordered) = tokio::select! {
        status = child.wait() => (status?, false),
        // A kill order, or the server is gone. Either way this generation ends.
        order = recv_control::<ToGuard>(&mut control) => {
            child.start_kill().ok();
            (child.wait().await?, order.is_ok())
        }
    };
    if alone() {
        // Everything else in the container's PID namespace.
        let _ = nix::sys::signal::kill(nix::unistd::Pid::from_raw(-1), nix::sys::signal::Signal::SIGKILL);
    }
    let exited = EngineExited {
        out_of_memory: status.signal() == Some(libc::SIGKILL) && oom_kills() > oom_before,
        signal: status.signal(),
        exit_code: status.code(),
    };
    let _ = timeout(Duration::from_secs(1), send_control(&mut control, &exited)).await;
    Ok(ordered)
}

/// Removes what earlier generations left. Only touches directories named by the guard: the
/// setting may point at a directory with other contents, and an engine can write only to its own.
fn clean_spill(dir: &Path) -> anyhow::Result<()> {
    for entry in fs::read_dir(dir).context("spill directory")? {
        let entry = entry?;
        if entry.file_name().to_str().is_some_and(|n| Uuid::parse_str(n).is_ok()) {
            fs::remove_dir_all(entry.path()).context("cannot wipe the spill directory")?;
        }
    }
    Ok(())
}

/// Whether this container has nothing but the guard and its engines. Otherwise, as in tests, other
/// processes and their memory are none of its business.
fn alone() -> bool {
    std::process::id() == 1
}

/// Waits until the kernel has taken back the memory of the last engine. A monitoring program that
/// reads the memory maps of a process keeps its memory for as long as it reads, even if the process
/// was killed. A new engine would find the container full, and the kernel would kill the guard.
async fn memory_released() {
    let started = Instant::now();
    while let Some(bytes) = anonymous_memory().filter(|b| *b > LEFTOVER_MEMORY) {
        if started.elapsed() > Duration::from_secs(10) {
            tracing::warn!(bytes, "the memory of the last engine is still in use, starting the next one anyway");
            return;
        }
        sleep(Duration::from_millis(5)).await;
    }
}

/// Memory of this container that the kernel cannot reclaim, from cgroup v2 or v1.
fn anonymous_memory() -> Option<u64> {
    [("/sys/fs/cgroup/memory.stat", "anon "), ("/sys/fs/cgroup/memory/memory.stat", "rss ")]
        .iter()
        .find_map(|(p, key)| fs::read_to_string(p).ok()?.lines().find_map(|l| l.strip_prefix(key))?.trim().parse().ok())
}

/// Kernel OOM kills in this container, from cgroup v2 or v1.
fn oom_kills() -> u64 {
    ["/sys/fs/cgroup/memory.events", "/sys/fs/cgroup/memory/memory.oom_control"]
        .iter()
        .filter_map(|p| fs::read_to_string(p).ok())
        .find_map(|text| text.lines().find_map(|l| l.strip_prefix("oom_kill ")).and_then(|n| n.trim().parse().ok()))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_spill_only_removes_what_the_guard_made() {
        let dir = tempfile::tempdir().unwrap();
        let old = dir.path().join(Uuid::new_v4().to_string());
        fs::create_dir(&old).unwrap();
        fs::write(old.join("spilled"), b"x").unwrap();
        fs::create_dir(dir.path().join("lost+found")).unwrap();
        fs::write(dir.path().join("file"), b"x").unwrap();
        clean_spill(dir.path()).unwrap();
        assert!(!old.exists() && dir.path().join("lost+found").exists() && dir.path().join("file").exists());
    }
}
