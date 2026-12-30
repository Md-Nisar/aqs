//! The worker pool. Workers connect on their own and wait as spares; the pool binds a
//! spare to one project plus its granted dataset versions, keeps it warm for reuse with
//! exactly the same binding, and has it killed otherwise. A used worker is never bound
//! again: its guard starts a clean one.

use crate::app::lock_unpoisoned;
use aqs_core::{AqsError, ErrorCode};
use aqs_protocol::{
    Channel, DatasetView, EngineExited, Frame, FromEngine, ProtocolError, ToEngine, ToGuard, recv_control, recv_frame,
    recv_hello, send_control,
};
use metrics::{counter, gauge, histogram};
use std::{
    collections::{HashMap, HashSet},
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    net::{
        UnixListener, UnixStream,
        unix::{OwnedReadHalf, OwnedWriteHalf},
    },
    sync::{Notify, mpsc, watch},
    time::{sleep, timeout},
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const BIND_TIMEOUT: Duration = Duration::from_secs(60);

/// Identifies what a worker may read. Equal keys mean equal access.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Binding {
    pub project: Uuid,
    pub fingerprint: Vec<u8>,
}

pub struct BindFiles {
    pub datasets: Vec<DatasetView>,
    pub extra_files: Vec<String>,
}

struct Conn {
    write: OwnedWriteHalf,
    frames: mpsc::Receiver<Result<Frame<FromEngine>, ProtocolError>>,
}

enum Phase {
    Spare(Conn),
    Idle { conn: Conn, binding: Binding, since: Instant, expires: Instant },
    Busy,
    Dying,
}

struct Worker {
    phase: Phase,
    kill: CancellationToken,
    exit: watch::Receiver<Option<EngineExited>>,
}

#[derive(Default)]
struct State {
    workers: HashMap<Uuid, Worker>,
    /// Halves of a worker whose other connection has not arrived yet, with arrival time.
    guards: HashMap<Uuid, (UnixStream, Instant)>,
    engines: HashMap<Uuid, (UnixStream, Instant)>,
    /// Paired workers awaiting their initial `Ready` message.
    pending_ready: usize,
    reserved: usize,
    /// Slots by the project whose job holds them.
    claimed: HashMap<Uuid, usize>,
}

const PAIR_TIMEOUT: Duration = Duration::from_secs(10);

struct Inner {
    state: Mutex<State>,
    changed: Notify,
    warm: Duration,
    max_workers: usize,
    engine_version: watch::Sender<String>,
}

#[derive(Clone)]
pub struct Pool(Arc<Inner>);

/// A promise that a worker is, or will soon be, free for the holder.
pub struct Slot {
    pool: Pool,
    project: Option<Uuid>,
}

impl Slot {
    /// Says whose job will use it, so that [`Pool::warm_projects`] does not count on the same
    /// worker twice.
    pub fn claim(&mut self, project: Uuid) {
        self.project = Some(project);
        *lock_unpoisoned(&self.pool.0.state).claimed.entry(project).or_default() += 1;
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut s = lock_unpoisoned(&self.pool.0.state);
        s.reserved = s.reserved.saturating_sub(1);
        if let Some(p) = self.project
            && let Some(n) = s.claimed.get_mut(&p)
        {
            *n -= 1;
            if *n == 0 {
                s.claimed.remove(&p);
            }
        }
        drop(s);
        self.pool.0.changed.notify_waiters();
    }
}

impl Pool {
    pub fn new(warm: Duration, max_workers: usize) -> Self {
        Self(Arc::new(Inner {
            state: Default::default(),
            changed: Notify::new(),
            warm,
            max_workers,
            engine_version: watch::Sender::new(String::new()),
        }))
    }

    /// Accepts workers until `stop` is cancelled.
    pub fn listen(&self, path: &Path, stop: CancellationToken) -> anyhow::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        // Left over from a previous run.
        if path.exists() {
            std::fs::remove_file(path)?;
        }
        let listener = UnixListener::bind(path)?;
        // Workers run as another user of the same group.
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
        let pool = self.clone();
        let accept_stop = stop.clone();
        let sock_path = path.to_path_buf();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = accept_stop.cancelled() => {
                        let _ = std::fs::remove_file(&sock_path);
                        return;
                    }
                    accepted = listener.accept() => match accepted {
                        Ok((stream, _)) => {
                            let pool = pool.clone();
                            tokio::spawn(async move {
                                if let Err(e) = pool.register(stream).await {
                                    tracing::warn!(error = %format!("{e:#}"), "worker connection refused");
                                }
                            });
                        }
                        Err(e) => {
                            tracing::error!(error = %e, "accept failed");
                            sleep(Duration::from_millis(100)).await;
                        }
                    }
                }
            }
        });
        self.changed(); // so that the gauges exist, at zero
        let pool = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = stop.cancelled() => return,
                    () = sleep(Duration::from_secs(1)) => pool.recycle_stale(),
                }
            }
        });
        Ok(())
    }

    async fn register(&self, mut stream: UnixStream) -> anyhow::Result<()> {
        let hello = timeout(Duration::from_secs(5), recv_hello(&mut stream)).await??;
        let id = hello.worker_id;
        let (guard, engine) = {
            let mut s = lock_unpoisoned(&self.0.state);
            let known = s.workers.len() + s.pending_ready + s.guards.len().max(s.engines.len());
            anyhow::ensure!(known < self.0.max_workers, "more than {} workers", self.0.max_workers);
            anyhow::ensure!(!s.workers.contains_key(&id), "worker ID is already in use");
            let mine = match hello.channel {
                Channel::Guard => &mut s.guards,
                Channel::Engine => &mut s.engines,
            };
            anyhow::ensure!(mine.insert(id, (stream, Instant::now())).is_none(), "duplicate connection");
            if s.guards.contains_key(&id) && s.engines.contains_key(&id) {
                s.pending_ready += 1;
                (s.guards.remove(&id).expect("checked").0, s.engines.remove(&id).expect("checked").0)
            } else {
                return Ok(());
            }
        };
        struct PendingReady<'a>(&'a Inner);
        impl Drop for PendingReady<'_> {
            fn drop(&mut self) {
                let mut s = lock_unpoisoned(&self.0.state);
                s.pending_ready = s.pending_ready.saturating_sub(1);
            }
        }
        let pending = PendingReady(&self.0);
        let (mut read, write) = engine.into_split();
        let ready = timeout(Duration::from_secs(20), recv_control::<FromEngine>(&mut read)).await??;
        let FromEngine::Ready { engine_version } = ready else { anyhow::bail!("expected ready") };
        self.0.engine_version.send_replace(engine_version);

        let (tx, frames) = mpsc::channel(4);
        tokio::spawn(pump(read, tx));
        let kill = CancellationToken::new();
        let (exit_tx, exit) = watch::channel(None);
        {
            let mut s = lock_unpoisoned(&self.0.state);
            s.pending_ready = s.pending_ready.saturating_sub(1);
            s.workers.insert(id, Worker { phase: Phase::Spare(Conn { write, frames }), kill: kill.clone(), exit });
        }
        std::mem::forget(pending);
        self.changed();
        self.watch_guard(id, guard, kill, exit_tx).await;
        Ok(())
    }

    async fn watch_guard(
        &self,
        id: Uuid,
        mut guard: UnixStream,
        kill: CancellationToken,
        exit: watch::Sender<Option<EngineExited>>,
    ) {
        let ended = tokio::select! {
            m = recv_control::<EngineExited>(&mut guard) => m.ok(),
            () = kill.cancelled() => {
                let _ = send_control(&mut guard, &ToGuard::Kill).await;
                timeout(Duration::from_secs(5), recv_control::<EngineExited>(&mut guard)).await.ok().and_then(Result::ok)
            }
        };
        let reason = match &ended {
            Some(e) if e.out_of_memory => "out_of_memory",
            _ if kill.is_cancelled() => "killed",
            Some(_) => "exited",
            None => "guard_lost",
        };
        counter!("aqs_worker_exits_total", "reason" => reason).increment(1);
        if !kill.is_cancelled() {
            tracing::warn!(worker = %id, reason, exit = ?ended, "worker ended on its own");
        }
        lock_unpoisoned(&self.0.state).workers.remove(&id);
        exit.send_replace(ended);
        self.changed();
    }

    fn changed(&self) {
        let (mut spare, mut idle, mut busy) = (0, 0, 0);
        for w in lock_unpoisoned(&self.0.state).workers.values() {
            match w.phase {
                Phase::Spare(_) => spare += 1,
                Phase::Idle { .. } => idle += 1,
                Phase::Busy => busy += 1,
                Phase::Dying => {}
            }
        }
        for (state, n) in [("spare", spare), ("idle", idle), ("busy", busy)] {
            gauge!("aqs_workers", "state" => state).set(f64::from(n));
        }
        self.0.changed.notify_waiters();
    }

    pub async fn wait_change(&self) {
        self.0.changed.notified().await;
    }

    pub fn engine_version(&self) -> String {
        self.0.engine_version.borrow().clone()
    }

    pub fn worker_count(&self) -> usize {
        lock_unpoisoned(&self.0.state).workers.len()
    }

    /// Claims capacity for one job, if a spare or idle worker is left.
    pub fn reserve(&self) -> Option<Slot> {
        let mut s = lock_unpoisoned(&self.0.state);
        let free = s.workers.values().filter(|w| matches!(w.phase, Phase::Spare(_) | Phase::Idle { .. })).count();
        if free <= s.reserved {
            return None;
        }
        s.reserved += 1;
        drop(s);
        Some(Slot { pool: self.clone(), project: None })
    }

    /// Projects with an idle worker that no job has claimed yet.
    pub fn warm_projects(&self) -> HashSet<Uuid> {
        let s = lock_unpoisoned(&self.0.state);
        let mut idle: HashMap<Uuid, usize> = HashMap::new();
        for w in s.workers.values() {
            if let Phase::Idle { binding, .. } = &w.phase {
                *idle.entry(binding.project).or_default() += 1;
            }
        }
        idle.retain(|p, n| *n > s.claimed.get(p).copied().unwrap_or(0));
        idle.into_keys().collect()
    }

    /// Returns a worker with exactly this binding: a warm one if possible, else a spare,
    /// else the longest idle worker is recycled and its replacement used. `files` is only
    /// called when a new bind is needed; the binding stays valid until `expires`.
    pub async fn acquire(
        &self,
        slot: Slot,
        binding: Binding,
        needed_until: Instant,
        expires: Instant,
        files: impl AsyncFnOnce() -> Result<BindFiles, AqsError>,
    ) -> Result<Lease, AqsError> {
        let started = Instant::now();
        let mut recycled: Option<Instant> = None;
        let mut lease = loop {
            let notified = self.0.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut s = lock_unpoisoned(&self.0.state);
                let warm = s.workers.iter().find_map(|(id, w)| match &w.phase {
                    Phase::Idle { binding: b, expires, .. } if *b == binding && *expires > needed_until => Some(*id),
                    _ => None,
                });
                let spare = || s.workers.iter().find(|(_, w)| matches!(w.phase, Phase::Spare(_))).map(|(id, _)| *id);
                if let Some(id) = warm.or_else(spare) {
                    let w = s.workers.get_mut(&id).unwrap();
                    let (conn, expires, bound) = match std::mem::replace(&mut w.phase, Phase::Busy) {
                        Phase::Idle { conn, expires, .. } => (conn, expires, true),
                        Phase::Spare(conn) => (conn, expires, false),
                        _ => unreachable!("chosen by phase"),
                    };
                    break Lease {
                        pool: self.clone(),
                        id,
                        conn: Some(conn),
                        kill: w.kill.clone(),
                        exit: w.exit.clone(),
                        binding,
                        expires,
                        bound,
                    };
                }
                // Recycle one worker per waiter; try again only if nothing came of it.
                if recycled.is_none_or(|t| t.elapsed() > Duration::from_secs(10)) {
                    let oldest = s
                        .workers
                        .iter_mut()
                        .filter_map(|(_, w)| match w.phase {
                            Phase::Idle { since, .. } => Some((since, w)),
                            _ => None,
                        })
                        .min_by_key(|(since, _)| *since);
                    if let Some((_, w)) = oldest {
                        w.phase = Phase::Dying;
                        w.kill.cancel();
                        recycled = Some(Instant::now());
                    }
                }
            }
            tokio::select! {
                () = notified => {}
                () = sleep(Duration::from_secs(1)) => {}
            }
        };
        drop(slot);
        self.changed();
        if !lease.bound {
            let files = files().await?;
            lease.bind(files).await?;
        }
        histogram!("aqs_worker_acquire_seconds", "warm" => if lease.bound { "true" } else { "false" })
            .record(started.elapsed().as_secs_f64());
        lease.bound = true;
        Ok(lease)
    }

    fn recycle_stale(&self) {
        let now = Instant::now();
        let mut any = false;
        let mut s = lock_unpoisoned(&self.0.state);
        s.guards.retain(|_, (_, at)| now.duration_since(*at) < PAIR_TIMEOUT);
        s.engines.retain(|_, (_, at)| now.duration_since(*at) < PAIR_TIMEOUT);
        for w in s.workers.values_mut() {
            if let Phase::Idle { since, expires, .. } = &w.phase
                && (now.duration_since(*since) > self.0.warm || *expires <= now)
            {
                w.phase = Phase::Dying;
                w.kill.cancel();
                any = true;
            }
        }
        drop(s);
        if any {
            self.changed();
        }
    }
}

/// Moves frames from the socket into a bounded queue. When the queue is full the worker
/// blocks on its socket, which is the back-pressure.
async fn pump(mut read: OwnedReadHalf, tx: mpsc::Sender<Result<Frame<FromEngine>, ProtocolError>>) {
    loop {
        let frame = recv_frame(&mut read).await;
        let end = frame.is_err();
        if tx.send(frame).await.is_err() || end {
            return;
        }
    }
}

/// Exclusive use of one bound worker. Dropping it kills the worker; only
/// [`release`](Lease::release) keeps it warm.
pub struct Lease {
    pool: Pool,
    id: Uuid,
    conn: Option<Conn>,
    kill: CancellationToken,
    exit: watch::Receiver<Option<EngineExited>>,
    binding: Binding,
    expires: Instant,
    bound: bool,
}

impl Lease {
    pub fn worker_id(&self) -> Uuid {
        self.id
    }

    async fn bind(&mut self, files: BindFiles) -> Result<(), AqsError> {
        let msg = ToEngine::Bind { datasets: files.datasets, extra_files: files.extra_files };
        let bind = async {
            self.send(&msg).await?;
            self.recv().await
        };
        match timeout(BIND_TIMEOUT, bind).await {
            Ok(Ok(Frame::Control(FromEngine::Bound))) => Ok(()),
            Ok(Ok(Frame::Control(FromEngine::BindFailed { code, message }))) => {
                Err(AqsError::new(code, aqs_core::redact_urls(&message)))
            }
            Ok(Ok(_)) => Err(self.broken("unexpected reply to a bind")),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(AqsError::new(ErrorCode::StorageUnavailable, "the datasets could not be opened in time")),
        }
    }

    fn broken(&self, what: &str) -> AqsError {
        tracing::error!(worker = %self.id, what, "worker broke the protocol");
        AqsError::new(ErrorCode::WorkerLost, "the worker failed")
    }

    pub async fn send(&mut self, msg: &ToEngine) -> Result<(), AqsError> {
        let conn = self.conn.as_mut().expect("lease is active");
        match send_control(&mut conn.write, msg).await {
            Ok(()) => Ok(()),
            Err(ProtocolError::TooLarge(_)) => Err(AqsError::invalid("the request is too large for a worker")),
            Err(_) => Err(self.lost().await),
        }
    }

    /// Cancel-safe.
    pub async fn recv(&mut self) -> Result<Frame<FromEngine>, AqsError> {
        let conn = self.conn.as_mut().expect("lease is active");
        match conn.frames.recv().await {
            Some(Ok(f)) => Ok(f),
            Some(Err(e)) if !e.is_eof() && !matches!(e, ProtocolError::Io(_)) => Err(self.broken(&e.to_string())),
            _ => Err(self.lost().await),
        }
    }

    /// Explains why the worker went away, once its guard has reported.
    async fn lost(&mut self) -> AqsError {
        let exit = timeout(Duration::from_secs(3), self.exit.wait_for(Option::is_some)).await;
        match exit {
            Ok(Ok(e)) if e.as_ref().is_some_and(|e| e.out_of_memory) => {
                AqsError::new(ErrorCode::QueryOutOfMemory, "the query used more memory than its worker is allowed")
            }
            _ => AqsError::new(ErrorCode::WorkerLost, "the worker running this job was lost"),
        }
    }

    /// Hands the worker back, still bound, for the next job with the same binding.
    pub fn release(mut self) {
        let conn = self.conn.take().expect("lease is active");
        let mut s = lock_unpoisoned(&self.pool.0.state);
        if let Some(w) = s.workers.get_mut(&self.id) {
            w.phase = Phase::Idle { conn, binding: self.binding.clone(), since: Instant::now(), expires: self.expires };
        }
        drop(s);
        self.pool.changed();
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if self.conn.is_some() {
            if let Some(w) = lock_unpoisoned(&self.pool.0.state).workers.get_mut(&self.id) {
                w.phase = Phase::Dying;
            }
            self.kill.cancel();
            self.pool.changed();
        }
    }
}
