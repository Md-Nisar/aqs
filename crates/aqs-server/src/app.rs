//! Shared state of the server.

use crate::{
    config::ServerConfig,
    fair::FairQueue,
    pool::Pool,
    results::ResultReader,
    secrets::{Secrets, digest, key_prefix, same},
};
use aqs_core::{AqsError, ErrorCode, ProjectLimits};
use aqs_store::{Db, Objects, Principal, StoreResult, identity::SecretRow, records::Usage};
use governor::{DefaultDirectRateLimiter, Quota, RateLimiter};
use metrics::{counter, gauge};
use std::{
    collections::{HashMap, HashSet},
    num::NonZeroU32,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use uuid::Uuid;

/// A job waiting for a worker.
pub enum Job {
    Query(Uuid),
    Ingest(crate::ingest::IngestJob),
}

impl Job {
    pub fn id(&self) -> Uuid {
        match self {
            Job::Query(id) => *id,
            Job::Ingest(job) => job.version.id,
        }
    }
}

const GATE_WAIT: Duration = Duration::from_secs(5);

/// Limits how many requests of one kind hold large buffers at the same time.
pub struct Gate {
    what: &'static str,
    all: Arc<Semaphore>,
    per_project: usize,
    projects: Mutex<HashMap<Uuid, Arc<Semaphore>>>,
}

/// A place behind a [`Gate`], until it is dropped.
pub struct Pass(#[allow(dead_code)] OwnedSemaphorePermit, #[allow(dead_code)] OwnedSemaphorePermit);

impl Gate {
    fn new(what: &'static str, all: usize, per_project: usize) -> Self {
        Self { what, all: Arc::new(Semaphore::new(all)), per_project, projects: Default::default() }
    }

    /// Waits a moment for a place, so that clients can send a set of small files at once.
    pub async fn enter(&self, project: Uuid) -> Result<Pass, AqsError> {
        let own = {
            let mut p = self.projects.lock().unwrap();
            p.entry(project).or_insert_with(|| Arc::new(Semaphore::new(self.per_project))).clone()
        };
        let places = async {
            let own = own.acquire_owned().await.ok()?;
            Some(Pass(own, self.all.clone().acquire_owned().await.ok()?))
        };
        tokio::time::timeout(GATE_WAIT, places).await.ok().flatten().ok_or_else(|| {
            counter!("aqs_busy_rejections_total", "what" => self.what).increment(1);
            AqsError::new(ErrorCode::RateLimited, format!("too many {} at the same time", self.what)).retry_after(1)
        })
    }
}

/// Signals of a job that is queued or running in this process.
#[derive(Clone, Default)]
pub struct Live {
    pub cancel: CancellationToken,
    pub finished: CancellationToken,
}

/// Requests per second, burst, and the limiter built from them.
type Rate = (i32, i32, Arc<DefaultDirectRateLimiter>);

pub struct AppState {
    pub cfg: ServerConfig,
    pub db: Db,
    pub objects: Objects,
    pub secrets: Secrets,
    pub pool: Pool,
    pub results: ResultReader,
    pub queue: Mutex<FairQueue<Job>>,
    pub queue_changed: Notify,
    pub live: Mutex<HashMap<Uuid, Live>>,
    pub tasks: TaskTracker,
    pub uploads: Gate,
    pub reads: Gate,
    /// Counts revocations, so that a lookup that began before one is not cached after it.
    revocations: AtomicU64,
    keys: moka::future::Cache<String, Arc<SecretRow>>,
    limits: moka::future::Cache<Uuid, Arc<ProjectLimits>>,
    rates: Mutex<HashMap<Uuid, Rate>>,
}

pub type App = Arc<AppState>;

impl AppState {
    pub fn new(cfg: ServerConfig, db: Db, objects: Objects, secrets: Secrets) -> App {
        let cached = Duration::from_secs(10);
        Arc::new(Self {
            pool: Pool::new(Duration::from_secs(cfg.execution.warm_secs), cfg.execution.max_workers),
            results: ResultReader::new(objects.clone(), secrets.clone(), cfg.results.cache_bytes),
            queue: Default::default(),
            queue_changed: Notify::new(),
            live: Default::default(),
            tasks: TaskTracker::new(),
            uploads: Gate::new("uploads", cfg.uploads.max_concurrent, cfg.uploads.max_concurrent_per_project),
            reads: Gate::new(
                "result downloads",
                cfg.results.max_concurrent_reads,
                cfg.results.max_concurrent_reads_per_project,
            ),
            revocations: AtomicU64::new(0),
            keys: moka::future::Cache::builder().max_capacity(10_000).time_to_live(cached).build(),
            limits: moka::future::Cache::builder().max_capacity(10_000).time_to_live(cached).build(),
            rates: Default::default(),
            cfg,
            db,
            objects,
            secrets,
        })
    }

    pub async fn authenticate(&self, token: &str) -> Result<Principal, AqsError> {
        let bad = || AqsError::new(ErrorCode::Unauthenticated, "the API key is missing or not valid");
        let prefix = key_prefix(token).ok_or_else(bad)?;
        let row = match self.keys.get(prefix).await {
            Some(r) => r,
            None => {
                let before = self.revocations.load(Ordering::SeqCst);
                let row = Arc::new(self.db.find_secret(prefix).await?.ok_or_else(bad)?);
                if self.revocations.load(Ordering::SeqCst) == before {
                    self.keys.insert(prefix.to_owned(), row.clone()).await;
                }
                row
            }
        };
        let live = row.expires_at.is_none_or(|t| t > time::OffsetDateTime::now_utc());
        if live && same(&digest(token), &row.digest) { Ok(row.principal.clone()) } else { Err(bad()) }
    }

    /// Makes a revocation or rotation effective at once in this process.
    pub fn forget_keys(&self) {
        self.revocations.fetch_add(1, Ordering::SeqCst);
        self.keys.invalidate_all();
    }

    pub async fn limits(&self, project: Uuid) -> Result<Arc<ProjectLimits>, AqsError> {
        if let Some(l) = self.limits.get(&project).await {
            return Ok(l);
        }
        let l = Arc::new(self.db.limits(project).await?);
        self.limits.insert(project, l.clone()).await;
        Ok(l)
    }

    pub async fn set_limits(&self, project: Uuid, l: &ProjectLimits) -> Result<(), AqsError> {
        l.validate()?;
        self.db.set_limits(project, l).await?;
        self.limits.invalidate(&project).await;
        self.queue.lock().unwrap().set_limits(project, l);
        self.queue_changed.notify_one();
        Ok(())
    }

    /// Per-project request rate. Keyed by project, not by address.
    pub async fn check_rate(&self, project: Uuid) -> Result<(), AqsError> {
        let l = self.limits(project).await?;
        let key = (l.requests_per_second, l.request_burst);
        let limiter = {
            let mut rates = self.rates.lock().unwrap();
            let entry = rates.entry(project).or_insert_with(|| (0, 0, new_limiter(1, 1)));
            if (entry.0, entry.1) != key {
                *entry = (key.0, key.1, new_limiter(key.0, key.1));
            }
            entry.2.clone()
        };
        limiter.check().map_err(|_| {
            counter!("aqs_rate_limited_total").increment(1);
            AqsError::new(ErrorCode::RateLimited, "too many requests for this project").retry_after(1)
        })
    }

    pub fn queue_gauge(&self) {
        gauge!("aqs_queue_depth").set(self.queue.lock().unwrap().waiting() as f64);
    }

    /// Admits a job or answers 429. Pairs with `enqueue` or `queue.unreserve`.
    pub fn admit(&self, project: Uuid, l: &ProjectLimits) -> Result<(), AqsError> {
        if self.queue.lock().unwrap().reserve(project, l) {
            return Ok(());
        }
        counter!("aqs_queue_rejections_total").increment(1);
        Err(AqsError::new(ErrorCode::QueueFull, "the project's queue is full").retry_after(2))
    }

    pub fn enqueue(&self, project: Uuid, id: Uuid, deadline: Instant, job: Job) -> Live {
        let live = Live::default();
        self.live.lock().unwrap().insert(id, live.clone());
        self.queue.lock().unwrap().push(project, id, deadline, job);
        self.queue_changed.notify_one();
        self.queue_gauge();
        live
    }

    pub fn live(&self, id: Uuid) -> Option<Live> {
        self.live.lock().unwrap().get(&id).cloned()
    }

    /// Whether PostgreSQL and object storage answer. Without a limit of its own, the storage
    /// client would keep trying for minutes and an outage would be reported that late.
    pub async fn dependencies_up(&self) -> (bool, bool) {
        let limit = Duration::from_secs(5);
        let (db, objects) = tokio::join!(timeout(limit, self.db.ping()), timeout(limit, self.objects.check()));
        (matches!(db, Ok(Ok(()))), matches!(objects, Ok(Ok(()))))
    }

    pub fn live_ids(&self) -> HashSet<Uuid> {
        self.live.lock().unwrap().keys().copied().collect()
    }

    pub fn ended(&self, id: Uuid) {
        if let Some(l) = self.live.lock().unwrap().remove(&id) {
            l.finished.cancel();
        }
    }

    pub async fn usage(&self, u: Usage) {
        if let Err(e) = retry(Duration::from_secs(10), || self.db.write_usage(u)).await {
            tracing::error!(error = %e, project = %u.project, subject = %u.subject, "usage event lost");
        }
    }
}

fn new_limiter(per_second: i32, burst: i32) -> Arc<DefaultDirectRateLimiter> {
    let n = |v: i32| NonZeroU32::new(v.max(1) as u32).expect("at least 1");
    Arc::new(RateLimiter::direct(Quota::per_second(n(per_second)).allow_burst(n(burst))))
}

/// Repeats a store operation while its dependency is down, for a limited time.
pub async fn retry<T, F>(limit: Duration, mut op: impl FnMut() -> F) -> StoreResult<T>
where
    F: Future<Output = StoreResult<T>>,
{
    let until = Instant::now() + limit;
    let mut wait = Duration::from_millis(100);
    loop {
        match op().await {
            Err(e) if e.is_unavailable() && Instant::now() + wait < until => {
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(Duration::from_secs(2));
            }
            r => return r,
        }
    }
}
