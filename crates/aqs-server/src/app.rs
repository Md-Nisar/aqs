//! Shared state of the server.

use crate::{
    config::ServerConfig,
    fair::FairQueue,
    pool::Pool,
    rates::{Rate, Rates},
    results::ResultReader,
    secrets::{Secrets, digest, key_prefix, same},
};
use aqs_core::{AqsError, ErrorCode, ProjectLimits, Role};
use aqs_store::{Db, Objects, Principal, StoreResult, identity::SecretRow, quotas::Stored, records::Usage};
use metrics::{counter, gauge};
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicI64, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, watch};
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

/// Requests per second and burst of one address with keys that are not known.
const STRANGER_RATE: i32 = 10;
const STRANGER_BURST: i32 = 100;
/// How many of them have a limit of their own. All others share ten times that of one.
const MAX_STRANGERS: usize = 10_000;
const KEY_LOOKUPS: &str = "key lookups";

/// Requests per second and burst of an `admin` key that manages keys while its project is over
/// its limit.
const KEY_MANAGEMENT_RATE: i32 = 1;
const KEY_MANAGEMENT_BURST: i32 = 20;

/// Places for JSON bodies of the full size, which are 2 MB. It takes 16 projects to fill them.
const BODIES: usize = 96;
const BODIES_PER_PROJECT: usize = 6;
/// Bodies up to 64 KB, which is nearly all of them, have their own places, so that long ones
/// cannot block them. Together they can have 128 MB, and 8 MB in one project.
pub const SMALL_BODY: usize = 64 << 10;
const SMALL_BODIES: usize = 2048;
const SMALL_BODIES_PER_PROJECT: usize = 128;
const REPORTS: usize = 4;
/// Lists that are read from the database at the same time. Together with the reports they leave
/// connections for all other requests, and each can hold some MB until its answer is ready.
const LISTS: usize = 8;
const LISTS_PER_PROJECT: usize = 2;

/// SQL up to this size is accepted when the storage of a project is full, so that it can still
/// read its data.
const SMALL_SQL: usize = 64 << 10;
/// How much such text a project can store beyond its quota.
const SMALL_SQL_BEYOND_QUOTA: i64 = 64 << 20;
/// The same for results that are small enough to be kept with their query.
const SMALL_RESULTS_BEYOND_QUOTA: i64 = 256 << 20;

const GATE_WAIT: Duration = Duration::from_secs(5);

/// A place for a full-sized request. Smaller ones take a part of it, so that many of them can
/// run at once and still not hold more memory together.
pub const WHOLE: u32 = 256;

/// The part of a place for a request that holds `bytes` where `full` fill a place.
pub fn part_of(bytes: usize, full: usize) -> u32 {
    let parts = bytes.saturating_mul(WHOLE as usize).div_ceil(full.max(1));
    u32::try_from(parts).unwrap_or(WHOLE).clamp(1, WHOLE)
}

/// Seconds until a client should try again. A random part is added, up to half as much again or
/// two seconds, so that clients that were refused together do not come back together.
fn try_again_after(wait: Duration) -> u64 {
    let secs = wait.as_secs_f64().ceil().clamp(1.0, 60.0) as u64;
    secs + rand::random_range(0..=(secs / 2).max(2))
}

/// Limits how much the requests of one kind hold in memory at the same time.
pub struct Gate {
    what: &'static str,
    all: Arc<Semaphore>,
    per_project: usize,
    projects: moka::sync::Cache<Uuid, Arc<Semaphore>>,
}

pub(crate) fn lock_unpoisoned<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// An admitted place in a project's queue. Dropping it without calling [`enqueue`](Self::enqueue)
/// releases the reservation automatically, even on error or panic.
pub struct QueueReservation {
    app: App,
    project: Uuid,
    active: bool,
}

impl QueueReservation {
    pub fn enqueue(mut self, id: Uuid, deadline: Instant, job: Job) -> Live {
        self.active = false;
        self.app.enqueue(self.project, id, deadline, job)
    }
}

impl Drop for QueueReservation {
    fn drop(&mut self) {
        if self.active {
            lock_unpoisoned(&self.app.queue).unreserve(self.project);
        }
    }
}

/// A place behind a [`Gate`], until it is dropped.
pub struct Pass(OwnedSemaphorePermit, OwnedSemaphorePermit);

impl Pass {
    /// Gives back all but `parts` of [`WHOLE`]. False when this is less than `parts`.
    pub fn shrink(&mut self, parts: u32) -> bool {
        let Some(rest) = self.0.num_permits().checked_sub(parts as usize) else { return false };
        drop((self.0.split(rest), self.1.split(rest)));
        true
    }
}

impl Gate {
    fn new(what: &'static str, all: usize, per_project: usize) -> Self {
        counter!("aqs_busy_rejections_total", "what" => what).increment(0);
        let projects =
            moka::sync::Cache::builder().max_capacity(10_000).time_to_idle(Duration::from_secs(3600)).build();
        Self { what, all: Arc::new(Semaphore::new(all * WHOLE as usize)), per_project, projects }
    }

    /// Waits a moment for a place, so that clients can send a set of small files at once.
    /// `parts` of [`WHOLE`] is what the request takes.
    pub async fn enter(&self, project: Uuid, parts: u32) -> Result<Pass, AqsError> {
        let own = self.projects.get_with(project, || Arc::new(Semaphore::new(self.per_project * WHOLE as usize)));
        let places = async {
            let own = own.acquire_many_owned(parts).await.ok()?;
            Some(Pass(own, self.all.clone().acquire_many_owned(parts).await.ok()?))
        };
        tokio::time::timeout(GATE_WAIT, places).await.ok().flatten().ok_or_else(|| {
            counter!("aqs_busy_rejections_total", "what" => self.what).increment(1);
            AqsError::new(ErrorCode::RateLimited, format!("too many {} at the same time", self.what))
                .retry_after(try_again_after(Duration::ZERO))
        })
    }
}

/// Signals of a job that is queued or running in this process.
/// What a project stored when we last looked, and what was accepted since then. When its storage
/// is full, short SQL and small results have some more room each, so that it can still read its
/// data. Each fills only its own room: a project must not lose it because of the other one, or
/// because its quota is now below its data.
struct Look {
    stored: Stored,
    text: AtomicI64,
    results: AtomicI64,
}

impl Look {
    fn new(stored: Stored) -> Self {
        Self { stored, text: AtomicI64::new(0), results: AtomicI64::new(0) }
    }

    fn text(&self) -> i64 {
        self.stored.sql.saturating_add(self.text.load(Ordering::Relaxed))
    }

    fn results(&self) -> i64 {
        self.stored.results.saturating_add(self.results.load(Ordering::Relaxed))
    }

    fn files(&self) -> i64 {
        Stored { results: 0, sql: 0, ..self.stored }.total()
    }

    /// How much of `part`, which is the text or the results, does not fit into the quota.
    fn beyond(&self, part: i64, limit: i64) -> i64 {
        self.files().saturating_add(part).saturating_sub(limit).min(part)
    }

    /// Counts the text of a query, if there is room for it.
    fn add_text(&self, bytes: usize, limit: i64) -> bool {
        let fits = |added: i64| {
            let added = added.saturating_add(bytes as i64);
            let text = self.stored.sql.saturating_add(added);
            let total = self.files().saturating_add(self.results()).saturating_add(text);
            let small = bytes <= SMALL_SQL && self.beyond(text, limit) <= SMALL_SQL_BEYOND_QUOTA;
            (total <= limit || small).then_some(added)
        };
        self.text.try_update(Ordering::Relaxed, Ordering::Relaxed, fits).is_ok()
    }

    /// How large the next result may be. A small one has up to `small` bytes.
    fn room_for_result(&self, small: usize, limit: i64) -> Option<u64> {
        let total = self.files().saturating_add(self.results()).saturating_add(self.text());
        let left = u64::try_from(limit.saturating_sub(total)).unwrap_or(0);
        let small = if self.beyond(self.results(), limit) < SMALL_RESULTS_BEYOND_QUOTA { small as u64 } else { 0 };
        Some(left.max(small)).filter(|room| *room > 0)
    }
}

#[derive(Clone, Default)]
pub struct Live {
    pub cancel: CancellationToken,
    pub finished: CancellationToken,
}

/// Who counts as one client. With IPv6 a client usually has a network of at least a /64, and
/// could use another address for each request.
fn network_of(addr: &str) -> String {
    // Some proxies add the port.
    let ip = addr.parse::<IpAddr>().or_else(|_| addr.parse::<SocketAddr>().map(|a| a.ip()));
    match ip.map(|ip| ip.to_canonical()) {
        Ok(IpAddr::V6(ip)) => Ipv6Addr::from_bits(ip.to_bits() & !u128::from(u64::MAX)).to_string() + "/64",
        Ok(ip) => ip.to_string(),
        Err(_) => addr.to_owned(),
    }
}

/// No rate is below one per second, so one second is enough.
fn rate_limited(who: &'static str, message: &str) -> AqsError {
    counter!("aqs_rate_limited_total", "who" => who).increment(1);
    AqsError::new(ErrorCode::RateLimited, message).retry_after(1)
}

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
    /// Answers from inline results. Apart from `reads`, so that slow downloads of large
    /// results do not hold up ordinary queries.
    pub small_reads: Gate,
    /// JSON bodies that are being received, above and up to [`SMALL_BODY`].
    pub bodies: Gate,
    pub small_bodies: Gate,
    /// Requests that add up everything a project has. So few that the connections to the
    /// database are never all busy with them.
    pub reports: Gate,
    pub lists: Gate,
    deps_tx: watch::Sender<(bool, bool)>,
    deps_rx: watch::Receiver<(bool, bool)>,
    /// Counts revocations, so that a lookup that began before one is not cached after it.
    revocations: AtomicU64,
    keys: moka::future::Cache<String, Arc<SecretRow>>,
    limits: moka::future::Cache<Uuid, Arc<ProjectLimits>>,
    prefixes: moka::future::Cache<Uuid, Arc<str>>,
    /// Adding this up for every query would take too long.
    stored: moka::future::Cache<Uuid, Arc<Look>>,
    /// Of projects, organizations and their keys.
    rates: Rates<Uuid>,
    /// Of `admin` keys for the management of keys, when their project is over its limit.
    key_management: Rates<Uuid>,
    /// Prefixes of keys that were in the database when they were last looked up.
    known_keys: moka::sync::Cache<String, ()>,
    /// Lookups of all other keys: how many at once, and how often for each address.
    stranger_lookups: Semaphore,
    strangers: Rates<String>,
}

pub type App = Arc<AppState>;

impl AppState {
    pub fn new(cfg: ServerConfig, db: Db, objects: Objects, secrets: Secrets) -> App {
        let cached = Duration::from_secs(10);
        let (deps_tx, deps_rx) = watch::channel((false, false));
        counter!("aqs_busy_rejections_total", "what" => KEY_LOOKUPS).increment(0);
        Arc::new(Self {
            pool: Pool::new(Duration::from_secs(cfg.execution.warm_secs), cfg.execution.max_workers),
            results: ResultReader::new(objects.clone(), secrets.clone(), cfg.results.cache_bytes),
            queue: Default::default(),
            queue_changed: Notify::new(),
            live: Default::default(),
            tasks: TaskTracker::new(),
            uploads: Gate::new("uploads", cfg.uploads.max_concurrent, cfg.uploads.max_concurrent_per_project),
            small_reads: Gate::new(
                "answers",
                cfg.results.max_concurrent_reads.div_ceil(4),
                cfg.results.max_concurrent_reads_per_project.div_ceil(4),
            ),
            reads: Gate::new(
                "result downloads",
                cfg.results.max_concurrent_reads,
                cfg.results.max_concurrent_reads_per_project,
            ),
            bodies: Gate::new("request bodies", BODIES, BODIES_PER_PROJECT),
            small_bodies: Gate::new("small request bodies", SMALL_BODIES, SMALL_BODIES_PER_PROJECT),
            reports: Gate::new("reports", REPORTS, 1),
            lists: Gate::new("lists", LISTS, LISTS_PER_PROJECT),
            deps_tx,
            deps_rx,
            revocations: AtomicU64::new(0),
            keys: moka::future::Cache::builder().max_capacity(10_000).time_to_live(cached).build(),
            limits: moka::future::Cache::builder().max_capacity(10_000).time_to_live(cached).build(),
            stored: moka::future::Cache::builder().max_capacity(10_000).time_to_live(cached).build(),
            prefixes: moka::future::Cache::builder()
                .max_capacity(10_000)
                .time_to_idle(Duration::from_secs(3600))
                .build(),
            known_keys: moka::sync::Cache::builder()
                .max_capacity(100_000)
                .time_to_idle(Duration::from_secs(24 * 3600))
                .build(),
            stranger_lookups: Semaphore::new(4),
            strangers: Rates::bounded(MAX_STRANGERS, Rate::new(10 * STRANGER_RATE, 10 * STRANGER_BURST)),
            rates: Rates::unbounded(),
            key_management: Rates::unbounded(),
            cfg,
            db,
            objects,
            secrets,
        })
    }

    /// `addr` is the client's address. Only keys that the database does not know count against it.
    pub async fn authenticate(&self, token: &str, addr: &str) -> Result<Principal, AqsError> {
        let bad = || AqsError::new(ErrorCode::Unauthenticated, "the API key is missing or not valid");
        let prefix = key_prefix(token).ok_or_else(bad)?;
        let row = match self.keys.get(prefix).await {
            Some(r) => r,
            None => {
                // Anyone can make up keys. They must not take the connections to the database
                // from keys that were good before.
                let _place = if self.known_keys.get(prefix).is_some() {
                    None
                } else {
                    let rate = Rate::new(STRANGER_RATE, STRANGER_BURST);
                    if !self.strangers.take(network_of(addr).as_str(), rate, Instant::now()) {
                        return Err(rate_limited("stranger", "too many requests with unknown API keys"));
                    }
                    let Ok(place) = timeout(GATE_WAIT, self.stranger_lookups.acquire()).await else {
                        counter!("aqs_busy_rejections_total", "what" => KEY_LOOKUPS).increment(1);
                        let message = "too many unknown API keys are being looked up, try again";
                        let wait = try_again_after(Duration::ZERO);
                        return Err(AqsError::new(ErrorCode::Unavailable, message).retry_after(wait));
                    };
                    Some(place.map_err(|_| AqsError::internal())?)
                };
                let before = self.revocations.load(Ordering::SeqCst);
                let Some(row) = self.db.find_secret(prefix).await? else {
                    self.known_keys.invalidate(prefix);
                    return Err(bad());
                };
                self.known_keys.insert(prefix.to_owned(), ());
                let row = Arc::new(row);
                if self.revocations.load(Ordering::SeqCst) == before {
                    self.keys.insert(prefix.to_owned(), row.clone()).await;
                }
                row
            }
        };
        let live = row.principal.expires_at.is_none_or(|t| t > time::OffsetDateTime::now_utc());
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
        let l = Arc::new(self.db.limits(project).await?.capped(&self.cfg.max_limits));
        self.limits.insert(project, l.clone()).await;
        Ok(l)
    }

    pub async fn project_prefix(&self, project: Uuid) -> Result<Arc<str>, AqsError> {
        if let Some(p) = self.prefixes.get(&project).await {
            return Ok(p);
        }
        let p: Arc<str> = self.db.project_prefix(project).await?.into();
        self.prefixes.insert(project, p.clone()).await;
        Ok(p)
    }

    pub async fn set_limits(&self, project: Uuid, l: &ProjectLimits) -> Result<(), AqsError> {
        l.validate(&self.cfg.max_limits)?;
        self.db.set_limits(project, l).await?;
        self.limits.invalidate(&project).await;
        let l = l.clone().capped(&self.cfg.max_limits);
        self.rates.change(&project, Rate::new(l.requests_per_second, l.request_burst), Instant::now());
        lock_unpoisoned(&self.queue).set_limits(project, &l);
        self.queue_changed.notify_one();
        Ok(())
    }

    /// Fails when the project has used up its compute time for this month.
    pub async fn check_compute(&self, project: Uuid) -> Result<(), AqsError> {
        let Some(limit) = self.limits(project).await?.max_compute_ms_per_month else { return Ok(()) };
        if self.db.compute_this_month(project).await? < limit {
            return Ok(());
        }
        Err(quota_exceeded(
            "compute",
            AqsError::new(
                ErrorCode::QuotaExceeded,
                format!(
                    "this project has used its {limit} ms of compute time for this month; the next one starts at {} UTC",
                    next_month(time::OffsetDateTime::now_utc()).date()
                ),
            ),
        ))
    }

    /// How large this upload may be. `None` without a limit. A file that it replaces makes room.
    pub async fn room_for_upload(&self, project: Uuid, dataset: Uuid, filename: &str) -> Result<Option<u64>, AqsError> {
        let Some(limit) = self.limits(project).await?.max_stored_bytes else { return Ok(None) };
        let old = self.db.pending_size(project, dataset, filename).await?.unwrap_or(0);
        let left = limit.saturating_sub(self.db.stored(project).await?.total() - old);
        if left > 0 { Ok(Some(left as u64)) } else { Err(self.storage_full(limit)) }
    }

    /// The same for results, up to 10 seconds old.
    pub async fn room_for_result(&self, project: Uuid) -> Result<Option<u64>, AqsError> {
        let Some(limit) = self.limits(project).await?.max_stored_bytes else { return Ok(None) };
        let room = self.stored(project).await?.room_for_result(self.cfg.results.inline_bytes, limit);
        room.map(Some).ok_or_else(|| self.storage_full(limit))
    }

    /// Counts a result until the next look, so that results that come quickly do not all fit
    /// into the same room. One that the last look has already seen counts twice until then.
    pub async fn count_result(&self, project: Uuid, bytes: i64) {
        if let Some(look) = self.stored.get(&project).await {
            look.results.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    /// What a project stores, up to 10 seconds old. Requests at the same time share one look.
    async fn stored(&self, project: Uuid) -> Result<Arc<Look>, AqsError> {
        let load = async { Ok(Arc::new(Look::new(self.db.stored(project).await?))) };
        self.stored.try_get_with(project, load).await.map_err(|e: Arc<AqsError>| (*e).clone())
    }

    /// Fails when the text of a query does not fit into what the project may store. Otherwise it
    /// counts from now on, so call it only for a query that has its place in the queue.
    pub async fn room_for_text(&self, project: Uuid, bytes: usize) -> Result<(), AqsError> {
        let Some(limit) = self.limits(project).await?.max_stored_bytes else { return Ok(()) };
        let look = self.stored(project).await?;
        if look.add_text(bytes, limit) { Ok(()) } else { Err(self.storage_full(limit)) }
    }

    pub fn storage_full(&self, limit: i64) -> AqsError {
        quota_exceeded("storage", aqs_store::quotas::storage_full(limit))
    }

    /// The request rate of a project, which its keys share. `manages_keys` is for requests that
    /// manage keys: they have some room of their own, so that an `admin` key can always revoke
    /// the keys that use up the limit.
    pub async fn check_rate(&self, project: Uuid, caller: &Principal, manages_keys: bool) -> Result<(), AqsError> {
        let l = self.limits(project).await?;
        let rate = Rate::new(l.requests_per_second, l.request_burst);
        let now = Instant::now();
        if self.rates.take_part(&project, &caller.key_id, rate, now) {
            return Ok(());
        }
        let own = Rate::new(KEY_MANAGEMENT_RATE, KEY_MANAGEMENT_BURST);
        if manages_keys && caller.role == Role::Admin && self.key_management.take(&caller.key_id, own, now) {
            return Ok(());
        }
        Err(rate_limited("project", "too many requests for this project"))
    }

    /// Organization keys have no project, and so no limits that could be changed. The highest
    /// rate that the operator allows holds for them too.
    pub fn check_org_rate(&self, org: Uuid, key: Uuid) -> Result<(), AqsError> {
        let l = ProjectLimits::default().capped(&self.cfg.max_limits);
        let rate = Rate::new(l.requests_per_second, l.request_burst);
        if self.rates.take_part(&org, &key, rate, Instant::now()) {
            return Ok(());
        }
        Err(rate_limited("organization", "too many requests for this organization"))
    }

    pub fn queue_gauge(&self) {
        gauge!("aqs_queue_depth").set(lock_unpoisoned(&self.queue).waiting() as f64);
    }

    /// Admits a job or answers 429. Returning a [`QueueReservation`] guarantees release on drop.
    pub fn admit(self: &App, project: Uuid, l: &ProjectLimits) -> Result<QueueReservation, AqsError> {
        let wait = {
            let mut queue = lock_unpoisoned(&self.queue);
            if queue.reserve(project, l) {
                drop(queue);
                return Ok(QueueReservation { app: self.clone(), project, active: true });
            }
            queue.wait_for_room(project, Instant::now())
        };
        counter!("aqs_queue_rejections_total").increment(1);
        Err(AqsError::new(ErrorCode::QueueFull, "the project's queue is full").retry_after(try_again_after(wait)))
    }

    pub fn enqueue(&self, project: Uuid, id: Uuid, deadline: Instant, job: Job) -> Live {
        let live = Live::default();
        lock_unpoisoned(&self.live).insert(id, live.clone());
        lock_unpoisoned(&self.queue).push(project, id, deadline, job);
        self.queue_changed.notify_one();
        self.queue_gauge();
        live
    }

    pub fn live(&self, id: Uuid) -> Option<Live> {
        lock_unpoisoned(&self.live).get(&id).cloned()
    }

    /// Whether PostgreSQL and object storage answer. Without a limit of its own, the storage
    /// client would keep trying for minutes and an outage would be reported that late.
    pub async fn dependencies_up(&self) -> (bool, bool) {
        let limit = Duration::from_secs(5);
        let (db, objects) = tokio::join!(timeout(limit, self.db.ping()), timeout(limit, self.objects.check()));
        (matches!(db, Ok(Ok(()))), matches!(objects, Ok(Ok(()))))
    }

    pub fn set_dependencies_up(&self, state: (bool, bool)) {
        self.deps_tx.send_replace(state);
    }

    pub fn cached_dependencies_up(&self) -> (bool, bool) {
        *self.deps_rx.borrow()
    }

    pub fn live_ids(&self) -> HashSet<Uuid> {
        lock_unpoisoned(&self.live).keys().copied().collect()
    }

    pub fn ended(&self, id: Uuid) {
        if let Some(l) = lock_unpoisoned(&self.live).remove(&id) {
            l.finished.cancel();
        }
    }

    pub async fn usage(&self, u: Usage) {
        if let Err(e) = retry(Duration::from_secs(10), || self.db.write_usage(u)).await {
            tracing::error!(error = %e, project = %u.project, subject = %u.subject, "usage event lost");
        }
    }
}

/// When the compute time of a project starts again.
pub fn next_month(now: time::OffsetDateTime) -> time::OffsetDateTime {
    let (year, month) = (now.year(), now.month());
    let year = if month == time::Month::December { year + 1 } else { year };
    let first = time::Date::from_calendar_date(year, month.next(), 1).expect("every month has a first day");
    first.midnight().assume_utc()
}

fn quota_exceeded(what: &'static str, e: AqsError) -> AqsError {
    counter!("aqs_quota_rejections_total", "what" => what).increment(1);
    e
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_ipv6_network_is_one_client() {
        let same = |a, b| network_of(a) == network_of(b);
        assert!(same("2001:db8:1:2::1", "2001:db8:1:2:ffff:ffff:ffff:ffff"));
        assert!(same("2001:db8:1:2::1", "[2001:0db8:0001:0002::7]:443"));
        assert!(!same("2001:db8:1:2::1", "2001:db8:1:3::1"));
        assert!(same("203.0.113.7", "::ffff:203.0.113.7") && same("203.0.113.7", "203.0.113.7:51000"));
        assert!(!same("203.0.113.7", "203.0.113.8") && !same("::ffff:203.0.113.7", "::ffff:203.0.113.8"));
        assert!(same("unknown", "unknown") && !same("unknown", "_hidden"));
    }

    #[test]
    fn short_sql_has_room_beyond_the_quota_and_only_text_fills_it() {
        const MB: i64 = 1 << 20;
        let look = |current, results, sql| Look::new(Stored { current, replaced: 0, uploads: 0, results, sql });
        let (short, long) = (SMALL_SQL, SMALL_SQL + 1);
        // All text fits while there is room.
        assert!(look(0, 0, 0).add_text(long, MB));
        assert!(!look(MB, 0, 0).add_text(long, MB) && look(MB, 0, 0).add_text(short, MB));
        // Results, or data from before the quota was lowered, do not use up the room of the text.
        assert!(look(0, 1000 * MB, 0).add_text(short, MB));
        assert!(look(1000 * MB, 0, 10 * MB).add_text(short, MB));
        // Text within the quota does not either.
        assert!(look(50 * MB, 0, 950 * MB).add_text(short, 1000 * MB));
        // 64 MB beyond the quota, also for text that was accepted since the last look.
        let l = look(MB, 0, 0);
        assert_eq!((0..2000).filter(|_| l.add_text(short, MB)).count(), 1024);
        assert_eq!(l.text(), 64 * MB);
        assert!(!look(0, 0, 65 * MB).add_text(1, MB));
    }

    #[test]
    fn small_results_have_room_beyond_the_quota_and_only_results_fill_it() {
        const MB: i64 = 1 << 20;
        let look = |current, results, sql| Look::new(Stored { current, replaced: 0, uploads: 0, results, sql });
        let room = |l: Look, limit: i64| l.room_for_result(MB as usize, limit);
        assert_eq!(room(look(0, 0, 0), 10 * MB), Some(10 << 20));
        assert_eq!(room(look(10 * MB, 0, 0), 10 * MB), Some(1 << 20));
        // Text, or data from before the quota was lowered, do not use up the room of the results.
        assert_eq!(room(look(0, 0, 1000 * MB), MB), Some(1 << 20));
        assert_eq!(room(look(1000 * MB, 10 * MB, 0), MB), Some(1 << 20));
        // Results within the quota do not either.
        assert_eq!(room(look(50 * MB, 950 * MB, 0), 1000 * MB), Some(1 << 20));
        // 256 MB beyond the quota, also for results that were saved since the last look.
        let l = look(MB, 0, 0);
        let saved = (0..1000).take_while(|_| {
            let fits = l.room_for_result(MB as usize, MB).is_some();
            l.results.fetch_add(MB, Ordering::Relaxed);
            fits
        });
        assert_eq!(saved.count(), 256);
        // That leaves the room of the text alone.
        assert!(l.add_text(SMALL_SQL, MB) && !l.add_text(SMALL_SQL + 1, MB));
    }
}
