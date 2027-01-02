//! Moves jobs from the queue to workers, and queries through their states.

use crate::{
    app::{App, Job, Live, lock_unpoisoned, retry},
    pool::{BindFiles, Binding, Lease, Slot},
    results::{ResultSink, columns},
    stream,
};
use aqs_core::{AqsError, ErrorCode, QueryState, columns_size};
use aqs_protocol::{DatasetView, Param, ToEngine};
use aqs_store::{
    datasets::BoundDataset,
    queries::{NewResult, QueryRow, UsedVersion},
    records::Usage,
};
use metrics::{counter, gauge, histogram};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use tokio::time::sleep_until;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// How long state changes are retried while PostgreSQL is away.
const SAVE_RETRY: Duration = Duration::from_secs(60);

/// Names and types of the columns of a result. They are in every answer about the query and stay
/// in the database, and a short query can make them as large as a message from a worker may be.
const MAX_COLUMNS: usize = 1 << 20;

/// What is encrypted in `queries.sql_encrypted`.
#[derive(Serialize, Deserialize)]
pub struct SavedRequest {
    pub sql: String,
    pub params: Vec<Param>,
}

pub fn instant_of(t: OffsetDateTime) -> Instant {
    let left = t - OffsetDateTime::now_utc();
    Instant::now() + Duration::try_from(left).unwrap_or(Duration::ZERO)
}

/// Puts a saved query in the queue. Capacity must have been admitted.
pub fn enqueue_query(app: &App, project: Uuid, id: Uuid, deadline: OffsetDateTime) -> Live {
    app.enqueue(project, id, instant_of(deadline), Job::Query(id))
}

/// Starts waiting jobs until `stop`. What is still queued then resumes at the next start.
pub async fn dispatch_loop(app: App, stop: CancellationToken) {
    while !stop.is_cancelled() {
        let expired = lock_unpoisoned(&app.queue).expired(Instant::now());
        for job in expired {
            let app = app.clone();
            app.clone().tasks.spawn(async move { expire(&app, job).await });
        }
        while let Some(mut slot) = app.pool.reserve() {
            let warm = app.pool.warm_projects();
            let Some((project, job)) = lock_unpoisoned(&app.queue).next(Instant::now(), &warm) else { break };
            slot.claim(project);
            app.queue_gauge();
            let task = app.clone();
            let id = job.id();
            app.tasks.spawn(async move {
                // Runs the job in its own task so that a panic cannot leak the slot.
                let inner = task.clone();
                let span = tracing::info_span!("job", job_id = %id, %project);
                let run = tokio::spawn(tracing::Instrument::instrument(
                    async move {
                        match job {
                            Job::Query(id) => run_query(&inner, project, id, slot).await,
                            Job::Ingest(job) => crate::ingest::run(&inner, job, slot).await,
                        }
                    },
                    span,
                ));
                if let Err(e) = run.await {
                    tracing::error!(error = %e, "a job task failed");
                }
                // After a panic too: the reconciler only repairs jobs that nobody works on.
                task.ended(id);
                lock_unpoisoned(&task.queue).finish(project, id, Instant::now());
                task.queue_changed.notify_one();
            });
        }
        let deadline = lock_unpoisoned(&app.queue).next_deadline();
        let tick = Instant::now() + Duration::from_millis(250);
        tokio::select! {
            () = stop.cancelled() => {}
            () = app.queue_changed.notified() => {}
            () = app.pool.wait_change() => {}
            () = sleep_until(deadline.map_or(tick, |d| d.min(tick)).into()) => {}
        }
    }
}

async fn expire(app: &App, job: Job) {
    match job {
        Job::Query(id) => {
            let error =
                AqsError::new(ErrorCode::QueryTimedOut, "the query reached its time limit while waiting in the queue");
            // The project is not at hand here, so look it up through the system scope.
            if let Err(e) = retry(SAVE_RETRY, || app.db.time_out_queued(id, &error)).await {
                tracing::error!(query = %id, error = %e, "cannot save a timeout");
            }
            observe_end(QueryState::TimedOut, Some(&error));
            app.ended(id);
        }
        Job::Ingest(job) => {
            crate::ingest::fail(app, &job, &AqsError::new(ErrorCode::QueryTimedOut, "no worker became free in time"))
                .await;
        }
    }
}

fn observe_end(state: QueryState, error: Option<&AqsError>) {
    let code = error.map_or("", |e| e.code.as_str());
    counter!("aqs_queries_total", "state" => state.as_str(), "code" => code).increment(1);
}

/// Applies a final state. Reports nothing if another path was faster.
async fn end(app: &App, q: &QueryRow, attempt: i32, error: &AqsError) {
    let state = match error.code {
        ErrorCode::QueryCancelled => QueryState::Cancelled,
        ErrorCode::QueryTimedOut => QueryState::TimedOut,
        _ => QueryState::Failed,
    };
    match retry(SAVE_RETRY, || app.db.move_query(q.project_id, q.id, attempt, state, Some(error))).await {
        Ok(true) => {
            observe_end(state, Some(error));
            tracing::info!(query = %q.id, project = %q.project_id, state = state.as_str(), code = error.code.as_str(), "query ended");
        }
        Ok(false) => {}
        Err(e) => tracing::error!(query = %q.id, error = %e, "cannot save a final state; the reconciler will"),
    }
    if error.code == ErrorCode::SqlNotAllowed {
        counter!("aqs_policy_refusals_total").increment(1);
        tracing::warn!(query = %q.id, project = %q.project_id, api_key = %q.api_key_id, reason = %error.message, "SQL refused by policy");
        if let Err(e) = app.db.audit_refusal(q.project_id, q.api_key_id, q.id, &error.message).await {
            tracing::error!(query = %q.id, error = %e, "audit entry could not be saved");
        }
    }
}

fn fingerprint(datasets: &[BoundDataset]) -> Vec<u8> {
    let mut h = Sha256::new();
    for d in datasets {
        h.update(d.dataset_id.as_bytes());
        h.update(d.version_id.as_bytes());
    }
    h.finalize().to_vec()
}

/// A worker bound to everything the submitting key may read, and nothing else.
async fn lease_for(
    app: &App,
    q: &QueryRow,
    slot: Slot,
    deadline: Instant,
) -> Result<(Lease, Vec<BoundDataset>), AqsError> {
    let datasets = app
        .db
        .readable_datasets(q.project_id, q.api_key_id)
        .await?
        .ok_or_else(|| AqsError::denied("the API key was revoked"))?;
    let files: usize = datasets.iter().map(|d| d.files.len()).sum();
    if files > app.cfg.execution.max_files_per_binding {
        return Err(AqsError::invalid(format!(
            "this key can read {files} files, more than the limit of {}; use a key with fewer grants or larger files",
            app.cfg.execution.max_files_per_binding
        )));
    }
    let ttl = Duration::from_secs(app.cfg.execution.url_ttl_secs);
    let expires = Instant::now() + ttl - Duration::from_secs(60);
    let binding = Binding { project: q.project_id, fingerprint: fingerprint(&datasets) };
    let lease = app
        .pool
        .acquire(slot, binding, deadline, expires, async || {
            let mut views = Vec::with_capacity(datasets.len());
            for d in &datasets {
                views.push(DatasetView { name: d.name.clone(), files: app.objects.presign(&d.files, ttl).await? });
            }
            Ok(BindFiles { datasets: views, extra_files: vec![] })
        })
        .await?;
    Ok((lease, datasets))
}

async fn run_query(app: &App, project: Uuid, id: Uuid, slot: Slot) {
    let Some(live) = app.live(id) else { return };
    let q = match retry(SAVE_RETRY, || app.db.query(project, id)).await {
        Ok(q) if q.state == "QUEUED" => q,
        Ok(_) => return,
        Err(e) => {
            tracing::error!(query = %id, error = %e, "cannot load a queued query");
            return;
        }
    };
    let deadline = instant_of(q.deadline);
    let text = match retry(SAVE_RETRY, || app.db.query_text(project, id)).await {
        Ok(t) => t,
        Err(e) => {
            tracing::error!(query = %id, error = %e, "cannot load the SQL of a queued query");
            return end(app, &q, q.attempt, &e.into()).await;
        }
    };
    let Some(request) = text
        .as_deref()
        .and_then(|d| app.secrets.decrypt(id, d))
        .and_then(|d| serde_json::from_slice::<SavedRequest>(&d).ok())
    else {
        tracing::error!(query = %id, "stored SQL cannot be decrypted; was the master key changed?");
        return end(app, &q, q.attempt, &AqsError::internal()).await;
    };

    let prefix = match app.project_prefix(project).await {
        Ok(p) => format!("{p}/q/{id}/"),
        Err(e) => return end(app, &q, q.attempt, &e).await,
    };

    // Queries that waited since before the quota was used up must not run either.
    if let Err(e) = app.check_compute(project).await {
        return end(app, &q, q.attempt, &e).await;
    }
    let room = match app.room_for_result(project).await {
        Ok(r) => r.filter(|r| *r < q.max_result_bytes as u64),
        Err(e) => return end(app, &q, q.attempt, &e).await,
    };

    let leased = tokio::select! {
        biased;
        // The cancel request has already saved the final state.
        () = live.cancel.cancelled() => return,
        () = sleep_until(deadline.into()) => {
            Err(AqsError::new(ErrorCode::QueryTimedOut, "the query reached its time limit before a worker was ready"))
        }
        r = lease_for(app, &q, slot, deadline) => r,
    };
    let (lease, datasets) = match leased {
        Ok(l) => l,
        Err(e) => return end(app, &q, q.attempt, &e).await,
    };

    let attempt = match retry(SAVE_RETRY, || app.db.start_query(project, id, lease.worker_id())).await {
        Ok(Some(a)) => a,
        Ok(None) => return lease.release(),
        Err(e) => {
            tracing::error!(query = %id, error = %e, "cannot mark a query as running");
            return lease.release();
        }
    };
    let waited = OffsetDateTime::now_utc() - q.created_at;
    histogram!("aqs_queue_seconds").record(waited.as_seconds_f64());
    gauge!("aqs_queries_running").increment(1);
    let started = Instant::now();

    let limits = stream::Limits {
        deadline,
        cancel: live.cancel.clone(),
        grace: app.cfg.cancel_grace(),
        max_bytes: room.unwrap_or(q.max_result_bytes as u64),
    };
    let job = ToEngine::Query { query_id: id, attempt, sql: request.sql, params: request.params };
    let outcome = async {
        let prefix = format!("{prefix}{attempt}/");
        let mut sink = ResultSink::new(app.objects.clone(), prefix.clone(), &app.cfg.results);
        let (lease, result) = stream::run(lease, &job, &limits, &mut sink).await;
        if let Some(l) = lease {
            // The worker is free while the result is being saved.
            l.release();
        }
        let result = match (result, room) {
            (Err(e), Some(room)) if e.code == ErrorCode::ResultTooLarge => Err(AqsError::new(
                ErrorCode::QuotaExceeded,
                format!("the project's storage is full or nearly full, so results are limited to {room} bytes"),
            )),
            (r, _) => r,
        };
        let saved = match result {
            Ok(out) => finish(app, &q, attempt, &datasets, out, sink).await,
            Err(e) => Err((e, sink.wrote_objects())),
        };
        saved.map_err(|(e, objects)| (e, objects.then_some(prefix)))
    };
    let outcome: Result<Usage, (AqsError, Option<String>)> = outcome.await;
    gauge!("aqs_queries_running").decrement(1);
    histogram!("aqs_query_seconds").record(started.elapsed().as_secs_f64());
    match outcome {
        Ok(usage) => app.usage(usage).await,
        Err((error, partial)) => {
            end(app, &q, attempt, &error).await;
            if let Some(prefix) = partial
                && let Err(e) = app.db.discard_attempt(id, attempt, &prefix, app.cfg.retention.write_grace()).await
            {
                tracing::warn!(error = %e, prefix, "partial result left for the bucket lifecycle rule");
            }
            app.usage(Usage {
                project,
                kind: "query",
                subject: id,
                compute_ms: started.elapsed().as_millis() as i64,
                bytes_scanned: 0,
                bytes_returned: 0,
            })
            .await;
        }
    }
}

/// `RUNNING` to `FINALIZING` to `SUCCEEDED`. The manifest is saved before the last step,
/// so a partial result is never visible.
async fn finish(
    app: &App,
    q: &QueryRow,
    attempt: i32,
    datasets: &[BoundDataset],
    out: stream::Output,
    sink: ResultSink,
) -> Result<Usage, (AqsError, bool)> {
    let (project, id) = (q.project_id, q.id);
    let wrote = sink.wrote_objects();
    let moved = retry(SAVE_RETRY, || app.db.move_query(project, id, attempt, QueryState::Finalizing, None))
        .await
        .map_err(|e| (e.into(), wrote))?;
    if !moved {
        // Only an accepted cancel can have come first.
        return Err((AqsError::new(ErrorCode::QueryCancelled, "cancelled by request"), wrote));
    }
    let Some(schema) = out.schema else {
        return Err((AqsError::new(ErrorCode::WorkerLost, "the worker sent no result"), wrote));
    };
    let columns = columns(&schema);
    let columns_bytes = columns_size(&columns);
    if columns_bytes > MAX_COLUMNS {
        let message = "the names and types of the columns are too large: together they may have at most 1 MB";
        return Err((AqsError::new(ErrorCode::ResultTooLarge, message), wrote));
    }
    let written = tokio::time::timeout(Duration::from_secs(120), sink.finish(id, &schema))
        .await
        .unwrap_or_else(|_| Err(AqsError::new(ErrorCode::StorageUnavailable, "the result could not be saved in time")))
        .map_err(|e| (e, true))?;
    let used: Vec<UsedVersion> = datasets
        .iter()
        .filter(|d| out.datasets.contains(&d.name))
        .map(|d| UsedVersion { dataset: d.name.clone(), version: d.version, version_id: d.version_id })
        .collect();
    let files: usize = datasets.iter().filter(|d| out.datasets.contains(&d.name)).map(|d| d.files.len()).sum();
    let result = NewResult {
        schema: columns,
        row_count: written.rows as i64,
        // The columns are stored too, and one row can have many.
        byte_count: (written.bytes + columns_bytes as u64) as i64,
        segment_count: written.segments as i32,
        body: written.body,
        expires_at: OffsetDateTime::now_utc() + Duration::from_secs(app.cfg.results.ttl_secs),
    };
    let done = retry(SAVE_RETRY, || app.db.complete_query(project, id, attempt, &result, &used))
        .await
        .map_err(|e| (e.into(), true))?;
    if !done {
        return Err((AqsError::internal(), true));
    }
    app.count_result(project, result.byte_count).await;
    observe_end(QueryState::Succeeded, None);
    let s = &out.stats;
    counter!("aqs_bytes_scanned_total").increment(s.bytes_scanned);
    counter!("aqs_spill_bytes_total").increment(s.spill_bytes);
    counter!("aqs_result_bytes_total").increment(written.bytes);
    histogram!("aqs_files_per_query").record(files as f64);
    histogram!("aqs_worker_peak_rss_bytes").record(s.peak_rss_bytes as f64);
    histogram!("aqs_worker_engine_memory_bytes").record(s.engine_memory_bytes as f64);
    tracing::info!(
        query = %id, %project, rows = written.rows, bytes_scanned = s.bytes_scanned, spill_bytes = s.spill_bytes,
        engine_ms = s.engine_micros / 1000, segments = written.segments, "query succeeded"
    );
    Ok(Usage {
        project,
        kind: "query",
        subject: id,
        compute_ms: (s.engine_micros / 1000) as i64,
        bytes_scanned: s.bytes_scanned as i64,
        bytes_returned: 0,
    })
}
