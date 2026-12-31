//! Start-up recovery and periodic clean-up.

use crate::{app::App, scheduler::enqueue_query};
use aqs_core::{AqsError, ErrorCode};
use aqs_store::{StoreResult, housekeeping::BATCH};
use futures_util::StreamExt;
use metrics::{counter, gauge};
use std::{
    collections::{HashMap, hash_map::Entry},
    time::{Duration, Instant},
};
use time::OffsetDateTime;
use uuid::Uuid;

pub async fn recover(app: &App) -> anyhow::Result<()> {
    let versions = app.db.recover_versions(&[], time::Duration::ZERO).await?;
    let (failed, queued) = app.db.recover_queries(app.cfg.retention.write_grace()).await?;
    let mut limits = HashMap::new();
    let mut resumed = 0;
    for q in queued {
        if q.deadline <= OffsetDateTime::now_utc() {
            let e =
                AqsError::new(ErrorCode::QueryTimedOut, "the query reached its time limit while waiting in the queue");
            app.db.time_out_queued(q.id, &e).await?;
            continue;
        }
        let limits = match limits.entry(q.project_id) {
            Entry::Occupied(e) => e.into_mut(),
            Entry::Vacant(e) => {
                // These were admitted before the restart, so the queue limit does not apply.
                let mut l = (*app.limits(q.project_id).await?).clone();
                l.max_queued = i32::MAX / 2;
                e.insert(l)
            }
        };
        crate::app::lock_unpoisoned(&app.queue).reserve(q.project_id, limits);
        enqueue_query(app, q.project_id, q.id, q.deadline);
        resumed += 1;
    }
    tracing::info!(resumed, failed, versions, "recovered from the previous run");
    Ok(())
}

/// Apart from the clean-up, which can take minutes while a dependency is down.
pub async fn watch_dependencies(app: App, stop: tokio_util::sync::CancellationToken) {
    let mut tick = tokio::time::interval(Duration::from_secs(app.cfg.retention.sweep_every_secs.clamp(1, 10)));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            _ = tick.tick() => {}
        }
        let state = app.dependencies_up().await;
        app.set_dependencies_up(state);
        gauge!("aqs_database_up").set(f64::from(u8::from(state.0)));
        gauge!("aqs_storage_up").set(f64::from(u8::from(state.1)));
    }
}

pub async fn run(app: App, stop: tokio_util::sync::CancellationToken) {
    let mut tick = tokio::time::interval(Duration::from_secs(app.cfg.retention.sweep_every_secs.max(1)));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            _ = tick.tick() => {}
        }
        sweep(&app).await;
    }
}

/// Repeats a step while it finds full batches, so that clean-up keeps pace with any load,
/// but not for so long that the other steps have to wait.
async fn drain<F: Future<Output = StoreResult<u64>>>(mut step: impl FnMut() -> F) -> StoreResult<()> {
    let until = Instant::now() + Duration::from_secs(20);
    while step().await? >= BATCH as u64 && Instant::now() < until {}
    Ok(())
}

/// Runs every step, whatever happens to the others.
async fn sweep(app: &App) {
    let seconds = |s: u64| time::Duration::seconds(s as i64);
    let keep = &app.cfg.retention;
    let known: Vec<_> = app.live_ids().into_iter().collect();
    let done = |step: &'static str, r: StoreResult<()>| {
        if let Err(e) = r {
            counter!("aqs_housekeeping_failures_total", "step" => step).increment(1);
            tracing::warn!(step, error = %e, "housekeeping failed, trying again later");
        }
    };
    done("partitions", app.db.ensure_partitions(3).await.map(drop));
    done("queries", fail_orphans(app, &known).await);
    done("versions", app.db.recover_versions(&known, seconds(15)).await.map(drop));
    done("results", drain(|| app.db.expire_results()).await);
    done("sql_text", drain(|| app.db.purge_sql_text(seconds(keep.sql_text_secs))).await);
    done("uploads", app.db.sweep(seconds(app.cfg.uploads.pending_ttl_secs), seconds(keep.dataset_grace_secs)).await);
    done("replaced_versions", drain(|| app.db.purge_versions(keep.replaced_versions())).await);
    done("objects", drain(|| delete_objects(app)).await);
    let backlog = app.db.retention_backlog().await.map(|n| gauge!("aqs_retention_backlog").set(n as f64));
    done("backlog", backlog);
}

async fn fail_orphans(app: &App, known: &[Uuid]) -> StoreResult<()> {
    let orphans = app.db.fail_orphans(known, app.cfg.retention.write_grace()).await?;
    if orphans > 0 {
        counter!("aqs_orphaned_queries_total").increment(orphans);
        tracing::error!(orphans, "unfinished queries without a task were failed");
    }
    Ok(())
}

async fn delete_objects(app: &App) -> StoreResult<u64> {
    let due = app.db.due_deletions().await?;
    let results: Vec<StoreResult<()>> = futures_util::stream::iter(due)
        .map(|key| async move {
            match app.objects.delete(&key).await {
                Ok(()) => app.db.deletion_done(&key).await,
                Err(e) => {
                    let _ = app.db.deletion_failed(&key).await;
                    Err(e)
                }
            }
        })
        .buffer_unordered(8)
        .collect()
        .await;
    let mut ok = 0u64;
    for r in results {
        match r {
            Ok(()) => ok += 1,
            Err(e) => {
                counter!("aqs_housekeeping_failures_total", "step" => "objects").increment(1);
                tracing::warn!(error = %e, "object deletion failed, continuing batch");
            }
        }
    }
    Ok(ok)
}
