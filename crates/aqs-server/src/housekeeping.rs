//! Start-up recovery and periodic clean-up.

use crate::{app::App, scheduler::enqueue_query};
use aqs_core::{AqsError, ErrorCode};
use aqs_store::StoreResult;
use metrics::{counter, gauge};
use std::{
    collections::{HashMap, hash_map::Entry},
    time::Duration,
};
use time::OffsetDateTime;

pub async fn recover(app: &App) -> anyhow::Result<()> {
    let versions = app.db.recover_versions().await?;
    let (failed, queued) = app.db.recover_queries().await?;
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
        app.queue.lock().unwrap().reserve(q.project_id, limits);
        enqueue_query(app, q.project_id, q.id, q.deadline);
        resumed += 1;
    }
    tracing::info!(resumed, failed, versions, "recovered from the previous run");
    Ok(())
}

pub async fn run(app: App) {
    let mut tick = tokio::time::interval(Duration::from_secs(app.cfg.retention.sweep_every_secs.max(1)));
    loop {
        tick.tick().await;
        let r = sweep(&app).await;
        gauge!("aqs_database_up").set(if r.as_ref().is_err_and(|e| e.is_unavailable()) { 0.0 } else { 1.0 });
        if let Err(e) = r {
            counter!("aqs_housekeeping_failures_total").increment(1);
            tracing::warn!(error = %e, "housekeeping failed, trying again later");
        }
    }
}

async fn sweep(app: &App) -> StoreResult<()> {
    let seconds = |s: u64| time::Duration::seconds(s as i64);
    let keep = &app.cfg.retention;
    app.db.ensure_partitions(3).await?;
    let known: Vec<_> = app.live_ids().into_iter().collect();
    let orphans = app.db.fail_orphans(&known).await?;
    if orphans > 0 {
        counter!("aqs_orphaned_queries_total").increment(orphans);
        tracing::error!(orphans, "unfinished queries without a task were failed");
    }
    app.db.expire_results().await?;
    app.db.purge_sql_text(seconds(keep.sql_text_secs)).await?;
    app.db.sweep(seconds(app.cfg.uploads.pending_ttl_secs), seconds(keep.dataset_grace_secs)).await?;
    for key in app.db.due_deletions().await? {
        app.objects.delete(&key).await?;
        app.db.deletion_done(&key).await?;
    }
    Ok(())
}
