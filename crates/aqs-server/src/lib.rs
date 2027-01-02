//! The trusted side: HTTP API, identity, catalog, scheduling and results. It never
//! parses or runs customer SQL.

pub mod api;
mod app;
pub mod config;
mod fair;
mod housekeeping;
mod ingest;
mod json;
mod only;
mod paced;
mod pool;
mod rates;
mod results;
mod scheduler;
pub mod secrets;
mod stream;

pub use config::ServerConfig;

use crate::{app::AppState, secrets::Secrets};
use anyhow::Context;
use aqs_store::{Db, Objects};
use metrics::counter;
use metrics_exporter_prometheus::{Matcher, PrometheusBuilder};
use std::{net::SocketAddr, time::Duration};
use tokio::{net::TcpListener, signal::unix};
use tokio_util::sync::CancellationToken;

const SECONDS: &[f64] = &[0.005, 0.02, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 300.0, 1800.0];
const BYTES: &[f64] = &[1e6, 1e7, 1e8, 2.5e8, 5e8, 1e9, 2e9, 4e9, 8e9, 1.6e10, 6.4e10];

/// Makes the counters behind alerts exist. Prometheus sees an increase only from the second
/// value on, so otherwise the first wave of an attack after a start would raise no alert.
/// Those of gates and of housekeeping steps start where they are used.
fn start_counters() {
    for name in [
        "aqs_auth_failures_total",
        "aqs_policy_refusals_total",
        "aqs_queue_rejections_total",
        "aqs_slow_bodies_total",
        "aqs_slow_downloads_total",
        "aqs_worker_kills_total",
    ] {
        counter!(name).increment(0);
    }
    for who in ["stranger", "project", "organization"] {
        counter!("aqs_rate_limited_total", "who" => who).increment(0);
    }
    for status in api::DENIED {
        counter!("aqs_denied_requests_total", "status" => status).increment(0);
    }
    for reason in ["out_of_memory", "killed", "exited", "guard_lost"] {
        counter!("aqs_worker_exits_total", "reason" => reason).increment(0);
    }
}

pub async fn run(cfg: ServerConfig) -> anyhow::Result<()> {
    let metrics = PrometheusBuilder::new()
        .set_buckets_for_metric(Matcher::Suffix("_seconds".into()), SECONDS)?
        .set_buckets_for_metric(Matcher::Suffix("_bytes".into()), BYTES)?
        .set_buckets_for_metric(Matcher::Full("aqs_files_per_query".into()), &[1.0, 5.0, 20.0, 100.0, 500.0, 2000.0])?
        .install_recorder()?;
    start_counters();
    let secrets = Secrets::new(&cfg.secrets.master_key)?;
    let objects = Objects::new(&cfg.storage)?;
    let db = Db::connect(&cfg.database.url, cfg.database.max_connections).await.context("PostgreSQL")?;
    db.check_role().await?;
    db.check_schema().await?;
    let lock_wait = Duration::from_secs(cfg.database.lock_wait_secs);
    let lock = only::acquire(&db, lock_wait).await?;
    db.ensure_partitions(3).await?;

    let app = AppState::new(cfg, db, objects, secrets);
    let api = TcpListener::bind(app.cfg.listen).await.context("API listener")?;
    let internal = TcpListener::bind(app.cfg.internal_listen).await.context("internal listener")?;

    // Before anything can be submitted: settle what the previous run left behind.
    housekeeping::recover(&app).await?;
    let stop = CancellationToken::new();
    // Running jobs still need replacement workers, metrics and probes after `stop`.
    let drained = CancellationToken::new();
    app.pool.listen(&app.cfg.worker_socket, drained.clone()).context("worker socket")?;
    let initial = app.dependencies_up().await;
    app.set_dependencies_up(initial);
    metrics::gauge!("aqs_database_up").set(f64::from(u8::from(initial.0)));
    metrics::gauge!("aqs_storage_up").set(f64::from(u8::from(initial.1)));
    tokio::spawn(housekeeping::watch_dependencies(app.clone(), stop.clone()));
    tokio::spawn(housekeeping::run(app.clone(), stop.clone()));
    tracing::info!(api = %api.local_addr()?, internal = %internal.local_addr()?, "server started");

    let signal = stop.clone();
    tokio::spawn(scheduler::dispatch_loop(app.clone(), stop.clone()));
    tokio::spawn(async move {
        let mut term = unix::signal(unix::SignalKind::terminate()).expect("signal handler");
        tokio::select! {
            _ = term.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
        signal.cancel();
    });
    let internal_router = api::internal_router(app.clone(), metrics.clone());
    let internal_stop = drained.clone();
    tokio::spawn(async move {
        if let Err(e) =
            axum::serve(internal, internal_router).with_graceful_shutdown(internal_stop.cancelled_owned()).await
        {
            tracing::error!(error = %e, "internal listener failed");
        }
    });
    let upkeep_stop = drained.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = upkeep_stop.cancelled() => return,
                () = tokio::time::sleep(Duration::from_secs(5)) => metrics.run_upkeep(),
            }
        }
    });
    let serve = axum::serve(api, api::router(app.clone()).into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(stop.clone().cancelled_owned());
    let grace = Duration::from_secs(app.cfg.shutdown_grace_secs);
    // Until the process ends, also while it finishes its work. When another server has taken
    // over, that one has already marked the running queries as failed, so stop at once.
    let db = app.db.clone();
    let only = tokio::spawn(async move { only::keep(&db, lock, lock_wait).await });
    tokio::select! {
        r = serve => r?,
        () = async { stop.cancelled().await; tokio::time::sleep(grace).await } => {}
        e = only => return Err(e?),
    }
    // Let running work finish; the next start marks the rest as retryable.
    app.tasks.close();
    let _ = tokio::time::timeout(grace, app.tasks.wait()).await;
    drained.cancel();
    tracing::info!("server stopped");
    Ok(())
}
