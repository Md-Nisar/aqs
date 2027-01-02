//! Crashes and outages. Whatever happens, no query stays in a non-final state.

mod common;

use common::*;
use serde_json::{Value, json};
use std::{
    process::Command,
    time::{Duration, Instant},
};

const OPEN: &str = "SELECT count(*) FROM queries WHERE state IN ('QUEUED', 'RUNNING', 'FINALIZING')";

#[tokio::test(flavor = "multi_thread")]
async fn server_crash_fails_running_and_resumes_queued() {
    let mut s = Stack::start(2).await;
    let a = s.project("a").await;
    s.set_limits(&a, json!({ "max_running": 1 })).await;
    let running = a.submit(SLOW).await;
    a.wait_state(&running, "RUNNING").await;
    let queued = a.submit("SELECT 5::INTEGER").await;
    let short = a.post("/v1/queries", json!({ "sql": "SELECT 1", "timeout_ms": 300 })).await.ok(202);

    s.server.take().unwrap().crash();
    tokio::time::sleep(Duration::from_millis(400)).await;
    s.start_server();
    s.wait_ready().await;

    let v = a.wait_final(&running).await;
    assert_eq!((&v["state"], &v["error"]["code"]), (&json!("FAILED"), &json!("SERVER_RESTARTED")), "{v}");
    assert_eq!(v["error"]["retryable"], true);
    assert_eq!(a.wait_final(&queued).await["state"], "SUCCEEDED");
    assert_eq!(a.get(&format!("/v1/queries/{queued}/results")).await.ok(200)["rows"], json!([[5]]));
    assert_eq!(a.wait_final(short["id"].as_str().unwrap()).await["state"], "TIMED_OUT");
}

/// Definition of done: killing the server at any point leaves nothing stuck.
#[tokio::test(flavor = "multi_thread")]
async fn repeated_server_crashes_leave_nothing_open() {
    let mut s = Stack::with(3, &[("AQS_RESULTS__INLINE_BYTES", "1000")]).await;
    let a = s.project("a").await;
    s.set_limits(&a, json!({ "max_running": 3 })).await;
    a.dataset("t", "a.parquet", parquet("a", 0, 1000)).await;
    let mut accepted = vec![];
    for round in 0..8u64 {
        for i in 0..6 {
            let sql =
                if i % 2 == 0 { "SELECT * FROM t" } else { "SELECT range, md5(range::VARCHAR) FROM range(60000)" };
            let r = a.request(reqwest::Method::POST, "/v1/queries").json(&json!({ "sql": sql })).send().await.unwrap();
            assert_eq!(r.status(), 202);
            accepted.push(r.json::<serde_json::Value>().await.unwrap()["id"].as_str().unwrap().to_owned());
        }
        a.upload("t", "b.parquet", parquet("a", 0, 1000)).await.ok(201);
        let commit = a.post("/v1/datasets/t/versions", json!({})).await;
        assert!([202, 409].contains(&commit.status.as_u16()), "{commit:?}");
        tokio::time::sleep(Duration::from_millis(round * 37)).await;
        s.server.take().unwrap().crash();
        s.start_server();
        s.wait_ready().await;
    }
    for id in &accepted {
        let v = a.wait_final(id).await;
        assert!(v["state"] == "SUCCEEDED" || v["error"]["code"] == "SERVER_RESTARTED", "{v}");
        if v["state"] == "SUCCEEDED" {
            a.get(&format!("/v1/queries/{id}/results")).await.ok(200);
        }
    }
    assert_eq!(s.sql::<i64>(OPEN).await, [0]);
    assert_eq!(a.rows("SELECT count(*)::INTEGER FROM t").await, json!([[1000]]));
    // Half-written results are cleaned up.
    let until = Instant::now() + Duration::from_secs(10);
    while s.sql::<i64>("SELECT count(*) FROM object_deletions WHERE delete_after < now()").await != [0] {
        assert!(Instant::now() < until);
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let pending = s.sql::<i64>("SELECT count(*) FROM dataset_versions WHERE state = 'PENDING'").await;
    assert_eq!(pending, [0]);
    s.assert_no_stray_objects(&a).await;
}

async fn wait(what: &str, done: impl AsyncFn() -> bool) {
    let until = Instant::now() + Duration::from_secs(15);
    while !done().await {
        assert!(Instant::now() < until, "{what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The store finishes a write of the crashed server after the next one has cleaned up.
#[tokio::test(flavor = "multi_thread")]
async fn a_write_that_outlives_its_server_is_cleaned_up() {
    let store = env("AQS_TEST_S3", "http://127.0.0.1:19000");
    let slow = SlowWrites::to(store.trim_start_matches("http://").to_owned()).await;
    let endpoint = format!("http://{}", slow.addr);
    let settings = [("AQS_RESULTS__INLINE_BYTES", "1000"), ("AQS_STORAGE__ENDPOINT", endpoint.as_str())];
    let mut s = Stack::with(1, &settings).await;
    let a = s.project("a").await;
    let id = a.submit("SELECT range, md5(range::VARCHAR) FROM range(60000)").await;
    wait("write started", async || slow.held.load(std::sync::atomic::Ordering::SeqCst) > 0).await;
    s.server.take().unwrap().crash();
    s.start_server();
    s.wait_ready().await;
    assert_eq!(a.wait_final(&id).await["error"]["code"], "SERVER_RESTARTED");
    tokio::time::sleep(Duration::from_millis(1200)).await; // at least one clean-up run
    slow.release();
    wait("write finished", async || !s.objects(&a).await.is_empty()).await;
    s.assert_no_stray_objects(&a).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lost_worker_fails_only_its_query() {
    let mut s = Stack::start(2).await;
    let (a, b) = (s.project("a").await, s.project("b").await);
    let first = a.submit(SLOW).await;
    a.wait_state(&first, "RUNNING").await;
    let survivor = b.submit(SLOW).await;
    b.wait_state(&survivor, "RUNNING").await;
    // The busy guard is unknown from here, so kill both engines' guards one at a time and
    // look at the effect of the first.
    s.workers.remove(0).crash();
    let until = Instant::now() + Duration::from_secs(10);
    let (va, vb) = loop {
        let va = a.get(&format!("/v1/queries/{first}")).await.ok(200);
        let vb = b.get(&format!("/v1/queries/{survivor}")).await.ok(200);
        if is_final(&va) || is_final(&vb) {
            break (va, vb);
        }
        assert!(Instant::now() < until);
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let (lost, alive) = if is_final(&va) { (&va, &vb) } else { (&vb, &va) };
    assert_eq!((&lost["state"], &lost["error"]["code"]), (&json!("FAILED"), &json!("WORKER_LOST")), "{lost}");
    assert_eq!(alive["state"], "RUNNING", "{alive}");
    for (p, id) in [(&a, &first), (&b, &survivor)] {
        p.post(&format!("/v1/queries/{id}/cancel"), json!({})).await;
        p.wait_final(id).await;
    }
    assert_eq!(a.rows("SELECT 1::INTEGER").await, json!([[1]]));
}

#[tokio::test(flavor = "multi_thread")]
async fn database_outage() {
    let s = Stack::start(1).await;
    let a = s.project("a").await;
    a.rows("SELECT 1").await;
    let id = a.submit("SELECT count(*)::INTEGER FROM range(400000000) t WHERE range % 7 = 1").await;
    a.wait_state(&id, "RUNNING").await;
    s.db_link.cut();
    let r = a.post("/v1/queries", json!({ "sql": "SELECT 1" })).await;
    assert!(r.headers.contains_key("retry-after"));
    r.fails(503, "SERVICE_UNAVAILABLE");
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        let ready = a.http.get(format!("{}/readyz", s.internal)).send().await.unwrap();
        if ready.status() == 503 {
            break;
        }
        assert!(Instant::now() < until, "readyz stayed {}", ready.status());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    tokio::time::sleep(Duration::from_secs(5)).await;
    s.db_link.restore();
    s.wait_ready().await;
    // The running query survives a short outage.
    let v = a.wait_final(&id).await;
    assert_eq!(v["state"], "SUCCEEDED", "{v}");
    assert_eq!(a.rows("SELECT 1::INTEGER").await, json!([[1]]));
    assert_eq!(s.sql::<i64>(OPEN).await, [0]);
}

#[tokio::test(flavor = "multi_thread")]
async fn storage_outage() {
    let s = Stack::start(1).await;
    let a = s.project("a").await;
    a.dataset("t", "a.parquet", parquet("a", 0, 10)).await;
    let b = s.project("b").await; // recycles the only worker, so the next bind is cold
    b.rows("SELECT 1").await;
    s.s3_link.cut();
    let t = Instant::now();
    let v = a.post("/v1/queries", json!({ "sql": "SELECT count(*) FROM t", "wait_ms": 30000 })).await.ok(200);
    assert_eq!((&v["state"], &v["error"]["code"]), (&json!("FAILED"), &json!("STORAGE_UNAVAILABLE")), "{v}");
    assert_eq!(v["error"]["retryable"], true);
    assert!(t.elapsed() < Duration::from_secs(25), "{:?}", t.elapsed());
    // Queries that need no storage still work.
    assert_eq!(b.rows("SELECT 1::INTEGER").await, json!([[1]]));
    a.upload("t", "b.parquet", parquet("a", 0, 10)).await.fails(503, "STORAGE_UNAVAILABLE");
    s.s3_link.restore();
    assert_eq!(a.rows("SELECT count(*)::INTEGER FROM t").await, json!([[10]]));
}

/// The store fails while CSV types are read: not the customer's fault, and retryable.
#[tokio::test(flavor = "multi_thread")]
async fn storage_outage_during_a_commit() {
    let s = Stack::start(1).await;
    let a = s.project("a").await;
    a.post("/v1/datasets", json!({ "name": "t" })).await.ok(201);
    a.upload("t", "a.csv", b"a\n1\n".to_vec()).await.ok(201);
    s.s3_link.cut();
    let v = a.post("/v1/datasets/t/versions", json!({ "wait_ms": 30000 })).await.ok(200);
    assert_eq!((&v["state"], &v["error_code"]), (&json!("FAILED"), &json!("STORAGE_UNAVAILABLE")), "{v}");
    let metrics = async |line: &str| {
        let until = Instant::now() + Duration::from_secs(15);
        while !s.metrics().await.lines().any(|l| l == line) {
            assert!(Instant::now() < until, "{line}");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    };
    // Also while the clean-up is busy with deletions that the store does not answer.
    let t = Instant::now();
    metrics("aqs_storage_up 0").await;
    metrics("aqs_database_up 1").await;
    let ready = a.http.get(format!("{}/readyz", s.internal)).send().await.unwrap();
    assert_eq!(ready.status(), 503);
    let ready: Value = ready.json().await.unwrap();
    assert_eq!((&ready["storage"], &ready["database"]), (&json!(false), &json!(true)), "{ready}");
    assert!(t.elapsed() < Duration::from_secs(14), "{:?}", t.elapsed());
    s.s3_link.restore();
    metrics("aqs_storage_up 1").await;
    a.commit("t", "replace").await;
    s.assert_no_stray_objects(&a).await;
}

/// A store that takes connections and never answers is reported as down, and soon.
#[tokio::test(flavor = "multi_thread")]
async fn a_silent_store_is_reported_quickly() {
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", silent.local_addr().unwrap());
    let s = Stack::with(0, &[("AQS_STORAGE__ENDPOINT", &endpoint)]).await;
    let t = Instant::now();
    let ready = s.org.http.get(format!("{}/readyz", s.internal)).send().await.unwrap();
    assert_eq!(ready.status(), 503);
    let ready: Value = ready.json().await.unwrap();
    assert_eq!((&ready["storage"], &ready["database"]), (&json!(false), &json!(true)), "{ready}");
    assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
    let metrics = s.metrics().await;
    assert!(metrics.lines().any(|l| l == "aqs_storage_up 0"), "{metrics}");
}

/// SIGTERM lets running work finish and leaves waiting work for the next start.
#[tokio::test(flavor = "multi_thread")]
async fn graceful_restart_loses_nothing() {
    let mut s = Stack::start(2).await;
    let a = s.project("a").await;
    s.set_limits(&a, json!({ "max_running": 1 })).await;
    let mut ids = vec![];
    for _ in 0..4 {
        ids.push(a.submit("SELECT count(*)::INTEGER FROM range(400000000) WHERE range % 7 = 1").await);
    }
    a.wait_state(&ids[0], "RUNNING").await;
    let server = s.server.take().unwrap();
    tokio::task::spawn_blocking(|| server.stop()).await.unwrap();
    let left = s.sql::<i64>("SELECT count(*) FROM queries WHERE state = 'QUEUED'").await;
    assert_eq!(left, [3], "nothing new starts during a shutdown");
    s.start_server();
    s.wait_ready().await;
    for id in ids {
        assert_eq!(a.wait_final(&id).await["state"], "SUCCEEDED");
    }
}

/// A job that recycled a worker right before SIGTERM still gets the replacement.
#[tokio::test(flavor = "multi_thread")]
async fn shutdown_waits_for_a_replacement_worker() {
    let mut s = Stack::start(1).await;
    let (a, b) = (s.project("a").await, s.project("b").await);
    a.rows("SELECT 1").await;
    let guard = s.workers[0].pid().to_string();
    let signal = |name: &str| assert!(Command::new("kill").args([name, &guard]).status().unwrap().success());
    // A stopped guard cannot replace the worker until the shutdown has begun.
    signal("-STOP");
    b.submit("SELECT 1::INTEGER").await;
    let until = Instant::now() + Duration::from_secs(10);
    while !s.metrics().await.lines().any(|l| l == "aqs_queue_depth 0") {
        assert!(Instant::now() < until, "not dispatched");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let server = s.server.take().unwrap();
    let started = Instant::now();
    let stopped = tokio::task::spawn_blocking(|| server.stop());
    tokio::time::sleep(Duration::from_millis(500)).await;
    let ready = a.http.get(format!("{}/metrics", s.internal)).send().await.unwrap();
    assert_eq!(ready.status(), 200, "metrics stay up while jobs finish");
    signal("-CONT");
    stopped.await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(10), "{:?}", started.elapsed());
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM queries WHERE state <> 'SUCCEEDED'").await, [0]);
}

/// A version without a task would block its dataset for ever.
#[tokio::test(flavor = "multi_thread")]
async fn abandoned_versions_are_failed() {
    let s = Stack::start(1).await;
    let a = s.project("a").await;
    a.dataset("t", "a.parquet", parquet("a", 0, 10)).await;
    s.sql::<i32>(
        "INSERT INTO dataset_versions (id, project_id, dataset_id, version, state, mode, created_by, created_at)
         SELECT gen_random_uuid(), project_id, dataset_id, 2, 'PENDING', 'append', created_by, now() - interval '1 minute'
         FROM dataset_versions RETURNING version",
    )
    .await;
    let until = Instant::now() + Duration::from_secs(10);
    while a.get("/v1/datasets/t/versions/2").await.ok(200)["state"] != "FAILED" {
        assert!(Instant::now() < until);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    a.upload("t", "b.parquet", parquet("a", 0, 10)).await.ok(201);
    assert_eq!(a.commit("t", "append").await["version"], 3);
}

/// One clean-up run handles any backlog. The only run here is the one at start-up.
#[tokio::test(flavor = "multi_thread")]
async fn retention_keeps_pace() {
    let mut s = Stack::with(1, &[("AQS_RETENTION__SWEEP_EVERY_SECS", "3600")]).await;
    let a = s.project("a").await;
    let id = a.query("SELECT 1").await["id"].as_str().unwrap().to_owned();
    s.server.take().unwrap().crash();
    s.sql::<i32>("INSERT INTO object_deletions SELECT 'none/' || i, now() FROM generate_series(1, 1200) i RETURNING 1")
        .await;
    s.sql::<i32>(&format!(
        "WITH q AS (INSERT INTO queries (id, created_at, project_id, api_key_id, state, sql_fingerprint, timeout_ms,
                      max_result_bytes, deadline)
           SELECT gen_random_uuid(), created_at, project_id, api_key_id, state, '', 1, 1, now()
           FROM queries, generate_series(1, 1200) WHERE id = '{id}' RETURNING *)
         INSERT INTO query_results (query_id, query_created_at, project_id, schema, row_count, byte_count,
           segment_count, inline_data, expires_at)
         SELECT id, created_at, project_id, '[]', 0, 0, 0, '', now() - interval '1 hour' FROM q RETURNING 1"
    ))
    .await;
    s.start_server();
    let until = Instant::now() + Duration::from_secs(30);
    let left = "SELECT (SELECT count(*) FROM object_deletions)
                     + (SELECT count(*) FROM query_results WHERE purged_at IS NULL AND expires_at < now())";
    while s.sql::<i64>(left).await != [0] {
        assert!(Instant::now() < until, "{:?}", s.sql::<i64>(left).await);
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Sessions of servers that hold the lock on this database.
const LOCKS: &str = "SELECT pid FROM pg_locks WHERE locktype = 'advisory' AND granted
    AND database = (SELECT oid FROM pg_database WHERE datname = current_database())";

#[tokio::test(flavor = "multi_thread")]
async fn a_second_server_on_the_same_database_does_not_start() {
    let s = Stack::with(1, &[("AQS_DATABASE__LOCK_WAIT_SECS", "2")]).await;
    let a = s.project("a").await;
    let id = a.submit(SLOW).await;
    a.wait_state(&id, "RUNNING").await;

    let second = tokio::task::spawn_blocking({
        let mut c = s.second_server();
        move || c.output().unwrap()
    });
    let second = tokio::time::timeout(Duration::from_secs(20), second).await.expect("it runs").unwrap();
    let said = String::from_utf8_lossy(&second.stderr).into_owned();
    assert!(!second.status.success() && said.contains("another AQS server uses this database"), "{said}");
    // The running query did not notice.
    let v = a.get(&format!("/v1/queries/{id}")).await.ok(200);
    assert_ne!(v["state"], "FAILED", "{v}");
    a.post(&format!("/v1/queries/{id}/cancel"), json!({})).await;
    assert_eq!(a.wait_final(&id).await["state"], "CANCELLED");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_keeps_others_out_after_its_connection_was_lost_or_stops() {
    let mut s = Stack::with(1, &[("AQS_DATABASE__LOCK_WAIT_SECS", "2")]).await;
    let a = s.project("a").await;
    let first = s.sql::<i32>(LOCKS).await;
    assert_eq!(first.len(), 1);
    s.execute(&format!("SELECT pg_terminate_backend({})", first[0])).await;
    let until = Instant::now() + Duration::from_secs(15);
    while s.sql::<i32>(LOCKS).await.first().is_none_or(|pid| *pid == first[0]) {
        assert!(Instant::now() < until, "the lock was not taken again");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(a.rows("SELECT 1").await, json!([[1]]));

    // Another one is faster: this one must stop, and say that it failed.
    let other = "DO $$ BEGIN PERFORM pg_terminate_backend(pid) FROM pg_locks WHERE locktype = 'advisory'
        AND database = (SELECT oid FROM pg_database WHERE datname = current_database());
        PERFORM pg_advisory_xact_lock(x'6171732d73657276'::bigint); PERFORM pg_sleep(20); END $$";
    let stopped = async {
        let until = Instant::now() + Duration::from_secs(18);
        loop {
            if let Some(code) = s.server.as_mut().unwrap().ended() {
                return code;
            }
            assert!(Instant::now() < until, "it still runs");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    let (admin, other) = (s.admin_db.clone(), other.to_owned());
    let holder = tokio::spawn(async move {
        use sqlx::{Connection, Executor};
        let mut c = sqlx::PgConnection::connect(&admin).await.unwrap();
        let _ = c.execute(sqlx::AssertSqlSafe(other)).await;
    });
    assert_eq!(stopped.await, 1);
    holder.abort();
}
