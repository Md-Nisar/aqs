//! Crashes and outages. Whatever happens, no query stays in a non-final state.

mod common;

use common::*;
use serde_json::json;
use std::time::{Duration, Instant};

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
    let ready = a.http.get(format!("{}/readyz", s.internal)).send().await.unwrap();
    assert_eq!(ready.status(), 503);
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
