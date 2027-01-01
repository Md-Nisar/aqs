//! Reproductions for `docs/security/SECURITY_FINDINGS.md`. Each test states the behaviour that
//! is wanted, so it fails for as long as its finding is open. They are ignored until then:
//!
//!     cargo test -p aqs-cli --no-default-features --test security_findings -- \
//!         --ignored --nocapture --test-threads 1
mod common;

use common::{Api, Stack};
use reqwest::Method;
use serde_json::json;
use std::{collections::BTreeSet, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::sleep,
};

const MB: usize = 1 << 20;

/// Highest resident memory of the server in MB since the last `reset_peak`.
fn peak_mb(s: &Stack) -> usize {
    let pid = s.server.as_ref().unwrap().pid();
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let line = status.lines().find(|l| l.starts_with("VmHWM:")).unwrap();
    line.split_whitespace().nth(1).unwrap().parse::<usize>().unwrap() / 1024
}

fn reset_peak(s: &Stack) -> usize {
    let pid = s.server.as_ref().unwrap().pid();
    std::fs::write(format!("/proc/{pid}/clear_refs"), "5").unwrap();
    peak_mb(s)
}

/// Sends a request and reads only the status line, like a client on a very slow connection.
async fn slow_get(api: &Api, path: &str, accept: &str) -> (u16, TcpStream) {
    let addr = api.base.trim_start_matches("http://");
    let mut c = TcpStream::connect(addr).await.unwrap();
    let head =
        format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {}\r\nAccept: {accept}\r\n\r\n", api.key);
    c.write_all(head.as_bytes()).await.unwrap();
    let mut start = [0; 12];
    c.read_exact(&mut start).await.unwrap();
    (std::str::from_utf8(&start[9..]).unwrap().parse().unwrap(), c)
}

const ARROW: &str = "application/vnd.apache.arrow.stream";

#[tokio::test(flavor = "multi_thread")]
#[ignore = "open finding SEC-01"]
async fn sec_01_unknown_methods_do_not_become_metric_labels() {
    let s = Stack::start(0).await;
    let stranger = Api::new(&s.base, "no key");
    for i in 0..500 {
        let m = Method::from_bytes(format!("M{i}{}", "X".repeat(4000)).as_bytes()).unwrap();
        let r = stranger.send(m, "/v1/queries", None).await;
        assert!(r.status.is_client_error(), "{}", r.status);
    }
    let metrics = s.metrics().await;
    let methods: BTreeSet<&str> = metrics.split("method=\"").skip(1).map(|l| l.split('"').next().unwrap()).collect();
    println!("SEC-01: {} method labels, /metrics has {} KB", methods.len(), metrics.len() / 1024);
    assert!(methods.len() <= 10, "{} labels came from requests without a key", methods.len());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "open finding SEC-02"]
async fn sec_02_arrow_pages_and_their_readers_are_bounded_in_bytes() {
    let s = Stack::start(1).await;
    let a = s.project("a").await;
    let id = a.submit("SELECT repeat('x', 100000) AS s FROM range(2048)").await;
    let v = a.wait_final(&id).await;
    assert_eq!(v["state"], "SUCCEEDED", "{v}");
    let path = format!("/v1/queries/{id}/results");
    let idle = reset_peak(&s);
    let page = Api::finish(a.request(Method::GET, &path).header("accept", ARROW)).await;
    println!(
        "SEC-02: stored {} KB, one Arrow page is {} MB",
        v["result"]["byte_count"].as_u64().unwrap() / 1024,
        page.body.len() / MB
    );
    let mut open = vec![];
    for _ in 0..8 {
        let (status, c) = slow_get(&a, &path, ARROW).await;
        assert!(status == 200 || status == 429, "{status}");
        open.push(c);
    }
    println!("SEC-02: server used {idle} MB idle, {} MB with 8 slow readers of one project", peak_mb(&s));
    assert!(page.body.len() <= 32 * MB, "a page of {} MB", page.body.len() / MB);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "open finding SEC-03"]
async fn sec_03_one_row_cannot_exceed_the_page_size_as_json() {
    let s = Stack::start(1).await;
    let a = s.project("a").await;
    let idle = reset_peak(&s);
    // One value of 40 MB. In JSON each of its characters takes six.
    let r = a.post("/v1/queries", json!({ "sql": "SELECT repeat(chr(1), 40000000) AS s", "wait_ms": 30000 })).await;
    println!(
        "SEC-03: state {}, response {} MB, server {idle} MB idle, {} MB at its peak",
        r.json()["state"],
        r.body.len() / MB,
        peak_mb(&s)
    );
    assert!(r.body.len() <= 32 * MB, "a response of {} MB", r.body.len() / MB);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "open finding SEC-04"]
async fn sec_04_reads_of_inline_results_take_a_place_too() {
    let s = Stack::start(1).await;
    let a = s.project("a").await;
    let id = a.submit("SELECT repeat('x', 15000000) AS s").await;
    let v = a.wait_final(&id).await;
    assert_eq!(v["state"], "SUCCEEDED", "{v}");
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM query_results WHERE inline_data IS NOT NULL").await, [1]);
    let idle = reset_peak(&s);
    let path = format!("/v1/queries/{id}/results");
    let (mut open, mut accepted) = (vec![], 0);
    for _ in 0..60 {
        let (status, c) = slow_get(&a, &path, ARROW).await;
        accepted += usize::from(status == 200);
        open.push(c);
    }
    println!("SEC-04: {accepted} downloads at once in one project, server {idle} MB idle, {} MB now", peak_mb(&s));
    assert!(accepted <= 8, "{accepted} downloads at once, although a project may have 8");
}

/// Four projects keep every place for uploads with one byte per second each.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "open finding SEC-05"]
async fn sec_05_dripping_uploads_do_not_shut_out_other_projects() {
    let s = Stack::with(0, &[("AQS_UPLOADS__IDLE_TIMEOUT_SECS", "3")]).await;
    let addr = s.base.trim_start_matches("http://").to_owned();
    for p in 0..4 {
        let a = s.project(&format!("slow{p}")).await;
        a.post("/v1/datasets", json!({ "name": "d" })).await.ok(201);
        for f in 0..8 {
            let (addr, key) = (addr.clone(), a.key.clone());
            tokio::spawn(async move {
                let mut c = TcpStream::connect(&addr).await.unwrap();
                let head = format!(
                    "PUT /v1/datasets/d/files/f{f}.csv HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {key}\r\nContent-Length: 1000000\r\n\r\n"
                );
                c.write_all(head.as_bytes()).await.unwrap();
                while c.write_all(b"a").await.is_ok() {
                    sleep(Duration::from_secs(1)).await;
                }
            });
        }
    }
    sleep(Duration::from_secs(20)).await;
    let victim = s.project("victim").await;
    victim.post("/v1/datasets", json!({ "name": "d" })).await.ok(201);
    let r = victim.upload("d", "x.csv", b"a\n1\n".to_vec()).await;
    println!("SEC-05: after 20 s, more than 6 idle timeouts, the upload of another project: {}", r.status);
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "open finding SEC-06"]
async fn sec_06_wrong_keys_do_not_each_cost_a_database_transaction() {
    let s = Stack::start(0).await;
    let count = "SELECT xact_commit + xact_rollback FROM pg_stat_database WHERE datname = current_database()";
    sleep(Duration::from_secs(2)).await;
    let before = s.sql::<i64>(count).await[0];
    let mut refused = 0;
    for i in 0..1000 {
        let r = Api::new(&s.base, &format!("aqs_{i:012x}_{}", "A".repeat(43))).get("/v1/queries").await;
        refused += usize::from(r.status == 429);
    }
    sleep(Duration::from_secs(2)).await;
    let used = s.sql::<i64>(count).await[0] - before;
    println!("SEC-06: 1000 wrong keys: {used} transactions, {refused} answers were 429");
    assert!(used < 500, "{used} transactions");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "open finding SEC-07"]
async fn sec_07_limits_have_an_upper_bound() {
    let s = Stack::start(0).await;
    let a = s.project("a").await;
    let path = format!("/v1/projects/{}/limits", a.project);
    let mut l = s.org.get(&path).await.ok(200);
    l["max_result_bytes"] = json!(i64::MAX);
    l["requests_per_second"] = json!(i32::MAX);
    l["request_burst"] = json!(i32::MAX);
    let r = s.org.send(Method::PUT, &path, Some(l)).await;
    println!("SEC-07: limits without bounds: {}", r.status);
    assert_eq!(r.status, 400);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "open finding SEC-09"]
async fn sec_09_a_cursor_at_the_end_of_time_is_no_panic() {
    let s = Stack::start(0).await;
    let a = s.project("a").await;
    // A version 7 UUID of 9999-12-31T23:59:58Z: valid by itself, but not with 5 seconds added.
    let before = uuid::Uuid::from_u128((253_402_300_798_000_u128 << 80) | (7 << 76) | (2 << 62));
    let r = a.request(Method::GET, &format!("/v1/audit-logs?before={before}")).send().await;
    println!("SEC-09: {:?}", r.as_ref().map(reqwest::Response::status));
    assert!(r.is_ok_and(|r| r.status().as_u16() < 500), "the handler ended without an answer");
}
