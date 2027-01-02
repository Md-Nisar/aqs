//! Regression tests for `docs/security/SECURITY_FINDINGS.md`, named after the findings. Each
//! one failed before its fix. The measured memory is that of a debug build.
mod common;

use common::{Api, Stack};
use reqwest::Method;
use serde_json::json;
use std::{
    collections::BTreeSet,
    time::{Duration, Instant},
};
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
    assert!(page.body.len() <= 20 * MB, "a page of {} MB", page.body.len() / MB);
    let peak = peak_mb(&s);
    assert!(peak - idle < 400, "{idle} MB, then {peak} MB");
    drop(open);

    // Nothing is lost when batches are cut.
    let (mut rows, mut cursor) = (0, None::<String>);
    loop {
        let query = cursor.as_ref().map_or(path.clone(), |c| format!("{path}?cursor={c}"));
        let r = a.request(Method::GET, &query).header("accept", ARROW).send().await.unwrap();
        assert_eq!(r.status(), 200);
        cursor = r.headers().get("aqs-next-cursor").map(|c| c.to_str().unwrap().to_owned());
        let body = r.bytes().await.unwrap();
        let reader = arrow::ipc::reader::StreamReader::try_new(&body[..], None).unwrap();
        rows += reader.map(|b| b.unwrap().num_rows()).sum::<usize>();
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(rows, 2048);
}

/// What used to end with the kernel killing the server at the 2 GB of `compose.yaml`.
#[tokio::test(flavor = "multi_thread")]
async fn sec_02_slow_readers_in_every_place_fit_into_the_memory_of_the_server() {
    let s = Stack::start(2).await;
    let mut open = vec![];
    for p in 0..4 {
        let a = s.project(&format!("p{p}")).await;
        let id = a.submit("SELECT repeat(chr(65 + (range % 26)::INTEGER), 120000) AS s FROM range(2048)").await;
        assert_eq!(a.wait_final(&id).await["state"], "SUCCEEDED");
        let path = format!("/v1/queries/{id}/results");
        // Each reader takes a segment of its own, so that the cache does not help.
        let mut pages = vec![path.clone()];
        while pages.len() < 8 {
            let r = a.request(Method::GET, pages.last().unwrap()).header("accept", ARROW).send().await.unwrap();
            pages.push(format!("{path}?cursor={}", r.headers()["aqs-next-cursor"].to_str().unwrap()));
            r.bytes().await.unwrap();
        }
        for page in &pages {
            let (status, c) = slow_get(&a, page, ARROW).await;
            assert_eq!(status, 200);
            open.push(c);
        }
    }
    let peak = peak_mb(&s);
    println!("SEC-02: {} slow readers of different segments, server {peak} MB at its peak", open.len());
    assert!(peak < 1400, "{peak} MB");
}

#[tokio::test(flavor = "multi_thread")]
async fn sec_03_rows_are_bounded_as_json_and_as_arrow() {
    let s = Stack::start(1).await;
    let a = s.project("a").await;
    let idle = reset_peak(&s);
    // In JSON each of these characters takes six.
    let sql = "SELECT repeat(chr(1), 10000000) AS s";
    let v = a.post("/v1/queries", json!({ "sql": sql, "wait_ms": 30000 })).await;
    assert!(v.body.len() < MB, "a response of {} MB", v.body.len() / MB);
    let v = v.json();
    assert_eq!(v["state"], "SUCCEEDED", "{v}");
    let path = format!("/v1/queries/{}/results", v["id"].as_str().unwrap());
    a.get(&path).await.fails(400, "RESULT_TOO_LARGE");
    let page = Api::finish(a.request(Method::GET, &path).header("accept", ARROW)).await;
    assert_eq!(page.status, 200);
    assert!(page.body.len() > 10_000_000 && page.body.len() < 11_000_000, "{}", page.body.len());

    // No single row may be larger than one message.
    assert_eq!(a.error("SELECT repeat('x', 40000000) AS s").await, "RESULT_TOO_LARGE");
    assert_eq!(a.query("SELECT 1 AS x").await["state"], "SUCCEEDED");
    let peak = peak_mb(&s);
    println!("SEC-03: server {idle} MB idle, {peak} MB at its peak");
    assert!(peak - idle < 200, "{idle} MB, then {peak} MB");
}

#[tokio::test(flavor = "multi_thread")]
async fn sec_04_every_read_of_a_result_takes_a_place() {
    let s = Stack::start(1).await;
    let a = s.project("a").await;
    // Few bytes in the store, but many for each reader.
    let large = a.submit("SELECT repeat('x', 15000000) AS s").await;
    assert_eq!(a.wait_final(&large).await["state"], "SUCCEEDED");
    // Inline, but 5.4 MB for each reader: two places of 16 MB hold five of them.
    let small = a.submit("SELECT repeat(chr(1), 900000) AS s").await;
    assert_eq!(a.wait_final(&small).await["state"], "SUCCEEDED");
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM query_results WHERE inline_data IS NOT NULL").await, [1]);

    let idle = reset_peak(&s);
    let mut open = vec![];
    let mut counts = vec![];
    for (id, accept) in [(&large, ARROW), (&small, "application/json")] {
        let path = format!("/v1/queries/{id}/results");
        // No more than the server has connections to the database. Waiting for one can take too long
        // in a slow build, and the answer is then 503.
        let readers = (0..20).map(|_| slow_get(&a, &path, accept));
        let answers = futures_util::future::join_all(readers).await;
        assert!(answers.iter().all(|(status, _)| matches!(status, 200 | 429)));
        counts.push(answers.iter().filter(|(status, _)| *status == 200).count());
        open.extend(answers);
        if counts.len() == 1 {
            // Slow downloads of large results do not hold up ordinary queries.
            let v = a.post("/v1/queries", json!({ "sql": "SELECT 42 AS x", "wait_ms": 30000 })).await.ok(200);
            assert_eq!(v["page"]["rows"], json!([[42]]), "{v}");
        }
    }
    let peak = peak_mb(&s);
    println!("SEC-04: {counts:?} downloads at once in one project, server {idle} MB idle, {peak} MB at its peak");
    assert!(counts[0] <= 8 && counts[1] <= 6, "{counts:?} downloads at once");
    assert!(peak - idle < 400, "{idle} MB, then {peak} MB");
    // Places come back when the clients leave.
    drop(open);
    sleep(Duration::from_secs(2)).await;
    for id in [&large, &small] {
        let path = format!("/v1/queries/{id}/results");
        assert_eq!(Api::finish(a.request(Method::GET, &path).header("accept", ARROW)).await.status, 200);
    }
}

/// Places bound the answers. Requests that wait for one must not hold the result already.
#[tokio::test(flavor = "multi_thread")]
async fn sec_04_readers_that_wait_hold_no_data() {
    let s = Stack::start(1).await;
    let a = s.project("a").await;
    s.set_limits(&a, json!({ "requests_per_second": 1000, "request_burst": 5000 })).await;
    // Inline, and hardly smaller in the database than in memory.
    let id = a.submit("SELECT md5(range::VARCHAR) || md5((range + 1)::VARCHAR) AS s FROM range(12000)").await;
    assert_eq!(a.wait_final(&id).await["state"], "SUCCEEDED");
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM query_results WHERE inline_data IS NOT NULL").await, [1]);
    let path = format!("/v1/queries/{id}/results");
    // All rows, for a client that does not read them.
    let idle = reset_peak(&s);
    let readers = (0..600).map(|_| slow_get(&a, &path, ARROW));
    let answers = futures_util::future::join_all(readers).await;
    let count = |code| answers.iter().filter(|(status, _)| *status == code).count();
    let peak = peak_mb(&s);
    println!(
        "SEC-04: {} of 600 answered, {} refused, server {idle} MB idle, {peak} MB at its peak",
        count(200),
        count(429)
    );
    assert!(count(200) > 0);
    assert!(peak - idle < 250, "{idle} MB, then {peak} MB");
}

/// The same for answers that nobody reads: their places come back.
#[tokio::test(flavor = "multi_thread")]
async fn sec_05_downloads_that_are_not_read_lose_their_place() {
    // Much longer than the 5 seconds that a request waits for a place. What the system buffers
    // for a client counts as read and differs between machines, so it is hardly credited.
    let settings = [("AQS_RESULTS__READ_GRACE_SECS", "15"), ("AQS_RESULTS__MIN_BYTES_PER_SECOND", "4000000")];
    let s = Stack::with(1, &settings).await;
    let a = s.project("a").await;
    let id = a.submit("SELECT repeat('x', 15000000) AS s").await;
    assert_eq!(a.wait_final(&id).await["state"], "SUCCEEDED");
    let path = format!("/v1/queries/{id}/results");
    let mut open = vec![];
    for _ in 0..8 {
        let (status, c) = slow_get(&a, &path, ARROW).await;
        assert_eq!(status, 200);
        open.push(c);
    }
    let arrow = || Api::finish(a.request(Method::GET, &path).header("accept", ARROW));
    assert_eq!(arrow().await.status, 429);
    // A place also comes back when a client was sent everything, so wait for the server's count.
    let none = |m: &str| !m.lines().any(|l| l.starts_with("aqs_slow_downloads_total ") && !l.ends_with(" 0"));
    let freed = async {
        while none(&s.metrics().await) {
            sleep(Duration::from_millis(200)).await;
        }
        while arrow().await.status != 200 {}
    };
    tokio::time::timeout(Duration::from_secs(40), freed).await.expect("the places stay taken");
    // The clients that lost their place see that the answer is not complete. One that was sent
    // more may still have its place: it gets everything, and its connection stays open.
    let mut cut = 0;
    for c in &mut open {
        let mut rest = vec![];
        let mut answer = c.take(15_000_000);
        let read = tokio::time::timeout(Duration::from_secs(20), answer.read_to_end(&mut rest));
        let _ = read.await.expect("neither more data nor an end");
        cut += usize::from(rest.len() < 15_000_000);
    }
    assert!(cut > 0, "every client got the whole answer");
}

/// Four projects keep every place for uploads with one byte per second each.
#[tokio::test(flavor = "multi_thread")]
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
async fn sec_06_wrong_keys_do_not_each_cost_a_database_transaction() {
    let s = Stack::start(0).await;
    let known = s.project("a").await;
    known.get("/v1/queries").await.ok(200);
    let count = "SELECT xact_commit + xact_rollback FROM pg_stat_database WHERE datname = current_database()";
    sleep(Duration::from_secs(2)).await;
    let before = s.sql::<i64>(count).await[0];
    let mut refused = 0;
    let client = known.http.clone();
    let started = Instant::now();
    for block in 0..20 {
        let strangers = (0..50).map(async |i| {
            let key = format!("aqs_{:012x}_{}", block * 50 + i, "A".repeat(43));
            client.get(format!("{}/v1/queries", s.base)).bearer_auth(key).send().await.unwrap().status()
        });
        let answers = futures_util::future::join_all(strangers).await;
        assert!(answers.iter().all(|status| matches!(status.as_u16(), 401 | 429)));
        refused += answers.iter().filter(|status| **status == 429).count();
    }
    // A burst of 100, and 10 more each second.
    let allowed = 101 + 10 * started.elapsed().as_secs() as usize + 10;
    assert!(1000 - refused <= allowed, "{} lookups, {allowed} allowed", 1000 - refused);
    sleep(Duration::from_secs(2)).await;
    let used = s.sql::<i64>(count).await[0] - before;
    // The flood does not reach keys that were good before, and new keys work soon.
    assert_eq!(known.get("/v1/queries").await.status, 200);
    let (new, _) = known.new_key("admin").await;
    let works = async {
        while new.get("/v1/queries").await.status != 200 {
            sleep(Duration::from_millis(100)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), works).await.expect("a new key never works");
    println!("SEC-06: 1000 wrong keys: {used} transactions, {refused} answers were 429");
    assert!(used < 500, "{used} transactions");

    let answers = futures_util::future::join_all((0..300).map(|_| s.org.get("/v1/projects"))).await;
    assert!(answers.iter().any(|r| r.status == 429), "organization keys have no rate limit");
}

#[tokio::test(flavor = "multi_thread")]
async fn sec_07_limits_have_an_upper_bound() {
    let s = Stack::start(0).await;
    let a = s.project("a").await;
    let path = format!("/v1/projects/{}/limits", a.project);
    let l = s.org.get(&path).await.ok(200);
    for (name, value) in
        [("max_result_bytes", i64::MAX), ("requests_per_second", i32::MAX.into()), ("request_burst", i32::MAX.into())]
    {
        let mut l = l.clone();
        l[name] = json!(value);
        s.org.send(Method::PUT, &path, Some(l)).await.fails(400, "INVALID_REQUEST");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sec_07_the_operator_can_force_quotas_and_weights() {
    let settings = [("AQS_MAX_LIMITS__WEIGHT", "3"), ("AQS_MAX_LIMITS__MAX_COMPUTE_MS_PER_MONTH", "60000")];
    let s = Stack::with(0, &settings).await;
    let a = s.project("a").await;
    let path = format!("/v1/projects/{}/limits", a.project);
    // A new project has the quota, although nobody has set it.
    let l = s.org.get(&path).await.ok(200);
    assert_eq!(l["max_compute_ms_per_month"], 60_000, "{l}");
    assert_eq!(a.get("/v1/limits").await.ok(200)["max_compute_ms_per_month"], 60_000);
    for (name, value) in [("max_compute_ms_per_month", json!(null)), ("weight", json!(4))] {
        let mut l = l.clone();
        l[name] = value;
        s.org.send(Method::PUT, &path, Some(l)).await.fails(400, "INVALID_REQUEST");
    }
    s.org.send(Method::PUT, &path, Some(l)).await.ok(200);
}

#[tokio::test(flavor = "multi_thread")]
async fn sec_06_one_ipv6_network_has_one_limit_for_wrong_keys() {
    let s = Stack::with(0, &[("AQS_TRUST_FORWARDED_FOR", "true")]).await;
    let client = s.org.http.clone();
    let ask = async |from: String, key: usize| {
        let key = format!("aqs_{key:012x}_{}", "A".repeat(43));
        let r = client.get(format!("{}/v1/queries", s.base)).header("x-forwarded-for", from).bearer_auth(key);
        r.send().await.unwrap().status().as_u16()
    };
    let started = Instant::now();
    let answers = futures_util::future::join_all((0..400).map(|i| ask(format!("2001:db8:0:1::{i:x}"), i))).await;
    let looked_up = answers.iter().filter(|s| **s == 401).count();
    let allowed = 101 + 10 * started.elapsed().as_secs() as usize + 10;
    println!("SEC-06: 400 wrong keys from 400 addresses of one network: {looked_up} looked up, {allowed} allowed");
    assert!((100..=allowed).contains(&looked_up) && answers.iter().all(|s| matches!(s, 401 | 429)));
    assert_eq!(ask("2001:db8:0:2::1".into(), 1000).await, 401, "another network");
}

#[tokio::test(flavor = "multi_thread")]
async fn sec_06_unknown_keys_do_not_wait_without_limit() {
    let s = Stack::start(0).await;
    let client = s.org.http.clone();
    s.org.get("/v1/projects").await.ok(200);
    // While the table is locked, lookups do not end.
    let admin = s.execute("DO $$ BEGIN LOCK TABLE api_key_secrets; PERFORM pg_sleep(9); END $$");
    let strangers = async {
        sleep(Duration::from_secs(1)).await;
        futures_util::future::join_all((0..12).map(async |i| {
            let (key, started) = (format!("aqs_{i:012x}_{}", "A".repeat(43)), Instant::now());
            let r = client.get(format!("{}/v1/queries", s.base)).bearer_auth(key).send().await.unwrap();
            (r.status().as_u16(), r.headers().contains_key("retry-after"), started.elapsed())
        }))
        .await
    };
    let ((), answers) = tokio::join!(admin, strangers);
    println!("SEC-06: 12 unknown keys while lookups hang: {answers:?}");
    let refused: Vec<_> = answers.iter().filter(|a| a.0 == 503).collect();
    assert_eq!(refused.len(), 8, "all but those with the 4 places");
    assert!(refused.iter().all(|a| a.1 && (4..7).contains(&a.2.as_secs())));
}

#[tokio::test(flavor = "multi_thread")]
async fn sec_07_the_highest_request_rate_holds_for_organization_keys() {
    let settings = [("AQS_MAX_LIMITS__REQUESTS_PER_SECOND", "1"), ("AQS_MAX_LIMITS__REQUEST_BURST", "5")];
    let s = Stack::with(0, &settings).await;
    let t = Instant::now();
    let answers = futures_util::future::join_all((0..60).map(|_| s.org.get("/v1/projects"))).await;
    let most = 5 + t.elapsed().as_secs() as usize + 1;
    let ok = answers.iter().filter(|r| r.status == 200).count();
    println!("SEC-07: {ok} of 60 requests of an organization key, at most {most} allowed");
    // One key leaves one of the five to others.
    assert!((4..=most).contains(&ok), "{ok} requests, at most {most} allowed");
    assert!(answers.iter().all(|r| matches!(r.status.as_u16(), 200 | 429)));
}

#[tokio::test(flavor = "multi_thread")]
async fn sec_09_a_cursor_at_the_end_of_time_is_no_panic() {
    let s = Stack::start(0).await;
    let a = s.project("a").await;
    // A version 7 UUID of 9999-12-31T23:59:58Z: valid by itself, but not with 5 seconds added.
    let before = uuid::Uuid::from_u128((253_402_300_798_000_u128 << 80) | (7 << 76) | (2 << 62));
    let r = a.request(Method::GET, &format!("/v1/audit-logs?before={before}")).send().await;
    println!("SEC-09: {:?}", r.as_ref().map(reqwest::Response::status));
    assert!(r.is_ok_and(|r| r.status().as_u16() < 500), "the handler ended without an answer");
}
