mod common;

use arrow::ipc::reader::StreamReader;
use common::*;
use reqwest::Method;
use serde_json::{Value, json};
use std::time::{Duration, Instant};

#[tokio::test(flavor = "multi_thread")]
async fn results_errors_and_types() {
    let s = Stack::start(2).await;
    let a = s.project("a").await;
    a.dataset("sales", "p.parquet", parquet("a", 0, 1000)).await;

    let v = a.query("SELECT count(*) AS n, min(label) AS first FROM sales").await;
    assert_eq!(Api::rows_of(&v), json!([["1000", "a0"]]));
    assert_eq!(v["page"]["columns"][0]["name"], "n");
    assert_eq!(v["page"]["columns"][0]["type"], "BIGINT");
    assert_eq!(v["datasets"][0]["dataset"], "sales", "{v}");
    assert_eq!(v["datasets"][0]["version"], 1);
    assert_eq!(v["result"]["row_count"], 1);

    // Values that JSON numbers would damage are strings.
    let types = a
        .rows(
            "SELECT 9007199254740993::BIGINT, 170141183460469231731687303715884105727::HUGEINT, 1.10::DECIMAL(10,2), \
             1::INTEGER, 0.5::DOUBLE, DATE '2026-01-02', TIMESTAMP '2026-01-02 03:04:05.123456', true, NULL, \
             [1,2]::INTEGER[], {'x': 1::INTEGER}, 'é\"', gen_random_uuid() IS NOT NULL, INTERVAL 1 DAY IS NOT NULL",
        )
        .await;
    assert_eq!(types[0][0], "9007199254740993");
    assert_eq!(types[0][1], "170141183460469231731687303715884105727");
    assert_eq!(types[0][2], "1.10");
    assert_eq!(types[0][3], 1);
    assert_eq!(types[0][4], 0.5);
    assert_eq!(types[0][5], "2026-01-02");
    assert_eq!(types[0][6], "2026-01-02T03:04:05.123456");
    assert_eq!((&types[0][7], &types[0][8]), (&json!(true), &Value::Null));
    assert_eq!((&types[0][9], &types[0][10]), (&json!([1, 2]), &json!({"x": 1})));
    assert_eq!(types[0][11], "é\"");

    let body =
        json!({ "sql": "SELECT ?::INTEGER + 1, ?, ?::DATE", "params": [41, "it's", "2026-02-03"], "wait_ms": 20000 });
    let v = a.post("/v1/queries", body).await.ok(200);
    assert_eq!(Api::rows_of(&v), json!([[42, "it's", "2026-02-03"]]));

    assert_eq!(a.error("SELEC 1").await, "SQL_ERROR");
    assert_eq!(a.error("SELECT nope FROM sales").await, "SQL_ERROR");
    assert_eq!(a.error("SELECT * FROM unknown_table").await, "SQL_NOT_ALLOWED");
    assert_eq!(a.error("SELECT 1; SELECT 2").await, "SQL_NOT_ALLOWED");
    assert_eq!(a.error("SELECT CAST('x' AS INTEGER)").await, "SQL_ERROR");

    a.post("/v1/queries", json!({ "sql": "" })).await.fails(400, "INVALID_REQUEST");
    a.post("/v1/queries", json!({ "sql": "SELECT 1", "timeout_ms": 0 })).await.fails(400, "INVALID_REQUEST");
    a.post("/v1/queries", json!({ "sql": "SELECT 1", "project_id": a.project })).await.fails(400, "INVALID_REQUEST");
    a.post("/v1/queries", json!({ "sql": "SELECT ?", "params": [[1]] })).await.fails(400, "INVALID_REQUEST");
    Api::new(&s.base, "aqs_000000000000_x").get("/v1/queries").await.fails(401, "UNAUTHENTICATED");
    a.get("/v1/nope").await.fails(404, "NOT_FOUND");
    a.delete("/v1/queries").await.fails(405, "INVALID_REQUEST");
    let raw_405 = a.request(Method::DELETE, "/v1/queries").send().await.unwrap();
    assert_eq!(raw_405.status(), 405);
    assert!(
        raw_405.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").contains("application/json")
    );
    Api::finish(
        a.request(Method::POST, "/v1/queries").header("idempotency-key", "bad key").json(&json!({ "sql": "SELECT 1" })),
    )
    .await
    .fails(400, "INVALID_REQUEST");

    // Stored text is only shown to its author and to admins, never listed.
    let id = v["id"].as_str().unwrap();
    assert!(a.get(&format!("/v1/queries/{id}")).await.ok(200)["sql"].as_str().unwrap().contains("?::DATE"));
    let list = a.get("/v1/queries?limit=3").await.ok(200);
    assert_eq!(list["queries"].as_array().unwrap().len(), 3);
    assert!(list["queries"][0].get("sql").is_none());
    let next = list["next"].as_str().unwrap();
    let older = a.get(&format!("/v1/queries?limit=200&before={next}")).await.ok(200);
    assert!(older["queries"].as_array().unwrap().len() >= 5 && older["next"].is_null());
    let failed = a.get("/v1/queries?state=FAILED").await.ok(200);
    assert!(failed["queries"].as_array().unwrap().iter().all(|q| q["state"] == "FAILED"));

    a.delete(&format!("/v1/queries/{id}")).await.ok(204);
    a.get(&format!("/v1/queries/{id}")).await.fails(404, "NOT_FOUND");

    // Usage and audit saw it all; metrics carry no customer identifiers.
    let days = a.get("/v1/usage").await.ok(200);
    assert!(!days["days"].as_array().unwrap().is_empty(), "{days}");
    let day = days["days"][0]["day"].as_str().expect("a date, as the contract says");
    assert!(day.len() == 10 && day.starts_with("20") && day.as_bytes()[4] == b'-', "{day}");
    let audit = a.get("/v1/audit-logs?limit=500").await.ok(200);
    let actions: Vec<_> = audit["entries"].as_array().unwrap().iter().map(|e| e["action"].as_str().unwrap()).collect();
    for want in ["dataset.create", "dataset.upload", "dataset.commit", "query.submit", "query.delete"] {
        assert!(actions.contains(&want), "{want} is missing in {actions:?}");
    }
    let m = s.metrics().await;
    assert!(m.contains("aqs_queries_total") && !m.contains(&a.project), "{m}");
    a.get("/metrics").await.fails(404, "NOT_FOUND");
}

#[tokio::test(flavor = "multi_thread")]
async fn large_results_page_exactly_once() {
    let s = Stack::with(1, &[("AQS_RESULTS__SEGMENT_BYTES", "4000000")]).await;
    let a = s.project("a").await;
    let v = a.query("SELECT range AS id, md5(range::VARCHAR) AS h FROM range(700000)").await;
    assert_eq!(v["result"]["row_count"], 700_000, "{v}");
    assert!(v["result"]["byte_count"].as_i64().unwrap() > 12 << 20, "not segmented: {v}");
    let id = v["id"].as_str().unwrap();
    let path = format!("/v1/queries/{id}/results");

    // Arrow: the whole result.
    let (mut cursor, mut next_id, mut pages) = (None::<String>, 0i64, 0);
    loop {
        let q = cursor.as_ref().map(|c| format!("?cursor={c}")).unwrap_or_default();
        let r = Api::finish(
            a.request(Method::GET, &format!("{path}{q}")).header("accept", "application/vnd.apache.arrow.stream"),
        )
        .await;
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        for b in StreamReader::try_new(r.body.as_slice(), None).unwrap() {
            let b = b.unwrap();
            for id in arrow::array::cast::as_primitive_array::<arrow::datatypes::Int64Type>(b.column(0)).values() {
                assert_eq!(*id, next_id);
                next_id += 1;
            }
        }
        pages += 1;
        cursor = r.headers.get("aqs-next-cursor").map(|c| c.to_str().unwrap().to_owned());
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(next_id, 700_000);
    assert!(pages >= 7);

    // JSON: small pages, then one larger than the byte limit of a page.
    let p1 = a.get(&format!("{path}?limit=3")).await.ok(200);
    assert_eq!(p1["rows"][2][0], "2");
    let c = p1["next_cursor"].as_str().unwrap();
    let p2 = a.get(&format!("{path}?limit=100000&cursor={c}")).await.ok(200);
    assert_eq!(p2["rows"][0][0], "3");
    let n = p2["row_count"].as_i64().unwrap();
    let p3 = a.get(&format!("{path}?limit=1&cursor={}", p2["next_cursor"].as_str().unwrap())).await.ok(200);
    assert_eq!(p3["rows"][0][0], (3 + n).to_string());

    // Cursors are signed and belong to one query.
    a.get(&format!("{path}?cursor=AAAA{}", &c[4..])).await.fails(400, "INVALID_REQUEST");
    let other = a.query("SELECT 1").await["id"].as_str().unwrap().to_owned();
    a.get(&format!("/v1/queries/{other}/results?cursor={c}")).await.fails(400, "INVALID_REQUEST");

    // An empty result still has its columns.
    let v = a.query("SELECT 1 AS x WHERE false").await;
    assert_eq!((Api::rows_of(&v), &v["page"]["columns"][0]["name"]), (json!([]), &json!("x")));

    s.set_limits(&a, json!({ "max_result_bytes": 1 << 20 })).await;
    assert_eq!(a.error("SELECT md5(range::VARCHAR) FROM range(700000)").await, "RESULT_TOO_LARGE");
}

#[tokio::test(flavor = "multi_thread")]
async fn cancel_and_timeout() {
    let s = Stack::start(2).await;
    let a = s.project("a").await;
    s.set_limits(&a, json!({ "max_running": 1 })).await;

    let running = a.submit(SLOW).await;
    a.wait_state(&running, "RUNNING").await;
    let queued = a.submit("SELECT 1").await;
    let v = a.post(&format!("/v1/queries/{queued}/cancel"), json!({})).await.ok(200);
    assert_eq!((&v["outcome"], &v["state"]), (&json!("cancelled"), &json!("CANCELLED")));
    a.get(&format!("/v1/queries/{running}/results")).await.fails(409, "RESULT_NOT_READY");
    a.delete(&format!("/v1/queries/{running}")).await.fails(409, "CONFLICT");

    let t = Instant::now();
    let v = a.post(&format!("/v1/queries/{running}/cancel"), json!({})).await.ok(202);
    assert_eq!(v["outcome"], "stopping");
    let v = a.wait_final(&running).await;
    assert_eq!((&v["state"], &v["error"]["code"]), (&json!("CANCELLED"), &json!("QUERY_CANCELLED")));
    assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
    let v = a.post(&format!("/v1/queries/{running}/cancel"), json!({})).await.ok(200);
    assert_eq!((&v["outcome"], &v["state"]), (&json!("too_late"), &json!("CANCELLED")));
    a.get(&format!("/v1/queries/{running}/results")).await.fails(409, "CONFLICT");

    let t = Instant::now();
    let v = a.post("/v1/queries", json!({ "sql": SLOW, "timeout_ms": 700, "wait_ms": 20000 })).await.ok(200);
    assert_eq!((&v["state"], &v["error"]["code"]), (&json!("TIMED_OUT"), &json!("QUERY_TIMED_OUT")));
    assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());

    // Time in the queue counts too.
    let running = a.submit(SLOW).await;
    a.wait_state(&running, "RUNNING").await;
    let v = a.post("/v1/queries", json!({ "sql": "SELECT 1", "timeout_ms": 500, "wait_ms": 20000 })).await.ok(200);
    assert_eq!((&v["state"], &v["started_at"]), (&json!("TIMED_OUT"), &Value::Null));
    a.post(&format!("/v1/queries/{running}/cancel"), json!({})).await.ok(202);
    a.wait_final(&running).await;
    // The worker is still fine.
    assert_eq!(a.rows("SELECT 1::INTEGER").await, json!([[1]]));
}

/// Definition of done: a query that never looks at interrupts ends within 5 seconds.
#[tokio::test(flavor = "multi_thread")]
async fn a_query_that_ignores_interrupts_is_killed() {
    let s = Stack::start(1).await;
    let a = s.project("a").await;
    // One scalar call that works on a single huge string.
    let stuck = "SELECT length(regexp_replace(repeat('ab', 150000000), '(a|b)', 'xy', 'g')) \
                 + length(regexp_replace(repeat('ba', 150000000), '(a|b)', 'xy', 'g'))";
    for cancel in [true, false] {
        let body = if cancel { json!({ "sql": stuck }) } else { json!({ "sql": stuck, "timeout_ms": 1000 }) };
        let id = a.post("/v1/queries", body).await.ok(202)["id"].as_str().unwrap().to_owned();
        a.wait_state(&id, "RUNNING").await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        if cancel {
            a.post(&format!("/v1/queries/{id}/cancel"), json!({})).await.ok(202);
        }
        let t = Instant::now();
        let v = a.wait_final(&id).await;
        assert_eq!(v["state"], if cancel { "CANCELLED" } else { "TIMED_OUT" }, "{v}");
        assert!(t.elapsed() < Duration::from_secs(5), "took {:?}", t.elapsed());
    }
    assert!(s.metrics().await.contains("aqs_worker_exits_total{reason=\"killed\"}"), "{}", s.metrics().await);
    assert_eq!(a.rows("SELECT 1::INTEGER").await, json!([[1]]));
}

#[tokio::test(flavor = "multi_thread")]
async fn idempotency() {
    let s = Stack::start(1).await;
    let a = s.project("a").await;
    let send = |api: Api, key: &'static str, sql: &'static str| async move {
        Api::finish(
            api.request(Method::POST, "/v1/queries")
                .header("idempotency-key", key)
                .json(&json!({ "sql": sql, "wait_ms": 20000 })),
        )
        .await
    };
    let mut ids = vec![];
    for r in futures(8, |_| send(a.clone(), "k1", "SELECT random() AS r")).await {
        let v = r.ok(200);
        ids.push((v["id"].clone(), v["page"]["rows"].clone()));
    }
    assert!(ids.iter().all(|i| *i == ids[0]), "{ids:?}");
    send(a.clone(), "k1", "SELECT 2").await.fails(422, "IDEMPOTENCY_KEY_REUSED");
    let v = send(a.clone(), "k2", "SELECT random() AS r").await.ok(200);
    assert_ne!(v["id"], ids[0].0);
    let n: Vec<i64> = s.sql("SELECT count(*) FROM queries").await;
    assert_eq!(n, [2]);
    // Keys are unique per project, but a replay never crosses API keys or projects.
    let (w, _) = a.new_key("writer").await;
    send(w, "k1", "SELECT random() AS r").await.fails(422, "IDEMPOTENCY_KEY_REUSED");
    let b = s.project("b").await;
    assert_ne!(send(b, "k1", "SELECT random() AS r").await.ok(200)["id"], ids[0].0);
}

async fn futures<T: Send + 'static, F: Future<Output = T> + Send + 'static>(
    n: usize,
    f: impl Fn(usize) -> F,
) -> Vec<T> {
    let tasks: Vec<_> = (0..n).map(|i| tokio::spawn(f(i))).collect();
    let mut out = vec![];
    for t in tasks {
        out.push(t.await.unwrap());
    }
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn queue_limit_rate_limit_and_noisy_neighbour() {
    let s = Stack::start(2).await;
    let (noisy, quiet) = (s.project("noisy").await, s.project("quiet").await);
    s.set_limits(&noisy, json!({ "max_running": 1, "max_queued": 3 })).await;

    let first = noisy.submit(SLOW).await;
    noisy.wait_state(&first, "RUNNING").await;
    let mut all = vec![first];
    for _ in 0..3 {
        all.push(noisy.submit(SLOW).await);
    }
    let r = noisy.post("/v1/queries", json!({ "sql": "SELECT 1" })).await;
    assert!(r.headers.contains_key("retry-after"));
    assert_eq!(r.fails(429, "QUEUE_FULL")["error"]["retryable"], true);
    // The longer the running query takes, the longer the wait for a place.
    tokio::time::sleep(Duration::from_secs(4)).await;
    let r = noisy.post("/v1/queries", json!({ "sql": "SELECT 1" })).await;
    let wait: u64 = r.headers["retry-after"].to_str().unwrap().parse().unwrap();
    assert!((4..=20).contains(&wait), "{wait}");

    // A full queue next door does not matter.
    for _ in 0..5 {
        let t = Instant::now();
        assert_eq!(quiet.rows("SELECT 1::INTEGER").await, json!([[1]]));
        assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
    }
    for id in &all {
        noisy.post(&format!("/v1/queries/{id}/cancel"), json!({})).await;
    }
    for id in &all {
        assert_eq!(noisy.wait_final(id).await["state"], "CANCELLED");
    }

    s.set_limits(&quiet, json!({ "requests_per_second": 1, "request_burst": 5 })).await;
    let mut limited = 0;
    for _ in 0..12 {
        let r = quiet.get("/v1/limits").await;
        if r.status == 429 {
            assert!(r.headers.contains_key("retry-after"));
            r.fails(429, "RATE_LIMITED");
            limited += 1;
        }
    }
    assert!((5..=8).contains(&limited), "{limited}");
    noisy.get("/v1/limits").await.ok(200);
}

#[tokio::test(flavor = "multi_thread")]
async fn results_expire() {
    let s = Stack::with(1, &[("AQS_RESULTS__TTL_SECS", "2"), ("AQS_RESULTS__INLINE_BYTES", "1000")]).await;
    let a = s.project("a").await;
    let v = a.query("SELECT range, md5(range::VARCHAR) FROM range(5000)").await;
    let path = format!("/v1/queries/{}/results", v["id"].as_str().unwrap());
    a.get(&path).await.ok(200);
    let keys: Vec<String> = s.sql("SELECT manifest_key FROM query_results").await;
    assert!(keys[0].contains("/q/"), "{keys:?}");
    tokio::time::sleep(Duration::from_secs(4)).await;
    a.get(&path).await.fails(410, "RESULT_EXPIRED");
    let v = a.get(path.trim_end_matches("/results")).await.ok(200);
    assert_eq!((&v["state"], &v["result"]["expired"]), (&json!("SUCCEEDED"), &json!(true)));
    let left: Vec<i64> = s.sql("SELECT count(*) FROM object_deletions").await;
    assert_eq!(left, [0], "objects are deleted");
}

#[tokio::test(flavor = "multi_thread")]
async fn full_queues_replays_and_changed_limits() {
    let s = Stack::start(3).await;
    let a = s.project("a").await;
    s.set_limits(&a, json!({ "max_running": 1, "max_queued": 1 })).await;
    let keyed = async |key: &str| {
        let r = a.request(Method::POST, "/v1/queries").header("Idempotency-Key", key).json(&json!({ "sql": SLOW }));
        Api::finish(r).await
    };
    let first = keyed("k1").await.ok(202)["id"].clone();
    let second = keyed("k2").await.ok(202)["id"].clone();
    keyed("k3").await.fails(429, "QUEUE_FULL");
    assert_eq!(keyed("k1").await.ok(202)["id"], first, "a replay needs no place in the queue");
    a.wait_state(first.as_str().unwrap(), "RUNNING").await;
    assert_eq!(a.get(&format!("/v1/queries/{}", second.as_str().unwrap())).await.ok(200)["state"], "QUEUED");
    // Raising the limit starts work that already waits.
    s.set_limits(&a, json!({ "max_running": 2 })).await;
    a.wait_state(second.as_str().unwrap(), "RUNNING").await;

    let huge = r#"{"sql": "SELECT ?", "params": [99999999999999999999]}"#;
    let r = a.request(Method::POST, "/v1/queries").header("content-type", "application/json").body(huge);
    Api::finish(r).await.fails(400, "INVALID_REQUEST");
}

/// Changes and their audit entries belong together, also when the client leaves at once.
#[tokio::test(flavor = "multi_thread")]
async fn disconnecting_does_not_avoid_the_audit_log() {
    use tokio::io::AsyncWriteExt;
    let s = Stack::start(1).await;
    let a = s.project("a").await;
    let host = a.base.trim_start_matches("http://");
    // On a busy machine, all of the first clients can be gone before their request is looked at.
    let mut keys = 0;
    for i in (0..40).chain((40..400).step_by(10)) {
        if i >= 40 && keys > 0 {
            break;
        }
        let mut c = tokio::net::TcpStream::connect(host).await.unwrap();
        let body = r#"{"name":"gone","role":"reader"}"#;
        let request = format!(
            "POST /v1/keys HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            a.key,
            body.len()
        );
        c.write_all(request.as_bytes()).await.unwrap();
        tokio::time::sleep(Duration::from_micros(i * 250)).await;
        if i >= 39 {
            drop(c);
            keys = s.sql::<i64>("SELECT count(*) FROM api_keys WHERE name = 'gone'").await[0];
        }
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let keys = s.sql::<i64>("SELECT count(*) FROM api_keys WHERE name = 'gone'").await[0];
    let audited =
        s.sql::<i64>("SELECT count(*) FROM audit_logs WHERE target = 'gone' AND outcome = 'success'").await[0];
    assert!(keys > 0);
    assert_eq!(keys, audited);
}

/// Segments are filled by size, whatever the number of columns.
#[tokio::test(flavor = "multi_thread")]
async fn wide_results_use_few_segments() {
    let s = Stack::start(1).await;
    let a = s.project("a").await;
    let columns: Vec<_> = (0..20).map(|i| format!("hash(range + {i}) AS c{i}")).collect();
    let id = a.submit(&format!("SELECT {} FROM range(200000)", columns.join(", "))).await;
    let v = a.wait_final(&id).await;
    assert_eq!((&v["state"], &v["result"]["row_count"]), (&json!("SUCCEEDED"), &json!(200_000)), "{v}");
    let segments = s.sql::<i32>("SELECT segment_count FROM query_results").await;
    assert!((2..=4).contains(&segments[0]), "32 MB in {segments:?} segments");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_key_gets_nothing_from_the_queue() {
    let s = Stack::start(1).await;
    let a = s.project("a").await;
    a.dataset("t", "a.parquet", parquet("a", 0, 10)).await;
    s.set_limits(&a, json!({ "max_running": 1 })).await;
    let (writer, key) = a.new_key("writer").await;
    let slow = a.submit(SLOW).await;
    a.wait_state(&slow, "RUNNING").await;
    let waiting = writer.submit("SELECT 1").await;
    a.delete(&format!("/v1/keys/{key}")).await.ok(204);
    a.post(&format!("/v1/queries/{slow}/cancel"), json!({})).await.ok(202);
    let v = a.wait_final(&waiting).await;
    assert_eq!((&v["state"], &v["error"]["code"]), (&json!("FAILED"), &json!("PERMISSION_DENIED")), "{v}");
    assert_eq!((&v["attempt"], &v["result"]), (&json!(0), &Value::Null), "it never ran: {v}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_that_reads_too_many_files_is_told_so() {
    let s = Stack::with(1, &[("AQS_EXECUTION__MAX_FILES_PER_BINDING", "2")]).await;
    let a = s.project("a").await;
    a.dataset("t", "0.parquet", parquet("a", 0, 10)).await;
    a.upload("t", "1.parquet", parquet("a", 10, 10)).await.ok(201);
    a.commit("t", "append").await;
    assert_eq!(a.rows("SELECT count(*)::INTEGER FROM t").await, json!([[20]]));
    a.upload("t", "2.parquet", parquet("a", 20, 10)).await.ok(201);
    a.commit("t", "append").await;
    let v = a.query("SELECT count(*) FROM t").await;
    assert_eq!((&v["state"], &v["error"]["code"]), (&json!("FAILED"), &json!("INVALID_REQUEST")), "{v}");
    assert!(v["error"]["message"].as_str().unwrap().contains("3 files, more than the limit of 2"), "{v}");
}

/// Every type a result can have: its published name and its form in JSON.
#[tokio::test(flavor = "multi_thread")]
async fn every_column_type_has_a_name_and_a_form() {
    let s = Stack::start(1).await;
    let a = s.project("a").await;
    let types = [
        ("(-1)::TINYINT", "TINYINT", json!(-1)),
        ("(-2)::SMALLINT", "SMALLINT", json!(-2)),
        ("255::UTINYINT", "UTINYINT", json!(255)),
        ("65535::USMALLINT", "USMALLINT", json!(65535)),
        ("4294967295::UINTEGER", "UINTEGER", json!(4294967295u32)),
        ("18446744073709551615::UBIGINT", "UBIGINT", json!("18446744073709551615")),
        ("0.5::FLOAT", "FLOAT", json!(0.5)),
        ("'\\x00\\xFF'::BLOB", "BLOB", json!("00ff")),
        ("TIME '03:04:05.123456'", "TIME", json!("03:04:05.123456")),
        ("'2026-01-02 03:04:05'::TIMESTAMP_S", "TIMESTAMP_S", json!("2026-01-02T03:04:05")),
        ("'2026-01-02 03:04:05.123'::TIMESTAMP_MS", "TIMESTAMP_MS", json!("2026-01-02T03:04:05.123")),
        ("'2026-01-02 03:04:05.123456789'::TIMESTAMP_NS", "TIMESTAMP_NS", json!("2026-01-02T03:04:05.123456789")),
        ("'2026-01-02 03:04:05+02'::TIMESTAMPTZ", "TIMESTAMP WITH TIME ZONE", json!("2026-01-02T01:04:05Z")),
        ("INTERVAL '14 months 3 days 4 seconds'", "INTERVAL", json!("14 mons 3 days 4.000000000 secs")),
        ("MAP {'k': 7::BIGINT}", "MAP(VARCHAR, BIGINT)", json!({ "k": "7" })),
        ("[1, 2]::INTEGER[2]", "INTEGER[2]", json!([1, 2])),
        ("[1.5::DECIMAL(4,1)]", "DECIMAL(4,1)[]", json!(["1.5"])),
        ("'b'::ENUM('a', 'b')", "VARCHAR", json!("b")),
        ("'8c2b3f0e-1111-4222-8333-444455556666'::UUID", "VARCHAR", json!("8c2b3f0e-1111-4222-8333-444455556666")),
        ("NULL::BLOB", "BLOB", Value::Null),
    ];
    let mut wrong = vec![];
    for (sql, name, value) in types {
        let v = a.query(&format!("SELECT {sql} AS c")).await;
        let page = &v["page"];
        if page["columns"][0]["type"] != name || page["rows"][0][0] != value {
            wrong.push(format!("{sql}: {} {} {}", page["columns"], page["rows"], v["error"]));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Pages end at the row limit or, for JSON, at the byte limit. Both continue exactly there.
#[tokio::test(flavor = "multi_thread")]
async fn pages_cut_short_continue_where_they_ended() {
    let s = Stack::with(1, &[("AQS_RESULTS__PAGE_BYTES", "2000"), ("AQS_RESULTS__SEGMENT_BYTES", "100000")]).await;
    let a = s.project("a").await;
    // Many small pages in a row, faster than the default request rate allows.
    s.set_limits(&a, json!({ "requests_per_second": 1000, "request_burst": 1000 })).await;
    for rows in [500u64, 30_000] {
        let v = a.query(&format!("SELECT range::INTEGER AS id, repeat('x', 50) AS x FROM range({rows})")).await;
        let path = format!("/v1/queries/{}/results", v["id"].as_str().unwrap());
        // Only the start of the large one: what matters there is that it has segments.
        let want = rows.min(3000);

        let (mut query, mut next, mut pages) = ("?limit=1000".to_owned(), 0, 0);
        while next < want {
            let page = a.get(&format!("{path}{query}")).await.ok(200);
            for r in page["rows"].as_array().unwrap() {
                assert_eq!(r[0], next);
                next += 1;
            }
            assert!(page["row_count"].as_u64().unwrap() < 50, "the byte limit ends the page");
            pages += 1;
            match page["next_cursor"].as_str() {
                Some(c) => query = format!("?limit=1000&cursor={c}"),
                None => assert_eq!(next, rows),
            }
        }
        assert!(pages > 10);

        let (mut query, mut next) = ("?limit=70".to_owned(), 0);
        while next < want {
            let r = a.request(Method::GET, &format!("{path}{query}"));
            let r = Api::finish(r.header("accept", "application/vnd.apache.arrow.stream")).await;
            assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
            let start = next;
            for b in StreamReader::try_new(r.body.as_slice(), None).unwrap() {
                let b = b.unwrap();
                for id in arrow::array::cast::as_primitive_array::<arrow::datatypes::Int32Type>(b.column(0)).values() {
                    assert_eq!(*id as u64, next);
                    next += 1;
                }
            }
            assert!(next > start && next - start <= 70);
            match r.headers.get("aqs-next-cursor") {
                Some(c) => query = format!("?limit=70&cursor={}", c.to_str().unwrap()),
                None => assert_eq!(next, rows),
            }
        }
    }
}

/// PostgreSQL cannot store NUL characters, and messages can quote text of any length. Each of
/// these once left a query open, lost an audit entry, killed a worker or answered 500.
#[tokio::test(flavor = "multi_thread")]
async fn nul_characters_and_huge_names() {
    let s = Stack::start(1).await;
    let a = s.project("a").await;
    a.dataset("sales", "a.parquet", parquet("a", 0, 3)).await;

    let q = a.query("SELECT * FROM \"no\0pe\"").await;
    assert_eq!((&q["state"], &q["error"]["code"]), (&json!("FAILED"), &json!("SQL_NOT_ALLOWED")), "{q}");
    let huge = "n".repeat(1_500_000);
    let q = a.query(&format!("SELECT * FROM \"{huge}\"")).await;
    assert_eq!(q["error"]["code"], "SQL_NOT_ALLOWED");
    assert!(q["error"]["message"].as_str().unwrap().len() < 5_000);
    // The values themselves may hold NUL.
    let r = a.post("/v1/queries", json!({ "sql": "SELECT ?", "params": ["a\0b"], "wait_ms": 20_000 })).await.ok(200);
    assert_eq!(Api::rows_of(&r), json!([["a\0b"]]));

    for path in ["/v1/datasets/a%00b", "/v1/datasets/sales/files/a%00.csv"] {
        a.delete(path).await.fails(400, "INVALID_REQUEST");
    }
    a.get("/v1/datasets/a%00b").await.fails(400, "INVALID_REQUEST");
    a.post("/v1/datasets", json!({ "name": "x", "description": "a\0b" })).await.fails(400, "INVALID_REQUEST");
    a.post("/v1/datasets", json!({ "name": "a\0b" })).await.fails(400, "INVALID_REQUEST");
    a.post("/v1/keys", json!({ "name": huge, "role": "reader" })).await.fails(400, "INVALID_REQUEST");

    // A file whose column name has a NUL is the file's fault.
    let odd = parquet_named("i\0d", 3);
    a.post("/v1/datasets", json!({ "name": "odd" })).await.ok(201);
    a.upload("odd", "x.parquet", odd).await.ok(201);
    let v = a.post("/v1/datasets/odd/versions", json!({ "wait_ms": 20_000 })).await.ok(200);
    assert_eq!((&v["state"], &v["error_code"]), (&json!("FAILED"), &json!("INVALID_DATA")), "{v}");

    let audit = a.get("/v1/audit-logs?limit=500").await.ok(200);
    let entries = audit["entries"].as_array().unwrap();
    let count = |action: &str, outcome: &str| {
        entries.iter().filter(|e| e["action"] == action && e["outcome"] == outcome).count()
    };
    assert_eq!(
        (count("query.policy", "denied"), count("dataset.create", "error"), count("key.create", "error")),
        (2, 2, 1)
    );
    assert!(entries.iter().all(|e| e["target"].as_str().unwrap().len() <= 900));
}

/// Handlers that change something run in their own task. Their messages must still say which
/// request they belong to, at any log level: here only warnings are logged.
#[tokio::test(flavor = "multi_thread")]
async fn log_messages_name_the_request() {
    let mut s = Stack::start(0).await;
    let a = s.project("a").await;
    s.server.take().unwrap().stop();
    let log = tempfile::NamedTempFile::new().unwrap();
    s.start_server_with_log(log.reopen().unwrap().into());
    while a.request(reqwest::Method::GET, "/v1/limits").send().await.is_err() {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    s.execute("ALTER TABLE audit_logs RENAME TO gone").await;
    let create = a.request(reqwest::Method::POST, "/v1/datasets").json(&json!({ "name": "sales" }));
    Api::finish(create.header("x-request-id", "req-42")).await.ok(201);
    let text = std::fs::read_to_string(log.path()).unwrap();
    let line = text.lines().find(|l| l.contains("audit entry could not be saved")).expect("the message");
    let line: serde_json::Value = serde_json::from_str(line).unwrap();
    assert_eq!(line["span"]["request_id"], "req-42", "{line}");
}

#[tokio::test(flavor = "multi_thread")]
async fn changing_the_request_rate_adds_no_requests() {
    let s = Stack::start(0).await;
    let a = s.project("a").await;
    let started = Instant::now();
    let mut ok = 0;
    for i in 0..10 {
        // Each change is a new limit. A burst of 20 has room for all 30 requests only in parts.
        s.set_limits(&a, json!({ "requests_per_second": 1, "request_burst": 20 + i % 2 })).await;
        let answers = futures_util::future::join_all((0..30).map(|_| a.get("/v1/limits"))).await;
        ok += answers.iter().filter(|r| r.status == 200).count();
    }
    let most = 21 + started.elapsed().as_secs() as usize + 1;
    assert!((16..=most).contains(&ok), "{ok} requests, at most {most} allowed");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_higher_request_rate_works_from_the_change_on() {
    let s = Stack::start(0).await;
    let a = s.project("a").await;
    s.set_limits(&a, json!({ "requests_per_second": 1, "request_burst": 5 })).await;
    let many = async |n: usize| {
        let answers = futures_util::future::join_all((0..n).map(|_| a.get("/v1/limits"))).await;
        answers.iter().filter(|r| r.status == 200).count()
    };
    assert!(many(20).await < 10);
    s.set_limits(&a, json!({ "requests_per_second": 1000, "request_burst": 1000 })).await;
    // No request comes in this time, and still it counts.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(many(300).await, 300);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_busy_key_does_not_lock_out_the_others() {
    let s = Stack::start(0).await;
    let a = s.project("a").await;
    s.set_limits(&a, json!({ "requests_per_second": 1, "request_burst": 50 })).await;
    let (busy, busy_id) = a.new_key("reader").await;
    let (quiet, _) = a.new_key("reader").await;
    // The first requests of a new key count as those of an unknown one, which have another limit.
    for k in [&busy, &quiet] {
        k.get("/v1/limits").await.ok(200);
    }
    let many = async |k: &Api, n: usize| {
        let answers = futures_util::future::join_all((0..n).map(|_| k.get("/v1/limits"))).await;
        answers.iter().filter(|r| r.status == 200).count()
    };
    let got = many(&busy, 200).await;
    assert!((30..=45).contains(&got), "{got} of a burst of 50");
    for _ in 0..3 {
        quiet.get("/v1/limits").await.ok(200);
    }

    // Together they use up the limit. Only the management of keys still works.
    many(&quiet, 50).await;
    many(&a, 50).await;
    a.get("/v1/limits").await.fails(429, "RATE_LIMITED");
    busy.get("/v1/keys").await.fails(429, "RATE_LIMITED");
    let keys = a.get("/v1/keys").await.ok(200);
    assert!(keys["keys"].as_array().unwrap().iter().any(|k| k["id"] == busy_id.as_str()), "{keys}");
    a.delete(&format!("/v1/keys/{busy_id}")).await.ok(204);
    busy.get("/v1/limits").await.fails(401, "UNAUTHENTICATED");
    // That room has an end too.
    let answers = futures_util::future::join_all((0..60).map(|_| a.get("/v1/keys"))).await;
    let managed = answers.iter().filter(|r| r.status == 200).count();
    assert!((10..=30).contains(&managed), "{managed}");
}

#[tokio::test(flavor = "multi_thread")]
async fn storage_quota_holds_and_keeps_data_readable() {
    let mut s = Stack::start(2).await;
    let (a, b) = (s.project("a").await, s.project("b").await);
    let quotas = async || a.get("/v1/quotas").await.ok(200);
    let q = quotas().await;
    assert!(q["max_stored_bytes"].is_null() && q["max_compute_ms_per_month"].is_null(), "{q}");
    assert_eq!(q["stored_bytes_total"], 0);
    a.post("/v1/datasets", json!({ "name": "t" })).await.ok(201);
    let csv = |bytes: usize| ("a\n".to_owned() + &"1\n".repeat(bytes / 2 - 1)).into_bytes();

    s.set_limits(&a, json!({ "max_stored_bytes": 100_000 })).await;
    a.upload("t", "1.csv", csv(60_000)).await.ok(201);
    assert_eq!(quotas().await["stored_bytes"]["uploads"], 60_000);
    // Each of these fits alone, but not both.
    let (x, y) = tokio::join!(a.upload("t", "2.csv", csv(30_000)), a.upload("t", "3.csv", csv(30_000)));
    let refused = if x.status == 201 { y } else { x };
    refused.fails(403, "QUOTA_EXCEEDED");
    // This one is too large from the start and is cut off.
    a.upload("t", "4.csv", csv(20_000)).await.fails(403, "QUOTA_EXCEEDED");
    assert_eq!(quotas().await["stored_bytes_total"], 90_000);
    // The file that an upload replaces makes room for it.
    a.upload("t", "1.csv", csv(70_000)).await.ok(201);
    a.upload("t", "1.csv", csv(80_000)).await.fails(403, "QUOTA_EXCEEDED");
    assert_eq!(quotas().await["stored_bytes_total"], 100_000);
    a.upload("t", "1.csv", csv(60_000)).await.ok(201);
    assert_eq!(s.org.get(&format!("/v1/projects/{}/quotas", a.project)).await.ok(200), quotas().await);
    // The operator hears about it before it is full. A new server looks at once.
    s.restart_with(&[]).await;
    let gauge = |level: &str, n: u32| format!("aqs_quota_projects{{quota=\"storage\",level=\"{level}\"}} {n}");
    let until = Instant::now() + Duration::from_secs(10);
    while !s.metrics().await.contains(&gauge("warning", 1)) {
        assert!(Instant::now() < until, "{}", s.metrics().await);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(s.metrics().await.contains(&gauge("reached", 0)));
    b.dataset("t", "1.csv", csv(200_000)).await;

    // Space comes back when files go. A commit replaces CSV by smaller Parquet.
    a.delete("/v1/datasets/t/files/1.csv").await.ok(204);
    a.upload("t", "1.csv", csv(60_000)).await.ok(201);
    a.commit("t", "replace").await;
    a.upload("t", "5.csv", csv(1000)).await.ok(201);
    a.commit("t", "replace").await;
    let sizes = s
        .sql::<i64>(&format!(
            "SELECT sum(byte_count)::bigint FROM dataset_versions WHERE project_id = '{}' GROUP BY version ORDER BY version",
            a.project
        ))
        .await;
    let q = quotas().await;
    let expected = json!({ "current": sizes[1], "replaced": sizes[0], "uploads": 0, "results": 0, "sql": 0 });
    assert_eq!(q["stored_bytes"], expected);

    // A full project can still read, but not store a large result.
    s.set_limits(&a, json!({ "max_stored_bytes": 1 })).await;
    a.upload("t", "6.csv", csv(1000)).await.fails(403, "QUOTA_EXCEEDED");
    assert_eq!(a.rows("SELECT count(*)::INTEGER FROM t").await, json!([[499]]));
    let large = "SELECT range, md5(range::VARCHAR) FROM range(200000)";
    assert_eq!(a.error(large).await, "QUOTA_EXCEEDED");
    s.set_limits(&a, json!({ "max_stored_bytes": null })).await;
    assert_eq!(a.query(large).await["state"], "SUCCEEDED");
    assert!(quotas().await["stored_bytes"]["results"].as_i64().unwrap() > 1_000_000);
    s.assert_no_stray_objects(&a).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn compute_quota_stops_new_and_waiting_work() {
    let s = Stack::start(1).await;
    let (a, b) = (s.project("a").await, s.project("b").await);
    a.dataset("t", "1.csv", b"a\n1\n".to_vec()).await;
    assert_eq!(a.query("SELECT count(*) FROM range(50000000)").await["state"], "SUCCEEDED");
    let used = async || {
        let q = a.get("/v1/quotas").await.ok(200);
        q["compute_ms_this_month"].as_i64().unwrap()
    };
    // Usage is recorded just after the answer.
    let until = Instant::now() + Duration::from_secs(5);
    let events =
        format!("SELECT coalesce(sum(compute_ms), 0)::bigint FROM usage_events WHERE project_id = '{}'", a.project);
    loop {
        let n = used().await;
        if n > 0
            && s.sql::<i64>(&events).await == [n]
            && s.sql::<i64>("SELECT count(*) FROM usage_events WHERE kind IN ('query', 'ingest')").await == [2]
        {
            break;
        }
        assert!(Instant::now() < until, "{n}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // One query runs, one waits. The running one may finish; the waiting one may not start.
    let running = a.submit(SLOW).await;
    a.wait_state(&running, "RUNNING").await;
    let waiting = a.submit("SELECT 1").await;
    a.upload("t", "2.csv", b"a\n2\n".to_vec()).await.ok(201);
    s.set_limits(&a, json!({ "max_compute_ms_per_month": 1 })).await;
    a.post("/v1/queries", json!({ "sql": "SELECT 1" })).await.fails(403, "QUOTA_EXCEEDED");
    a.post("/v1/datasets/t/versions", json!({})).await.fails(403, "QUOTA_EXCEEDED");
    assert_eq!(a.get(&format!("/v1/queries/{running}")).await.ok(200)["state"], "RUNNING");
    a.post(&format!("/v1/queries/{running}/cancel"), json!({})).await;
    let v = a.wait_final(&waiting).await;
    assert_eq!((&v["state"], &v["error"]["code"]), (&json!("FAILED"), &json!("QUOTA_EXCEEDED")), "{v}");
    assert_eq!(b.rows("SELECT 1").await, json!([[1]]), "other projects do not notice");

    // Another month, or a higher limit, and it works again. The upload is still there.
    s.execute("UPDATE project_compute SET month = month - 31").await;
    assert_eq!(used().await, 0);
    assert_eq!(a.rows("SELECT 1").await, json!([[1]]));
    s.set_limits(&a, json!({ "max_compute_ms_per_month": 3_600_000 })).await;
    a.commit("t", "append").await;
    let bad = json!({ "max_compute_ms_per_month": -1 });
    let path = format!("/v1/projects/{}/limits", a.project);
    let mut l = s.org.get(&path).await.ok(200);
    l["max_compute_ms_per_month"] = bad["max_compute_ms_per_month"].clone();
    s.org.send(reqwest::Method::PUT, &path, Some(l)).await.fails(400, "INVALID_REQUEST");
}
