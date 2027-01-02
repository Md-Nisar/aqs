//! Regression tests for `security/audit/REPOSITORY_AUDIT.md`, named after the findings. Each
//! one failed before its fix. The measured memory is that of a debug build.
mod common;

use common::{Api, Stack};
use futures_util::{StreamExt, future::join_all, stream};
use serde_json::{Value, json};
use std::{
    process::Stdio,
    time::{Duration, Instant},
};
use tokio::{io::AsyncWriteExt, net::TcpStream, time::sleep};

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

/// SQL as long as one request may be.
fn long_sql(i: usize) -> String {
    format!("SELECT {i} -- {}", "x".repeat(1_900_000))
}

/// Submits `n` long queries and cancels them. Their text stays.
async fn leave_long_queries(a: &Api, n: usize) {
    stream::iter(0..n)
        .for_each_concurrent(4, async |i| {
            let id = a.submit(&long_sql(i)).await;
            a.post(&format!("/v1/queries/{id}/cancel"), json!({})).await.ok(200);
        })
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn aud_01_a_list_of_queries_does_not_load_their_sql() {
    let s = Stack::start(0).await;
    let a = s.project("a").await;
    leave_long_queries(&a, 60).await;
    sleep(Duration::from_secs(1)).await;
    let idle = reset_peak(&s);
    let lists = join_all((0..6).map(|_| a.get("/v1/queries?limit=200"))).await;
    let peak = peak_mb(&s);
    let size = lists[0].body.len();
    println!("AUD-01: 6 lists of 60 queries, {} KB each: server {idle} MB idle, {peak} MB at its peak", size / 1024);
    assert!(lists.iter().all(|r| r.status == 200));
    assert!(peak - idle < 60, "{idle} MB, then {peak} MB");
}

#[tokio::test(flavor = "multi_thread")]
async fn aud_02_a_restart_does_not_load_the_sql_of_every_waiting_query() {
    let mut s = Stack::start(0).await;
    for p in 0..3 {
        let a = s.project(&format!("p{p}")).await;
        // On a slow machine, the first would otherwise end before the restart.
        s.set_limits(&a, json!({ "default_timeout_ms": 600_000 })).await;
        stream::iter(0..50).for_each_concurrent(4, async |i| drop(a.submit(&long_sql(i)).await)).await;
    }
    s.server.take().unwrap().crash();
    s.start_server();
    while s.org.http.get(format!("{}/healthz", s.internal)).send().await.is_err() {
        sleep(Duration::from_millis(50)).await;
    }
    let peak = peak_mb(&s);
    println!("AUD-02: start with 150 waiting queries of 1.9 MB: server {peak} MB at its peak");
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM queries WHERE state = 'QUEUED'").await, [150]);
    assert!(peak < 120, "{peak} MB");
}

/// Sends the start of a request and never the rest.
async fn unfinished_post(api: &Api, path: &str, body: &[u8], length: usize) -> TcpStream {
    let addr = api.base.trim_start_matches("http://");
    let mut c = TcpStream::connect(addr).await.unwrap();
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {length}\r\n\r\n",
        api.key
    );
    c.write_all(head.as_bytes()).await.unwrap();
    let _ = c.write_all(body).await;
    c
}

#[tokio::test(flavor = "multi_thread")]
async fn aud_03_unfinished_json_bodies_do_not_pile_up() {
    let s = Stack::start(0).await;
    let a = s.project("a").await;
    let body = vec![b' '; 2_000_000];
    let idle = reset_peak(&s);
    let mut open = vec![];
    for _ in 0..6 {
        open.extend(join_all((0..50).map(|_| unfinished_post(&a, "/v1/queries", &body, 2_000_001))).await);
        sleep(Duration::from_secs(1)).await;
    }
    sleep(Duration::from_secs(1)).await;
    let peak = peak_mb(&s);
    println!("AUD-03: {} unfinished bodies of 2 MB: server {idle} MB idle, {peak} MB at its peak", open.len());
    assert!(peak - idle < 250, "{idle} MB, then {peak} MB");
    // Another project is not affected, and neither are short requests of this one for long.
    let b = s.project("b").await;
    b.post("/v1/queries", json!({ "sql": "SELECT 1" })).await.ok(202);
    drop(open);
}

/// Each level doubles the type of the one below. In JSON, a control character takes six bytes.
fn doubling(levels: usize, name: usize) -> String {
    let n = "\u{1}".repeat(name);
    (0..levels).fold("SELECT 1 AS x".into(), |q, _| format!("SELECT {{'a{n}': x, 'b{n}': x}} AS x FROM ({q})"))
}

#[tokio::test(flavor = "multi_thread")]
async fn aud_04_the_columns_of_a_result_are_bounded() {
    let s = Stack::start(1).await;
    let a = s.project("a").await;
    let sql = doubling(10, 1000);
    let v = a.query(&sql).await;
    let id = v["id"].as_str().unwrap();
    let stored =
        s.sql::<i64>("SELECT coalesce(max(octet_length(schema::text)), 0)::bigint FROM query_results").await[0];
    let one = a.get(&format!("/v1/queries/{id}")).await.body.len();
    println!(
        "AUD-04: {} bytes of SQL, state {}: {stored} bytes of columns in the database, {one} in each answer",
        sql.len(),
        v["state"]
    );
    assert!(stored <= 1 << 20, "{stored} bytes of columns");
    assert_eq!(v["error"]["code"], "RESULT_TOO_LARGE", "{}", v["error"]);
    // Nested and wide results that someone could want still work.
    assert_eq!(a.query(&doubling(8, 0)).await["state"], "SUCCEEDED");
    let wide = (0..5000).map(|i| format!("{i} AS column_{i}")).collect::<Vec<_>>().join(", ");
    assert_eq!(a.query(&format!("SELECT {wide}")).await["state"], "SUCCEEDED");
}

#[tokio::test(flavor = "multi_thread")]
async fn aud_05_lists_come_in_pages() {
    let s = Stack::start(0).await;
    let a = s.project("a").await;
    a.post("/v1/datasets", json!({ "name": "first" })).await.ok(201);
    // What a writer creates in a few minutes at the default rate.
    s.execute(&format!(
        "INSERT INTO datasets (id, project_id, name, description, created_by)
         SELECT gen_random_uuid(), '{0}', 'd' || n, repeat('x', 4000), (SELECT id FROM api_keys WHERE project_id = '{0}')
         FROM generate_series(1, 20000) n",
        a.project
    ))
    .await;
    s.execute(&format!(
        "INSERT INTO dataset_versions (id, project_id, dataset_id, version, state, mode, schema, created_by)
         SELECT gen_random_uuid(), '{0}', d.id, n, 'FAILED', 'replace',
           jsonb_build_array(jsonb_build_object('name', repeat('x', 500000), 'type', 'BIGINT')), d.created_by
         FROM datasets d, generate_series(1, 150) n WHERE d.name = 'first' AND d.project_id = '{0}'",
        a.project
    ))
    .await;
    let idle = reset_peak(&s);
    for path in ["/v1/datasets", "/v1/datasets/first/versions"] {
        let r = a.get(path).await;
        println!("AUD-05: GET {path}: {} KB in one answer", r.body.len() / 1024);
        assert_eq!(r.status, 200);
        assert!(r.body.len() < 8 * MB, "GET {path}: {} MB", r.body.len() / MB);
    }
    let peak = peak_mb(&s);
    println!("AUD-05: server {idle} MB idle, {peak} MB at its peak");
}

/// Sends a request for a client that does not read the answer.
async fn unread_get(api: &Api, path: &str) -> TcpStream {
    let addr = api.base.trim_start_matches("http://");
    let mut c = TcpStream::connect(addr).await.unwrap();
    let head = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {}\r\n\r\n", api.key);
    c.write_all(head.as_bytes()).await.unwrap();
    c
}

#[tokio::test(flavor = "multi_thread")]
async fn aud_05_lists_at_the_same_time_are_bounded_in_bytes() {
    let s = Stack::start(0).await;
    let a = s.project("a").await;
    // In JSON each of these characters takes six.
    s.execute(&format!(
        "INSERT INTO datasets (id, project_id, name, description, created_by)
         SELECT gen_random_uuid(), '{0}', 'd' || n, repeat(chr(1), 4000), (SELECT id FROM api_keys WHERE project_id = '{0}')
         FROM generate_series(1, 1000) n",
        a.project
    ))
    .await;
    // Pages end early, and together they still have every dataset once.
    let (mut names, mut path) = (vec![], "/v1/datasets".to_owned());
    loop {
        let r = a.get(&path).await;
        assert!(r.body.len() < 3 * MB, "{} MB in one answer", r.body.len() / MB);
        let v = r.ok(200);
        names.extend(v["datasets"].as_array().unwrap().iter().map(|d| d["name"].as_str().unwrap().to_owned()));
        let Some(next) = v["next"].as_str() else { break };
        path = format!("/v1/datasets?after={next}");
    }
    let mut all: Vec<_> = (1..=1000).map(|n| format!("d{n}")).collect();
    all.sort();
    names.sort();
    assert_eq!(names, all);

    let idle = reset_peak(&s);
    let open = join_all((0..40).map(|_| unread_get(&a, "/v1/datasets"))).await;
    sleep(Duration::from_secs(6)).await;
    let peak = peak_mb(&s);
    println!("AUD-05: 40 lists at the same time: server {idle} MB idle, {peak} MB at its peak");
    assert!(peak - idle < 120, "{idle} MB, then {peak} MB");
    drop(open);
    a.get("/v1/keys").await.ok(200);
}

#[tokio::test(flavor = "multi_thread")]
async fn aud_06_sql_text_counts_against_the_storage_quota() {
    let s = Stack::start(0).await;
    let a = s.project("a").await;
    s.set_limits(&a, json!({ "max_stored_bytes": 20_000_000 })).await;
    let mut accepted = 0;
    for i in 0..40 {
        let r = a.post("/v1/queries", json!({ "sql": long_sql(i) })).await;
        if r.status == 202 {
            accepted += 1;
        } else {
            r.fails(403, "QUOTA_EXCEEDED");
        }
    }
    let text = s.sql::<i64>("SELECT sum(octet_length(sql_encrypted))::bigint FROM queries").await[0];
    println!("AUD-06: quota of 20 MB, {accepted} of 40 long queries accepted, {} MB of text stored", text / 1_000_000);
    // The sum is up to 10 seconds old.
    assert!(text < 40_000_000, "{text} bytes of text");
    // Short ones still work, so that a full project can read its data.
    a.post("/v1/queries", json!({ "sql": "SELECT 1" })).await.ok(202);
}

/// A finished query whose text counts with this size.
async fn leave_text(s: &Stack, a: &Api, bytes: i64) -> String {
    let id = aqs_core::id::new_id();
    let ms = aqs_core::id::created_at(id).unwrap().unix_timestamp_nanos() / 1_000_000;
    s.execute(&format!(
        "INSERT INTO queries (id, created_at, project_id, api_key_id, state, sql_encrypted, sql_bytes,
           sql_fingerprint, timeout_ms, max_result_bytes, deadline, finished_at)
         SELECT '{id}', timestamptz 'epoch' + {ms} * interval '1 ms', '{0}', (SELECT id FROM api_keys WHERE project_id = '{0}'),
           'SUCCEEDED', 'x', {bytes}, '', 1, 1, now(), now()",
        a.project
    ))
    .await;
    id.to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn aud_06_short_sql_has_a_limit_too_when_the_storage_is_full() {
    let s = Stack::start(0).await;
    let (a, b) = (s.project("a").await, s.project("b").await);
    for p in [&a, &b] {
        s.set_limits(p, json!({ "max_stored_bytes": 1_000_000 })).await;
    }
    // Full, but with room for its queries: 64 MB of text.
    leave_text(&s, &b, 30 << 20).await;
    b.post("/v1/queries", json!({ "sql": "SELECT 1" })).await.ok(202);
    b.post("/v1/queries", json!({ "sql": long_sql(1) })).await.fails(403, "QUOTA_EXCEEDED");

    // All but 200 KB of that is taken.
    leave_text(&s, &a, 1_000_000 + (64 << 20) - 200_000).await;
    let sql = format!("SELECT 1 -- {}", "x".repeat(60_000));
    let answers = join_all((0..30).map(|_| a.post("/v1/queries", json!({ "sql": sql })))).await;
    let accepted = answers.iter().filter(|r| r.status == 202).count();
    println!("AUD-06: storage full, room for 3 queries of 60 KB: {accepted} of 30 accepted");
    assert_eq!(accepted, 3);
    assert!(answers.iter().all(|r| matches!(r.status.as_u16(), 202 | 403)));

    // Space comes back with the text.
    s.execute(&format!("DELETE FROM queries WHERE project_id = '{}' AND sql_bytes > 1000000", a.project)).await;
    let until = Instant::now() + Duration::from_secs(15);
    while a.post("/v1/queries", json!({ "sql": sql })).await.status != 202 {
        assert!(Instant::now() < until, "still full");
        sleep(Duration::from_millis(500)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn aud_06_small_results_have_a_limit_too_when_the_storage_is_full() {
    let s = Stack::start(1).await;
    let a = s.project("a").await;
    s.set_limits(&a, json!({ "max_stored_bytes": 1_000_000 })).await;
    // All but 100 KB of the 256 MB for results beyond the quota is taken.
    let old = leave_text(&s, &a, 1).await;
    s.execute(&format!(
        "INSERT INTO query_results (query_id, query_created_at, project_id, schema, row_count, byte_count, segment_count,
           inline_data, expires_at)
         SELECT id, created_at, project_id, '[]', 0, {}, 0, '', now() + interval '1 day' FROM queries WHERE id = '{old}'",
        1_000_000 + (256 << 20) - 100_000
    ))
    .await;
    // Each leaves about 470 KB, which cannot be compressed.
    let sql = |i: usize| format!("SELECT md5((range + {i}000000)::VARCHAR) AS x FROM range(24000)");
    a.query("SELECT 1").await;
    let mut ok = 0;
    for i in 1..=10 {
        let v = a.query(&sql(i)).await;
        if v["state"] == "SUCCEEDED" {
            ok += 1;
        } else {
            assert_eq!(v["error"]["code"], "QUOTA_EXCEEDED", "{v}");
        }
    }
    println!("AUD-06: storage full, room for 1 result: {ok} of 10 saved");
    assert_eq!(ok, 1);

    // Space comes back with the results.
    a.delete(&format!("/v1/queries/{old}")).await.ok(204);
    let until = Instant::now() + Duration::from_secs(15);
    while a.query(&sql(0)).await["state"] != "SUCCEEDED" {
        assert!(Instant::now() < until, "still full");
        sleep(Duration::from_millis(500)).await;
    }
}

/// Queries that keep coming must not keep an old sum alive.
#[tokio::test(flavor = "multi_thread")]
async fn aud_06_a_busy_project_notices_that_its_storage_is_full() {
    let s = Stack::start(0).await;
    let a = s.project("a").await;
    s.set_limits(&a, json!({ "max_stored_bytes": 10_000_000 })).await;
    let sql = format!("SELECT 1 -- {}", "x".repeat(70_000));
    a.post("/v1/queries", json!({ "sql": sql })).await.ok(202);
    leave_text(&s, &a, 20_000_000).await;
    let started = Instant::now();
    while a.post("/v1/queries", json!({ "sql": sql })).await.status == 202 {
        assert!(started.elapsed() < Duration::from_secs(15), "accepted for {:?}", started.elapsed());
        sleep(Duration::from_millis(500)).await;
    }
    println!("AUD-06: a busy project notices that it is full after {:?}", started.elapsed());
}

#[tokio::test(flavor = "multi_thread")]
async fn aud_07_reports_of_one_project_do_not_take_every_database_connection() {
    let s = Stack::start(0).await;
    let (a, b) = (s.project("a").await, s.project("b").await);
    b.get("/v1/queries").await.ok(200);
    // A day and a half of reading results at the default rate.
    s.execute(&format!(
        "INSERT INTO usage_events (id, project_id, kind, subject_id, bytes_returned)
         SELECT gen_random_uuid(), '{}', 'result_read', gen_random_uuid(), 1 FROM generate_series(1, 6000000)",
        a.project
    ))
    .await;
    let attack = tokio::spawn(join_all((0..100).map(|_| {
        let a = a.clone();
        async move { a.get("/v1/usage?days=366").await.status.as_u16() }
    })));
    sleep(Duration::from_millis(1500)).await;
    let (failed, worst) = ten_requests(&b).await;
    let statuses = attack.await.unwrap();
    let refused = statuses.iter().filter(|s| **s == 429).count();
    println!(
        "AUD-07: another project during 100 reports: {failed} of 10 requests failed, slowest {worst:?}; {refused} reports got 429"
    );
    assert!(failed == 0 && worst < Duration::from_secs(1), "{failed} failed, slowest {worst:?}");
    assert!(statuses.contains(&200));
}

/// How many of 10 requests of a project fail, and the time of the slowest.
async fn ten_requests(b: &Api) -> (usize, Duration) {
    let (mut worst, mut failed) = (Duration::ZERO, 0);
    for _ in 0..10 {
        let started = Instant::now();
        failed += usize::from(b.get("/v1/queries").await.status != 200);
        worst = worst.max(started.elapsed());
    }
    (failed, worst)
}

/// How many connections are busy with a statement that contains `text`.
async fn running(s: &Stack, text: &str) -> i64 {
    s.sql::<i64>(&format!(
        "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND state = 'active'
           AND query LIKE '%{text}%' AND pid <> pg_backend_pid() AND leader_pid IS NULL"
    ))
    .await[0]
}

/// PostgreSQL goes on with a statement when the client of the API has left.
#[tokio::test(flavor = "multi_thread")]
async fn aud_07_a_report_keeps_its_place_when_the_client_leaves() {
    let s = Stack::start(0).await;
    let (a, b) = (s.project("a").await, s.project("b").await);
    b.get("/v1/queries").await.ok(200);
    s.execute(&format!(
        "INSERT INTO usage_events (id, project_id, kind, subject_id, bytes_returned)
         SELECT gen_random_uuid(), '{}', 'result_read', gen_random_uuid(), 1 FROM generate_series(1, 3000000)",
        a.project
    ))
    .await;
    for _ in 0..50 {
        let c = unread_get(&a, "/v1/usage?days=366").await;
        sleep(Duration::from_millis(40)).await;
        drop(c);
    }
    let running = running(&s, "FROM usage_events").await;
    let (failed, worst) = ten_requests(&b).await;
    println!(
        "AUD-07: after 50 reports that nobody waits for: {running} still run; of another project, {failed} of 10 requests failed, slowest {worst:?}"
    );
    assert!(running <= 1, "{running} reports of one project");
    assert!(failed == 0 && worst < Duration::from_secs(1), "{failed} failed, slowest {worst:?}");
}

/// A filter that matches nothing makes PostgreSQL read all queries of the project.
#[tokio::test(flavor = "multi_thread")]
async fn aud_07_lists_of_one_project_do_not_take_every_database_connection() {
    let s = Stack::start(0).await;
    let (a, b) = (s.project("a").await, s.project("b").await);
    b.get("/v1/queries").await.ok(200);
    s.execute(&format!(
        "INSERT INTO queries (id, created_at, project_id, api_key_id, state, sql_fingerprint, timeout_ms,
           max_result_bytes, deadline)
         SELECT gen_random_uuid(), now(), '{0}', (SELECT id FROM api_keys WHERE project_id = '{0}'), 'SUCCEEDED', '', 1, 1,
           now() FROM generate_series(1, 1500000)",
        a.project
    ))
    .await;
    let attack = tokio::spawn(join_all((0..100).map(|_| {
        let a = a.clone();
        async move { a.get("/v1/queries?state=FAILED").await.status.as_u16() }
    })));
    sleep(Duration::from_millis(300)).await;
    let mut most = 0;
    for _ in 0..10 {
        most = most.max(running(&s, "ORDER BY created_at DESC, id DESC LIMIT").await);
        sleep(Duration::from_millis(50)).await;
    }
    let (failed, worst) = ten_requests(&b).await;
    let statuses = attack.await.unwrap();
    println!(
        "AUD-07: during 100 slow lists: {most} run at once; of another project, {failed} of 10 requests failed, slowest {worst:?}"
    );
    assert!((1..=2).contains(&most), "{most} lists of one project");
    assert!(failed == 0 && worst < Duration::from_secs(1), "{failed} failed, slowest {worst:?}");
    assert!(statuses.contains(&200) && statuses.iter().all(|s| matches!(s, 200 | 429)), "{statuses:?}");
}

/// Starts the server again with its log in a file.
async fn log_to_file(s: &mut Stack) -> std::path::PathBuf {
    let path = s.socket().with_file_name("server.log");
    s.server.take().unwrap().stop();
    s.start_server_with_log(Stdio::from(std::fs::File::create(&path).unwrap()));
    while s.org.http.get(format!("{}/healthz", s.internal)).send().await.is_err() {
        sleep(Duration::from_millis(50)).await;
    }
    path
}

#[tokio::test(flavor = "multi_thread")]
async fn aud_08_the_log_says_who_made_a_request() {
    let mut s = Stack::with(0, &[("AQS_LOG", "info")]).await;
    let a = s.project("a").await;
    let (reader, reader_id) = a.new_key("reader").await;
    let log = log_to_file(&mut s).await;
    reader.get("/v1/keys").await.fails(403, "PERMISSION_DENIED");
    let wrong = format!("aqs_0123456789ab_{}", "A".repeat(43));
    Api::new(&s.base, &wrong).get("/v1/queries").await.fails(401, "UNAUTHENTICATED");
    sleep(Duration::from_millis(300)).await;
    let text = std::fs::read_to_string(log).unwrap();
    let line = |status: &str| {
        let found = text.lines().find(|l| l.contains("request") && l.contains(status));
        found.unwrap_or_else(|| panic!("no line with {status}: {text}")).to_owned()
    };
    let (denied, unknown) = (line("403"), line("401"));
    println!("AUD-08: {denied}\nAUD-08: {unknown}");
    assert!(denied.contains(&reader_id) && denied.contains(&a.project) && denied.contains("127.0.0.1"), "{denied}");
    assert!(unknown.contains("127.0.0.1"), "{unknown}");
    assert!(!text.contains(&"A".repeat(43)) && !text.contains(&reader.key), "a key is in the log");
}

#[tokio::test(flavor = "multi_thread")]
async fn aud_10_changes_are_in_an_audit_log_that_someone_can_read() {
    let s = Stack::start(0).await;
    let a = s.project("a").await;
    a.post("/v1/datasets", json!({ "name": "d" })).await.ok(201);
    a.upload("d", "x.csv", b"a\n1\n".to_vec()).await.ok(201);
    a.delete("/v1/datasets/d/files/x.csv").await.ok(204);
    let actions = |v: &Value| -> Vec<String> {
        v["entries"].as_array().unwrap().iter().map(|e| e["action"].as_str().unwrap().into()).collect()
    };
    let project = actions(&a.get("/v1/audit-logs").await.ok(200));
    println!("AUD-10: project log: {project:?}");
    let org = s.org.get("/v1/audit-logs").await;
    println!("AUD-10: organization log: {} {}", org.status, String::from_utf8_lossy(&org.body));
    assert!(project.contains(&"dataset.delete_file".into()), "{project:?}");
    let org = actions(&org.ok(200));
    assert_eq!(org, ["project.create"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn aud_13_answers_forbid_to_be_shown_as_a_page() {
    let s = Stack::start(0).await;
    for path in ["/v1/queries", "/v1/openapi.json", "/nothing"] {
        let r = s.org.get(path).await;
        let policy = r.headers.get("content-security-policy").map(|v| v.to_str().unwrap().to_owned());
        println!("AUD-13: {path}: {policy:?}");
        assert!(policy.is_some_and(|p| p.contains("default-src 'none'") && p.contains("frame-ancestors 'none'")));
    }
}

/// Runs `aqs org-key` the way an operator would, next to the running server.
fn org_key(s: &Stack, args: &[&str]) -> std::process::Output {
    let db = s.admin_db.replacen("postgres://postgres@", "postgres://aqs_app:test@", 1);
    std::process::Command::new(env!("CARGO_BIN_EXE_aqs"))
        .arg("org-key")
        .args(args)
        .env("AQS_DATABASE__URL", db)
        .output()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn aud_11_an_operator_can_replace_a_leaked_organization_key() {
    let s = Stack::start(0).await;
    let text = |o: std::process::Output| {
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8(o.stdout).unwrap()
    };
    s.org.get("/v1/projects").await.ok(200);
    let list = text(org_key(&s, &["list"]));
    let fields: Vec<&str> = list.split_whitespace().collect();
    let (org, leaked) = (fields[0], fields[2]);

    let new = text(org_key(&s, &["create", "--organization", org]));
    let new = Api::new(&s.base, new.trim());
    let started = Instant::now();
    text(org_key(&s, &["revoke", leaked]));
    while s.org.get("/v1/projects").await.status != 401 {
        assert!(started.elapsed() < Duration::from_secs(12), "the leaked key still works");
        sleep(Duration::from_millis(200)).await;
    }
    println!("AUD-11: the leaked key is refused {:?} after it was revoked", started.elapsed());
    let log = new.get("/v1/audit-logs").await.ok(200);
    let actions: Vec<_> = log["entries"].as_array().unwrap().iter().map(|e| e["action"].as_str().unwrap()).collect();
    assert_eq!(actions, ["org_key.revoke", "org_key.create"]);
    assert!(!org_key(&s, &["revoke", leaked]).status.success(), "only once");
}

#[tokio::test(flavor = "multi_thread")]
async fn aud_12_a_key_can_have_an_end() {
    let s = Stack::start(0).await;
    let a = s.project("a").await;
    let create =
        async |secs: i64| a.post("/v1/keys", json!({ "name": "ci", "role": "reader", "expires_in_secs": secs })).await;
    for bad in [0, -1, i64::MAX] {
        create(bad).await.fails(400, "INVALID_REQUEST");
    }
    let made = create(5).await.ok(201);
    let key = Api::new(&s.base, made["key"].as_str().unwrap());
    key.get("/v1/datasets").await.ok(200);

    // The old secret keeps its own end even if the rotation allows it a week.
    let rotate = format!("/v1/keys/{}/rotate", made["id"].as_str().unwrap());
    let rotated = a.post(&rotate, json!({ "overlap_secs": 600 })).await.ok(200);
    let new = Api::new(&s.base, rotated["key"].as_str().unwrap());
    new.get("/v1/datasets").await.ok(200);
    sleep(Duration::from_secs(6)).await;
    let (old, new) = (key.get("/v1/datasets").await.status, new.get("/v1/datasets").await.status);
    println!("AUD-12: a key for 5 s after 6 s: old secret {old}, new secret {new}");
    assert_eq!((old.as_u16(), new.as_u16()), (401, 401));
}

/// An end date has to hold for whoever has the key, so it must not be possible to get around it.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_with_an_end_makes_nothing_that_works_for_longer() {
    let s = Stack::start(0).await;
    let a = s.project("a").await;
    let key = |name, secs: Option<i64>| json!({ "name": name, "role": "admin", "expires_in_secs": secs });
    let forever = a.post("/v1/keys", key("service", None)).await.ok(201);
    let made = a.post("/v1/keys", key("person", Some(3600))).await.ok(201);
    let person = Api::new(&s.base, made["key"].as_str().unwrap());
    let rotate = |of: &serde_json::Value| format!("/v1/keys/{}/rotate", of["id"].as_str().unwrap());

    for longer in [None, Some(7200)] {
        person.post("/v1/keys", key("x", longer)).await.fails(403, "PERMISSION_DENIED");
    }
    for target in [&forever, &made] {
        person.post(&rotate(target), json!({ "overlap_secs": 0 })).await.fails(403, "PERMISSION_DENIED");
    }
    let short = person.post("/v1/keys", key("short", Some(60))).await.ok(201);
    person.post(&rotate(&short), json!({ "overlap_secs": 0 })).await.ok(200);

    // How long the old secret works is a decision, not a default that someone finds out later.
    a.post(&rotate(&forever), json!({})).await.fails(400, "INVALID_REQUEST");
    // During the overlap the old secret has an end too.
    let new = a.post(&rotate(&forever), json!({ "overlap_secs": 600 })).await.ok(200);
    let old = Api::new(&s.base, forever["key"].as_str().unwrap());
    old.get("/v1/keys").await.ok(200);
    old.post("/v1/keys", key("x", None)).await.fails(403, "PERMISSION_DENIED");
    Api::new(&s.base, new["key"].as_str().unwrap()).post("/v1/keys", key("y", None)).await.ok(201);
}

/// Found in the fix of AUD-03 by the red team run.
#[tokio::test(flavor = "multi_thread")]
async fn aud_15_a_few_projects_cannot_block_the_requests_of_others() {
    let s = Stack::start(0).await;
    let other = s.project("other").await;
    let body = vec![b' '; 50_000];
    let mut open = vec![];
    for p in 0..6 {
        let a = s.project(&format!("p{p}")).await;
        open.extend(join_all((0..20).map(|_| unfinished_post(&a, "/v1/queries", &body, 2_000_001))).await);
    }
    sleep(Duration::from_millis(500)).await;
    let started = Instant::now();
    let small = other.post("/v1/queries", json!({ "sql": "SELECT 1" })).await;
    println!(
        "AUD-15: a short request while 6 projects send 120 long ones: {} in {:?}",
        small.status,
        started.elapsed()
    );
    small.ok(202);
    assert!(started.elapsed() < Duration::from_secs(1));
    other.post("/v1/queries", json!({ "sql": long_sql(1) })).await.ok(202);
    drop(open);
}

/// Found by the red team run: Prometheus computes an increase only from a second value on, so the
/// first wave of an attack is invisible when a counter does not exist before it.
#[tokio::test(flavor = "multi_thread")]
async fn aud_16_counters_behind_alerts_exist_before_the_first_event() {
    let s = Stack::start(0).await;
    sleep(Duration::from_secs(1)).await; // until the first round of housekeeping
    let metrics = s.metrics().await;
    let alerts = include_str!("../../../deploy/alerts.yml");
    let used: std::collections::BTreeSet<_> = alerts
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|w| w.starts_with("aqs_") && w.ends_with("_total") && *w != "aqs_http_requests_total")
        .collect();
    let missing: Vec<_> = used.iter().filter(|n| !metrics.contains(&format!("\n{n}"))).collect();
    println!("AUD-16: {} of {} counters are missing at the start: {missing:?}", missing.len(), used.len());
    assert!(used.len() > 8 && missing.is_empty());
}
