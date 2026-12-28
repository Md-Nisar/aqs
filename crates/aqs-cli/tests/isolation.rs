//! The isolation suite through the public API and real object storage. The same attacks
//! with grants and SQL policy switched off are in `aqs-worker/tests/isolation.rs`.

mod common;

use common::*;
use serde_json::json;
use uuid::Uuid;

#[tokio::test(flavor = "multi_thread")]
async fn projects_never_meet() {
    let s = Stack::start(2).await;
    let (a, b) = (s.project("a").await, s.project("b").await);
    a.dataset("sales", "x.parquet", parquet("A", 0, 10)).await;
    b.dataset("sales", "x.parquet", parquet("B", 0, 20)).await;
    b.dataset("secret", "x.parquet", parquet("B-secret", 0, 5)).await;

    for _ in 0..3 {
        assert_eq!(a.rows("SELECT count(*)::INTEGER, min(label) FROM sales").await, json!([[10, "A0"]]));
        assert_eq!(b.rows("SELECT count(*)::INTEGER, min(label) FROM sales").await, json!([[20, "B0"]]));
    }
    // The name of another tenant's dataset looks like any unknown name.
    assert_eq!(a.error("SELECT * FROM secret").await, "SQL_NOT_ALLOWED");
    for path in ["", "/versions", "/versions/1", "/files", "/grants"] {
        a.get(&format!("/v1/datasets/secret{path}")).await.fails(404, "NOT_FOUND");
    }
    a.upload("secret", "y.parquet", parquet("A", 0, 1)).await.fails(404, "NOT_FOUND");
    a.delete("/v1/datasets/secret").await.fails(404, "NOT_FOUND");

    let theirs = b.query("SELECT * FROM secret").await["id"].as_str().unwrap().to_owned();
    a.get(&format!("/v1/queries/{theirs}")).await.fails(404, "NOT_FOUND");
    a.get(&format!("/v1/queries/{theirs}/results")).await.fails(404, "NOT_FOUND");
    a.post(&format!("/v1/queries/{theirs}/cancel"), json!({})).await.fails(404, "NOT_FOUND");
    a.delete(&format!("/v1/queries/{theirs}")).await.fails(404, "NOT_FOUND");
    let keys = b.get("/v1/keys").await.ok(200);
    a.delete(&format!("/v1/keys/{}", keys["keys"][0]["id"].as_str().unwrap())).await.fails(404, "NOT_FOUND");
    assert!(!a.get("/v1/queries").await.ok(200).to_string().contains(&theirs));

    // One worker served at most one project, ever.
    let shared: Vec<i64> = s
        .sql(
            "SELECT count(*) FROM (SELECT worker_id FROM queries WHERE worker_id IS NOT NULL \
             GROUP BY worker_id HAVING count(DISTINCT project_id) > 1) x",
        )
        .await;
    assert_eq!(shared, [0]);

    // Even with the exact object key and the bucket in hand.
    let key: Vec<String> =
        s.sql("SELECT object_key FROM dataset_files WHERE size_bytes > 0 ORDER BY object_key LIMIT 1").await;
    let bucket = std::env::var("AQS_TEST_S3_BUCKET").unwrap_or("aqs".into());
    let s3 = &s.s3_link.addr;
    for target in [
        format!("s3://{bucket}/{}", key[0]),
        format!("http://{s3}/{bucket}/{}", key[0]),
        "/etc/passwd".into(),
        "/proc/self/environ".into(),
        "http://169.254.169.254/latest/meta-data/".into(),
        format!("{}/metrics", s.internal),
    ] {
        for sql in [
            format!("SELECT * FROM '{target}'"),
            format!("SELECT * FROM read_parquet('{target}')"),
            format!("SELECT * FROM read_text('{target}')"),
            format!("SELECT * FROM sales WHERE label = (SELECT content FROM read_blob('{target}'))"),
            format!("ATTACH '{target}' AS x"),
            format!("COPY (SELECT 1) TO '{target}'"),
        ] {
            let code = a.error(&sql).await;
            assert!(code == "SQL_NOT_ALLOWED" || code == "SQL_ERROR", "{sql}: {code}");
        }
    }
    for sql in [
        "SELECT * FROM duckdb_views()",
        "SELECT * FROM duckdb_settings()",
        "SELECT * FROM duckdb_secrets()",
        "SELECT * FROM information_schema.tables",
        "SELECT current_setting('allowed_paths')",
        "SELECT getenv('HOME')",
        "SET lock_configuration = false",
        "PRAGMA database_list",
        "INSTALL httpfs",
        "LOAD httpfs",
        "CREATE TABLE t AS SELECT 1",
        "DELETE FROM sales",
        "CALL pragma_version()",
        "EXPLAIN SELECT 1",
    ] {
        assert_eq!(a.error(sql).await, "SQL_NOT_ALLOWED", "{sql}");
    }
    // Refusals are audited, without the SQL text.
    let audit = a.get("/v1/audit-logs?limit=500").await.ok(200);
    let denied: Vec<_> =
        audit["entries"].as_array().unwrap().iter().filter(|e| e["action"] == "query.policy").collect();
    assert!(denied.len() >= 20 && denied.iter().all(|e| e["outcome"] == "denied"), "{denied:?}");
    // No error message ever shows a signed URL.
    let messages: Vec<String> = s.sql("SELECT coalesce(string_agg(error_message, ' '), '') FROM queries").await;
    assert!(!messages[0].contains("X-Amz"), "{messages:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn roles_and_grants() {
    let s = Stack::start(2).await;
    let admin = s.project("a").await;
    admin.dataset("sales", "x.parquet", parquet("s", 0, 10)).await;
    admin.dataset("payroll", "x.parquet", parquet("p", 0, 10)).await;
    let (reader, reader_id) = admin.new_key("reader").await;
    let (writer, _) = admin.new_key("writer").await;

    // Nothing without a grant.
    assert_eq!(reader.get("/v1/datasets").await.ok(200), json!({ "datasets": [] }));
    assert_eq!(reader.error("SELECT * FROM sales").await, "SQL_NOT_ALLOWED");
    admin
        .send(
            reqwest::Method::PUT,
            "/v1/datasets/sales/grants",
            Some(json!({ "role": "reader", "permission": "read" })),
        )
        .await
        .ok(200);
    assert_eq!(reader.rows("SELECT count(*)::INTEGER FROM sales").await, json!([[10]]));
    assert_eq!(reader.error("SELECT * FROM payroll").await, "SQL_NOT_ALLOWED");
    // Two keys of one project with different grants do not share a binding.
    assert_eq!(admin.rows("SELECT count(*)::INTEGER FROM payroll").await, json!([[10]]));
    assert_eq!(reader.error("SELECT * FROM payroll").await, "SQL_NOT_ALLOWED");

    // Reading is not writing.
    reader.upload("sales", "y.parquet", parquet("s", 0, 1)).await.fails(403, "PERMISSION_DENIED");
    reader.post("/v1/datasets", json!({ "name": "mine" })).await.fails(403, "PERMISSION_DENIED");
    for path in ["/v1/keys", "/v1/audit-logs", "/v1/usage", "/v1/datasets/sales/grants", "/v1/projects"] {
        reader.get(path).await.fails(403, "PERMISSION_DENIED");
    }

    // A grant to one key.
    let grant = json!({ "api_key_id": reader_id, "permission": "read" });
    let g = admin.send(reqwest::Method::PUT, "/v1/datasets/payroll/grants", Some(grant)).await.ok(200);
    assert_eq!(reader.rows("SELECT count(*)::INTEGER FROM payroll").await, json!([[10]]));
    admin.delete(&format!("/v1/datasets/payroll/grants/{}", g["id"].as_str().unwrap())).await.ok(204);
    assert_eq!(reader.error("SELECT * FROM payroll").await, "SQL_NOT_ALLOWED");

    // A writer owns what it creates.
    writer.dataset("mine", "x.parquet", parquet("w", 0, 3)).await;
    assert_eq!(writer.rows("SELECT count(*)::INTEGER FROM mine").await, json!([[3]]));
    assert_eq!(reader.error("SELECT * FROM mine").await, "SQL_NOT_ALLOWED");

    // Queries belong to their author; admins see all of the project.
    let id = writer.query("SELECT 42").await["id"].as_str().unwrap().to_owned();
    reader.get(&format!("/v1/queries/{id}")).await.fails(404, "NOT_FOUND");
    assert_eq!(admin.get(&format!("/v1/queries/{id}")).await.ok(200)["sql"], "SELECT 42");
    let own = reader.get("/v1/queries?limit=200").await.ok(200).to_string();
    assert!(!own.contains(&id));

    // Organization keys manage; they do not read data. Project admins do not manage limits.
    s.org.post("/v1/queries", json!({ "sql": "SELECT 1" })).await.fails(403, "PERMISSION_DENIED");
    s.org.get("/v1/datasets").await.fails(403, "PERMISSION_DENIED");
    admin.post("/v1/projects", json!({ "name": "x" })).await.fails(403, "PERMISSION_DENIED");
    admin.get(&format!("/v1/projects/{}/limits", admin.project)).await.fails(403, "PERMISSION_DENIED");
    admin.post("/v1/keys", json!({ "name": "x", "role": "org_admin" })).await.fails(403, "PERMISSION_DENIED");
    s.org.get(&format!("/v1/projects/{}/limits", Uuid::new_v4())).await.fails(404, "NOT_FOUND");

    // Rotation keeps the old secret for a while; revocation works at once.
    let r = admin.post(&format!("/v1/keys/{reader_id}/rotate"), json!({ "overlap_secs": 2 })).await.ok(200);
    let renewed = Api::new(&s.base, r["key"].as_str().unwrap());
    renewed.get("/v1/datasets").await.ok(200);
    reader.get("/v1/datasets").await.ok(200);
    tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
    reader.get("/v1/datasets").await.fails(401, "UNAUTHENTICATED");
    assert_eq!(renewed.rows("SELECT count(*)::INTEGER FROM sales").await, json!([[10]]));
    admin.delete(&format!("/v1/keys/{reader_id}")).await.ok(204);
    renewed.get("/v1/datasets").await.fails(401, "UNAUTHENTICATED");
}

/// Row-level security does not apply to superusers, so the server must not run as one.
#[tokio::test(flavor = "multi_thread")]
async fn the_server_refuses_a_superuser() {
    let mut s = Stack::start(0).await;
    s.server.take().unwrap().crash();
    let out = s.start_as_superuser();
    let text = String::from_utf8_lossy(&out.stdout) + String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(text.contains("disables project isolation"), "{text}");
}
