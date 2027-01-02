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
    assert_eq!(reader.get("/v1/datasets").await.ok(200), json!({ "datasets": [], "next": null }));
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
    s.org.get(&format!("/v1/projects/{}/quotas", Uuid::new_v4())).await.fails(404, "NOT_FOUND");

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

/// Every operation in the contract, with every kind of key. An operation that is missing
/// here fails the test, so a new endpoint cannot skip this decision.
#[tokio::test(flavor = "multi_thread")]
async fn every_operation_checks_the_role() {
    // The roles whose requests pass the role check. A dataset needs a grant too, so writers
    // and readers without one get 403 or 404 there: they are not listed.
    const ANYONE: &[&str] = &["admin", "writer", "reader"];
    let table: &[(&str, &str, &[&str])] = &[
        ("GET", "/v1/queries", ANYONE),
        ("POST", "/v1/queries", ANYONE),
        ("GET", "/v1/queries/{id}", &["admin"]),
        ("DELETE", "/v1/queries/{id}", &["admin"]),
        ("POST", "/v1/queries/{id}/cancel", &["admin"]),
        ("GET", "/v1/queries/{id}/results", &["admin"]),
        ("GET", "/v1/datasets", ANYONE),
        ("POST", "/v1/datasets", &["admin", "writer"]),
        ("GET", "/v1/datasets/{name}", &["admin"]),
        ("DELETE", "/v1/datasets/{name}", &["admin"]),
        ("GET", "/v1/datasets/{name}/files", &["admin"]),
        ("PUT", "/v1/datasets/{name}/files/{filename}", &["admin"]),
        ("DELETE", "/v1/datasets/{name}/files/{filename}", &["admin"]),
        ("GET", "/v1/datasets/{name}/versions", &["admin"]),
        ("POST", "/v1/datasets/{name}/versions", &["admin"]),
        ("GET", "/v1/datasets/{name}/versions/{version}", &["admin"]),
        ("POST", "/v1/datasets/{name}/versions/{version}/restore", &["admin"]),
        ("GET", "/v1/datasets/{name}/grants", &["admin"]),
        ("PUT", "/v1/datasets/{name}/grants", &["admin"]),
        ("DELETE", "/v1/datasets/{name}/grants/{grant_id}", &["admin"]),
        ("GET", "/v1/keys", &["admin"]),
        ("POST", "/v1/keys", &["admin"]),
        ("DELETE", "/v1/keys/{id}", &["admin"]),
        ("POST", "/v1/keys/{id}/rotate", &["admin"]),
        ("GET", "/v1/limits", ANYONE),
        ("GET", "/v1/quotas", ANYONE),
        ("GET", "/v1/projects/{id}/quotas", &["org"]),
        ("GET", "/v1/usage", &["admin"]),
        ("GET", "/v1/audit-logs", &["admin", "org"]),
        ("GET", "/v1/projects", &["org"]),
        ("POST", "/v1/projects", &["org"]),
        ("GET", "/v1/projects/{id}/limits", &["org"]),
        ("PUT", "/v1/projects/{id}/limits", &["org"]),
    ];
    let spec: serde_json::Value = serde_json::from_str(include_str!("../../../docs/openapi.json")).unwrap();
    let mut documented: Vec<_> = spec["paths"]
        .as_object()
        .unwrap()
        .iter()
        .flat_map(|(p, ops)| ops.as_object().unwrap().keys().map(move |m| format!("{} {p}", m.to_uppercase())))
        .collect();
    let mut listed: Vec<_> = table.iter().map(|(m, p, _)| format!("{m} {p}")).collect();
    documented.sort();
    listed.sort();
    assert_eq!(documented, listed);

    let s = Stack::start(1).await;
    let admin = s.project("a").await;
    let (writer, _) = admin.new_key("writer").await;
    let (reader, _) = admin.new_key("reader").await;
    let stranger = s.project("b").await;
    let nobody = Api::new(&s.base, "aqs_000000000000_not-a-key");
    for p in [&admin, &stranger] {
        s.set_limits(p, json!({ "requests_per_second": 1000, "request_burst": 5000 })).await;
    }
    let limits = admin.get("/v1/limits").await.ok(200);

    for (method, path, allowed) in table {
        let method = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
        for (who, key) in [
            ("admin", &admin),
            ("writer", &writer),
            ("reader", &reader),
            ("org", &s.org),
            ("stranger", &stranger),
            ("nobody", &nobody),
        ] {
            // Fresh things each time: some of the requests delete them.
            let name = format!("d{}", Uuid::new_v4().simple());
            if path.contains("{name}") {
                admin.dataset(&name, "a.parquet", parquet("a", 0, 1)).await;
                admin.upload(&name, "b.parquet", parquet("b", 0, 1)).await.ok(201);
            }
            let grant = json!({ "role": "reader", "permission": "read" });
            let id = if path.contains("/queries/") {
                admin.query("SELECT 1").await["id"].as_str().unwrap().to_owned()
            } else if path.contains("/keys/") {
                admin.new_key("reader").await.1
            } else {
                admin.project.to_string()
            };
            let mut grant_id = String::new();
            if path.contains("{grant_id}") {
                let g =
                    admin.send(reqwest::Method::PUT, &format!("/v1/datasets/{name}/grants"), Some(grant.clone())).await;
                grant_id = g.ok(200)["id"].as_str().unwrap().to_owned();
            }
            let url = path
                .replace("{id}", &id)
                .replace("{name}", &name)
                .replace("{filename}", "b.parquet")
                .replace("{version}", "1")
                .replace("{grant_id}", &grant_id);
            let fresh = format!("n{}", Uuid::new_v4().simple());
            let body = match (method.as_str(), *path) {
                ("POST", "/v1/queries") => Some(json!({ "sql": "SELECT 1" })),
                ("POST", "/v1/datasets" | "/v1/projects") => Some(json!({ "name": fresh })),
                ("POST", "/v1/keys") => Some(json!({ "name": fresh, "role": "reader" })),
                ("PUT", "/v1/datasets/{name}/grants") => Some(grant),
                ("PUT", "/v1/projects/{id}/limits") => Some(limits.clone()),
                ("POST", "/v1/keys/{id}/rotate") => Some(json!({ "overlap_secs": 0 })),
                ("POST", _) => Some(json!({})),
                _ => None,
            };
            let status = if path.ends_with("{filename}") && method == reqwest::Method::PUT {
                key.upload(&name, "c.parquet", parquet("c", 0, 1)).await.status.as_u16()
            } else {
                key.send(method.clone(), &url, body).await.status.as_u16()
            };
            let on_a_thing = path.contains('{');
            let ok = match who {
                "nobody" => status == 401,
                // A project admin elsewhere: own collections work, others' things do not exist.
                "stranger" if on_a_thing => status == 404 || (status == 403 && path.contains("/projects/")),
                "stranger" => allowed.contains(&"admin") == (status < 300),
                who if allowed.contains(&who) => status < 300,
                _ => status == 403 || (status == 404 && on_a_thing),
            };
            assert!(ok, "{method} {path} as {who}: {status}");
        }
    }
}
