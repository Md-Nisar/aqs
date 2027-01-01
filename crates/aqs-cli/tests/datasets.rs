mod common;

use common::*;
use reqwest::Method;
use serde_json::json;
use std::time::{Duration, Instant};

#[tokio::test(flavor = "multi_thread")]
async fn versions_csv_and_bad_files() {
    let s = Stack::start(2).await;
    let a = s.project("a").await;
    a.post("/v1/datasets", json!({ "name": "Bad Name" })).await.fails(400, "INVALID_REQUEST");
    a.post("/v1/datasets", json!({ "name": "t", "description": "test" })).await.ok(201);
    a.post("/v1/datasets", json!({ "name": "t" })).await.fails(409, "CONFLICT");
    a.post("/v1/datasets/t/versions", json!({})).await.fails(409, "CONFLICT");
    a.upload("t", "x.txt", vec![1]).await.fails(400, "INVALID_REQUEST");
    a.upload("t", ".parquet", vec![1]).await.fails(400, "INVALID_REQUEST");
    a.upload("t", ".csv", vec![1]).await.fails(400, "INVALID_REQUEST");
    a.upload("t", "a%2Fb.csv", vec![1]).await.fails(400, "INVALID_REQUEST");

    // CSV becomes Parquet with inferred types.
    let csv = "id,label,day,price\n1,one,2026-01-01,1.5\n2,\"two, too\",2026-01-02,\n";
    a.upload("t", "données 1.csv", csv.into()).await.ok(201);
    assert_eq!(a.get("/v1/datasets/t/files").await.ok(200)["files"][0]["filename"], "données 1.csv");
    let v = a.commit("t", "replace").await;
    assert_eq!((&v["version"], &v["row_count"]), (&json!(1), &json!(2)));
    let types: Vec<_> = v["columns"].as_array().unwrap().iter().map(|c| c["type"].as_str().unwrap()).collect();
    assert_eq!(types, ["BIGINT", "VARCHAR", "DATE", "DOUBLE"]);
    assert_eq!(
        a.rows("SELECT * FROM t ORDER BY id").await,
        json!([["1", "one", "2026-01-01", 1.5], ["2", "two, too", "2026-01-02", null]])
    );
    assert_eq!(a.get("/v1/datasets/t/files").await.ok(200), json!({ "files": [], "next": null }));

    // Append keeps old files; replace drops them. Old and new versions stay listed.
    a.upload("t", "b.csv", "id,label,day,price\n3,x,2026-01-03,3\n".into()).await.ok(201);
    assert_eq!(a.commit("t", "append").await["row_count"], 3);
    assert_eq!(a.rows("SELECT count(*)::INTEGER FROM t").await, json!([[3]]));
    a.upload("t", "c.parquet", parquet("c", 0, 50)).await.ok(201);
    a.commit("t", "replace").await;
    assert_eq!(a.rows("SELECT count(*)::INTEGER FROM t").await, json!([[50]]));
    let v = a.get("/v1/datasets/t/versions").await.ok(200);
    assert_eq!(v["versions"].as_array().unwrap().len(), 3);
    assert_eq!(a.get("/v1/datasets/t/versions/2").await.ok(200)["files"].as_array().unwrap().len(), 2);

    // CSV files get types that fit all of them, or those of the files they join.
    a.post("/v1/datasets", json!({ "name": "prices" })).await.ok(201);
    a.upload("prices", "1.csv", "id,p\n1,3\n".into()).await.ok(201);
    a.upload("prices", "2.csv", "id,p\n2,3.5\n".into()).await.ok(201);
    assert_eq!(a.commit("prices", "replace").await["columns"][1]["type"], "DOUBLE");
    a.upload("prices", "3.csv", "id,p\n3,4\n".into()).await.ok(201);
    a.commit("prices", "append").await;
    assert_eq!(a.rows("SELECT sum(p) FROM prices").await, json!([[10.5]]));

    // Bad files fail the version; the current one stays, and the uploads can be fixed.
    let commit = |mode: &'static str| {
        let a = a.clone();
        async move { a.post("/v1/datasets/t/versions", json!({ "mode": mode, "wait_ms": 30000 })).await.ok(200) }
    };
    let mut broken = parquet("c", 0, 5000);
    let half = broken.len() / 2;
    broken.truncate(half);
    a.upload("t", "d.parquet", broken).await.ok(201);
    let v = commit("append").await;
    assert_eq!((&v["state"], &v["error_code"]), (&json!("FAILED"), &json!("INVALID_DATA")), "{v}");
    assert!(v["error_message"].as_str().unwrap().contains("d.parquet"), "{v}");
    assert_eq!(a.rows("SELECT count(*)::INTEGER FROM t").await, json!([[50]]));
    a.upload("t", "d.parquet", b"not parquet at all".to_vec()).await.ok(201);
    assert_eq!(commit("append").await["state"], "FAILED");
    // Another schema does not fit.
    a.upload("t", "d.parquet", parquet("c", 50, 10)).await.ok(201);
    a.upload("t", "e.csv", "other\n1\n".into()).await.ok(201);
    assert!(commit("append").await["error_message"].as_str().unwrap().contains("e.csv"));
    a.delete("/v1/datasets/t/files/e.csv").await.ok(204);
    assert_eq!(commit("append").await["row_count"], 60);

    a.delete("/v1/datasets/t").await.ok(204);
    a.get("/v1/datasets/t").await.fails(404, "NOT_FOUND");
    assert_eq!(a.error("SELECT * FROM t").await, "SQL_NOT_ALLOWED");
    a.dataset("t", "n.parquet", parquet("n", 0, 1)).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_running_query_keeps_its_version_and_deletes_wait() {
    let s =
        Stack::with(2, &[("AQS_RETENTION__DATASET_GRACE_SECS", "3"), ("AQS_UPLOADS__MAX_FILE_BYTES", "3000000")]).await;
    let a = s.project("a").await;
    a.dataset("t", "a.parquet", parquet("a", 0, 1000)).await;
    let id =
        a.submit("SELECT count(*)::INTEGER FROM t x, t y, range(20000) z WHERE x.id * y.id * z.range % 7 <> 1").await;
    a.wait_state(&id, "RUNNING").await;
    a.upload("t", "b.parquet", parquet("b", 0, 5)).await.ok(201);
    a.commit("t", "replace").await;
    assert_eq!(a.rows("SELECT count(*)::INTEGER FROM t").await, json!([[5]]));
    let v = a.get(&format!("/v1/queries/{id}")).await.ok(200);
    a.post(&format!("/v1/queries/{id}/cancel"), json!({})).await;
    a.wait_final(&id).await;
    assert_eq!(v["state"], "RUNNING", "the query should still have been running: {v}");

    a.upload("t", "big.csv", vec![b'x'; 3_000_001]).await.fails(413, "PAYLOAD_TOO_LARGE");
    a.delete("/v1/datasets/t").await.ok(204);
    let kept: Vec<bool> = s.sql("SELECT purged_at IS NULL FROM datasets").await;
    assert_eq!(kept, [true], "running queries still need the files");
    tokio::time::sleep(Duration::from_secs(6)).await;
    let gone: Vec<bool> = s.sql("SELECT purged_at IS NOT NULL FROM datasets").await;
    assert_eq!(gone, [true]);
    let due: Vec<i64> = s.sql("SELECT count(*) FROM object_deletions").await;
    assert_eq!(due, [0]);
}

/// Replaced versions can be restored for a while. Then their files go, except those that a
/// kept version uses too.
#[tokio::test(flavor = "multi_thread")]
async fn replaced_versions_can_be_restored_until_their_files_go() {
    let settings = [("AQS_RETENTION__DATASET_GRACE_SECS", "1"), ("AQS_RETENTION__REPLACED_VERSIONS_SECS", "1000")];
    let mut s = Stack::with(2, &settings).await;
    let a = s.project("a").await;
    let count = "SELECT count(*)::INTEGER FROM t";
    let restore = |v: i32| {
        let a = a.clone();
        async move { a.post(&format!("/v1/datasets/t/versions/{v}/restore"), json!({})).await }
    };
    // Version 2 shares the file of version 1; version 4 failed; version 5 joins version 2 to a file.
    a.dataset("t", "1.parquet", parquet("t", 0, 1)).await;
    a.upload("t", "2.csv", "id,label\n1,x\n2,y\n".into()).await.ok(201);
    a.commit("t", "append").await;
    a.upload("t", "3.parquet", parquet("t", 0, 10)).await.ok(201);
    a.commit("t", "replace").await;
    a.upload("t", "4.parquet", b"not parquet".to_vec()).await.ok(201);
    let v = a.post("/v1/datasets/t/versions", json!({ "wait_ms": 30000 })).await.ok(200);
    assert_eq!(v["state"], "FAILED");
    a.delete("/v1/datasets/t/files/4.parquet").await.ok(204);
    s.assert_no_stray_objects(&a).await;
    assert_eq!(s.objects(&a).await.iter().filter(|k| k.contains("/d/")).count(), 3);

    let (reader, id) = a.new_key("reader").await;
    let grant = json!({ "api_key_id": id, "permission": "read" });
    a.send(Method::PUT, "/v1/datasets/t/grants", Some(grant)).await.ok(200);
    reader.post("/v1/datasets/t/versions/2/restore", json!({})).await.fails(403, "PERMISSION_DENIED");
    restore(4).await.fails(409, "CONFLICT");
    restore(9).await.fails(404, "NOT_FOUND");
    let v = restore(2).await.ok(200);
    assert!(v["replaced_at"].is_null() && v["restorable_until"].is_null(), "{v}");
    assert_eq!(a.rows(count).await, json!([[3]]));
    restore(2).await.ok(200);
    a.upload("t", "5.parquet", parquet("t", 0, 100)).await.ok(201);
    assert_eq!(a.commit("t", "append").await["row_count"], 103, "it appends to the restored version");
    restore(3).await.ok(200);
    assert_eq!(a.rows(count).await, json!([[10]]));
    restore(2).await.ok(200);
    let audit = a.get("/v1/audit-logs").await.ok(200).to_string();
    assert!(audit.contains("dataset.restore"), "{audit}");

    // The time is up for versions 1, 3 and 5, while 2 is the current one.
    let all = a.get("/v1/datasets/t/versions").await.ok(200);
    let of = |all: &serde_json::Value, v: usize| all["versions"][5 - v].clone();
    assert!(of(&all, 1)["restorable_until"].is_string() && of(&all, 2)["restorable_until"].is_null(), "{all}");
    s.restart_with(&[("AQS_RETENTION__REPLACED_VERSIONS_SECS", "1")]).await;
    let until = Instant::now() + Duration::from_secs(20);
    while s.objects(&a).await.iter().filter(|k| k.contains("/d/")).count() != 2 {
        assert!(Instant::now() < until, "{:?}", s.objects(&a).await);
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(a.rows(count).await, json!([[3]]), "both files of version 2 are still there");
    let all = a.get("/v1/datasets/t/versions").await.ok(200);
    for v in [1, 3, 5] {
        assert!(of(&all, v)["files_deleted_at"].is_string(), "{all}");
        restore(v as i32).await.fails(409, "CONFLICT");
    }
    assert_eq!((&of(&all, 3)["row_count"], &of(&all, 3)["state"]), (&json!(10), &json!("READY")), "history stays");
    s.assert_no_stray_objects(&a).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn many_files_and_concurrent_commits() {
    let s = Stack::start(2).await;
    let a = s.project("a").await;
    a.post("/v1/datasets", json!({ "name": "m" })).await.ok(201);
    let uploads: Vec<_> = (0..40)
        .map(|i| {
            let a = a.clone();
            tokio::spawn(async move {
                a.upload("m", &format!("{i}.parquet"), parquet("m", i * 10, 10)).await.ok(201);
            })
        })
        .collect();
    for u in uploads {
        u.await.unwrap();
    }
    let body = json!({ "wait_ms": 30000 });
    let (x, y) =
        tokio::join!(a.post("/v1/datasets/m/versions", body.clone()), a.post("/v1/datasets/m/versions", body.clone()));
    let mut status = [x.status.as_u16(), y.status.as_u16()];
    status.sort_unstable();
    assert_eq!(status, [200, 409]);
    let v = a.query("SELECT count(DISTINCT id)::INTEGER, sum(id)::INTEGER FROM m").await;
    assert_eq!(Api::rows_of(&v), json!([[400, 79800]]));
    let r = Api::finish(a.request(Method::GET, "/v1/openapi.json")).await.ok(200);
    assert!(r["paths"]["/v1/queries"].is_object());
}

/// Damaged files may fail or even crash an engine, but only their own job.
#[tokio::test(flavor = "multi_thread")]
async fn damaged_files_never_hurt_the_service() {
    let s = Stack::start(2).await;
    let a = s.project("a").await;
    for name in ["d", "csv"] {
        a.post("/v1/datasets", json!({ "name": name })).await.ok(201);
    }
    let good = parquet("some text ", 0, 3000);
    let table: String = (0..3000).map(|i| format!("{i},\"text {i}\",{}.5,2026-01-02\n", i % 7)).collect();
    let table = format!("id,label,amount,day\n{table}").into_bytes();
    // A fixed sequence, so that a failure can be repeated. Nightly runs choose another one.
    let mut seed: u64 = env("FUZZ_SEED", "42").parse().unwrap();
    let limit = Duration::from_secs(env("FUZZ_SECONDS", "0").parse().unwrap());
    println!("FUZZ_SEED={seed}");
    let started = Instant::now();
    let mut next = |n: usize| {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (seed >> 33) as usize % n
    };
    let (mut ready, mut failed) = (0, 0);
    for round in 0.. {
        if round >= 24 && started.elapsed() >= limit {
            break;
        }
        if round % 4 == 3 {
            let mut f = table.clone();
            for _ in 0..=next(6) {
                let at = next(f.len());
                match next(4) {
                    0 => f[at] = next(256) as u8,
                    1 => f.truncate(at.max(1)),
                    2 => f.insert(at, b"\"\n\r,;\\\0\xff"[next(8)]),
                    _ => f.extend_from_within(at..(at + next(5000)).min(f.len())),
                }
            }
            a.upload("csv", "f.csv", f).await.ok(201);
            let v = a.post("/v1/datasets/csv/versions", json!({ "wait_ms": 30000 })).await.ok(200);
            assert!(v["state"] == "READY" || v["error_code"] != "INTERNAL", "round {round}: {v}");
            continue;
        }
        let mut f = good.clone();
        let footer = f.len() - 700;
        for _ in 0..=next(4) {
            // Mostly in the metadata, which has the most to go wrong.
            let at = if round % 3 == 0 { next(f.len()) } else { footer + next(692) };
            f[at] = next(256) as u8;
        }
        a.upload("d", "f.parquet", f).await.ok(201);
        let v = a.post("/v1/datasets/d/versions", json!({ "wait_ms": 30000 })).await.ok(200);
        if v["state"] == "READY" {
            ready += 1;
            let q = a.query("SELECT count(*), min(id), max(label), sum(length(label)) FROM d").await;
            assert!(is_final(&q), "{q}");
        } else {
            failed += 1;
            assert!(v["error_code"] != "INTERNAL", "round {round}: {v}");
        }
    }
    println!("ready {ready}, failed {failed}");
    assert!(ready > 0 && failed > 0);
    a.upload("d", "f.parquet", good).await.ok(201);
    a.commit("d", "replace").await;
    assert_eq!(a.rows("SELECT count(*)::INTEGER FROM d").await, json!([[3000]]));
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_and_interrupted_uploads_leave_nothing_behind() {
    let s = Stack::with(1, &[("AQS_UPLOADS__IDLE_TIMEOUT_SECS", "8")]).await;
    let a = s.project("a").await;
    a.post("/v1/datasets", json!({ "name": "t" })).await.ok(201);
    // The first file is converted before the second one fails.
    let good: String = "a,b\n".to_owned() + &"1,x\n".repeat(30_000);
    let bad = good.clone() + "not a number,x\n";
    a.upload("t", "1.csv", good.clone().into()).await.ok(201);
    a.upload("t", "2.csv", bad.into()).await.ok(201);
    let v = a.post("/v1/datasets/t/versions", json!({ "wait_ms": 30000 })).await.ok(200);
    assert_eq!((&v["state"], &v["error_code"]), (&json!("FAILED"), &json!("INVALID_DATA")), "{v}");
    s.assert_no_stray_objects(&a).await;

    // Uploads that stall: at most 8 at once, and not for long.
    let stalled = |i: usize| {
        let (first, never) = (bytes::Bytes::from(vec![b'x'; 100_000]), std::future::pending());
        let body = futures_util::stream::once(async { Ok::<_, std::io::Error>(first) });
        let body = futures_util::StreamExt::chain(body, futures_util::stream::once(never));
        let r = a.request(Method::PUT, &format!("/v1/datasets/t/files/s{i}.csv"));
        tokio::spawn(Api::finish(r.body(reqwest::Body::wrap_stream(body))))
    };
    let mut open: Vec<_> = (0..8).map(stalled).collect();
    tokio::time::sleep(Duration::from_millis(700)).await;
    a.upload("t", "9.csv", good.clone().into()).await.fails(429, "RATE_LIMITED");
    let other = s.project("b").await;
    other.dataset("t", "1.csv", good.clone().into()).await;
    // This client goes away instead of waiting for the server.
    open.pop().unwrap().abort();
    for o in open {
        o.await.unwrap().fails(400, "INVALID_REQUEST");
    }
    a.upload("t", "2.csv", good.into()).await.ok(201);
    assert_eq!(a.commit("t", "replace").await["row_count"], 60_000);
    s.assert_no_stray_objects(&a).await;
}

/// Wide rows must not collect in the server's memory until 500,000 of them have arrived.
#[tokio::test(flavor = "multi_thread")]
async fn wide_rows_make_small_row_groups() {
    let s = Stack::start(1).await;
    let a = s.project("a").await;
    let mut x = 1u64;
    let mut csv = b"a\n".to_vec();
    for _ in 0..50_000 {
        for _ in 0..300 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            csv.extend(x.to_le_bytes().map(|b| b'0' + b % 64).map(|b| if b == b'"' || b == b',' { b'a' } else { b }));
        }
        csv.push(b'\n');
    }
    a.dataset("t", "a.csv", csv).await;
    let v = a.get("/v1/datasets/t/versions/1").await.ok(200);
    let groups = v["files"][0]["row_groups"].as_i64().unwrap();
    assert!((2..6).contains(&groups), "{v}");
    assert_eq!(a.rows("SELECT count(*)::INTEGER, min(length(a))::INTEGER FROM t").await, json!([[50000, 2400]]));
}
