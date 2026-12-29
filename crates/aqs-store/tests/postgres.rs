//! Needs PostgreSQL. `AQS_TEST_PG` is a superuser URL without a database name.

use aqs_core::{AqsError, ErrorCode, Permission, QueryState, Role, Transition, id::new_id, state::Record};
use aqs_store::{
    Db, Principal, Scope,
    datasets::{FinishedVersion, Upload, VersionFile},
    identity::NewSecret,
    queries::{Cancel, Idempotency, NewQuery, NewResult, ResultBody, Submitted},
    records::AuditEntry,
};
use proptest::prelude::*;
use sqlx::{Connection, Executor, PgConnection};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

async fn database() -> Db {
    let base = std::env::var("AQS_TEST_PG").unwrap_or("postgres://postgres@127.0.0.1:55432".into());
    let name = format!("aqs_test_{}", Uuid::new_v4().simple());
    let mut admin = PgConnection::connect(&format!("{base}/postgres")).await.expect("PostgreSQL for tests");
    // Roles are shared by all test databases, so another test may create them first.
    for role in ["aqs_owner", "aqs_app"] {
        let _ = admin.execute(sqlx::AssertSqlSafe(format!("CREATE ROLE {role} LOGIN PASSWORD 'test'"))).await;
    }
    admin.execute(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name} OWNER aqs_owner"))).await.unwrap();
    let host = base.rsplit('@').next().unwrap();
    Db::migrate(&format!("postgres://aqs_owner:test@{host}/{name}"), Some("aqs_app")).await.unwrap();
    let db = Db::connect(&format!("postgres://aqs_app:test@{host}/{name}"), 5).await.unwrap();
    db.check_role().await.unwrap();
    db.check_schema().await.unwrap();
    db
}

async fn project(db: &Db, name: &str) -> Principal {
    let secret = |p: &'static str| NewSecret { prefix: p, digest: &[7; 32] };
    let prefix: &'static str = Box::leak(format!("org{name}").into_boxed_str());
    let org = db.create_organization(name, secret(prefix)).await.unwrap();
    let prefix: &'static str = Box::leak(format!("key{name}").into_boxed_str());
    let (project, key) = db.create_project(org, name, secret(prefix)).await.unwrap();
    Principal { key_id: key, org_id: org, project_id: Some(project), role: Role::Admin }
}

fn query(p: &Principal) -> NewQuery {
    NewQuery {
        id: new_id(),
        project_id: p.project_id.unwrap(),
        api_key_id: p.key_id,
        sql_encrypted: vec![1],
        sql_fingerprint: vec![2],
        timeout_ms: 1000,
        max_result_bytes: 1000,
        deadline: OffsetDateTime::now_utc() + Duration::minutes(1),
    }
}

fn result() -> NewResult {
    NewResult {
        schema: vec![],
        row_count: 0,
        byte_count: 0,
        segment_count: 0,
        body: ResultBody::Inline(vec![0]),
        expires_at: OffsetDateTime::now_utc() + Duration::hours(1),
    }
}

fn code<T: std::fmt::Debug>(r: Result<T, aqs_store::StoreError>) -> ErrorCode {
    AqsError::from(r.unwrap_err()).code
}

#[tokio::test]
async fn row_level_security_hides_other_projects_even_without_a_filter() {
    let db = database().await;
    let (a, b) = (project(&db, "a").await, project(&db, "b").await);
    db.create_dataset(&a, "sales", "").await.unwrap();
    db.submit_query(&query(&a), None).await.unwrap();

    let tables =
        ["datasets", "queries", "api_keys", "project_limits", "projects", "storage_connections", "dataset_grants"];
    for (scope, all) in [(Scope::Project(a.project_id.unwrap()), true), (Scope::Project(b.project_id.unwrap()), false)]
    {
        let mut tx = db.begin(scope).await.unwrap();
        for t in tables {
            let sql = sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {t}"));
            let n: i64 = sqlx::query_scalar(sql).fetch_one(&mut *tx).await.unwrap();
            let own = matches!(t, "api_keys" | "project_limits" | "projects" | "storage_connections");
            let want = if own { 1 } else { i64::from(all && t != "dataset_grants") };
            assert_eq!(n, want, "{t}");
        }
        for t in ["organizations", "api_key_secrets", "object_deletions"] {
            let sql = sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {t}"));
            let n: i64 = sqlx::query_scalar(sql).fetch_one(&mut *tx).await.unwrap();
            assert_eq!(n, 0, "{t}");
        }
    }
    // Writing a row for another project is refused too.
    let mut tx = db.begin(Scope::Project(b.project_id.unwrap())).await.unwrap();
    let r = sqlx::query("INSERT INTO idempotency_keys VALUES ($1, 'k', '', $1, now())")
        .bind(a.project_id.unwrap())
        .execute(&mut *tx)
        .await;
    assert!(r.unwrap_err().to_string().contains("row-level security"));
    drop(tx);

    let mut tx = db.begin(Scope::Project(a.project_id.unwrap())).await.unwrap();
    let dup = sqlx::query(
        "INSERT INTO storage_connections (id, project_id, provider, prefix) VALUES ($1, $2, 'managed', $3)",
    )
    .bind(new_id())
    .bind(a.project_id.unwrap())
    .bind(format!("dup/{}", new_id()))
    .execute(&mut *tx)
    .await;
    assert!(dup.unwrap_err().to_string().contains("unique"));
    drop(tx);

    // Every table the service can use has policies that also bind its owner. Partitions
    // inherit none, so the service must not be able to open them.
    let mut tx = db.begin(Scope::System).await.unwrap();
    let tables: Vec<(String, bool, bool, bool)> = sqlx::query_as(
        "SELECT relname::text, relispartition, relrowsecurity AND relforcerowsecurity AND EXISTS
                  (SELECT FROM pg_policy WHERE polrelid = c.oid),
                has_table_privilege(c.oid, 'SELECT, INSERT, UPDATE, DELETE')
         FROM pg_class c
         WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r', 'p') AND relname <> '_sqlx_migrations'",
    )
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    assert!(tables.iter().filter(|t| t.1).count() >= 6, "{tables:?}");
    for (name, partition, protected, usable) in tables {
        assert!(if partition { !usable } else { protected && usable }, "{name}");
    }
}

#[tokio::test]
async fn audit_and_usage_are_append_only_and_versions_are_frozen() {
    let db = database().await;
    let a = project(&db, "a").await;
    let entry = AuditEntry {
        principal: Some(a.clone()),
        action: "test",
        target: "t".into(),
        outcome: "success",
        source_addr: "127.0.0.1".into(),
        request_id: "r".into(),
        detail: serde_json::json!({}),
    };
    db.write_audit(&entry).await.unwrap();
    assert_eq!(db.list_audit(a.project_id.unwrap(), None, 10).await.unwrap().len(), 1);
    for sql in [
        "UPDATE audit_logs SET action = 'x'",
        "DELETE FROM audit_logs",
        "DELETE FROM usage_events",
        "TRUNCATE audit_logs",
    ] {
        let mut tx = db.begin(Scope::System).await.unwrap();
        assert!(sqlx::query(sql).execute(&mut *tx).await.is_err(), "{sql}");
    }

    let (p, d) = (a.project_id.unwrap(), db.create_dataset(&a, "sales", "").await.unwrap());
    assert_eq!(code(db.begin_version(&a, d.id, false).await), ErrorCode::Conflict);
    let up = |name: &str| Upload {
        id: new_id(),
        filename: name.into(),
        format: "parquet".into(),
        object_key: format!("k/{}", Uuid::new_v4()),
        size_bytes: 1,
        etag: None,
        created_at: OffsetDateTime::now_utc(),
    };
    let done = |key: &str| FinishedVersion {
        schema: vec![],
        files: vec![VersionFile {
            object_key: key.into(),
            filename: "f".into(),
            size_bytes: 1,
            etag: None,
            row_count: 1,
            row_groups: 1,
        }],
        warnings: vec![],
        discard: vec![],
        converted: vec![],
    };
    let record = async |u: Upload| {
        db.plan_objects(std::slice::from_ref(&u.object_key), Duration::hours(1)).await.unwrap();
        db.record_upload(p, d.id, &u).await
    };
    assert_eq!(code(db.record_upload(p, d.id, &up("f")).await), ErrorCode::Conflict, "its object may be gone");
    record(up("f")).await.unwrap();
    record(up("f")).await.unwrap();
    assert_eq!(db.due_deletions().await.unwrap().len(), 1, "the replaced upload is discarded");
    let v = db.begin_version(&a, d.id, false).await.unwrap();
    assert_eq!((v.version, v.uploads.len()), (1, 1));
    record(up("g")).await.unwrap();
    assert_eq!(code(db.begin_version(&a, d.id, false).await), ErrorCode::Conflict);
    // Failing gives the uploads back, except one that was replaced meanwhile.
    record(up("f")).await.unwrap();
    db.fail_version(p, v.id, &AqsError::invalid("bad")).await.unwrap();
    assert_eq!(db.pending_uploads(p, d.id).await.unwrap().len(), 2);
    assert_eq!(db.due_deletions().await.unwrap().len(), 2, "the replaced upload is discarded");
    let v = db.begin_version(&a, d.id, false).await.unwrap();
    assert_eq!(v.version, 2);
    db.finish_version(p, v.id, &done("x")).await.unwrap();
    db.finish_version(p, v.id, &done("x")).await.expect("repeating it after a lost answer succeeds");
    let mut tx = db.begin(Scope::System).await.unwrap();
    let e = sqlx::query("UPDATE dataset_versions SET row_count = 9 WHERE version = 2").execute(&mut *tx).await;
    assert!(e.unwrap_err().to_string().contains("immutable"));
    drop(tx);

    record(up("h")).await.unwrap();
    let v3 = db.begin_version(&a, d.id, true).await.unwrap();
    assert_eq!(v3.kept.len(), 1, "append keeps the files of the current version");
    let bound = db.readable_datasets(p, a.key_id).await.unwrap().unwrap();
    assert_eq!((bound[0].version, bound[0].files.clone()), (2, vec!["x".to_string()]));
    assert_eq!(db.recover_versions(&[v3.id], Duration::ZERO).await.unwrap(), 0, "a task works on it");
    assert_eq!(db.recover_versions(&[], Duration::minutes(1)).await.unwrap(), 0, "too young");
    assert_eq!(db.recover_versions(&[], Duration::ZERO).await.unwrap(), 1);

    // A version cannot refer to converted files that were already deleted.
    let v4 = db.begin_version(&a, d.id, true).await.unwrap();
    let missing = FinishedVersion { converted: vec!["y".into()], ..done("y") };
    assert_eq!(code(db.finish_version(p, v4.id, &missing).await), ErrorCode::Conflict);
    db.plan_objects(&["y".into()], Duration::hours(1)).await.unwrap();
    db.finish_version(p, v4.id, &missing).await.unwrap();
    db.abandon_objects(&["y".into()], time::Duration::ZERO).await.unwrap();
    assert!(!db.due_deletions().await.unwrap().contains(&"y".into()), "claimed objects stay");
}

#[tokio::test]
async fn grants_decide_what_a_key_sees() {
    let db = database().await;
    let a = project(&db, "a").await;
    let p = a.project_id.unwrap();
    let key = |prefix: &'static str, role| {
        let (db, org) = (db.clone(), a.org_id);
        async move {
            let id = db.create_key(org, p, prefix, role, NewSecret { prefix, digest: &[1; 32] }).await.unwrap();
            Principal { key_id: id, org_id: org, project_id: Some(p), role }
        }
    };
    let (writer, reader, other) =
        (key("w", Role::Writer).await, key("r", Role::Reader).await, key("o", Role::Reader).await);
    let d = db.create_dataset(&writer, "sales", "").await.unwrap();
    assert!(db.dataset(&writer, "sales", Permission::Write).await.is_ok(), "the creator may write");
    assert_eq!(code(db.dataset(&reader, "sales", Permission::Read).await), ErrorCode::NotFound);
    db.put_grant(p, d.id, None, Some(reader.key_id), Permission::Read).await.unwrap();
    assert!(db.dataset(&reader, "sales", Permission::Read).await.is_ok());
    assert_eq!(code(db.dataset(&reader, "sales", Permission::Write).await), ErrorCode::PermissionDenied);
    assert!(db.list_datasets(&other).await.unwrap().is_empty());
    let g = db.put_grant(p, d.id, Some(Role::Reader), None, Permission::Read).await.unwrap();
    let again = db.put_grant(p, d.id, Some(Role::Reader), None, Permission::Write).await.unwrap();
    assert_eq!((g.id, again.permission.as_str()), (again.id, "write"));
    assert_eq!(db.list_datasets(&other).await.unwrap().len(), 1);

    // Rotation: two live secrets at most, then revocation ends both.
    let hour = Duration::hours(1);
    db.rotate_key(p, reader.key_id, NewSecret { prefix: "r2", digest: &[2; 32] }, hour).await.unwrap();
    assert!(db.find_secret("r").await.unwrap().is_some() && db.find_secret("r2").await.unwrap().is_some());
    let third = db.rotate_key(p, reader.key_id, NewSecret { prefix: "r3", digest: &[3; 32] }, hour).await;
    assert_eq!(code(third), ErrorCode::Conflict);
    db.revoke_key(p, reader.key_id).await.unwrap();
    assert!(db.find_secret("r").await.unwrap().is_none() && db.find_secret("r2").await.unwrap().is_none());
    assert!(db.readable_datasets(p, reader.key_id).await.unwrap().is_none());
}

#[tokio::test]
async fn idempotency_and_recovery() {
    let db = database().await;
    let a = project(&db, "a").await;
    let p = a.project_id.unwrap();
    let idem = |hash: &'static [u8]| Some(Idempotency { key: "k", request_hash: hash, ttl: Duration::hours(1) });
    let q = query(&a);
    assert_eq!(db.submit_query(&q, idem(b"1")).await.unwrap(), Submitted::New);
    assert_eq!(db.submit_query(&query(&a), idem(b"1")).await.unwrap(), Submitted::Replay(q.id));
    assert_eq!(code(db.submit_query(&query(&a), idem(b"2")).await), ErrorCode::IdempotencyMismatch);

    let (running, cancelling) = (query(&a), query(&a));
    for r in [&running, &cancelling] {
        db.submit_query(r, None).await.unwrap();
        db.start_query(p, r.id, Uuid::new_v4()).await.unwrap().unwrap();
    }
    db.request_cancel(p, cancelling.id).await.unwrap();
    let (failed, queued) = db.recover_queries(time::Duration::ZERO).await.unwrap();
    assert_eq!((failed, queued.len()), (2, 1));
    let row = db.query(p, running.id).await.unwrap();
    assert_eq!(
        (row.state.as_str(), row.error_code.as_deref(), row.retryable),
        ("FAILED", Some("SERVER_RESTARTED"), true)
    );
    assert_eq!(db.query(p, cancelling.id).await.unwrap().state, "CANCELLED");

    // Every step can be repeated, because the answer to a commit can get lost.
    let q = query(&a);
    let worker = Uuid::new_v4();
    db.submit_query(&q, None).await.unwrap();
    assert_eq!(db.start_query(p, q.id, worker).await.unwrap(), Some(1));
    assert_eq!(db.start_query(p, q.id, worker).await.unwrap(), Some(1));
    assert_eq!(db.start_query(p, q.id, Uuid::new_v4()).await.unwrap(), None, "another worker");
    for _ in 0..2 {
        assert!(db.move_query(p, q.id, 1, QueryState::Finalizing, None).await.unwrap());
    }
    for _ in 0..2 {
        assert!(db.complete_query(p, q.id, 1, &result(), &[]).await.unwrap());
    }
    db.discard_attempt(q.id, 1, "kept/", time::Duration::ZERO).await.unwrap();
    db.discard_attempt(running.id, 1, "lost/", time::Duration::ZERO).await.unwrap();
    let due = db.due_deletions().await.unwrap();
    assert!(due.contains(&"lost/".into()) && !due.contains(&"kept/".into()), "{due:?}");
    assert!(due.iter().any(|k| k.ends_with(&format!("/q/{}/", cancelling.id))), "recovery discards objects: {due:?}");

    // Expiry removes data but keeps the record.
    let done = query(&a);
    db.submit_query(&done, None).await.unwrap();
    let n = db.start_query(p, done.id, Uuid::new_v4()).await.unwrap().unwrap();
    db.move_query(p, done.id, n, QueryState::Finalizing, None).await.unwrap();
    let expired = NewResult { expires_at: OffsetDateTime::now_utc() - Duration::hours(1), ..result() };
    assert!(db.complete_query(p, done.id, n, &expired, &[]).await.unwrap());
    assert_eq!(db.expire_results().await.unwrap(), 1);
    assert!(db.result(p, done.id).await.unwrap().unwrap().purged_at.is_some());
    assert_eq!(db.purge_sql_text(Duration::seconds(-60)).await.unwrap(), 4);
    assert!(db.query(p, done.id).await.unwrap().sql_encrypted.is_none());
    db.delete_query(p, done.id, "x/").await.unwrap();
    assert_eq!(code(db.query(p, done.id).await), ErrorCode::NotFound);
}

#[derive(Debug, Clone)]
enum Op {
    Start,
    Move(QueryState, i32),
    Complete(i32),
    Cancel,
}

fn op() -> impl Strategy<Value = Op> {
    use QueryState::*;
    prop_oneof![
        2 => Just(Op::Start),
        3 => (prop::sample::select(vec![Finalizing, Failed, Cancelled, TimedOut]), 0..3).prop_map(|(s, a)| Op::Move(s, a)),
        2 => (0..3).prop_map(Op::Complete),
        1 => Just(Op::Cancel),
    ]
}

/// The SQL must behave exactly like the reference model, whatever the order of events.
#[test]
fn database_matches_the_state_model() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (db, a) = rt.block_on(async {
        let db = database().await;
        let a = project(&db, "m").await;
        (db, a)
    });
    let p = a.project_id.unwrap();
    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig {
        cases: 150,
        failure_persistence: None,
        ..Default::default()
    });
    runner
        .run(&prop::collection::vec(op(), 1..12), |ops| {
            rt.block_on(async {
                let q = query(&a);
                db.submit_query(&q, None).await.unwrap();
                let mut model = Record::new();
                let mut previous = model;
                for op in ops {
                    let (did, expected) = match op {
                        Op::Start => {
                            let t = Transition { to: QueryState::Running, attempt: model.attempt + 1 };
                            (db.start_query(p, q.id, Uuid::new_v4()).await.unwrap().is_some(), model.apply(t))
                        }
                        Op::Move(to, attempt) => {
                            let done = db.move_query(p, q.id, attempt, to, None).await.unwrap();
                            (done, model.apply(Transition { to, attempt }))
                        }
                        Op::Complete(attempt) => {
                            let done = db.complete_query(p, q.id, attempt, &result(), &[]).await.unwrap();
                            (done, model.apply(Transition { to: QueryState::Succeeded, attempt }))
                        }
                        Op::Cancel => {
                            let c = db.request_cancel(p, q.id).await.unwrap();
                            (!matches!(c, Cancel::TooLate(_)), model.request_cancel())
                        }
                    };
                    let before = std::mem::replace(&mut previous, model);
                    let repeated = match op {
                        Op::Move(to @ QueryState::Finalizing, n) => (to, n) == (before.state, before.attempt),
                        Op::Complete(n) => (QueryState::Succeeded, n) == (before.state, before.attempt),
                        _ => false,
                    };
                    prop_assert_eq!(did, expected || repeated);
                    let row = db.query(p, q.id).await.unwrap();
                    prop_assert_eq!(row.state().unwrap(), model.state);
                    prop_assert_eq!(row.attempt, model.attempt);
                }
                Ok(())
            })
        })
        .unwrap();
}

#[tokio::test]
async fn unsafe_roles_and_unknown_schemas_are_refused() {
    let db = database().await;
    let mut tx = db.begin(Scope::System).await.unwrap();
    let name: String = sqlx::query_scalar("SELECT current_database()::text").fetch_one(&mut *tx).await.unwrap();
    drop(tx);
    let base = std::env::var("AQS_TEST_PG").unwrap_or("postgres://postgres@127.0.0.1:55432".into());
    let mut admin = PgConnection::connect(&format!("{base}/{name}")).await.unwrap();
    // Not a superuser, but row-level security does not apply to it either.
    let _ = admin.execute("CREATE ROLE aqs_bypass LOGIN BYPASSRLS PASSWORD 'test'").await;
    let host = base.rsplit('@').next().unwrap();
    for url in [format!("{base}/{name}"), format!("postgres://aqs_bypass:test@{host}/{name}")] {
        let unsafe_db = Db::connect(&url, 1).await.unwrap();
        assert_eq!(code(unsafe_db.check_role().await), ErrorCode::InvalidRequest, "{url}");
    }

    admin
        .execute(
            "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time)
             VALUES (9999, 'from a newer build', true, '', 0)",
        )
        .await
        .unwrap();
    assert_eq!(code(db.check_schema().await), ErrorCode::InvalidRequest);
}
