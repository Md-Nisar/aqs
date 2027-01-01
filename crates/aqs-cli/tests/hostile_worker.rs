//! The server against a worker that an attacker controls. It speaks the real protocol on
//! the real socket, and lies.

mod common;

use aqs_core::ErrorCode;
use aqs_protocol::*;
use arrow::{
    array::{Int64Array, RecordBatch},
    ipc::{
        CompressionType,
        writer::{IpcWriteOptions, StreamWriter},
    },
};
use common::*;
use serde_json::{Value, json};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::AsyncWriteExt,
    net::UnixStream,
    time::{sleep, timeout},
};
use uuid::Uuid;

struct Fake {
    guard: UnixStream,
    engine: UnixStream,
}

impl Fake {
    async fn connect(s: &Stack) -> Self {
        let worker_id = Uuid::new_v4();
        let open = async |channel| {
            let mut c = UnixStream::connect(s.socket()).await.unwrap();
            send_control(&mut c, &Hello { version: PROTOCOL_VERSION, worker_id, channel }).await.unwrap();
            c
        };
        let mut f = Self { guard: open(Channel::Guard).await, engine: open(Channel::Engine).await };
        f.send(&FromEngine::Ready { engine_version: "fake".into() }).await;
        f
    }
    async fn send(&mut self, m: &FromEngine) {
        send_control(&mut self.engine, m).await.unwrap();
    }
    async fn data(&mut self, bytes: &[u8]) {
        for chunk in bytes.chunks(DATA_CHUNK) {
            let mut frame = vec![];
            write_data(&mut frame, chunk).unwrap();
            self.engine.write_all(&frame).await.unwrap();
        }
    }
    async fn receive(&mut self) -> ToEngine {
        timeout(Duration::from_secs(10), recv_control(&mut self.engine)).await.unwrap().unwrap()
    }
    async fn bind(&mut self) {
        assert!(matches!(self.receive().await, ToEngine::Bind { .. }));
        self.send(&FromEngine::Bound).await;
    }
    /// Takes a query and passes its policy check.
    async fn accept(&mut self) {
        assert!(matches!(self.receive().await, ToEngine::Query { .. }));
        self.send(&FromEngine::Accepted { datasets: vec![] }).await;
    }
    async fn assert_killed(mut self) {
        let order = timeout(Duration::from_secs(5), recv_control::<ToGuard>(&mut self.guard)).await;
        assert!(matches!(order, Ok(Ok(ToGuard::Kill))), "{order:?}");
    }
}

fn rows(compression: Option<CompressionType>, n: i64) -> Vec<u8> {
    let column = Arc::new(Int64Array::from_iter_values((0..n).map(|_| 0)));
    let batch = RecordBatch::try_from_iter([("a", column as _)]).unwrap();
    let options = IpcWriteOptions::default().try_with_compression(compression).unwrap();
    let mut w = StreamWriter::try_new_with_options(vec![], &batch.schema(), options).unwrap();
    w.write(&batch).unwrap();
    w.into_inner().unwrap()
}

fn outcome(v: &Value) -> (&str, &str) {
    (v["state"].as_str().unwrap(), v["error"]["code"].as_str().unwrap_or_default())
}

#[tokio::test(flavor = "multi_thread")]
async fn lies_hurt_only_the_query_they_are_told_for() {
    let s = Stack::start(0).await;
    let a = s.project("a").await;

    // An answer that belongs to another kind of job.
    let mut w = Fake::connect(&s).await;
    let id = a.submit("SELECT 1").await;
    w.bind().await;
    w.accept().await;
    w.send(&FromEngine::Inspected { columns: vec![], files: vec![] }).await;
    assert_eq!(outcome(&a.wait_final(&id).await), ("FAILED", "WORKER_LOST"));
    w.assert_killed().await;

    // Few bytes on the wire that become many in memory.
    let mut w = Fake::connect(&s).await;
    let id = a.submit("SELECT 1").await;
    w.bind().await;
    w.accept().await;
    let bomb = rows(Some(CompressionType::ZSTD), 1_000_000);
    assert!(bomb.len() < 50_000);
    w.data(&bomb).await;
    assert_eq!(outcome(&a.wait_final(&id).await), ("FAILED", "WORKER_LOST"));
    w.assert_killed().await;

    let mut w = Fake::connect(&s).await;
    let id = a.submit("SELECT 1").await;
    w.bind().await;
    assert!(matches!(w.receive().await, ToEngine::Query { .. }));
    let datasets = vec![String::new(); MAX_REPLY + 1];
    let mut frame = vec![];
    write_control(&mut frame, &FromEngine::Accepted { datasets }).unwrap();
    let _ = w.engine.write_all(&frame).await;
    assert_eq!(outcome(&a.wait_final(&id).await), ("FAILED", "WORKER_LOST"));
    w.assert_killed().await;

    // A worker that stops reading while a large query is on its way. The time limit also has to
    // cover saving that query, which takes seconds in a debug build on a busy machine.
    let mut w = Fake::connect(&s).await;
    let started = Instant::now();
    let sql = format!("SELECT 1 /* {} */", "x".repeat(1_500_000));
    let id = a.post("/v1/queries", json!({ "sql": sql, "timeout_ms": 6000 })).await.ok(202)["id"].clone();
    w.bind().await;
    assert_eq!(outcome(&a.wait_final(id.as_str().unwrap()).await), ("TIMED_OUT", "QUERY_TIMED_OUT"));
    assert!(started.elapsed() < Duration::from_secs(12));
    w.assert_killed().await;

    // An internal error means that DuckDB has stopped working.
    let mut w = Fake::connect(&s).await;
    let id = a.submit("SELECT 1").await;
    w.bind().await;
    w.accept().await;
    w.send(&FromEngine::Failed { code: ErrorCode::Internal, message: "FATAL".into() }).await;
    assert_eq!(outcome(&a.wait_final(&id).await), ("FAILED", "INTERNAL"));
    w.assert_killed().await;

    // Oversized messages within MAX_REPLY are cut, absurd statistics are bounded, and the worker stays warm.
    let mut w = Fake::connect(&s).await;
    let id = a.submit("SELECT 1").await;
    w.bind().await;
    w.accept().await;
    let message = "x".repeat(400_000);
    w.send(&FromEngine::Failed { code: ErrorCode::SqlError, message }).await;
    let v = a.wait_final(&id).await;
    assert_eq!(outcome(&v), ("FAILED", "SQL_ERROR"));
    assert!(v["error"]["message"].as_str().unwrap().len() < 5000);
    for _ in 0..2 {
        let id = a.submit("SELECT 1").await;
        w.accept().await;
        w.data(&rows(None, 3)).await;
        let m = u64::MAX;
        let stats = RunStats {
            rows: m,
            engine_micros: m,
            bytes_scanned: m,
            spill_bytes: m,
            peak_rss_bytes: m,
            engine_memory_bytes: m,
        };
        w.send(&FromEngine::Finished { stats }).await;
        let v = a.wait_final(&id).await;
        assert_eq!((v["state"].as_str(), &v["result"]["row_count"]), (Some("SUCCEEDED"), &json!(3)), "{v}");
    }
    a.get("/v1/usage").await.ok(200);
    assert_eq!(s.sql::<i64>("SELECT count(*) FROM queries WHERE finished_at IS NULL").await, [0]);
}

/// The header announces the size, so the server refuses before it stores anything.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_larger_than_the_limit_is_refused_by_its_header() {
    let s = Stack::start(0).await;
    let a = s.project("a").await;
    let mut w = Fake::connect(&s).await;
    let id = a.submit("SELECT 1").await;
    w.bind().await;
    w.accept().await;
    let batch = rows(None, (17 << 20) / 8);
    w.data(&batch[..64 << 10]).await;
    let v = a.wait_final(&id).await;
    assert_eq!(outcome(&v), ("FAILED", "RESULT_TOO_LARGE"), "{v}");
    assert!(v["error"]["message"].as_str().unwrap().contains("16 MB"), "{v}");
}

/// SEC-10 in `docs/security/SECURITY_FINDINGS.md`: the quota counts the time that the server
/// measured, whatever the worker says.
#[tokio::test(flavor = "multi_thread")]
async fn sec_10_a_worker_does_not_decide_how_much_time_it_used() {
    let s = Stack::start(0).await;
    let a = s.project("a").await;
    let mut w = Fake::connect(&s).await;
    let mut before = 0;
    for (claimed, lasts) in [(0, 1500), (u64::MAX, 0)] {
        let id = a.submit("SELECT 1").await;
        if before == 0 {
            w.bind().await;
        }
        w.accept().await;
        let started = Instant::now();
        sleep(Duration::from_millis(lasts)).await;
        w.data(&rows(None, 3)).await;
        let stats = RunStats { rows: 3, engine_micros: claimed, ..Default::default() };
        w.send(&FromEngine::Finished { stats }).await;
        assert_eq!(a.wait_final(&id).await["state"], "SUCCEEDED");
        let used = a.get("/v1/quotas").await.ok(200)["compute_ms_this_month"].as_u64().unwrap();
        let (counted, most) = (used - before, started.elapsed().as_millis() as u64 + 1000);
        assert!((lasts..most).contains(&counted), "claimed {claimed} µs, lasted {lasts} ms, counted {counted} ms");
        before = used;
    }
}
