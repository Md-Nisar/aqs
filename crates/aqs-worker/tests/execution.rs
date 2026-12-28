mod common;
use aqs_core::ErrorCode::*;
use aqs_protocol::Param;
use common::*;
use std::time::{Duration, Instant};

#[test]
fn parameters_are_bound() {
    let f = fixture();
    let p = [Param::Int(5), Param::Text("a' OR 1=1".into()), Param::Null, Param::Bool(true), Param::Float(1.5)];
    let rows = f.query_with("SELECT $1 + 1, $2, $3 IS NULL, $4, $5", &p).unwrap();
    assert_eq!(rows, [["6", "a' OR 1=1", "true", "true", "1.5"]]);
    assert_eq!(f.query_with("SELECT count(*) FROM sales WHERE id < ?", &[Param::Int(10)]).unwrap(), [["10"]]);
    assert_eq!(f.query("SELECT ?").unwrap_err().code, SqlError);
}

#[test]
fn large_sorts_spill_inside_the_quota() {
    let f = fixture_with(|c| c.memory_mb = 160);
    let sql = "SELECT max(x), max(r) FROM (SELECT md5(i::VARCHAR) x, row_number() OVER (ORDER BY md5(i::VARCHAR)) r FROM range(3000000) t(i))";
    let (_, stats) = f.raw(sql, &[]).unwrap();
    assert!(stats.spill_bytes > 0, "{stats:?}");
    let f = fixture_with(|c| {
        c.memory_mb = 160;
        c.spill_mb = 1;
    });
    assert_eq!(f.raw(sql, &[]).unwrap_err().code, QueryOutOfMemory);
}

#[test]
fn bytes_scanned_are_reported() {
    let f = fixture();
    let (_, stats) = f.raw("SELECT sum(id) FROM sales", &[]).unwrap();
    println!("{stats:?} {:?}", f.engine.connection().get_profiling_info().map(|p| p.metrics));
    assert!(stats.bytes_scanned > 0 && stats.peak_rss_bytes > 0, "{stats:?}");
}

#[test]
fn repeated_interrupts_stop_a_query() {
    let f = fixture();
    let h = f.engine.interrupt_handle();
    let t = std::thread::spawn(move || {
        for _ in 0..200 {
            std::thread::sleep(Duration::from_millis(50));
            h.interrupt();
        }
    });
    let started = Instant::now();
    let e = f.query("SELECT count(*) FROM range(1000000) a, range(1000000) b WHERE a.range + b.range = 3").unwrap_err();
    assert_eq!(e.code, QueryCancelled, "{e}");
    assert!(started.elapsed() < Duration::from_secs(3));
    drop(t);
}

#[test]
fn damaged_and_mismatched_files_are_reported() {
    let f = fixture();
    let ok = f.path("a/1.parquet");
    let (cols, files) = f.engine.inspect_parquet(&[named(&ok)]).unwrap();
    assert_eq!(cols[0].name, "id");
    assert_eq!(cols[0].data_type, "BIGINT");
    assert_eq!(files[0].rows, 200_000);
    let mut bytes = std::fs::read(&ok).unwrap();
    let n = bytes.len();
    bytes[n - 200..n - 20].fill(0xff);
    std::fs::write(&ok, bytes).unwrap();
    assert_eq!(f.engine.inspect_parquet(&[named(&ok)]).unwrap_err().code, InvalidData);
}

fn named(url: &str) -> aqs_protocol::NamedFile {
    aqs_protocol::NamedFile { url: url.into(), name: "f".into() }
}
