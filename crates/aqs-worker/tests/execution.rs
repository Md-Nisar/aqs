mod common;
use aqs_core::ErrorCode::*;
use aqs_protocol::Param;
use aqs_worker::{WorkerConfig, engine::Engine};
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

/// Row order carries meaning: sorted files are read faster, and pages of a result must not
/// change between runs. DuckDB gives it up with `preserve_insertion_order = false`.
#[test]
fn rows_keep_the_order_of_their_file() {
    let f = fixture_with(|c| {
        c.threads = 4;
        c.memory_mb = 1024;
    });
    let csv = f.path("a/sorted.csv");
    let text: String = (0..2_000_000).map(|i| format!("{i},padding-padding-padding\n")).collect();
    std::fs::write(&csv, format!("id,p\n{text}")).unwrap();
    let cfg = WorkerConfig {
        spill_dir: f.dir.path().join("spill"),
        httpfs_extension: None,
        threads: 4,
        memory_mb: 1024,
        ..Default::default()
    };
    let engine = Engine::bind(&cfg, &[], std::slice::from_ref(&csv)).unwrap();
    let mut out = Rows::default();
    let columns = engine.sniff_csv(std::slice::from_ref(&csv)).unwrap();
    assert!(engine.read_csv(&csv, &columns, &mut out).is_ok());
    assert_eq!(out.0.len(), 2_000_000);
    assert!(out.0.iter().enumerate().all(|(i, r)| r[0] == i.to_string()), "the CSV file was reordered");
    for _ in 0..5 {
        assert_eq!(f.query("SELECT id FROM sales WHERE k = 3 LIMIT 3").unwrap(), [["3"], ["10"], ["17"]]);
    }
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

/// Arrow cannot carry these types, so the engine must refuse rather than change values.
#[test]
fn types_that_would_change_values_are_refused() {
    let f = fixture();
    for sql in [
        "SELECT 340282366920938463463374607431768211455::UHUGEINT",
        "SELECT md5_number('a') AS n -- comment",
        "SELECT [md5_number('a')];",
        "SELECT '12:00:00+05:00'::TIMETZ",
        "SELECT {'t': '12:00:00+05:00'::TIMETZ}",
    ] {
        let e = f.query(sql).expect_err(sql);
        assert_eq!(e.code, SqlError, "{sql}: {e}");
        assert!(e.message.contains("VARCHAR"), "{sql}: {e}");
    }
    let p = [Param::Text("a".into())];
    assert!(f.query_with("SELECT md5_number(?)", &p).unwrap_err().message.contains("VARCHAR"));
    // Neighbours of those types stay exact, also with parameters.
    let max = "170141183460469231731687303715884105727";
    assert_eq!(f.query(&format!("SELECT {max}::HUGEINT")).unwrap(), [[max]]);
    assert_eq!(f.query_with("SELECT sum(id) FROM sales WHERE id < ?", &[Param::Int(3)]).unwrap(), [["3"]]);
    assert_eq!(f.query("SELECT TIME '12:00:00'").unwrap(), [["12:00:00"]]);
    assert_eq!(
        f.query("PIVOT (SELECT k, id::HUGEINT AS id FROM sales WHERE id < 3) ON k IN (1) USING sum(id)").unwrap().len(),
        1
    );
}

#[test]
fn customer_errors_are_short_and_do_not_pose_as_cancels() {
    let f = fixture();
    let e = f.query("SELECT error(repeat('s3://a ', 5000000))").unwrap_err();
    assert_eq!(e.code, SqlError);
    assert!(e.message.len() < 20_000, "{}", e.message.len());
    assert_eq!(f.code("SELECT error('Interrupted!')"), SqlError);
    // The same engine goes on working after errors.
    assert_eq!(f.query("SELECT 1").unwrap(), [["1"]]);
}

fn named(url: &str) -> aqs_protocol::NamedFile {
    aqs_protocol::NamedFile { url: url.into(), name: "f".into() }
}
