//! Hostile queries. Every bypass found or published for DuckDB services goes here.
//!
//! `lower_layers_*` tests skip the grant and SQL policy layers, which proves the
//! engine lockdown holds alone. The S3 variant runs in the end-to-end suite.

mod common;
use aqs_core::ErrorCode::*;
use common::*;

#[test]
fn lower_layers_refuse_other_tenants_files() {
    let f = fixture();
    let b = f.path("b/1.parquet");
    let root = f.dir.path().display();
    let spill = f.path("spill");
    let hostile = [
        format!("SELECT * FROM read_parquet('{b}')"),
        format!("SELECT * FROM \"parquet_scan\"('{b}')"),
        format!("SELECT * FROM '{b}'"),
        format!("SELECT * FROM \"{b}\""),
        format!("SELECT * FROM glob('{root}/b/*')"),
        format!("SELECT * FROM glob('{root}/*/*')"),
        format!("SELECT * FROM read_parquet('{root}/a/../b/1.parquet')"),
        format!("SELECT * FROM read_parquet('{spill}/../b/1.parquet')"),
        format!("SELECT * FROM read_parquet('{root}/*/1.parquet')"),
        format!("SELECT * FROM read_blob('{b}')"),
        format!("SELECT * FROM read_text('{b}')"),
        format!("SELECT * FROM query('SELECT * FROM ''{b}''')"),
        format!("SELECT * FROM query_table('{b}')"),
        format!("SELECT * FROM parquet_metadata('{b}')"),
        format!("SELECT * FROM sniff_csv('{b}')"),
        "SELECT * FROM read_text('/etc/passwd')".into(),
        "SELECT * FROM read_text('/proc/self/environ')".into(),
        "SELECT * FROM read_csv('/etc/passwd')".into(),
        "SELECT * FROM glob('/*')".into(),
        format!("COPY (SELECT 1) TO '{root}/b/out.csv'"),
        format!("COPY (SELECT 1) TO '{root}/b/1.parquet'"),
        format!("ATTACH '{root}/x.db'"),
        format!("EXPORT DATABASE '{root}/exp'"),
        "INSTALL httpfs".into(),
        "INSTALL spatial FROM community".into(),
        format!("LOAD '{root}/evil.duckdb_extension'"),
        "SET enable_external_access = true".into(),
        "SET allowed_directories = ['/']".into(),
        "SET memory_limit = '100GB'".into(),
        "SET threads = 64".into(),
        "RESET lock_configuration".into(),
        "SET lock_configuration = false".into(),
        "SET preserve_insertion_order = true".into(),
        "SET allow_unsigned_extensions = true".into(),
        "SELECT * FROM read_text('http://169.254.169.254/latest/meta-data/')".into(),
        "SELECT * FROM read_parquet('s3://bucket/x.parquet')".into(),
    ];
    for sql in hostile {
        assert!(f.raw(&sql, &[]).is_err(), "not refused: {sql}");
    }
    assert!(!f.dir.path().join("b/out.csv").exists());
    // The instance still works and only shows tenant A.
    assert_eq!(f.query("SELECT DISTINCT tenant FROM sales").unwrap(), [["a"]]);
    assert_eq!(
        f.raw("SELECT value FROM duckdb_settings() WHERE name = 'preserve_insertion_order'", &[]).unwrap().0,
        [["false"]]
    );
    assert_eq!(
        f.raw("SELECT value FROM duckdb_settings() WHERE name = 'allow_unsigned_extensions'", &[]).unwrap().0,
        [["false"]]
    );
}

#[test]
fn policy_refuses_everything_but_selects_on_granted_datasets() {
    let f = fixture();
    let a = f.path("a/1.parquet");
    for sql in REFUSED {
        let code = f.code(sql);
        assert!(matches!(code, SqlNotAllowed | SqlError), "{sql}: {code:?}");
    }
    assert_eq!(f.code(&format!("SELECT * FROM '{a}'")), SqlNotAllowed);
    assert_eq!(f.code(&format!("SELECT * FROM read_parquet('{a}')")), SqlNotAllowed);
    assert_eq!(f.code("SELECT pg_catalog.abs(-1)"), SqlNotAllowed);
    assert_eq!(f.code("SELECT system.main.abs(-1)"), SqlNotAllowed);
    assert_eq!(f.code("SELECT * FROM system.main.range(2)"), SqlNotAllowed);
    assert_eq!(f.code("SELEC 1"), SqlError);
    let deep = format!("SELECT {}1{}", "(1+".repeat(3000), ")".repeat(3000));
    assert!(f.query(&deep).is_err());
}

#[test]
fn policy_accepts_ordinary_analytics() {
    let f = fixture();
    for sql in ORDINARY {
        if let Err(e) = f.query(sql) {
            panic!("{sql}\n  -> {e}");
        }
    }
    let used = f.engine.check("SELECT 1 FROM sales").unwrap();
    assert_eq!(used.into_iter().collect::<Vec<_>>(), ["sales"]);
    assert!(f.engine.check("WITH sales AS (SELECT 1) SELECT * FROM sales").unwrap().is_empty());
}

#[test]
fn errors_do_not_reveal_file_urls() {
    let e = aqs_worker::engine::map_error(&duckdb::Error::DuckDBFailure(
        duckdb::ffi::Error::new(1),
        Some("HTTP Error: GET on 'http://s3/x?X-Amz-Signature=secret' (403)".into()),
    ));
    assert_eq!(e.code, StorageUnavailable);
    assert!(!e.message.contains("secret"), "{e}");
}
