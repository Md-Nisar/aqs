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
        "SELECT * FROM read_text('http://169.254.169.254/latest/meta-data/')".into(),
        "SELECT * FROM read_parquet('s3://bucket/x.parquet')".into(),
    ];
    for sql in hostile {
        assert!(f.raw(&sql, &[]).is_err(), "not refused: {sql}");
    }
    assert!(!f.dir.path().join("b/out.csv").exists());
    // The instance still works and only shows tenant A.
    assert_eq!(f.query("SELECT DISTINCT tenant FROM sales").unwrap(), [["a"]]);
}

#[test]
fn policy_refuses_everything_but_selects_on_granted_datasets() {
    let f = fixture();
    let a = f.path("a/1.parquet");
    let not_allowed = [
        // Statement kinds
        "INSERT INTO sales VALUES (1)",
        "CREATE TABLE t AS SELECT 1",
        "DROP VIEW sales",
        "COPY sales TO 'x'",
        "SET threads = 1",
        "PRAGMA database_list",
        "EXPLAIN SELECT 1",
        "CALL duckdb_settings()",
        "CHECKPOINT",
        "ATTACH 'x'",
        "LOAD json",
        "BEGIN",
        "SELECT 1; SELECT 2",
        "SELECT 1; DROP VIEW sales",
        "",
        "DESCRIBE sales",
        "SHOW TABLES",
        "SUMMARIZE sales",
        "SELECT * FROM (DESCRIBE sales)",
        "CREATE SECRET (TYPE s3)",
        "PREPARE p AS SELECT 1",
        "EXECUTE p",
        "VACUUM",
        // Table functions
        "SELECT * FROM query('SELECT 1')",
        "FROM query_table('sales')",
        "SELECT * FROM duckdb_views()",
        "SELECT * FROM duckdb_settings()",
        "SELECT * FROM duckdb_secrets()",
        "SELECT * FROM glob('*')",
        "SELECT * FROM \"READ_TEXT\"('/etc/passwd')",
        "SELECT * FROM main.read_text('/etc/passwd')",
        "SELECT * FROM system.main.query('SELECT 1')",
        "SELECT * FROM read_csv('x')",
        "SELECT (SELECT count(*) FROM duckdb_views())",
        "SELECT 1 WHERE EXISTS (FROM duckdb_tables())",
        "SELECT * FROM sales, LATERAL (SELECT * FROM read_text('x'))",
        "SELECT * FROM sales ORDER BY (SELECT max(sql) FROM duckdb_views())",
        "SELECT * FROM range(1) LIMIT (SELECT count(*) FROM duckdb_views())",
        "SELECT * FROM json_execute_serialized_sql('x')",
        // Scalar functions
        "SELECT current_setting('temp_directory')",
        "SELECT getvariable('x')",
        "SELECT nextval('s')",
        "SELECT write_log('x')",
        "SELECT sleep_ms(100000)",
        "SELECT json_serialize_sql('select 1')",
        "SELECT current_query()",
        "SELECT \"Current_Setting\"('threads')",
        "SELECT sum(id) FILTER (current_setting('threads') = '1') FROM sales",
        "SELECT list_transform([1], lambda x: current_setting('threads'))",
        "SELECT sum(1) OVER (ORDER BY current_setting('threads'))",
        // Table references
        "SELECT * FROM other",
        "SELECT * FROM '/etc/passwd'",
        "SELECT * FROM 'x.parquet'",
        "SELECT * FROM duckdb_views",
        "SELECT * FROM information_schema.tables",
        "SELECT * FROM pg_catalog.pg_views",
        "SELECT * FROM sqlite_master",
        "SELECT * FROM memory.main.sales",
        "SELECT * FROM system.main.duckdb_views",
        "SELECT * FROM sales UNION ALL SELECT * FROM other",
        "SELECT * FROM sales JOIN other USING (id)",
        "PIVOT other ON k USING sum(id)",
        "SELECT * FROM (VALUES ((SELECT max(x) FROM other)))",
        // CTE names must not leak out of their scope
        "WITH duckdb_views AS (SELECT * FROM duckdb_views) SELECT * FROM duckdb_views",
        "SELECT * FROM (WITH duckdb_views AS (SELECT 1) SELECT * FROM duckdb_views), duckdb_views",
        "WITH a AS (SELECT * FROM duckdb_views), duckdb_views AS (SELECT 1) SELECT * FROM a",
        "WITH RECURSIVE duckdb_views AS (SELECT * FROM duckdb_views UNION ALL SELECT * FROM duckdb_views) FROM duckdb_views",
        "WITH other AS (SELECT 1) SELECT * FROM main.other",
        "SELECT * FROM sales AT (VERSION => 1)",
        // U+212A folds to "k" in Unicode but not in DuckDB, so this CTE hides nothing.
        "WITH \"duc\u{212A}db_views\" AS (SELECT 1) SELECT sql FROM duckdb_views",
        "WITH \"duc\u{212A}db_logs\" AS (SELECT 1) SELECT * FROM duckdb_logs",
        "SELECT * FROM range((SELECT count(*) FROM duckdb_views))",
    ];
    for sql in not_allowed {
        let code = f.code(sql);
        assert!(matches!(code, SqlNotAllowed | SqlError), "{sql}: {code:?}");
    }
    assert_eq!(f.code(&format!("SELECT * FROM '{a}'")), SqlNotAllowed);
    assert_eq!(f.code(&format!("SELECT * FROM read_parquet('{a}')")), SqlNotAllowed);
    assert_eq!(f.code("SELEC 1"), SqlError);
    let deep = format!("SELECT {}1{}", "(1+".repeat(3000), ")".repeat(3000));
    assert!(f.query(&deep).is_err());
}

#[test]
fn policy_accepts_ordinary_analytics() {
    let f = fixture();
    let fine = [
        "SELECT count(*), sum(amount)::DECIMAL(18,2) FROM sales",
        "FROM sales SELECT k, avg(amount) GROUP BY ALL ORDER BY ALL LIMIT 3 OFFSET 1",
        "SELECT * FROM SALES s WHERE s.id BETWEEN 1 AND 3 AND k IN (1,2) AND tenant LIKE 'a%' AND tenant IS NOT NULL",
        "SELECT * FROM main.sales LIMIT 1",
        "WITH t AS (SELECT k, count(*) c FROM sales GROUP BY k), u AS (SELECT * FROM t) SELECT * FROM u JOIN t USING (k)",
        "WITH t AS MATERIALIZED (SELECT 1 AS x) SELECT (SELECT x FROM t) FROM t",
        "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 5) SELECT max(n) FROM r",
        "SELECT k, row_number() OVER (PARTITION BY k ORDER BY id), lag(id, 1, 0) OVER w FROM sales WINDOW w AS (ORDER BY id) LIMIT 2",
        "SELECT CASE WHEN k = 1 THEN 'x' ELSE coalesce(NULL, 'y') END, CAST(id AS VARCHAR), id::DOUBLE FROM sales LIMIT 1",
        "SELECT * FROM range(3), generate_series(1, 2), unnest([1, 2])",
        "SELECT unnest([1, 2]), [x + 1 for x in [1, 2]], list_transform([1], lambda x: x + 1), {'a': 1}.a",
        "SELECT * EXCLUDE (tenant) REPLACE (id + 1 AS id), COLUMNS('a.*') FROM sales LIMIT 1",
        "SELECT date_trunc('month', DATE '2026-01-15'), now(), INTERVAL 1 DAY, extract(year FROM DATE '2026-01-01')",
        "SELECT tenant FROM sales UNION SELECT 'z' EXCEPT SELECT 'q' INTERSECT SELECT 'z'",
        "SELECT * FROM (VALUES (1, 'a'), (2, 'b')) v(x, y)",
        "SELECT k, sum(id) FROM sales GROUP BY GROUPING SETS ((k), ()) HAVING sum(id) > 0 QUALIFY row_number() OVER (ORDER BY k) = 1",
        "SELECT DISTINCT ON (k) k, id FROM sales ORDER BY k, id",
        "SELECT * FROM sales TABLESAMPLE 1 PERCENT LIMIT 1",
        "PIVOT (SELECT k, id FROM sales) ON k IN (1, 2) USING sum(id)",
        "UNPIVOT (SELECT 1 AS a, 2 AS b) ON a, b INTO NAME n VALUE v",
        "SELECT * FROM sales s ASOF JOIN (SELECT 5 AS id) o ON s.id >= o.id LIMIT 1",
        "SELECT * FROM (SELECT 1 AS a) x, LATERAL (SELECT a + 1) y",
        "SELECT '{\"a\": 1}'::JSON->>'a', json_extract('{\"a\": 1}', '$.a')",
        "SELECT 5 // 2, -1, NOT true, 'a' || 'b', 1 IS DISTINCT FROM 2, 5 % 2, 2 ** 3, [1,2,3][1:2]",
        "SELECT timezone('Europe/Paris', TIMESTAMP '2026-01-01'), strftime(DATE '2026-01-01', '%Y')",
        "SELECT string_agg(tenant, ',' ORDER BY id) FILTER (id < 3), approx_quantile(id, 0.5), arg_max(id, amount) FROM sales",
        "SELECT 'x' COLLATE NOCASE = 'X', #1 FROM (SELECT 1)",
        "SELECT NULL::STRUCT(a INTEGER, b VARCHAR[]), MAP {'a': 1}, 1::HUGEINT, 'a'::ENUM('a', 'b')",
        "SELECT ltrim(' a'), regexp_replace('a', 'a', 'b'), md5('x'), try_cast('x' AS INTEGER), nullif(1, 1), ifnull(NULL, 1)",
        "SELECT 1 /* comment; */ -- ; tail\n ;",
    ];
    for sql in fine {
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
