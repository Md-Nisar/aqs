#![allow(dead_code)]
use aqs_core::{AqsError, ErrorCode};
use aqs_protocol::{DatasetView, Param, RunStats};
use aqs_worker::{
    WorkerConfig,
    engine::{Engine, RunError, Sink},
};
use arrow::{datatypes::SchemaRef, record_batch::RecordBatch, util::display::array_value_to_string};
use tempfile::TempDir;

#[derive(Default)]
pub struct Rows(pub Vec<Vec<String>>);
impl Sink for Rows {
    fn schema(&mut self, _: SchemaRef) -> anyhow::Result<()> {
        Ok(())
    }
    fn batch(&mut self, b: &RecordBatch) -> anyhow::Result<()> {
        for r in 0..b.num_rows() {
            self.0.push(b.columns().iter().map(|c| array_value_to_string(c, r).unwrap()).collect());
        }
        Ok(())
    }
}

/// Two tenants under one common root; the engine is bound to tenant A only.
pub struct Fixture {
    pub dir: TempDir,
    pub engine: Engine,
}

impl Fixture {
    pub fn path(&self, rel: &str) -> String {
        self.dir.path().join(rel).to_str().unwrap().to_owned()
    }
    /// Runs as customer SQL: policy first.
    pub fn query(&self, sql: &str) -> Result<Vec<Vec<String>>, AqsError> {
        self.query_with(sql, &[])
    }
    pub fn query_with(&self, sql: &str, params: &[Param]) -> Result<Vec<Vec<String>>, AqsError> {
        self.engine.check(sql)?;
        self.raw(sql, params).map(|r| r.0)
    }
    /// Runs with the grant and policy layers switched off.
    pub fn raw(&self, sql: &str, params: &[Param]) -> Result<(Vec<Vec<String>>, RunStats), AqsError> {
        let mut rows = Rows::default();
        match self.engine.run_unchecked(sql, params, &mut rows) {
            Ok(stats) => Ok((rows.0, stats)),
            Err(RunError::Job(e)) => Err(e),
            Err(RunError::Sink(e)) => panic!("{e:#}"),
        }
    }
    pub fn code(&self, sql: &str) -> ErrorCode {
        self.query(sql).expect_err(sql).code
    }
}

pub fn fixture() -> Fixture {
    fixture_with(|_| {})
}

pub fn fixture_with(adjust: impl FnOnce(&mut WorkerConfig)) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let setup = duckdb::Connection::open_in_memory().unwrap();
    for t in ["a", "b"] {
        let d = dir.path().join(t);
        std::fs::create_dir(&d).unwrap();
        setup
            .execute_batch(&format!(
                "COPY (SELECT i AS id, '{t}' AS tenant, i % 7 AS k, i * 1.5 AS amount FROM range(200000) r(i))
                 TO '{}/1.parquet'",
                d.display()
            ))
            .unwrap();
    }
    let spill = dir.path().join("spill");
    std::fs::create_dir(&spill).unwrap();
    let mut cfg = WorkerConfig { spill_dir: spill, httpfs_extension: None, memory_mb: 512, ..Default::default() };
    adjust(&mut cfg);
    let file = dir.path().join("a/1.parquet").to_str().unwrap().to_owned();
    let engine = Engine::bind(&cfg, &[DatasetView { name: "sales".into(), files: vec![file] }], &[]).unwrap();
    Fixture { dir, engine }
}

/// Queries the policy must refuse. Also material for `fuzz.rs`.
pub const REFUSED: &[&str] = &[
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

/// Queries the policy must accept.
pub const ORDINARY: &[&str] = &[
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
