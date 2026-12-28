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
