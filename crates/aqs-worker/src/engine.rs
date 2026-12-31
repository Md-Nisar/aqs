//! One DuckDB instance, bound once and then locked.

use crate::{WorkerConfig, policy};
use aqs_core::{AqsError, ErrorCode, redact_urls};
use aqs_protocol::{ColumnInfo, DatasetView, FileInfo, NamedFile, Param, RunStats};
use arrow::{
    datatypes::{DataType, SchemaRef},
    record_batch::RecordBatch,
};
use duckdb::{Connection, InterruptHandle, params_from_iter, profiling::ProfilingInfo, types::Value};
use std::collections::HashMap;
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    sync::{Arc, mpsc},
    thread::JoinHandle,
    time::{Duration, Instant},
};

const VIEW_THREADS: usize = 8;

pub struct Engine {
    conn: Connection,
    datasets: BTreeSet<String>,
    spill_dir: PathBuf,
}

/// Compressed column data read, summed over the scan operators of the plan. DuckDB
/// 2.0.1 leaves the query-wide totals out of the C API, so they are added up here.
fn scanned(p: &ProfilingInfo) -> u64 {
    let own = p.metrics.get("bytes_scanned").and_then(|v| v.parse().ok()).unwrap_or(0);
    own + p.children.iter().map(scanned).sum::<u64>()
}

/// Samples the size of the spill directory while a query runs.
struct SpillWatch {
    stop: mpsc::Sender<()>,
    thread: JoinHandle<u64>,
}

fn dir_size(dir: &Path) -> u64 {
    std::fs::read_dir(dir).map_or(0, |entries| {
        entries
            .flatten()
            .map(|e| {
                let path = e.path();
                match e.metadata() {
                    Ok(m) if m.is_dir() => dir_size(&path),
                    Ok(m) => m.len(),
                    Err(_) => 0,
                }
            })
            .sum()
    })
}

impl SpillWatch {
    fn start(dir: &Path) -> Self {
        let (stop, stopped) = mpsc::channel();
        let dir = dir.to_owned();
        let thread = std::thread::spawn(move || {
            let mut peak = 0;
            while stopped.recv_timeout(Duration::from_millis(50)) == Err(mpsc::RecvTimeoutError::Timeout) {
                peak = peak.max(dir_size(&dir));
            }
            peak.max(dir_size(&dir))
        });
        Self { stop, thread }
    }
    fn peak(self) -> u64 {
        drop(self.stop);
        self.thread.join().unwrap_or(0)
    }
}

pub fn quote_str(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn quote_ident(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

fn file_list(files: &[String]) -> String {
    let list: Vec<_> = files.iter().map(|f| quote_str(f)).collect();
    format!("[{}]", list.join(", "))
}

/// What a result consumer does with the stream.
pub trait Sink {
    fn schema(&mut self, schema: SchemaRef) -> anyhow::Result<()>;
    fn batch(&mut self, batch: &RecordBatch) -> anyhow::Result<()>;
}

/// A failure of the job, or of the connection to the server.
#[derive(Debug)]
pub enum RunError {
    Job(AqsError),
    Sink(anyhow::Error),
}

impl From<AqsError> for RunError {
    fn from(e: AqsError) -> Self {
        RunError::Job(e)
    }
}

/// An instance that belongs to nobody yet. Opening one takes a while, so workers do it before
/// they report that they are ready.
pub struct Prepared {
    conn: Connection,
    spill_dir: PathBuf,
}

impl Prepared {
    pub fn open(cfg: &WorkerConfig) -> Result<Self, AqsError> {
        let open = || -> duckdb::Result<Connection> {
            let mut flags = duckdb::Config::default();
            if cfg.httpfs_extension.is_some() {
                // Checking the signature takes longer than everything else here, for every
                // project that a worker serves. The build of the image checks the hash of the
                // file, and it is as read-only as this program.
                flags = flags.allow_unsigned_extensions()?;
            }
            let conn = Connection::open_in_memory_with_flags(flags)?;
            conn.execute_batch(&format!(
                "SET allow_persistent_secrets = false;
                 SET autoinstall_known_extensions = false;
                 SET autoload_known_extensions = false;
                 SET allow_community_extensions = false;
                 SET memory_limit = '{}MiB';
                 SET threads = {};
                 SET async_threads = {};
                 SET temp_directory = {};
                 SET max_temp_directory_size = '{}MiB';
                 SET TimeZone = 'UTC';",
                cfg.duckdb_memory_mb(),
                cfg.threads,
                cfg.async_threads,
                quote_str(&cfg.spill_dir.to_string_lossy()),
                cfg.spill_mb,
            ))?;
            if let Some(ext) = &cfg.httpfs_extension {
                // Dataset files never change, so a warm worker need not ask for them again.
                conn.execute_batch(&format!(
                    "LOAD {}; SET http_timeout = 30; SET http_retries = 3;
                     SET enable_http_metadata_cache = true; SET validate_external_file_cache = 'NO_VALIDATION';",
                    quote_str(&ext.to_string_lossy())
                ))?;
                if let Some(proxy) = &cfg.http_proxy {
                    conn.execute_batch(&format!("SET http_proxy = {};", quote_str(proxy)))?;
                }
            }
            conn.execute_batch("SET allow_unsigned_extensions = false")?;
            Ok(conn)
        };
        let conn = open().map_err(|e| AqsError::new(ErrorCode::Internal, redact_urls(&e.to_string())))?;
        Ok(Self { conn, spill_dir: cfg.spill_dir.clone() })
    }

    pub fn version(&self) -> duckdb::Result<String> {
        self.conn.version()
    }

    /// Creates the dataset views and locks the configuration.
    ///
    /// The order matters. Persistent secrets can only be disabled before the secret
    /// manager is first used, views read their files' metadata so they must come before
    /// external access goes away, and nothing can change after the lock.
    pub fn bind(self, datasets: &[DatasetView], extra_files: &[String]) -> Result<Engine, AqsError> {
        let Self { conn, spill_dir } = self;
        create_views(&conn, datasets)?;

        let allowed: Vec<String> =
            datasets.iter().flat_map(|d| d.files.iter().cloned()).chain(extra_files.iter().cloned()).collect();
        conn.execute_batch(&format!(
            "PRAGMA enable_profiling = 'no_output';
             SET allowed_paths = {};
             SET enable_external_access = false;
             SET lock_configuration = true;",
            file_list(&allowed)
        ))
        .map_err(|e| AqsError::new(ErrorCode::Internal, redact_urls(&e.to_string())))?;

        Ok(Engine { conn, datasets: datasets.iter().map(|d| d.name.clone()).collect(), spill_dir })
    }
}

/// Each view waits for a few answers from the store, so several are created at once.
fn create_views(conn: &Connection, datasets: &[DatasetView]) -> Result<(), AqsError> {
    let create = |conn: &Connection, datasets: &[DatasetView]| {
        datasets.iter().try_for_each(|d| {
            conn.execute_batch(&format!(
                "CREATE VIEW main.{} AS SELECT * FROM read_parquet({})",
                quote_ident(&d.name),
                file_list(&d.files)
            ))
            .map_err(|e| map_error(&e))
        })
    };
    let share = datasets.len().div_ceil(VIEW_THREADS).max(1);
    let mut shares = datasets.chunks(share);
    let first = shares.next().unwrap_or_default();
    let others =
        shares.map(|s| Ok((conn.try_clone()?, s))).collect::<duckdb::Result<Vec<_>>>().map_err(|e| map_error(&e))?;
    std::thread::scope(|scope| {
        let others: Vec<_> = others.into_iter().map(|(conn, s)| scope.spawn(move || create(&conn, s))).collect();
        let mut result = create(conn, first);
        for t in others {
            result = result.and(t.join().unwrap_or_else(|_| Err(AqsError::internal())));
        }
        result
    })
}

impl Engine {
    pub fn bind(cfg: &WorkerConfig, datasets: &[DatasetView], extra_files: &[String]) -> Result<Self, AqsError> {
        Prepared::open(cfg).and_then(|p| p.bind(datasets, extra_files))
    }

    pub fn interrupt_handle(&self) -> Arc<InterruptHandle> {
        self.conn.interrupt_handle()
    }

    /// Applies the SQL policy and returns the datasets the query reads.
    pub fn check(&self, sql: &str) -> Result<BTreeSet<String>, AqsError> {
        policy::check(&self.conn, sql, &self.datasets)
    }

    /// Runs SQL without the policy. Customer SQL must pass [`Engine::check`] first;
    /// the isolation suite calls this directly to prove the lower layers hold alone.
    pub fn run_unchecked(&self, sql: &str, params: &[Param], sink: &mut dyn Sink) -> Result<RunStats, RunError> {
        self.run_inner(sql, params, sink, true)
    }

    fn run_inner(
        &self,
        sql: &str,
        params: &[Param],
        sink: &mut dyn Sink,
        check_inexact: bool,
    ) -> Result<RunStats, RunError> {
        let started = Instant::now();
        let fail = |e: duckdb::Error| RunError::Job(map_error(&e));
        let mut stmt = self.conn.prepare(sql).map_err(fail)?;
        if stmt.parameter_count() != params.len() {
            return Err(AqsError::new(
                ErrorCode::SqlError,
                format!("the query has {} parameters but {} values were given", stmt.parameter_count(), params.len()),
            )
            .into());
        }
        let values = params.iter().map(|p| match p {
            Param::Null => Value::Null,
            Param::Bool(b) => Value::Boolean(*b),
            Param::Int(i) => Value::BigInt(*i),
            Param::Float(f) => Value::Double(*f),
            Param::Text(t) => Value::Text(t.clone()),
        });
        let values: Vec<Value> = values.collect();
        let mut rows = 0;
        let spill = SpillWatch::start(&self.spill_dir);
        {
            let mut stream = stmt.stream_arrow(params_from_iter(&values)).map_err(fail)?;
            let schema = stream.get_schema();
            if check_inexact && schema.fields().iter().any(|f| may_be_inexact(f.data_type())) {
                self.refuse_inexact_types(sql, &values)?;
            }
            sink.schema(schema).map_err(RunError::Sink)?;
            for batch in &mut stream {
                let batch = batch.map_err(fail)?;
                rows += batch.num_rows() as u64;
                sink.batch(&batch).map_err(RunError::Sink)?;
            }
        }
        drop(stmt);
        let mut stats = RunStats {
            rows,
            engine_micros: u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
            bytes_scanned: self.conn.get_profiling_info().map_or(0, |p| scanned(&p)),
            spill_bytes: spill.peak(),
            peak_rss_bytes: peak_rss(),
            engine_memory_bytes: 0,
        };
        stats.engine_memory_bytes = self
            .conn
            .query_row("SELECT coalesce(sum(memory_usage_bytes), 0)::BIGINT FROM duckdb_memory()", [], |r| {
                r.get::<_, i64>(0)
            })
            .ok()
            .and_then(|v| u64::try_from(v).ok())
            .unwrap_or(0);
        Ok(stats)
    }

    /// Looks up DuckDB's own types of a result, on a second connection because the first is
    /// busy with the query.
    fn refuse_inexact_types(&self, sql: &str, values: &[Value]) -> Result<(), AqsError> {
        let types = || -> duckdb::Result<Vec<(String, String)>> {
            let conn = self.conn.try_clone()?;
            let mut q = conn.prepare(&format!("DESCRIBE {sql}"))?;
            q.query_map(params_from_iter(values), |r| Ok((r.get(0)?, r.get(1)?)))?.collect()
        };
        for (name, t) in types().map_err(|e| map_error(&e))? {
            if let Some(bad) = ["UHUGEINT", "TIME WITH TIME ZONE"].iter().find(|b| t.contains(*b)) {
                return Err(AqsError::new(
                    ErrorCode::SqlError,
                    format!(
                        "column \"{name}\" has the type {bad}, which results cannot hold exactly; cast it to VARCHAR"
                    ),
                ));
            }
        }
        Ok(())
    }

    /// Reads the schema, row count and row group count of Parquet files.
    pub fn inspect_parquet(&self, files: &[NamedFile]) -> Result<(Vec<ColumnInfo>, Vec<FileInfo>), AqsError> {
        let urls: Vec<String> = files.iter().map(|f| f.url.clone()).collect();
        let list = file_list(&urls);
        let bad = |e: duckdb::Error| match map_error(&e) {
            e if matches!(e.code, ErrorCode::StorageUnavailable | ErrorCode::QueryOutOfMemory) => e,
            e => {
                // Errors do not say which file of a list is broken.
                let culprit = files.iter().find_map(|f| {
                    let one = format!("SELECT count(*) FROM parquet_file_metadata({})", quote_str(&f.url));
                    let e = self.conn.query_row(&one, [], |_| Ok(())).err()?;
                    Some(format!("{}: {}", f.name, map_error(&e).message))
                });
                AqsError::new(ErrorCode::InvalidData, culprit.unwrap_or(e.message))
            }
        };
        // Writers annotate the same columns differently, so files with different raw
        // schemas are compared by the types DuckDB gives them.
        let samples = self
            .conn
            .prepare(&format!(
                "SELECT any_value(file_name) FROM (
                   SELECT file_name, list((name, type, converted_type, logical_type, num_children)) AS s
                   FROM parquet_schema({list}) GROUP BY file_name) GROUP BY s"
            ))
            .and_then(|mut q| q.query_map([], |r| r.get::<_, String>(0))?.collect::<duckdb::Result<Vec<_>>>())
            .map_err(bad)?;
        let mut columns: Option<Vec<ColumnInfo>> = None;
        for f in samples {
            let c = self.describe(&format!("read_parquet({})", quote_str(&f))).map_err(bad)?;
            if *columns.get_or_insert_with(|| c.clone()) != c {
                let name = files.iter().find(|x| x.url == f).map_or("a file", |x| &x.name);
                return Err(AqsError::new(
                    ErrorCode::InvalidData,
                    format!("{name}: all files of a version must have the same columns and types"),
                ));
            }
        }
        let columns = columns.ok_or_else(|| AqsError::new(ErrorCode::InvalidData, "no files"))?;
        let mut found: HashMap<String, FileInfo> = self
            .conn
            .prepare(&format!(
                "SELECT file_name, num_rows::BIGINT, num_row_groups::BIGINT FROM parquet_file_metadata({list})"
            ))
            .and_then(|mut q| {
                q.query_map([], |r| {
                    Ok((
                        r.get(0)?,
                        FileInfo {
                            rows: u64::try_from(r.get::<_, i64>(1)?).unwrap_or(0),
                            row_groups: u64::try_from(r.get::<_, i64>(2)?).unwrap_or(0),
                        },
                    ))
                })?
                .collect()
            })
            .map_err(bad)?;
        let infos = files
            .iter()
            .map(|f| {
                found.remove(&f.url).ok_or_else(|| AqsError::new(ErrorCode::InvalidData, "a file has no metadata"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok((columns, infos))
    }

    fn describe(&self, from: &str) -> duckdb::Result<Vec<ColumnInfo>> {
        self.conn
            .prepare(&format!("DESCRIBE SELECT * FROM {from}"))?
            .query_map([], |r| Ok(ColumnInfo { name: r.get(0)?, data_type: r.get(1)? }))?
            .collect()
    }

    /// Types that fit all of the CSV files, judged by samples.
    pub fn sniff_csv(&self, files: &[String]) -> Result<Vec<ColumnInfo>, AqsError> {
        self.describe(&format!("read_csv({}, union_by_name = true)", file_list(files)))
            .map_err(|e| invalid_data(map_error(&e)))
    }

    pub fn read_csv(&self, file: &str, columns: &[ColumnInfo], sink: &mut dyn Sink) -> Result<RunStats, RunError> {
        let types: Vec<_> =
            columns.iter().map(|c| format!("{}: {}", quote_str(&c.name), quote_str(&c.data_type))).collect();
        let sql = format!("SELECT * FROM read_csv({}, types = {{{}}})", quote_str(file), types.join(", "));
        self.run_inner(&sql, &[], sink, false).map_err(|e| match e {
            RunError::Job(e) => RunError::Job(invalid_data(e)),
            e => e,
        })
    }

    #[doc(hidden)]
    pub fn connection(&self) -> &Connection {
        &self.conn
    }
}

/// For statements of our own: if their SQL fails, the file is at fault. Outages and
/// memory limits keep their codes.
fn invalid_data(e: AqsError) -> AqsError {
    if e.code == ErrorCode::SqlError { AqsError::new(ErrorCode::InvalidData, e.message) } else { e }
}

/// Whether DuckDB may have converted a UHUGEINT or a TIMETZ to this Arrow type. It has no
/// room for the top bit of the first and the offset of the second.
fn may_be_inexact(t: &DataType) -> bool {
    match t {
        DataType::Decimal128(38, 0) | DataType::Time32(_) | DataType::Time64(_) => true,
        DataType::List(f)
        | DataType::LargeList(f)
        | DataType::ListView(f)
        | DataType::LargeListView(f)
        | DataType::FixedSizeList(f, _)
        | DataType::Map(f, _) => may_be_inexact(f.data_type()),
        DataType::Struct(fields) => fields.iter().any(|f| may_be_inexact(f.data_type())),
        DataType::Union(fields, _) => fields.iter().any(|(_, f)| may_be_inexact(f.data_type())),
        DataType::Dictionary(_, v) => may_be_inexact(v),
        _ => false,
    }
}

/// `VmHWM` from the kernel: the number to compare with DuckDB's own accounting.
fn peak_rss() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            let line = s.lines().find(|l| l.starts_with("VmHWM:"))?;
            line.split_whitespace().nth(1)?.parse::<u64>().ok()
        })
        .unwrap_or(0)
        * 1024
}

/// Turns an engine error into a stable code. DuckDB prefixes messages with the
/// error class, which is the only classification that crosses its C API.
pub fn map_error(e: &duckdb::Error) -> AqsError {
    let full = match e {
        duckdb::Error::DuckDBFailure(_, Some(m)) => m.clone(),
        other => other.to_string(),
    };
    let has = |p: &str| full.starts_with(p);
    let code = if has("INTERRUPT") {
        ErrorCode::QueryCancelled
    } else if has("Out of Memory Error") {
        ErrorCode::QueryOutOfMemory
    } else if has("HTTP Error") || has("IO Error") || has("Connection Error") {
        ErrorCode::StorageUnavailable
    } else if has("Permission Error") {
        ErrorCode::SqlNotAllowed
    } else if has("INTERNAL Error") || has("FATAL Error") {
        ErrorCode::Internal
    } else {
        ErrorCode::SqlError
    };
    AqsError::new(code, redact_urls(&full))
}
