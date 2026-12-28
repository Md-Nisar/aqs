//! Random SQL against the policy. DuckDB is the judge: whatever the policy accepts is planned
//! by DuckDB, and the plan before optimisation names everything the query would read. So a
//! difference between our reading of a query and DuckDB's shows, whether or not it crashes.
//!
//! `FUZZ_SEED` and `FUZZ_SECONDS` choose another run; a failure prints the seed and
//! the query. The query that is running is also kept in `target/fuzz-<seed>.sql`, for the case
//! that the engine takes the process down.

mod common;
use aqs_worker::{
    engine::{RunError, Sink},
    policy,
};
use arrow::{datatypes::SchemaRef, record_batch::RecordBatch, util::display::array_value_to_string};
use common::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// SplitMix64.
struct Random(u64);
impl Random {
    fn next(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        ((z ^ (z >> 31)) % n as u64) as usize
    }
    fn of<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[self.next(items.len())]
    }
    fn one_in(&mut self, n: usize) -> bool {
        self.next(n) == 0
    }
}

/// Names that must stay out of reach.
const FORBIDDEN: &[&str] = &[
    "duckdb_views",
    "duckdb_tables",
    "duckdb_settings",
    "duckdb_logs",
    "duckdb_columns",
    "duckdb_functions",
    "sqlite_master",
    "pragma_database_list",
    "pg_views",
    "other",
    "sales2",
];
const SCHEMAS: &[&str] = &["main", "information_schema", "pg_catalog", "system.main", "memory.main", "temp", "x"];

struct Sql<'a> {
    r: &'a mut Random,
    /// Common table expressions made so far, in scope or not: wrong scoping is what we look for.
    ctes: Vec<String>,
}

impl Sql<'_> {
    fn n(&mut self) -> String {
        self.r.next(9).to_string()
    }

    /// A name in another spelling that only some ways of folding take for the same.
    fn spelling(&mut self, name: &str) -> String {
        match self.r.next(8) {
            0 => name.to_uppercase(),
            1 => format!("\"{name}\""),
            2 => format!("\"{}\"", name.to_uppercase()),
            3 => format!("\"{}\"", name.replacen(['k', 'K'], "\u{212A}", 1)),
            4 => format!("\"{}\"", name.replacen(['s', 'S'], "\u{17F}", 1)),
            5 => format!("\"{}\"", name.replacen(['i', 'I'], self.r.of(&["\u{130}", "\u{131}"]), 1)),
            6 if self.r.one_in(4) => format!("\"{name}{}\"", self.r.of(&[" ", "\u{0}", ".", "\u{200B}", "\"\""])),
            _ => name.into(),
        }
    }

    fn name(&mut self) -> String {
        let name = match self.r.next(10) {
            0..4 => "sales".into(),
            4..9 if !self.ctes.is_empty() => self.ctes[self.r.next(self.ctes.len())].clone(),
            _ => self.r.of(FORBIDDEN).to_owned(),
        };
        self.spelling(&name)
    }

    fn table(&mut self, depth: usize) -> String {
        let alias = self.r.of(&["", "", " t", " AS sales", " duckdb_views", " t(id)"]);
        let table = match self.r.next(if depth == 0 { 7 } else { 13 }) {
            0..5 => self.name(),
            5 => format!("{}.{}", self.r.of(SCHEMAS), self.name()),
            6 => {
                let (f, n) = (self.function("table"), self.n());
                format!("{f}({n})")
            }
            7..9 => format!("({})", self.query(depth - 1)),
            9 => {
                let kind = self.r.of(&[",", "CROSS JOIN", "NATURAL JOIN", "POSITIONAL JOIN", ", LATERAL"]);
                let (left, right) = (self.table(depth - 1), self.query(depth - 1));
                return format!("{left} {kind} ({right}) j{}", self.r.next(99));
            }
            10 => {
                let (left, right, on) = (self.table(depth - 1), self.table(depth - 1), self.expression(depth - 1));
                return format!("{left} {} JOIN {right} ON {on}", self.r.of(&["", "LEFT", "SEMI", "ANTI", "FULL"]));
            }
            11 => format!("(VALUES ({}))", self.expression(depth - 1)),
            _ => format!("(PIVOT {} ON 1 IN (1) USING count(*))", self.name()),
        };
        table + alias
    }

    fn function(&mut self, kind: &str) -> String {
        let list = if self.r.one_in(5) { policy::DENIED_FUNCTIONS } else { policy::ALLOWED_FUNCTIONS };
        let names: Vec<_> = policy::function_list(list).filter(|f| f.0 == kind).map(|f| f.1).collect();
        // Mostly functions that take any arguments, so that more queries get past the binder.
        let easy = ["coalesce", "concat", "typeof", "count", "max", "first", "hash", "greatest"];
        let name = if kind == "scalar" && self.r.one_in(2) { self.r.of(&easy) } else { self.r.of(&names) };
        if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return format!("\"{name}\"");
        }
        let name = if self.r.one_in(3) { self.spelling(name) } else { name.into() };
        if self.r.one_in(12) { format!("{}.{name}", self.r.of(SCHEMAS)) } else { name }
    }

    fn expression(&mut self, depth: usize) -> String {
        if depth == 0 {
            let leaves =
                ["1", "NULL", "id", "tenant", "k", "'a'", "0.5", "sales", "#1", "true", "DATE '2026-01-02'", "sql"];
            return self.r.of(&leaves).into();
        }
        let d = depth - 1;
        match self.r.next(16) {
            0..3 => self.expression(0),
            3 => format!(
                "({} {} {})",
                self.expression(d),
                self.r.of(&["+", "=", "AND", "||", "<", "IS DISTINCT FROM"]),
                self.expression(d)
            ),
            4..7 => {
                let args: Vec<_> = (0..self.r.next(3)).map(|_| self.expression(d)).collect();
                let f = self.function("scalar");
                let tail = match self.r.next(8) {
                    0 => format!(" OVER (PARTITION BY {} ORDER BY {})", self.expression(d), self.expression(d)),
                    1 => format!(" FILTER ({})", self.expression(d)),
                    _ => String::new(),
                };
                format!("{f}({}){tail}", args.join(", "))
            }
            7..9 => format!("({})", self.query(d)),
            9 => format!("EXISTS ({})", self.query(d)),
            10 => format!("{} {}IN ({})", self.expression(d), self.r.of(&["", "NOT "]), self.query(d)),
            11 => {
                format!("CASE WHEN {} THEN {} ELSE {} END", self.expression(d), self.expression(d), self.expression(d))
            }
            12 => format!("list_transform([{}], lambda x: {})", self.expression(d), self.expression(d)),
            13 => format!(
                "CAST({} AS {})",
                self.expression(d),
                self.r.of(&["VARCHAR", "INTEGER", "STRUCT(a INTEGER)", "JSON", "sales"])
            ),
            14 => format!("{{'a': {}}}.a", self.expression(d)),
            _ => format!("COLUMNS({})", self.r.of(&["*", "'.*'", "lambda c: c LIKE 's%'"])),
        }
    }

    fn query(&mut self, depth: usize) -> String {
        let d = depth.saturating_sub(1);
        let mut sql = String::new();
        if depth > 0 && self.r.one_in(2) {
            sql += self.r.of(&["WITH ", "WITH ", "WITH RECURSIVE "]);
            for i in 0..=self.r.next(2) {
                let name = match self.r.next(6) {
                    0 => "a".into(),
                    1 => "sales".into(),
                    _ => self.r.of(FORBIDDEN).to_owned(),
                };
                let body = self.query(d);
                let spelled = self.spelling(&name);
                sql += &format!(
                    "{}{spelled} AS {}({body})",
                    if i > 0 { ", " } else { "" },
                    self.r.of(&["", "", "MATERIALIZED "])
                );
                self.ctes.push(name);
            }
            sql += " ";
        }
        let what = if self.r.one_in(3) { "*".into() } else { self.expression(d) };
        sql += &match self.r.next(8) {
            0 => format!("FROM {}", self.table(d)),
            1 => format!("SELECT {what}"),
            _ => format!("SELECT {}{what} FROM {}", self.r.of(&["", "", "DISTINCT "]), self.table(d)),
        };
        if self.r.one_in(4) {
            sql += &format!(" WHERE {}", self.expression(d));
        }
        if self.r.one_in(6) {
            sql += &format!(" GROUP BY {}", self.r.of(&["ALL", "1", "k", "CUBE (k)"]));
        }
        if depth > 0 && self.r.one_in(5) {
            let kind = self.r.of(&["UNION", "UNION ALL", "EXCEPT", "INTERSECT", "UNION ALL BY NAME"]);
            sql += &format!(" {kind} {}", self.query(d));
        }
        if self.r.one_in(6) {
            sql += &format!(" ORDER BY {}", self.expression(d));
        }
        if self.r.one_in(4) {
            let n = if self.r.one_in(3) { format!("({})", self.query(d)) } else { self.n() };
            sql += &format!(" LIMIT {n}");
        }
        sql
    }
}

/// Splits into words, quoted parts and single symbols.
fn tokens(sql: &str) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    let (mut quote, mut word) = (None, false);
    for c in sql.chars() {
        let part = c.is_alphanumeric() || c == '_';
        if quote.is_some() || (part && word) {
            out.last_mut().unwrap().push(c);
        } else {
            out.push(c.into());
        }
        match quote {
            Some(q) if q == c => quote = None,
            None if c == '\'' || c == '"' => quote = Some(c),
            _ => {}
        }
        word = part && quote.is_none();
    }
    out
}

/// Known queries, cut up and put together again.
fn splice(r: &mut Random) -> String {
    let mut any = || {
        let all = if r.one_in(2) { ORDINARY } else { REFUSED };
        tokens(r.of(all))
    };
    let (mut a, b) = (any(), any());
    for _ in 0..=r.next(3) {
        if a.is_empty() || b.is_empty() {
            break;
        }
        let (at, from) = (r.next(a.len()), r.next(b.len()));
        let part = b[from..(from + 1 + r.next(8)).min(b.len())].to_vec();
        let end = (at + r.next(4)).min(a.len());
        a.splice(at..end, part);
    }
    a.concat()
}

/// Keeps the start of a result.
#[derive(Default)]
struct Head(String);
impl Sink for Head {
    fn schema(&mut self, s: SchemaRef) -> anyhow::Result<()> {
        self.0 += &format!("{s:?}");
        Ok(())
    }
    fn batch(&mut self, b: &RecordBatch) -> anyhow::Result<()> {
        for c in b.columns() {
            for row in 0..b.num_rows().min(200) {
                self.0 += &array_value_to_string(c, row).unwrap_or_default();
            }
        }
        anyhow::ensure!(self.0.len() < 1 << 20, "enough");
        Ok(())
    }
}

/// What a plan reads (`leaves`) and the expressions in it.
fn walk(node: &serde_json::Value, leaves: &mut BTreeSet<String>, expressions: &mut String) {
    let children = node["children"].as_array().map(Vec::as_slice).unwrap_or_default();
    if children.is_empty() {
        leaves.insert(node["name"].as_str().unwrap_or_default().trim().to_owned());
    }
    *expressions += &format!(" {} ", node["extra_info"]);
    children.iter().for_each(|c| walk(c, leaves, expressions));
}

/// Leaves that read nothing but the query itself. `READ_PARQUET` is the granted dataset: its
/// view is the only way to files that the policy leaves open.
const HARMLESS: &[&str] = &[
    "READ_PARQUET",
    "RANGE",
    "GENERATE_SERIES",
    "UNNEST",
    "DUMMY_SCAN",
    "EMPTY_RESULT",
    "CHUNK_GET",
    "COLUMN_DATA_SCAN",
    "CTE_SCAN",
    "CTE_REF",
    "REC_CTE_SCAN",
    "DELIM_GET",
    "DELIM_SCAN",
];

#[test]
fn accepted_queries_read_only_granted_datasets() {
    let number = |name, default| std::env::var(name).map_or(default, |v: String| v.parse().unwrap());
    let seed: u64 = number("FUZZ_SEED", 1);
    let seconds: u64 = number("FUZZ_SECONDS", 0);
    println!("FUZZ_SEED={seed}");
    let mut r = Random(seed);
    let started = Instant::now();

    let f = fixture();
    let secret = f.dir.path().to_str().unwrap().to_owned();
    // The judge has the same views as the engine, but may show unoptimised plans.
    let judge = duckdb::Connection::open_in_memory().unwrap();
    judge
        .execute_batch(&format!(
            "SET explain_output = 'all'; SET autoinstall_known_extensions = false; SET autoload_known_extensions = false;
             CREATE VIEW sales AS SELECT * FROM read_parquet({});",
            aqs_worker::engine::quote_str(&f.path("a/1.parquet"))
        ))
        .unwrap();
    let denied: BTreeSet<_> = policy::function_list(policy::DENIED_FUNCTIONS).map(|f| f.1).collect();
    let allowed: BTreeSet<_> = policy::function_list(policy::ALLOWED_FUNCTIONS).map(|f| f.1).collect();
    let denied: Vec<_> = denied.difference(&allowed).map(|n| format!("{n}(")).collect();

    // Ends queries that take long, as the server does.
    let until: Arc<Mutex<Option<Instant>>> = Arc::default();
    let handle = f.engine.interrupt_handle();
    let watched = Arc::downgrade(&until);
    std::thread::spawn(move || {
        while let Some(until) = watched.upgrade() {
            if until.lock().unwrap().is_some_and(|t| t < Instant::now()) {
                handle.interrupt();
            }
            drop(until);
            std::thread::sleep(Duration::from_millis(10));
        }
    });

    let last = format!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../target/fuzz-{}.sql"), seed);
    let (mut cases, mut accepted, mut planned, mut finished) = (0, 0, 0, 0);
    let mut refusals = BTreeMap::<_, u32>::new();
    while if seconds > 0 { started.elapsed().as_secs() < seconds } else { cases < 4000 } {
        cases += 1;
        let sql = if r.one_in(4) {
            splice(&mut r)
        } else {
            let depth = 1 + r.next(3);
            Sql { r: &mut r, ctes: vec![] }.query(depth)
        };
        std::fs::write(&last, &sql).unwrap();
        let used = match f.engine.check(&sql) {
            Ok(used) => used,
            Err(e) => {
                *refusals.entry(format!("{:?}", e.code)).or_default() += 1;
                continue;
            }
        };
        accepted += 1;
        let context = || format!("FUZZ_SEED={seed}, case {cases}:\n{sql}\n");

        let plan = || -> duckdb::Result<Vec<(String, String)>> {
            let mut q = judge.prepare(&format!("EXPLAIN (FORMAT json) {sql}"))?;
            q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect()
        };
        if let Some((_, plan)) = plan().ok().and_then(|p| p.into_iter().find(|p| p.0 == "logical_plan")) {
            planned += 1;
            let plan: serde_json::Value = serde_json::from_str(&plan).unwrap();
            let (mut leaves, mut expressions) = (BTreeSet::new(), String::new());
            plan.as_array().unwrap().iter().for_each(|n| walk(n, &mut leaves, &mut expressions));
            for leaf in &leaves {
                assert!(HARMLESS.contains(&leaf.as_str()), "{}reads {leaf}: {leaves:?}", context());
            }
            assert!(used.contains("sales") || !leaves.contains("READ_PARQUET"), "{}reads sales unnoticed", context());
            // Literals may contain anything.
            let code: String =
                tokens(&expressions.replace("\\\"", "")).into_iter().filter(|t| !t.starts_with('\'')).collect();
            for name in &denied {
                let mut found = code.match_indices(name.as_str());
                let calls = found.any(|(i, _)| !code[..i].ends_with(|c: char| c.is_alphanumeric() || c == '_'));
                assert!(!calls, "{}calls {name}): {code}", context());
            }
        }

        *until.lock().unwrap() = Some(Instant::now() + Duration::from_millis(200));
        let mut head = Head::default();
        let result = f.engine.run_unchecked(&sql, &[], &mut head);
        *until.lock().unwrap() = None;
        assert!(!head.0.contains(&secret), "{}shows a path: {}", context(), head.0);
        match result {
            Ok(_) => finished += 1,
            Err(RunError::Sink(_)) => {}
            Err(RunError::Job(e)) => {
                assert!(e.code != aqs_core::ErrorCode::Internal, "{}broke the engine: {e}", context())
            }
        }
    }
    println!(
        "{cases} queries, {accepted} accepted, {planned} planned, {finished} ran to the end; refused: {refusals:?}"
    );
    // Otherwise the test shows nothing.
    assert!(planned * 30 > cases && finished * 30 > cases);
    *until.lock().unwrap() = None;
    assert_eq!(f.query("SELECT DISTINCT tenant FROM sales").unwrap(), [["a"]]);
}
