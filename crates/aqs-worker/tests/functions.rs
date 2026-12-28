//! Run on every engine upgrade: each function the engine offers must have been reviewed.

use aqs_worker::policy::{ALLOWED_FUNCTIONS, DENIED_FUNCTIONS, function_list};
use std::collections::BTreeSet;

#[test]
fn every_engine_function_is_reviewed() {
    let conn = duckdb::Connection::open_in_memory().unwrap();
    let mut stmt = conn
        .prepare(
            "SELECT DISTINCT CASE WHEN function_type LIKE 'table%' THEN 'table' ELSE 'scalar' END, lower(function_name)
             FROM duckdb_functions() WHERE function_type <> 'pragma'",
        )
        .unwrap();
    let engine: BTreeSet<(String, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let own = |t| function_list(t).map(|(a, b)| (a.to_owned(), b.to_owned())).collect::<BTreeSet<_>>();
    let (allowed, denied) = (own(ALLOWED_FUNCTIONS), own(DENIED_FUNCTIONS));
    assert!(allowed.is_disjoint(&denied));
    let reviewed: BTreeSet<_> = allowed.union(&denied).cloned().collect();
    let new: Vec<_> = engine.difference(&reviewed).collect();
    assert!(new.is_empty(), "not reviewed, add to an allow or deny list: {new:?}");
    // `unnest` in a select list is syntax, not a catalog entry.
    let gone: Vec<_> = allowed.difference(&engine).filter(|(k, n)| (k.as_str(), n.as_str()) != ("scalar", "unnest")).collect();
    assert!(gone.is_empty(), "no longer in the engine: {gone:?}");
}
