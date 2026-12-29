//! SQL policy: a second layer, not the tenant boundary. The boundary is the worker,
//! its credentials and its allowed paths.
//!
//! The statement is parsed by DuckDB itself through `json_serialize_sql`, so there is
//! no second parser to disagree with. The syntax tree is then checked against
//! allowlists: node types, functions and table references.

use aqs_core::{AqsError, ErrorCode};
use duckdb::Connection;
use serde_json::Value;
use std::collections::{BTreeSet, HashSet};
use std::sync::LazyLock;

pub const ALLOWED_FUNCTIONS: &str = include_str!("../policy/allowed_functions.txt");
pub const DENIED_FUNCTIONS: &str = include_str!("../policy/denied_functions.txt");

/// Parses a function list into `(kind, name)` pairs.
pub fn function_list(text: &'static str) -> impl Iterator<Item = (&'static str, &'static str)> {
    text.lines().filter(|l| !l.starts_with('#')).filter_map(|l| l.split_once(' '))
}

static ALLOWED: LazyLock<HashSet<(&str, &str)>> = LazyLock::new(|| function_list(ALLOWED_FUNCTIONS).collect());

const QUERY_NODES: &[&str] = &["SELECT_NODE", "SET_OPERATION_NODE", "RECURSIVE_CTE_NODE", "CTE_NODE"];
const TABLE_REFS: &[&str] = &["SUBQUERY", "JOIN", "EXPRESSION_LIST", "EMPTY", "PIVOT"];
const OTHER_TYPES: &[&str] = &[
    "ORDER_MODIFIER",
    "LIMIT_MODIFIER",
    "LIMIT_PERCENT_MODIFIER",
    "DISTINCT_MODIFIER",
    "ASCENDING",
    "DESCENDING",
    "ORDER_DEFAULT",
];
const EXPRESSION_CLASSES: &[&str] = &[
    "CONSTANT",
    "COLUMN_REF",
    "STAR",
    "FUNCTION",
    "OPERATOR",
    "CAST",
    "CASE",
    "COMPARISON",
    "CONJUNCTION",
    "WINDOW",
    "SUBQUERY",
    "BETWEEN",
    "LAMBDA",
    "LAMBDA_REF",
    "POSITIONAL_REFERENCE",
    "PARAMETER",
    "COLLATE",
    "TYPE",
];

fn refuse<T>(message: impl Into<String>) -> Result<T, AqsError> {
    Err(AqsError::new(ErrorCode::SqlNotAllowed, message))
}

/// Checks `sql` and returns the granted datasets it reads.
pub fn check(conn: &Connection, sql: &str, granted: &BTreeSet<String>) -> Result<BTreeSet<String>, AqsError> {
    let text: String = conn
        .query_row("SELECT json_serialize_sql(?)", [sql], |r| r.get(0))
        .map_err(|e| AqsError::new(ErrorCode::SqlError, format!("the SQL could not be parsed: {e}")))?;
    // Default recursion limit of serde_json (128) also bounds the walk below.
    let tree: Value = serde_json::from_str(&text).or_else(|e| {
        if e.to_string().contains("recursion limit") {
            refuse("the query is nested too deeply")
        } else {
            Err(AqsError::new(ErrorCode::SqlError, "the SQL syntax tree could not be read"))
        }
    })?;
    if tree["error"].as_bool() != Some(false) {
        let message = tree["error_message"].as_str().unwrap_or("invalid SQL");
        return if tree["error_type"] == "not implemented" {
            refuse("only a single SELECT statement is allowed")
        } else {
            Err(AqsError::new(ErrorCode::SqlError, message))
        };
    }
    let [statement] = tree["statements"].as_array().map(Vec::as_slice).unwrap_or(&[]) else {
        return refuse("exactly one SELECT statement is allowed");
    };
    let mut walk = Walk { granted, used: BTreeSet::new() };
    walk.visit(statement, &Scope::default())?;
    Ok(walk.used)
}

/// Names of the common table expressions visible at one point of the tree.
///
/// Scoping must be exact. If an inner CTE called `duckdb_views` made the same name
/// acceptable elsewhere, an outer reference would reach the real catalog view. For the
/// same reason names are folded like DuckDB does it, in ASCII only: in Unicode, the Kelvin
/// sign folds to "k".
#[derive(Clone, Default)]
struct Scope(BTreeSet<String>);

impl Scope {
    fn with(&self, name: &str) -> Scope {
        let mut s = self.clone();
        s.0.insert(name.to_ascii_lowercase());
        s
    }
}

struct Walk<'a> {
    granted: &'a BTreeSet<String>,
    used: BTreeSet<String>,
}

impl Walk<'_> {
    fn visit(&mut self, v: &Value, scope: &Scope) -> Result<(), AqsError> {
        match v {
            Value::Array(items) => items.iter().try_for_each(|i| self.visit(i, scope)),
            Value::Object(map) => {
                if let Some(class) = map.get("class").and_then(Value::as_str) {
                    if !EXPRESSION_CLASSES.contains(&class) {
                        return refuse(format!("this kind of expression is not allowed: {class}"));
                    }
                    if map.contains_key("function_name") {
                        self.function(v, "scalar")?;
                    }
                    // Literals carry no nested syntax.
                    if class == "CONSTANT" {
                        return Ok(());
                    }
                } else if let Some(kind) = map.get("type").and_then(Value::as_str) {
                    if QUERY_NODES.contains(&kind) {
                        return self.query_node(v, kind, scope);
                    }
                    match kind {
                        "BASE_TABLE" => return self.table(v, scope),
                        "TABLE_FUNCTION" => {
                            self.function(&v["function"], "table")?;
                            // DuckDB nests table-function arguments (including subqueries) inside `function.children`.
                            return map.values().try_for_each(|x| self.visit(x, scope));
                        }
                        k if TABLE_REFS.contains(&k) || OTHER_TYPES.contains(&k) => {}
                        k => return refuse(format!("this kind of query is not allowed: {k}")),
                    }
                }
                map.values().try_for_each(|x| self.visit(x, scope))
            }
            _ => Ok(()),
        }
    }

    /// CTEs see earlier CTEs, never themselves. Only the recursive half of a
    /// recursive CTE sees its own name.
    fn query_node(&mut self, v: &Value, kind: &str, scope: &Scope) -> Result<(), AqsError> {
        let mut scope = scope.clone();
        if let Some(entries) = v["cte_map"]["map"].as_array() {
            for e in entries {
                self.visit(&e["value"], &scope)?;
                scope = scope.with(e["key"].as_str().unwrap_or_default());
            }
        }
        let own_name = match kind {
            "RECURSIVE_CTE_NODE" => Some(("right", "cte_name")),
            "CTE_NODE" => Some(("child", "cte_name")),
            _ => None,
        };
        for (key, child) in v.as_object().into_iter().flatten() {
            match own_name {
                _ if key == "cte_map" => {}
                Some((field, name)) if key == field => {
                    let inner = scope.with(v[name].as_str().unwrap_or_default());
                    self.visit(child, &inner)?;
                }
                _ => self.visit(child, &scope)?,
            }
        }
        Ok(())
    }

    fn path_parts(v: &Value) -> Result<Vec<String>, AqsError> {
        let Some(arr) = v["qualified_name"]["path"].as_array() else {
            return if v["qualified_name"]["path"].is_null() { Ok(vec![]) } else { refuse("invalid qualified name") };
        };
        arr.iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_ascii_lowercase)
                    .ok_or_else(|| AqsError::new(ErrorCode::SqlNotAllowed, "invalid qualified name"))
            })
            .collect()
    }

    fn function(&self, f: &Value, kind: &str) -> Result<(), AqsError> {
        let name = f["function_name"].as_str().unwrap_or_default().to_ascii_lowercase();
        let path = Self::path_parts(f)?;
        let allowed = |n: &str| ALLOWED.contains(&(kind, n));
        let path_ok = match path.as_slice() {
            [] => true,
            [n] => allowed(n),
            [schema, n] if schema == "main" => allowed(n),
            _ => false,
        };
        if allowed(&name) && path_ok { Ok(()) } else { refuse(format!("function {name}() is not allowed")) }
    }

    fn table(&mut self, t: &Value, scope: &Scope) -> Result<(), AqsError> {
        let path = Self::path_parts(t)?;
        let legacy = t["table_name"].as_str().unwrap_or_default().to_ascii_lowercase();
        let (name, qualified) = match path.as_slice() {
            [n] => (n, false),
            [s, n] if s == "main" => (n, true),
            _ => return refuse("tables are referred to by dataset name only"),
        };
        if *name != legacy {
            return refuse("tables are referred to by dataset name only");
        }
        if !t["at_clause"].is_null() {
            return refuse("AT is not supported");
        }
        if !qualified && scope.0.contains(name) {
            return Ok(());
        }
        if self.granted.contains(name) {
            self.used.insert(name.clone());
            return Ok(());
        }
        refuse(format!("dataset \"{name}\" does not exist or is not granted to this key"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn path_parts_rejects_non_strings() {
        assert_eq!(
            Walk::path_parts(&json!({ "qualified_name": { "path": ["main", "Sales"] } })).unwrap(),
            ["main", "sales"]
        );
        assert!(Walk::path_parts(&json!({ "qualified_name": { "path": null } })).unwrap().is_empty());
        assert!(Walk::path_parts(&json!({ "qualified_name": { "path": ["main", 123] } })).is_err());
        assert!(Walk::path_parts(&json!({ "qualified_name": { "path": "sales" } })).is_err());
    }
}
