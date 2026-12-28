//! Core types shared by every AQS crate: no I/O, no database, no DuckDB.

pub mod error;
pub mod id;
pub mod limits;
pub mod state;

pub use error::{AqsError, ErrorCode, Result};
pub use limits::ProjectLimits;
pub use state::{QueryState, Transition};

use serde::{Deserialize, Serialize};

/// What an API key may do. Dataset access is granted separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Manages an organization's projects. Cannot read data.
    OrgAdmin,
    /// Manages one project and can read and write all of its datasets.
    Admin,
    /// Creates datasets and queries those granted to it.
    Writer,
    /// Queries datasets granted to it.
    Reader,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::OrgAdmin => "org_admin",
            Role::Admin => "admin",
            Role::Writer => "writer",
            Role::Reader => "reader",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        [Role::OrgAdmin, Role::Admin, Role::Writer, Role::Reader].into_iter().find(|r| r.as_str() == s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    Read,
    Write,
}

impl Permission {
    pub fn as_str(self) -> &'static str {
        match self {
            Permission::Read => "read",
            Permission::Write => "write",
        }
    }
}

/// A column of a dataset or a result, with its DuckDB type name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ColumnInfo {
    pub name: String,
    #[serde(rename = "type")]
    pub data_type: String,
}

/// Dataset names become view names, so keep them to plain lower-case identifiers.
pub fn validate_dataset_name(name: &str) -> Result<()> {
    let mut chars = name.chars();
    let ok = name.len() <= 63
        && chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    if ok {
        Ok(())
    } else {
        Err(AqsError::invalid(
            "dataset names are 1 to 63 characters: a lower-case letter, then lower-case letters, digits or underscores",
        ))
    }
}

const MAX_ENGINE_MESSAGE: usize = 4000;

/// Removes URLs from an engine message. Worker file locations are presigned, so a
/// URL in an error message would hand out a temporary credential. Queries can produce
/// messages of any size, so they are also cut.
pub fn redact_urls(message: &str) -> String {
    let (message, cut) = match message.char_indices().map(|(i, _)| i).find(|i| *i >= MAX_ENGINE_MESSAGE) {
        Some(end) => (&message[..end], true),
        None => (message, false),
    };
    let mut out = String::with_capacity(message.len());
    let mut rest = message;
    while let Some(pos) = ["http://", "https://", "s3://"].iter().filter_map(|p| rest.find(p)).min() {
        out.push_str(&rest[..pos]);
        out.push_str("<dataset file>");
        let tail = &rest[pos..];
        let end =
            tail.find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | ',')).unwrap_or(tail.len());
        rest = &tail[end..];
    }
    out.push_str(rest);
    if cut {
        out.push_str("...");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dataset_names() {
        for ok in ["a", "sales_2026", &"x".repeat(63)] {
            assert!(validate_dataset_name(ok).is_ok(), "{ok}");
        }
        for bad in ["", "1a", "A", "a-b", "a.b", "a\"b", "é", &"x".repeat(64)] {
            assert!(validate_dataset_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn urls_are_redacted() {
        let m = r#"IO Error on "http://s3/a?X-Amz-Signature=abc", then https://x/y?z=1 failed"#;
        assert_eq!(redact_urls(m), r#"IO Error on "<dataset file>", then <dataset file> failed"#);
        assert_eq!(redact_urls("no url"), "no url");
        assert!(redact_urls(&"é s3://a ".repeat(1_000_000)).len() < 20_000);
    }
}
