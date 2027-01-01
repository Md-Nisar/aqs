//! What a project may store and compute in total.

use crate::{Db, Scope, StoreResult, db::Tx};
use aqs_core::{AqsError, ErrorCode};
use serde::Serialize;
use uuid::Uuid;

/// Everything a project occupies, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct Stored {
    /// Files of the current dataset versions.
    pub current: i64,
    /// Files of replaced versions and deleted datasets that are still kept.
    pub replaced: i64,
    /// Uploads that no version uses yet.
    pub uploads: i64,
    /// Results of queries, until they expire.
    pub results: i64,
    /// Text of queries, until it is purged or the query is deleted.
    pub sql: i64,
}

impl Stored {
    pub fn total(&self) -> i64 {
        [self.replaced, self.uploads, self.results, self.sql].iter().fold(self.current, |a, b| a.saturating_add(*b))
    }
}

pub fn storage_full(limit: i64) -> AqsError {
    AqsError::new(
        ErrorCode::QuotaExceeded,
        format!("this project may store {limit} bytes in total; see /v1/quotas for what occupies them"),
    )
}

pub(crate) async fn stored(tx: &mut Tx, project: Uuid) -> StoreResult<Stored> {
    Ok(sqlx::query_as!(
        Stored,
        r#"WITH data AS (
             SELECT coalesce(sum(d.stored_bytes), 0)::bigint AS stored, coalesce(sum(v.byte_count), 0)::bigint AS current
             FROM datasets d LEFT JOIN dataset_versions v
               ON v.dataset_id = d.id AND v.version = d.current_version AND d.deleted_at IS NULL
             WHERE d.project_id = $1 AND d.purged_at IS NULL)
           SELECT
             (SELECT current FROM data) AS "current!",
             (SELECT stored - current FROM data) AS "replaced!",
             (SELECT coalesce(sum(u.size_bytes), 0)::bigint FROM datasets d JOIN dataset_uploads u ON u.dataset_id = d.id
                LEFT JOIN dataset_versions v ON v.id = u.version_id
              WHERE d.project_id = $1 AND d.purged_at IS NULL AND (v.id IS NULL OR v.state = 'PENDING')) AS "uploads!",
             (SELECT coalesce(sum(byte_count), 0)::bigint FROM query_results
              WHERE project_id = $1 AND purged_at IS NULL) AS "results!",
             (SELECT coalesce(sum(sql_bytes), 0)::bigint FROM queries
              WHERE project_id = $1 AND sql_encrypted IS NOT NULL) AS "sql!""#,
        project
    )
    .fetch_one(&mut **tx)
    .await?)
}

/// Fails when the project stores more than it may. Uploads that end at the same time wait
/// for each other here, so they cannot pass the limit together.
pub(crate) async fn check_stored(tx: &mut Tx, project: Uuid) -> StoreResult<()> {
    let limit = sqlx::query_scalar!(
        "SELECT max_stored_bytes FROM project_limits WHERE project_id = $1 AND max_stored_bytes IS NOT NULL FOR UPDATE",
        project
    )
    .fetch_optional(&mut **tx)
    .await?
    .flatten();
    match limit {
        Some(limit) if stored(tx, project).await?.total() > limit => Err(storage_full(limit).into()),
        _ => Ok(()),
    }
}

/// A project with a quota, and what it has used.
#[derive(Debug, Clone, Copy)]
pub struct QuotaUse {
    pub project: Uuid,
    pub quota: &'static str,
    pub used: i64,
    pub limit: i64,
}

impl Db {
    /// What every project has used of its quotas. Quotas of 0 are left out: they block a
    /// project on purpose.
    pub async fn quota_use(&self) -> StoreResult<Vec<QuotaUse>> {
        let mut tx = self.begin(Scope::System).await?;
        let rows = sqlx::query!(
            r#"SELECT l.project_id, l.max_stored_bytes, l.max_compute_ms_per_month,
                 coalesce(c.compute_ms, 0) AS "compute_ms!"
               FROM project_limits l LEFT JOIN project_compute c
                 ON c.project_id = l.project_id AND c.month = date_trunc('month', now() AT TIME ZONE 'UTC')::date
               WHERE l.max_stored_bytes > 0 OR l.max_compute_ms_per_month > 0"#
        )
        .fetch_all(&mut *tx)
        .await?;
        let mut all = vec![];
        for r in rows {
            let project = r.project_id;
            if let Some(limit) = r.max_compute_ms_per_month.filter(|l| *l > 0) {
                all.push(QuotaUse { project, quota: "compute", used: r.compute_ms, limit });
            }
            if let Some(limit) = r.max_stored_bytes.filter(|l| *l > 0) {
                all.push(QuotaUse { project, quota: "storage", used: stored(&mut tx, project).await?.total(), limit });
            }
        }
        Ok(all)
    }

    pub async fn stored(&self, project: Uuid) -> StoreResult<Stored> {
        let mut tx = self.begin(Scope::Project(project)).await?;
        stored(&mut tx, project).await
    }

    /// Compute time in this calendar month, in UTC.
    pub async fn compute_this_month(&self, project: Uuid) -> StoreResult<i64> {
        let mut tx = self.begin(Scope::Project(project)).await?;
        Ok(sqlx::query_scalar!(
            "SELECT compute_ms FROM project_compute
             WHERE project_id = $1 AND month = date_trunc('month', now() AT TIME ZONE 'UTC')::date",
            project
        )
        .fetch_optional(&mut *tx)
        .await?
        .unwrap_or(0))
    }
}
