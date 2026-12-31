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
}

impl Stored {
    pub fn total(&self) -> i64 {
        [self.replaced, self.uploads, self.results].iter().fold(self.current, |a, b| a.saturating_add(*b))
    }
}

pub fn storage_full(limit: i64) -> AqsError {
    AqsError::new(
        ErrorCode::QuotaExceeded,
        format!("this project may store {limit} bytes in total; see /v1/quotas for what occupies them"),
    )
}

pub(crate) async fn stored(tx: &mut Tx, project: Uuid) -> StoreResult<Stored> {
    // Versions share files, and each file counts once.
    Ok(sqlx::query_as!(
        Stored,
        r#"WITH files AS (
             SELECT f.object_key, max(f.size_bytes) AS size,
               bool_or(d.deleted_at IS NULL AND v.version = d.current_version) AS current
             FROM datasets d JOIN dataset_versions v ON v.dataset_id = d.id JOIN dataset_files f ON f.version_id = v.id
             WHERE d.project_id = $1 AND d.purged_at IS NULL AND v.purged_at IS NULL
             GROUP BY f.object_key)
           SELECT
             (SELECT coalesce(sum(size) FILTER (WHERE current), 0)::bigint FROM files) AS "current!",
             (SELECT coalesce(sum(size) FILTER (WHERE NOT current), 0)::bigint FROM files) AS "replaced!",
             (SELECT coalesce(sum(u.size_bytes), 0)::bigint FROM datasets d JOIN dataset_uploads u ON u.dataset_id = d.id
                LEFT JOIN dataset_versions v ON v.id = u.version_id
              WHERE d.project_id = $1 AND d.purged_at IS NULL AND (v.id IS NULL OR v.state = 'PENDING')) AS "uploads!",
             (SELECT coalesce(sum(byte_count), 0)::bigint FROM query_results
              WHERE project_id = $1 AND purged_at IS NULL) AS "results!""#,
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

impl Db {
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
