//! Retention. Each step handles a bounded batch and is safe to repeat.

use crate::{Db, Scope, StoreResult};
use aqs_core::{AqsError, ErrorCode};
use sqlx::types::time::OffsetDateTime;
use uuid::Uuid;

const BATCH: i64 = 500;

impl Db {
    pub async fn ensure_partitions(&self, months_ahead: i32) -> StoreResult<i32> {
        let mut tx = self.begin(Scope::System).await?;
        let made = sqlx::query_scalar!(r#"SELECT aqs_ensure_partitions($1) AS "n!""#, months_ahead)
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(made)
    }

    /// Drops expired results and queues their objects for deletion. The record that the
    /// query succeeded stays.
    pub async fn expire_results(&self) -> StoreResult<u64> {
        let mut tx = self.begin(Scope::System).await?;
        let n = sqlx::query!(
            "WITH due AS (
               SELECT r.query_id, r.project_id, r.manifest_key FROM query_results r
               WHERE expires_at <= now() AND purged_at IS NULL LIMIT $1 FOR UPDATE SKIP LOCKED),
             objects AS (
               INSERT INTO object_deletions (object_key, delete_after)
               SELECT c.prefix || '/q/' || due.query_id || '/', now()
               FROM due JOIN storage_connections c ON c.project_id = due.project_id AND c.provider = 'managed'
               WHERE due.manifest_key IS NOT NULL
               ON CONFLICT DO NOTHING)
             UPDATE query_results r SET purged_at = now(), inline_data = NULL, manifest_key = NULL
             FROM due WHERE r.query_id = due.query_id",
            BATCH
        )
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;
        Ok(n)
    }

    /// Removes SQL text and parameters; the fingerprint stays.
    pub async fn purge_sql_text(&self, older_than: time::Duration) -> StoreResult<u64> {
        let mut tx = self.begin(Scope::System).await?;
        let n = sqlx::query!(
            "UPDATE queries q SET sql_encrypted = NULL
             FROM (SELECT id, created_at FROM queries
                   WHERE created_at < $1 AND sql_encrypted IS NOT NULL AND finished_at IS NOT NULL LIMIT $2) due
             WHERE q.id = due.id AND q.created_at = due.created_at",
            OffsetDateTime::now_utc() - older_than,
            BATCH
        )
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;
        Ok(n)
    }

    /// Expired idempotency keys, uploads nobody committed, and deleted datasets.
    pub async fn sweep(&self, upload_ttl: time::Duration, dataset_grace: time::Duration) -> StoreResult<()> {
        let now = OffsetDateTime::now_utc();
        let mut tx = self.begin(Scope::System).await?;
        sqlx::query!("DELETE FROM idempotency_keys WHERE expires_at <= now()").execute(&mut *tx).await?;
        sqlx::query!(
            "WITH gone AS (DELETE FROM dataset_uploads WHERE version_id IS NULL AND created_at < $1 RETURNING object_key)
             INSERT INTO object_deletions (object_key, delete_after) SELECT object_key, now() FROM gone
             ON CONFLICT DO NOTHING",
            now - upload_ttl
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query!(
            "WITH gone AS (
               UPDATE datasets SET purged_at = now() WHERE deleted_at < $1 AND purged_at IS NULL RETURNING id, project_id)
             INSERT INTO object_deletions (object_key, delete_after)
             SELECT c.prefix || '/d/' || gone.id || '/', now()
             FROM gone JOIN storage_connections c ON c.project_id = gone.project_id AND c.provider = 'managed'
             ON CONFLICT DO NOTHING",
            now - dataset_grace
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Object keys due for deletion. A key ending in `/` stands for everything below it.
    pub async fn due_deletions(&self) -> StoreResult<Vec<String>> {
        let mut tx = self.begin(Scope::System).await?;
        Ok(sqlx::query_scalar!(
            "SELECT object_key FROM object_deletions WHERE delete_after <= now() ORDER BY delete_after LIMIT $1",
            BATCH
        )
        .fetch_all(&mut *tx)
        .await?)
    }

    pub async fn deletion_done(&self, key: &str) -> StoreResult<()> {
        let mut tx = self.begin(Scope::System).await?;
        sqlx::query!("DELETE FROM object_deletions WHERE object_key = $1", key).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Versions left pending by a previous run of the server: `(project, version)`.
    pub async fn stranded_versions(&self) -> StoreResult<Vec<(Uuid, Uuid)>> {
        let mut tx = self.begin(Scope::System).await?;
        Ok(sqlx::query!("SELECT project_id, id FROM dataset_versions WHERE state = 'PENDING'")
            .fetch_all(&mut *tx)
            .await?
            .into_iter()
            .map(|r| (r.project_id, r.id))
            .collect())
    }

    pub async fn recover_versions(&self) -> StoreResult<usize> {
        let stranded = self.stranded_versions().await?;
        let error = AqsError::new(ErrorCode::ServerRestarted, "the server restarted during registration, commit again");
        for (project, version) in &stranded {
            self.fail_version(*project, *version, &error).await?;
        }
        Ok(stranded.len())
    }
}

/// Repairs. These find rows whose owner in this process is gone.
impl Db {
    /// `QUEUED` to `TIMED_OUT` for a query that waited too long.
    pub async fn time_out_queued(&self, id: Uuid, error: &AqsError) -> StoreResult<bool> {
        let mut tx = self.begin(Scope::System).await?;
        let n = sqlx::query!(
            "UPDATE queries SET state = 'TIMED_OUT', error_code = $3, error_message = $4, finished_at = now()
             WHERE id = $1 AND created_at = $2 AND state = 'QUEUED'",
            id,
            aqs_core::id::created_at(id),
            error.code.as_str(),
            error.message
        )
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;
        Ok(n == 1)
    }

    /// Fails unfinished queries that no task is working on. `known` lists the ones that
    /// are; recent rows are left alone because their task may just be starting.
    pub async fn fail_orphans(&self, known: &[Uuid]) -> StoreResult<u64> {
        let mut tx = self.begin(Scope::System).await?;
        let error = AqsError::new(ErrorCode::ServerRestarted, "the server lost track of the query");
        let n = sqlx::query!(
            "UPDATE queries SET state = 'FAILED', error_code = $2, error_message = $3, retryable = true, finished_at = now()
             WHERE state IN ('QUEUED', 'RUNNING', 'FINALIZING') AND created_at < now() - interval '15 seconds'
               AND id <> ALL($1)",
            known,
            error.code.as_str(),
            error.message
        )
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;
        Ok(n)
    }

    /// Queues objects for deletion. A key ending in `/` stands for everything below it.
    pub async fn discard_objects(&self, key: &str) -> StoreResult<()> {
        let mut tx = self.begin(Scope::System).await?;
        sqlx::query!(
            "INSERT INTO object_deletions (object_key, delete_after) VALUES ($1, now()) ON CONFLICT DO NOTHING",
            key
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
}
