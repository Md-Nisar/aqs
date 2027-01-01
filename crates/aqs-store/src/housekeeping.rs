//! Retention. Each step handles a bounded batch and is safe to repeat.

use crate::{Db, Scope, StoreResult};
use aqs_core::{AqsError, ErrorCode};
use sqlx::types::time::OffsetDateTime;
use uuid::Uuid;

/// Most rows one step handles. A step that returns this many has more to do.
pub const BATCH: i64 = 500;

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
    /// query succeeded stays, with its columns unless they take a lot of space.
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
             UPDATE query_results r SET purged_at = now(), inline_data = NULL, manifest_key = NULL,
               schema = CASE WHEN pg_column_size(schema) > 65536 THEN '[]' ELSE schema END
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

    /// Gives up the files of versions that were replaced longer than `keep` ago, except files
    /// that another version still uses.
    pub async fn purge_versions(&self, keep: time::Duration) -> StoreResult<u64> {
        let before = OffsetDateTime::now_utc() - keep;
        let mut tx = self.begin(Scope::System).await?;
        let due = sqlx::query!(
            "SELECT v.id, v.dataset_id FROM dataset_versions v JOIN datasets d ON d.id = v.dataset_id
             WHERE v.replaced_at <= $1 AND v.purged_at IS NULL AND d.purged_at IS NULL
               AND NOT EXISTS (SELECT 1 FROM dataset_versions p WHERE p.dataset_id = d.id AND p.state = 'PENDING')
             ORDER BY v.replaced_at LIMIT $2",
            before,
            BATCH
        )
        .fetch_all(&mut *tx)
        .await?;
        drop(tx);
        for v in &due {
            let mut tx = self.begin(Scope::System).await?;
            // Without this lock, a restore at the same time could make a version without files
            // the current one. A commit in progress keeps files of the current version, which
            // is never given up; that nothing at all is given up meanwhile is a second guard.
            sqlx::query!("SELECT 1 AS one FROM datasets WHERE id = $1 FOR UPDATE", v.dataset_id)
                .fetch_one(&mut *tx)
                .await?;
            let purged = sqlx::query!(
                "UPDATE dataset_versions SET purged_at = now() WHERE id = $1 AND replaced_at <= $2 AND purged_at IS NULL
                   AND NOT EXISTS (SELECT 1 FROM dataset_versions WHERE dataset_id = $3 AND state = 'PENDING')",
                v.id,
                before,
                v.dataset_id
            )
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if purged == 1 {
                sqlx::query!(
                    "UPDATE datasets SET stored_bytes = stored_bytes - aqs_own_bytes($1) WHERE id = $2",
                    v.id,
                    v.dataset_id
                )
                .execute(&mut *tx)
                .await?;
                sqlx::query!(
                    "INSERT INTO object_deletions (object_key, delete_after)
                     SELECT DISTINCT f.object_key, now() FROM dataset_files f WHERE f.version_id = $1 AND NOT EXISTS (
                       SELECT 1 FROM dataset_files o WHERE o.object_key = f.object_key AND o.version_id <> $1)
                     ON CONFLICT DO NOTHING",
                    v.id
                )
                .execute(&mut *tx)
                .await?;
                sqlx::query!("DELETE FROM dataset_files WHERE version_id = $1", v.id).execute(&mut *tx).await?;
                tx.commit().await?;
            }
        }
        Ok(due.len() as u64)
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

    /// Puts a deletion that failed behind the others.
    pub async fn deletion_failed(&self, key: &str) -> StoreResult<()> {
        let mut tx = self.begin(Scope::System).await?;
        sqlx::query!(
            "UPDATE object_deletions SET delete_after = now() + interval '10 minutes' WHERE object_key = $1",
            key
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Expired results and objects that should be gone by now.
    pub async fn retention_backlog(&self) -> StoreResult<i64> {
        let mut tx = self.begin(Scope::System).await?;
        Ok(sqlx::query_scalar!(
            r#"SELECT (SELECT count(*) FROM query_results WHERE expires_at <= now() AND purged_at IS NULL)
                    + (SELECT count(*) FROM object_deletions WHERE delete_after <= now()) AS "n!""#
        )
        .fetch_one(&mut *tx)
        .await?)
    }

    pub async fn deletion_done(&self, key: &str) -> StoreResult<()> {
        let mut tx = self.begin(Scope::System).await?;
        sqlx::query!("DELETE FROM object_deletions WHERE object_key = $1", key).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Fails versions that no task is working on, except those in `known` and those
    /// younger than `min_age`, whose task may just be starting.
    pub async fn recover_versions(&self, known: &[Uuid], min_age: time::Duration) -> StoreResult<usize> {
        let mut tx = self.begin(Scope::System).await?;
        let stranded = sqlx::query!(
            "SELECT project_id, id FROM dataset_versions WHERE state = 'PENDING' AND created_at <= $1 AND id <> ALL($2)",
            OffsetDateTime::now_utc() - min_age,
            known
        )
        .fetch_all(&mut *tx)
        .await?;
        drop(tx);
        let error =
            AqsError::new(ErrorCode::ServerRestarted, "the server lost track of the registration, commit again");
        for v in &stranded {
            self.fail_version(v.project_id, v.id, &error).await?;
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
    pub async fn fail_orphans(&self, known: &[Uuid], write_grace: time::Duration) -> StoreResult<u64> {
        let mut tx = self.begin(Scope::System).await?;
        let error = AqsError::new(ErrorCode::ServerRestarted, "the server lost track of the query");
        let n = sqlx::query_scalar!(
            r#"WITH lost AS (
               UPDATE queries SET state = 'FAILED', error_code = $2, error_message = $3, retryable = true, finished_at = now()
               WHERE state IN ('QUEUED', 'RUNNING', 'FINALIZING') AND created_at < now() - interval '15 seconds'
                 AND id <> ALL($1)
               RETURNING id, project_id, attempt),
             objects AS (
               INSERT INTO object_deletions (object_key, delete_after)
               SELECT c.prefix || '/q/' || lost.id || '/', $4
               FROM lost JOIN storage_connections c ON c.project_id = lost.project_id AND c.provider = 'managed'
               WHERE lost.attempt > 0
               ON CONFLICT DO NOTHING)
             SELECT count(*) AS "n!" FROM lost"#,
            known,
            error.code.as_str(),
            error.message,
            OffsetDateTime::now_utc() + write_grace
        )
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(n as u64)
    }

    /// Queues the objects of an attempt for deletion, unless its result was saved after all
    /// and only the answer of the database got lost. Like every deletion of something
    /// unfinished it waits for `write_grace`: the store may still be busy with a write whose
    /// sender gave up or died, and would create the object after its deletion.
    pub async fn discard_attempt(
        &self,
        query: Uuid,
        attempt: i32,
        prefix: &str,
        write_grace: time::Duration,
    ) -> StoreResult<()> {
        let mut tx = self.begin(Scope::System).await?;
        sqlx::query!(
            "INSERT INTO object_deletions (object_key, delete_after)
             SELECT $1, $5 WHERE NOT EXISTS (SELECT 1 FROM queries
               WHERE id = $2 AND created_at = $3 AND attempt = $4 AND state IN ('FINALIZING', 'SUCCEEDED'))
             ON CONFLICT DO NOTHING",
            prefix,
            query,
            aqs_core::id::created_at(query),
            attempt,
            OffsetDateTime::now_utc() + write_grace
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Records objects before they are written. Whoever finishes writing claims them in the
    /// transaction that refers to them; what nobody claims is deleted after `ttl`. So a
    /// crash or a disconnect at any point leaves no unknown object behind.
    pub async fn plan_objects(&self, keys: &[String], ttl: time::Duration) -> StoreResult<()> {
        let mut tx = self.begin(Scope::System).await?;
        sqlx::query!(
            "INSERT INTO object_deletions (object_key, delete_after) SELECT k, $2 FROM unnest($1::text[]) k
             ON CONFLICT (object_key) DO UPDATE SET delete_after = excluded.delete_after",
            keys,
            OffsetDateTime::now_utc() + ttl
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Deletes planned objects after `write_grace`. Claimed ones are no longer planned and stay.
    pub async fn abandon_objects(&self, keys: &[String], write_grace: time::Duration) -> StoreResult<()> {
        let mut tx = self.begin(Scope::System).await?;
        let at = OffsetDateTime::now_utc() + write_grace;
        sqlx::query!("UPDATE object_deletions SET delete_after = $2 WHERE object_key = ANY($1)", keys, at)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }
}
