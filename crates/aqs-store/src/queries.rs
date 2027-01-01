//! Durable query state. Every change is a conditional update that checks the current
//! state and the attempt number, following the model in `aqs_core::state`.

use crate::{Db, Scope, StoreError, StoreResult, db::Tx};
use aqs_core::{AqsError, ColumnInfo, ErrorCode, QueryState, id::created_at};
use serde::{Deserialize, Serialize};
use sqlx::types::{Json, time::OffsetDateTime};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct UsedVersion {
    pub dataset: String,
    pub version: i32,
    pub version_id: Uuid,
}

#[derive(Debug, Clone)]
pub struct NewQuery {
    pub id: Uuid,
    pub project_id: Uuid,
    pub api_key_id: Uuid,
    pub sql_encrypted: Vec<u8>,
    pub sql_fingerprint: Vec<u8>,
    pub timeout_ms: i64,
    pub max_result_bytes: i64,
    pub deadline: OffsetDateTime,
}

pub struct Idempotency<'a> {
    pub key: &'a str,
    pub request_hash: &'a [u8],
    pub ttl: time::Duration,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Submitted {
    New,
    Replay(Uuid),
}

/// A query without its SQL, which can be 2 MB: see [`Db::query_text`].
#[derive(Debug, Clone)]
pub struct QueryRow {
    pub id: Uuid,
    pub project_id: Uuid,
    pub api_key_id: Uuid,
    pub state: String,
    pub attempt: i32,
    pub sql_fingerprint: Vec<u8>,
    pub timeout_ms: i64,
    pub max_result_bytes: i64,
    pub deadline: OffsetDateTime,
    pub created_at: OffsetDateTime,
    pub started_at: Option<OffsetDateTime>,
    pub finished_at: Option<OffsetDateTime>,
    pub cancel_requested_at: Option<OffsetDateTime>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub retryable: bool,
    pub dataset_versions: Json<Vec<UsedVersion>>,
}

/// What the queue needs to know about a query.
#[derive(Debug, Clone)]
pub struct WaitingQuery {
    pub id: Uuid,
    pub project_id: Uuid,
    pub deadline: OffsetDateTime,
}

impl QueryRow {
    pub fn state(&self) -> StoreResult<QueryState> {
        QueryState::parse(&self.state).ok_or_else(|| StoreError::Corrupt(format!("state {}", self.state)))
    }
}

#[derive(Debug, Clone)]
pub struct ResultRow {
    pub schema: Json<Vec<ColumnInfo>>,
    pub row_count: i64,
    pub byte_count: i64,
    pub segment_count: i32,
    /// The data is in the database, for [`Db::inline_result`].
    pub inline: bool,
    pub manifest_key: Option<String>,
    pub expires_at: OffsetDateTime,
    pub purged_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone)]
pub enum ResultBody {
    Inline(Vec<u8>),
    Manifest(String),
}

#[derive(Debug, Clone)]
pub struct NewResult {
    pub schema: Vec<ColumnInfo>,
    pub row_count: i64,
    pub byte_count: i64,
    pub segment_count: i32,
    pub body: ResultBody,
    pub expires_at: OffsetDateTime,
}

/// Outcome of a cancel request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cancel {
    /// The query was still queued and is now cancelled.
    Done,
    /// The query is running; its worker has to be stopped.
    Stopping,
    /// The query finished, or was already saving its result.
    TooLate(QueryState),
}

fn partition_time(id: Uuid) -> StoreResult<OffsetDateTime> {
    created_at(id).ok_or_else(|| AqsError::not_found("query").into())
}

fn names(states: &[QueryState]) -> Vec<String> {
    states.iter().map(|s| s.as_str().to_owned()).collect()
}

async fn transition(
    tx: &mut Tx,
    project: Uuid,
    id: Uuid,
    attempt: i32,
    to: QueryState,
    error: Option<&AqsError>,
) -> StoreResult<bool> {
    let n = sqlx::query!(
        "UPDATE queries SET state = $5, error_code = $6, error_message = $7, retryable = $8,
           finished_at = CASE WHEN $9 THEN now() END
         WHERE id = $1 AND created_at = $2 AND project_id = $3 AND attempt = $4 AND state = ANY($10)
           AND ($5 <> 'FINALIZING' OR cancel_requested_at IS NULL)",
        id,
        partition_time(id)?,
        project,
        attempt,
        to.as_str(),
        error.map(|e| e.code.as_str()),
        error.map(|e| e.message.as_str()),
        error.is_some_and(|e| e.code.retryable()),
        to.is_final(),
        &names(&to.sources())
    )
    .execute(&mut **tx)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Whether an earlier call already made this change. Callers repeat a call when the
/// connection breaks, and the first one may have been committed without an answer.
async fn already(tx: &mut Tx, id: Uuid, attempt: i32, state: QueryState) -> StoreResult<bool> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM queries WHERE id = $1 AND created_at = $2 AND attempt = $3 AND state = $4) AS "e!""#,
        id,
        partition_time(id)?,
        attempt,
        state.as_str()
    )
    .fetch_one(&mut **tx)
    .await?)
}

/// The query an idempotency key belongs to. Fails if it came with a different request.
async fn replay(tx: &mut Tx, project: Uuid, i: Idempotency<'_>) -> StoreResult<Option<Uuid>> {
    let old = sqlx::query!(
        "SELECT request_hash, query_id FROM idempotency_keys WHERE project_id = $1 AND key = $2 AND expires_at > now()",
        project,
        i.key
    )
    .fetch_optional(&mut **tx)
    .await?;
    match old {
        Some(o) if o.request_hash != i.request_hash => {
            Err(AqsError::new(ErrorCode::IdempotencyMismatch, "this Idempotency-Key was used with a different request")
                .into())
        }
        o => Ok(o.map(|o| o.query_id)),
    }
}

impl Db {
    /// Finds the query of a repeated request, before it is admitted to the queue.
    pub async fn find_replay(&self, project: Uuid, idem: Idempotency<'_>) -> StoreResult<Option<Uuid>> {
        let mut tx = self.begin(Scope::Project(project)).await?;
        replay(&mut tx, project, idem).await
    }

    /// Saves a query as `QUEUED`, or finds the one an idempotency key already created.
    pub async fn submit_query(&self, q: &NewQuery, idem: Option<Idempotency<'_>>) -> StoreResult<Submitted> {
        let mut tx = self.begin(Scope::Project(q.project_id)).await?;
        if let Some(i) = idem {
            sqlx::query!(
                "DELETE FROM idempotency_keys WHERE project_id = $1 AND key = $2 AND expires_at <= now()",
                q.project_id,
                i.key
            )
            .execute(&mut *tx)
            .await?;
            let inserted = sqlx::query!(
                "INSERT INTO idempotency_keys VALUES ($1, $2, $3, $4, $5) ON CONFLICT (project_id, key) DO NOTHING",
                q.project_id,
                i.key,
                i.request_hash,
                q.id,
                OffsetDateTime::now_utc() + i.ttl
            )
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if inserted == 0 {
                let old = replay(&mut tx, q.project_id, i).await?;
                let old = old.ok_or_else(|| AqsError::new(ErrorCode::Unavailable, "try again"))?;
                return Ok(Submitted::Replay(old));
            }
        }
        sqlx::query!(
            "INSERT INTO queries (id, created_at, project_id, api_key_id, state, sql_encrypted, sql_bytes,
               sql_fingerprint, timeout_ms, max_result_bytes, deadline)
             VALUES ($1, $2, $3, $4, 'QUEUED', $5, octet_length($5::bytea), $6, $7, $8, $9)",
            q.id,
            partition_time(q.id)?,
            q.project_id,
            q.api_key_id,
            q.sql_encrypted,
            q.sql_fingerprint,
            q.timeout_ms,
            q.max_result_bytes,
            q.deadline
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Submitted::New)
    }

    /// `QUEUED` to `RUNNING`. Returns the new attempt number, or `None` when the query
    /// was cancelled or finished in the meantime.
    pub async fn start_query(&self, project: Uuid, id: Uuid, worker: Uuid) -> StoreResult<Option<i32>> {
        let mut tx = self.begin(Scope::Project(project)).await?;
        let attempt = sqlx::query_scalar!(
            "UPDATE queries SET state = 'RUNNING', attempt = attempt + 1, worker_id = $4, started_at = now()
             WHERE id = $1 AND created_at = $2 AND project_id = $3 AND state = 'QUEUED' AND cancel_requested_at IS NULL
             RETURNING attempt",
            id,
            partition_time(id)?,
            project,
            worker
        )
        .fetch_optional(&mut *tx)
        .await?;
        let attempt = match attempt {
            // As in `already`: this worker was given this query by an earlier call.
            None => {
                sqlx::query_scalar!(
                    "SELECT attempt FROM queries WHERE id = $1 AND created_at = $2 AND state = 'RUNNING' AND worker_id = $3",
                    id,
                    partition_time(id)?,
                    worker
                )
                .fetch_optional(&mut *tx)
                .await?
            }
            a => a,
        };
        tx.commit().await?;
        Ok(attempt)
    }

    /// Applies a state change if the query is still in a state that allows it and the
    /// attempt matches. Returns whether it took effect.
    pub async fn move_query(
        &self,
        project: Uuid,
        id: Uuid,
        attempt: i32,
        to: QueryState,
        error: Option<&AqsError>,
    ) -> StoreResult<bool> {
        let mut tx = self.begin(Scope::Project(project)).await?;
        let moved = transition(&mut tx, project, id, attempt, to, error).await?
            || (to == QueryState::Finalizing && already(&mut tx, id, attempt, to).await?);
        tx.commit().await?;
        Ok(moved)
    }

    /// `FINALIZING` to `SUCCEEDED`, together with the result, in one transaction.
    pub async fn complete_query(
        &self,
        project: Uuid,
        id: Uuid,
        attempt: i32,
        result: &NewResult,
        used: &[UsedVersion],
    ) -> StoreResult<bool> {
        let mut tx = self.begin(Scope::Project(project)).await?;
        if !transition(&mut tx, project, id, attempt, QueryState::Succeeded, None).await? {
            return already(&mut tx, id, attempt, QueryState::Succeeded).await;
        }
        let at = partition_time(id)?;
        sqlx::query!(
            "UPDATE queries SET dataset_versions = $3 WHERE id = $1 AND created_at = $2",
            id,
            at,
            serde_json::to_value(used)?
        )
        .execute(&mut *tx)
        .await?;
        let (inline, manifest) = match &result.body {
            ResultBody::Inline(b) => (Some(b.as_slice()), None),
            ResultBody::Manifest(k) => (None, Some(k.as_str())),
        };
        sqlx::query!(
            "INSERT INTO query_results (query_id, query_created_at, project_id, schema, row_count, byte_count,
               segment_count, inline_data, manifest_key, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
            id,
            at,
            project,
            serde_json::to_value(&result.schema)?,
            result.row_count,
            result.byte_count,
            result.segment_count,
            inline,
            manifest,
            result.expires_at
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    pub async fn request_cancel(&self, project: Uuid, id: Uuid) -> StoreResult<Cancel> {
        let mut tx = self.begin(Scope::Project(project)).await?;
        let at = partition_time(id)?;
        let state = sqlx::query_scalar!(
            "SELECT state FROM queries WHERE id = $1 AND created_at = $2 AND project_id = $3 FOR UPDATE",
            id,
            at,
            project
        )
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AqsError::not_found("query"))?;
        let state = QueryState::parse(&state).ok_or_else(|| StoreError::Corrupt(state))?;
        let outcome = match state {
            QueryState::Queued => {
                sqlx::query!(
                    "UPDATE queries SET state = 'CANCELLED', cancel_requested_at = now(), finished_at = now(),
                       error_code = 'QUERY_CANCELLED', error_message = 'cancelled before it started'
                     WHERE id = $1 AND created_at = $2",
                    id,
                    at
                )
                .execute(&mut *tx)
                .await?;
                Cancel::Done
            }
            QueryState::Running => {
                sqlx::query!(
                    "UPDATE queries SET cancel_requested_at = coalesce(cancel_requested_at, now())
                     WHERE id = $1 AND created_at = $2",
                    id,
                    at
                )
                .execute(&mut *tx)
                .await?;
                Cancel::Stopping
            }
            other => Cancel::TooLate(other),
        };
        tx.commit().await?;
        Ok(outcome)
    }

    pub async fn query(&self, project: Uuid, id: Uuid) -> StoreResult<QueryRow> {
        let mut tx = self.begin(Scope::Project(project)).await?;
        sqlx::query_as!(
            QueryRow,
            r#"SELECT id, project_id, api_key_id, state, attempt, sql_fingerprint, timeout_ms,
                 max_result_bytes, deadline, created_at, started_at, finished_at, cancel_requested_at, error_code,
                 error_message, retryable, dataset_versions AS "dataset_versions: Json<Vec<UsedVersion>>"
               FROM queries WHERE id = $1 AND created_at = $2 AND project_id = $3"#,
            id,
            partition_time(id)?,
            project
        )
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AqsError::not_found("query").into())
    }

    /// The encrypted SQL and parameters, until they are purged.
    pub async fn query_text(&self, project: Uuid, id: Uuid) -> StoreResult<Option<Vec<u8>>> {
        let mut tx = self.begin(Scope::Project(project)).await?;
        Ok(sqlx::query_scalar!(
            "SELECT sql_encrypted FROM queries WHERE id = $1 AND created_at = $2 AND project_id = $3",
            id,
            partition_time(id)?,
            project
        )
        .fetch_optional(&mut *tx)
        .await?
        .flatten())
    }

    /// Newest first. `key` limits the list to queries submitted by that key.
    pub async fn list_queries(
        &self,
        project: Uuid,
        key: Option<Uuid>,
        state: Option<QueryState>,
        before: Option<Uuid>,
        limit: i64,
    ) -> StoreResult<Vec<QueryRow>> {
        let mut tx = self.begin(Scope::Project(project)).await?;
        let before_time = before.map(partition_time).transpose()?;
        Ok(sqlx::query_as!(
            QueryRow,
            r#"SELECT id, project_id, api_key_id, state, attempt, sql_fingerprint, timeout_ms,
                 max_result_bytes, deadline, created_at, started_at, finished_at, cancel_requested_at, error_code,
                 error_message, retryable, dataset_versions AS "dataset_versions: Json<Vec<UsedVersion>>"
               FROM queries
               WHERE project_id = $1 AND ($2::uuid IS NULL OR api_key_id = $2) AND ($3::text IS NULL OR state = $3)
                 AND ($4::timestamptz IS NULL OR (created_at, id) < ($4, $5))
               ORDER BY created_at DESC, id DESC LIMIT $6"#,
            project,
            key,
            state.map(QueryState::as_str),
            before_time,
            before,
            limit
        )
        .fetch_all(&mut *tx)
        .await?)
    }

    pub async fn result(&self, project: Uuid, id: Uuid) -> StoreResult<Option<ResultRow>> {
        let mut tx = self.begin(Scope::Project(project)).await?;
        Ok(sqlx::query_as!(
            ResultRow,
            r#"SELECT schema AS "schema: Json<Vec<ColumnInfo>>", row_count, byte_count, segment_count,
                 inline_data IS NOT NULL AS "inline!", manifest_key, expires_at, purged_at
               FROM query_results WHERE query_id = $1 AND project_id = $2"#,
            id,
            project
        )
        .fetch_optional(&mut *tx)
        .await?)
    }

    /// The data of a small result. `None` when it is not in the database, or no longer.
    pub async fn inline_result(&self, project: Uuid, id: Uuid) -> StoreResult<Option<Vec<u8>>> {
        let mut tx = self.begin(Scope::Project(project)).await?;
        let data = sqlx::query_scalar!(
            "SELECT inline_data FROM query_results WHERE query_id = $1 AND project_id = $2",
            id,
            project
        )
        .fetch_optional(&mut *tx)
        .await?;
        Ok(data.flatten())
    }

    /// Removes a finished query with its result. The stored objects follow.
    pub async fn delete_query(&self, project: Uuid, id: Uuid, result_prefix: &str) -> StoreResult<()> {
        let at = partition_time(id)?;
        let mut tx = self.begin(Scope::Project(project)).await?;
        let state = sqlx::query_scalar!(
            "SELECT state FROM queries WHERE id = $1 AND created_at = $2 AND project_id = $3 FOR UPDATE",
            id,
            at,
            project
        )
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AqsError::not_found("query"))?;
        if !QueryState::parse(&state).ok_or_else(|| StoreError::Corrupt(state))?.is_final() {
            return Err(AqsError::new(ErrorCode::Conflict, "cancel the query before deleting it").into());
        }
        sqlx::query!("DELETE FROM idempotency_keys WHERE project_id = $1 AND query_id = $2", project, id)
            .execute(&mut *tx)
            .await?;
        sqlx::query!("DELETE FROM queries WHERE id = $1 AND created_at = $2 AND project_id = $3", id, at, project)
            .execute(&mut *tx)
            .await?;
        // object_deletions is system-scoped; elevate only for this insert and restore immediately.
        sqlx::query("SELECT set_config('aqs.scope', 'system', true)").execute(&mut *tx).await?;
        sqlx::query!(
            "INSERT INTO object_deletions (object_key, delete_after) VALUES ($1, now()) ON CONFLICT DO NOTHING",
            result_prefix
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query("SELECT set_config('aqs.scope', '', true)").execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Start-up recovery: whatever was running is failed as retryable, and the queries
    /// still queued are returned in submission order.
    pub async fn recover_queries(&self, write_grace: time::Duration) -> StoreResult<(u64, Vec<WaitingQuery>)> {
        let mut tx = self.begin(Scope::System).await?;
        let error = AqsError::new(ErrorCode::ServerRestarted, "the server restarted while the query was running");
        let failed = sqlx::query_scalar!(
            r#"WITH lost AS (
               UPDATE queries SET
                 state = CASE WHEN cancel_requested_at IS NULL THEN 'FAILED' ELSE 'CANCELLED' END,
                 error_code = CASE WHEN cancel_requested_at IS NULL THEN $1 ELSE 'QUERY_CANCELLED' END,
                 error_message = CASE WHEN cancel_requested_at IS NULL THEN $2 ELSE 'cancelled' END,
                 retryable = cancel_requested_at IS NULL, finished_at = now()
               WHERE state IN ('RUNNING', 'FINALIZING') RETURNING id, project_id),
             objects AS (
               INSERT INTO object_deletions (object_key, delete_after)
               SELECT c.prefix || '/q/' || lost.id || '/', $3
               FROM lost JOIN storage_connections c ON c.project_id = lost.project_id AND c.provider = 'managed'
               ON CONFLICT DO NOTHING)
             SELECT count(*) AS "n!" FROM lost"#,
            error.code.as_str(),
            error.message,
            OffsetDateTime::now_utc() + write_grace
        )
        .fetch_one(&mut *tx)
        .await? as u64;
        let queued = sqlx::query_as!(
            WaitingQuery,
            "SELECT id, project_id, deadline FROM queries WHERE state = 'QUEUED' ORDER BY created_at, id"
        )
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok((failed, queued))
    }
}
