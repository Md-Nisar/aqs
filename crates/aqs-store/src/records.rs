//! Append-only audit log and usage events.

use crate::{Db, Principal, Scope, StoreResult};
use aqs_core::id::new_id;
use serde::Serialize;
use sqlx::types::time::OffsetDateTime;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct AuditEntry {
    pub principal: Option<Principal>,
    pub action: &'static str,
    pub target: String,
    pub outcome: &'static str,
    pub source_addr: String,
    pub request_id: String,
    pub detail: serde_json::Value,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct AuditRow {
    pub id: Uuid,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    pub api_key_id: Option<Uuid>,
    pub action: String,
    pub target: String,
    pub outcome: String,
    pub source_addr: String,
    pub request_id: String,
    pub detail: serde_json::Value,
}

#[derive(Debug, Clone, Copy)]
pub struct Usage {
    pub project: Uuid,
    pub kind: &'static str,
    pub subject: Uuid,
    pub compute_ms: i64,
    pub bytes_scanned: i64,
    pub bytes_returned: i64,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct UsageDay {
    #[serde(with = "iso_date")]
    pub day: time::Date,
    pub kind: String,
    pub events: i64,
    pub compute_ms: i64,
    pub bytes_scanned: i64,
    pub bytes_returned: i64,
}

time::serde::format_description!(iso_date, Date, "[year]-[month]-[day]");

/// The target of an audit entry can be text from a refused request: of any length, and with
/// NUL characters, which PostgreSQL cannot store.
const MAX_TARGET: usize = 300;

impl Db {
    pub async fn write_audit(&self, e: &AuditEntry) -> StoreResult<()> {
        let mut tx = self.begin(Scope::System).await?;
        let p = e.principal.as_ref();
        let target: String =
            e.target.chars().take(MAX_TARGET).map(|c| if c == '\0' { '\u{fffd}' } else { c }).collect();
        sqlx::query!(
            "INSERT INTO audit_logs (id, org_id, project_id, api_key_id, action, target, outcome, source_addr, request_id, detail)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
            new_id(),
            p.map(|p| p.org_id),
            p.and_then(|p| p.project_id),
            p.map(|p| p.key_id),
            e.action,
            target,
            e.outcome,
            e.source_addr,
            e.request_id,
            e.detail
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Records SQL that the policy refused. The API request itself had succeeded.
    pub async fn audit_refusal(&self, project: Uuid, key: Uuid, query: Uuid, reason: &str) -> StoreResult<()> {
        let mut tx = self.begin(Scope::System).await?;
        sqlx::query!(
            "INSERT INTO audit_logs (id, org_id, project_id, api_key_id, action, target, outcome, source_addr, request_id, detail)
             SELECT $1, org_id, id, $3, 'query.policy', $4, 'denied', '', '', jsonb_build_object('reason', $5::text)
             FROM projects WHERE id = $2",
            new_id(),
            project,
            key,
            query.to_string(),
            reason
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn list_audit(&self, project: Uuid, before: Option<Uuid>, limit: i64) -> StoreResult<Vec<AuditRow>> {
        let mut tx = self.begin(Scope::Project(project)).await?;
        let before_time =
            before.and_then(aqs_core::id::created_at).map(|t| t.checked_add(time::Duration::seconds(5)).unwrap_or(t));
        Ok(sqlx::query_as!(
            AuditRow,
            "SELECT id, created_at, api_key_id, action, target, outcome, source_addr, request_id, detail
             FROM audit_logs
             WHERE project_id = $1 AND ($2::uuid IS NULL OR id < $2) AND ($3::timestamptz IS NULL OR created_at <= $3)
             ORDER BY id DESC LIMIT $4",
            project,
            before,
            before_time,
            limit
        )
        .fetch_all(&mut *tx)
        .await?)
    }

    /// Changes to the organization itself, which belong to no project.
    pub async fn list_org_audit(&self, org: Uuid, before: Option<Uuid>, limit: i64) -> StoreResult<Vec<AuditRow>> {
        let mut tx = self.begin(Scope::System).await?;
        Ok(sqlx::query_as!(
            AuditRow,
            "SELECT id, created_at, api_key_id, action, target, outcome, source_addr, request_id, detail
             FROM audit_logs
             WHERE org_id = $1 AND project_id IS NULL AND ($2::uuid IS NULL OR id < $2)
             ORDER BY id DESC LIMIT $3",
            org,
            before,
            limit
        )
        .fetch_all(&mut *tx)
        .await?)
    }

    /// Records what an operator did on the command line.
    pub async fn audit_operator(&self, org: Uuid, action: &str, target: Uuid) -> StoreResult<()> {
        let mut tx = self.begin(Scope::System).await?;
        sqlx::query!(
            "INSERT INTO audit_logs (id, org_id, action, target, outcome, source_addr, request_id, detail)
             VALUES ($1, $2, $3, $4, 'success', '', '', '{\"by\": \"operator\"}')",
            new_id(),
            org,
            action,
            target.to_string()
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn write_usage(&self, u: Usage) -> StoreResult<()> {
        let mut tx = self.begin(Scope::Project(u.project)).await?;
        sqlx::query!(
            "INSERT INTO usage_events (id, project_id, kind, subject_id, compute_ms, bytes_scanned, bytes_returned)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
            new_id(),
            u.project,
            u.kind,
            u.subject,
            u.compute_ms,
            u.bytes_scanned,
            u.bytes_returned
        )
        .execute(&mut *tx)
        .await?;
        if u.compute_ms > 0 {
            sqlx::query!(
                "INSERT INTO project_compute (project_id, month, compute_ms)
                 VALUES ($1, date_trunc('month', now() AT TIME ZONE 'UTC')::date, $2)
                 ON CONFLICT (project_id, month) DO UPDATE SET compute_ms = project_compute.compute_ms + $2",
                u.project,
                u.compute_ms
            )
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn usage_by_day(&self, project: Uuid, days: i32) -> StoreResult<Vec<UsageDay>> {
        let mut tx = self.begin(Scope::Project(project)).await?;
        Ok(sqlx::query_as!(
            UsageDay,
            r#"SELECT (created_at AT TIME ZONE 'UTC')::date AS "day!", kind, count(*) AS "events!",
                 sum(compute_ms)::bigint AS "compute_ms!", sum(bytes_scanned)::bigint AS "bytes_scanned!",
                 sum(bytes_returned)::bigint AS "bytes_returned!"
               FROM usage_events
               WHERE project_id = $1 AND created_at >= now() - make_interval(days => $2)
               GROUP BY 1, 2 ORDER BY 1 DESC, 2"#,
            project,
            days
        )
        .fetch_all(&mut *tx)
        .await?)
    }
}
