//! Organizations, projects, API keys and limits.

use crate::{Db, Scope, StoreError, StoreResult, db::Tx};
use aqs_core::{AqsError, ErrorCode, ProjectLimits, Role, id::new_id};
use serde::Serialize;
use sqlx::types::time::OffsetDateTime;
use uuid::Uuid;

/// Who is calling. Built only from an API key, never from the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    pub key_id: Uuid,
    pub org_id: Uuid,
    pub project_id: Option<Uuid>,
    pub role: Role,
}

#[derive(Debug, Clone)]
pub struct SecretRow {
    pub principal: Principal,
    pub digest: Vec<u8>,
    pub expires_at: Option<OffsetDateTime>,
}

/// A generated secret, ready to store.
pub struct NewSecret<'a> {
    pub prefix: &'a str,
    pub digest: &'a [u8],
}

#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct Project {
    pub id: Uuid,
    pub name: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct ApiKey {
    pub id: Uuid,
    pub name: String,
    pub role: String,
    pub live_secrets: i64,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub revoked_at: Option<OffsetDateTime>,
}

fn role(s: &str) -> StoreResult<Role> {
    Role::parse(s).ok_or_else(|| StoreError::Corrupt(format!("role {s}")))
}

async fn insert_key(
    tx: &mut Tx,
    org: Uuid,
    project: Option<Uuid>,
    name: &str,
    role: Role,
    secret: &NewSecret<'_>,
) -> StoreResult<Uuid> {
    let id = new_id();
    sqlx::query!(
        "INSERT INTO api_keys (id, org_id, project_id, name, role) VALUES ($1, $2, $3, $4, $5)",
        id,
        org,
        project,
        name,
        role.as_str()
    )
    .execute(&mut **tx)
    .await?;
    sqlx::query!(
        "INSERT INTO api_key_secrets (prefix, api_key_id, digest) VALUES ($1, $2, $3)",
        secret.prefix,
        id,
        secret.digest
    )
    .execute(&mut **tx)
    .await?;
    Ok(id)
}

async fn insert_project(tx: &mut Tx, org: Uuid, name: &str) -> StoreResult<Uuid> {
    let id = new_id();
    sqlx::query!("INSERT INTO projects (id, org_id, name) VALUES ($1, $2, $3)", id, org, name)
        .execute(&mut **tx)
        .await
        .map_err(|e| StoreError::from(e).or_conflict("a project with this name exists"))?;
    write_limits(tx, id, &ProjectLimits::default()).await?;
    // Opaque IDs only: view definitions inside a worker show these paths.
    sqlx::query!(
        "INSERT INTO storage_connections (id, project_id, provider, prefix) VALUES ($1, $2, 'managed', $3)",
        new_id(),
        id,
        format!("p/{id}")
    )
    .execute(&mut **tx)
    .await?;
    Ok(id)
}

async fn write_limits(tx: &mut Tx, project: Uuid, l: &ProjectLimits) -> StoreResult<()> {
    sqlx::query!(
        "INSERT INTO project_limits VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         ON CONFLICT (project_id) DO UPDATE SET max_running = $2, max_queued = $3, weight = $4,
           default_timeout_ms = $5, max_timeout_ms = $6, max_result_bytes = $7,
           requests_per_second = $8, request_burst = $9",
        project,
        l.max_running,
        l.max_queued,
        l.weight,
        l.default_timeout_ms,
        l.max_timeout_ms,
        l.max_result_bytes,
        l.requests_per_second,
        l.request_burst
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

impl Db {
    pub async fn create_organization(&self, name: &str, secret: NewSecret<'_>) -> StoreResult<Uuid> {
        let mut tx = self.begin(Scope::System).await?;
        let org = new_id();
        sqlx::query!("INSERT INTO organizations (id, name) VALUES ($1, $2)", org, name)
            .execute(&mut *tx)
            .await?;
        insert_key(&mut tx, org, None, "bootstrap", Role::OrgAdmin, &secret).await?;
        tx.commit().await?;
        Ok(org)
    }

    /// Creates a project with its first admin key.
    pub async fn create_project(&self, org: Uuid, name: &str, secret: NewSecret<'_>) -> StoreResult<(Uuid, Uuid)> {
        let mut tx = self.begin(Scope::System).await?;
        let project = insert_project(&mut tx, org, name).await?;
        let key = insert_key(&mut tx, org, Some(project), "admin", Role::Admin, &secret).await?;
        tx.commit().await?;
        Ok((project, key))
    }

    pub async fn list_projects(&self, org: Uuid) -> StoreResult<Vec<Project>> {
        let mut tx = self.begin(Scope::System).await?;
        Ok(sqlx::query_as!(
            Project,
            "SELECT id, name, created_at FROM projects WHERE org_id = $1 ORDER BY id",
            org
        )
        .fetch_all(&mut *tx)
        .await?)
    }

    /// Fails unless the project belongs to the organization.
    pub async fn require_project_in_org(&self, org: Uuid, project: Uuid) -> StoreResult<()> {
        let mut tx = self.begin(Scope::System).await?;
        sqlx::query_scalar!("SELECT id FROM projects WHERE id = $1 AND org_id = $2", project, org)
            .fetch_optional(&mut *tx)
            .await?
            .map(|_| ())
            .ok_or_else(|| AqsError::not_found("project").into())
    }

    pub async fn limits(&self, project: Uuid) -> StoreResult<ProjectLimits> {
        let mut tx = self.begin(Scope::Project(project)).await?;
        sqlx::query_as!(
            ProjectLimits,
            "SELECT max_running, max_queued, weight, default_timeout_ms, max_timeout_ms, max_result_bytes,
               requests_per_second, request_burst
             FROM project_limits WHERE project_id = $1",
            project
        )
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AqsError::not_found("project").into())
    }

    pub async fn set_limits(&self, project: Uuid, limits: &ProjectLimits) -> StoreResult<()> {
        let mut tx = self.begin(Scope::Project(project)).await?;
        write_limits(&mut tx, project, limits).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Looks a secret up by its public prefix. The caller compares the digest.
    pub async fn find_secret(&self, prefix: &str) -> StoreResult<Option<SecretRow>> {
        let mut tx = self.begin(Scope::System).await?;
        let row = sqlx::query!(
            "SELECT s.digest, s.expires_at, k.id, k.org_id, k.project_id, k.role
             FROM api_key_secrets s JOIN api_keys k ON k.id = s.api_key_id
             WHERE s.prefix = $1 AND k.revoked_at IS NULL AND (s.expires_at IS NULL OR s.expires_at > now())",
            prefix
        )
        .fetch_optional(&mut *tx)
        .await?;
        row.map(|r| {
            Ok(SecretRow {
                principal: Principal {
                    key_id: r.id,
                    org_id: r.org_id,
                    project_id: r.project_id,
                    role: role(&r.role)?,
                },
                digest: r.digest,
                expires_at: r.expires_at,
            })
        })
        .transpose()
    }

    pub async fn create_key(
        &self,
        org: Uuid,
        project: Uuid,
        name: &str,
        role: Role,
        secret: NewSecret<'_>,
    ) -> StoreResult<Uuid> {
        let mut tx = self.begin(Scope::System).await?;
        let id = insert_key(&mut tx, org, Some(project), name, role, &secret).await?;
        tx.commit().await?;
        Ok(id)
    }

    pub async fn list_keys(&self, project: Uuid) -> StoreResult<Vec<ApiKey>> {
        let mut tx = self.begin(Scope::System).await?;
        Ok(sqlx::query_as!(
            ApiKey,
            r#"SELECT k.id, k.name, k.role, k.created_at, k.revoked_at,
                 (SELECT count(*) FROM api_key_secrets s WHERE s.api_key_id = k.id
                    AND k.revoked_at IS NULL AND (s.expires_at IS NULL OR s.expires_at > now())) AS "live_secrets!"
               FROM api_keys k WHERE k.project_id = $1 ORDER BY k.id"#,
            project
        )
        .fetch_all(&mut *tx)
        .await?)
    }

    /// Adds a second secret and puts an end date on the first. At most two are live.
    pub async fn rotate_key(
        &self,
        project: Uuid,
        key: Uuid,
        secret: NewSecret<'_>,
        overlap: time::Duration,
    ) -> StoreResult<OffsetDateTime> {
        let mut tx = self.begin(Scope::System).await?;
        sqlx::query_scalar!(
            "SELECT id FROM api_keys WHERE id = $1 AND project_id = $2 AND revoked_at IS NULL FOR UPDATE",
            key,
            project
        )
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AqsError::not_found("API key"))?;
        sqlx::query!("DELETE FROM api_key_secrets WHERE api_key_id = $1 AND expires_at <= now()", key)
            .execute(&mut *tx)
            .await?;
        let live = sqlx::query_scalar!(
            r#"SELECT count(*) AS "n!" FROM api_key_secrets WHERE api_key_id = $1"#,
            key
        )
        .fetch_one(&mut *tx)
        .await?;
        if live >= 2 {
            return Err(AqsError::new(
                ErrorCode::Conflict,
                "a rotation is already in progress: the previous secret has not expired yet",
            )
            .into());
        }
        let old_expires = OffsetDateTime::now_utc() + overlap;
        sqlx::query!("UPDATE api_key_secrets SET expires_at = $2 WHERE api_key_id = $1", key, old_expires)
            .execute(&mut *tx)
            .await?;
        sqlx::query!(
            "INSERT INTO api_key_secrets (prefix, api_key_id, digest) VALUES ($1, $2, $3)",
            secret.prefix,
            key,
            secret.digest
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(old_expires)
    }

    pub async fn revoke_key(&self, project: Uuid, key: Uuid) -> StoreResult<()> {
        let mut tx = self.begin(Scope::System).await?;
        let n = sqlx::query!(
            "UPDATE api_keys SET revoked_at = now() WHERE id = $1 AND project_id = $2 AND revoked_at IS NULL",
            key,
            project
        )
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if n == 0 {
            return Err(AqsError::not_found("API key").into());
        }
        sqlx::query!("DELETE FROM api_key_secrets WHERE api_key_id = $1", key).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(())
    }
}
