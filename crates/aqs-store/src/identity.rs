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
    /// When the secret that the caller used stops working. `None` without an end.
    pub expires_at: Option<OffsetDateTime>,
}

impl Principal {
    /// Fails when a secret that is made now would work for longer than the one of the caller.
    /// Otherwise an end date would not stop whoever got hold of a key: it could make another.
    pub fn may_make(&self, lifetime_secs: Option<i64>) -> Result<(), AqsError> {
        match (self.expires_at, end_of(lifetime_secs)) {
            (None, _) => Ok(()),
            (Some(own), Some(new)) if new <= own => Ok(()),
            (Some(own), _) => Err(AqsError::denied(format!(
                "the secret you use ends at {} UTC, and the new one would work for longer",
                own.to_offset(time::UtcOffset::UTC).truncate_to_second()
            ))),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SecretRow {
    pub principal: Principal,
    pub digest: Vec<u8>,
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
    /// When its last secret ends. `null` if that has no end, or if there is none.
    #[serde(with = "time::serde::rfc3339::option")]
    pub expires_at: Option<OffsetDateTime>,
}

/// A key that manages an organization, as the operator sees it.
#[derive(Debug, Clone)]
pub struct OrgKey {
    pub org_id: Uuid,
    pub organization: String,
    pub id: Uuid,
    pub name: String,
    pub created_at: OffsetDateTime,
    pub revoked_at: Option<OffsetDateTime>,
}

/// When a secret ends that is made now.
fn end_of(lifetime_secs: Option<i64>) -> Option<OffsetDateTime> {
    lifetime_secs.map(|s| OffsetDateTime::now_utc() + time::Duration::seconds(s))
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
    lifetime_secs: Option<i64>,
    secret: &NewSecret<'_>,
) -> StoreResult<Uuid> {
    let id = new_id();
    sqlx::query!(
        "INSERT INTO api_keys (id, org_id, project_id, name, role, lifetime_secs) VALUES ($1, $2, $3, $4, $5, $6)",
        id,
        org,
        project,
        name,
        role.as_str(),
        lifetime_secs
    )
    .execute(&mut **tx)
    .await?;
    sqlx::query!(
        "INSERT INTO api_key_secrets (prefix, api_key_id, digest, expires_at) VALUES ($1, $2, $3, $4)",
        secret.prefix,
        id,
        secret.digest,
        end_of(lifetime_secs)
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
        "INSERT INTO project_limits VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         ON CONFLICT (project_id) DO UPDATE SET max_running = $2, max_queued = $3, weight = $4,
           default_timeout_ms = $5, max_timeout_ms = $6, max_result_bytes = $7,
           requests_per_second = $8, request_burst = $9,
           max_stored_bytes = $10, max_compute_ms_per_month = $11",
        project,
        l.max_running,
        l.max_queued,
        l.weight,
        l.default_timeout_ms,
        l.max_timeout_ms,
        l.max_result_bytes,
        l.requests_per_second,
        l.request_burst,
        l.max_stored_bytes,
        l.max_compute_ms_per_month
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

impl Db {
    pub async fn create_organization(&self, name: &str, secret: NewSecret<'_>) -> StoreResult<Uuid> {
        let mut tx = self.begin(Scope::System).await?;
        let org = new_id();
        sqlx::query!("INSERT INTO organizations (id, name) VALUES ($1, $2)", org, name).execute(&mut *tx).await?;
        insert_key(&mut tx, org, None, "bootstrap", Role::OrgAdmin, None, &secret).await?;
        tx.commit().await?;
        Ok(org)
    }

    /// Creates a project with its first admin key.
    pub async fn create_project(&self, org: Uuid, name: &str, secret: NewSecret<'_>) -> StoreResult<(Uuid, Uuid)> {
        let mut tx = self.begin(Scope::System).await?;
        let project = insert_project(&mut tx, org, name).await?;
        let key = insert_key(&mut tx, org, Some(project), "admin", Role::Admin, None, &secret).await?;
        tx.commit().await?;
        Ok((project, key))
    }

    pub async fn list_projects(&self, org: Uuid, after: Option<Uuid>, limit: i64) -> StoreResult<Vec<Project>> {
        let mut tx = self.begin(Scope::System).await?;
        Ok(sqlx::query_as!(
            Project,
            "SELECT id, name, created_at FROM projects WHERE org_id = $1 AND ($2::uuid IS NULL OR id > $2)
             ORDER BY id LIMIT $3",
            org,
            after,
            limit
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
               requests_per_second, request_burst, max_stored_bytes, max_compute_ms_per_month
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
                    expires_at: r.expires_at,
                },
                digest: r.digest,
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
        lifetime_secs: Option<i64>,
        secret: NewSecret<'_>,
    ) -> StoreResult<Uuid> {
        let mut tx = self.begin(Scope::System).await?;
        let id = insert_key(&mut tx, org, Some(project), name, role, lifetime_secs, &secret).await?;
        tx.commit().await?;
        Ok(id)
    }

    pub async fn list_keys(&self, project: Uuid, after: Option<Uuid>, limit: i64) -> StoreResult<Vec<ApiKey>> {
        let mut tx = self.begin(Scope::System).await?;
        Ok(sqlx::query_as!(
            ApiKey,
            r#"SELECT k.id, k.name, k.role, k.created_at, k.revoked_at,
                 (SELECT count(*) FROM api_key_secrets s WHERE s.api_key_id = k.id
                    AND k.revoked_at IS NULL AND (s.expires_at IS NULL OR s.expires_at > now())) AS "live_secrets!",
                 (SELECT CASE WHEN bool_and(s.expires_at IS NOT NULL) THEN max(s.expires_at) END
                  FROM api_key_secrets s WHERE s.api_key_id = k.id) AS expires_at
               FROM api_keys k WHERE k.project_id = $1 AND ($2::uuid IS NULL OR k.id > $2) ORDER BY k.id LIMIT $3"#,
            project,
            after,
            limit
        )
        .fetch_all(&mut *tx)
        .await?)
    }

    /// Adds a second secret and puts an end date on the first. At most two are live.
    /// `caller` has to be allowed to make a secret that works as long as the new one.
    pub async fn rotate_key(
        &self,
        caller: &Principal,
        project: Uuid,
        key: Uuid,
        secret: NewSecret<'_>,
        overlap: time::Duration,
    ) -> StoreResult<OffsetDateTime> {
        let mut tx = self.begin(Scope::System).await?;
        let lifetime_secs = sqlx::query_scalar!(
            "SELECT lifetime_secs FROM api_keys WHERE id = $1 AND project_id = $2 AND revoked_at IS NULL FOR UPDATE",
            key,
            project
        )
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AqsError::not_found("API key"))?;
        caller.may_make(lifetime_secs)?;
        sqlx::query!("DELETE FROM api_key_secrets WHERE api_key_id = $1 AND expires_at <= now()", key)
            .execute(&mut *tx)
            .await?;
        let live = sqlx::query_scalar!(r#"SELECT count(*) AS "n!" FROM api_key_secrets WHERE api_key_id = $1"#, key)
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
        // Never later than it would have ended anyway.
        let old_expires = sqlx::query_scalar!(
            r#"UPDATE api_key_secrets SET expires_at = least(expires_at, $2) WHERE api_key_id = $1
               RETURNING expires_at AS "t!""#,
            key,
            old_expires
        )
        .fetch_optional(&mut *tx)
        .await?
        .unwrap_or(old_expires);
        sqlx::query!(
            "INSERT INTO api_key_secrets (prefix, api_key_id, digest, expires_at) VALUES ($1, $2, $3, $4)",
            secret.prefix,
            key,
            secret.digest,
            end_of(lifetime_secs)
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

    /// The keys of all organizations. For the operator: no API request can ask for them.
    pub async fn list_org_keys(&self) -> StoreResult<Vec<OrgKey>> {
        let mut tx = self.begin(Scope::System).await?;
        Ok(sqlx::query_as!(
            OrgKey,
            "SELECT o.id AS org_id, o.name AS organization, k.id, k.name, k.created_at, k.revoked_at
             FROM api_keys k JOIN organizations o ON o.id = k.org_id WHERE k.role = 'org_admin' ORDER BY o.id, k.id"
        )
        .fetch_all(&mut *tx)
        .await?)
    }

    pub async fn create_org_key(&self, org: Uuid, name: &str, secret: NewSecret<'_>) -> StoreResult<Uuid> {
        let mut tx = self.begin(Scope::System).await?;
        sqlx::query_scalar!("SELECT id FROM organizations WHERE id = $1", org)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| AqsError::not_found("organization"))?;
        let id = insert_key(&mut tx, org, None, name, Role::OrgAdmin, None, &secret).await?;
        tx.commit().await?;
        Ok(id)
    }

    /// Returns the organization. A running server notices within 10 seconds.
    pub async fn revoke_org_key(&self, key: Uuid) -> StoreResult<Uuid> {
        let mut tx = self.begin(Scope::System).await?;
        let org = sqlx::query_scalar!(
            "UPDATE api_keys SET revoked_at = now() WHERE id = $1 AND role = 'org_admin' AND revoked_at IS NULL
             RETURNING org_id",
            key
        )
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AqsError::not_found("organization key"))?;
        sqlx::query!("DELETE FROM api_key_secrets WHERE api_key_id = $1", key).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(org)
    }
}
