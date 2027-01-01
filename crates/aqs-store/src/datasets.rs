//! Datasets, uploads, immutable versions and grants.

use crate::{Db, Principal, Scope, StoreError, StoreResult, db::Tx};
use aqs_core::{AqsError, ColumnInfo, ErrorCode, Permission, Role, id::new_id};
use serde::Serialize;
use sqlx::types::{Json, time::OffsetDateTime};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct Dataset {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    pub current_version: Option<i32>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone)]
pub struct Upload {
    pub id: Uuid,
    pub filename: String,
    pub format: String,
    pub object_key: String,
    pub size_bytes: i64,
    pub etag: Option<String>,
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone)]
pub struct Version {
    pub id: Uuid,
    pub version: i32,
    pub state: String,
    pub mode: String,
    pub schema: Option<Json<Vec<ColumnInfo>>>,
    pub row_count: Option<i64>,
    pub byte_count: Option<i64>,
    pub warnings: Json<Vec<String>>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub created_at: OffsetDateTime,
    pub finished_at: Option<OffsetDateTime>,
    /// Since when another version is the current one.
    pub replaced_at: Option<OffsetDateTime>,
    /// When its files were deleted.
    pub purged_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone)]
pub struct VersionFile {
    pub object_key: String,
    pub filename: String,
    pub size_bytes: i64,
    pub etag: Option<String>,
    pub row_count: i64,
    pub row_groups: i64,
}

/// Work accepted by a commit.
#[derive(Debug, Clone)]
pub struct PendingVersion {
    pub id: Uuid,
    pub version: i32,
    pub uploads: Vec<Upload>,
    /// Files carried over from the previous version in append mode.
    pub kept: Vec<VersionFile>,
}

pub struct FinishedVersion {
    pub schema: Vec<ColumnInfo>,
    pub files: Vec<VersionFile>,
    pub warnings: Vec<String>,
    /// Source objects no longer needed, such as CSV files after conversion.
    pub discard: Vec<String>,
    /// Objects written during registration, as planned with [`Db::plan_objects`].
    pub converted: Vec<String>,
}

/// A dataset version a worker may read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundDataset {
    pub dataset_id: Uuid,
    pub name: String,
    pub version_id: Uuid,
    pub version: i32,
    pub files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct Grant {
    pub id: Uuid,
    pub role: Option<String>,
    pub api_key_id: Option<Uuid>,
    pub permission: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

fn project_of(p: &Principal) -> StoreResult<Uuid> {
    p.project_id.ok_or_else(|| AqsError::denied("this key manages the organization and has no project").into())
}

/// Finds a live dataset the caller may use. A dataset without a grant looks the same
/// as one that does not exist, so names cannot be probed.
async fn authorize(tx: &mut Tx, p: &Principal, name: &str, need: Permission) -> StoreResult<Dataset> {
    let project = project_of(p)?;
    let row = sqlx::query!(
        r#"SELECT d.id, d.name, d.description, d.current_version, d.created_at,
             coalesce((SELECT bool_or(permission = 'write') FROM dataset_grants g
               WHERE g.dataset_id = d.id AND (g.role = $3 OR g.api_key_id = $4)), false) AS "can_write!",
             EXISTS (SELECT 1 FROM dataset_grants g
               WHERE g.dataset_id = d.id AND (g.role = $3 OR g.api_key_id = $4)) AS "can_read!"
           FROM datasets d WHERE d.project_id = $1 AND d.name = $2 AND d.deleted_at IS NULL"#,
        project,
        name,
        p.role.as_str(),
        p.key_id
    )
    .fetch_optional(&mut **tx)
    .await?;
    let admin = p.role == Role::Admin;
    match row {
        Some(r) if admin || r.can_read => {
            if need == Permission::Write && !admin && !r.can_write {
                return Err(AqsError::denied("this key has no write permission on the dataset").into());
            }
            Ok(Dataset {
                id: r.id,
                name: r.name,
                description: r.description,
                current_version: r.current_version,
                created_at: r.created_at,
            })
        }
        _ => Err(AqsError::not_found("dataset").into()),
    }
}

/// Takes objects off the list of planned deletions, see [`Db::plan_objects`].
async fn claim_objects(tx: &mut Tx, keys: &[String]) -> StoreResult<()> {
    sqlx::query("SELECT set_config('aqs.scope', 'system', true)").execute(&mut **tx).await?;
    let n = sqlx::query!("DELETE FROM object_deletions WHERE object_key = ANY($1)", keys)
        .execute(&mut **tx)
        .await?
        .rows_affected();
    sqlx::query("SELECT set_config('aqs.scope', '', true)").execute(&mut **tx).await?;
    if n == keys.len() as u64 {
        Ok(())
    } else {
        Err(AqsError::new(ErrorCode::Conflict, "saving the file took too long, send it again").into())
    }
}

/// Makes a version the current one. The caller holds the lock on the dataset, so that no
/// clean-up deletes files at the same time.
async fn set_current(tx: &mut Tx, dataset: Uuid, version: i32) -> StoreResult<()> {
    sqlx::query!(
        "UPDATE dataset_versions SET replaced_at = CASE WHEN version = $2 THEN NULL ELSE now() END
         WHERE dataset_id = $1 AND state = 'READY' AND purged_at IS NULL
           AND (version = $2) = (replaced_at IS NOT NULL)",
        dataset,
        version
    )
    .execute(&mut **tx)
    .await?;
    sqlx::query!("UPDATE datasets SET current_version = $2 WHERE id = $1", dataset, version).execute(&mut **tx).await?;
    Ok(())
}

async fn discard_object(tx: &mut Tx, key: &str, after: time::Duration) -> StoreResult<()> {
    // object_deletions is outside every project, so switch scope for this statement.
    sqlx::query("SELECT set_config('aqs.scope', 'system', true)").execute(&mut **tx).await?;
    sqlx::query!(
        "INSERT INTO object_deletions (object_key, delete_after) VALUES ($1, $2)
         ON CONFLICT (object_key) DO UPDATE SET delete_after = excluded.delete_after",
        key,
        OffsetDateTime::now_utc() + after
    )
    .execute(&mut **tx)
    .await?;
    sqlx::query("SELECT set_config('aqs.scope', '', true)").execute(&mut **tx).await?;
    Ok(())
}

impl Db {
    pub async fn create_dataset(&self, p: &Principal, name: &str, description: &str) -> StoreResult<Dataset> {
        let project = project_of(p)?;
        let mut tx = self.begin(Scope::Project(project)).await?;
        let d = sqlx::query_as!(
            Dataset,
            "INSERT INTO datasets (id, project_id, name, description, created_by) VALUES ($1, $2, $3, $4, $5)
             RETURNING id, name, description, current_version, created_at",
            new_id(),
            project,
            name,
            description,
            p.key_id
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| StoreError::from(e).or_conflict("a dataset with this name exists"))?;
        if p.role != Role::Admin {
            // The creator can use what it created; everyone else needs a grant.
            sqlx::query!(
                "INSERT INTO dataset_grants (id, project_id, dataset_id, api_key_id, permission) VALUES ($1, $2, $3, $4, 'write')",
                new_id(),
                project,
                d.id,
                p.key_id
            )
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(d)
    }

    pub async fn dataset(&self, p: &Principal, name: &str, need: Permission) -> StoreResult<Dataset> {
        let mut tx = self.begin(Scope::Project(project_of(p)?)).await?;
        authorize(&mut tx, p, name, need).await
    }

    /// By name, from the one after `after`.
    pub async fn list_datasets(&self, p: &Principal, after: &str, limit: i64) -> StoreResult<Vec<Dataset>> {
        let project = project_of(p)?;
        let mut tx = self.begin(Scope::Project(project)).await?;
        Ok(sqlx::query_as!(
            Dataset,
            "SELECT id, name, description, current_version, created_at FROM datasets d
             WHERE project_id = $1 AND deleted_at IS NULL AND name > $5
               AND ($2 OR EXISTS (SELECT 1 FROM dataset_grants g
                     WHERE g.dataset_id = d.id AND (g.role = $3 OR g.api_key_id = $4)))
             ORDER BY name LIMIT $6",
            project,
            p.role == Role::Admin,
            p.role.as_str(),
            p.key_id,
            after,
            limit
        )
        .fetch_all(&mut *tx)
        .await?)
    }

    /// Hides the dataset at once; the objects go later, after running queries are done.
    pub async fn delete_dataset(&self, p: &Principal, name: &str) -> StoreResult<()> {
        let project = project_of(p)?;
        let mut tx = self.begin(Scope::Project(project)).await?;
        let d = authorize(&mut tx, p, name, Permission::Write).await?;
        let deleted = sqlx::query!(
            "UPDATE datasets SET deleted_at = now() WHERE id = $1 AND project_id = $2 AND deleted_at IS NULL",
            d.id,
            project
        )
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if deleted == 0 {
            // Another request was faster. Only one of them is the deletion in the audit log.
            return Err(AqsError::not_found("dataset").into());
        }
        tx.commit().await?;
        Ok(())
    }

    /// Prefix of a dataset's objects.
    pub async fn dataset_prefix(&self, project: Uuid, dataset: Uuid) -> StoreResult<String> {
        Ok(format!("{}/d/{dataset}", self.project_prefix(project).await?))
    }

    pub async fn project_prefix(&self, project: Uuid) -> StoreResult<String> {
        let mut tx = self.begin(Scope::Project(project)).await?;
        Ok(sqlx::query_scalar!(
            "SELECT prefix FROM storage_connections WHERE project_id = $1 AND provider = 'managed'",
            project
        )
        .fetch_one(&mut *tx)
        .await?)
    }

    /// Records a finished upload, whose object must have been planned. A second upload with the
    /// same name replaces the first. Fails when the project then stores more than it may.
    pub async fn record_upload(&self, project: Uuid, dataset: Uuid, u: &Upload) -> StoreResult<()> {
        let mut tx = self.begin(Scope::Project(project)).await?;
        let old = sqlx::query_scalar!(
            "DELETE FROM dataset_uploads WHERE project_id = $1 AND dataset_id = $2 AND filename = $3 AND version_id IS NULL
             RETURNING object_key",
            project,
            dataset,
            u.filename
        )
        .fetch_optional(&mut *tx)
        .await?;
        sqlx::query!(
            "INSERT INTO dataset_uploads (id, project_id, dataset_id, filename, format, object_key, size_bytes, etag)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            u.id,
            project,
            dataset,
            u.filename,
            u.format,
            u.object_key,
            u.size_bytes,
            u.etag
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| StoreError::from(e).or_conflict("this file is being uploaded by another request"))?;
        claim_objects(&mut tx, std::slice::from_ref(&u.object_key)).await?;
        if let Some(key) = old {
            discard_object(&mut tx, &key, time::Duration::ZERO).await?;
        }
        crate::quotas::check_stored(&mut tx, project).await?;
        tx.commit().await?;
        Ok(())
    }

    /// By file name, from the one after `after`.
    pub async fn pending_uploads(
        &self,
        project: Uuid,
        dataset: Uuid,
        after: &str,
        limit: i64,
    ) -> StoreResult<Vec<Upload>> {
        let mut tx = self.begin(Scope::Project(project)).await?;
        Ok(sqlx::query_as!(
            Upload,
            "SELECT id, filename, format, object_key, size_bytes, etag, created_at FROM dataset_uploads
             WHERE project_id = $1 AND dataset_id = $2 AND version_id IS NULL AND filename > $3
             ORDER BY filename LIMIT $4",
            project,
            dataset,
            after,
            limit
        )
        .fetch_all(&mut *tx)
        .await?)
    }

    /// The size of one pending upload.
    pub async fn pending_size(&self, project: Uuid, dataset: Uuid, filename: &str) -> StoreResult<Option<i64>> {
        let mut tx = self.begin(Scope::Project(project)).await?;
        Ok(sqlx::query_scalar!(
            "SELECT size_bytes FROM dataset_uploads
             WHERE project_id = $1 AND dataset_id = $2 AND version_id IS NULL AND filename = $3",
            project,
            dataset,
            filename
        )
        .fetch_optional(&mut *tx)
        .await?)
    }

    pub async fn delete_upload(&self, project: Uuid, dataset: Uuid, filename: &str) -> StoreResult<()> {
        let mut tx = self.begin(Scope::Project(project)).await?;
        let key = sqlx::query_scalar!(
            "DELETE FROM dataset_uploads WHERE project_id = $1 AND dataset_id = $2 AND filename = $3 AND version_id IS NULL
             RETURNING object_key",
            project,
            dataset,
            filename
        )
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AqsError::not_found("pending file"))?;
        discard_object(&mut tx, &key, time::Duration::ZERO).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Turns the pending uploads into a new version, still to be inspected.
    pub async fn begin_version(&self, p: &Principal, dataset: Uuid, append: bool) -> StoreResult<PendingVersion> {
        let project = project_of(p)?;
        let mut tx = self.begin(Scope::Project(project)).await?;
        let current = sqlx::query_scalar!(
            "SELECT current_version FROM datasets WHERE id = $1 AND project_id = $2 AND deleted_at IS NULL FOR UPDATE",
            dataset,
            project
        )
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AqsError::not_found("dataset"))?;
        let version = sqlx::query_scalar!(
            r#"SELECT coalesce(max(version), 0) + 1 AS "v!" FROM dataset_versions WHERE dataset_id = $1"#,
            dataset
        )
        .fetch_one(&mut *tx)
        .await?;
        let id = new_id();
        sqlx::query!(
            "INSERT INTO dataset_versions (id, project_id, dataset_id, version, state, mode, created_by)
             VALUES ($1, $2, $3, $4, 'PENDING', $5, $6)",
            id,
            project,
            dataset,
            version,
            if append { "append" } else { "replace" },
            p.key_id
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| StoreError::from(e).or_conflict("another version of this dataset is being registered"))?;
        let uploads = sqlx::query_as!(
            Upload,
            "UPDATE dataset_uploads SET version_id = $3
             WHERE project_id = $1 AND dataset_id = $2 AND version_id IS NULL
             RETURNING id, filename, format, object_key, size_bytes, etag, created_at",
            project,
            dataset,
            id
        )
        .fetch_all(&mut *tx)
        .await?;
        if uploads.is_empty() {
            return Err(AqsError::new(ErrorCode::Conflict, "upload at least one file before creating a version").into());
        }
        let kept = match current {
            Some(v) if append => {
                sqlx::query_as!(
                    VersionFile,
                    "SELECT f.object_key, f.filename, f.size_bytes, f.etag, f.row_count, f.row_groups
                     FROM dataset_files f JOIN dataset_versions v ON v.id = f.version_id
                     WHERE v.dataset_id = $1 AND v.version = $2 ORDER BY ordinal",
                    dataset,
                    v
                )
                .fetch_all(&mut *tx)
                .await?
            }
            _ => vec![],
        };
        tx.commit().await?;
        Ok(PendingVersion { id, version, uploads, kept })
    }

    /// Publishes a version. Queries that start after this commit see it.
    pub async fn finish_version(&self, project: Uuid, version: Uuid, done: &FinishedVersion) -> StoreResult<()> {
        let mut tx = self.begin(Scope::Project(project)).await?;
        // The caller repeats this when the answer to an earlier commit got lost.
        let ready = sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM dataset_versions WHERE id = $1 AND project_id = $2 AND state = 'READY') AS "e!""#,
            version,
            project
        )
        .fetch_one(&mut *tx)
        .await?;
        if ready {
            return Ok(());
        }
        sqlx::query!(
            "SELECT 1 AS one FROM datasets WHERE id = (SELECT dataset_id FROM dataset_versions WHERE id = $1) FOR UPDATE",
            version
        )
        .fetch_optional(&mut *tx)
        .await?;
        let text = |f: fn(&VersionFile) -> &String| done.files.iter().map(f).cloned().collect::<Vec<_>>();
        let number = |f: fn(&VersionFile) -> i64| done.files.iter().map(f).collect::<Vec<_>>();
        sqlx::query!(
            "INSERT INTO dataset_files (version_id, ordinal, project_id, object_key, filename, size_bytes, etag,
               row_count, row_groups)
             SELECT $1, f.n - 1, $2, f.key, f.name, f.size, f.etag, f.rows, f.groups
             FROM unnest($3::text[], $4::text[], $5::bigint[], $6::text[], $7::bigint[], $8::bigint[])
               WITH ORDINALITY AS f (key, name, size, etag, rows, groups, n)",
            version,
            project,
            &text(|f| &f.object_key),
            &text(|f| &f.filename),
            &number(|f| f.size_bytes),
            &done.files.iter().map(|f| f.etag.clone()).collect::<Vec<_>>() as &[Option<String>],
            &number(|f| f.row_count),
            &number(|f| f.row_groups)
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query!(
            "UPDATE datasets SET stored_bytes = stored_bytes + aqs_own_bytes($1)
             WHERE id = (SELECT dataset_id FROM dataset_versions WHERE id = $1)",
            version
        )
        .execute(&mut *tx)
        .await?;
        let row = sqlx::query!(
            "UPDATE dataset_versions SET state = 'READY', schema = $3, row_count = $4, byte_count = $5, warnings = $6,
               finished_at = now()
             WHERE id = $1 AND project_id = $2 AND state = 'PENDING' RETURNING dataset_id, version",
            version,
            project,
            serde_json::to_value(&done.schema)?,
            // The files themselves say how many rows they have, and may say anything.
            done.files.iter().map(|f| f.row_count).fold(0, i64::saturating_add),
            done.files.iter().map(|f| f.size_bytes).sum::<i64>(),
            serde_json::to_value(&done.warnings)?
        )
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Err(AqsError::new(ErrorCode::Conflict, "the version is no longer pending").into());
        };
        claim_objects(&mut tx, &done.converted).await?;
        set_current(&mut tx, row.dataset_id, row.version).await?;
        for key in &done.discard {
            discard_object(&mut tx, key, time::Duration::ZERO).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Marks a version failed and gives its uploads back, so the caller can fix one
    /// file and commit again.
    pub async fn fail_version(&self, project: Uuid, version: Uuid, error: &AqsError) -> StoreResult<()> {
        let mut tx = self.begin(Scope::Project(project)).await?;
        let n = sqlx::query!(
            "UPDATE dataset_versions SET state = 'FAILED', error_code = $3, error_message = $4, finished_at = now()
             WHERE id = $1 AND project_id = $2 AND state = 'PENDING'",
            version,
            project,
            error.code.as_str(),
            error.message
        )
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if n == 1 {
            // A file with the same name may have been uploaded meanwhile; it wins.
            sqlx::query!(
                "UPDATE dataset_uploads u SET version_id = NULL WHERE version_id = $1 AND NOT EXISTS (
                   SELECT 1 FROM dataset_uploads n WHERE n.dataset_id = u.dataset_id AND n.filename = u.filename
                     AND n.version_id IS NULL)",
                version
            )
            .execute(&mut *tx)
            .await?;
            let replaced =
                sqlx::query_scalar!("DELETE FROM dataset_uploads WHERE version_id = $1 RETURNING object_key", version)
                    .fetch_all(&mut *tx)
                    .await?;
            for key in replaced {
                discard_object(&mut tx, &key, time::Duration::ZERO).await?;
            }
        }
        tx.commit().await?;
        Ok(())
    }

    /// Newest first, from the one before `before`. Columns can take 1 MB for each version, so
    /// the list also ends early when they take more than `max_bytes` together.
    pub async fn versions(
        &self,
        project: Uuid,
        dataset: Uuid,
        before: Option<i32>,
        limit: i64,
        max_bytes: usize,
    ) -> StoreResult<Vec<Version>> {
        let mut tx = self.begin(Scope::Project(project)).await?;
        let mut all: Vec<Version> = vec![];
        let (mut before, mut bytes) = (before, 0);
        while (all.len() as i64) < limit && bytes < max_bytes {
            let step = (limit - all.len() as i64).min(10);
            let some = sqlx::query_as!(
                Version,
                r#"SELECT id, version, state, mode, schema AS "schema: Json<Vec<ColumnInfo>>", row_count, byte_count,
                     warnings AS "warnings: Json<Vec<String>>", error_code, error_message, created_at, finished_at,
                     replaced_at, purged_at
                   FROM dataset_versions
                   WHERE project_id = $1 AND dataset_id = $2 AND ($3::int IS NULL OR version < $3)
                   ORDER BY version DESC LIMIT $4"#,
                project,
                dataset,
                before,
                step
            )
            .fetch_all(&mut *tx)
            .await?;
            let last = (some.len() as i64) < step;
            before = some.last().map(|v| v.version);
            bytes += some.iter().flat_map(|v| &v.schema).map(|s| aqs_core::columns_size(&s.0)).sum::<usize>();
            all.extend(some);
            if last {
                break;
            }
        }
        Ok(all)
    }

    pub async fn version(&self, project: Uuid, dataset: Uuid, number: i32) -> StoreResult<Version> {
        let mut tx = self.begin(Scope::Project(project)).await?;
        Ok(sqlx::query_as!(
            Version,
            r#"SELECT id, version, state, mode, schema AS "schema: Json<Vec<ColumnInfo>>", row_count, byte_count,
                 warnings AS "warnings: Json<Vec<String>>", error_code, error_message, created_at, finished_at,
                 replaced_at, purged_at
               FROM dataset_versions WHERE project_id = $1 AND dataset_id = $2 AND version = $3"#,
            project,
            dataset,
            number
        )
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AqsError::not_found("version"))?)
    }

    /// Makes an earlier version the current one again. Queries that start after this
    /// commit see it.
    pub async fn restore_version(&self, project: Uuid, dataset: Uuid, number: i32) -> StoreResult<()> {
        let conflict = |message: &str| Err(AqsError::new(ErrorCode::Conflict, message).into());
        let mut tx = self.begin(Scope::Project(project)).await?;
        let current = sqlx::query_scalar!(
            "SELECT current_version FROM datasets WHERE id = $1 AND project_id = $2 AND deleted_at IS NULL FOR UPDATE",
            dataset,
            project
        )
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AqsError::not_found("dataset"))?;
        let found = sqlx::query!(
            r#"SELECT state, purged_at IS NOT NULL AS "purged!", EXISTS (SELECT 1 FROM dataset_versions
                 WHERE dataset_id = $1 AND state = 'PENDING') AS "busy!"
               FROM dataset_versions WHERE dataset_id = $1 AND version = $2"#,
            dataset,
            number
        )
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| AqsError::not_found("version"))?;
        if found.state != "READY" {
            return conflict("only a version that was ready can be restored");
        }
        if found.purged {
            return conflict("the files of this version have been deleted");
        }
        // Otherwise the pending one would silently undo this.
        if found.busy {
            return conflict("another version of this dataset is being registered");
        }
        if current != Some(number) {
            set_current(&mut tx, dataset, number).await?;
            tx.commit().await?;
        }
        Ok(())
    }

    pub async fn version_files(&self, project: Uuid, version: Uuid) -> StoreResult<Vec<VersionFile>> {
        let mut tx = self.begin(Scope::Project(project)).await?;
        Ok(sqlx::query_as!(
            VersionFile,
            "SELECT object_key, filename, size_bytes, etag, row_count, row_groups FROM dataset_files
             WHERE project_id = $1 AND version_id = $2 ORDER BY ordinal",
            project,
            version
        )
        .fetch_all(&mut *tx)
        .await?)
    }

    /// Everything one key may read right now, at the current versions. `None` when the
    /// key has been revoked.
    pub async fn readable_datasets(&self, project: Uuid, key: Uuid) -> StoreResult<Option<Vec<BoundDataset>>> {
        let mut tx = self.begin(Scope::Project(project)).await?;
        let Some(role) = sqlx::query_scalar!(
            "SELECT role FROM api_keys WHERE id = $1 AND project_id = $2 AND revoked_at IS NULL",
            key,
            project
        )
        .fetch_optional(&mut *tx)
        .await?
        else {
            return Ok(None);
        };
        Ok(Some(
            sqlx::query_as!(
                BoundDataset,
                r#"SELECT d.id AS dataset_id, d.name, v.id AS version_id, v.version,
                     (SELECT array_agg(f.object_key ORDER BY f.ordinal) FROM dataset_files f
                      WHERE f.version_id = v.id) AS "files!"
                   FROM datasets d JOIN dataset_versions v ON v.dataset_id = d.id AND v.version = d.current_version
                   WHERE d.project_id = $1 AND d.deleted_at IS NULL
                     AND ($2 = 'admin' OR EXISTS (SELECT 1 FROM dataset_grants g
                           WHERE g.dataset_id = d.id AND (g.role = $2 OR g.api_key_id = $3)))
                   ORDER BY d.id"#,
                project,
                role,
                key
            )
            .fetch_all(&mut *tx)
            .await?,
        ))
    }

    pub async fn list_grants(
        &self,
        project: Uuid,
        dataset: Uuid,
        after: Option<Uuid>,
        limit: i64,
    ) -> StoreResult<Vec<Grant>> {
        let mut tx = self.begin(Scope::Project(project)).await?;
        Ok(sqlx::query_as!(
            Grant,
            "SELECT id, role, api_key_id, permission, created_at FROM dataset_grants
             WHERE project_id = $1 AND dataset_id = $2 AND ($3::uuid IS NULL OR id > $3) ORDER BY id LIMIT $4",
            project,
            dataset,
            after,
            limit
        )
        .fetch_all(&mut *tx)
        .await?)
    }

    /// Creates or changes the grant for one role or one key.
    pub async fn put_grant(
        &self,
        project: Uuid,
        dataset: Uuid,
        role: Option<Role>,
        key: Option<Uuid>,
        permission: Permission,
    ) -> StoreResult<Grant> {
        let mut tx = self.begin(Scope::Project(project)).await?;
        if let Some(key) = key {
            sqlx::query_scalar!(
                "SELECT id FROM api_keys WHERE id = $1 AND project_id = $2 AND revoked_at IS NULL",
                key,
                project
            )
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| AqsError::not_found("API key"))?;
        }
        let g = sqlx::query_as!(
            Grant,
            "INSERT INTO dataset_grants (id, project_id, dataset_id, role, api_key_id, permission)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (dataset_id, role, api_key_id) DO UPDATE SET permission = excluded.permission
             RETURNING id, role, api_key_id, permission, created_at",
            new_id(),
            project,
            dataset,
            role.map(Role::as_str),
            key,
            permission.as_str()
        )
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(g)
    }

    pub async fn delete_grant(&self, project: Uuid, dataset: Uuid, grant: Uuid) -> StoreResult<()> {
        let mut tx = self.begin(Scope::Project(project)).await?;
        let n = sqlx::query!(
            "DELETE FROM dataset_grants WHERE id = $1 AND project_id = $2 AND dataset_id = $3",
            grant,
            project,
            dataset
        )
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if n == 0 {
            return Err(AqsError::not_found("grant").into());
        }
        tx.commit().await?;
        Ok(())
    }
}
