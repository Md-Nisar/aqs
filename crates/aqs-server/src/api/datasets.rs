use super::{
    AfterId, AfterName, ApiResult, Body, Caller, ErrorBody, Params, Path, audited, first_page, fitting, list_limit,
    read_list, sized_json,
};
use crate::{
    app::{App, WHOLE},
    ingest::IngestJob,
};
use aqs_core::{AqsError, ColumnInfo, ErrorCode, Permission, Role, id::new_id, text_size, validate_dataset_name};
use aqs_store::{
    Db,
    datasets::{Dataset, Grant, Upload, Version},
};
use axum::{
    Json,
    extract::{Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateDataset {
    /// A lower-case letter, then lower-case letters, digits or underscores.
    #[schema(example = "sales")]
    name: String,
    /// At most 4,000 bytes.
    #[serde(default)]
    #[schema(max_length = 4000)]
    description: String,
}

#[derive(Serialize, ToSchema)]
pub struct DatasetList {
    datasets: Vec<Dataset>,
    /// Pass it as `after` for more. `null` on the last page.
    next: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct FileView {
    filename: String,
    format: String,
    size_bytes: i64,
    #[serde(with = "time::serde::rfc3339")]
    uploaded_at: OffsetDateTime,
}

impl From<Upload> for FileView {
    fn from(u: Upload) -> Self {
        Self { filename: u.filename, format: u.format, size_bytes: u.size_bytes, uploaded_at: u.created_at }
    }
}

#[derive(Serialize, ToSchema)]
pub struct FileList {
    files: Vec<FileView>,
    /// Pass it as `after` for more. `null` on the last page.
    next: Option<String>,
}

#[derive(Deserialize, Serialize, Default, Clone, Copy, PartialEq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CommitMode {
    /// The new version holds only the uploaded files.
    #[default]
    Replace,
    /// The new version also keeps the files of the current one.
    Append,
}

#[derive(Deserialize, Default, ToSchema)]
#[serde(deny_unknown_fields, default)]
pub struct CommitVersion {
    mode: CommitMode,
    /// Wait up to this long (at most 30,000) for the version to be ready.
    wait_ms: u64,
}

#[derive(Serialize, ToSchema)]
pub struct VersionView {
    version: i32,
    /// `PENDING`, `READY` or `FAILED`.
    state: String,
    mode: String,
    columns: Option<Vec<ColumnInfo>>,
    row_count: Option<i64>,
    byte_count: Option<i64>,
    /// Advice about the file layout.
    warnings: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_message: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    finished_at: Option<OffsetDateTime>,
    /// Since when another version is the current one.
    #[serde(with = "time::serde::rfc3339::option", skip_serializing_if = "Option::is_none")]
    replaced_at: Option<OffsetDateTime>,
    /// Until when at least this replaced version can be restored.
    #[serde(with = "time::serde::rfc3339::option", skip_serializing_if = "Option::is_none")]
    restorable_until: Option<OffsetDateTime>,
    /// When the files of this replaced version were given up. It cannot be restored.
    #[serde(with = "time::serde::rfc3339::option", skip_serializing_if = "Option::is_none")]
    files_deleted_at: Option<OffsetDateTime>,
    /// Only when a single version is requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    files: Option<Vec<VersionFileView>>,
}

#[derive(Serialize, ToSchema)]
pub struct VersionFileView {
    filename: String,
    size_bytes: i64,
    row_count: i64,
    row_groups: i64,
}

impl VersionView {
    fn new(app: &App, v: Version) -> Self {
        let keep = app.cfg.retention.replaced_versions();
        Self {
            version: v.version,
            state: v.state,
            mode: v.mode,
            columns: v.schema.map(|s| s.0),
            row_count: v.row_count,
            byte_count: v.byte_count,
            warnings: v.warnings.0,
            error_code: v.error_code,
            error_message: v.error_message,
            created_at: v.created_at,
            finished_at: v.finished_at,
            replaced_at: v.replaced_at,
            restorable_until: v.replaced_at.filter(|_| v.purged_at.is_none()).map(|t| t + keep),
            files_deleted_at: v.purged_at,
            files: None,
        }
    }
}

#[derive(Serialize, ToSchema)]
pub struct VersionList {
    versions: Vec<VersionView>,
    /// Pass it as `before` for older versions. `null` on the last page.
    next: Option<i32>,
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct VersionParams {
    /// Only versions older than this one.
    before: Option<i32>,
    /// At most 100, which is also the default. Pages are shorter when versions have very many columns.
    limit: Option<i64>,
}

/// Together, the columns of the versions in one answer may have about this size.
const MAX_VERSION_COLUMNS: usize = 2 << 20;
/// The same for the datasets of one answer.
const MAX_DATASET_PAGE: usize = 2 << 20;

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PutGrant {
    /// Every key with this role. Give either `role` or `api_key_id`.
    role: Option<Role>,
    api_key_id: Option<Uuid>,
    permission: Permission,
}

#[derive(Serialize, ToSchema)]
pub struct GrantList {
    grants: Vec<Grant>,
    /// Pass it as `after` for more. `null` on the last page.
    next: Option<Uuid>,
}

/// Create a dataset
///
/// It can be queried once its first version is ready. A `writer` key can use the datasets
/// it creates; other keys need a grant.
#[utoipa::path(post, path = "/v1/datasets", tag = "datasets", request_body = CreateDataset,
    responses((status = 201, body = Dataset), (status = 409, body = ErrorBody)))]
pub async fn create(
    State(app): State<App>,
    caller: Caller,
    Body(req): Body<CreateDataset>,
) -> ApiResult<(StatusCode, Json<Dataset>)> {
    let d = audited(&app, &caller, "dataset.create", req.name.clone(), json!({}), async {
        caller.require(&[Role::Admin, Role::Writer])?;
        validate_dataset_name(&req.name)?;
        if req.description.len() > 4000 {
            return Err(AqsError::invalid("the description is limited to 4000 bytes"));
        }
        if req.description.contains('\0') {
            return Err(AqsError::invalid("the description must not contain NUL characters"));
        }
        Ok(app.db.create_dataset(&caller.principal, &req.name, &req.description).await?)
    })
    .await?;
    Ok((StatusCode::CREATED, Json(d)))
}

/// List the datasets this key can read
///
/// Pages end early when descriptions are long; only `next` says which is the last.
#[utoipa::path(get, path = "/v1/datasets", tag = "datasets", params(AfterName),
    responses((status = 200, body = DatasetList)))]
pub async fn list(State(app): State<App>, caller: Caller, Params(p): Params<AfterName>) -> ApiResult<Response> {
    let limit = list_limit(p.limit);
    let (principal, after) = (caller.principal.clone(), p.after()?.to_owned());
    let read = move |db: Db| async move { db.list_datasets(&principal, &after, limit + 1).await };
    let (all, _place) = read_list(&app, &caller, read).await?;
    let limit = fitting(&all, limit, MAX_DATASET_PAGE, |d| 200 + text_size(&d.description));
    let (datasets, next) = first_page(all, limit, |d| d.name.clone());
    sized_json(&app, &caller, StatusCode::OK, &DatasetList { datasets, next }).await
}

/// Get a dataset
#[utoipa::path(get, path = "/v1/datasets/{name}", tag = "datasets", params(("name" = String, Path)),
    responses((status = 200, body = Dataset), (status = 404, body = ErrorBody)))]
pub async fn get(State(app): State<App>, caller: Caller, Path(name): Path<String>) -> ApiResult<Json<Dataset>> {
    Ok(Json(app.db.dataset(&caller.principal, &name, Permission::Read).await?))
}

/// Delete a dataset
///
/// New queries stop seeing it at once. Its files are removed after a grace period.
#[utoipa::path(delete, path = "/v1/datasets/{name}", tag = "datasets", params(("name" = String, Path)),
    responses((status = 204), (status = 404, body = ErrorBody)))]
pub async fn delete(State(app): State<App>, caller: Caller, Path(name): Path<String>) -> ApiResult<StatusCode> {
    audited(&app, &caller, "dataset.delete", name.clone(), json!({}), async {
        Ok(app.db.delete_dataset(&caller.principal, &name).await?)
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Upload a file
///
/// Send the raw bytes as the request body. The extension decides the format: `.parquet`
/// or `.csv`. The file is used by the next version you commit; uploading the same name
/// again before that replaces it.
#[utoipa::path(put, path = "/v1/datasets/{name}/files/{filename}", tag = "datasets",
    params(("name" = String, Path), ("filename" = String, Path)),
    request_body(content = Vec<u8>, content_type = "application/octet-stream"),
    responses((status = 201, body = FileView), (status = 413, body = ErrorBody),
        (status = 403, description = "Not allowed, or `QUOTA_EXCEEDED`: the project's storage is full", body = ErrorBody),
        (status = 429, description = "Too many uploads at the same time", body = ErrorBody)))]
pub async fn upload(
    State(app): State<App>,
    caller: Caller,
    Path((name, filename)): Path<(String, String)>,
    request: Request,
) -> ApiResult<(StatusCode, Json<FileView>)> {
    let upload = audited(&app, &caller, "dataset.upload", format!("{name}/{filename}"), json!({}), async {
        let project = caller.project()?;
        let d = app.db.dataset(&caller.principal, &name, Permission::Write).await?;
        let visible = filename.len() <= 200 && !filename.chars().any(|c| c.is_control() || matches!(c, '/' | '\\'));
        let format = match filename.rsplit_once('.') {
            Some((stem, ext)) if visible && !stem.is_empty() && ext.eq_ignore_ascii_case("parquet") => "parquet",
            Some((stem, ext)) if visible && !stem.is_empty() && ext.eq_ignore_ascii_case("csv") => "csv",
            _ => return Err(AqsError::invalid("file names are up to 200 characters and end in .parquet or .csv")),
        };
        let _pass = app.uploads.enter(project, WHOLE).await?;
        let room = app.room_for_upload(project, d.id, &filename).await?;
        let id = new_id();
        // Every upload gets a new key, so files of a published version are never overwritten.
        let key = format!("{}/{}.{format}", app.db.dataset_prefix(project, d.id).await?, Uuid::new_v4());
        let body = request.into_body().into_data_stream();
        let cfg = &app.cfg.uploads;
        app.db.plan_objects(std::slice::from_ref(&key), time::Duration::seconds(cfg.pending_ttl_secs as i64)).await?;
        let idle = Duration::from_secs(cfg.idle_timeout_secs);
        let max_bytes = room.map_or(cfg.max_file_bytes, |r| r.min(cfg.max_file_bytes));
        let abandon = async |e: aqs_store::StoreError| {
            let _ = app.db.abandon_objects(std::slice::from_ref(&key), app.cfg.retention.write_grace()).await;
            AqsError::from(e)
        };
        let stored = match app.objects.put_stream(&key, body, max_bytes, idle, cfg.min_bytes_per_second).await {
            Ok(s) => s,
            Err(e) => {
                let e = abandon(e).await;
                let limit = app.limits(project).await?.max_stored_bytes;
                return Err(match limit {
                    Some(l) if e.code == ErrorCode::PayloadTooLarge && max_bytes < cfg.max_file_bytes => {
                        app.storage_full(l)
                    }
                    _ => e,
                });
            }
        };
        let upload = Upload {
            id,
            filename: filename.clone(),
            format: format.into(),
            object_key: key.clone(),
            size_bytes: stored.size as i64,
            etag: stored.etag,
            created_at: OffsetDateTime::now_utc(),
        };
        if let Err(e) = app.db.record_upload(project, d.id, &upload).await {
            return Err(abandon(e).await);
        }
        Ok(upload)
    })
    .await?;
    Ok((StatusCode::CREATED, Json(upload.into())))
}

/// List uploaded files that no version uses yet
#[utoipa::path(get, path = "/v1/datasets/{name}/files", tag = "datasets", params(("name" = String, Path), AfterName),
    responses((status = 200, body = FileList)))]
pub async fn pending_files(
    State(app): State<App>,
    caller: Caller,
    Path(name): Path<String>,
    Params(p): Params<AfterName>,
) -> ApiResult<Response> {
    let d = app.db.dataset(&caller.principal, &name, Permission::Write).await?;
    let limit = list_limit(p.limit);
    let (project, after) = (caller.project()?, p.after()?.to_owned());
    let read = move |db: Db| async move { db.pending_uploads(project, d.id, &after, limit + 1).await };
    let (all, _place) = read_list(&app, &caller, read).await?;
    let (files, next) = first_page(all, limit, |u| u.filename.clone());
    let files = files.into_iter().map(Into::into).collect();
    sized_json(&app, &caller, StatusCode::OK, &FileList { files, next }).await
}

/// Discard an uploaded file that no version uses yet
#[utoipa::path(delete, path = "/v1/datasets/{name}/files/{filename}", tag = "datasets",
    params(("name" = String, Path), ("filename" = String, Path)),
    responses((status = 204), (status = 404, body = ErrorBody)))]
pub async fn delete_file(
    State(app): State<App>,
    caller: Caller,
    Path((name, filename)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    audited(&app, &caller, "dataset.delete_file", format!("{name}/{filename}"), json!({}), async {
        let d = app.db.dataset(&caller.principal, &name, Permission::Write).await?;
        Ok(app.db.delete_upload(caller.project()?, d.id, &filename).await?)
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Commit the uploaded files as a new version
///
/// The files are checked, and CSV is converted to Parquet, in a sandboxed worker. The
/// version then becomes the current one. If it fails, the uploads are kept so that you
/// can replace the bad file and commit again.
#[utoipa::path(post, path = "/v1/datasets/{name}/versions", tag = "datasets", params(("name" = String, Path)),
    request_body = CommitVersion,
    responses((status = 202, body = VersionView), (status = 200, description = "Finished within wait_ms", body = VersionView),
        (status = 403, description = "Not allowed, or `QUOTA_EXCEEDED`: no compute time is left this month", body = ErrorBody),
        (status = 409, description = "Nothing uploaded, or another commit is in progress", body = ErrorBody),
        (status = 429, body = ErrorBody)))]
pub async fn commit(
    State(app): State<App>,
    caller: Caller,
    Path(name): Path<String>,
    Body(req): Body<CommitVersion>,
) -> ApiResult<Response> {
    let project = caller.project()?;
    let append = req.mode == CommitMode::Append;
    let d = app.db.dataset(&caller.principal, &name, Permission::Write).await?;
    let limits = app.limits(project).await?;
    let task = {
        let (app, caller, name) = (app.clone(), caller.clone(), name.clone());
        let detail = json!({ "mode": if append { "append" } else { "replace" } });
        async move {
            audited(&app, &caller, "dataset.commit", name, detail, async {
                app.check_compute(project).await?;
                let reservation = app.admit(project, &limits)?;
                let dataset_prefix = app.db.dataset_prefix(project, d.id).await?;
                let version = app.db.begin_version(&caller.principal, d.id, append).await?;
                let deadline = Instant::now() + Duration::from_secs(app.cfg.execution.ingest_timeout_secs);
                let number = version.version;
                let live = reservation.enqueue(
                    version.id,
                    deadline,
                    crate::app::Job::Ingest(IngestJob { project, dataset_prefix, version, deadline }),
                );
                Ok((number, live))
            })
            .await
        }
    };
    let (number, live) = task.await?;
    let wait = Duration::from_millis(req.wait_ms.min(30_000));
    let done = tokio::time::timeout(wait, live.finished.cancelled()).await.is_ok();
    let v = app.db.version(project, d.id, number).await?;
    Ok((if done { StatusCode::OK } else { StatusCode::ACCEPTED }, Json(VersionView::new(&app, v))).into_response())
}

/// List versions, newest first
#[utoipa::path(get, path = "/v1/datasets/{name}/versions", tag = "datasets", params(("name" = String, Path), VersionParams),
    responses((status = 200, body = VersionList)))]
pub async fn versions(
    State(app): State<App>,
    caller: Caller,
    Path(name): Path<String>,
    Params(p): Params<VersionParams>,
) -> ApiResult<Response> {
    let d = app.db.dataset(&caller.principal, &name, Permission::Read).await?;
    let limit = p.limit.unwrap_or(100).clamp(1, 100);
    let project = caller.project()?;
    let read = move |db: Db| async move { db.versions(project, d.id, p.before, limit, MAX_VERSION_COLUMNS).await };
    let (versions, _place) = read_list(&app, &caller, read).await?;
    // Numbers start at 1 and have no gaps.
    let next = versions.last().map(|v| v.version).filter(|v| *v > 1);
    let versions = versions.into_iter().map(|v| VersionView::new(&app, v)).collect();
    sized_json(&app, &caller, StatusCode::OK, &VersionList { versions, next }).await
}

/// Get one version with its files
#[utoipa::path(get, path = "/v1/datasets/{name}/versions/{version}", tag = "datasets",
    params(("name" = String, Path), ("version" = i32, Path)),
    responses((status = 200, body = VersionView), (status = 404, body = ErrorBody)))]
pub async fn version(
    State(app): State<App>,
    caller: Caller,
    Path((name, number)): Path<(String, i32)>,
) -> ApiResult<Response> {
    let project = caller.project()?;
    let d = app.db.dataset(&caller.principal, &name, Permission::Read).await?;
    let read = move |db: Db| async move {
        let v = db.version(project, d.id, number).await?;
        let files = db.version_files(project, v.id).await?;
        Ok((v, files))
    };
    let ((v, files), _place) = read_list(&app, &caller, read).await?;
    let mut view = VersionView::new(&app, v);
    view.files = Some(
        files
            .into_iter()
            .map(|f| VersionFileView {
                filename: f.filename,
                size_bytes: f.size_bytes,
                row_count: f.row_count,
                row_groups: f.row_groups,
            })
            .collect(),
    );
    sized_json(&app, &caller, StatusCode::OK, &view).await
}

/// Make an earlier version the current one again
///
/// Works for versions that were `READY`, until their files are deleted; see
/// `restorable_until`. Queries that start afterwards see it. The version it replaces can
/// be restored in the same way.
#[utoipa::path(post, path = "/v1/datasets/{name}/versions/{version}/restore", tag = "datasets",
    params(("name" = String, Path), ("version" = i32, Path)),
    responses((status = 200, body = VersionView), (status = 404, body = ErrorBody),
        (status = 409, description = "Its files are gone, it was never ready, or a commit is in progress", body = ErrorBody)))]
pub async fn restore(
    State(app): State<App>,
    caller: Caller,
    Path((name, number)): Path<(String, i32)>,
) -> ApiResult<Json<VersionView>> {
    let v = audited(&app, &caller, "dataset.restore", name.clone(), json!({ "version": number }), async {
        let project = caller.project()?;
        let d = app.db.dataset(&caller.principal, &name, Permission::Write).await?;
        app.db.restore_version(project, d.id, number).await?;
        Ok(app.db.version(project, d.id, number).await?)
    })
    .await?;
    Ok(Json(VersionView::new(&app, v)))
}

/// List grants on a dataset
#[utoipa::path(get, path = "/v1/datasets/{name}/grants", tag = "datasets", params(("name" = String, Path), AfterId),
    responses((status = 200, body = GrantList)))]
pub async fn grants(
    State(app): State<App>,
    caller: Caller,
    Path(name): Path<String>,
    Params(p): Params<AfterId>,
) -> ApiResult<Response> {
    caller.require(&[Role::Admin])?;
    let d = app.db.dataset(&caller.principal, &name, Permission::Read).await?;
    let limit = list_limit(p.limit);
    let project = caller.project()?;
    let read = move |db: Db| async move { db.list_grants(project, d.id, p.after, limit + 1).await };
    let (all, _place) = read_list(&app, &caller, read).await?;
    let (grants, next) = first_page(all, limit, |g| g.id);
    sized_json(&app, &caller, StatusCode::OK, &GrantList { grants, next }).await
}

/// Grant access to a role or a key
///
/// Granting again changes the permission. `write` includes `read`. Queries that start
/// afterwards see the change.
#[utoipa::path(put, path = "/v1/datasets/{name}/grants", tag = "datasets", params(("name" = String, Path)),
    request_body = PutGrant, responses((status = 200, body = Grant), (status = 404, body = ErrorBody)))]
pub async fn put_grant(
    State(app): State<App>,
    caller: Caller,
    Path(name): Path<String>,
    Body(req): Body<PutGrant>,
) -> ApiResult<Json<Grant>> {
    let detail = json!({ "role": req.role, "api_key_id": req.api_key_id, "permission": req.permission });
    let g = audited(&app, &caller, "dataset.grant", name.clone(), detail, async {
        caller.require(&[Role::Admin])?;
        let role_ok = req.role.is_none_or(|r| matches!(r, Role::Writer | Role::Reader));
        if req.role.is_some() == req.api_key_id.is_some() || !role_ok {
            return Err(AqsError::invalid("give either role (writer or reader) or api_key_id"));
        }
        let d = app.db.dataset(&caller.principal, &name, Permission::Write).await?;
        Ok(app.db.put_grant(caller.project()?, d.id, req.role, req.api_key_id, req.permission).await?)
    })
    .await?;
    Ok(Json(g))
}

/// Remove a grant
#[utoipa::path(delete, path = "/v1/datasets/{name}/grants/{grant_id}", tag = "datasets",
    params(("name" = String, Path), ("grant_id" = Uuid, Path)),
    responses((status = 204), (status = 404, body = ErrorBody)))]
pub async fn delete_grant(
    State(app): State<App>,
    caller: Caller,
    Path((name, grant)): Path<(String, Uuid)>,
) -> ApiResult<StatusCode> {
    audited(&app, &caller, "dataset.revoke_grant", name.clone(), json!({ "grant_id": grant }), async {
        caller.require(&[Role::Admin])?;
        let d = app.db.dataset(&caller.principal, &name, Permission::Write).await?;
        Ok(app.db.delete_grant(caller.project()?, d.id, grant).await?)
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
