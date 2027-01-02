use super::{
    AfterId, ApiResult, Body, Caller, ErrorBody, Params, Path, audited, first_page, gated, list_limit, read_list,
    sized_json,
};
use crate::{
    app::{App, next_month},
    secrets::new_key,
};
use aqs_core::{AqsError, ProjectLimits, Role};
use aqs_store::{
    Db,
    identity::{ApiKey, NewSecret, Project},
    quotas::Stored,
    records::{AuditRow, UsageDay},
};
use axum::{Json, extract::State, http::StatusCode, response::Response};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateKey {
    #[schema(min_length = 1, max_length = 100)]
    name: String,
    /// `admin`, `writer` or `reader`.
    role: Role,
    /// How long a secret of this key works, up to 10 years. No end when missing. A rotation
    /// gives the key a new secret that works as long again. Required if your own secret has an
    /// end: the new key must not work for longer.
    #[serde(default)]
    #[schema(minimum = 1, maximum = 315_360_000)]
    expires_in_secs: Option<i64>,
}

const MAX_KEY_LIFETIME: i64 = 10 * 365 * 24 * 3600;

#[derive(Serialize, ToSchema)]
pub struct KeyCreated {
    id: Uuid,
    /// Shown only once.
    key: String,
}

#[derive(Serialize, ToSchema)]
pub struct KeyList {
    keys: Vec<ApiKey>,
    /// Pass it as `after` for more. `null` on the last page.
    next: Option<Uuid>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RotateKey {
    /// How long the old secret keeps working, 30 days at most. 0 ends it at once, which is right
    /// after a leak. Clients need time to switch: 86400 gives them a day.
    #[schema(minimum = 0, maximum = 2_592_000)]
    overlap_secs: i64,
}

#[derive(Serialize, ToSchema)]
pub struct KeyRotated {
    id: Uuid,
    /// Shown only once.
    key: String,
    #[serde(with = "time::serde::rfc3339")]
    old_key_expires_at: OffsetDateTime,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateProject {
    #[schema(min_length = 1, max_length = 100)]
    name: String,
}

#[derive(Serialize, ToSchema)]
pub struct ProjectCreated {
    id: Uuid,
    /// An `admin` key for the new project. Shown only once.
    admin_key: String,
    admin_key_id: Uuid,
}

#[derive(Serialize, ToSchema)]
pub struct ProjectList {
    projects: Vec<Project>,
    /// Pass it as `after` for more. `null` on the last page.
    next: Option<Uuid>,
}

#[derive(Serialize, ToSchema)]
pub struct UsageList {
    days: Vec<UsageDay>,
}

#[derive(Serialize, ToSchema)]
pub struct AuditList {
    entries: Vec<AuditRow>,
    /// Pass it as `before` for older entries.
    next: Option<Uuid>,
}

fn check_name(name: &str) -> Result<(), AqsError> {
    if name.trim().is_empty() || name.len() > 100 || name.chars().any(char::is_control) {
        return Err(AqsError::invalid("names are 1 to 100 characters"));
    }
    Ok(())
}

/// Create an API key
#[utoipa::path(post, path = "/v1/keys", tag = "project", request_body = CreateKey,
    responses((status = 201, body = KeyCreated), (status = 403, body = ErrorBody)))]
pub async fn create_key(
    State(app): State<App>,
    caller: Caller,
    Body(req): Body<CreateKey>,
) -> ApiResult<(StatusCode, Json<KeyCreated>)> {
    let key = new_key();
    let detail = json!({ "role": req.role, "expires_in_secs": req.expires_in_secs });
    let id = audited(&app, &caller, "key.create", req.name.clone(), detail, async {
        caller.require(&[Role::Admin])?;
        check_name(&req.name)?;
        if req.role == Role::OrgAdmin {
            return Err(AqsError::denied("a project key cannot create organization keys"));
        }
        if req.expires_in_secs.is_some_and(|s| !(1..=MAX_KEY_LIFETIME).contains(&s)) {
            return Err(AqsError::invalid("expires_in_secs must be between 1 and 315360000"));
        }
        caller.principal.may_make(req.expires_in_secs)?;
        let secret = NewSecret { prefix: &key.prefix, digest: &key.digest };
        let (org, project) = (caller.principal.org_id, caller.project()?);
        Ok(app.db.create_key(org, project, &req.name, req.role, req.expires_in_secs, secret).await?)
    })
    .await?;
    Ok((StatusCode::CREATED, Json(KeyCreated { id, key: key.token })))
}

/// List API keys
#[utoipa::path(get, path = "/v1/keys", tag = "project", params(AfterId), responses((status = 200, body = KeyList)))]
pub async fn list_keys(State(app): State<App>, caller: Caller, Params(p): Params<AfterId>) -> ApiResult<Response> {
    caller.require(&[Role::Admin])?;
    let limit = list_limit(p.limit);
    let project = caller.project()?;
    let read = move |db: Db| async move { db.list_keys(project, p.after, limit + 1).await };
    // In places of this key: others could hold those of the project, and an admin who wants to
    // revoke such a key has to find it first.
    let (all, _place) = gated(&app, &app.lists, caller.principal.key_id, read).await?;
    let (keys, next) = first_page(all, limit, |k| k.id);
    sized_json(&app, &caller, StatusCode::OK, &KeyList { keys, next }).await
}

/// Give a key a new secret
///
/// Both secrets work during the overlap, so clients can switch without downtime. Grants
/// belong to the key and stay. Refused if your own secret ends before the new one would.
#[utoipa::path(post, path = "/v1/keys/{id}/rotate", tag = "project", params(("id" = Uuid, Path)), request_body = RotateKey,
    responses((status = 200, body = KeyRotated), (status = 409, description = "A rotation is in progress", body = ErrorBody)))]
pub async fn rotate_key(
    State(app): State<App>,
    caller: Caller,
    Path(id): Path<Uuid>,
    Body(req): Body<RotateKey>,
) -> ApiResult<Json<KeyRotated>> {
    let key = new_key();
    let overlap = req.overlap_secs;
    let expires = audited(&app, &caller, "key.rotate", id.to_string(), json!({ "overlap_secs": overlap }), async {
        caller.require(&[Role::Admin])?;
        if !(0..=30 * 24 * 3600).contains(&overlap) {
            return Err(AqsError::invalid("overlap_secs must be between 0 and 2592000"));
        }
        let secret = NewSecret { prefix: &key.prefix, digest: &key.digest };
        Ok(app
            .db
            .rotate_key(&caller.principal, caller.project()?, id, secret, time::Duration::seconds(overlap))
            .await?)
    })
    .await?;
    app.forget_keys();
    Ok(Json(KeyRotated { id, key: key.token, old_key_expires_at: expires }))
}

/// Revoke a key
#[utoipa::path(delete, path = "/v1/keys/{id}", tag = "project", params(("id" = Uuid, Path)),
    responses((status = 204), (status = 404, body = ErrorBody)))]
pub async fn revoke_key(State(app): State<App>, caller: Caller, Path(id): Path<Uuid>) -> ApiResult<StatusCode> {
    audited(&app, &caller, "key.revoke", id.to_string(), json!({}), async {
        caller.require(&[Role::Admin])?;
        if id == caller.principal.key_id {
            return Err(AqsError::invalid("a key cannot revoke itself"));
        }
        Ok(app.db.revoke_key(caller.project()?, id).await?)
    })
    .await?;
    app.forget_keys();
    Ok(StatusCode::NO_CONTENT)
}

/// Get this project's limits (any role)
#[utoipa::path(get, path = "/v1/limits", tag = "project", responses((status = 200, body = ProjectLimits)))]
pub async fn project_limits(State(app): State<App>, caller: Caller) -> ApiResult<Json<ProjectLimits>> {
    Ok(Json((*app.limits(caller.project()?).await?).clone()))
}

#[derive(Serialize, ToSchema)]
pub struct QuotaView {
    stored_bytes: Stored,
    stored_bytes_total: i64,
    max_stored_bytes: Option<i64>,
    /// Since the first of this month in UTC. Counted when a query or commit ends.
    compute_ms_this_month: i64,
    max_compute_ms_per_month: Option<i64>,
    /// When the next month starts.
    #[serde(with = "time::serde::rfc3339")]
    compute_resets_at: OffsetDateTime,
}

async fn quota_view(app: &App, project: Uuid) -> Result<QuotaView, AqsError> {
    let limits = app.limits(project).await?;
    let read = move |db: Db| async move { Ok((db.stored(project).await?, db.compute_this_month(project).await?)) };
    let ((stored, compute_ms), _) = gated(app, &app.reports, project, read).await?;
    Ok(QuotaView {
        stored_bytes: stored,
        stored_bytes_total: stored.total(),
        max_stored_bytes: limits.max_stored_bytes,
        compute_ms_this_month: compute_ms,
        max_compute_ms_per_month: limits.max_compute_ms_per_month,
        compute_resets_at: next_month(OffsetDateTime::now_utc()),
    })
}

/// What this project has used of its quotas (any role)
///
/// Data in replaced versions counts until its files are deleted. When storage is full, uploads
/// and large results are refused with `QUOTA_EXCEEDED`. When the compute time is used up, new
/// queries and commits are refused until the next month.
#[utoipa::path(get, path = "/v1/quotas", tag = "project", responses((status = 200, body = QuotaView)))]
pub async fn quotas(State(app): State<App>, caller: Caller) -> ApiResult<Json<QuotaView>> {
    Ok(Json(quota_view(&app, caller.project()?).await?))
}

/// What a project has used of its quotas
#[utoipa::path(get, path = "/v1/projects/{id}/quotas", tag = "organization", params(("id" = Uuid, Path)),
    responses((status = 200, body = QuotaView), (status = 404, body = ErrorBody)))]
pub async fn project_quotas(
    State(app): State<App>,
    caller: Caller,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<QuotaView>> {
    caller.require(&[Role::OrgAdmin])?;
    app.db.require_project_in_org(caller.principal.org_id, id).await?;
    Ok(Json(quota_view(&app, id).await?))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct UsageParams {
    /// 30 by default, 366 at most.
    days: Option<i32>,
}

/// Usage per day
#[utoipa::path(get, path = "/v1/usage", tag = "project", params(UsageParams), responses((status = 200, body = UsageList)))]
pub async fn usage(
    State(app): State<App>,
    caller: Caller,
    Params(p): Params<UsageParams>,
) -> ApiResult<Json<UsageList>> {
    caller.require(&[Role::Admin])?;
    let (project, days) = (caller.project()?, p.days.unwrap_or(30).clamp(1, 366));
    let read = move |db: Db| async move { db.usage_by_day(project, days).await };
    let (days, _) = gated(&app, &app.reports, project, read).await?;
    Ok(Json(UsageList { days }))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AuditParams {
    before: Option<Uuid>,
    /// 100 by default, 500 at most.
    limit: Option<i64>,
}

/// Read the audit log, newest first
///
/// An `admin` key reads that of its project. An `org_admin` key reads the changes to the
/// organization itself, such as new projects and limits, but not the logs of its projects.
#[utoipa::path(get, path = "/v1/audit-logs", tag = "project", params(AuditParams), responses((status = 200, body = AuditList)))]
pub async fn audit_logs(State(app): State<App>, caller: Caller, Params(p): Params<AuditParams>) -> ApiResult<Response> {
    caller.require(&[Role::Admin, Role::OrgAdmin])?;
    let limit = p.limit.unwrap_or(100).clamp(1, 500);
    let (project, org) = (caller.principal.project_id, caller.principal.org_id);
    let read = move |db: Db| async move {
        match project {
            Some(project) => db.list_audit(project, p.before, limit).await,
            None => db.list_org_audit(org, p.before, limit).await,
        }
    };
    let (entries, _place) = read_list(&app, &caller, read).await?;
    let next = (entries.len() as i64 == limit).then(|| entries.last().map(|e| e.id)).flatten();
    sized_json(&app, &caller, StatusCode::OK, &AuditList { entries, next }).await
}

/// Create a project with its first admin key
#[utoipa::path(post, path = "/v1/projects", tag = "organization", request_body = CreateProject,
    responses((status = 201, body = ProjectCreated), (status = 409, body = ErrorBody)))]
pub async fn create_project(
    State(app): State<App>,
    caller: Caller,
    Body(req): Body<CreateProject>,
) -> ApiResult<(StatusCode, Json<ProjectCreated>)> {
    let key = new_key();
    let (id, admin_key_id) = audited(&app, &caller, "project.create", req.name.clone(), json!({}), async {
        caller.require(&[Role::OrgAdmin])?;
        check_name(&req.name)?;
        let secret = NewSecret { prefix: &key.prefix, digest: &key.digest };
        Ok(app.db.create_project(caller.principal.org_id, &req.name, secret).await?)
    })
    .await?;
    Ok((StatusCode::CREATED, Json(ProjectCreated { id, admin_key: key.token, admin_key_id })))
}

/// List projects
#[utoipa::path(get, path = "/v1/projects", tag = "organization", params(AfterId),
    responses((status = 200, body = ProjectList)))]
pub async fn list_projects(State(app): State<App>, caller: Caller, Params(p): Params<AfterId>) -> ApiResult<Response> {
    caller.require(&[Role::OrgAdmin])?;
    let limit = list_limit(p.limit);
    let org = caller.principal.org_id;
    let read = move |db: Db| async move { db.list_projects(org, p.after, limit + 1).await };
    let (all, _place) = read_list(&app, &caller, read).await?;
    let (projects, next) = first_page(all, limit, |p| p.id);
    sized_json(&app, &caller, StatusCode::OK, &ProjectList { projects, next }).await
}

/// Get a project's limits
#[utoipa::path(get, path = "/v1/projects/{id}/limits", tag = "organization", params(("id" = Uuid, Path)),
    responses((status = 200, body = ProjectLimits), (status = 404, body = ErrorBody)))]
pub async fn get_limits(
    State(app): State<App>,
    caller: Caller,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<ProjectLimits>> {
    caller.require(&[Role::OrgAdmin])?;
    app.db.require_project_in_org(caller.principal.org_id, id).await?;
    Ok(Json(app.db.limits(id).await?.capped(&app.cfg.max_limits)))
}

/// Set a project's limits
#[utoipa::path(put, path = "/v1/projects/{id}/limits", tag = "organization", params(("id" = Uuid, Path)),
    request_body = ProjectLimits, responses((status = 200, body = ProjectLimits), (status = 404, body = ErrorBody)))]
pub async fn put_limits(
    State(app): State<App>,
    caller: Caller,
    Path(id): Path<Uuid>,
    Body(limits): Body<ProjectLimits>,
) -> ApiResult<Json<ProjectLimits>> {
    audited(&app, &caller, "project.set_limits", id.to_string(), json!(limits), async {
        caller.require(&[Role::OrgAdmin])?;
        app.db.require_project_in_org(caller.principal.org_id, id).await?;
        app.set_limits(id, &limits).await
    })
    .await?;
    Ok(Json(limits))
}
