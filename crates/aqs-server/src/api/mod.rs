//! The HTTP contract.

mod admin;
mod datasets;
mod queries;

use crate::{
    app::{App, Gate, Pass, SMALL_BODY, WHOLE, part_of},
    paced,
};
use aqs_core::{AqsError, ErrorCode, Role};
use aqs_store::{Db, Principal, StoreError, StoreResult, records::AuditEntry};
use axum::{
    Extension, Json, Router,
    extract::{ConnectInfo, DefaultBodyLimit, FromRequest, FromRequestParts, MatchedPath, Request, State},
    http::{HeaderValue, Method, StatusCode, header, request::Parts},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use metrics::{counter, histogram};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    net::SocketAddr,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};
use tracing::Instrument;
use utoipa::{
    IntoParams, Modify, OpenApi, ToSchema,
    openapi::security::{Http, HttpAuthScheme, SecurityScheme},
};
use utoipa_axum::{router::OpenApiRouter, routes};
use uuid::Uuid;

const MAX_JSON_BODY: usize = 2 << 20;
/// A JSON body has this long to arrive, and a second more for every `BODY_RATE` bytes.
const BODY_GRACE: Duration = Duration::from_secs(15);
const BODY_RATE: usize = 64 << 10;

/// Statuses that many requests get when someone looks for what a key may not see.
pub const DENIED: [&str; 2] = ["403", "404"];

/// Most entries of a list in one answer.
const MAX_LIST: i64 = 1000;
/// Answers up to this size are sent without taking a place.
const SMALL_ANSWER: usize = 64 << 10;

#[derive(Debug, Serialize, ToSchema)]
pub struct ErrorBody {
    error: ErrorDetail,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ErrorDetail {
    /// Stable code, for example `QUEUE_FULL`.
    #[schema(value_type = String)]
    code: ErrorCode,
    message: String,
    /// Whether sending the same request again can succeed.
    retryable: bool,
}

pub struct ApiError(AqsError);

impl From<AqsError> for ApiError {
    fn from(e: AqsError) -> Self {
        Self(e)
    }
}

impl From<StoreError> for ApiError {
    fn from(e: StoreError) -> Self {
        Self(e.into())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let e = self.0;
        let status = StatusCode::from_u16(e.code.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let body = ErrorBody { error: ErrorDetail { code: e.code, message: e.message, retryable: e.code.retryable() } };
        let mut r = (status, Json(body)).into_response();
        if let Some(s) = e.retry_after_secs {
            r.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(s));
        }
        if status == StatusCode::UNAUTHORIZED {
            r.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        r
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

/// A JSON body. While it arrives it takes a place according to its size, and only for a
/// limited time: otherwise one client could fill the memory with bodies that never end.
pub struct Body<T>(pub T);

impl<T: DeserializeOwned> FromRequest<App> for Body<T> {
    type Rejection = ApiError;
    async fn from_request(req: Request, app: &App) -> Result<Self, ApiError> {
        let caller = req.extensions().get::<Caller>().ok_or_else(AqsError::internal)?;
        let owner = caller.principal.project_id.unwrap_or(caller.principal.org_id);
        let length = req.headers().get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()?.parse().ok());
        // Larger ones are refused before they are read.
        let length = length.unwrap_or(MAX_JSON_BODY).min(MAX_JSON_BODY);
        let _place = if length > SMALL_BODY {
            app.bodies.enter(owner, part_of(length, MAX_JSON_BODY)).await?
        } else {
            app.small_bodies.enter(owner, part_of(length, SMALL_BODY)).await?
        };
        let limit = BODY_GRACE + Duration::from_secs((length / BODY_RATE) as u64);
        let Ok(body) = tokio::time::timeout(limit, Json::<T>::from_request(req, app)).await else {
            counter!("aqs_slow_bodies_total").increment(1);
            return Err(AqsError::invalid("the request body arrived too slowly").into());
        };
        Ok(Self(body?.0))
    }
}

/// `axum::extract::Path` and `Query`, with errors in the API's own format.
#[derive(FromRequestParts)]
#[from_request(via(axum::extract::Path), rejection(ApiError))]
pub struct Path<T>(pub T);

#[derive(FromRequestParts)]
#[from_request(via(axum::extract::Query), rejection(ApiError))]
pub struct Params<T>(pub T);

impl From<axum::extract::rejection::JsonRejection> for ApiError {
    fn from(e: axum::extract::rejection::JsonRejection) -> Self {
        let code = if e.status() == StatusCode::PAYLOAD_TOO_LARGE {
            ErrorCode::PayloadTooLarge
        } else {
            ErrorCode::InvalidRequest
        };
        Self(AqsError::new(code, e.body_text()))
    }
}

impl From<axum::extract::rejection::PathRejection> for ApiError {
    fn from(e: axum::extract::rejection::PathRejection) -> Self {
        Self(AqsError::invalid(e.body_text()))
    }
}

impl From<axum::extract::rejection::QueryRejection> for ApiError {
    fn from(e: axum::extract::rejection::QueryRejection) -> Self {
        Self(AqsError::invalid(e.body_text()))
    }
}

/// Everything known about an authenticated request.
#[derive(Clone)]
pub struct Caller {
    pub principal: Principal,
    pub request_id: String,
    pub source_addr: String,
}

impl Caller {
    /// The project of the key. Organization keys have none.
    pub fn project(&self) -> Result<Uuid, AqsError> {
        self.principal
            .project_id
            .ok_or_else(|| AqsError::denied("this key manages the organization; use a project key"))
    }

    pub fn require(&self, roles: &[Role]) -> Result<(), AqsError> {
        if roles.contains(&self.principal.role) {
            Ok(())
        } else {
            Err(AqsError::denied("this key's role does not allow the operation"))
        }
    }

    pub fn is_admin(&self) -> bool {
        self.principal.role == Role::Admin
    }
}

impl<S: Sync> FromRequestParts<S> for Caller {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, ApiError> {
        parts.extensions.get::<Caller>().cloned().ok_or_else(|| AqsError::internal().into())
    }
}

/// Runs an operation and records it in the audit log, whatever its outcome.
pub async fn audited<T>(
    app: &App,
    caller: &Caller,
    action: &'static str,
    target: impl Into<String>,
    detail: serde_json::Value,
    operation: impl Future<Output = Result<T, AqsError>>,
) -> Result<T, AqsError> {
    let result = operation.await;
    let outcome = match &result {
        Ok(_) => "success",
        Err(e) if e.code == ErrorCode::PermissionDenied => "denied",
        Err(_) => "error",
    };
    let entry = AuditEntry {
        principal: Some(caller.principal.clone()),
        action,
        target: target.into(),
        outcome,
        source_addr: caller.source_addr.clone(),
        request_id: caller.request_id.clone(),
        detail,
    };
    if let Err(e) = app.db.write_audit(&entry).await {
        // Also in the log stream, so that the record is not lost with the database.
        tracing::error!(error = %e, ?entry, "audit entry could not be saved");
    }
    result
}

/// A JSON answer. One that is not small takes a place until the client has received it.
async fn sized_json(app: &App, caller: &Caller, status: StatusCode, v: &impl Serialize) -> ApiResult<Response> {
    let body = encode(v)?;
    let pass = if body.len() > SMALL_ANSWER {
        let owner = caller.principal.project_id.unwrap_or(caller.principal.org_id);
        Some(app.small_reads.enter(owner, part_of(body.len(), app.cfg.results.segment_bytes)).await?)
    } else {
        None
    };
    Ok(held(app, status, "application/json", body, pass))
}

fn encode(v: &impl Serialize) -> Result<Vec<u8>, AqsError> {
    serde_json::to_vec(v).map_err(|e| {
        tracing::error!(error = %e, "cannot encode an answer");
        AqsError::internal()
    })
}

/// An answer that keeps its place until the client has received it.
fn held(app: &App, status: StatusCode, content_type: &'static str, body: Vec<u8>, pass: Option<Pass>) -> Response {
    let cfg = &app.cfg.results;
    let length = body.len();
    let body = paced::body(body, pass, Duration::from_secs(cfg.read_grace_secs), cfg.min_bytes_per_second);
    let mut res = (status, body).into_response();
    res.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    res.headers_mut().insert(header::CONTENT_LENGTH, length.into());
    res
}

/// Runs a read that can keep the database busy, in a place of `gate`. PostgreSQL does not stop
/// when a client leaves, so the read then goes on too: its place would otherwise be free while
/// the connection is not.
async fn gated<T, F>(app: &App, gate: &Gate, owner: Uuid, read: impl FnOnce(Db) -> F) -> Result<(T, Pass), AqsError>
where
    T: Send + 'static,
    F: Future<Output = StoreResult<T>> + Send + 'static,
{
    let place = gate.enter(owner, WHOLE).await?;
    let read = read(app.db.clone());
    let task = tokio::spawn(async move { Ok((read.await?, place)) }.in_current_span());
    task.await.map_err(|e| {
        tracing::error!(error = %e, "a read failed");
        AqsError::internal()
    })?
}

/// Reads a list. Keep the place until the answer is ready: it stands for the memory of the list.
async fn read_list<T, F>(app: &App, caller: &Caller, read: impl FnOnce(Db) -> F) -> Result<(T, Pass), AqsError>
where
    T: Send + 'static,
    F: Future<Output = StoreResult<T>> + Send + 'static,
{
    let owner = caller.principal.project_id.unwrap_or(caller.principal.org_id);
    gated(app, &app.lists, owner, read).await
}

/// How many entries, `limit` at most and one at least, fit into an answer of about `max_bytes`.
fn fitting<T>(all: &[T], limit: i64, max_bytes: usize, size: impl Fn(&T) -> usize) -> i64 {
    let mut bytes = 0;
    let fit = all.iter().take_while(|v| {
        let before = bytes;
        bytes += size(v);
        before < max_bytes
    });
    limit.min(fit.count() as i64).max(1)
}

/// The entries of a list that fit into one answer. One more was read, to see whether any follow.
fn first_page<T, C>(mut all: Vec<T>, limit: i64, cursor: impl Fn(&T) -> C) -> (Vec<T>, Option<C>) {
    let more = all.len() as i64 > limit;
    all.truncate(limit as usize);
    let next = all.last().filter(|_| more).map(cursor);
    (all, next)
}

fn list_limit(asked: Option<i64>) -> i64 {
    asked.unwrap_or(MAX_LIST).clamp(1, MAX_LIST)
}

/// For lists in the order of their IDs.
#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AfterId {
    /// From `next`. Omit it for the first page.
    after: Option<Uuid>,
    /// At most 1,000, which is also the default.
    limit: Option<i64>,
}

/// For lists in the order of their names.
#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AfterName {
    /// From `next`. Omit it for the first page.
    after: Option<String>,
    /// At most 1,000, which is also the default.
    limit: Option<i64>,
}

impl AfterName {
    fn after(&self) -> Result<&str, AqsError> {
        let after = self.after.as_deref().unwrap_or_default();
        if after.contains('\0') {
            return Err(AqsError::invalid("after must not contain NUL characters"));
        }
        Ok(after)
    }
}

async fn authenticate(State(app): State<App>, mut req: Request, next: Next) -> ApiResult<Response> {
    let token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, t)| t.trim())
        .unwrap_or_default();
    let ids = req.extensions().get::<RequestInfo>().cloned().unwrap_or_default();
    let principal = app.authenticate(token, &ids.addr).await.inspect_err(|e| {
        if e.code == ErrorCode::Unauthenticated {
            counter!("aqs_auth_failures_total").increment(1);
        }
    })?;
    let _ = ids.who.set(principal.clone());
    match principal.project_id {
        Some(project) => {
            let route = req.extensions().get::<MatchedPath>().map_or("", MatchedPath::as_str);
            app.check_rate(project, &principal, route.starts_with("/v1/keys")).await?
        }
        None => app.check_org_rate(principal.org_id, principal.key_id)?,
    }
    if req.uri().path().contains("%00") {
        return Err(AqsError::invalid("the path must not contain NUL characters").into());
    }
    req.extensions_mut().insert(Caller { principal, request_id: ids.id, source_addr: ids.addr });
    if req.method().is_safe() {
        return Ok(next.run(req).await);
    }
    // A client that disconnects drops its handler. Changes must not end half way, with
    // the change saved but its audit entry or its effect in this process missing.
    let handler = tokio::spawn(next.run(req).in_current_span());
    Ok(handler.await.map_err(|e| {
        tracing::error!(error = %e, "a request handler failed");
        AqsError::internal()
    })?)
}

#[derive(Clone, Default)]
struct RequestInfo {
    id: String,
    addr: String,
    /// Filled in once the key is known, for the log.
    who: Arc<OnceLock<Principal>>,
}

/// HTTP allows any word as a method. Used as a label as it is, each one would take memory
/// until the next restart, also from callers without a key.
fn method_label(m: &Method) -> &'static str {
    match *m {
        Method::GET => "GET",
        Method::HEAD => "HEAD",
        Method::POST => "POST",
        Method::PUT => "PUT",
        Method::DELETE => "DELETE",
        Method::OPTIONS => "OPTIONS",
        _ => "OTHER",
    }
}

async fn observe(State(app): State<App>, mut req: Request, next: Next) -> Response {
    let started = Instant::now();
    let method = method_label(req.method());
    let route = req.extensions().get::<MatchedPath>().map_or("unmatched", MatchedPath::as_str).to_owned();
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip().to_string()).unwrap_or_default();
    // The last entry is the one our own proxy added.
    let forwarded = req
        .headers()
        .get_all("x-forwarded-for")
        .iter()
        .next_back()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.rsplit(',').next())
        .map(|v| v.trim().chars().take(64).collect::<String>());
    let addr = forwarded.filter(|_| app.cfg.trust_forwarded_for).unwrap_or(peer);
    let id = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .filter(|v| v.len() <= 64 && v.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)))
        .map_or_else(|| Uuid::new_v4().to_string(), str::to_owned);
    let who = Arc::default();
    req.extensions_mut().insert(RequestInfo { id: id.clone(), addr: addr.clone(), who: Arc::clone(&who) });
    // At the level of errors, so that no log filter takes the request ID out of a message.
    let span = tracing::error_span!("http_request", request_id = %id, %method, %route);
    let mut res = next.run(req).instrument(span).await;
    if let Ok(v) = HeaderValue::from_str(&id) {
        res.headers_mut().insert("x-request-id", v);
    }
    let headers = res.headers_mut();
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
    );
    headers.entry(header::CACHE_CONTROL).or_insert(HeaderValue::from_static("no-store"));
    let status = res.status().as_u16().to_string();
    // Who did it, also when it was refused. The audit log has only changes.
    let who: Option<&Principal> = who.get();
    tracing::info!(
        request_id = %id, method, route, status, ms = started.elapsed().as_millis() as u64, source = addr,
        api_key = who.map(|w| tracing::field::display(w.key_id)),
        project = who.and_then(|w| w.project_id).map(tracing::field::display),
        organization = who.map(|w| tracing::field::display(w.org_id)),
        "request"
    );
    counter!("aqs_http_requests_total", "method" => method, "route" => route.clone(), "status" => status.clone())
        .increment(1);
    if let Some(status) = DENIED.iter().find(|s| **s == status) {
        counter!("aqs_denied_requests_total", "status" => *status).increment(1);
    }
    histogram!("aqs_http_request_seconds", "method" => method, "route" => route)
        .record(started.elapsed().as_secs_f64());
    res
}

struct BearerAuth;
impl Modify for BearerAuth {
    fn modify(&self, api: &mut utoipa::openapi::OpenApi) {
        let scheme = SecurityScheme::Http(Http::new(HttpAuthScheme::Bearer));
        api.components.get_or_insert_default().add_security_scheme("api_key", scheme);
    }
}

#[derive(OpenApi)]
#[openapi(
    info(
        title = "AQS: managed analytical queries",
        description = "Run SQL over your own Parquet and CSV datasets. Every request needs `Authorization: Bearer <API key>`. \
            The project always comes from the key.",
        license(name = "Apache-2.0")
    ),
    modifiers(&BearerAuth),
    security(("api_key" = [])),
    tags(
        (name = "queries", description = "Submit SQL, follow it, read stored results"),
        (name = "datasets", description = "Uploads, immutable versions and grants"),
        (name = "project", description = "Keys, limits, usage and audit of one project (role `admin`)"),
        (name = "organization", description = "Projects of an organization (role `org_admin`)"),
    )
)]
struct Doc;

/// Adds the errors that every operation can answer, so that handlers list only their own.
fn document_common_errors(api: &mut utoipa::openapi::OpenApi) {
    use utoipa::openapi::{Content, Ref, RefOr, ResponseBuilder};
    for (path, item) in &mut api.paths.paths {
        let operations = [&mut item.get, &mut item.put, &mut item.post, &mut item.delete];
        for op in operations.into_iter().flatten() {
            let mut errors = vec![
                ("401", "The API key is missing or not valid"),
                ("403", "The key may not do this"),
                ("429", "Too many requests; see Retry-After"),
                ("500", "Internal error"),
                ("503", "A dependency is down; try again"),
            ];
            if op.parameters.is_some() || op.request_body.is_some() {
                errors.push(("400", "The request is not valid"));
            }
            if path.contains('{') {
                errors.push(("404", "Not found, or not visible to this key"));
            }
            for (status, text) in errors {
                op.responses.responses.entry(status.into()).or_insert_with(|| {
                    let body = Content::new(Some(Ref::from_schema_name("ErrorBody")));
                    RefOr::T(ResponseBuilder::new().description(text).content("application/json", body).build())
                });
            }
        }
    }
}

fn routes_v1() -> (Router<App>, utoipa::openapi::OpenApi) {
    let (router, mut api) = OpenApiRouter::with_openapi(Doc::openapi())
        .routes(routes!(queries::submit, queries::list))
        .routes(routes!(queries::get, queries::delete))
        .routes(routes!(queries::cancel))
        .routes(routes!(queries::results))
        .routes(routes!(datasets::create, datasets::list))
        .routes(routes!(datasets::get, datasets::delete))
        .routes(routes!(datasets::pending_files))
        .routes(routes!(datasets::delete_file))
        .routes(routes!(datasets::commit, datasets::versions))
        .routes(routes!(datasets::version))
        .routes(routes!(datasets::restore))
        .routes(routes!(datasets::grants, datasets::put_grant))
        .routes(routes!(datasets::delete_grant))
        .routes(routes!(admin::create_key, admin::list_keys))
        .routes(routes!(admin::revoke_key))
        .routes(routes!(admin::rotate_key))
        .routes(routes!(admin::project_limits))
        .routes(routes!(admin::quotas))
        .routes(routes!(admin::project_quotas))
        .routes(routes!(admin::usage))
        .routes(routes!(admin::audit_logs))
        .routes(routes!(admin::create_project, admin::list_projects))
        .routes(routes!(admin::get_limits, admin::put_limits))
        .layer(DefaultBodyLimit::max(MAX_JSON_BODY))
        // Uploads are streamed to storage and have their own limit.
        .merge(OpenApiRouter::new().routes(routes!(datasets::upload)).layer(DefaultBodyLimit::disable()))
        .split_for_parts();
    document_common_errors(&mut api);
    (router, api)
}

pub fn openapi() -> utoipa::openapi::OpenApi {
    routes_v1().1
}

pub fn router(app: App) -> Router {
    let (v1, api) = routes_v1();
    let spec = serde_json::to_vec(&api).expect("the specification serializes");
    let spec = move || {
        let spec = spec.clone();
        async move { ([(header::CONTENT_TYPE, "application/json")], spec) }
    };
    v1.route_layer(middleware::from_fn_with_state(app.clone(), authenticate))
        .route("/v1/openapi.json", axum::routing::get(spec))
        .route("/healthz", axum::routing::get(|| async { "ok" }))
        .fallback(|| async { ApiError(AqsError::not_found("route")) })
        .method_not_allowed_fallback(|| async {
            let mut res = ApiError(AqsError::invalid("method not allowed")).into_response();
            *res.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
            res
        })
        .layer(middleware::from_fn_with_state(app.clone(), observe))
        .with_state(app)
}

/// Metrics and probes, on the internal listener only.
pub fn internal_router(app: App, metrics: metrics_exporter_prometheus::PrometheusHandle) -> Router {
    async fn ready(Extension(app): Extension<App>) -> (StatusCode, Json<serde_json::Value>) {
        let (database, storage) = app.cached_dependencies_up();
        let workers = app.pool.worker_count();
        let ok = database && storage && workers > 0;
        let body = serde_json::json!({
            "ready": ok, "database": database, "storage": storage, "workers": workers,
            "engine": app.pool.engine_version(),
        });
        (if ok { StatusCode::OK } else { StatusCode::SERVICE_UNAVAILABLE }, Json(body))
    }
    Router::new()
        .route("/metrics", axum::routing::get(move || std::future::ready(metrics.render())))
        .route("/healthz", axum::routing::get(|| async { "ok" }))
        .route("/readyz", axum::routing::get(ready))
        .layer(Extension(app))
}
