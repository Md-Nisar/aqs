use super::{ApiResult, Body, Caller, ErrorBody, Params, Path, audited};
use crate::{
    app::App,
    json,
    results::arrow_stream,
    scheduler::{SavedRequest, enqueue_query},
};
use aqs_core::{AqsError, ColumnInfo, ErrorCode, QueryState, id::new_id};
use aqs_protocol::Param;
use aqs_store::{
    queries::{Cancel, Idempotency, NewQuery, QueryRow, ResultRow, Submitted, UsedVersion},
    records::Usage,
};
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use std::time::Duration;
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

const ARROW: &str = "application/vnd.apache.arrow.stream";
const DEFAULT_PAGE: u64 = 1000;
const MAX_PAGE: u64 = 100_000;
const MAX_WAIT_MS: u64 = 30_000;

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SubmitQuery {
    /// One `SELECT` statement. Refer to datasets by name.
    #[schema(example = "SELECT region, sum(amount) FROM sales WHERE year = ? GROUP BY region")]
    sql: String,
    /// Values for `?` or `$1` placeholders: null, booleans, numbers or strings. Cast
    /// strings for other types, for example `?::DATE`.
    #[serde(default)]
    #[schema(value_type = Vec<serde_json::Value>, example = json!([2026]))]
    params: Vec<serde_json::Value>,
    /// Time limit, counted from submission and including time in the queue.
    timeout_ms: Option<i64>,
    /// Wait up to this long (at most 30,000) for the query to finish.
    #[serde(default)]
    wait_ms: u64,
}

#[derive(Serialize, ToSchema)]
pub struct QueryView {
    id: Uuid,
    state: QueryState,
    attempt: i32,
    #[serde(with = "time::serde::rfc3339")]
    created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    started_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    finished_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    deadline: OffsetDateTime,
    cancel_requested: bool,
    /// Dataset versions the query read.
    datasets: Vec<UsedVersion>,
    /// Only for the submitting key and admins, until the text is purged.
    #[serde(skip_serializing_if = "Option::is_none")]
    sql: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<QueryError>,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<ResultView>,
    /// First page, when the query finished while the request waited.
    #[serde(skip_serializing_if = "Option::is_none")]
    page: Option<PageView>,
}

#[derive(Serialize, ToSchema)]
pub struct QueryError {
    code: String,
    message: String,
    retryable: bool,
}

#[derive(Serialize, ToSchema)]
pub struct ResultView {
    row_count: i64,
    /// Stored size, compressed.
    byte_count: i64,
    columns: Vec<ColumnInfo>,
    #[serde(with = "time::serde::rfc3339")]
    expires_at: OffsetDateTime,
    expired: bool,
}

#[derive(Serialize, ToSchema)]
pub struct PageView {
    columns: Vec<ColumnInfo>,
    /// One array per row. BIGINT, UBIGINT, HUGEINT and DECIMAL values are strings.
    #[schema(value_type = Vec<Vec<serde_json::Value>>)]
    rows: Box<RawValue>,
    row_count: u64,
    /// Pass it as `cursor` to get the next page. `null` on the last page.
    next_cursor: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct QueryList {
    queries: Vec<QueryView>,
    /// Pass it as `before` for older queries.
    next: Option<Uuid>,
}

#[derive(Serialize, ToSchema)]
pub struct CancelView {
    id: Uuid,
    state: QueryState,
    /// `cancelled`, `stopping` or `too_late`.
    outcome: &'static str,
}

fn param(v: &serde_json::Value) -> Result<Param, AqsError> {
    use serde_json::Value::*;
    Ok(match v {
        Null => Param::Null,
        Bool(b) => Param::Bool(*b),
        String(s) => Param::Text(s.clone()),
        Number(n) => match (n.as_i64(), n.as_f64()) {
            (Some(i), _) => Param::Int(i),
            (None, Some(f)) if !n.is_u64() => Param::Float(f),
            _ => {
                return Err(AqsError::invalid(format!(
                    "parameter {n} does not fit in 64 bits; send it as a string and cast it"
                )));
            }
        },
        Array(_) | Object(_) => return Err(AqsError::invalid("parameters are null, booleans, numbers or strings")),
    })
}

fn view(
    app: &App,
    caller: &Caller,
    q: &QueryRow,
    r: Option<&ResultRow>,
    with_sql: bool,
) -> Result<QueryView, AqsError> {
    let sql = q
        .sql_encrypted
        .as_deref()
        .filter(|_| with_sql && (caller.is_admin() || caller.principal.key_id == q.api_key_id))
        .and_then(|d| app.secrets.decrypt(q.id, d))
        .and_then(|d| serde_json::from_slice::<SavedRequest>(&d).ok())
        .map(|s| s.sql);
    Ok(QueryView {
        id: q.id,
        state: q.state()?,
        attempt: q.attempt,
        created_at: q.created_at,
        started_at: q.started_at,
        finished_at: q.finished_at,
        deadline: q.deadline,
        cancel_requested: q.cancel_requested_at.is_some(),
        datasets: q.dataset_versions.0.clone(),
        sql,
        error: q.error_code.as_ref().map(|code| QueryError {
            code: code.clone(),
            message: q.error_message.clone().unwrap_or_default(),
            retryable: q.retryable,
        }),
        result: r.map(|r| ResultView {
            row_count: r.row_count,
            byte_count: r.byte_count,
            columns: r.schema.0.clone(),
            expires_at: r.expires_at,
            expired: r.purged_at.is_some() || r.expires_at <= OffsetDateTime::now_utc(),
        }),
        page: None,
    })
}

/// Queries belong to the key that submitted them; admins see all of the project.
async fn load(app: &App, caller: &Caller, id: Uuid) -> Result<QueryRow, AqsError> {
    let q = app.db.query(caller.project()?, id).await?;
    if caller.is_admin() || q.api_key_id == caller.principal.key_id { Ok(q) } else { Err(AqsError::not_found("query")) }
}

async fn json_page(app: &App, q: Uuid, r: &ResultRow, cursor: Option<&str>, limit: u64) -> Result<PageView, AqsError> {
    let page = app.results.page(q, r, cursor, limit).await?;
    let (rows, count) = json::rows(&page.batches, app.cfg.results.page_bytes)?;
    let next_cursor = if count < page.rows { Some(app.results.cursor_after(q, cursor, count)?) } else { page.next };
    let rows = String::from_utf8(rows).ok().and_then(|s| RawValue::from_string(s).ok()).ok_or_else(|| {
        tracing::error!(query = %q, "encoder produced invalid JSON");
        AqsError::internal()
    })?;
    Ok(PageView { columns: r.schema.0.clone(), rows, row_count: count, next_cursor })
}

/// Submit a query
///
/// Returns at once with `202`, or with `200` and the first page of the result when the
/// query finishes within `wait_ms`. A failed query is also a `200`: look at `state`.
#[utoipa::path(post, path = "/v1/queries", tag = "queries", request_body = SubmitQuery,
    params(("Idempotency-Key" = Option<String>, Header, description = "Up to 128 characters. Repeating a request with the same key returns the first query.")),
    responses((status = 202, body = QueryView), (status = 200, body = QueryView),
        (status = 422, description = "The idempotency key was used with a different request", body = ErrorBody),
        (status = 429, description = "Queue full or too many requests; see Retry-After", body = ErrorBody),
        (status = 503, description = "A dependency is down; nothing was saved", body = ErrorBody)))]
pub async fn submit(
    State(app): State<App>,
    caller: Caller,
    headers: HeaderMap,
    Body(req): Body<SubmitQuery>,
) -> ApiResult<Response> {
    let project = caller.project()?;
    let limits = app.limits(project).await?;
    let timeout_ms = req.timeout_ms.unwrap_or(limits.default_timeout_ms);
    if timeout_ms < 1 || timeout_ms > limits.max_timeout_ms {
        return Err(AqsError::invalid(format!("timeout_ms must be between 1 and {}", limits.max_timeout_ms)).into());
    }
    if req.sql.trim().is_empty() || req.params.len() > 1000 {
        return Err(AqsError::invalid("sql must not be empty and params may have at most 1000 values").into());
    }
    let params = req.params.iter().map(param).collect::<Result<Vec<_>, _>>()?;
    let idem_key = match headers.get("idempotency-key") {
        None => None,
        Some(v) => Some(
            v.to_str()
                .ok()
                .filter(|k| !k.is_empty() && k.len() <= 128)
                .ok_or_else(|| AqsError::invalid("Idempotency-Key must be 1 to 128 visible ASCII characters"))?,
        ),
    };

    let id = new_id();
    let deadline = OffsetDateTime::now_utc() + Duration::from_millis(timeout_ms as u64);
    let saved = serde_json::to_vec(&SavedRequest { sql: req.sql, params }).map_err(|_| AqsError::internal())?;
    let hash = Sha256::new()
        .chain_update(caller.principal.key_id.as_bytes())
        .chain_update(req.timeout_ms.unwrap_or(0).to_le_bytes())
        .chain_update(&saved)
        .finalize();
    let q = NewQuery {
        id,
        project_id: project,
        api_key_id: caller.principal.key_id,
        sql_encrypted: app.secrets.encrypt(id, &saved),
        sql_fingerprint: app.secrets.fingerprint(&saved),
        timeout_ms,
        max_result_bytes: limits.max_result_bytes,
        deadline,
    };
    let idem = idem_key.map(|key| Idempotency {
        key,
        request_hash: &hash,
        ttl: time::Duration::seconds(app.cfg.retention.idempotency_secs as i64),
    });

    // Completes even if the client disconnects: a saved query must reach the queue.
    let submit = {
        let (app, caller) = (app.clone(), caller.clone());
        let idem = idem.map(|i| (i.key.to_owned(), i.request_hash.to_vec(), i.ttl));
        async move {
            app.admit(project, &limits)?;
            let idem = idem.as_ref().map(|(k, h, ttl)| Idempotency { key: k, request_hash: h, ttl: *ttl });
            let detail = serde_json::json!({ "timeout_ms": timeout_ms });
            let save = async { Ok::<_, AqsError>(app.db.submit_query(&q, idem).await?) };
            match save.await {
                Ok(Submitted::New) => {
                    enqueue_query(&app, project, id, deadline);
                    audited(&app, &caller, "query.submit", id.to_string(), detail, async { Ok(()) }).await?;
                    Ok(id)
                }
                other => {
                    app.queue.lock().unwrap().unreserve(project);
                    match other {
                        Ok(Submitted::Replay(old)) => Ok(old),
                        Err(e) => Err(e),
                        Ok(Submitted::New) => unreachable!("handled above"),
                    }
                }
            }
        }
    };
    let id = tokio::spawn(submit).await.map_err(|_| AqsError::internal())??;

    if req.wait_ms > 0
        && let Some(live) = app.live(id)
    {
        let wait = Duration::from_millis(req.wait_ms.min(MAX_WAIT_MS));
        let _ = tokio::time::timeout(wait, live.finished.cancelled()).await;
    }
    respond(&app, &caller, id, req.wait_ms > 0).await
}

async fn respond(app: &App, caller: &Caller, id: Uuid, with_page: bool) -> ApiResult<Response> {
    let q = load(app, caller, id).await?;
    let result = app.db.result(q.project_id, id).await?;
    let mut v = view(app, caller, &q, result.as_ref(), !with_page)?;
    if with_page && let Some(r) = &result {
        match json_page(app, id, r, None, DEFAULT_PAGE).await {
            Ok(p) => {
                record_read(app, &q, p.rows.get().len()).await;
                v.page = Some(p);
            }
            // Not an error of this request: the result can be read as Arrow, or is gone.
            Err(e) if matches!(e.code, ErrorCode::InvalidRequest | ErrorCode::ResultExpired) => {}
            Err(e) => return Err(e.into()),
        }
    }
    let status = if v.state.is_final() { StatusCode::OK } else { StatusCode::ACCEPTED };
    Ok((status, Json(v)).into_response())
}

async fn record_read(app: &App, q: &QueryRow, bytes: usize) {
    app.usage(Usage {
        project: q.project_id,
        kind: "result_read",
        subject: q.id,
        compute_ms: 0,
        bytes_scanned: 0,
        bytes_returned: bytes as i64,
    })
    .await;
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ListParams {
    state: Option<QueryState>,
    /// Only queries older than this one.
    before: Option<Uuid>,
    /// At most 200; 50 by default.
    limit: Option<i64>,
}

/// List queries, newest first
#[utoipa::path(get, path = "/v1/queries", tag = "queries", params(ListParams), responses((status = 200, body = QueryList)))]
pub async fn list(State(app): State<App>, caller: Caller, Params(p): Params<ListParams>) -> ApiResult<Json<QueryList>> {
    let limit = p.limit.unwrap_or(50).clamp(1, 200);
    let key = (!caller.is_admin()).then_some(caller.principal.key_id);
    let rows = app.db.list_queries(caller.project()?, key, p.state, p.before, limit).await?;
    let next = (rows.len() as i64 == limit).then(|| rows.last().map(|q| q.id)).flatten();
    let queries = rows.iter().map(|q| view(&app, &caller, q, None, false)).collect::<Result<_, _>>()?;
    Ok(Json(QueryList { queries, next }))
}

/// Get a query
#[utoipa::path(get, path = "/v1/queries/{id}", tag = "queries", params(("id" = Uuid, Path)),
    responses((status = 200, body = QueryView), (status = 404, body = ErrorBody)))]
pub async fn get(State(app): State<App>, caller: Caller, Path(id): Path<Uuid>) -> ApiResult<Json<QueryView>> {
    let q = load(&app, &caller, id).await?;
    let result = app.db.result(q.project_id, id).await?;
    Ok(Json(view(&app, &caller, &q, result.as_ref(), true)?))
}

/// Cancel a query
///
/// A queued query is cancelled at once. A running one is stopped: `202` with outcome
/// `stopping`. A query that is already saving its result finishes: outcome `too_late`.
#[utoipa::path(post, path = "/v1/queries/{id}/cancel", tag = "queries", params(("id" = Uuid, Path)),
    responses((status = 200, body = CancelView), (status = 202, body = CancelView), (status = 404, body = ErrorBody)))]
pub async fn cancel(State(app): State<App>, caller: Caller, Path(id): Path<Uuid>) -> ApiResult<Response> {
    let q = load(&app, &caller, id).await?;
    let outcome = audited(&app, &caller, "query.cancel", id.to_string(), serde_json::json!({}), async {
        Ok(app.db.request_cancel(q.project_id, id).await?)
    })
    .await?;
    let (status, state, outcome) = match outcome {
        Cancel::Done => {
            let live = app.live(id);
            if let Some(l) = &live {
                l.cancel.cancel();
            }
            if app.queue.lock().unwrap().remove(q.project_id, id).is_some() {
                app.ended(id);
            }
            app.queue_gauge();
            metrics::counter!("aqs_queries_total", "state" => "CANCELLED", "code" => "QUERY_CANCELLED").increment(1);
            (StatusCode::OK, QueryState::Cancelled, "cancelled")
        }
        Cancel::Stopping => {
            if let Some(l) = app.live(id) {
                l.cancel.cancel();
            }
            (StatusCode::ACCEPTED, QueryState::Running, "stopping")
        }
        Cancel::TooLate(state) => (StatusCode::OK, state, "too_late"),
    };
    Ok((status, Json(CancelView { id, state, outcome })).into_response())
}

/// Delete a finished query and its result
#[utoipa::path(delete, path = "/v1/queries/{id}", tag = "queries", params(("id" = Uuid, Path)),
    responses((status = 204), (status = 409, description = "The query is still running", body = ErrorBody)))]
pub async fn delete(State(app): State<App>, caller: Caller, Path(id): Path<Uuid>) -> ApiResult<StatusCode> {
    let q = load(&app, &caller, id).await?;
    audited(&app, &caller, "query.delete", id.to_string(), serde_json::json!({}), async {
        let prefix = format!("{}/q/{id}/", app.db.project_prefix(q.project_id).await?);
        Ok(app.db.delete_query(q.project_id, id, &prefix).await?)
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ResultParams {
    /// From `next_cursor` or the `AQS-Next-Cursor` header. Omit it for the first page.
    cursor: Option<String>,
    /// Most rows to return; 1,000 by default for JSON and 100,000 for Arrow. Pages can be shorter.
    limit: Option<u64>,
}

/// Read a page of the result
///
/// JSON by default. Send `Accept: application/vnd.apache.arrow.stream` for Arrow, where
/// the next cursor is in the `AQS-Next-Cursor` response header.
#[utoipa::path(get, path = "/v1/queries/{id}/results", tag = "queries", params(("id" = Uuid, Path), ResultParams),
    responses((status = 200, content((PageView = "application/json"), (Vec<u8> = "application/vnd.apache.arrow.stream"))),
        (status = 409, description = "The query has not succeeded", body = ErrorBody),
        (status = 410, description = "The result has expired", body = ErrorBody)))]
pub async fn results(
    State(app): State<App>,
    caller: Caller,
    Path(id): Path<Uuid>,
    Params(p): Params<ResultParams>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let q = load(&app, &caller, id).await?;
    let Some(r) = app.db.result(q.project_id, id).await? else {
        let state = q.state()?;
        return Err(if state.is_final() {
            let code = q.error_code.as_deref().and_then(ErrorCode::parse).unwrap_or(ErrorCode::Internal);
            AqsError::new(
                ErrorCode::Conflict,
                format!("the query has no result: it ended as {} ({})", state.as_str(), code.as_str()),
            )
        } else {
            AqsError::new(ErrorCode::ResultNotReady, format!("the query is {}", state.as_str())).retry_after(1)
        }
        .into());
    };
    let arrow = headers.get_all(header::ACCEPT).iter().any(|v| v.to_str().is_ok_and(|v| v.contains(ARROW)));
    let limit = p.limit.unwrap_or(if arrow { MAX_PAGE } else { DEFAULT_PAGE }).clamp(1, MAX_PAGE);
    if arrow {
        let page = app.results.page(id, &r, p.cursor.as_deref(), limit).await?;
        let body = arrow_stream(&page)?;
        record_read(&app, &q, body.len()).await;
        let mut res = ([(header::CONTENT_TYPE, ARROW)], body).into_response();
        if let Some(c) = page.next.and_then(|c| c.parse().ok()) {
            res.headers_mut().insert("aqs-next-cursor", c);
        }
        return Ok(res);
    }
    let page = json_page(&app, id, &r, p.cursor.as_deref(), limit).await?;
    record_read(&app, &q, page.rows.get().len()).await;
    Ok(Json(page).into_response())
}
