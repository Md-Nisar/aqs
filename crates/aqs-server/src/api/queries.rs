use super::{ApiResult, Body, Caller, ErrorBody, Params, Path, audited};
use crate::{
    app::{App, Pass, WHOLE, part_of},
    json, paced,
    results::{Page, arrow_stream, batch_bytes},
    scheduler::SavedRequest,
};
use aqs_core::{AqsError, ColumnInfo, ErrorCode, QueryState, id::new_id};
use aqs_protocol::Param;
use aqs_store::{
    queries::{Cancel, Idempotency, NewQuery, QueryRow, ResultRow, Submitted, UsedVersion},
    records::Usage,
};
use arrow::array::RecordBatch;
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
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
    params: Vec<Box<RawValue>>,
    /// Time limit, counted from submission and including time in the queue.
    #[schema(minimum = 1)]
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

/// Takes the raw text, because the parser turns large integers into rounded floats.
fn param(raw: &RawValue) -> Result<Param, AqsError> {
    use serde_json::Value::*;
    let v = serde_json::from_str(raw.get()).map_err(|e| AqsError::invalid(format!("params: {e}")))?;
    Ok(match v {
        Null => Param::Null,
        Bool(b) => Param::Bool(b),
        String(s) => Param::Text(s),
        Number(n) => match (n.as_i64(), n.as_f64()) {
            (Some(i), _) => Param::Int(i),
            (None, Some(f)) if raw.get().contains(['.', 'e', 'E']) => Param::Float(f),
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

/// Loads a page and takes the place for it. The place belongs to the page's memory: keep it
/// until the client has received the answer.
async fn load_page(
    app: &App,
    q: &QueryRow,
    r: &ResultRow,
    cursor: Option<&str>,
    limit: u64,
    size: fn(&[RecordBatch]) -> usize,
) -> Result<(Page, Pass), AqsError> {
    if !r.inline {
        let pass = app.reads.enter(q.project_id, WHOLE).await?;
        return Ok((app.results.page(q.id, r, None, cursor, limit).await?, pass));
    }
    // Inline results are small, but not always as an answer, and that shows only after loading
    // them. So the first place is for the stored and the decoded data of any of them.
    let cfg = &app.cfg.results;
    let mut pass =
        app.small_reads.enter(q.project_id, part_of(cfg.inline_bytes.saturating_mul(2), cfg.segment_bytes)).await?;
    let page = load_inline(app, q, r, cursor, limit).await?;
    let parts = part_of(size(&page.batches), cfg.segment_bytes);
    if pass.shrink(parts) {
        return Ok((page, pass));
    }
    // Nobody waits for a place with data in memory, or with a place that others wait for.
    drop((page, pass));
    let pass = app.small_reads.enter(q.project_id, parts).await?;
    Ok((load_inline(app, q, r, cursor, limit).await?, pass))
}

async fn load_inline(
    app: &App,
    q: &QueryRow,
    r: &ResultRow,
    cursor: Option<&str>,
    limit: u64,
) -> Result<Page, AqsError> {
    let data = app.db.inline_result(q.project_id, q.id).await?;
    app.results.page(q.id, r, data, cursor, limit).await
}

async fn json_page(
    app: &App,
    row: &QueryRow,
    r: &ResultRow,
    cursor: Option<&str>,
    limit: u64,
) -> Result<(PageView, Pass), AqsError> {
    let q = row.id;
    let (page, pass) = load_page(app, row, r, cursor, limit, json::size).await?;
    let max_bytes = app.cfg.results.page_bytes;
    let batches = page.batches;
    let (rows, count) = tokio::task::spawn_blocking(move || json::rows(&batches, max_bytes))
        .await
        .map_err(|_| AqsError::internal())??;
    let next_cursor = if count < page.rows { Some(app.results.cursor_after(q, cursor, count)?) } else { page.next };
    let rows = String::from_utf8(rows).ok().and_then(|s| RawValue::from_string(s).ok()).ok_or_else(|| {
        tracing::error!(query = %q, "encoder produced invalid JSON");
        AqsError::internal()
    })?;
    Ok((PageView { columns: r.schema.0.clone(), rows, row_count: count, next_cursor }, pass))
}

/// Submit a query
///
/// Returns at once with `202`, or with `200` and the first page of the result when the
/// query finishes within `wait_ms`. A failed query is also a `200`: look at `state`.
#[utoipa::path(post, path = "/v1/queries", tag = "queries", request_body = SubmitQuery,
    params(("Idempotency-Key" = Option<String>, Header, description = "Up to 128 characters. Repeating a request with the same key returns the first query.")),
    responses((status = 202, body = QueryView), (status = 200, body = QueryView),
        (status = 403, description = "`QUOTA_EXCEEDED`: no compute time is left this month", body = ErrorBody),
        (status = 422, description = "The idempotency key was used with a different request", body = ErrorBody),
        (status = 429, description = "Queue full or too many requests; see Retry-After", body = ErrorBody),
        (status = 503, description = "A dependency is down. The query may have been saved: repeat the request with the same Idempotency-Key", body = ErrorBody)))]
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
    let params = req.params.iter().map(|p| param(p)).collect::<Result<Vec<_>, _>>()?;
    let idem_key = match headers.get("idempotency-key") {
        None => None,
        Some(v) => Some(
            v.to_str()
                .ok()
                .filter(|k| !k.is_empty() && k.len() <= 128 && k.bytes().all(|b| b.is_ascii_graphic()))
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

    let submit = {
        let (app, caller) = (app.clone(), caller.clone());
        let idem = idem.map(|i| (i.key.to_owned(), i.request_hash.to_vec(), i.ttl));
        async move {
            let idem = || idem.as_ref().map(|(k, h, ttl)| Idempotency { key: k, request_hash: h, ttl: *ttl });
            // A repeated request needs no place in the queue.
            if let Some(i) = idem()
                && let Some(old) = app.db.find_replay(project, i).await?
            {
                return Ok::<_, AqsError>(old);
            }
            app.check_compute(project).await?;
            let reservation = app.admit(project, &limits)?;
            let detail = serde_json::json!({ "timeout_ms": timeout_ms });
            match app.db.submit_query(&q, idem()).await? {
                Submitted::New => {
                    reservation.enqueue(id, crate::scheduler::instant_of(deadline), crate::app::Job::Query(id));
                    audited(&app, &caller, "query.submit", id.to_string(), detail, async { Ok(()) }).await?;
                    Ok(id)
                }
                Submitted::Replay(old) => Ok(old),
            }
        }
    };
    let id = submit.await?;

    if req.wait_ms > 0 {
        let wait = Duration::from_millis(req.wait_ms.min(MAX_WAIT_MS));
        let _ = tokio::time::timeout(wait, finished(&app, project, id)).await;
    }
    respond(&app, &caller, id, req.wait_ms > 0).await
}

async fn finished(app: &App, project: Uuid, id: Uuid) {
    loop {
        if let Some(live) = app.live(id) {
            return live.finished.cancelled().await;
        }
        // Either it has ended, or this is a repeated request and the first one has saved
        // the query but not queued it yet.
        match app.db.query(project, id).await.map(|q| q.state()) {
            Ok(Ok(s)) if !s.is_final() => tokio::time::sleep(Duration::from_millis(50)).await,
            _ => return,
        }
    }
}

async fn respond(app: &App, caller: &Caller, id: Uuid, with_page: bool) -> ApiResult<Response> {
    let q = load(app, caller, id).await?;
    let result = app.db.result(q.project_id, id).await?;
    let mut v = view(app, caller, &q, result.as_ref(), !with_page)?;
    let mut place = None;
    if with_page && let Some(r) = &result {
        match json_page(app, &q, r, None, DEFAULT_PAGE).await {
            Ok((p, pass)) => {
                place = Some(pass);
                record_read(app, &q, p.rows.get().len()).await;
                v.page = Some(p);
            }
            // The query itself is fine, and the client needs its ID: it can read the result
            // with another request, or as Arrow.
            Err(e) => tracing::debug!(query = %id, error = %e, "no first page"),
        }
    }
    let status = if v.state.is_final() { StatusCode::OK } else { StatusCode::ACCEPTED };
    held_json(app, status, &v, place)
}

fn held_json(app: &App, status: StatusCode, v: &impl Serialize, pass: Option<Pass>) -> ApiResult<Response> {
    let body = serde_json::to_vec(v).map_err(|e| {
        tracing::error!(error = %e, "cannot encode an answer");
        AqsError::internal()
    })?;
    let mut res = held(app, "application/json", body, pass);
    *res.status_mut() = status;
    Ok(res)
}

/// An answer that keeps its place until the client has received it.
fn held(app: &App, content_type: &'static str, body: Vec<u8>, pass: Option<Pass>) -> Response {
    let cfg = &app.cfg.results;
    let length = body.len();
    let body = paced::body(body, pass, Duration::from_secs(cfg.read_grace_secs), cfg.min_bytes_per_second);
    let mut res = body.into_response();
    res.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    res.headers_mut().insert(header::CONTENT_LENGTH, length.into());
    res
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
#[utoipa::path(get, path = "/v1/queries", tag = "queries", params(ListParams),
    responses((status = 200, body = QueryList), (status = 404, description = "`before` is not the ID of a query", body = ErrorBody)))]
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
            if crate::app::lock_unpoisoned(&app.queue).remove(q.project_id, id).is_some() {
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
        (status = 400, description = "`RESULT_TOO_LARGE`: the next row is too large for JSON, request Arrow", body = ErrorBody),
        (status = 409, description = "The query has not succeeded", body = ErrorBody),
        (status = 410, description = "The result has expired", body = ErrorBody),
        (status = 429, description = "Too many downloads at the same time", body = ErrorBody)))]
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
        let size = |b: &[RecordBatch]| b.iter().map(batch_bytes).sum();
        let (page, pass) = load_page(&app, &q, &r, p.cursor.as_deref(), limit, size).await?;
        let next_cursor = page.next.clone();
        let body =
            tokio::task::spawn_blocking(move || arrow_stream(&page)).await.map_err(|_| AqsError::internal())??;
        record_read(&app, &q, body.len()).await;
        let mut res = held(&app, ARROW, body, Some(pass));
        if let Some(c) = next_cursor.and_then(|c| c.parse().ok()) {
            res.headers_mut().insert("aqs-next-cursor", c);
        }
        return Ok(res);
    }
    let (page, pass) = json_page(&app, &q, &r, p.cursor.as_deref(), limit).await?;
    record_read(&app, &q, page.rows.get().len()).await;
    held_json(&app, StatusCode::OK, &page, Some(pass))
}
