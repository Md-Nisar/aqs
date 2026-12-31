use serde::{Deserialize, Serialize};

pub type Result<T, E = AqsError> = std::result::Result<T, E>;

macro_rules! codes {
    ($($variant:ident = $name:literal, $status:literal, $retryable:literal;)*) => {
        /// Stable, documented error codes. The string form is part of the API.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub enum ErrorCode { $(#[serde(rename = $name)] $variant),* }

        impl ErrorCode {
            pub const ALL: &[ErrorCode] = &[$(ErrorCode::$variant),*];
            pub fn as_str(self) -> &'static str { match self { $(Self::$variant => $name),* } }
            /// HTTP status when the error is the direct answer to a request.
            pub fn http_status(self) -> u16 { match self { $(Self::$variant => $status),* } }
            /// Whether the same request can reasonably be sent again.
            pub fn retryable(self) -> bool { match self { $(Self::$variant => $retryable),* } }
            pub fn parse(s: &str) -> Option<Self> { Self::ALL.iter().copied().find(|c| c.as_str() == s) }
        }
    };
}

codes! {
    InvalidRequest = "INVALID_REQUEST", 400, false;
    Unauthenticated = "UNAUTHENTICATED", 401, false;
    PermissionDenied = "PERMISSION_DENIED", 403, false;
    NotFound = "NOT_FOUND", 404, false;
    Conflict = "CONFLICT", 409, false;
    IdempotencyMismatch = "IDEMPOTENCY_KEY_REUSED", 422, false;
    ResultExpired = "RESULT_EXPIRED", 410, false;
    ResultNotReady = "RESULT_NOT_READY", 409, true;
    PayloadTooLarge = "PAYLOAD_TOO_LARGE", 413, false;
    RateLimited = "RATE_LIMITED", 429, true;
    QuotaExceeded = "QUOTA_EXCEEDED", 403, false;
    QueueFull = "QUEUE_FULL", 429, true;
    Unavailable = "SERVICE_UNAVAILABLE", 503, true;
    Internal = "INTERNAL", 500, false;
    SqlError = "SQL_ERROR", 400, false;
    SqlNotAllowed = "SQL_NOT_ALLOWED", 400, false;
    QueryTimedOut = "QUERY_TIMED_OUT", 408, false;
    QueryCancelled = "QUERY_CANCELLED", 409, false;
    QueryOutOfMemory = "QUERY_OUT_OF_MEMORY", 400, false;
    ResultTooLarge = "RESULT_TOO_LARGE", 400, false;
    WorkerLost = "WORKER_LOST", 500, true;
    ServerRestarted = "SERVER_RESTARTED", 503, true;
    StorageUnavailable = "STORAGE_UNAVAILABLE", 503, true;
    InvalidData = "INVALID_DATA", 400, false;
}

#[derive(Debug, Clone, thiserror::Error, Serialize, Deserialize)]
#[error("{}: {message}", code.as_str())]
pub struct AqsError {
    pub code: ErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_secs: Option<u64>,
}

impl AqsError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self { code, message: message.into(), retry_after_secs: None }
    }
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidRequest, message)
    }
    pub fn not_found(what: &str) -> Self {
        Self::new(ErrorCode::NotFound, format!("{what} not found"))
    }
    pub fn denied(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::PermissionDenied, message)
    }
    /// The detail belongs in the log, not in the response.
    pub fn internal() -> Self {
        Self::new(ErrorCode::Internal, "internal error")
    }
    pub fn retry_after(mut self, secs: u64) -> Self {
        self.retry_after_secs = Some(secs);
        self
    }
}
