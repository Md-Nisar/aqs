use crate::{AqsError, Result};
use serde::{Deserialize, Serialize};

/// Per-project limits, in the shape of a Trino resource group: a running limit, a
/// queue limit and a weight, plus per-query ceilings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ProjectLimits {
    pub max_running: i32,
    pub max_queued: i32,
    pub weight: i32,
    pub default_timeout_ms: i64,
    pub max_timeout_ms: i64,
    pub max_result_bytes: i64,
    pub requests_per_second: i32,
    pub request_burst: i32,
}

impl Default for ProjectLimits {
    fn default() -> Self {
        Self {
            max_running: 2,
            max_queued: 50,
            weight: 1,
            default_timeout_ms: 60_000,
            max_timeout_ms: 600_000,
            max_result_bytes: 1 << 30,
            requests_per_second: 50,
            request_burst: 100,
        }
    }
}

impl ProjectLimits {
    pub fn validate(&self) -> Result<()> {
        let ok = (1..=1000).contains(&self.max_running)
            && (0..=100_000).contains(&self.max_queued)
            && (1..=1000).contains(&self.weight)
            && self.default_timeout_ms >= 100
            && self.default_timeout_ms <= self.max_timeout_ms
            && self.max_timeout_ms <= 3_600_000
            && self.max_result_bytes >= 1024
            && self.requests_per_second >= 1
            && self.request_burst >= 1;
        if ok {
            Ok(())
        } else {
            Err(AqsError::invalid(
                "limits out of range: max_running 1-1000, max_queued 0-100000, weight 1-1000, timeouts 100 ms to 1 hour with default <= max, max_result_bytes >= 1024, request rates >= 1",
            ))
        }
    }
}
