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
    /// Data, replaced versions, uploads and results together. No limit when missing or `null`.
    #[serde(default)]
    pub max_stored_bytes: Option<i64>,
    /// Time of queries and commits in a calendar month in UTC. No limit when missing or `null`.
    #[serde(default)]
    pub max_compute_ms_per_month: Option<i64>,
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
            max_stored_bytes: None,
            max_compute_ms_per_month: None,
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
            && self.request_burst >= 1
            && self.max_stored_bytes.is_none_or(|v| v >= 0)
            && self.max_compute_ms_per_month.is_none_or(|v| v >= 0);
        if ok {
            Ok(())
        } else {
            Err(AqsError::invalid(
                "limits out of range: max_running 1-1000, max_queued 0-100000, weight 1-1000, timeouts 100 ms to 1 hour with default <= max, max_result_bytes >= 1024, request rates >= 1, max_stored_bytes and max_compute_ms_per_month >= 0 or null",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_limit_has_its_own_range() {
        type Set = fn(&mut ProjectLimits, i64);
        // Lowest and highest accepted value, with the other limits at their defaults.
        let ranges: [(&str, Set, i64, Option<i64>); 10] = [
            ("max_running", |l, v| l.max_running = v as i32, 1, Some(1000)),
            ("max_queued", |l, v| l.max_queued = v as i32, 0, Some(100_000)),
            ("weight", |l, v| l.weight = v as i32, 1, Some(1000)),
            ("default_timeout_ms", |l, v| l.default_timeout_ms = v, 100, Some(600_000)),
            ("max_timeout_ms", |l, v| l.max_timeout_ms = v, 60_000, Some(3_600_000)),
            ("max_result_bytes", |l, v| l.max_result_bytes = v, 1024, None),
            ("requests_per_second", |l, v| l.requests_per_second = v as i32, 1, None),
            ("request_burst", |l, v| l.request_burst = v as i32, 1, None),
            ("max_stored_bytes", |l, v| l.max_stored_bytes = Some(v), 0, None),
            ("max_compute_ms_per_month", |l, v| l.max_compute_ms_per_month = Some(v), 0, None),
        ];
        assert!(ProjectLimits::default().validate().is_ok());
        for (name, set, low, high) in ranges {
            let accepts = |v: i64| {
                let mut l = ProjectLimits::default();
                set(&mut l, v);
                l.validate().is_ok()
            };
            assert!(accepts(low) && !accepts(low - 1), "{name}: lowest");
            if let Some(high) = high {
                assert!(accepts(high) && !accepts(high + 1), "{name}: highest");
            }
        }
    }
}
