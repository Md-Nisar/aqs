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

/// The most that an organization may set. It belongs to whoever runs the installation.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MaxLimits {
    pub max_running: i32,
    pub max_queued: i32,
    pub weight: i32,
    pub max_result_bytes: i64,
    pub requests_per_second: i32,
    pub request_burst: i32,
    /// When set, no project is without this quota.
    pub max_stored_bytes: Option<i64>,
    /// When set, no project is without this quota.
    pub max_compute_ms_per_month: Option<i64>,
}

impl Default for MaxLimits {
    fn default() -> Self {
        Self {
            max_running: 1000,
            max_queued: 100_000,
            weight: 1000,
            max_result_bytes: 100 << 30,
            requests_per_second: 1000,
            request_burst: 5000,
            max_stored_bytes: None,
            max_compute_ms_per_month: None,
        }
    }
}

impl ProjectLimits {
    pub fn validate(&self, max: &MaxLimits) -> Result<()> {
        let quota = |v: Option<i64>, max: Option<i64>| match (v, max) {
            (None, max) => max.is_none(),
            (Some(v), max) => v >= 0 && v <= max.unwrap_or(i64::MAX),
        };
        let ok = (1..=max.max_running).contains(&self.max_running)
            && (0..=max.max_queued).contains(&self.max_queued)
            && (1..=max.weight).contains(&self.weight)
            && self.default_timeout_ms >= 100
            && self.default_timeout_ms <= self.max_timeout_ms
            && self.max_timeout_ms <= 3_600_000
            && (1024..=max.max_result_bytes).contains(&self.max_result_bytes)
            && (1..=max.requests_per_second).contains(&self.requests_per_second)
            && (1..=max.request_burst).contains(&self.request_burst)
            && quota(self.max_stored_bytes, max.max_stored_bytes)
            && quota(self.max_compute_ms_per_month, max.max_compute_ms_per_month);
        if ok {
            return Ok(());
        }
        let quota = |v: Option<i64>| v.map_or(">= 0 or null".to_owned(), |v| format!("0-{v}"));
        Err(AqsError::invalid(format!(
            "limits out of range: max_running 1-{}, max_queued 0-{}, weight 1-{}, timeouts 100 ms to 1 hour with default <= max, max_result_bytes 1024-{}, requests_per_second 1-{}, request_burst 1-{}, max_stored_bytes {}, max_compute_ms_per_month {}",
            max.max_running,
            max.max_queued,
            max.weight,
            max.max_result_bytes,
            max.requests_per_second,
            max.request_burst,
            quota(max.max_stored_bytes),
            quota(max.max_compute_ms_per_month),
        )))
    }

    /// For limits that were saved before a maximum was lowered, and for new projects.
    pub fn capped(mut self, max: &MaxLimits) -> Self {
        let quota = |v: Option<i64>, max: Option<i64>| v.into_iter().chain(max).min();
        self.max_running = self.max_running.min(max.max_running);
        self.max_queued = self.max_queued.min(max.max_queued);
        self.weight = self.weight.min(max.weight);
        self.max_result_bytes = self.max_result_bytes.min(max.max_result_bytes);
        self.requests_per_second = self.requests_per_second.min(max.requests_per_second);
        self.request_burst = self.request_burst.min(max.request_burst);
        self.max_stored_bytes = quota(self.max_stored_bytes, max.max_stored_bytes);
        self.max_compute_ms_per_month = quota(self.max_compute_ms_per_month, max.max_compute_ms_per_month);
        self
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
            ("max_result_bytes", |l, v| l.max_result_bytes = v, 1024, Some(100 << 30)),
            ("requests_per_second", |l, v| l.requests_per_second = v as i32, 1, Some(1000)),
            ("request_burst", |l, v| l.request_burst = v as i32, 1, Some(5000)),
            ("max_stored_bytes", |l, v| l.max_stored_bytes = Some(v), 0, None),
            ("max_compute_ms_per_month", |l, v| l.max_compute_ms_per_month = Some(v), 0, None),
        ];
        let max = MaxLimits::default();
        assert!(ProjectLimits::default().validate(&max).is_ok());
        for (name, set, low, high) in ranges {
            let accepts = |v: i64| {
                let mut l = ProjectLimits::default();
                set(&mut l, v);
                l.validate(&max).is_ok()
            };
            assert!(accepts(low) && !accepts(low - 1), "{name}: lowest");
            if let Some(high) = high {
                assert!(accepts(high) && !accepts(high + 1), "{name}: highest");
            }
        }
    }

    #[test]
    fn a_maximum_holds_for_new_and_for_saved_limits() {
        let max = MaxLimits { weight: 5, max_stored_bytes: Some(1000), ..Default::default() };
        let l = ProjectLimits::default();
        assert!(l.validate(&max).is_err(), "no quota where one is required");
        let saved = ProjectLimits { weight: 900, max_stored_bytes: Some(2000), ..l.clone() };
        for l in [l, saved] {
            let l = l.capped(&max);
            assert_eq!(l.max_stored_bytes, Some(1000));
            assert_eq!(l.max_compute_ms_per_month, None);
            assert!(l.weight <= 5 && l.validate(&max).is_ok());
        }
        let small = ProjectLimits { max_stored_bytes: Some(0), ..Default::default() };
        assert_eq!(small.capped(&max).max_stored_bytes, Some(0));
    }
}
