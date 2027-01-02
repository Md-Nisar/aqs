//! How many requests may come, and how fast.

use std::time::Instant;

/// Requests per second in the long run, and how many at once after a pause.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Rate {
    pub per_second: f64,
    pub burst: f64,
}

impl Rate {
    pub fn new(per_second: i32, burst: i32) -> Self {
        Self { per_second: per_second.max(1).into(), burst: burst.max(1).into() }
    }
}

/// Each request takes one token. They come back at the rate, up to the burst.
#[derive(Debug)]
pub struct Bucket {
    rate: Rate,
    tokens: f64,
    at: Instant,
}

impl Bucket {
    pub fn full(rate: Rate, now: Instant) -> Self {
        Self { rate, tokens: rate.burst, at: now }
    }

    /// A new rate holds from now on. It never adds tokens: otherwise changing it again and
    /// again would get around it.
    fn refill(&mut self, rate: Rate, now: Instant) {
        // Threads can come here in another order than they looked at the clock.
        let passed = now.saturating_duration_since(self.at).as_secs_f64();
        self.tokens = (self.tokens + passed * self.rate.per_second).min(self.rate.burst).min(rate.burst);
        self.at = self.at.max(now);
        self.rate = rate;
    }

    pub fn take(&mut self, rate: Rate, now: Instant) -> bool {
        self.refill(rate, now);
        let ok = self.tokens >= 1.0;
        if ok {
            self.tokens -= 1.0;
        }
        ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// How many of `n` requests at `now` are let through.
    fn burst(b: &mut Bucket, rate: Rate, now: Instant, n: usize) -> usize {
        (0..n).filter(|_| b.take(rate, now)).count()
    }

    #[test]
    fn a_bucket_gives_its_burst_and_then_its_rate() {
        let (rate, start) = (Rate::new(10, 5), Instant::now());
        let mut b = Bucket::full(rate, start);
        assert_eq!(burst(&mut b, rate, start, 20), 5);
        // Ten seconds in steps of 10 ms: 100 requests, whatever the steps.
        let later = (1..=1000).map(|i| start + Duration::from_millis(10 * i));
        assert!((99..=100).contains(&later.filter(|t| b.take(rate, *t)).count()));
        // After a pause there is one burst, not more. An older time adds nothing.
        let after = start + Duration::from_secs(3600);
        assert_eq!(burst(&mut b, rate, after, 20), 5);
        assert_eq!(burst(&mut b, rate, start, 20), 0);
        assert_eq!(burst(&mut b, rate, after, 20), 0);
    }

    #[test]
    fn a_new_rate_adds_no_requests() {
        let (low, high, start) = (Rate::new(1, 10), Rate::new(5, 100), Instant::now());
        let mut b = Bucket::full(high, start);
        // A lower limit works at once.
        assert_eq!(burst(&mut b, low, start, 50), 10);
        // Changes back and forth give nothing.
        for _ in 0..50 {
            assert_eq!(burst(&mut b, high, start, 5) + burst(&mut b, low, start, 5), 0);
        }
        // From now on the new rate holds, not for the time before.
        let later = start + Duration::from_secs(2);
        assert_eq!(burst(&mut b, high, later, 50), 2);
        assert_eq!(burst(&mut b, high, later + Duration::from_secs(2), 50), 10);
    }
}
