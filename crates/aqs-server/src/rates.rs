//! How many requests may come, and how fast.

use crate::app::lock_unpoisoned;
use std::{
    borrow::Borrow,
    collections::HashMap,
    hash::Hash,
    sync::Mutex,
    time::{Duration, Instant},
};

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
struct Bucket {
    rate: Rate,
    tokens: f64,
    at: Instant,
}

impl Bucket {
    fn full(rate: Rate, now: Instant) -> Self {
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

    /// A full bucket is as good as a new one.
    fn is_full(&self, now: Instant) -> bool {
        let passed = now.saturating_duration_since(self.at).as_secs_f64();
        self.tokens + passed * self.rate.per_second >= self.rate.burst
    }

    fn take(&mut self, rate: Rate, now: Instant) -> bool {
        self.refill(rate, now);
        let ok = self.tokens >= 1.0;
        if ok {
            self.tokens -= 1.0;
        }
        ok
    }
}

/// Below this number of buckets it is not worth looking for full ones.
const FEW: usize = 1024;

/// A bucket for everyone who sends requests. Only full ones are removed, because anyone else
/// would start again with a full one.
pub struct Rates<K> {
    /// At most this many buckets. Who comes when there is no more room shares `others`.
    max: usize,
    others: Option<Rate>,
    buckets: Mutex<Buckets<K>>,
}

struct Buckets<K> {
    all: HashMap<K, Bucket>,
    others: Option<Bucket>,
    /// The next number of buckets at which to look for full ones, and when at the earliest.
    sweep_at: usize,
    sweep_after: Option<Instant>,
}

impl<K: Hash + Eq> Rates<K> {
    /// For keys of which there cannot be too many, like projects.
    pub fn unbounded() -> Self {
        Self::new(usize::MAX, None)
    }

    /// For keys that anyone can make up. `others` is the rate of all who do not fit together.
    pub fn bounded(max: usize, others: Rate) -> Self {
        Self::new(max, Some(others))
    }

    fn new(max: usize, others: Option<Rate>) -> Self {
        let buckets = Buckets { all: HashMap::new(), others: None, sweep_at: FEW.min(max), sweep_after: None };
        Self { max, others, buckets: Mutex::new(buckets) }
    }

    /// Whether one more request of `key` may come now.
    pub fn take<Q>(&self, key: &Q, rate: Rate, now: Instant) -> bool
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ToOwned<Owned = K> + ?Sized,
    {
        let mut b = lock_unpoisoned(&self.buckets);
        if let Some(bucket) = b.all.get_mut(key) {
            return bucket.take(rate, now);
        }
        // Looking at all of them takes a while, so not for every request when none are full.
        if b.all.len() >= b.sweep_at && b.sweep_after.is_none_or(|t| now >= t) {
            b.all.retain(|_, bucket| !bucket.is_full(now));
            b.sweep_at = (2 * b.all.len()).max(FEW).min(self.max);
            b.sweep_after = Some(now + Duration::from_secs(1));
        }
        if let Some(others) = self.others.filter(|_| b.all.len() >= self.max) {
            return b.others.get_or_insert_with(|| Bucket::full(others, now)).take(others, now);
        }
        b.all.entry(key.to_owned()).or_insert_with(|| Bucket::full(rate, now)).take(rate, now)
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
    fn a_full_store_forgets_nobody_who_is_over_the_limit() {
        let (rate, others, start) = (Rate::new(1, 2), Rate::new(1, 10), Instant::now());
        let rates = Rates::<u32>::bounded(5000, others);
        let take = |k: u32, at: Instant| rates.take(&k, rate, at);
        for k in 0..5000 {
            assert!(take(k, start) && take(k, start) && !take(k, start), "{k}");
        }
        // No bucket is full, so nobody new fits. They share one, and the others keep theirs.
        assert_eq!((5000..50_000).filter(|k| take(*k, start)).count(), 10);
        assert!((0..5000).all(|k| !take(k, start)));
        assert_eq!(lock_unpoisoned(&rates.buckets).all.len(), 5000);
        // One has sent a request since. Only its bucket is not full after two seconds.
        let later = start + Duration::from_secs(1);
        assert!(take(7, later) && !take(7, later));
        let later = start + Duration::from_secs(2);
        assert!(take(50_000, later) && take(50_000, later) && !take(50_000, later));
        assert_eq!(lock_unpoisoned(&rates.buckets).all.len(), 2);
        assert!(take(7, later) && !take(7, later));
    }

    #[test]
    fn projects_always_have_a_bucket_of_their_own() {
        let (rate, start) = (Rate::new(1, 1), Instant::now());
        let rates = Rates::<u32>::unbounded();
        assert!((0..20_000).all(|k| rates.take(&k, rate, start)));
        assert!((0..20_000).all(|k| !rates.take(&k, rate, start)));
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
