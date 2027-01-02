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

    /// The part of a limit that one member of a group always has, when few others are busy.
    fn part(self) -> Self {
        Self { per_second: self.per_second / 5.0, burst: (self.burst / 5.0).max(1.0) }
    }
}

/// Each request takes one token. They come back at the rate, up to the burst.
#[derive(Debug)]
struct Bucket {
    rate: Rate,
    tokens: f64,
    /// The most tokens that there can have been so far. After a raise of the limit this is less
    /// than the new burst until the bucket has filled up.
    most: f64,
    at: Instant,
}

impl Bucket {
    fn full(rate: Rate, now: Instant) -> Self {
        Self { rate, tokens: rate.burst, most: rate.burst, at: now }
    }

    /// A new rate holds from now on. It never adds tokens: otherwise changing it again and
    /// again would get around it.
    fn refill(&mut self, rate: Rate, now: Instant) {
        // Threads can come here in another order than they looked at the clock.
        let passed = now.saturating_duration_since(self.at).as_secs_f64();
        self.tokens = (self.tokens + passed * self.rate.per_second).min(self.rate.burst).min(rate.burst);
        self.most = self.most.min(rate.burst).max(self.tokens);
        self.at = self.at.max(now);
        self.rate = rate;
    }

    /// A full bucket is as good as a new one.
    fn is_full(&self, now: Instant) -> bool {
        let passed = now.saturating_duration_since(self.at).as_secs_f64();
        self.tokens + passed * self.rate.per_second >= self.rate.burst
    }

    fn has_one(&mut self, rate: Rate, now: Instant) -> bool {
        self.refill(rate, now);
        self.tokens >= 1.0
    }

    /// The same for those who have used up their part. They leave a fifth to others, or nothing
    /// when the burst is 1.
    fn has_one_to_spare(&mut self, rate: Rate, now: Instant) -> bool {
        self.refill(rate, now);
        self.tokens >= 1.0 + (self.most / 5.0).ceil().min(self.most - 1.0)
    }

    fn take(&mut self, rate: Rate, now: Instant) -> bool {
        let ok = self.has_one(rate, now);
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
        let (bucket, rate) = self.bucket(&mut b, key, rate, now);
        bucket.take(rate, now)
    }

    /// The same for a member of a group that shares the limit `rate`. Each member has a fifth
    /// of it to itself. Beyond that it can have all that others leave, but for a reserve, so
    /// that a busy member does not lock the others out.
    pub fn take_part<Q>(&self, group: &Q, member: &Q, rate: Rate, now: Instant) -> bool
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ToOwned<Owned = K> + ?Sized,
    {
        let mut b = lock_unpoisoned(&self.buckets);
        let part = rate.part();
        let (bucket, part) = self.bucket(&mut b, member, part, now);
        let within = bucket.has_one(part, now);
        let (bucket, rate) = self.bucket(&mut b, group, rate, now);
        let ok = (within || bucket.has_one_to_spare(rate, now)) && bucket.take(rate, now);
        if ok && within {
            self.bucket(&mut b, member, part, now).0.take(part, now);
        }
        ok
    }

    /// Makes `rate` hold from now on, and not only from the next request on.
    pub fn change(&self, key: &K, rate: Rate, now: Instant) {
        if let Some(bucket) = lock_unpoisoned(&self.buckets).all.get_mut(key) {
            bucket.refill(rate, now);
        }
    }

    /// The bucket of `key`, and the rate that holds for it.
    fn bucket<'a, Q>(&self, b: &'a mut Buckets<K>, key: &Q, rate: Rate, now: Instant) -> (&'a mut Bucket, Rate)
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ToOwned<Owned = K> + ?Sized,
    {
        if b.all.contains_key(key) {
            return (b.all.get_mut(key).expect("it was there"), rate);
        }
        // Looking at all of them takes a while, so not for every request when none are full.
        if b.all.len() >= b.sweep_at && b.sweep_after.is_none_or(|t| now >= t) {
            b.all.retain(|_, bucket| !bucket.is_full(now));
            b.sweep_at = (2 * b.all.len()).max(FEW).min(self.max);
            b.sweep_after = Some(now + Duration::from_secs(1));
        }
        if let Some(others) = self.others.filter(|_| b.all.len() >= self.max) {
            return (b.others.get_or_insert_with(|| Bucket::full(others, now)), others);
        }
        (b.all.entry(key.to_owned()).or_insert_with(|| Bucket::full(rate, now)), rate)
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
    fn a_busy_member_leaves_room_for_others_and_can_use_the_whole_rate() {
        let (rate, start) = (Rate::new(50, 100), Instant::now());
        let rates = Rates::<u32>::unbounded();
        let take = |key: u32, at: Instant| rates.take_part(&0, &key, rate, at);
        assert_eq!((0..500).filter(|_| take(1, start)).count(), 80);
        // Alone, it then gets the whole rate: 100 tries each second, for 20 seconds.
        let busy = (1..=2000).filter(|i| take(1, start + Duration::from_millis(10 * i))).count();
        assert!((995..=1001).contains(&busy), "{busy}");
        // Another one that sends less than a fifth of the limit never notices.
        for i in 2000..4000 {
            let at = start + Duration::from_millis(10 * i);
            (0..3).for_each(|_| _ = take(1, at));
            assert!(i % 12 != 0 || take(2, at), "{i}");
        }
        // With a burst of 1 there is nothing to leave.
        let small = Rate::new(1, 1);
        assert!(rates.take_part(&10, &11, small, start) && !rates.take_part(&10, &11, small, start));
    }

    #[test]
    fn a_higher_limit_does_not_slow_a_lone_member_down() {
        let (low, high, start) = (Rate::new(50, 100), Rate::new(50, 5000), Instant::now());
        let rates = Rates::<u32>::unbounded();
        assert!(rates.take_part(&0, &1, low, start));
        // The bucket has far less than a fifth of the new burst. 100 tries each second, for 20 seconds.
        let got = (0..2000).filter(|i| rates.take_part(&0, &1, high, start + Duration::from_millis(10 * i))).count();
        assert!((1060..=1100).contains(&got), "{got}");
        // Others still find what was kept for them before.
        let at = start + Duration::from_secs(20);
        assert!((18..=21).contains(&(0..100).filter(|_| rates.take_part(&0, &2, high, at)).count()));
        // After a pause the new burst is there, and a fifth of it is kept.
        let later = at + Duration::from_secs(200);
        assert_eq!((0..9000).filter(|_| rates.take_part(&0, &1, high, later)).count(), 4000);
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
