//! Admission and fairness, in the shape of Trino's resource groups: each project has a
//! running limit, a queue limit and a weight. Projects share the time of the workers, not the
//! number of jobs: each is charged for the time its jobs take, divided by its weight, and the
//! one with the smallest charge is next (start-time fair queueing, Goyal et al. 1996).
//!
//! A turn is one job, or as many short ones as fit in [`TURN`]: a worker serves one project
//! only, so with strict alternation nearly every short query would pay for a new worker.

use aqs_core::ProjectLimits;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    time::{Duration, Instant},
};
use uuid::Uuid;

/// Twice the time it takes to replace a worker, or more. It also bounds how much longer
/// others wait because of it: a turn that is over starts no more jobs.
const TURN: Duration = Duration::from_millis(500);

/// Charged when a job starts, so that jobs that start together are shared out as well.
const START_COST: Duration = Duration::from_millis(10);

/// How far a project can fall behind the others. The time in the queue counts towards the
/// time limit of a query, so a project with long queries must not wait for as long as its
/// queries took. Such a project gets more than its share for this. The measurements behind
/// the value are in docs/operations.md.
const MAX_DEBT: Duration = Duration::from_secs(3);

struct Entry<T> {
    id: Uuid,
    /// Order of arrival, over all projects.
    number: u64,
    deadline: Instant,
    item: T,
}

struct Group<T> {
    max_running: usize,
    weight: f64,
    /// Seconds of worker time for each unit of weight, without the running jobs.
    charged: f64,
    turn_ends: Option<Instant>,
    /// With the time each one started.
    running: Vec<(Uuid, Instant)>,
    /// Seconds that the last jobs ran, on average. The latest counts most.
    usual: Option<f64>,
    /// Admitted but still being saved.
    reserved: usize,
    queue: VecDeque<Entry<T>>,
}

impl<T> Group<T> {
    fn new() -> Self {
        Self {
            max_running: 1,
            weight: 1.0,
            charged: 0.0,
            turn_ends: None,
            running: vec![],
            usual: None,
            reserved: 0,
            queue: VecDeque::new(),
        }
    }

    fn idle(&self) -> bool {
        self.running.is_empty() && self.reserved == 0 && self.queue.is_empty()
    }

    fn charge(&mut self, time: Duration) {
        self.charged += time.as_secs_f64() / self.weight;
    }

    fn charged_until(&self, now: Instant) -> f64 {
        let running: f64 = self.running.iter().map(|(_, at)| now.duration_since(*at).as_secs_f64()).sum();
        self.charged + running / self.weight
    }

    fn start(&mut self, now: Instant) -> Option<T> {
        let job = self.queue.pop_front()?;
        self.running.push((job.id, now));
        self.charge(START_COST);
        Some(job.item)
    }
}

pub struct FairQueue<T> {
    groups: HashMap<Uuid, Group<T>>,
    /// The charge of the project whose turn it was last. Who comes back starts from here:
    /// time without work earns nothing.
    clock: f64,
    arrivals: u64,
}

impl<T> Default for FairQueue<T> {
    fn default() -> Self {
        Self { groups: HashMap::new(), clock: 0.0, arrivals: 0 }
    }
}

impl<T> FairQueue<T> {
    /// Admits one job, or refuses it when the project's running and queued jobs are at
    /// their limits. Follow with [`push`](Self::push) or [`unreserve`](Self::unreserve).
    pub fn reserve(&mut self, project: Uuid, l: &ProjectLimits) -> bool {
        let g = self.group(project, l);
        if g.running.len() + g.reserved + g.queue.len() >= (l.max_running + l.max_queued) as usize {
            return false;
        }
        g.reserved += 1;
        true
    }

    /// How long it takes until one of the project's jobs ends and makes room, as far as its
    /// last jobs tell. The jobs that run now may all take longer than those did.
    pub fn wait_for_room(&self, project: Uuid, now: Instant) -> Duration {
        let Some(g) = self.groups.get(&project) else { return Duration::ZERO };
        let youngest = g.running.iter().map(|(_, at)| now.duration_since(*at).as_secs_f64()).reduce(f64::min);
        let usual = g.usual.unwrap_or(0.0).max(youngest.unwrap_or(0.0));
        Duration::from_secs_f64(usual / g.running.len().max(1) as f64)
    }

    /// Applies changed limits to jobs that already wait.
    pub fn set_limits(&mut self, project: Uuid, l: &ProjectLimits) {
        if self.groups.contains_key(&project) {
            self.group(project, l);
        }
    }

    pub fn unreserve(&mut self, project: Uuid) {
        if let Some(g) = self.groups.get_mut(&project) {
            g.reserved = g.reserved.saturating_sub(1);
        }
        self.forget_idle();
    }

    pub fn push(&mut self, project: Uuid, id: Uuid, deadline: Instant, item: T) {
        self.arrivals += 1;
        let g = self.groups.entry(project).or_insert_with(Group::new);
        if g.running.is_empty() && g.queue.is_empty() {
            g.charged = g.charged.max(self.clock);
        }
        g.reserved = g.reserved.saturating_sub(1);
        g.queue.push_back(Entry { id, number: self.arrivals, deadline, item });
    }

    fn group(&mut self, project: Uuid, l: &ProjectLimits) -> &mut Group<T> {
        let g = self.groups.entry(project).or_insert_with(Group::new);
        g.max_running = l.max_running as usize;
        g.weight = f64::from(l.weight.max(1));
        g
    }

    /// Next job to run: of the project that is charged least, first in first out inside one
    /// and between equals. A project with a worker waiting for it (`warm`) goes on until its turn ends. The
    /// job counts as running until [`finish`](Self::finish).
    pub fn next(&mut self, now: Instant, warm: &HashSet<Uuid>) -> Option<(Uuid, T)> {
        let ready = |g: &Group<T>| !g.queue.is_empty() && g.running.len() < g.max_running;
        let going_on = self
            .groups
            .iter_mut()
            .filter(|(id, g)| ready(g) && warm.contains(id))
            .filter_map(|(id, g)| g.turn_ends.filter(|end| *end > now).map(|end| (end, *id, g)))
            .min_by_key(|(end, id, _)| (*end, *id));
        if let Some((_, project, g)) = going_on {
            return Some((project, g.start(now)?));
        }
        let (charged, _, project) = self
            .groups
            .iter()
            .filter(|(_, g)| ready(g))
            .filter_map(|(id, g)| Some((g.charged_until(now), g.queue.front()?.number, *id)))
            .min_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)))?;
        self.clock = self.clock.max(charged);
        let g = self.groups.get_mut(&project)?;
        g.turn_ends = Some(now + TURN);
        Some((project, g.start(now)?))
    }

    pub fn finish(&mut self, project: Uuid, id: Uuid, now: Instant) {
        if let Some(g) = self.groups.get_mut(&project)
            && let Some(at) = g.running.iter().position(|(job, _)| *job == id)
        {
            let (_, started) = g.running.swap_remove(at);
            let ran = now.duration_since(started);
            g.usual = Some(g.usual.map_or(ran.as_secs_f64(), |usual| 0.8 * usual + 0.2 * ran.as_secs_f64()));
            g.charge(ran);
            g.charged = g.charged.min(self.clock + MAX_DEBT.as_secs_f64() / g.weight);
        }
        self.forget_idle();
    }

    /// Takes a waiting job out, for a cancel.
    pub fn remove(&mut self, project: Uuid, id: Uuid) -> Option<T> {
        let g = self.groups.get_mut(&project)?;
        let at = g.queue.iter().position(|e| e.id == id)?;
        let entry = g.queue.remove(at);
        self.forget_idle();
        entry.map(|e| e.item)
    }

    /// Takes out waiting jobs whose deadline has passed, so abandoned work never runs.
    pub fn expired(&mut self, now: Instant) -> Vec<T> {
        let mut out = vec![];
        for g in self.groups.values_mut() {
            let (late, keep): (VecDeque<_>, VecDeque<_>) = g.queue.drain(..).partition(|e| e.deadline <= now);
            g.queue = keep;
            out.extend(late.into_iter().map(|e| e.item));
        }
        self.forget_idle();
        out
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        self.groups.values().flat_map(|g| g.queue.iter().map(|e| e.deadline)).min()
    }

    pub fn waiting(&self) -> usize {
        self.groups.values().map(|g| g.queue.len()).sum()
    }

    /// Forgets projects without work, except those that are still charged more than the
    /// others: they would start afresh by pausing for a moment.
    fn forget_idle(&mut self) {
        if self.groups.values().all(Group::idle) {
            self.groups.clear();
            self.clock = 0.0;
        }
        self.groups.retain(|_, g| !g.idle() || g.charged > self.clock);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(running: i32, queued: i32, weight: i32) -> ProjectLimits {
        ProjectLimits { max_running: running, max_queued: queued, weight, ..Default::default() }
    }

    fn add(q: &mut FairQueue<u32>, p: Uuid, l: &ProjectLimits, item: u32) -> bool {
        if !q.reserve(p, l) {
            return false;
        }
        q.push(p, Uuid::from_u128(item.into()), Instant::now() + Duration::from_secs(60), item);
        true
    }

    /// Without a warm worker.
    fn cold(q: &mut FairQueue<u32>) -> Option<(Uuid, u32)> {
        q.next(Instant::now(), &HashSet::new())
    }

    #[test]
    fn a_turn_lasts_while_a_worker_is_warm_and_time_is_left() {
        let mut q = FairQueue::default();
        let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
        for i in 0..20 {
            add(&mut q, a, &limits(1000, 1000, 1), i);
            add(&mut q, b, &limits(1000, 1000, 1), i);
        }
        let (start, both) = (Instant::now(), HashSet::from([a, b]));
        let at = |ms| start + Duration::from_millis(ms);
        let (first, _) = q.next(at(0), &both).unwrap();
        let other = if first == a { b } else { a };
        for ms in [1, 100, 499] {
            assert_eq!(q.next(at(ms), &both).unwrap().0, first, "short jobs share a turn");
        }
        assert_eq!(q.next(at(500), &both).unwrap().0, other, "the turn is over");
        // A turn is worth nothing without the worker.
        assert_eq!(q.next(at(501), &both).unwrap().0, other);
        let without = HashSet::from([first]);
        for i in 0..4 {
            q.finish(first, Uuid::from_u128(i), at(502));
        }
        assert_eq!(q.next(at(20_000), &without).unwrap().0, first);
    }

    #[test]
    fn places_and_changed_limits_count_at_once() {
        let (mut q, p, l) = (FairQueue::<u32>::default(), Uuid::from_u128(1), limits(1, 1, 1));
        assert!(q.reserve(p, &l) && q.reserve(p, &l) && !q.reserve(p, &l));
        q.unreserve(p);
        assert!(q.reserve(p, &l), "the place is free again");
        q.push(p, Uuid::from_u128(1), Instant::now() + Duration::from_secs(9), 1);
        q.push(p, Uuid::from_u128(2), Instant::now() + Duration::from_secs(9), 2);
        assert!(cold(&mut q).is_some() && cold(&mut q).is_none());
        q.set_limits(p, &limits(2, 1, 1));
        assert!(cold(&mut q).is_some(), "the new running limit applies to waiting jobs");
        q.finish(p, Uuid::from_u128(1), Instant::now());
        q.finish(p, Uuid::from_u128(2), Instant::now());
        assert!(q.groups.is_empty());
    }

    /// A project is remembered while anything of it is waiting, being saved or running:
    /// forgetting it early would lose its limits and let too many jobs in.
    #[test]
    fn projects_with_work_are_not_forgotten() {
        let (mut q, p, l) = (FairQueue::<u32>::default(), Uuid::from_u128(1), limits(2, 2, 1));
        assert!(add(&mut q, p, &l, 1) && add(&mut q, p, &l, 2) && add(&mut q, p, &l, 3));
        assert_eq!(q.waiting(), 3);
        assert!(cold(&mut q).is_some() && cold(&mut q).is_some());
        assert!(q.reserve(p, &l) && !q.reserve(p, &l), "two run, one waits, one is being saved");
        q.finish(p, Uuid::from_u128(1), Instant::now());
        assert_eq!(q.remove(p, Uuid::from_u128(3)), Some(3));
        assert_eq!((q.groups[&p].running.len(), q.groups[&p].reserved), (1, 1));
        assert!(q.expired(Instant::now()).is_empty());
        assert_eq!((q.groups[&p].running.len(), q.groups[&p].reserved), (1, 1));
        q.finish(p, Uuid::from_u128(2), Instant::now());
        assert_eq!(q.groups[&p].reserved, 1);
        q.unreserve(p);
        assert!(q.groups.is_empty());
    }

    #[test]
    fn the_next_deadline_is_the_earliest_of_all() {
        let (mut q, now) = (FairQueue::<u32>::default(), Instant::now());
        assert_eq!(q.next_deadline(), None);
        for (p, secs) in [(1, 9), (2, 3), (2, 5)] {
            q.push(Uuid::from_u128(p), Uuid::nil(), now + Duration::from_secs(secs), 0);
        }
        assert_eq!(q.next_deadline(), Some(now + Duration::from_secs(3)));
    }

    #[test]
    fn limits_hold_and_order_is_kept() {
        let (mut q, p, l) = (FairQueue::default(), Uuid::from_u128(1), limits(1, 2, 1));
        assert!(add(&mut q, p, &l, 1) && add(&mut q, p, &l, 2) && add(&mut q, p, &l, 3));
        assert!(!add(&mut q, p, &l, 4), "queue is full");
        assert_eq!(cold(&mut q), Some((p, 1)));
        assert_eq!(cold(&mut q), None, "running limit");
        q.finish(p, Uuid::from_u128(1), Instant::now());
        assert_eq!(q.remove(p, Uuid::from_u128(2)), Some(2));
        assert_eq!(cold(&mut q), Some((p, 3)));
        q.finish(p, Uuid::from_u128(3), Instant::now());
        assert!(q.groups.is_empty(), "idle projects are forgotten");
    }

    #[test]
    fn weights_share_capacity_without_starvation() {
        let mut q = FairQueue::default();
        let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
        for i in 0..100 {
            add(&mut q, a, &limits(1000, 1000, 3), i);
            add(&mut q, b, &limits(1000, 1000, 1), i);
        }
        let first: Vec<Uuid> = (0..40).map(|_| cold(&mut q).unwrap().0).collect();
        assert_eq!(first.iter().filter(|p| **p == a).count(), 30);
        assert!(first.windows(5).all(|w| w.contains(&b)));
    }

    #[test]
    fn late_jobs_are_dropped() {
        let (mut q, p, l) = (FairQueue::default(), Uuid::from_u128(1), limits(1, 5, 1));
        assert!(q.reserve(p, &l));
        q.push(p, Uuid::nil(), Instant::now(), 7);
        add(&mut q, p, &l, 8);
        assert_eq!(q.expired(Instant::now()), [7]);
        assert_eq!(q.waiting(), 1);
        assert_eq!(q.expired(Instant::now() + Duration::from_secs(120)), [8]);
        assert!(q.groups.is_empty(), "empty groups are pruned after expiry");
    }

    /// Jobs of the given length, always more waiting, on some workers. Returns the worker
    /// time and the longest wait between two starts of each project, in milliseconds.
    fn simulate(jobs: &[(u64, i32)], workers: usize, total_ms: u64) -> Vec<(u64, u64)> {
        let (mut q, start) = (FairQueue::default(), Instant::now());
        let at = |ms| start + Duration::from_millis(ms);
        let mut out = vec![(0, 0); jobs.len()];
        let (mut last, mut busy, mut next_id) = (vec![0; jobs.len()], Vec::<(u64, usize, Uuid)>::new(), 0u32);
        for ms in 0..total_ms {
            for (_, p, id) in busy.extract_if(.., |b| b.0 == ms) {
                q.finish(Uuid::from_u128(p as u128), id, at(ms));
            }
            for (p, (_, weight)) in jobs.iter().enumerate() {
                while q.groups.get(&Uuid::from_u128(p as u128)).is_none_or(|g| g.queue.len() < 2) {
                    next_id += 1;
                    assert!(add(&mut q, Uuid::from_u128(p as u128), &limits(2, 9, *weight), next_id));
                }
            }
            while busy.len() < workers
                && let Some((project, item)) = q.next(at(ms), &HashSet::new())
            {
                let p = project.as_u128() as usize;
                busy.push((ms + jobs[p].0, p, Uuid::from_u128(item.into())));
                out[p] = (out[p].0 + jobs[p].0, out[p].1.max(ms - last[p]));
                last[p] = ms;
            }
        }
        out
    }

    #[test]
    fn projects_share_time_and_not_the_number_of_jobs() {
        // Counting jobs, the first would get 77% of the time.
        let r = simulate(&[(1_000, 1), (100, 1), (100, 1), (100, 1)], 2, 200_000);
        for (time, _) in &r {
            assert!((80_000..=120_000).contains(time), "a quarter each: {r:?}");
        }
        let r = simulate(&[(1_000, 3), (100, 1)], 1, 100_000);
        assert!((70_000..=80_000).contains(&r[0].0), "three quarters by weight: {r:?}");
    }

    /// Time in the queue counts towards the time limit of a query.
    #[test]
    fn long_jobs_do_not_wait_as_long_as_they_took() {
        let r = simulate(&[(60_000, 1), (100, 1), (100, 1), (100, 1)], 2, 600_000);
        assert!(r[0].1 <= 60_000 + 8_000, "MAX_DEBT times projects by workers, and a little: {r:?}");
    }

    #[test]
    fn a_pause_neither_earns_nor_forgives() {
        let mut q = FairQueue::default();
        let (a, b, c, l) = (Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(3), limits(9, 9, 1));
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let none = HashSet::new();
        add(&mut q, a, &l, 1);
        assert_eq!(q.next(at(0), &none), Some((a, 1)));
        add(&mut q, b, &l, 2);
        assert_eq!(q.next(at(0), &none), Some((b, 2)));
        q.finish(a, Uuid::from_u128(1), at(5_000));
        add(&mut q, b, &l, 3);
        q.finish(b, Uuid::from_u128(2), at(1_000));
        // It had nothing to do for a moment, but its five seconds still count.
        add(&mut q, a, &l, 4);
        assert_eq!(q.next(at(5_000), &none), Some((b, 3)));
        q.finish(b, Uuid::from_u128(3), at(6_000));
        // A newcomer starts level with the others: it is not owed the time before.
        add(&mut q, b, &l, 5);
        assert_eq!(q.next(at(6_000), &none), Some((b, 5)));
        add(&mut q, c, &l, 6);
        assert_eq!(q.groups[&c].charged, q.clock);
        assert!(q.clock > 0.9);
    }

    #[test]
    fn the_wait_for_room_follows_the_last_jobs() {
        let (mut q, p, start) = (FairQueue::default(), Uuid::new_v4(), Instant::now());
        let l = limits(2, 100, 1);
        let secs = |s: u64| start + Duration::from_secs(s);
        assert_eq!(q.wait_for_room(p, start), Duration::ZERO);
        let ids: Vec<Uuid> = (0..6).map(|_| Uuid::new_v4()).collect();
        for (i, id) in ids.iter().enumerate() {
            assert!(q.reserve(p, &l));
            q.push(p, *id, secs(3600), i as u32);
        }
        // Nothing has ended yet: as long as the youngest job runs already, for two at a time.
        q.next(start, &HashSet::new());
        q.next(start, &HashSet::new());
        assert_eq!(q.wait_for_room(p, secs(8)), Duration::from_secs(4));
        // Both took 20 seconds. The next two are expected to do the same.
        q.finish(p, ids[0], secs(20));
        q.finish(p, ids[1], secs(20));
        q.next(secs(20), &HashSet::new());
        q.next(secs(20), &HashSet::new());
        assert_eq!(q.wait_for_room(p, secs(21)), Duration::from_secs(10));
        // They take longer, so the estimate grows.
        assert_eq!(q.wait_for_room(p, secs(80)), Duration::from_secs(30));
    }
}
