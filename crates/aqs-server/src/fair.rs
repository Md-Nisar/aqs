//! Admission and fairness, in the shape of Trino's resource groups: each project has a
//! running limit, a queue limit and a weight.

use aqs_core::ProjectLimits;
use std::{
    collections::{HashMap, VecDeque},
    time::Instant,
};
use uuid::Uuid;

struct Entry<T> {
    id: Uuid,
    deadline: Instant,
    item: T,
}

struct Group<T> {
    max_running: usize,
    weight: i64,
    /// Smooth weighted round robin, as used by nginx.
    credit: i64,
    running: usize,
    /// Admitted but still being saved.
    reserved: usize,
    queue: VecDeque<Entry<T>>,
}

pub struct FairQueue<T> {
    groups: HashMap<Uuid, Group<T>>,
}

impl<T> Default for FairQueue<T> {
    fn default() -> Self {
        Self { groups: HashMap::new() }
    }
}

impl<T> FairQueue<T> {
    /// Admits one job, or refuses it when the project's running and queued jobs are at
    /// their limits. Follow with [`push`](Self::push) or [`unreserve`](Self::unreserve).
    pub fn reserve(&mut self, project: Uuid, l: &ProjectLimits) -> bool {
        let g = self.group(project, l);
        if g.running + g.reserved + g.queue.len() >= (l.max_running + l.max_queued) as usize {
            return false;
        }
        g.reserved += 1;
        true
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
        self.forget_idle(project);
    }

    pub fn push(&mut self, project: Uuid, id: Uuid, deadline: Instant, item: T) {
        let g = self.groups.entry(project).or_insert_with(|| Group {
            max_running: 1,
            weight: 1,
            credit: 0,
            running: 0,
            reserved: 0,
            queue: VecDeque::new(),
        });
        g.reserved = g.reserved.saturating_sub(1);
        g.queue.push_back(Entry { id, deadline, item });
    }

    fn group(&mut self, project: Uuid, l: &ProjectLimits) -> &mut Group<T> {
        let g = self.groups.entry(project).or_insert_with(|| Group {
            max_running: 0,
            weight: 1,
            credit: 0,
            running: 0,
            reserved: 0,
            queue: VecDeque::new(),
        });
        g.max_running = l.max_running as usize;
        g.weight = i64::from(l.weight);
        g
    }

    /// Next job to run: weighted round robin between projects, first in first out inside
    /// one. The job counts as running until [`finish`](Self::finish).
    pub fn next(&mut self) -> Option<(Uuid, T)> {
        let ready = |g: &Group<T>| !g.queue.is_empty() && g.running < g.max_running;
        let total: i64 = self.groups.values().filter(|g| ready(g)).map(|g| g.weight).sum();
        let mut best: Option<(i64, Uuid)> = None;
        for (id, g) in self.groups.iter_mut().filter(|(_, g)| ready(g)) {
            g.credit += g.weight;
            if best.is_none_or(|b| (g.credit, *id) > b) {
                best = Some((g.credit, *id));
            }
        }
        let (_, project) = best?;
        let g = self.groups.get_mut(&project)?;
        g.credit -= total;
        g.running += 1;
        Some((project, g.queue.pop_front()?.item))
    }

    pub fn finish(&mut self, project: Uuid) {
        if let Some(g) = self.groups.get_mut(&project) {
            g.running = g.running.saturating_sub(1);
        }
        self.forget_idle(project);
    }

    /// Takes a waiting job out, for a cancel.
    pub fn remove(&mut self, project: Uuid, id: Uuid) -> Option<T> {
        let g = self.groups.get_mut(&project)?;
        let at = g.queue.iter().position(|e| e.id == id)?;
        let entry = g.queue.remove(at);
        self.forget_idle(project);
        entry.map(|e| e.item)
    }

    /// Takes out waiting jobs whose deadline has passed, so abandoned work never runs.
    pub fn expired(&mut self, now: Instant) -> Vec<T> {
        let mut out = vec![];
        let mut empty = vec![];
        for (project, g) in self.groups.iter_mut() {
            let (late, keep): (VecDeque<_>, VecDeque<_>) = g.queue.drain(..).partition(|e| e.deadline <= now);
            g.queue = keep;
            out.extend(late.into_iter().map(|e| e.item));
            if g.running + g.reserved == 0 && g.queue.is_empty() {
                empty.push(*project);
            }
        }
        for project in empty {
            self.groups.remove(&project);
        }
        out
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        self.groups.values().flat_map(|g| g.queue.iter().map(|e| e.deadline)).min()
    }

    pub fn waiting(&self) -> usize {
        self.groups.values().map(|g| g.queue.len()).sum()
    }

    fn forget_idle(&mut self, project: Uuid) {
        if self.groups.get(&project).is_some_and(|g| g.running + g.reserved == 0 && g.queue.is_empty()) {
            self.groups.remove(&project);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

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

    #[test]
    fn limits_hold_and_order_is_kept() {
        let (mut q, p, l) = (FairQueue::default(), Uuid::from_u128(1), limits(1, 2, 1));
        assert!(add(&mut q, p, &l, 1) && add(&mut q, p, &l, 2) && add(&mut q, p, &l, 3));
        assert!(!add(&mut q, p, &l, 4), "queue is full");
        assert_eq!(q.next(), Some((p, 1)));
        assert_eq!(q.next(), None, "running limit");
        q.finish(p);
        assert_eq!(q.remove(p, Uuid::from_u128(2)), Some(2));
        assert_eq!(q.next(), Some((p, 3)));
        q.finish(p);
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
        let first: Vec<Uuid> = (0..40).map(|_| q.next().unwrap().0).collect();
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
}
