//! The query state machine. The database applies the same rules as conditional
//! updates; this is the reference model the tests compare against.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum QueryState {
    Queued,
    Running,
    Finalizing,
    Succeeded,
    Failed,
    Cancelled,
    TimedOut,
}

use QueryState::*;

impl QueryState {
    pub const ALL: [QueryState; 7] = [Queued, Running, Finalizing, Succeeded, Failed, Cancelled, TimedOut];

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Queued => "QUEUED",
            Running => "RUNNING",
            Finalizing => "FINALIZING",
            Succeeded => "SUCCEEDED",
            Failed => "FAILED",
            Cancelled => "CANCELLED",
            TimedOut => "TIMED_OUT",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|x| x.as_str() == s)
    }

    #[must_use]
    pub fn is_final(self) -> bool {
        matches!(self, Succeeded | Failed | Cancelled | TimedOut)
    }

    /// `Queued -> Failed` covers failures before a worker is assigned, for example
    /// when the bind to a worker fails.
    #[must_use]
    pub fn can_become(self, next: QueryState) -> bool {
        match self {
            Queued => matches!(next, Running | Cancelled | TimedOut | Failed),
            Running => matches!(next, Finalizing | Failed | Cancelled | TimedOut),
            Finalizing => matches!(next, Succeeded | Failed),
            _ => false,
        }
    }

    /// States from which `self` can be reached.
    #[must_use]
    pub fn sources(self) -> Vec<QueryState> {
        Self::ALL.into_iter().filter(|s| s.can_become(self)).collect()
    }
}

/// A requested change, valid only for the attempt that asked for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Transition {
    pub to: QueryState,
    pub attempt: i32,
}

/// The stored fields that decide whether a transition applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record {
    pub state: QueryState,
    pub attempt: i32,
    pub cancel_requested: bool,
}

impl Record {
    pub fn new() -> Self {
        Self { state: Queued, attempt: 0, cancel_requested: false }
    }

    /// Applies a transition; returns whether it took effect.
    pub fn apply(&mut self, t: Transition) -> bool {
        let attempt_ok = if t.to == Running { t.attempt == self.attempt + 1 } else { t.attempt == self.attempt };
        // A cancel that was accepted while running must win over completion.
        let cancel_blocks = self.cancel_requested && matches!(t.to, Running | Finalizing);
        if !attempt_ok || cancel_blocks || !self.state.can_become(t.to) {
            return false;
        }
        self.state = t.to;
        self.attempt = t.attempt;
        true
    }

    /// Records a cancel. Returns false when it came too late.
    pub fn request_cancel(&mut self) -> bool {
        match self.state {
            Queued => {
                self.cancel_requested = true;
                self.state = Cancelled;
                true
            }
            Running => {
                self.cancel_requested = true;
                true
            }
            _ => false,
        }
    }
}

impl Default for Record {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[derive(Debug, Clone)]
    enum Op {
        Go(QueryState, i32),
        Cancel,
    }

    fn op() -> impl Strategy<Value = Op> {
        prop_oneof![
            4 => (0usize..7, 0i32..3).prop_map(|(s, a)| Op::Go(QueryState::ALL[s], a)),
            1 => Just(Op::Cancel),
        ]
    }

    proptest! {
        #[test]
        fn final_states_never_change_and_accepted_cancels_never_succeed(
            ops in prop::collection::vec(op(), 1..60)
        ) {
            let mut r = Record::new();
            for op in ops {
                let before = r;
                match op {
                    Op::Go(to, attempt) => { r.apply(Transition { to, attempt }); }
                    Op::Cancel => { r.request_cancel(); }
                }
                if before.state.is_final() {
                    prop_assert_eq!(before, r);
                }
                prop_assert!(r.attempt >= before.attempt);
                prop_assert!(!(r.cancel_requested && matches!(r.state, Finalizing | Succeeded)));
            }
        }
    }

    #[test]
    fn stale_attempts_are_ignored() {
        let mut r = Record::new();
        assert!(r.apply(Transition { to: Running, attempt: 1 }));
        assert!(!r.apply(Transition { to: Failed, attempt: 0 }));
        assert!(r.apply(Transition { to: Finalizing, attempt: 1 }));
        assert!(!r.request_cancel());
        assert!(r.apply(Transition { to: Succeeded, attempt: 1 }));
    }

    #[test]
    fn final_states_lead_nowhere_and_the_others_somewhere() {
        for s in QueryState::ALL {
            let leaves = QueryState::ALL.into_iter().any(|n| s.can_become(n));
            assert_eq!(s.is_final(), !leaves, "{s:?}");
        }
        assert_eq!(Succeeded.sources(), [Finalizing]);
        assert_eq!(Cancelled.sources(), [Queued, Running]);
    }

    #[test]
    fn cancelling_ends_a_waiting_query_and_marks_a_running_one() {
        let mut waiting = Record::new();
        assert!(waiting.request_cancel());
        assert_eq!(waiting.state, Cancelled);
        let mut running = Record::new();
        running.apply(Transition { to: Running, attempt: 1 });
        assert!(running.request_cancel());
        assert_eq!((running.state, running.cancel_requested), (Running, true));
        assert!(!running.apply(Transition { to: Finalizing, attempt: 1 }));
        assert!(running.apply(Transition { to: Cancelled, attempt: 1 }));
    }
}
