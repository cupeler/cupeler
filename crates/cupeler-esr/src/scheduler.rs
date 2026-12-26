//! Generic deterministic workqueue scheduler and budget tracking for ESR models.
//!
//! Models deduplicated dirty keys, per-key timer deadlines, error-backoff
//! retries, controller restarts (cache flush + relist), and bounded step
//! budgets. In particular, [`WorkqueueScheduler::idle_clock_advance_allowed`]
//! enables unbudgeted [`crate::EdgeKind::SystemTimer`] clock advances **only**
//! when the scheduler is completely idle (empty queue, no deliverable watch
//! events, no paused in-flight request) and a deadline is pending, while
//! [`WorkqueueScheduler::pending_work_clock_advance_allowed`] gates time
//! passing during pending/paused work behind a finite budget intended for
//! [`crate::EdgeKind::User`] steps.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Configurable finite budgets for non-idle and external ESR model steps.
///
/// Idle-state [`crate::EdgeKind::SystemTimer`] clock advances are intentionally
/// **not** budgeted here: bounding them with a countdown inside `StateKey`
/// freezes time once exhausted and lets a faulty timestamp-writing reconciler
/// falsely settle as `Converged` instead of `WriteLoop`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SchedulerBudgets {
    /// Budget for external user/mutator steps.
    pub user: usize,
    /// Budget for controller restart steps.
    pub restart: usize,
    /// Budget for fault-injection steps.
    pub fault: usize,
    /// Budget for advancing the clock while work is pending or paused.
    pub pending_work_clock_advance: usize,
    /// Budget for multi-step scheduled workflow triggers (`EdgeKind::User`).
    pub schedule_triggers: usize,
    /// Budget for non-clock-advancing timer/requeue steps.
    pub non_clock_timer_steps: usize,
}

/// Deduplicated FIFO workqueue scheduler with per-key deadlines, error backoff,
/// and finite step budgets.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct WorkqueueScheduler<K: Ord> {
    queue: VecDeque<K>,
    queued: BTreeSet<K>,
    deadlines: BTreeMap<K, u64>,
    error_backoff: BTreeSet<K>,
    budgets: SchedulerBudgets,
}

impl<K: Ord> WorkqueueScheduler<K> {
    /// Creates an empty scheduler initialized with `budgets`.
    pub fn new(budgets: SchedulerBudgets) -> Self {
        Self {
            queue: VecDeque::new(),
            queued: BTreeSet::new(),
            deadlines: BTreeMap::new(),
            error_backoff: BTreeSet::new(),
            budgets,
        }
    }

    /// Returns the remaining step budgets.
    pub fn budgets(&self) -> &SchedulerBudgets {
        &self.budgets
    }

    /// Enqueues `key` if not already present, returning `true` when newly added.
    pub fn enqueue(&mut self, key: K) -> bool
    where
        K: Clone,
    {
        if self.queued.insert(key.clone()) {
            self.queue.push_back(key);
            true
        } else {
            false
        }
    }

    /// Pops the next queued key in FIFO order and clears any error-backoff mark
    /// for that key.
    pub fn pop_next(&mut self) -> Option<K> {
        let key = self.queue.pop_front()?;
        self.queued.remove(&key);
        self.error_backoff.remove(&key);
        Some(key)
    }

    /// Returns `true` if at least one key is currently queued.
    pub fn has_queued(&self) -> bool {
        !self.queue.is_empty()
    }

    /// Sets or updates the timer deadline (in seconds) for `key`.
    pub fn set_deadline(&mut self, key: K, deadline_secs: u64)
    where
        K: Clone,
    {
        self.deadlines.insert(key, deadline_secs);
    }

    /// Clears any timer deadline and error-backoff mark for `key`.
    pub fn clear_deadline(&mut self, key: &K) {
        self.deadlines.remove(key);
        self.error_backoff.remove(key);
    }

    /// Records an error-backoff retry deadline for `key`.
    pub fn mark_error_retry(&mut self, key: K, retry_at_secs: u64)
    where
        K: Clone,
    {
        self.error_backoff.insert(key.clone());
        self.deadlines.insert(key, retry_at_secs);
    }

    /// Returns `true` if `key` is currently marked for error-backoff retry.
    pub fn is_in_error_backoff(&self, key: &K) -> bool {
        self.error_backoff.contains(key)
    }

    /// Returns the earliest pending deadline across all keys, if any.
    pub fn next_deadline(&self) -> Option<u64> {
        self.deadlines.values().copied().min()
    }

    /// Simulates a controller restart by flushing local queue, deadlines, and
    /// backoff state, then re-enqueuing `relist_keys` in order.
    pub fn on_controller_restart<I>(&mut self, relist_keys: I)
    where
        K: Clone,
        I: IntoIterator<Item = K>,
    {
        self.queue.clear();
        self.queued.clear();
        self.deadlines.clear();
        self.error_backoff.clear();
        for key in relist_keys {
            self.enqueue(key);
        }
    }

    /// Returns `true` when no keys are queued, no watch events are deliverable,
    /// and no in-flight request is paused.
    pub fn is_idle(&self, has_deliverable_watches: bool, has_paused_request: bool) -> bool {
        !self.has_queued() && !has_deliverable_watches && !has_paused_request
    }

    /// Returns `true` if an unbudgeted idle [`crate::EdgeKind::SystemTimer`]
    /// clock advance is allowed.
    ///
    /// This returns `true` **only** when the scheduler is completely idle and
    /// at least one deadline is pending.
    pub fn idle_clock_advance_allowed(
        &self,
        has_deliverable_watches: bool,
        has_paused_request: bool,
    ) -> bool {
        self.is_idle(has_deliverable_watches, has_paused_request) && self.next_deadline().is_some()
    }

    /// Returns `true` if a budgeted [`crate::EdgeKind::User`] clock advance is
    /// allowed while work is pending or paused.
    pub fn pending_work_clock_advance_allowed(
        &self,
        has_deliverable_watches: bool,
        has_paused_request: bool,
    ) -> bool {
        !self.is_idle(has_deliverable_watches, has_paused_request)
            && self.budgets.pending_work_clock_advance > 0
    }

    /// Consumes one unit of `pending_work_clock_advance` budget if available.
    pub fn consume_pending_work_clock_advance(&mut self) -> bool {
        decrement_budget(&mut self.budgets.pending_work_clock_advance)
    }

    /// Consumes one unit of `schedule_triggers` budget if available.
    pub fn consume_schedule_trigger(&mut self) -> bool {
        decrement_budget(&mut self.budgets.schedule_triggers)
    }

    /// Consumes one unit of `non_clock_timer_steps` budget if available.
    pub fn consume_non_clock_timer_step(&mut self) -> bool {
        decrement_budget(&mut self.budgets.non_clock_timer_steps)
    }

    /// Consumes one unit of `user` budget if available.
    pub fn consume_user(&mut self) -> bool {
        decrement_budget(&mut self.budgets.user)
    }

    /// Consumes one unit of `restart` budget if available.
    pub fn consume_restart(&mut self) -> bool {
        decrement_budget(&mut self.budgets.restart)
    }

    /// Consumes one unit of `fault` budget if available.
    pub fn consume_fault(&mut self) -> bool {
        decrement_budget(&mut self.budgets.fault)
    }
}

fn decrement_budget(budget: &mut usize) -> bool {
    if *budget > 0 {
        *budget -= 1;
        true
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_budgets() -> SchedulerBudgets {
        SchedulerBudgets {
            user: 2,
            restart: 1,
            fault: 1,
            pending_work_clock_advance: 2,
            schedule_triggers: 1,
            non_clock_timer_steps: 1,
        }
    }

    #[test]
    fn deduplicates_fifo_and_tracks_deadlines() {
        let mut sched = WorkqueueScheduler::new(sample_budgets());
        assert!(!sched.has_queued());
        assert!(sched.enqueue("a"));
        assert!(!sched.enqueue("a"));
        assert!(sched.enqueue("b"));
        assert!(sched.has_queued());

        sched.set_deadline("b", 50);
        sched.set_deadline("a", 20);
        assert_eq!(sched.next_deadline(), Some(20));

        sched.mark_error_retry("a", 10);
        assert!(sched.is_in_error_backoff(&"a"));
        assert_eq!(sched.next_deadline(), Some(10));

        assert_eq!(sched.pop_next(), Some("a"));
        assert!(!sched.is_in_error_backoff(&"a"));
        assert_eq!(sched.pop_next(), Some("b"));
        assert_eq!(sched.pop_next(), None);
        assert!(!sched.has_queued());

        sched.clear_deadline(&"a");
        assert_eq!(sched.next_deadline(), Some(50));
        sched.clear_deadline(&"b");
        assert_eq!(sched.next_deadline(), None);
    }

    #[test]
    fn restart_flushes_state_and_enqueues_relist_keys() {
        let mut sched = WorkqueueScheduler::new(sample_budgets());
        sched.enqueue("old");
        sched.set_deadline("old", 10);
        sched.mark_error_retry("err", 5);

        sched.on_controller_restart(["k1", "k2", "k1"]);
        assert_eq!(sched.next_deadline(), None);
        assert!(!sched.is_in_error_backoff(&"err"));
        assert_eq!(sched.pop_next(), Some("k1"));
        assert_eq!(sched.pop_next(), Some("k2"));
        assert_eq!(sched.pop_next(), None);
    }

    #[test]
    fn idle_and_pending_work_clock_advance_guards() {
        let mut sched = WorkqueueScheduler::new(sample_budgets());
        assert!(sched.is_idle(false, false));
        assert!(!sched.idle_clock_advance_allowed(false, false));
        assert!(!sched.pending_work_clock_advance_allowed(false, false));

        sched.set_deadline("a", 100);
        assert!(sched.idle_clock_advance_allowed(false, false));
        assert!(!sched.idle_clock_advance_allowed(true, false));
        assert!(!sched.idle_clock_advance_allowed(false, true));

        assert!(sched.pending_work_clock_advance_allowed(true, false));
        assert!(sched.pending_work_clock_advance_allowed(false, true));

        sched.enqueue("a");
        assert!(!sched.is_idle(false, false));
        assert!(!sched.idle_clock_advance_allowed(false, false));
        assert!(sched.pending_work_clock_advance_allowed(false, false));

        assert!(sched.consume_pending_work_clock_advance());
        assert!(sched.consume_pending_work_clock_advance());
        assert!(!sched.consume_pending_work_clock_advance());
        assert!(!sched.pending_work_clock_advance_allowed(false, false));
    }

    #[test]
    fn budget_consumers_decrement_to_zero() {
        let mut sched = WorkqueueScheduler::<&str>::new(sample_budgets());
        assert_eq!(sched.budgets().user, 2);
        assert!(sched.consume_user());
        assert!(sched.consume_user());
        assert!(!sched.consume_user());

        assert!(sched.consume_restart());
        assert!(!sched.consume_restart());

        assert!(sched.consume_fault());
        assert!(!sched.consume_fault());

        assert!(sched.consume_schedule_trigger());
        assert!(!sched.consume_schedule_trigger());

        assert!(sched.consume_non_clock_timer_step());
        assert!(!sched.consume_non_clock_timer_step());
    }
}
