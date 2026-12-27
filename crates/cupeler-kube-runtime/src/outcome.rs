//! Reconciliation outcome type with conversion into `kube::runtime::controller::Action`.

use std::time::Duration;

use kube::runtime::controller::Action;

/// Outcome returned by a controller reconciliation step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReconcileOutcome {
    /// Wait for the next watch event on the object or its owned resources.
    AwaitChange,
    /// Requeue immediately (`Duration::ZERO`).
    RequeueImmediate,
    /// Requeue after the given duration.
    RequeueAfter(Duration),
}

impl ReconcileOutcome {
    /// Returns [`Self::RequeueAfter`] with `secs` clamped to at least `1`.
    #[must_use]
    pub const fn requeue_after_secs(secs: u64) -> Self {
        Self::RequeueAfter(Duration::from_secs(if secs == 0 { 1 } else { secs }))
    }
}

impl From<ReconcileOutcome> for Action {
    fn from(outcome: ReconcileOutcome) -> Self {
        match outcome {
            ReconcileOutcome::AwaitChange => Self::await_change(),
            ReconcileOutcome::RequeueImmediate => Self::requeue(Duration::ZERO),
            ReconcileOutcome::RequeueAfter(duration) => Self::requeue(duration),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_outcomes_to_kube_action() {
        assert_eq!(
            Action::from(ReconcileOutcome::AwaitChange),
            Action::await_change()
        );
        assert_eq!(
            Action::from(ReconcileOutcome::RequeueImmediate),
            Action::requeue(Duration::ZERO)
        );
        assert_eq!(
            Action::from(ReconcileOutcome::RequeueAfter(Duration::from_secs(30))),
            Action::requeue(Duration::from_secs(30))
        );
        assert_eq!(
            ReconcileOutcome::requeue_after_secs(0),
            ReconcileOutcome::RequeueAfter(Duration::from_secs(1))
        );
        assert_eq!(
            ReconcileOutcome::requeue_after_secs(12),
            ReconcileOutcome::RequeueAfter(Duration::from_secs(12))
        );
    }
}
