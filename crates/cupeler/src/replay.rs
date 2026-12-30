//! Generic deterministic prefix-replay trait for non-`Clone` verification
//! harnesses.

use std::fmt::Debug;
use std::hash::Hash;

use crate::checker::Inconclusive;
use crate::graph::EdgeKind;

/// A non-`Clone` scenario explored by deterministic prefix replay without
/// requiring ESR's `Observable` or `mutated_server` hooks.
pub trait TraceWorld: Sync {
    /// Non-`Clone` harness reconstructed by [`Self::start`] on each thread.
    type Harness;
    /// Comparable state key identifying explored states.
    type Key: Clone + Debug + Eq + Hash + Send + Sync;
    /// Transition label/command type.
    type Step: Clone + Debug + PartialEq + Send + Sync;
    /// Effect payload recorded on every explored edge.
    type Effect: Clone + Debug + PartialEq + Send;

    /// Human-readable scenario name for diagnostics and reports.
    fn name(&self) -> &'static str;

    /// Maximum distinct states to explore before returning
    /// [`crate::InconclusiveReason::MaxStatesExceeded`].
    fn max_states(&self) -> usize;

    /// Builds a fresh initial harness for replaying a prefix.
    fn start(&self) -> Result<Self::Harness, Inconclusive>;

    /// Extracts the comparable key for `harness`.
    fn key(harness: &Self::Harness) -> Self::Key;

    /// Applies `step` to `harness` and returns its observed effect.
    fn apply(harness: &mut Self::Harness, step: &Self::Step) -> Result<Self::Effect, Inconclusive>;

    /// Returns steps enabled in `(prefix, key)` in deterministic order.
    ///
    /// **Soundness requirement:** prefix-replay explorers invoke `enabled` only
    /// with the first-discovered prefix for each `Key`; implementations MUST
    /// ensure the returned step list depends only on `key`.
    fn enabled(
        &self,
        prefix: &[Self::Step],
        key: &Self::Key,
    ) -> Result<Vec<Self::Step>, Inconclusive>;

    /// Classifies `step` as `User`, `System`, or `SystemTimer`.
    fn edge_kind(step: &Self::Step) -> EdgeKind;

    /// Formats `step` for `CheckEdge::label` (defaults to `format!("{step:?}")`).
    fn step_label(step: &Self::Step) -> String {
        format!("{step:?}")
    }

    /// Captures thread-local setup (for example, deliberate mutation/fault flags)
    /// from the calling thread and replays it before running tasks.
    ///
    /// The returned closure is `'static` (it must capture owned values rather
    /// than borrowing `self`). It is captured on the calling thread *before*
    /// spawning workers and invoked consistently on **both** single-thread
    /// (`threads == 1`) and multi-thread (`threads > 1`) paths so fault tests
    /// behave identically regardless of worker count. Called once per BFS level
    /// (negligible cost relative to prefix replay).
    fn worker_init(&self) -> Box<dyn Fn() + Send + Sync + 'static> {
        Box::new(|| {})
    }
}
