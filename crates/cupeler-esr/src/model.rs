//! Core model traits for bounded Eventually Stable Reconciliation (ESR) checks.
//!
//! Two traits cover the two common controller verification shapes:
//!
//! - [`EsrModel`] for cloneable state with an optional non-[`Clone`] execution
//!   [`Context`](EsrModel::Context) (for example `()` for pure sync models, or
//!   an async runtime/harness wrapper).
//! - [`ReplayWorld`] for non-[`Clone`] harnesses explored by deterministic
//!   prefix replay, optionally across multiple threads via
//!   [`crate::explore_replay_world_with_threads`].

use std::fmt::{Debug, Display};
use std::hash::Hash;

use crate::checker::Inconclusive;
use crate::graph::{EdgeKind, StepOutcome};

/// A cloneable state-machine model checked by [`crate::explore_model`],
/// [`crate::explore_model_with_context`], or
/// [`crate::explore_model_with_sleep_set`].
///
/// Implementations separate cloneable state (`Self`) from any reusable,
/// non-[`Clone`] execution harness ([`Self::Context`]) so shared handles or
/// runtimes are never shallow-cloned across explored states.
pub trait EsrModel: Clone {
    /// Non-cloned execution harness passed to [`Self::apply`] and clean-start
    /// oracle runs (for example, `()` for pure sync models or a reusable async
    /// harness).
    type Context;

    /// Transition label/command type.
    type Step: Clone + Eq + Debug;

    /// Typed, comparable state-key projection (equality merges states; hashing
    /// locates candidate buckets).
    type StateKey: Clone + Eq + Hash;

    /// Canonical observable value compared for Stability and Convergence.
    type Observable: Eq + Debug + Display;

    /// Computes the comparable state-key projection for `self`, or returns
    /// [`Inconclusive`] if the state cannot be soundly projected.
    fn state_key(&self) -> Result<Self::StateKey, Inconclusive>;

    /// Returns the canonical observable value for `self`.
    fn observable(&self) -> Self::Observable;

    /// Returns the steps enabled from `self` in deterministic order.
    fn enabled(&self) -> Vec<Self::Step>;

    /// Classifies `step` as user/environment, system, or system-timer work.
    fn edge_kind(step: &Self::Step) -> EdgeKind;

    /// Applies `step` and reports whether the step mutated authoritative state
    /// (used for Quietness / `WriteLoop` checks), or `Err(Inconclusive)` if a
    /// modeling gap, replay divergence, or projection error was encountered.
    fn apply(
        &mut self,
        ctx: &mut Self::Context,
        step: &Self::Step,
    ) -> Result<StepOutcome, Inconclusive>;

    /// Returns a fresh controller state started from sanitized inputs of `self`.
    fn prepare_clean_start(&self) -> Self;

    /// Optional invariant checked on every state in a closed resting SCC.
    fn check_resting_invariant(&self) -> Option<String> {
        None
    }

    /// Optional invariant checked eagerly on every reached state.
    fn check_safety_invariant(&self) -> Option<String> {
        None
    }
}

/// A non-[`Clone`] model explored by deterministic prefix replay via
/// [`crate::explore_replay_world`] or
/// [`crate::explore_replay_world_with_threads`].
pub trait ReplayWorld: Sync {
    /// Non-[`Clone`] execution harness reconstructed from [`Self::start`] for
    /// each replayed prefix.
    type Harness;

    /// Comparable state key identifying explored states.
    type Key: Clone + Debug + Eq + Hash + Send + Sync;

    /// Transition label/command type.
    type Step: Clone + Debug + PartialEq + Send + Sync;

    /// Transition effect recorded on graph edges.
    type Effect: Clone + Debug + PartialEq + Send;

    /// Canonical observable value compared for Stability and Convergence.
    type Observable: Eq + Debug + Display;

    /// Human-readable name of this replay world.
    fn name(&self) -> &'static str;

    /// Maximum number of distinct states to explore before returning
    /// [`crate::InconclusiveReason::MaxStatesExceeded`].
    fn max_states(&self) -> usize;

    /// Creates a fresh initial harness for replaying a prefix.
    fn start(&self) -> Result<Self::Harness, Inconclusive>;

    /// Returns the comparable key for the current state of `harness`.
    fn key(harness: &Self::Harness) -> Self::Key;

    /// Returns the canonical observable value for `harness`.
    fn observable(harness: &Self::Harness) -> Self::Observable;

    /// Applies `step` to `harness` and returns its recorded effect.
    fn apply(harness: &mut Self::Harness, step: &Self::Step) -> Result<Self::Effect, Inconclusive>;

    /// Returns the steps enabled from the state identified by `(prefix, key)`.
    fn enabled(
        &self,
        prefix: &[Self::Step],
        key: &Self::Key,
    ) -> Result<Vec<Self::Step>, Inconclusive>;

    /// Classifies `step` as user/environment, system, or system-timer work.
    fn edge_kind(step: &Self::Step) -> EdgeKind;

    /// Returns `true` if `effect` mutated authoritative server state.
    fn mutated_server(effect: &Self::Effect) -> bool;

    /// Returns `true` if a server mutation satisfies a declared periodic-write
    /// exemption and should not trigger `WriteLoop`.
    fn exempt_periodic_write(_effect: &Self::Effect) -> bool {
        false
    }

    /// Returns the expected clean-start observable for `harness`, or `None` for
    /// non-controller worlds (such as dataplane or protocol models) that check
    /// Termination, Quietness, Stability, and invariants without a clean-start
    /// oracle.
    fn clean_start_observable(&self, _harness: &Self::Harness) -> Option<Self::Observable> {
        None
    }

    /// Optional invariant checked on every state in a closed resting SCC.
    fn check_resting_invariant(_harness: &Self::Harness) -> Option<String> {
        None
    }

    /// Optional invariant checked eagerly on every reached state.
    fn check_safety_invariant(_harness: &Self::Harness) -> Option<String> {
        None
    }
}
