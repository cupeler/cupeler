//! Generic, zero-dependency (`std`-only) bounded state-space verification
//! library.
//!
//! `cupeler` provides four cohesive verification tools with zero external
//! dependencies and `#![forbid(unsafe_code)]`:
//!
//! - **MIP-0003 ESR verification** ([`model`], [`explore`], [`checker`],
//!   [`projection`], [`scheduler`]): checks termination, quietness, stability,
//!   clean-start convergence, and optional safety/resting invariants across any
//!   finite transition graph produced by an [`EsrModel`] or a non-`Clone`
//!   [`ReplayWorld`].
//! - **Generic trace-replay exploration** ([`replay`]): explores non-`Clone`
//!   harnesses via [`TraceWorld`] and deterministic prefix replay, returning
//!   the full [`Exploration`] graph (or partial [`ExploreError`] preserving
//!   `overflow_step`), plus bounded key-abstraction soundness checks
//!   ([`check_equal_futures`], [`assert_equal_futures`]).
//! - **Progress-after-inputs-stop verdicts** ([`progress`]): checks domain
//!   `is_good`, `edge_violation`, and `forbidden_at_rest` policies over a
//!   [`CheckGraph`] with flat `Result<(), ProgressError>`.
//! - **Deterministic OS-thread interleaving** ([`race`]): drives unmodified
//!   production code built on real `std::sync` primitives at named
//!   [`race::checkpoint`] points via thread-bound [`race::Gate`] /
//!   [`race::GateGuard`] and reaper-backed [`race::Stepped`] workers.
//!
//! # ESR Properties Verified
//!
//! 1. **Termination (no fairness assumption):** Every cycle of system edges
//!    lies inside a closed resting strongly connected component and includes at
//!    least one [`EdgeKind::SystemTimer`] edge.
//! 2. **Quietness:** No disallowed server-mutating system edge occurs inside a
//!    closed resting component (catching steady-state write loops even when the
//!    canonical observable stays constant).
//! 3. **Stability:** Every state within a closed resting component shares the
//!    same canonical observable.
//! 4. **Clean-Start Convergence:** Every state within a closed resting
//!    component matches the observable produced by a fresh controller run on
//!    sanitized inputs.
//! 5. **Invariants:** Optional eager safety invariants checked on every
//!    explored state and resting invariants checked on every closed resting
//!    state.

#![forbid(unsafe_code)]

pub mod checker;
pub mod explore;
pub mod graph;
pub mod hash;
pub mod model;
pub mod progress;
pub mod projection;
pub mod race;
pub mod replay;
pub mod scheduler;

pub use checker::{
    EsrOutcome, EsrReport, EsrViolation, Inconclusive, InconclusiveReason, PeriodicWriteCheck,
    PeriodicWriteRule, verify_check_graph, verify_check_graph_with_hooks,
};
pub use explore::{
    ExploreConfig, explore_model, explore_model_with_context, explore_replay_world,
    explore_replay_world_with_threads,
};
pub use graph::{
    CheckEdge, CheckGraph, CheckNode, Components, EdgeKind, EdgeRef, ShortestPaths, StepOutcome,
};
pub use hash::{DeterministicBuildHasher, DeterministicHasher};
pub use model::{EsrModel, ReplayWorld};
pub use progress::{ProgressCounterexample, ProgressError, ProgressFailure, check_progress};
pub use projection::{DeadlineRelation, RankTable, SmallDiffBucket, TimestampRelation};
pub use replay::{
    EqualFuturesConfig, EqualFuturesError, EqualFuturesReport, Exploration, ExploreError,
    TraceWorld, Transition, assert_equal_futures, check_equal_futures, explore_trace,
    explore_trace_with_threads, replay_trace, trace_successors,
};
pub use scheduler::{SchedulerBudgets, WorkqueueScheduler};
