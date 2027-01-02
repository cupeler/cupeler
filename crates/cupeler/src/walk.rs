//! Long random schedules for models too large to explore exhaustively.
//!
//! [`explore_model`](crate::explore_model) and
//! [`explore_trace`](crate::explore_trace) try *every* schedule of a small
//! world. A walk tries *one* long schedule of a world of any size: it follows
//! the caller's `choices`, then stops all user and environment input, lets the
//! system settle, and checks the same properties on the path it took.
//!
//! - [`walk_model`] and [`walk_model_with_context`] check an [`EsrModel`]
//!   against the ESR properties, including the clean-start oracle.
//! - [`walk_trace`] checks a [`TraceWorld`] (for example a dataplane or
//!   protocol harness) against a [`check_progress`](crate::check_progress)
//!   policy.
//!
//! # Choosing schedules
//!
//! `choices` are plain integers, so any generator can drive a walk without
//! `cupeler` depending on it. Each choice picks one of the steps enabled at
//! that point, modulo their count. In a [`proptest`] test, pass
//! `prop::collection::vec(any::<usize>(), 0..200)`: a failing schedule then
//! shrinks by dropping steps and by preferring earlier enabled steps. In a
//! `cargo fuzz` target, pass `data.iter().map(|&b| b.into())`.
//!
//! [`proptest`]: https://docs.rs/proptest
//!
//! # What a result means
//!
//! Every violation a walk reports is real: it comes from a concrete schedule,
//! and the exhaustive explorer would reject the same model given enough states.
//! A walk that returns `Ok` proves nothing beyond the one path it took. Use
//! exhaustive exploration for proof within a bound, and walks to search beyond
//! that bound.

use std::collections::HashMap;
use std::error::Error;
use std::fmt;

use crate::checker::{EsrViolation, InconclusiveReason, format_observable_pair};
use crate::explore::{ExploreConfig, next_system_step, run_clean_start_oracle};
use crate::graph::{EdgeKind, StepOutcome};
use crate::hash::DeterministicBuildHasher;
use crate::model::EsrModel;
use crate::progress::ProgressFailure;
use crate::replay::TraceWorld;

/// Completed walk returned by [`walk_model`] and [`walk_trace`].
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Walk<S, T> {
    /// Every step taken, in order: the chosen schedule followed by the system
    /// steps taken while settling.
    pub steps: Vec<S>,
    /// State reached once the system settled, for further assertions.
    pub settled: T,
}

/// Error returned by [`walk_model`] and [`walk_trace`].
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalkError<V> {
    /// The walk reached a concrete violation.
    Violation(V),
    /// The walk stopped without a verdict.
    Inconclusive {
        /// Labels of the steps taken before stopping.
        trace: Vec<String>,
        /// Why the walk stopped.
        reason: InconclusiveReason,
    },
}

impl<V: fmt::Display> fmt::Display for WalkError<V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Violation(violation) => violation.fmt(f),
            Self::Inconclusive { trace, reason } => {
                write!(f, "walk INCONCLUSIVE at trace {trace:?}: {reason}")
            }
        }
    }
}

impl<V: fmt::Debug + fmt::Display> Error for WalkError<V> {}

/// Progress violation reached by [`walk_trace`].
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgressViolation {
    /// Classification of the progress failure.
    pub failure: ProgressFailure,
    /// Labels of the steps leading to the failure, including the offending step
    /// for [`ProgressFailure::UnsafeStep`].
    pub trace: Vec<String>,
    /// Labels of the repeating steps for [`ProgressFailure::BadCycle`] and
    /// [`ProgressFailure::RestingEffect`].
    pub cycle: Vec<String>,
}

impl fmt::Display for ProgressViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            failure,
            trace,
            cycle,
        } = self;
        write!(f, "{failure:?} at trace {trace:?}")?;
        if !cycle.is_empty() {
            write!(f, " over cycle {cycle:?}")?;
        }
        Ok(())
    }
}

/// States visited while settling, used to recognize the first repeated key.
struct Settling<K> {
    visited: HashMap<K, usize, DeterministicBuildHasher>,
    max_states: usize,
}

impl<K: Eq + std::hash::Hash> Settling<K> {
    fn new(max_states: usize) -> Self {
        Self {
            visited: HashMap::with_hasher(DeterministicBuildHasher),
            max_states,
        }
    }

    /// Records `key`, returning the index of its earlier visit if it closes a
    /// cycle.
    fn visit(&mut self, key: K) -> Result<Option<usize>, InconclusiveReason> {
        if let Some(&first) = self.visited.get(&key) {
            return Ok(Some(first));
        }
        if self.visited.len() >= self.max_states {
            return Err(InconclusiveReason::MaxStatesExceeded {
                max_states: self.max_states,
            });
        }
        self.visited.insert(key, self.visited.len());
        Ok(None)
    }
}

/// Walks an [`EsrModel`] with `Context = ()`. See [`walk_model_with_context`].
///
/// # Errors
///
/// See [`walk_model_with_context`].
///
/// # Examples
///
/// ```
/// use cupeler::{EdgeKind, EsrModel, ExploreConfig, Inconclusive, StepOutcome, walk_model};
///
/// /// A controller that copies `desired` into `actual`.
/// #[derive(Clone, Debug)]
/// struct Copier {
///     desired: u64,
///     actual: u64,
/// }
///
/// impl EsrModel for Copier {
///     type Context = ();
///     type Step = &'static str;
///     type StateKey = (u64, u64);
///     type Observable = u64;
///
///     fn state_key(&self) -> Result<(u64, u64), Inconclusive> {
///         Ok((self.desired, self.actual))
///     }
///     fn observable(&self) -> u64 {
///         self.actual
///     }
///     fn enabled(&self) -> Vec<&'static str> {
///         let mut steps = vec!["edit"];
///         if self.actual != self.desired {
///             steps.push("reconcile");
///         }
///         steps
///     }
///     fn edge_kind(step: &&'static str) -> EdgeKind {
///         if *step == "edit" { EdgeKind::User } else { EdgeKind::System }
///     }
///     fn apply(&mut self, _: &mut (), step: &&'static str) -> Result<StepOutcome, Inconclusive> {
///         if *step == "edit" {
///             self.desired += 1; // unbounded, so exhaustive search never finishes
///             Ok(StepOutcome::no_op())
///         } else {
///             self.actual = self.desired;
///             Ok(StepOutcome::mutated())
///         }
///     }
///     fn prepare_clean_start(&self) -> Self {
///         Self { desired: self.desired, actual: 0 }
///     }
/// }
///
/// let choices = [0, 1, 0, 0];
/// let walk = walk_model(Copier { desired: 1, actual: 0 }, choices, ExploreConfig::default())?;
/// assert_eq!(walk.steps, ["edit", "reconcile", "edit", "edit", "reconcile"]);
/// assert_eq!(walk.settled.actual, 4);
/// # Ok::<(), cupeler::WalkError<cupeler::EsrViolation>>(())
/// ```
pub fn walk_model<M: EsrModel<Context = ()>>(
    initial: M,
    choices: impl IntoIterator<Item = usize>,
    cfg: ExploreConfig,
) -> Result<Walk<M::Step, M>, WalkError<EsrViolation>> {
    walk_model_with_context(initial, &mut (), choices, cfg)
}

/// Walks an [`EsrModel`] along `choices`, lets it settle, and checks ESR on the
/// path taken.
///
/// While settling, only system steps run, and [`EdgeKind::SystemTimer`] steps
/// run only when no [`EdgeKind::System`] step is enabled. Settling ends when no
/// system step is enabled or when a state key repeats. The walk then checks
/// termination, quietness, stability, resting invariants, and clean-start
/// convergence there. Safety invariants are checked after every step.
///
/// `cfg.max_states` bounds the distinct states visited while settling, and
/// `cfg.oracle_max_steps` bounds the clean-start run.
/// `cfg.check_bisimulation` has no effect, because a walk never merges states.
///
/// # Errors
///
/// Returns [`WalkError::Violation`] for a concrete ESR violation, whose node
/// IDs count the steps taken from the start of the walk. Returns
/// [`WalkError::Inconclusive`] if the model reports an
/// [`Inconclusive`](crate::Inconclusive) error or a bound in `cfg` is reached.
pub fn walk_model_with_context<M: EsrModel>(
    initial: M,
    ctx: &mut M::Context,
    choices: impl IntoIterator<Item = usize>,
    cfg: ExploreConfig,
) -> Result<Walk<M::Step, M>, WalkError<EsrViolation>> {
    let mut walk = ModelWalk {
        state: initial,
        steps: Vec::new(),
    };
    walk.check_safety()?;

    for choice in choices {
        let enabled = walk.state.enabled();
        if enabled.is_empty() {
            break;
        }
        walk.take(ctx, &enabled[choice % enabled.len()])?;
    }

    // `path[i]` is the i-th settling state and `outcomes[i]` the step leaving it.
    let prefix = walk.steps.len();
    let mut path = Vec::new();
    let mut outcomes = Vec::new();
    let mut settling = Settling::new(cfg.max_states);
    let rest_start = loop {
        let key = walk
            .state
            .state_key()
            .map_err(|err| walk.inconclusive(InconclusiveReason::ModelError(err)))?;
        if let Some(first) = settling
            .visit(key)
            .map_err(|reason| walk.inconclusive(reason))?
        {
            break first;
        }
        path.push(walk.state.clone());
        let enabled = walk.state.enabled();
        let Some(step) = next_system_step(&enabled, M::edge_kind) else {
            break path.len() - 1;
        };
        outcomes.push(walk.take(ctx, step)?);
    };

    let at = |i: usize| prefix + i;
    let cycle = &walk.steps[at(rest_start)..];
    let cycle_nodes = || (rest_start..path.len()).map(at).collect::<Vec<_>>();
    let trace_to = |i: usize| labels(&walk.steps[..at(i)]);

    if !cycle.is_empty() && cycle.iter().all(|s| M::edge_kind(s) == EdgeKind::System) {
        return Err(WalkError::Violation(EsrViolation::Livelock {
            trace: trace_to(rest_start),
            cycle_edges: labels(cycle),
            cycle_nodes: cycle_nodes(),
        }));
    }
    if let Some(i) = (rest_start..outcomes.len())
        .find(|&i| outcomes[i].mutated_server && !outcomes[i].exempt_periodic_write)
    {
        let to = if i + 1 < path.len() {
            i + 1
        } else {
            rest_start
        };
        return Err(WalkError::Violation(EsrViolation::WriteLoop {
            trace: trace_to(i),
            write_edge: format!("{:?}", walk.steps[at(i)]),
            from_node: at(i),
            to_node: at(to),
        }));
    }
    let observable = path[rest_start].observable();
    if path[rest_start..]
        .iter()
        .any(|s| s.observable() != observable)
    {
        return Err(WalkError::Violation(EsrViolation::UnstableRestingPlace {
            trace: trace_to(rest_start),
            cycle_nodes: cycle_nodes(),
        }));
    }
    for (i, state) in path.iter().enumerate().skip(rest_start) {
        if let Some(detail) = state.check_resting_invariant() {
            return Err(WalkError::Violation(EsrViolation::InvariantViolation {
                trace: trace_to(i),
                detail,
            }));
        }
    }
    for (i, state) in path.iter().enumerate().skip(rest_start) {
        let fresh = state.prepare_clean_start();
        let expected = fresh
            .state_key()
            .map_err(InconclusiveReason::ModelError)
            .and_then(|key| run_clean_start_oracle(fresh, key, ctx, cfg.oracle_max_steps))
            .map_err(|reason| walk.inconclusive(reason))?;
        if observable != expected {
            let (actual, expected) = format_observable_pair(&observable, &expected);
            return Err(WalkError::Violation(EsrViolation::OracleDivergence {
                trace: trace_to(i),
                actual,
                expected,
            }));
        }
    }

    Ok(Walk {
        steps: walk.steps,
        settled: walk.state,
    })
}

fn labels<S: fmt::Debug>(steps: &[S]) -> Vec<String> {
    steps.iter().map(|s| format!("{s:?}")).collect()
}

struct ModelWalk<M: EsrModel> {
    state: M,
    steps: Vec<M::Step>,
}

impl<M: EsrModel> ModelWalk<M> {
    fn take(
        &mut self,
        ctx: &mut M::Context,
        step: &M::Step,
    ) -> Result<StepOutcome, WalkError<EsrViolation>> {
        self.steps.push(step.clone());
        let outcome = self
            .state
            .apply(ctx, step)
            .map_err(|err| self.inconclusive(InconclusiveReason::ModelError(err)))?;
        self.check_safety()?;
        Ok(outcome)
    }

    fn check_safety(&self) -> Result<(), WalkError<EsrViolation>> {
        match self.state.check_safety_invariant() {
            None => Ok(()),
            Some(detail) => Err(WalkError::Violation(EsrViolation::InvariantViolation {
                trace: labels(&self.steps),
                detail,
            })),
        }
    }

    fn inconclusive(&self, reason: InconclusiveReason) -> WalkError<EsrViolation> {
        WalkError::Inconclusive {
            trace: labels(&self.steps),
            reason,
        }
    }
}

/// Walks a [`TraceWorld`] along `choices`, lets it settle, and checks a progress
/// policy on the path taken.
///
/// The policy has the same meaning as in
/// [`check_progress`](crate::check_progress), except that `is_good` receives the
/// state key instead of a node index:
///
/// - `edge_violation` is checked on every step
///   ([`ProgressFailure::UnsafeStep`]).
/// - Once input stops, system steps run until none is enabled or a key repeats.
///   The resting states must all satisfy `is_good`
///   ([`ProgressFailure::BadTerminal`] or [`ProgressFailure::BadCycle`]), and no
///   repeating step may satisfy `forbidden_at_rest`
///   ([`ProgressFailure::RestingEffect`]).
///
/// Unlike prefix-replay exploration, a walk runs one harness from start to end,
/// so its cost is linear in its length. [`TraceWorld::max_states`] bounds the
/// distinct states visited while settling.
///
/// # Errors
///
/// Returns [`WalkError::Violation`] for a concrete progress violation, and
/// [`WalkError::Inconclusive`] if the world reports an
/// [`Inconclusive`](crate::Inconclusive) error or does not settle within
/// [`TraceWorld::max_states`].
pub fn walk_trace<W: TraceWorld>(
    world: &W,
    choices: impl IntoIterator<Item = usize>,
    is_good: impl Fn(&W::Key) -> bool,
    edge_violation: impl Fn(&W::Effect) -> Option<String>,
    forbidden_at_rest: impl Fn(&W::Effect) -> bool,
) -> Result<Walk<W::Step, W::Harness>, WalkError<ProgressViolation>> {
    let step_labels = |steps: &[W::Step]| steps.iter().map(W::step_label).collect::<Vec<_>>();
    let violation = |failure, trace: &[W::Step], cycle: &[&[W::Step]]| {
        WalkError::Violation(ProgressViolation {
            failure,
            trace: step_labels(trace),
            cycle: cycle.iter().flat_map(|part| step_labels(part)).collect(),
        })
    };
    let inconclusive = |reason, steps: &[W::Step]| WalkError::Inconclusive {
        trace: step_labels(steps),
        reason,
    };
    let enabled = |steps: &[W::Step], key: &W::Key| {
        world
            .enabled(steps, key)
            .map_err(|err| inconclusive(InconclusiveReason::ModelError(err), steps))
    };
    let take = |harness: &mut W::Harness, steps: &mut Vec<W::Step>, step: &W::Step| {
        steps.push(step.clone());
        let effect = W::apply(harness, step)
            .map_err(|err| inconclusive(InconclusiveReason::ModelError(err), steps))?;
        match edge_violation(&effect) {
            None => Ok(effect),
            Some(detail) => Err(violation(
                ProgressFailure::UnsafeStep { detail },
                steps,
                &[],
            )),
        }
    };

    let mut steps = Vec::new();
    let mut harness = world
        .start()
        .map_err(|err| inconclusive(InconclusiveReason::ModelError(err), &steps))?;

    for choice in choices {
        let options = enabled(&steps, &W::key(&harness))?;
        if options.is_empty() {
            break;
        }
        take(&mut harness, &mut steps, &options[choice % options.len()])?;
    }

    // `good[i]` describes the i-th settling state and `effects[i]` the step
    // leaving it.
    let prefix = steps.len();
    let mut good = Vec::new();
    let mut effects = Vec::new();
    let mut settling = Settling::new(world.max_states());
    let cycle_start = loop {
        let key = W::key(&harness);
        if let Some(first) = settling
            .visit(key.clone())
            .map_err(|reason| inconclusive(reason, &steps))?
        {
            break Some(first);
        }
        good.push(is_good(&key));
        let options = enabled(&steps, &key)?;
        let Some(step) = next_system_step(&options, W::edge_kind) else {
            break None;
        };
        effects.push(take(&mut harness, &mut steps, step)?);
    };

    match cycle_start {
        None if good.last() == Some(&false) => {
            return Err(violation(ProgressFailure::BadTerminal, &steps, &[]));
        }
        None => {}
        Some(start) => {
            let bad = (start..good.len())
                .find(|&i| !good[i])
                .map(|i| (ProgressFailure::BadCycle, i))
                .or_else(|| {
                    (start..effects.len())
                        .find(|&i| forbidden_at_rest(&effects[i]))
                        .map(|i| (ProgressFailure::RestingEffect, i))
                });
            if let Some((failure, i)) = bad {
                let (before, from) = steps.split_at(prefix + i);
                return Err(violation(
                    failure,
                    before,
                    &[from, &before[prefix + start..]],
                ));
            }
        }
    }

    Ok(Walk {
        steps,
        settled: harness,
    })
}
