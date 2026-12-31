//! Generic deterministic prefix-replay exploration and key-abstraction
//! soundness checking for non-`Clone` verification harnesses.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, VecDeque};
use std::error::Error;
use std::fmt::{self, Debug, Display};
use std::hash::Hash;
use std::num::NonZero;

use crate::checker::{Inconclusive, InconclusiveReason};
use crate::explore::{BfsObserver, BfsOutcome, explore_bfs};
use crate::graph::{CheckGraph, EdgeKind, EdgeRef};
use crate::hash::DeterministicBuildHasher;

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
    /// [`InconclusiveReason::MaxStatesExceeded`].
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
    /// ensure the returned step list depends only on `key` (otherwise merging
    /// is unsound beyond the depth checked by [`check_equal_futures`]).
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
    /// spawning workers and invoked consistently on the calling thread (for
    /// root `start()`, `enabled()`, and clean-start oracle replays) as well as
    /// on both single-thread (`threads == 1`) and multi-thread (`threads > 1`)
    /// worker paths so fault tests behave identically regardless of worker
    /// count.
    ///
    /// Requirements and lifecycle notes:
    /// - The closure must be **idempotent**: it runs once on the calling thread
    ///   before spawning workers and once per BFS level on each worker (and on
    ///   the calling thread when `threads == 1`).
    /// - Side effects on the calling thread **persist** after exploration
    ///   returns, so implementations should capture and replay existing state
    ///   rather than hardcoding constants that differ from the caller.
    /// - Neither [`replay_trace`] nor [`trace_successors`] calls `worker_init`;
    ///   callers replaying a counterexample on another thread must install
    ///   any required thread-local state themselves.
    fn worker_init(&self) -> Box<dyn Fn() + Send + Sync + 'static> {
        Box::new(|| {})
    }
}

/// A single transition produced by replaying one enabled step from a state.
pub struct Transition<W: TraceWorld> {
    /// Step executed from the source state.
    pub step: W::Step,
    /// Effect observed while executing `step`.
    pub effect: W::Effect,
    /// Target state key reached after applying `step`.
    pub to: W::Key,
}

impl<W: TraceWorld> Clone for Transition<W> {
    fn clone(&self) -> Self {
        Self {
            step: self.step.clone(),
            effect: self.effect.clone(),
            to: self.to.clone(),
        }
    }
}

impl<W: TraceWorld> Debug for Transition<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Transition")
            .field("step", &self.step)
            .field("effect", &self.effect)
            .field("to", &self.to)
            .finish()
    }
}

impl<W: TraceWorld> PartialEq for Transition<W> {
    fn eq(&self, other: &Self) -> bool {
        self.step == other.step && self.effect == other.effect && self.to == other.to
    }
}

impl<W: TraceWorld> Eq for Transition<W>
where
    W::Step: Eq,
    W::Effect: Eq,
{
}

/// Complete (or partial, inside [`ExploreError`]) transition graph produced by
/// [`explore_trace`].
///
/// Node `n` has key `keys[n]`, and `steps[n][i]` corresponds to
/// `graph.nodes[n].edges[i]`.
pub struct Exploration<W: TraceWorld> {
    /// Explored transition graph rooted at node `0`.
    pub graph: CheckGraph<W::Effect>,
    /// Comparable state key for each node index.
    pub keys: Vec<W::Key>,
    /// Step sequence aligned 1:1 with `graph.nodes[n].edges`.
    pub steps: Vec<Vec<W::Step>>,
}

impl<W: TraceWorld> Clone for Exploration<W> {
    fn clone(&self) -> Self {
        Self {
            graph: self.graph.clone(),
            keys: self.keys.clone(),
            steps: self.steps.clone(),
        }
    }
}

impl<W: TraceWorld> Debug for Exploration<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Exploration")
            .field("graph", &self.graph)
            .field("keys", &self.keys)
            .field("steps", &self.steps)
            .finish()
    }
}

impl<W: TraceWorld> PartialEq for Exploration<W> {
    fn eq(&self, other: &Self) -> bool {
        self.graph == other.graph && self.keys == other.keys && self.steps == other.steps
    }
}

impl<W: TraceWorld> Eq for Exploration<W>
where
    W::Step: Eq,
    W::Effect: Eq,
{
}

impl<W: TraceWorld> Exploration<W> {
    /// Returns the total number of directed edges in this exploration graph.
    #[must_use]
    pub fn edge_count(&self) -> usize {
        self.graph.edge_count()
    }

    /// Iterates every explored edge as `(from_key, step, effect, to_key)`.
    pub fn edges(&self) -> impl Iterator<Item = (&W::Key, &W::Step, &W::Effect, &W::Key)> {
        self.graph
            .nodes
            .iter()
            .enumerate()
            .flat_map(move |(node_id, node)| {
                node.edges
                    .iter()
                    .zip(&self.steps[node_id])
                    .map(move |(edge, step)| {
                        (&self.keys[node_id], step, &edge.effect, &self.keys[edge.to])
                    })
            })
    }

    /// Resolves a slice of [`EdgeRef`]s into their cloned [`TraceWorld::Step`]
    /// sequence.
    #[must_use]
    pub fn steps_of(&self, edges: &[EdgeRef]) -> Vec<W::Step> {
        edges
            .iter()
            .map(|&(node, index)| self.steps[node][index].clone())
            .collect()
    }
}

/// Returned by [`explore_trace`] when exploration stops early (`max_states` or
/// model error).
///
/// **Usage constraint:** do **not** pass `err.partial.graph` to
/// [`check_progress`](crate::progress::check_progress) — unexpanded frontier
/// nodes have no outgoing edges, causing false `BadTerminal` violations or
/// false `Ok(())` results on truncated graphs. Only eager `UnsafeStep` checks
/// are sound on a partial graph; use [`ExploreError::first_unsafe_step`].
#[non_exhaustive]
pub struct ExploreError<W: TraceWorld> {
    /// Reason exploration stopped before finishing.
    pub reason: InconclusiveReason,
    /// Partial graph holding exactly the nodes and edges merged strictly before
    /// the lowest failing task index.
    pub partial: Exploration<W>,
    /// The transition `(from_node, transition)` that exceeded `max_states`,
    /// when `reason` is [`InconclusiveReason::MaxStatesExceeded`]. Preserved
    /// separately because no target node exists in `partial.graph`.
    pub overflow_step: Option<(usize, Transition<W>)>,
}

impl<W: TraceWorld> Clone for ExploreError<W> {
    fn clone(&self) -> Self {
        Self {
            reason: self.reason.clone(),
            partial: self.partial.clone(),
            overflow_step: self.overflow_step.clone(),
        }
    }
}

impl<W: TraceWorld> Debug for ExploreError<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExploreError")
            .field("reason", &self.reason)
            .field("partial", &self.partial)
            .field("overflow_step", &self.overflow_step)
            .finish()
    }
}

impl<W: TraceWorld> PartialEq for ExploreError<W> {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason
            && self.partial == other.partial
            && self.overflow_step == other.overflow_step
    }
}

impl<W: TraceWorld> Eq for ExploreError<W>
where
    W::Step: Eq,
    W::Effect: Eq,
{
}

impl<W: TraceWorld> Display for ExploreError<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "exploration stopped ({}): {} state(s), {} edge(s)",
            self.reason,
            self.partial.graph.nodes.len(),
            self.partial.edge_count(),
        )?;
        if let Some((from, ref tr)) = self.overflow_step {
            write!(f, ", overflow step from node {from}: {:?}", tr.step)?;
        }
        Ok(())
    }
}

impl<W: TraceWorld> Error for ExploreError<W> {}

impl<W: TraceWorld> ExploreError<W> {
    /// Scans reachable edges in `self.partial.graph` **plus**
    /// `self.overflow_step` for the closest eager `UnsafeStep` violation
    /// without treating unexpanded frontier nodes as terminal states.
    ///
    /// Breaks ties deterministically by `(distance(from), from, edge_index)`.
    #[must_use]
    pub fn first_unsafe_step(
        &self,
        edge_violation: impl Fn(&W::Effect) -> Option<String>,
    ) -> Option<(Vec<W::Step>, String)> {
        if self.partial.graph.nodes.is_empty() {
            return None;
        }
        let paths = self.partial.graph.shortest_paths();

        type UnsafeCandidate = ((usize, usize, usize), Option<usize>, String);
        let mut best: Option<UnsafeCandidate> =
            crate::progress::closest_edge_violation(&self.partial.graph, &paths, &edge_violation)
                .map(|(from, idx, detail)| ((paths.distance(from), from, idx), Some(idx), detail));

        if let Some((from, ref tr)) = self.overflow_step
            && paths.is_reachable(from)
            && let Some(detail) = edge_violation(&tr.effect)
        {
            let rank = (
                paths.distance(from),
                from,
                self.partial.graph.nodes[from].edges.len(),
            );
            if best.as_ref().is_none_or(|(b, _, _)| rank < *b) {
                best = Some((rank, None, detail));
            }
        }

        let ((_, from, _), edge_idx, detail) = best?;
        let mut trace = self.partial.steps_of(&paths.path_to(from));
        match edge_idx {
            Some(idx) => trace.push(self.partial.steps[from][idx].clone()),
            None => {
                if let Some((_, ref tr)) = self.overflow_step {
                    trace.push(tr.step.clone());
                }
            }
        }
        Some((trace, detail))
    }
}

/// Replays `steps` against a fresh harness from `world` and asserts the
/// resulting key equals `expected`.
///
/// Fails closed with [`Inconclusive`] containing `"divergent replay ..."` if
/// the observed key does not match `expected`.
pub fn replay_trace<W: TraceWorld>(
    world: &W,
    steps: &[W::Step],
    expected: &W::Key,
) -> Result<W::Harness, Inconclusive> {
    let mut harness = world.start()?;
    for step in steps {
        W::apply(&mut harness, step)?;
    }
    let observed = W::key(&harness);
    if observed != *expected {
        return Err(Inconclusive(format!(
            "divergent replay of {steps:?}: expected {expected:?}, observed {observed:?}"
        )));
    }
    Ok(harness)
}

pub(crate) struct ReplayedStep<W: TraceWorld> {
    pub(crate) harness: W::Harness,
    pub(crate) effect: W::Effect,
    pub(crate) to: W::Key,
}

/// Replays `prefix` and verifies `expected_key`, then applies `step` and
/// returns the resulting harness, effect, and successor key.
pub(crate) fn replay_step<W: TraceWorld>(
    world: &W,
    prefix: &[W::Step],
    expected_key: &W::Key,
    step: &W::Step,
) -> Result<ReplayedStep<W>, Inconclusive> {
    let mut harness = replay_trace(world, prefix, expected_key)?;
    let effect = W::apply(&mut harness, step)?;
    let to = W::key(&harness);
    Ok(ReplayedStep {
        harness,
        effect,
        to,
    })
}

fn trace_enabled_successors<W: TraceWorld>(
    world: &W,
    prefix: &[W::Step],
    key: &W::Key,
    enabled: Vec<W::Step>,
) -> Result<Vec<Transition<W>>, Inconclusive> {
    let mut out = Vec::with_capacity(enabled.len());
    for step in enabled {
        let replayed = replay_step(world, prefix, key, &step)?;
        out.push(Transition {
            step,
            effect: replayed.effect,
            to: replayed.to,
        });
    }
    Ok(out)
}

/// Replays every step enabled at `(prefix, key)` and returns the resulting
/// transitions in deterministic `enabled` order.
pub fn trace_successors<W: TraceWorld>(
    world: &W,
    prefix: &[W::Step],
    key: &W::Key,
) -> Result<Vec<Transition<W>>, Inconclusive> {
    let enabled = world.enabled(prefix, key)?;
    trace_enabled_successors(world, prefix, key, enabled)
}

/// Explores `world` using `std::thread::available_parallelism()` worker threads.
pub fn explore_trace<W: TraceWorld>(world: &W) -> Result<Exploration<W>, ExploreError<W>> {
    let threads = std::thread::available_parallelism().map_or(1, NonZero::get);
    explore_trace_with_threads(world, threads)
}

struct NoopObserver;

impl<W: TraceWorld> BfsObserver<W> for NoopObserver {
    type Obs = ();

    fn observe(_harness: &W::Harness) -> Self::Obs {}
    fn on_root(&mut self, _root_id: usize, _obs: Self::Obs) {}
    fn on_merge(
        &mut self,
        _from_id: usize,
        _step_label: &str,
        _existing_id: usize,
        _obs: Self::Obs,
    ) {
    }
    fn on_new_node(&mut self, _from_id: usize, _step_label: &str, _new_id: usize, _obs: Self::Obs) {
    }
    fn on_overflow(&mut self, _from_id: usize, _step_label: String, _obs: Self::Obs) {}
}

/// Explores `world` with an explicit worker count.
///
/// For any `threads >= 1`, the output graph, node IDs, edge order, first
/// reported `Err`, [`ExploreError::partial`] (holding **exactly** the nodes and
/// edges merged strictly before the lowest failing task index),
/// [`ExploreError::overflow_step`] (the lowest-index overflow transition), and
/// lowest-index **indexed task** panic payload are identical.
pub fn explore_trace_with_threads<W: TraceWorld>(
    world: &W,
    threads: usize,
) -> Result<Exploration<W>, ExploreError<W>> {
    match explore_bfs(world, threads, &mut NoopObserver) {
        BfsOutcome::Complete(done) => Ok(Exploration {
            graph: done.graph,
            keys: done.keys,
            steps: done.steps,
        }),
        BfsOutcome::Stopped(stopped) => Err(ExploreError {
            reason: stopped.reason,
            partial: stopped.partial,
            overflow_step: stopped.overflow_step,
        }),
    }
}

/// Configuration for [`check_equal_futures`] and [`assert_equal_futures`].
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EqualFuturesConfig {
    /// Maximum prefix depth (inclusive) to evaluate in the unmerged trace tree.
    pub max_depth: usize,
    /// Maximum number of transitions to evaluate before returning
    /// [`EqualFuturesError::TransitionLimitExceeded`].
    pub max_transitions: usize,
    /// Minimum number of key revisits required to pass (defaults to `1`).
    pub min_revisits: usize,
}

impl EqualFuturesConfig {
    /// Creates a config with `min_revisits = 1` so `max_depth = 0` or a
    /// revisit-free tree cannot vacuously pass.
    #[must_use]
    pub const fn new(max_depth: usize, max_transitions: usize) -> Self {
        Self {
            max_depth,
            max_transitions,
            min_revisits: 1,
        }
    }
}

/// Summary statistics returned when [`check_equal_futures`] succeeds.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EqualFuturesReport {
    /// Distinct state keys whose outgoing transitions were recorded.
    pub keys_seen: usize,
    /// Number of revisits to already-seen keys that matched their recorded futures.
    pub revisits: usize,
    /// Total outgoing transitions evaluated across the unmerged trace tree.
    pub transitions_checked: usize,
}

/// Error returned by [`check_equal_futures`].
#[non_exhaustive]
pub enum EqualFuturesError<W: TraceWorld> {
    /// Underlying replay or model hook returned an inconclusive error.
    Inconclusive(InconclusiveReason),
    /// Evaluating the next node would exceed `max_transitions`.
    TransitionLimitExceeded {
        /// Configured transition cap that was exceeded.
        max_transitions: usize,
    },
    /// Completed within bounds but observed fewer key revisits than required.
    InsufficientRevisits {
        /// Revisits actually observed.
        revisits: usize,
        /// Minimum revisits required by [`EqualFuturesConfig::min_revisits`].
        min_revisits: usize,
    },
    /// A revisit to `key` along `prefix` exposed different `(Step, Effect, Key)`
    /// transitions than the first discovery of `key`.
    DivergentFutures {
        /// Over-merged state key.
        key: W::Key,
        /// Trace prefix reaching the divergent revisit.
        prefix: Vec<W::Step>,
        /// Transitions observed on the first visit to `key`.
        expected: Vec<(W::Step, W::Effect, W::Key)>,
        /// Transitions observed on the divergent revisit to `key`.
        observed: Vec<(W::Step, W::Effect, W::Key)>,
    },
}

impl<W: TraceWorld> Clone for EqualFuturesError<W> {
    fn clone(&self) -> Self {
        match self {
            Self::Inconclusive(reason) => Self::Inconclusive(reason.clone()),
            Self::TransitionLimitExceeded { max_transitions } => Self::TransitionLimitExceeded {
                max_transitions: *max_transitions,
            },
            Self::InsufficientRevisits {
                revisits,
                min_revisits,
            } => Self::InsufficientRevisits {
                revisits: *revisits,
                min_revisits: *min_revisits,
            },
            Self::DivergentFutures {
                key,
                prefix,
                expected,
                observed,
            } => Self::DivergentFutures {
                key: key.clone(),
                prefix: prefix.clone(),
                expected: expected.clone(),
                observed: observed.clone(),
            },
        }
    }
}

impl<W: TraceWorld> Debug for EqualFuturesError<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inconclusive(reason) => f.debug_tuple("Inconclusive").field(reason).finish(),
            Self::TransitionLimitExceeded { max_transitions } => f
                .debug_struct("TransitionLimitExceeded")
                .field("max_transitions", max_transitions)
                .finish(),
            Self::InsufficientRevisits {
                revisits,
                min_revisits,
            } => f
                .debug_struct("InsufficientRevisits")
                .field("revisits", revisits)
                .field("min_revisits", min_revisits)
                .finish(),
            Self::DivergentFutures {
                key,
                prefix,
                expected,
                observed,
            } => f
                .debug_struct("DivergentFutures")
                .field("key", key)
                .field("prefix", prefix)
                .field("expected", expected)
                .field("observed", observed)
                .finish(),
        }
    }
}

impl<W: TraceWorld> PartialEq for EqualFuturesError<W> {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Inconclusive(a), Self::Inconclusive(b)) => a == b,
            (
                Self::TransitionLimitExceeded { max_transitions: a },
                Self::TransitionLimitExceeded { max_transitions: b },
            ) => a == b,
            (
                Self::InsufficientRevisits {
                    revisits: r1,
                    min_revisits: m1,
                },
                Self::InsufficientRevisits {
                    revisits: r2,
                    min_revisits: m2,
                },
            ) => r1 == r2 && m1 == m2,
            (
                Self::DivergentFutures {
                    key: k1,
                    prefix: p1,
                    expected: e1,
                    observed: o1,
                },
                Self::DivergentFutures {
                    key: k2,
                    prefix: p2,
                    expected: e2,
                    observed: o2,
                },
            ) => k1 == k2 && p1 == p2 && e1 == e2 && o1 == o2,
            _ => false,
        }
    }
}

impl<W: TraceWorld> Eq for EqualFuturesError<W>
where
    W::Step: Eq,
    W::Effect: Eq,
{
}

impl<W: TraceWorld> Display for EqualFuturesError<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inconclusive(reason) => write!(f, "equal-futures check inconclusive: {reason}"),
            Self::TransitionLimitExceeded { max_transitions } => {
                write!(
                    f,
                    "equal-futures check exceeded max_transitions ({max_transitions})"
                )
            }
            Self::InsufficientRevisits {
                revisits,
                min_revisits,
            } => write!(
                f,
                "equal-futures check observed {revisits} revisit(s), fewer than required min_revisits ({min_revisits})"
            ),
            Self::DivergentFutures {
                key,
                prefix,
                expected,
                observed,
            } => write!(
                f,
                "divergent futures for key {key:?} after prefix {prefix:?}: expected {expected:?}, observed {observed:?}"
            ),
        }
    }
}

impl<W: TraceWorld> Error for EqualFuturesError<W> {}

/// Walks the unmerged trace tree up to `config.max_depth` (bounded by
/// `config.max_transitions`) and verifies that every revisit to the same `Key`
/// exposes identical `(Step, Effect, NextKey)` futures.
///
/// Passing provides bounded *evidence* for the key abstraction up to
/// `max_depth`, not a proof that merges beyond `max_depth` are sound.
pub fn check_equal_futures<W: TraceWorld>(
    world: &W,
    config: EqualFuturesConfig,
) -> Result<EqualFuturesReport, EqualFuturesError<W>> {
    let init = world.worker_init();
    init();

    let init_harness = world
        .start()
        .map_err(|e| EqualFuturesError::Inconclusive(InconclusiveReason::ModelError(e)))?;
    let init_key = W::key(&init_harness);

    type FutureList<W> = Vec<(
        <W as TraceWorld>::Step,
        <W as TraceWorld>::Effect,
        <W as TraceWorld>::Key,
    )>;
    let mut seen: HashMap<W::Key, FutureList<W>, DeterministicBuildHasher> =
        HashMap::with_hasher(DeterministicBuildHasher);
    let mut queue: VecDeque<(Vec<W::Step>, W::Key)> = VecDeque::from([(Vec::new(), init_key)]);
    let mut revisits = 0usize;
    let mut transitions_checked = 0usize;

    while let Some((prefix, key)) = queue.pop_front() {
        let enabled = world
            .enabled(&prefix, &key)
            .map_err(|e| EqualFuturesError::Inconclusive(InconclusiveReason::ModelError(e)))?;
        if enabled.len() > config.max_transitions.saturating_sub(transitions_checked) {
            return Err(EqualFuturesError::TransitionLimitExceeded {
                max_transitions: config.max_transitions,
            });
        }
        transitions_checked += enabled.len();

        let successors = trace_enabled_successors(world, &prefix, &key, enabled)
            .map_err(|e| EqualFuturesError::Inconclusive(InconclusiveReason::ModelError(e)))?;

        let observed: Vec<(W::Step, W::Effect, W::Key)> = successors
            .iter()
            .map(|t| (t.step.clone(), t.effect.clone(), t.to.clone()))
            .collect();

        match seen.entry(key.clone()) {
            Entry::Vacant(slot) => {
                slot.insert(observed);
            }
            Entry::Occupied(slot) => {
                let expected = slot.get();
                if expected != &observed {
                    return Err(EqualFuturesError::DivergentFutures {
                        key,
                        prefix,
                        expected: expected.clone(),
                        observed,
                    });
                }
                revisits += 1;
            }
        }

        if prefix.len() < config.max_depth {
            for t in successors {
                let mut next_prefix = prefix.clone();
                next_prefix.push(t.step);
                queue.push_back((next_prefix, t.to));
            }
        }
    }

    if revisits < config.min_revisits {
        return Err(EqualFuturesError::InsufficientRevisits {
            revisits,
            min_revisits: config.min_revisits,
        });
    }

    Ok(EqualFuturesReport {
        keys_seen: seen.len(),
        revisits,
        transitions_checked,
    })
}

/// Convenience panicking wrapper returning [`EqualFuturesReport`].
///
/// # Panics
///
/// Panics with the diagnostic message from [`EqualFuturesError`] if
/// [`check_equal_futures`] returns `Err`.
pub fn assert_equal_futures<W: TraceWorld>(
    world: &W,
    config: EqualFuturesConfig,
) -> EqualFuturesReport {
    match check_equal_futures(world, config) {
        Ok(report) => report,
        Err(err) => panic!("equal-futures check failed for {}: {err}", world.name()),
    }
}
