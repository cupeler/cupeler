//! Bounded state-space explorers for [`EsrModel`] and [`ReplayWorld`].
//!
//! Features:
//! - Deterministic `HashMap` / `HashSet` storage using [`DeterministicBuildHasher`].
//! - Fail-closed propagation of [`crate::Inconclusive`] errors from `state_key()` and
//!   `apply()` as [`InconclusiveReason::ModelError`], while preserving any
//!   concrete violations already collected.
//! - Optional debug-mode one-step bisimulation check on `StateKey` merges
//!   ([`ExploreConfig::check_bisimulation`]), including safety/resting
//!   invariant pass/fail status and clean-start `StateKey` agreement.
//! - Typed [`Eq`] observable comparison (using `Display`/`Debug` only for
//!   diagnostics).
//! - Clean-start oracle memoization keyed by `fresh.state_key()`.
//! - Deterministic BFS replay exploration (single- or multi-threaded via
//!   `std::thread::scope`) for non-[`Clone`] [`ReplayWorld`] harnesses, with
//!   debug-mode observable and resting-invariant checks on merged keys.

use std::any::Any;
use std::collections::{HashMap, HashSet, VecDeque};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::checker::{
    EsrOutcome, EsrReport, EsrViolation, Inconclusive, InconclusiveReason, format_observable_pair,
    sort_violations, verify_check_graph_core,
};
use crate::graph::{CheckGraph, EdgeKind, StepOutcome};
use crate::hash::DeterministicBuildHasher;
use crate::model::{EsrModel, ReplayWorld};
use crate::replay::TraceWorld;

/// Configuration controlling bounded ESR exploration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExploreConfig {
    /// Maximum number of distinct states to discover before returning
    /// [`InconclusiveReason::MaxStatesExceeded`].
    pub max_states: usize,
    /// Maximum number of steps allowed per clean-start oracle evaluation before
    /// returning [`InconclusiveReason::OracleStepLimitExceeded`].
    pub oracle_max_steps: usize,
    /// When `true`, whenever a newly reached state merges with an existing
    /// `StateKey`, compare both states on `enabled()`, `observable()`, safety
    /// and resting invariant pass/fail status (`is_some()`),
    /// `prepare_clean_start().state_key()`, and every enabled step's full
    /// [`StepOutcome`] and successor `StateKey`.
    pub check_bisimulation: bool,
}

impl Default for ExploreConfig {
    fn default() -> Self {
        Self {
            max_states: 20_000,
            oracle_max_steps: 256,
            check_bisimulation: cfg!(debug_assertions),
        }
    }
}

/// Convenience explorer for [`EsrModel`] implementations with `Context = ()`.
pub fn explore_model<M: EsrModel<Context = ()>>(initial: M, cfg: ExploreConfig) -> EsrReport {
    explore_model_with_context(initial, &mut (), cfg)
}

/// Explores an [`EsrModel`] using a reusable, non-[`Clone`] execution context.
pub fn explore_model_with_context<M: EsrModel>(
    initial: M,
    ctx: &mut M::Context,
    cfg: ExploreConfig,
) -> EsrReport {
    if cfg.max_states == 0 {
        return inconclusive_report(
            0,
            0,
            InconclusiveReason::MaxStatesExceeded { max_states: 0 },
        );
    }

    let init_key = match initial.state_key() {
        Ok(key) => key,
        Err(err) => return inconclusive_report(0, 0, InconclusiveReason::ModelError(err)),
    };

    let mut visited: HashMap<M::StateKey, usize, DeterministicBuildHasher> =
        HashMap::with_hasher(DeterministicBuildHasher);
    let mut states: Vec<M> = Vec::new();
    let mut observables: Vec<M::Observable> = Vec::new();
    let mut safety_invariants: Vec<Option<String>> = Vec::new();
    let mut graph: CheckGraph<StepOutcome> = CheckGraph::new(0);
    let mut safety_violations: Vec<(SafetyOrigin, String)> = Vec::new();
    let mut queue: VecDeque<usize> = VecDeque::new();

    let init_id = graph.add_node();
    visited.insert(init_key, init_id);
    observables.push(initial.observable());
    let init_safety = initial.check_safety_invariant();
    if let Some(detail) = init_safety.clone() {
        safety_violations.push((SafetyOrigin::Node(init_id), detail));
    }
    safety_invariants.push(init_safety);
    states.push(initial);
    queue.push_back(init_id);

    while let Some(u) = queue.pop_front() {
        let enabled = states[u].enabled();

        for step in &enabled {
            let mut next = states[u].clone();
            let outcome = match next.apply(ctx, step) {
                Ok(out) => out,
                Err(err) => {
                    return finalize_early_inconclusive(
                        &graph,
                        InconclusiveReason::ModelError(err),
                        safety_violations,
                    );
                }
            };
            let next_key = match next.state_key() {
                Ok(key) => key,
                Err(err) => {
                    return finalize_early_inconclusive(
                        &graph,
                        InconclusiveReason::ModelError(err),
                        safety_violations,
                    );
                }
            };

            let step_label = format!("{step:?}");
            // Evaluate safety invariant on the concrete incoming successor
            // before StateKey deduplication so a merged key can never hide a
            // reached safety violation or lose the violating incoming edge.
            let next_safety = next.check_safety_invariant();

            let next_id = if let Some(&existing_id) = visited.get(&next_key) {
                if cfg.check_bisimulation
                    && let Err(reason) =
                        check_one_step_bisimulation(&next, &states[existing_id], existing_id, ctx)
                {
                    return finalize_early_inconclusive(&graph, reason, safety_violations);
                }

                if let Some(detail) = next_safety
                    && safety_invariants[existing_id].as_deref() != Some(detail.as_str())
                {
                    safety_violations.push((
                        SafetyOrigin::Incoming {
                            from: u,
                            label: step_label.clone(),
                        },
                        detail,
                    ));
                }

                existing_id
            } else {
                if graph.nodes.len() >= cfg.max_states {
                    if let Some(detail) = next_safety {
                        safety_violations.push((
                            SafetyOrigin::Incoming {
                                from: u,
                                label: step_label,
                            },
                            detail,
                        ));
                    }
                    return finalize_early_inconclusive(
                        &graph,
                        InconclusiveReason::MaxStatesExceeded {
                            max_states: cfg.max_states,
                        },
                        safety_violations,
                    );
                }
                let id = graph.add_node();
                visited.insert(next_key, id);
                observables.push(next.observable());
                if let Some(detail) = next_safety.clone() {
                    safety_violations.push((
                        SafetyOrigin::Incoming {
                            from: u,
                            label: step_label.clone(),
                        },
                        detail,
                    ));
                }
                safety_invariants.push(next_safety);
                states.push(next);
                queue.push_back(id);
                id
            };

            graph.add_edge(u, next_id, step_label, M::edge_kind(step), outcome);
        }
    }

    let mut oracle_memo: HashMap<M::StateKey, usize, DeterministicBuildHasher> =
        HashMap::with_hasher(DeterministicBuildHasher);
    let mut oracle_observables: Vec<M::Observable> = Vec::new();

    let report = verify_check_graph_core(
        &graph,
        |e| e.mutated_server && !e.exempt_periodic_write,
        |a, b| observables[a] == observables[b],
        |first, id| {
            let fresh = states[id].prepare_clean_start();
            let fresh_key = fresh.state_key().map_err(InconclusiveReason::ModelError)?;
            let expected_idx = if let Some(&cached_idx) = oracle_memo.get(&fresh_key) {
                cached_idx
            } else {
                let expected =
                    run_clean_start_oracle(fresh, fresh_key.clone(), ctx, cfg.oracle_max_steps)?;
                let idx = oracle_observables.len();
                oracle_observables.push(expected);
                oracle_memo.insert(fresh_key, idx);
                idx
            };
            let actual = &observables[first];
            let expected = &oracle_observables[expected_idx];
            if actual == expected {
                Ok(None)
            } else {
                Ok(Some(format_observable_pair(actual, expected)))
            }
        },
        |id| states[id].check_resting_invariant(),
    );

    merge_safety_violations(&graph, report, safety_violations)
}

fn check_one_step_bisimulation<M: EsrModel>(
    next: &M,
    rep: &M,
    existing_id: usize,
    ctx: &mut M::Context,
) -> Result<(), InconclusiveReason> {
    let next_enabled = next.enabled();
    let rep_enabled = rep.enabled();
    assert!(
        next_enabled == rep_enabled,
        "StateKey bisimulation violation at node {existing_id}: enabled steps differ \
         (new={next_enabled:?}, representative={rep_enabled:?})"
    );

    let next_obs = next.observable();
    let rep_obs = rep.observable();
    assert!(
        next_obs == rep_obs,
        "StateKey bisimulation violation at node {existing_id}: observables differ \
         (new={next_obs:?}, representative={rep_obs:?})"
    );

    // Compare pass/fail status (`is_some()`) rather than exact diagnostic text so
    // transient states whose failure strings format projected-out counters or
    // timestamps do not trigger spurious panics while every None vs Some(_)
    // mismatch is still caught.
    let next_safety = next.check_safety_invariant();
    let rep_safety = rep.check_safety_invariant();
    assert!(
        next_safety.is_some() == rep_safety.is_some(),
        "StateKey bisimulation violation at node {existing_id}: safety invariant differs \
         (new={next_safety:?}, representative={rep_safety:?})"
    );

    let next_resting = next.check_resting_invariant();
    let rep_resting = rep.check_resting_invariant();
    assert!(
        next_resting.is_some() == rep_resting.is_some(),
        "StateKey bisimulation violation at node {existing_id}: resting invariant differs \
         (new={next_resting:?}, representative={rep_resting:?})"
    );

    let next_clean_key = next
        .prepare_clean_start()
        .state_key()
        .map_err(InconclusiveReason::ModelError)?;
    let rep_clean_key = rep
        .prepare_clean_start()
        .state_key()
        .map_err(InconclusiveReason::ModelError)?;
    assert!(
        next_clean_key == rep_clean_key,
        "StateKey bisimulation violation at node {existing_id}: clean-start StateKey differs"
    );

    for step in &next_enabled {
        let mut next_clone = next.clone();
        let outcome_new = next_clone
            .apply(ctx, step)
            .map_err(InconclusiveReason::ModelError)?;
        let key_new = next_clone
            .state_key()
            .map_err(InconclusiveReason::ModelError)?;

        let mut rep_clone = rep.clone();
        let outcome_rep = rep_clone
            .apply(ctx, step)
            .map_err(InconclusiveReason::ModelError)?;
        let key_rep = rep_clone
            .state_key()
            .map_err(InconclusiveReason::ModelError)?;

        assert!(
            outcome_new == outcome_rep,
            "StateKey bisimulation violation at node {existing_id} on step {step:?}: \
             StepOutcome differs (new={outcome_new:?}, representative={outcome_rep:?})"
        );
        assert!(
            key_new == key_rep,
            "StateKey bisimulation violation at node {existing_id} on step {step:?}: \
             successor StateKey differs"
        );
    }

    Ok(())
}

fn run_clean_start_oracle<M: EsrModel>(
    mut cur: M,
    mut cur_key: M::StateKey,
    ctx: &mut M::Context,
    max_steps: usize,
) -> Result<M::Observable, InconclusiveReason> {
    let mut seen_timer_keys: HashSet<M::StateKey, DeterministicBuildHasher> =
        HashSet::with_hasher(DeterministicBuildHasher);

    for _ in 0..max_steps {
        let enabled = cur.enabled();
        let next_system = enabled.iter().find(|s| M::edge_kind(s) == EdgeKind::System);
        let (chosen, is_timer) = if let Some(s) = next_system {
            (s.clone(), false)
        } else if let Some(t) = enabled
            .iter()
            .find(|s| M::edge_kind(s) == EdgeKind::SystemTimer)
        {
            if !seen_timer_keys.insert(cur_key.clone()) {
                return Ok(cur.observable());
            }
            (t.clone(), true)
        } else {
            return Ok(cur.observable());
        };

        cur.apply(ctx, &chosen)
            .map_err(InconclusiveReason::ModelError)?;
        cur_key = cur.state_key().map_err(InconclusiveReason::ModelError)?;

        if is_timer && seen_timer_keys.contains(&cur_key) {
            return Ok(cur.observable());
        }
    }

    let remaining = cur.enabled();
    if remaining.iter().any(|s| M::edge_kind(s).is_system()) {
        Err(InconclusiveReason::OracleStepLimitExceeded { max_steps })
    } else {
        Ok(cur.observable())
    }
}

/// Explores a non-[`Clone`] [`ReplayWorld`] on a single thread using
/// deterministic BFS prefix replay.
pub fn explore_replay_world<W: ReplayWorld>(world: &W) -> EsrReport {
    explore_replay_world_with_threads(world, 1)
}

/// Explores a non-[`Clone`] [`ReplayWorld`] using deterministic BFS prefix
/// replay, optionally parallelizing per-frontier replays across `threads`
/// worker threads via [`std::thread::scope`].
///
/// Results from each BFS layer are merged strictly in `(depth, discovery_index,
/// step_index)` order so node IDs, edge ordering, and violation traces are
/// identical regardless of `threads`.
pub fn explore_replay_world_with_threads<W: ReplayWorld>(world: &W, threads: usize) -> EsrReport {
    let mut observer = ReplayObserver::<W>::new();
    match explore_bfs(world, threads, &mut observer) {
        BfsOutcome::Stopped(stopped) => {
            finalize_early_inconclusive(&stopped.graph, stopped.reason, observer.safety_violations)
        }
        BfsOutcome::Complete(done) => {
            let report = verify_check_graph_core(
                &done.graph,
                |effect| W::mutated_server(effect) && !W::exempt_periodic_write(effect),
                |a, b| observer.observables[a] == observer.observables[b],
                |first, id| {
                    let harness = replay_prefix(world, &done.prefixes[id], &done.keys[id])?;
                    match world.clean_start_observable(&harness) {
                        None => Ok(None),
                        Some(expected) => {
                            let actual = &observer.observables[first];
                            if actual == &expected {
                                Ok(None)
                            } else {
                                Ok(Some(format_observable_pair(actual, &expected)))
                            }
                        }
                    }
                },
                |id| observer.resting_invariants[id].clone(),
            );

            merge_safety_violations(&done.graph, report, observer.safety_violations)
        }
    }
}

/// Per-node / per-successor observation hook for [`explore_bfs`].
pub(crate) trait BfsObserver<W: TraceWorld> {
    type Obs: Send;

    fn observe(harness: &W::Harness) -> Self::Obs;
    fn on_root(&mut self, root_id: usize, obs: Self::Obs);
    fn on_merge(&mut self, from_id: usize, step_label: &str, existing_id: usize, obs: Self::Obs);
    fn on_new_node(&mut self, from_id: usize, step_label: &str, new_id: usize, obs: Self::Obs);
    fn on_overflow(&mut self, from_id: usize, step_label: String, obs: Self::Obs);
}

#[allow(dead_code)] // Fields are consumed by Phase 2's ExploreError::overflow_step.
pub(crate) struct BfsTransition<W: TraceWorld> {
    pub(crate) step: W::Step,
    pub(crate) effect: W::Effect,
    pub(crate) to: W::Key,
}

#[allow(dead_code)] // `steps` is consumed by Phase 2's Exploration<W>.
pub(crate) struct BfsComplete<W: TraceWorld> {
    pub(crate) graph: CheckGraph<W::Effect>,
    pub(crate) keys: Vec<W::Key>,
    pub(crate) prefixes: Vec<Vec<W::Step>>,
    pub(crate) steps: Vec<Vec<W::Step>>,
}

#[allow(dead_code)] // `keys`, `steps`, and `overflow_step` are consumed by Phase 2's ExploreError<W>.
pub(crate) struct BfsStopped<W: TraceWorld> {
    pub(crate) reason: InconclusiveReason,
    pub(crate) graph: CheckGraph<W::Effect>,
    pub(crate) keys: Vec<W::Key>,
    pub(crate) steps: Vec<Vec<W::Step>>,
    pub(crate) overflow_step: Option<(usize, BfsTransition<W>)>,
}

pub(crate) enum BfsOutcome<W: TraceWorld> {
    Complete(BfsComplete<W>),
    Stopped(BfsStopped<W>),
}

enum BfsTask<S> {
    Step { from_id: usize, step: S },
    ValidateNode(usize),
}

struct BfsStepResult<W: TraceWorld, Obs> {
    effect: W::Effect,
    key: W::Key,
    obs: Obs,
}

enum BfsTaskSuccess<W: TraceWorld, Obs> {
    Step(BfsStepResult<W, Obs>),
    Validated,
}

type PanicPayload = Box<dyn Any + Send>;
type WorkerResult<W, Obs> = (
    Option<PanicPayload>,
    Vec<(usize, TaskOutcome<BfsTaskSuccess<W, Obs>>)>,
);

enum TaskOutcome<T> {
    Ok(T),
    Err(InconclusiveReason),
    Panic(PanicPayload),
}

pub(crate) fn replay_prefix<W: TraceWorld>(
    world: &W,
    prefix: &[W::Step],
    expected: &W::Key,
) -> Result<W::Harness, InconclusiveReason> {
    let mut harness = world.start().map_err(InconclusiveReason::ModelError)?;
    for prev in prefix {
        W::apply(&mut harness, prev).map_err(InconclusiveReason::ModelError)?;
    }
    let observed = W::key(&harness);
    if observed != *expected {
        return Err(InconclusiveReason::ModelError(Inconclusive(format!(
            "divergent replay of {prefix:?}: expected {expected:?}, observed {observed:?}"
        ))));
    }
    Ok(harness)
}

pub(crate) fn explore_bfs<W: TraceWorld, O: BfsObserver<W>>(
    world: &W,
    threads: usize,
    observer: &mut O,
) -> BfsOutcome<W> {
    let max_states = world.max_states();
    if max_states == 0 {
        return BfsOutcome::Stopped(BfsStopped {
            reason: InconclusiveReason::MaxStatesExceeded { max_states: 0 },
            graph: CheckGraph::new(0),
            keys: Vec::new(),
            steps: Vec::new(),
            overflow_step: None,
        });
    }

    let init_harness = match world.start() {
        Ok(h) => h,
        Err(err) => {
            return BfsOutcome::Stopped(BfsStopped {
                reason: InconclusiveReason::ModelError(err),
                graph: CheckGraph::new(0),
                keys: Vec::new(),
                steps: Vec::new(),
                overflow_step: None,
            });
        }
    };

    let init_key = W::key(&init_harness);
    let init_obs = O::observe(&init_harness);
    let mut visited: HashMap<W::Key, usize, DeterministicBuildHasher> =
        HashMap::with_hasher(DeterministicBuildHasher);
    let mut keys: Vec<W::Key> = Vec::new();
    let mut prefixes: Vec<Vec<W::Step>> = Vec::new();
    let mut steps: Vec<Vec<W::Step>> = Vec::new();
    let mut graph: CheckGraph<W::Effect> = CheckGraph::new(0);

    let init_id = graph.add_node();
    visited.insert(init_key.clone(), init_id);
    keys.push(init_key);
    prefixes.push(Vec::new());
    steps.push(Vec::new());
    observer.on_root(init_id, init_obs);

    let mut frontier: Vec<usize> = vec![init_id];

    while !frontier.is_empty() {
        let mut tasks: Vec<BfsTask<W::Step>> = Vec::new();
        for &from_id in &frontier {
            let enabled = match world.enabled(&prefixes[from_id], &keys[from_id]) {
                Ok(enabled) => enabled,
                Err(err) => {
                    return BfsOutcome::Stopped(BfsStopped {
                        reason: InconclusiveReason::ModelError(err),
                        graph,
                        keys,
                        steps,
                        overflow_step: None,
                    });
                }
            };
            if enabled.is_empty() {
                // Re-validate terminal nodes once so key-visible divergent
                // replay into a terminal state is still caught.
                tasks.push(BfsTask::ValidateNode(from_id));
            } else {
                for step in enabled {
                    tasks.push(BfsTask::Step { from_id, step });
                }
            }
        }

        if tasks.is_empty() {
            break;
        }

        let results = run_bfs_level(world, &prefixes, &keys, &tasks, threads, O::observe);

        let mut next_frontier = Vec::new();
        for (task, res) in tasks.into_iter().zip(results) {
            let val = match res {
                Ok(val) => val,
                Err(reason) => {
                    return BfsOutcome::Stopped(BfsStopped {
                        reason,
                        graph,
                        keys,
                        steps,
                        overflow_step: None,
                    });
                }
            };

            let (from_id, step, out) = match (task, val) {
                (BfsTask::ValidateNode(_), BfsTaskSuccess::Validated) => continue,
                (BfsTask::Step { from_id, step }, BfsTaskSuccess::Step(out)) => {
                    (from_id, step, out)
                }
                _ => unreachable!("BFS task and outcome variant mismatch"),
            };

            let step_label = W::step_label(&step);
            let to_id = if let Some(&existing_id) = visited.get(&out.key) {
                observer.on_merge(from_id, &step_label, existing_id, out.obs);
                existing_id
            } else {
                if graph.nodes.len() >= max_states {
                    observer.on_overflow(from_id, step_label, out.obs);
                    return BfsOutcome::Stopped(BfsStopped {
                        reason: InconclusiveReason::MaxStatesExceeded { max_states },
                        graph,
                        keys,
                        steps,
                        overflow_step: Some((
                            from_id,
                            BfsTransition {
                                step,
                                effect: out.effect,
                                to: out.key,
                            },
                        )),
                    });
                }
                let id = graph.add_node();
                let mut next_prefix = prefixes[from_id].clone();
                next_prefix.push(step.clone());
                visited.insert(out.key.clone(), id);
                keys.push(out.key);
                prefixes.push(next_prefix);
                steps.push(Vec::new());
                observer.on_new_node(from_id, &step_label, id, out.obs);
                next_frontier.push(id);
                id
            };

            steps[from_id].push(step.clone());
            graph.add_edge(from_id, to_id, step_label, W::edge_kind(&step), out.effect);
        }

        frontier = next_frontier;
    }

    BfsOutcome::Complete(BfsComplete {
        graph,
        keys,
        prefixes,
        steps,
    })
}

fn run_bfs_level<W, Obs, F>(
    world: &W,
    prefixes: &[Vec<W::Step>],
    keys: &[W::Key],
    tasks: &[BfsTask<W::Step>],
    threads: usize,
    observe: F,
) -> Vec<Result<BfsTaskSuccess<W, Obs>, InconclusiveReason>>
where
    W: TraceWorld,
    Obs: Send,
    F: Fn(&W::Harness) -> Obs + Sync,
{
    let task_count = tasks.len();
    let worker_count = threads.max(1).min(task_count);
    let init = world.worker_init();

    let mut init_panics: Vec<Option<PanicPayload>> = Vec::with_capacity(worker_count);
    let mut outcomes: Vec<Option<TaskOutcome<BfsTaskSuccess<W, Obs>>>> =
        (0..task_count).map(|_| None).collect();

    if worker_count == 1 {
        if let Err(payload) = catch_unwind(AssertUnwindSafe(&init)) {
            init_panics.push(Some(payload));
        } else {
            init_panics.push(None);
            for (idx, task) in tasks.iter().enumerate() {
                let outcome = match catch_unwind(AssertUnwindSafe(|| {
                    run_bfs_task(world, prefixes, keys, task, &observe)
                })) {
                    Ok(Ok(val)) => TaskOutcome::Ok(val),
                    Ok(Err(reason)) => TaskOutcome::Err(reason),
                    Err(payload) => TaskOutcome::Panic(payload),
                };
                outcomes[idx] = Some(outcome);
            }
        }
    } else {
        let next_task = AtomicUsize::new(0);
        let next_ref = &next_task;
        let init_ref = &init;
        let observe_ref = &observe;

        let worker_results: Vec<WorkerResult<W, Obs>> = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(worker_count);
            for _ in 0..worker_count {
                handles.push(scope.spawn(move || {
                    if let Err(payload) = catch_unwind(AssertUnwindSafe(init_ref)) {
                        return (Some(payload), Vec::new());
                    }
                    let mut local = Vec::new();
                    loop {
                        let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                        let Some(task) = tasks.get(idx) else {
                            return (None, local);
                        };
                        let outcome = match catch_unwind(AssertUnwindSafe(|| {
                            run_bfs_task(world, prefixes, keys, task, observe_ref)
                        })) {
                            Ok(Ok(val)) => TaskOutcome::Ok(val),
                            Ok(Err(reason)) => TaskOutcome::Err(reason),
                            Err(payload) => TaskOutcome::Panic(payload),
                        };
                        local.push((idx, outcome));
                    }
                }));
            }
            handles
                .into_iter()
                .map(|h| {
                    h.join()
                        .expect("replay worker thread panicked outside catch_unwind")
                })
                .collect()
        });

        for (init_err, local) in worker_results {
            init_panics.push(init_err);
            for (idx, outcome) in local {
                outcomes[idx] = Some(outcome);
            }
        }
    }

    // 1. Lowest worker index's worker_init panic takes precedence over everything.
    if let Some(payload) = init_panics.into_iter().flatten().next() {
        resume_unwind(payload);
    }

    // 2. Lowest task index's task panic takes precedence over any Err(InconclusiveReason).
    let mut results = Vec::with_capacity(task_count);
    for slot in outcomes {
        match slot.expect("every BFS task index must have an outcome") {
            TaskOutcome::Panic(payload) => resume_unwind(payload),
            TaskOutcome::Ok(val) => results.push(Ok(val)),
            TaskOutcome::Err(reason) => results.push(Err(reason)),
        }
    }

    results
}

fn run_bfs_task<W, Obs, F>(
    world: &W,
    prefixes: &[Vec<W::Step>],
    keys: &[W::Key],
    task: &BfsTask<W::Step>,
    observe: &F,
) -> Result<BfsTaskSuccess<W, Obs>, InconclusiveReason>
where
    W: TraceWorld,
    F: Fn(&W::Harness) -> Obs,
{
    match task {
        BfsTask::ValidateNode(from_id) => {
            let _harness = replay_prefix(world, &prefixes[*from_id], &keys[*from_id])?;
            Ok(BfsTaskSuccess::Validated)
        }
        BfsTask::Step { from_id, step } => {
            let mut harness = replay_prefix(world, &prefixes[*from_id], &keys[*from_id])?;
            let effect = W::apply(&mut harness, step).map_err(InconclusiveReason::ModelError)?;
            Ok(BfsTaskSuccess::Step(BfsStepResult {
                effect,
                key: W::key(&harness),
                obs: observe(&harness),
            }))
        }
    }
}

enum SafetyOrigin {
    Node(usize),
    Incoming { from: usize, label: String },
}

struct ReplayObs<W: ReplayWorld> {
    observable: W::Observable,
    resting_invariant: Option<String>,
    safety_invariant: Option<String>,
}

struct ReplayObserver<W: ReplayWorld> {
    observables: Vec<W::Observable>,
    resting_invariants: Vec<Option<String>>,
    safety_invariants: Vec<Option<String>>,
    safety_violations: Vec<(SafetyOrigin, String)>,
}

impl<W: ReplayWorld> ReplayObserver<W> {
    fn new() -> Self {
        Self {
            observables: Vec::new(),
            resting_invariants: Vec::new(),
            safety_invariants: Vec::new(),
            safety_violations: Vec::new(),
        }
    }
}

impl<W: ReplayWorld> BfsObserver<W> for ReplayObserver<W> {
    type Obs = ReplayObs<W>;

    fn observe(harness: &W::Harness) -> Self::Obs {
        ReplayObs {
            observable: W::observable(harness),
            resting_invariant: W::check_resting_invariant(harness),
            safety_invariant: W::check_safety_invariant(harness),
        }
    }

    fn on_root(&mut self, root_id: usize, obs: Self::Obs) {
        self.observables.push(obs.observable);
        self.resting_invariants.push(obs.resting_invariant);
        if let Some(detail) = obs.safety_invariant.clone() {
            self.safety_violations
                .push((SafetyOrigin::Node(root_id), detail));
        }
        self.safety_invariants.push(obs.safety_invariant);
    }

    fn on_merge(&mut self, from_id: usize, step_label: &str, existing_id: usize, obs: Self::Obs) {
        assert!(
            obs.observable == self.observables[existing_id],
            "ReplayWorld key merge violation at node {existing_id}: observables differ \
             (new={:?}, representative={:?})",
            obs.observable,
            self.observables[existing_id]
        );
        assert!(
            obs.resting_invariant.is_some() == self.resting_invariants[existing_id].is_some(),
            "ReplayWorld key merge violation at node {existing_id}: resting invariant \
             differs (new={:?}, representative={:?})",
            obs.resting_invariant,
            self.resting_invariants[existing_id]
        );

        if let Some(detail) = obs.safety_invariant
            && self.safety_invariants[existing_id].as_deref() != Some(detail.as_str())
        {
            self.safety_violations.push((
                SafetyOrigin::Incoming {
                    from: from_id,
                    label: step_label.to_owned(),
                },
                detail,
            ));
        }
    }

    fn on_new_node(&mut self, from_id: usize, step_label: &str, _new_id: usize, obs: Self::Obs) {
        self.observables.push(obs.observable);
        self.resting_invariants.push(obs.resting_invariant);
        if let Some(detail) = obs.safety_invariant.clone() {
            self.safety_violations.push((
                SafetyOrigin::Incoming {
                    from: from_id,
                    label: step_label.to_owned(),
                },
                detail,
            ));
        }
        self.safety_invariants.push(obs.safety_invariant);
    }

    fn on_overflow(&mut self, from_id: usize, step_label: String, obs: Self::Obs) {
        if let Some(detail) = obs.safety_invariant {
            self.safety_violations.push((
                SafetyOrigin::Incoming {
                    from: from_id,
                    label: step_label,
                },
                detail,
            ));
        }
    }
}

fn finalize_early_inconclusive<E>(
    graph: &CheckGraph<E>,
    reason: InconclusiveReason,
    safety_violations: Vec<(SafetyOrigin, String)>,
) -> EsrReport {
    merge_safety_violations(
        graph,
        inconclusive_report(graph.nodes.len(), graph.edge_count(), reason),
        safety_violations,
    )
}

fn merge_safety_violations<E>(
    graph: &CheckGraph<E>,
    report: EsrReport,
    safety_violations: Vec<(SafetyOrigin, String)>,
) -> EsrReport {
    if safety_violations.is_empty() {
        return report;
    }

    let paths = graph.shortest_paths();
    let mut merged: Vec<EsrViolation> = safety_violations
        .into_iter()
        .map(|(origin, detail)| {
            let trace = match origin {
                SafetyOrigin::Node(node) => graph
                    .labels(&paths.path_to(node))
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                SafetyOrigin::Incoming { from, label } => {
                    let mut trace: Vec<String> = graph
                        .labels(&paths.path_to(from))
                        .into_iter()
                        .map(str::to_owned)
                        .collect();
                    trace.push(label);
                    trace
                }
            };
            EsrViolation::InvariantViolation { trace, detail }
        })
        .collect();

    if let EsrOutcome::Violations(mut existing) = report.outcome {
        merged.append(&mut existing);
    }

    sort_violations(&mut merged);

    EsrReport {
        states: report.states,
        edges: report.edges,
        resting_components: report.resting_components,
        outcome: EsrOutcome::Violations(merged),
    }
}

fn inconclusive_report(states: usize, edges: usize, reason: InconclusiveReason) -> EsrReport {
    EsrReport {
        states,
        edges,
        resting_components: 0,
        outcome: EsrOutcome::Inconclusive {
            states,
            edges,
            reason,
        },
    }
}
