//! Bounded state-space explorers for [`EsrModel`] and [`ReplayWorld`].
//!
//! Features:
//! - Deterministic `HashMap` / `HashSet` storage using [`DeterministicBuildHasher`].
//! - Fail-closed propagation of [`crate::Inconclusive`] errors from `state_key()` and
//!   `apply()` as [`InconclusiveReason::ModelError`].
//! - Optional debug-mode one-step bisimulation check on `StateKey` merges
//!   ([`ExploreConfig::check_bisimulation`]).
//! - Clean-start oracle memoization keyed by `fresh.state_key()`.
//! - Optional sleep-set partial-order reduction via
//!   [`explore_model_with_sleep_set`] with runtime independence checks and
//!   [`CheckGraph::set_sleep_blocked`] stub marking.
//! - Deterministic BFS replay exploration (single- or multi-threaded via
//!   `std::thread::scope`) for non-[`Clone`] [`ReplayWorld`] harnesses.

use std::collections::{HashMap, HashSet, VecDeque};

use crate::checker::{
    EsrOutcome, EsrReport, EsrViolation, InconclusiveReason, verify_check_graph,
    verify_check_graph_with_hooks,
};
use crate::graph::{CheckGraph, EdgeKind, StepOutcome};
use crate::hash::DeterministicBuildHasher;
use crate::model::{EsrModel, ReplayWorld};

/// Exploration reduction mode for [`EsrModel`] search.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ReductionMode {
    /// Explore every enabled transition from every reachable state.
    #[default]
    Full,
    /// Enable sleep-set partial-order reduction when an independence predicate
    /// is supplied via [`explore_model_with_sleep_set`].
    SleepSet,
}

/// Configuration controlling bounded ESR exploration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExploreConfig {
    /// Maximum number of distinct states to discover before returning
    /// [`InconclusiveReason::MaxStatesExceeded`].
    pub max_states: usize,
    /// Maximum number of steps allowed per clean-start oracle evaluation before
    /// returning [`InconclusiveReason::OracleStepLimitExceeded`].
    pub oracle_max_steps: usize,
    /// Partial-order reduction mode.
    pub reduction: ReductionMode,
    /// When `true`, whenever a newly reached state merges with an existing
    /// `StateKey`, compare both states on `enabled()`, `observable()`, safety
    /// and resting invariant pass/fail status (`is_some()`), and every enabled
    /// step's full [`StepOutcome`] and successor `StateKey`.
    pub check_bisimulation: bool,
}

impl Default for ExploreConfig {
    fn default() -> Self {
        Self {
            max_states: 20_000,
            oracle_max_steps: 256,
            reduction: ReductionMode::Full,
            check_bisimulation: cfg!(debug_assertions),
        }
    }
}

/// Convenience explorer for [`EsrModel`] implementations with `Context = ()`.
pub fn explore_model<M: EsrModel<Context = ()>>(initial: M, cfg: ExploreConfig) -> EsrReport {
    explore_model_with_context(initial, &mut (), cfg)
}

/// Explores an [`EsrModel`] using a reusable, non-[`Clone`] execution context.
///
/// Note: if `cfg.reduction` is [`ReductionMode::SleepSet`], this entry point
/// conservatively treats all steps as dependent. Use
/// [`explore_model_with_sleep_set`] to supply a step independence predicate.
pub fn explore_model_with_context<M: EsrModel>(
    initial: M,
    ctx: &mut M::Context,
    cfg: ExploreConfig,
) -> EsrReport {
    explore_model_with_sleep_set(initial, ctx, cfg, |_, _| false)
}

/// Explores an [`EsrModel`] with optional sleep-set partial-order reduction.
///
/// When `cfg.reduction == ReductionMode::SleepSet`, enabled steps that are in
/// the current node's sleep set are skipped and the node is marked
/// `sleep_blocked = true` so the checker never mistakes a POR-pruned stub for a
/// resting place. Co-enabled pairs declared independent are verified at
/// runtime (propagating any `Err(Inconclusive)` as
/// [`InconclusiveReason::ModelError`]).
pub fn explore_model_with_sleep_set<M, I>(
    initial: M,
    ctx: &mut M::Context,
    cfg: ExploreConfig,
    independent: I,
) -> EsrReport
where
    M: EsrModel,
    I: Fn(&M::Step, &M::Step) -> bool,
{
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

    let use_sleep = cfg.reduction == ReductionMode::SleepSet;

    let mut visited: HashMap<M::StateKey, usize, DeterministicBuildHasher> =
        HashMap::with_hasher(DeterministicBuildHasher);
    let mut states: Vec<M> = Vec::new();
    let mut observables: Vec<String> = Vec::new();
    let mut safety_invariants: Vec<Option<String>> = Vec::new();
    let mut graph: CheckGraph<StepOutcome> = CheckGraph::new(0);
    let mut safety_violations: Vec<(SafetyOrigin, String)> = Vec::new();
    let mut sleep_sets: Vec<Vec<M::Step>> = Vec::new();
    let mut emitted_steps: Vec<Vec<bool>> = Vec::new();
    let mut queue: VecDeque<usize> = VecDeque::new();
    let mut in_queue: Vec<bool> = Vec::new();

    let init_id = graph.add_node();
    visited.insert(init_key, init_id);
    observables.push(initial.observable().to_string());
    let init_safety = initial.check_safety_invariant();
    if let Some(detail) = init_safety.clone() {
        safety_violations.push((SafetyOrigin::Node(init_id), detail));
    }
    safety_invariants.push(init_safety);
    let init_enabled = initial.enabled();
    emitted_steps.push(vec![false; init_enabled.len()]);
    sleep_sets.push(Vec::new());
    states.push(initial);
    queue.push_back(init_id);
    in_queue.push(true);

    while let Some(u) = queue.pop_front() {
        in_queue[u] = false;
        let enabled = states[u].enabled();
        if emitted_steps[u].len() < enabled.len() {
            emitted_steps[u].resize(enabled.len(), false);
        }

        let mut local_sleep = if use_sleep {
            sleep_sets[u].clone()
        } else {
            Vec::new()
        };
        let mut any_skipped = false;

        for (step_idx, step) in enabled.iter().enumerate() {
            if use_sleep && local_sleep.contains(step) {
                if !emitted_steps[u][step_idx] {
                    any_skipped = true;
                }
                continue;
            }

            if use_sleep {
                for prev in &local_sleep {
                    if enabled.contains(prev)
                        && independent(step, prev)
                        && let Err(reason) =
                            verify_runtime_independence(&states[u], ctx, prev, step)
                    {
                        return inconclusive_report(graph.nodes.len(), graph.edge_count(), reason);
                    }
                }
            }

            if emitted_steps[u][step_idx] {
                if use_sleep && !local_sleep.contains(step) {
                    local_sleep.push(step.clone());
                }
                continue;
            }

            let mut next = states[u].clone();
            let outcome = match next.apply(ctx, step) {
                Ok(out) => out,
                Err(err) => {
                    return inconclusive_report(
                        graph.nodes.len(),
                        graph.edge_count(),
                        InconclusiveReason::ModelError(err),
                    );
                }
            };
            let next_key = match next.state_key() {
                Ok(key) => key,
                Err(err) => {
                    return inconclusive_report(
                        graph.nodes.len(),
                        graph.edge_count(),
                        InconclusiveReason::ModelError(err),
                    );
                }
            };

            let step_label = format!("{step:?}");
            // Evaluate safety invariant on the concrete incoming successor
            // before StateKey deduplication so a merged key can never hide a
            // reached safety violation or lose the violating incoming edge.
            let next_safety = next.check_safety_invariant();

            let child_sleep: Vec<M::Step> = if use_sleep {
                local_sleep
                    .iter()
                    .filter(|s| independent(step, s))
                    .cloned()
                    .collect()
            } else {
                Vec::new()
            };

            let next_id = if let Some(&existing_id) = visited.get(&next_key) {
                if cfg.check_bisimulation
                    && let Err(reason) =
                        check_one_step_bisimulation(&next, &states[existing_id], existing_id, ctx)
                {
                    return inconclusive_report(graph.nodes.len(), graph.edge_count(), reason);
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

                if use_sleep {
                    let prev_len = sleep_sets[existing_id].len();
                    if prev_len > 0 {
                        sleep_sets[existing_id].retain(|s| child_sleep.contains(s));
                        if sleep_sets[existing_id].len() < prev_len && !in_queue[existing_id] {
                            queue.push_back(existing_id);
                            in_queue[existing_id] = true;
                        }
                    }
                }

                existing_id
            } else {
                if graph.nodes.len() >= cfg.max_states {
                    return inconclusive_report(
                        graph.nodes.len(),
                        graph.edge_count(),
                        InconclusiveReason::MaxStatesExceeded {
                            max_states: cfg.max_states,
                        },
                    );
                }
                let id = graph.add_node();
                visited.insert(next_key, id);
                observables.push(next.observable().to_string());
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
                let next_enabled_len = next.enabled().len();
                emitted_steps.push(vec![false; next_enabled_len]);
                sleep_sets.push(child_sleep);
                states.push(next);
                queue.push_back(id);
                in_queue.push(true);
                id
            };

            graph.add_edge(u, next_id, step_label, M::edge_kind(step), outcome);
            emitted_steps[u][step_idx] = true;

            if use_sleep && !local_sleep.contains(step) {
                local_sleep.push(step.clone());
            }
        }

        if use_sleep {
            graph.set_sleep_blocked(u, any_skipped);
        }
    }

    let mut oracle_memo: HashMap<M::StateKey, String, DeterministicBuildHasher> =
        HashMap::with_hasher(DeterministicBuildHasher);

    let report = verify_check_graph(
        &graph,
        |id| observables[id].clone(),
        |id| {
            let fresh = states[id].prepare_clean_start();
            let fresh_key = fresh.state_key().map_err(InconclusiveReason::ModelError)?;
            if let Some(cached) = oracle_memo.get(&fresh_key) {
                return Ok(cached.clone());
            }
            let expected =
                run_clean_start_oracle(fresh, fresh_key.clone(), ctx, cfg.oracle_max_steps)?;
            oracle_memo.insert(fresh_key, expected.clone());
            Ok(expected)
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

fn verify_runtime_independence<M: EsrModel>(
    state: &M,
    ctx: &mut M::Context,
    a: &M::Step,
    b: &M::Step,
) -> Result<(), InconclusiveReason> {
    let mut ab = state.clone();
    let out_a1 = ab.apply(ctx, a).map_err(InconclusiveReason::ModelError)?;
    let ab_enabled = ab.enabled();
    assert!(
        ab_enabled.contains(b),
        "sleep-set independence violation: step {a:?} disabled co-enabled step {b:?}"
    );
    let out_b1 = ab.apply(ctx, b).map_err(InconclusiveReason::ModelError)?;
    let key_ab = ab.state_key().map_err(InconclusiveReason::ModelError)?;

    let mut ba = state.clone();
    let out_b2 = ba.apply(ctx, b).map_err(InconclusiveReason::ModelError)?;
    let ba_enabled = ba.enabled();
    assert!(
        ba_enabled.contains(a),
        "sleep-set independence violation: step {b:?} disabled co-enabled step {a:?}"
    );
    let out_a2 = ba.apply(ctx, a).map_err(InconclusiveReason::ModelError)?;
    let key_ba = ba.state_key().map_err(InconclusiveReason::ModelError)?;

    assert!(
        key_ab == key_ba && out_a1 == out_a2 && out_b1 == out_b2,
        "sleep-set independence violation: steps {a:?} and {b:?} do not commute \
         (outcomes ab=({out_a1:?}, {out_b1:?}), ba=({out_a2:?}, {out_b2:?}))"
    );
    Ok(())
}

fn run_clean_start_oracle<M: EsrModel>(
    mut cur: M,
    mut cur_key: M::StateKey,
    ctx: &mut M::Context,
    max_steps: usize,
) -> Result<String, InconclusiveReason> {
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
                return Ok(cur.observable().to_string());
            }
            (t.clone(), true)
        } else {
            return Ok(cur.observable().to_string());
        };

        cur.apply(ctx, &chosen)
            .map_err(InconclusiveReason::ModelError)?;
        cur_key = cur.state_key().map_err(InconclusiveReason::ModelError)?;

        if is_timer && seen_timer_keys.contains(&cur_key) {
            return Ok(cur.observable().to_string());
        }
    }

    let remaining = cur.enabled();
    if remaining.iter().any(|s| M::edge_kind(s).is_system()) {
        Err(InconclusiveReason::OracleStepLimitExceeded { max_steps })
    } else {
        Ok(cur.observable().to_string())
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
    let max_states = world.max_states();
    if max_states == 0 {
        return inconclusive_report(
            0,
            0,
            InconclusiveReason::MaxStatesExceeded { max_states: 0 },
        );
    }

    let init_harness = match world.start() {
        Ok(h) => h,
        Err(err) => return inconclusive_report(0, 0, InconclusiveReason::ModelError(err)),
    };

    let init_key = W::key(&init_harness);
    let mut visited: HashMap<W::Key, usize, DeterministicBuildHasher> =
        HashMap::with_hasher(DeterministicBuildHasher);
    let mut keys: Vec<W::Key> = Vec::new();
    let mut prefixes: Vec<Vec<W::Step>> = Vec::new();
    let mut observables: Vec<String> = Vec::new();
    let mut resting_invariants: Vec<Option<String>> = Vec::new();
    let mut safety_invariants: Vec<Option<String>> = Vec::new();
    let mut safety_violations: Vec<(SafetyOrigin, String)> = Vec::new();
    let mut graph: CheckGraph<W::Effect> = CheckGraph::new(0);

    let init_id = graph.add_node();
    visited.insert(init_key.clone(), init_id);
    keys.push(init_key);
    prefixes.push(Vec::new());
    observables.push(W::observable(&init_harness).to_string());
    resting_invariants.push(W::check_resting_invariant(&init_harness));
    let init_safety = W::check_safety_invariant(&init_harness);
    if let Some(detail) = init_safety.clone() {
        safety_violations.push((SafetyOrigin::Node(init_id), detail));
    }
    safety_invariants.push(init_safety);

    let worker_count = threads.max(1);
    let mut frontier: Vec<usize> = vec![init_id];

    while !frontier.is_empty() {
        let mut tasks: Vec<(usize, W::Step)> = Vec::new();
        for &from_id in &frontier {
            let enabled = match world.enabled(&prefixes[from_id], &keys[from_id]) {
                Ok(steps) => steps,
                Err(err) => {
                    return inconclusive_report(
                        graph.nodes.len(),
                        graph.edge_count(),
                        InconclusiveReason::ModelError(err),
                    );
                }
            };
            for step in enabled {
                tasks.push((from_id, step));
            }
        }

        if tasks.is_empty() {
            break;
        }

        let results: Vec<Result<ReplayOutcome<W>, InconclusiveReason>> =
            if worker_count <= 1 || tasks.len() <= 1 {
                tasks
                    .iter()
                    .map(|(from_id, step)| replay_step(world, &prefixes[*from_id], step))
                    .collect()
            } else {
                let n = worker_count.min(tasks.len());
                let chunk_size = tasks.len().div_ceil(n);
                let prefixes_ref = &prefixes;
                let chunks: Vec<Vec<Result<ReplayOutcome<W>, InconclusiveReason>>> =
                    std::thread::scope(|scope| {
                        let mut handles = Vec::with_capacity(n);
                        for chunk in tasks.chunks(chunk_size) {
                            handles.push(scope.spawn(move || {
                                chunk
                                    .iter()
                                    .map(|(from_id, step)| {
                                        replay_step(world, &prefixes_ref[*from_id], step)
                                    })
                                    .collect::<Vec<_>>()
                            }));
                        }
                        handles
                            .into_iter()
                            .map(|h| h.join().expect("replay worker thread panicked"))
                            .collect()
                    });
                chunks.into_iter().flatten().collect()
            };

        let mut next_frontier = Vec::new();
        for ((from_id, step), res) in tasks.into_iter().zip(results) {
            let out = match res {
                Ok(out) => out,
                Err(reason) => {
                    return inconclusive_report(graph.nodes.len(), graph.edge_count(), reason);
                }
            };

            let step_label = format!("{step:?}");
            let out_safety = out.safety_invariant;

            let to_id = if let Some(&existing_id) = visited.get(&out.key) {
                if let Some(detail) = out_safety
                    && safety_invariants[existing_id].as_deref() != Some(detail.as_str())
                {
                    safety_violations.push((
                        SafetyOrigin::Incoming {
                            from: from_id,
                            label: step_label.clone(),
                        },
                        detail,
                    ));
                }
                existing_id
            } else {
                if graph.nodes.len() >= max_states {
                    return inconclusive_report(
                        graph.nodes.len(),
                        graph.edge_count(),
                        InconclusiveReason::MaxStatesExceeded { max_states },
                    );
                }
                let id = graph.add_node();
                let mut next_prefix = prefixes[from_id].clone();
                next_prefix.push(step.clone());
                visited.insert(out.key.clone(), id);
                keys.push(out.key);
                prefixes.push(next_prefix);
                observables.push(out.observable);
                resting_invariants.push(out.resting_invariant);
                if let Some(detail) = out_safety.clone() {
                    safety_violations.push((
                        SafetyOrigin::Incoming {
                            from: from_id,
                            label: step_label.clone(),
                        },
                        detail,
                    ));
                }
                safety_invariants.push(out_safety);
                next_frontier.push(id);
                id
            };

            graph.add_edge(from_id, to_id, step_label, W::edge_kind(&step), out.effect);
        }

        frontier = next_frontier;
    }

    let report = verify_check_graph_with_hooks(
        &graph,
        |effect| W::mutated_server(effect) && !W::exempt_periodic_write(effect),
        |id| observables[id].clone(),
        |id| {
            let mut harness = world.start().map_err(InconclusiveReason::ModelError)?;
            for step in &prefixes[id] {
                W::apply(&mut harness, step).map_err(InconclusiveReason::ModelError)?;
            }
            Ok(world
                .clean_start_observable(&harness)
                .map_or_else(|| observables[id].clone(), |o| o.to_string()))
        },
        |id| resting_invariants[id].clone(),
    );

    merge_safety_violations(&graph, report, safety_violations)
}

enum SafetyOrigin {
    Node(usize),
    Incoming { from: usize, label: String },
}

struct ReplayOutcome<W: ReplayWorld> {
    effect: W::Effect,
    key: W::Key,
    observable: String,
    resting_invariant: Option<String>,
    safety_invariant: Option<String>,
}

fn replay_step<W: ReplayWorld>(
    world: &W,
    prefix: &[W::Step],
    step: &W::Step,
) -> Result<ReplayOutcome<W>, InconclusiveReason> {
    let mut harness = world.start().map_err(InconclusiveReason::ModelError)?;
    for prev in prefix {
        W::apply(&mut harness, prev).map_err(InconclusiveReason::ModelError)?;
    }
    let effect = W::apply(&mut harness, step).map_err(InconclusiveReason::ModelError)?;
    Ok(ReplayOutcome {
        effect,
        key: W::key(&harness),
        observable: W::observable(&harness).to_string(),
        resting_invariant: W::check_resting_invariant(&harness),
        safety_invariant: W::check_safety_invariant(&harness),
    })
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

    merged.sort_by_key(|v| (v.trace().len(), format!("{v:?}")));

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
