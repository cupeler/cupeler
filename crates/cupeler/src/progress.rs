//! Generic progress-after-inputs-stop verdict over a complete [`CheckGraph`].
//!
//! Unlike MIP-0003 ESR ([`crate::checker`]), progress checking asks whether
//! every continuation of system edges eventually reaches a `good` state and
//! stays good once environment/user edges stop. See CIP-0002 §3.4 for the full
//! comparison matrix and per-consumer `forbidden_at_rest` policies.

use std::error::Error;
use std::fmt;

use crate::checker::Inconclusive;
use crate::graph::{CheckEdge, CheckGraph, EdgeRef, ShortestPaths};

/// Kind of progress violation detected by [`check_progress`].
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProgressFailure {
    /// A reachable edge triggered `edge_violation(&effect)` eagerly.
    UnsafeStep {
        /// Human-readable violation detail returned by `edge_violation`.
        detail: String,
    },
    /// A reachable `!is_good` state lies on a cycle of system edges.
    BadCycle,
    /// A reachable `!is_good` state has no outgoing system edge.
    BadTerminal,
    /// A reachable system edge staying inside a system SCC satisfied
    /// `forbidden_at_rest`.
    RestingEffect,
}

/// Concrete counterexample returned inside [`ProgressError::Violation`].
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgressCounterexample {
    /// Classification of the progress failure.
    pub failure: ProgressFailure,
    /// Indexed shortest path from node `0` (includes the offending step for
    /// [`ProgressFailure::UnsafeStep`] and ends at the entry/terminal node for
    /// [`ProgressFailure::BadCycle`], [`ProgressFailure::BadTerminal`], and
    /// [`ProgressFailure::RestingEffect`]).
    pub path: Vec<EdgeRef>,
    /// Non-empty cycle witness for [`ProgressFailure::BadCycle`] and
    /// [`ProgressFailure::RestingEffect`].
    pub cycle: Vec<EdgeRef>,
}

/// Error returned by [`check_progress`].
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProgressError {
    /// A concrete progress violation was found.
    Violation(ProgressCounterexample),
    /// Progress could not be proved (empty graph or reachable `sleep_blocked`
    /// node).
    Inconclusive(Inconclusive),
}

impl fmt::Display for ProgressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Violation(cx) => match &cx.failure {
                ProgressFailure::UnsafeStep { detail } => {
                    write!(
                        f,
                        "progress violation (UnsafeStep) after {} step(s): {detail}",
                        cx.path.len()
                    )
                }
                ProgressFailure::BadCycle => write!(
                    f,
                    "progress violation (BadCycle) after {} step(s) with {}-edge cycle",
                    cx.path.len(),
                    cx.cycle.len()
                ),
                ProgressFailure::BadTerminal => write!(
                    f,
                    "progress violation (BadTerminal) after {} step(s)",
                    cx.path.len()
                ),
                ProgressFailure::RestingEffect => write!(
                    f,
                    "progress violation (RestingEffect) after {} step(s) with {}-edge cycle",
                    cx.path.len(),
                    cx.cycle.len()
                ),
            },
            Self::Inconclusive(reason) => write!(f, "progress check inconclusive: {reason}"),
        }
    }
}

impl Error for ProgressError {}

/// Checks progress after environment/user edges stop on a complete
/// [`CheckGraph`].
///
/// - Empty graphs return `Err(ProgressError::Inconclusive(..))`.
/// - All checks consider **reachable nodes only** (`paths.is_reachable(n)`).
/// - Priority order:
///   1. [`ProgressFailure::UnsafeStep`] on any reachable edge (checked *before*
///      `sleep_blocked` so concrete counterexamples survive pruning; ties
///      broken deterministically by `(distance(from), from, edge_index)`).
///   2. [`ProgressError::Inconclusive`] if any reachable node is
///      `sleep_blocked`.
///   3. [`ProgressFailure::BadCycle`], [`ProgressFailure::BadTerminal`], and
///      [`ProgressFailure::RestingEffect`].
pub fn check_progress<E>(
    graph: &CheckGraph<E>,
    is_good: impl Fn(usize) -> bool,
    edge_violation: impl Fn(&E) -> Option<String>,
    forbidden_at_rest: impl Fn(&E) -> bool,
) -> Result<(), ProgressError> {
    if graph.nodes.is_empty() {
        return Err(ProgressError::Inconclusive(Inconclusive(
            "cannot check progress on an empty graph".to_owned(),
        )));
    }

    let paths = graph.shortest_paths();
    let reachable: Vec<usize> = (0..graph.nodes.len())
        .filter(|&n| paths.is_reachable(n))
        .collect();

    // 1. Eager UnsafeStep on any reachable edge (checked before sleep_blocked).
    if let Some((from, idx, detail)) = closest_edge_violation(graph, &paths, edge_violation) {
        let mut path = paths.path_to(from);
        path.push((from, idx));
        return Err(ProgressError::Violation(ProgressCounterexample {
            failure: ProgressFailure::UnsafeStep { detail },
            path,
            cycle: Vec::new(),
        }));
    }

    // 2. Fail closed if any reachable node is marked sleep_blocked.
    if graph.any_sleep_blocked(&reachable) {
        return Err(ProgressError::Inconclusive(Inconclusive(
            "reachable graph contains sleep_blocked node(s)".to_owned(),
        )));
    }

    // 3. System SCC analysis for BadCycle, BadTerminal, and RestingEffect.
    let is_system = |edge: &CheckEdge<E>| edge.kind.is_system();
    let components = graph.components(is_system);

    let mut bad_cyclic = Vec::new();
    let mut bad_terminal = Vec::new();
    for &n in &reachable {
        if is_good(n) {
            continue;
        }
        if components.is_cyclic(components.component_of(n)) {
            bad_cyclic.push(n);
        } else if !graph.nodes[n].edges.iter().any(is_system) {
            bad_terminal.push(n);
        }
    }

    if let Some(entry) = paths.closest(&bad_cyclic) {
        let members = components.members(components.component_of(entry));
        let cycle = graph
            .shortest_cycle(entry, members, is_system)
            .unwrap_or_default();
        return Err(ProgressError::Violation(ProgressCounterexample {
            failure: ProgressFailure::BadCycle,
            path: paths.path_to(entry),
            cycle,
        }));
    }

    if let Some(terminal) = paths.closest(&bad_terminal) {
        return Err(ProgressError::Violation(ProgressCounterexample {
            failure: ProgressFailure::BadTerminal,
            path: paths.path_to(terminal),
            cycle: Vec::new(),
        }));
    }

    let first_resting = components
        .ids()
        .filter_map(|cid| {
            graph
                .forbidden_edge_at_rest(&components, cid, &paths, &forbidden_at_rest)
                .map(|er| (cid, er))
        })
        .min_by_key(|&(_, (from, idx))| (paths.distance(from), from, idx));

    if let Some((cid, edge_ref)) = first_resting {
        let (from, _) = edge_ref;
        let to = graph.edge(edge_ref).to;
        let members = components.members(cid);
        let mut cycle = vec![edge_ref];
        if let Some(mut back) = graph.shortest_path_within(to, from, members, is_system) {
            cycle.append(&mut back);
        }
        return Err(ProgressError::Violation(ProgressCounterexample {
            failure: ProgressFailure::RestingEffect,
            path: paths.path_to(from),
            cycle,
        }));
    }

    Ok(())
}

/// Returns the reachable edge `(from, edge_index, detail)` satisfying
/// `edge_violation`, breaking ties deterministically by
/// `(paths.distance(from), from, edge_index)`.
pub(crate) fn closest_edge_violation<E>(
    graph: &CheckGraph<E>,
    paths: &ShortestPaths,
    edge_violation: impl Fn(&E) -> Option<String>,
) -> Option<(usize, usize, String)> {
    let edge_violation = &edge_violation;
    graph
        .nodes
        .iter()
        .enumerate()
        .filter(|&(from, _)| paths.is_reachable(from))
        .flat_map(|(from, node)| {
            node.edges
                .iter()
                .enumerate()
                .filter_map(move |(idx, edge)| {
                    edge_violation(&edge.effect).map(|detail| (from, idx, detail))
                })
        })
        .min_by_key(|&(from, idx, _)| (paths.distance(from), from, idx))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::EdgeKind;

    #[test]
    fn rama_vs_identity_parity_on_good_self_loop() {
        let mut g = CheckGraph::new(1);
        let self_loop = g.add_edge(0, 0, "Tick", EdgeKind::System, "effect");

        // Identity policy allows cycles over good states with harmless effects.
        assert_eq!(check_progress(&g, |_| true, |_| None, |_| false), Ok(()));

        // Rama policy rejects every internal system edge inside any system SCC.
        let err = check_progress(&g, |_| true, |_| None, |_| true).unwrap_err();
        assert_eq!(
            err,
            ProgressError::Violation(ProgressCounterexample {
                failure: ProgressFailure::RestingEffect,
                path: Vec::new(),
                cycle: vec![self_loop],
            })
        );
        assert!(err.to_string().contains("RestingEffect"));
    }

    #[test]
    fn unsafe_step_detects_parallel_duplicate_target_edge_and_tie_breaks() {
        let mut g = CheckGraph::new(2);
        g.add_edge(0, 1, "Act", EdgeKind::User, None);
        let bad_parallel = g.add_edge(0, 1, "Act", EdgeKind::User, Some("parallel-bad"));
        g.add_edge(1, 1, "LaterBad", EdgeKind::System, Some("later-bad"));

        let err = check_progress(&g, |_| true, |e| e.map(str::to_owned), |_| false).unwrap_err();
        assert_eq!(
            err,
            ProgressError::Violation(ProgressCounterexample {
                failure: ProgressFailure::UnsafeStep {
                    detail: "parallel-bad".to_owned(),
                },
                path: vec![bad_parallel],
                cycle: Vec::new(),
            })
        );
        let rendered = err.to_string();
        assert!(rendered.contains("UnsafeStep") && rendered.contains("parallel-bad"));
    }

    #[test]
    fn unsafe_step_beats_sleep_blocked_inconclusive() {
        let mut g = CheckGraph::new(2);
        let bad = g.add_edge(0, 1, "Boom", EdgeKind::System, Some("boom"));
        g.set_sleep_blocked(1, true);

        let err = check_progress(&g, |_| true, |e| e.map(str::to_owned), |_| false).unwrap_err();
        assert_eq!(
            err,
            ProgressError::Violation(ProgressCounterexample {
                failure: ProgressFailure::UnsafeStep {
                    detail: "boom".to_owned(),
                },
                path: vec![bad],
                cycle: Vec::new(),
            })
        );

        // Without an unsafe edge, sleep_blocked returns Inconclusive.
        let inc = check_progress(&g, |_| true, |_| None, |_| false).unwrap_err();
        assert!(matches!(inc, ProgressError::Inconclusive(Inconclusive(_))));
        assert!(inc.to_string().contains("inconclusive"));
    }

    #[test]
    fn bad_cycle_with_exit_to_good_state() {
        let mut g = CheckGraph::new(3);
        let e01 = g.add_edge(0, 1, "loopA", EdgeKind::System, ());
        let e10 = g.add_edge(1, 0, "loopB", EdgeKind::System, ());
        // Exit from the bad cycle to a good terminal state still fails BadCycle.
        g.add_edge(1, 2, "escape", EdgeKind::System, ());

        let err = check_progress(&g, |n| n == 2, |_| None, |_| false).unwrap_err();
        assert_eq!(
            err,
            ProgressError::Violation(ProgressCounterexample {
                failure: ProgressFailure::BadCycle,
                path: Vec::new(),
                cycle: vec![e01, e10],
            })
        );
        assert!(err.to_string().contains("BadCycle"));
    }

    #[test]
    fn bad_terminal_detected_and_user_only_out_edge_counts_as_terminal() {
        let mut g = CheckGraph::new(2);
        let to_bad = g.add_edge(0, 1, "enter", EdgeKind::User, ());
        // Outgoing User edge does not prevent node 1 from being system-terminal.
        g.add_edge(1, 0, "reset", EdgeKind::User, ());

        let err = check_progress(&g, |n| n == 0, |_| None, |_| false).unwrap_err();
        assert_eq!(
            err,
            ProgressError::Violation(ProgressCounterexample {
                failure: ProgressFailure::BadTerminal,
                path: vec![to_bad],
                cycle: Vec::new(),
            })
        );
        assert!(err.to_string().contains("BadTerminal"));
    }

    #[test]
    fn resting_effect_returns_multi_hop_cycle_starting_with_forbidden_edge() {
        let mut g = CheckGraph::new(3);
        let to_scc = g.add_edge(0, 1, "enter", EdgeKind::User, false);
        let e12 = g.add_edge(1, 2, "ok", EdgeKind::System, false);
        let e21 = g.add_edge(2, 1, "touch", EdgeKind::System, true);

        let err = check_progress(&g, |_| true, |_| None, |&bad| bad).unwrap_err();
        assert_eq!(
            err,
            ProgressError::Violation(ProgressCounterexample {
                failure: ProgressFailure::RestingEffect,
                path: vec![to_scc, e12],
                cycle: vec![e21, e12],
            })
        );
    }

    #[test]
    fn empty_graph_returns_inconclusive() {
        let g: CheckGraph<()> = CheckGraph::new(0);
        let err = check_progress(&g, |_| true, |_| None, |_| false).unwrap_err();
        assert!(matches!(err, ProgressError::Inconclusive(Inconclusive(_))));
        assert!(err.to_string().contains("empty"));
    }

    #[test]
    fn unreachable_nodes_are_ignored_for_all_checks() {
        // Node 0 is good and has no forbidden effects.
        // Nodes 1..=4 are all unreachable and contain UnsafeStep, sleep_blocked,
        // BadTerminal, BadCycle, and RestingEffect.
        let mut g = CheckGraph::new(5);
        g.add_edge(1, 1, "unreach-unsafe", EdgeKind::System, (true, false));
        g.set_sleep_blocked(2, true);
        // Node 3 is unreachable bad terminal.
        g.add_edge(4, 4, "unreach-bad-cycle", EdgeKind::System, (false, true));

        assert_eq!(
            check_progress(
                &g,
                |n| n == 0,
                |&(unsafe_step, _)| unsafe_step.then(|| "ignored".to_owned()),
                |&(_, resting)| resting,
            ),
            Ok(())
        );
    }

    #[test]
    fn progress_error_implements_std_error() {
        fn assert_error<T: Error + fmt::Display + fmt::Debug + Clone + PartialEq + Eq>() {}
        assert_error::<ProgressError>();
    }

    #[test]
    fn precedence_prefers_bad_cycle_then_bad_terminal_then_resting_effect() {
        // Node 0 reaches:
        // - node 1 (distance 1): RestingEffect (good self-loop with forbidden effect)
        // - node 2 (distance 1): BadTerminal (!good, no outgoing system edge)
        // - node 3 (distance 2): BadCycle (!good self-loop)
        let mut g = CheckGraph::new(4);
        g.add_edge(0, 1, "to-rest", EdgeKind::User, false);
        g.add_edge(1, 1, "rest-loop", EdgeKind::System, true);
        let to_term = g.add_edge(0, 2, "to-term", EdgeKind::User, false);
        g.add_edge(2, 3, "to-bad-cycle", EdgeKind::User, false);
        let bad_cycle_edge = g.add_edge(3, 3, "bad-loop", EdgeKind::System, false);

        let is_good = |n| n == 0 || n == 1;
        let err = check_progress(&g, is_good, |_| None, |&forbid| forbid).unwrap_err();
        assert_eq!(
            err,
            ProgressError::Violation(ProgressCounterexample {
                failure: ProgressFailure::BadCycle,
                path: vec![to_term, (2, 0)],
                cycle: vec![bad_cycle_edge],
            })
        );

        // Removing the BadCycle exposes BadTerminal ahead of the closer/tied RestingEffect.
        let mut g2 = CheckGraph::new(3);
        g2.add_edge(0, 1, "to-rest", EdgeKind::User, false);
        g2.add_edge(1, 1, "rest-loop", EdgeKind::System, true);
        let to_term2 = g2.add_edge(0, 2, "to-term", EdgeKind::User, false);

        let err2 =
            check_progress(&g2, |n| n == 0 || n == 1, |_| None, |&forbid| forbid).unwrap_err();
        assert_eq!(
            err2,
            ProgressError::Violation(ProgressCounterexample {
                failure: ProgressFailure::BadTerminal,
                path: vec![to_term2],
                cycle: Vec::new(),
            })
        );

        // Marking the terminal good exposes RestingEffect.
        let err3 = check_progress(&g2, |_| true, |_| None, |&forbid| forbid).unwrap_err();
        assert_eq!(
            err3,
            ProgressError::Violation(ProgressCounterexample {
                failure: ProgressFailure::RestingEffect,
                path: vec![(0, 0)],
                cycle: vec![(1, 0)],
            })
        );
    }

    #[test]
    fn selects_closest_bad_terminal_and_resting_effect() {
        // Two bad terminals: node 2 at distance 1 vs node 3 at distance 2.
        let mut gt = CheckGraph::new(4);
        gt.add_edge(0, 1, "to-good", EdgeKind::User, ());
        let short_term = gt.add_edge(0, 2, "short-term", EdgeKind::User, ());
        gt.add_edge(1, 3, "far-term", EdgeKind::User, ());
        let err_t = check_progress(&gt, |n| n == 0 || n == 1, |_| None, |_| false).unwrap_err();
        assert_eq!(
            err_t,
            ProgressError::Violation(ProgressCounterexample {
                failure: ProgressFailure::BadTerminal,
                path: vec![short_term],
                cycle: Vec::new(),
            })
        );

        // Two RestingEffect SCCs: node 3 at distance 1 vs node 2 at distance 2.
        let mut gr = CheckGraph::new(4);
        gr.add_edge(0, 1, "step-1", EdgeKind::User, false);
        gr.add_edge(1, 2, "step-2", EdgeKind::User, false);
        gr.add_edge(2, 2, "far-forbid", EdgeKind::System, true);
        let to_near = gr.add_edge(0, 3, "near", EdgeKind::User, false);
        let near_loop = gr.add_edge(3, 3, "near-forbid", EdgeKind::System, true);

        let err_r = check_progress(&gr, |_| true, |_| None, |&forbid| forbid).unwrap_err();
        assert_eq!(
            err_r,
            ProgressError::Violation(ProgressCounterexample {
                failure: ProgressFailure::RestingEffect,
                path: vec![to_near],
                cycle: vec![near_loop],
            })
        );
    }
}
