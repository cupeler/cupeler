//! MIP-0003 §2.2 Eventually Stable Reconciliation (ESR) transition-graph
//! checker.
//!
//! Given a finite state-transition graph with `User`, `System`, and
//! `SystemTimer` edges, computes iterative Tarjan strongly connected components
//! over system edges (`System` + `SystemTimer`) and checks:
//! 1. **Termination:** Every cycle of system steps lies inside a closed resting
//!    component and contains at least one `SystemTimer` edge.
//! 2. **Stability:** All states within each closed resting component share the
//!    same canonical observable.
//! 3. **Convergence:** Each closed resting component's observable equals the
//!    clean-start oracle's observable on that resting cluster state.

use std::collections::VecDeque;
use std::fmt;

/// Edge classification in a model-checked transition graph.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EdgeKind {
    /// Bounded user / fault injection step (excluded when checking system resting components).
    User,
    /// Non-timer controller/cluster step (`Watch`, `Reconcile`, `SandboxAdvance`).
    System,
    /// Timed requeue step (`Timer`).
    SystemTimer,
}

impl EdgeKind {
    /// Returns `true` for system-driven steps (`System` or `SystemTimer`).
    #[must_use]
    pub const fn is_system(self) -> bool {
        !matches!(self, Self::User)
    }

    /// Returns `true` for timed requeue steps.
    #[must_use]
    pub const fn is_timer(self) -> bool {
        matches!(self, Self::SystemTimer)
    }
}

/// Single node in a [`TransitionGraph`].
#[derive(Clone, Debug)]
pub struct GraphNode<S> {
    /// Outgoing transitions `(step_label, target_node_id, edge_kind)`.
    pub edges: Vec<(S, usize, EdgeKind)>,
    /// Shortest-path predecessor from node `0` computed via BFS.
    pub parent: Option<(usize, S)>,
}

impl<S> Default for GraphNode<S> {
    fn default() -> Self {
        Self {
            edges: Vec::new(),
            parent: None,
        }
    }
}

/// Finite transition graph produced by bounded model checking.
#[derive(Clone, Debug, Default)]
pub struct TransitionGraph<S> {
    /// Indexed states starting at root state `0`.
    pub nodes: Vec<GraphNode<S>>,
}

impl<S> TransitionGraph<S> {
    /// Creates a graph pre-allocated with `num_nodes` nodes.
    #[must_use]
    pub fn new(num_nodes: usize) -> Self {
        Self {
            nodes: (0..num_nodes).map(|_| GraphNode::default()).collect(),
        }
    }

    /// Appends a new state node and returns its index.
    pub fn add_node(&mut self) -> usize {
        let id = self.nodes.len();
        self.nodes.push(GraphNode::default());
        id
    }

    /// Adds a directed transition edge from `from` to `to`.
    pub fn add_edge(&mut self, from: usize, to: usize, label: S, kind: EdgeKind) {
        self.nodes[from].edges.push((label, to, kind));
    }
}

/// Concrete ESR violation found by [`verify_transition_graph`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EsrViolation {
    /// A system cycle exists outside a resting component or without a `Timer` step.
    Livelock {
        /// Shortest trace from state `0` reaching the violating cycle.
        trace: Vec<String>,
        /// Node IDs participating in the cycle.
        cycle_nodes: Vec<usize>,
    },
    /// A closed resting component contains states with differing observables.
    UnstableRestingPlace {
        /// Shortest trace from state `0` reaching the component.
        trace: Vec<String>,
        /// Node IDs in the unstable component.
        cycle_nodes: Vec<usize>,
    },
    /// A closed resting state violates a declared declarative invariant.
    InvariantViolation {
        /// Shortest trace from state `0` reaching the violating state.
        trace: Vec<String>,
        /// Human-readable description of the violated invariant.
        detail: String,
    },
    /// Resting observable differs from the clean-start oracle.
    OracleDivergence {
        /// Shortest trace from state `0` reaching the resting state.
        trace: Vec<String>,
        /// Observable produced by the live controller.
        actual: String,
        /// Observable produced by a fresh controller started on sanitized inputs.
        expected: String,
    },
}

/// Summary report returned by [`verify_transition_graph`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EsrReport {
    /// Total explored states.
    pub states: usize,
    /// Total explored transitions.
    pub edges: usize,
    /// Number of closed resting strongly connected components.
    pub resting_components: usize,
    /// Violations discovered (empty on a verified pass).
    pub violations: Vec<EsrViolation>,
}

fn path_to<S: Clone + fmt::Debug>(nodes: &[GraphNode<S>], mut id: usize) -> Vec<String> {
    let mut path = Vec::new();
    while let Some((parent, step)) = &nodes[id].parent {
        path.push(format!("{step:?}"));
        id = *parent;
    }
    path.reverse();
    path
}

fn tarjan_scc(adj: &[Vec<usize>]) -> Vec<Vec<usize>> {
    let n = adj.len();
    let mut index = vec![usize::MAX; n];
    let mut low = vec![0usize; n];
    let mut on_stack = vec![false; n];
    let mut stack = Vec::new();
    let mut out = Vec::new();
    let mut next = 0usize;

    for root in 0..n {
        if index[root] != usize::MAX {
            continue;
        }
        let mut work = vec![(root, 0usize)];
        while let Some(&mut (v, ref mut i)) = work.last_mut() {
            if *i == 0 {
                index[v] = next;
                low[v] = next;
                next += 1;
                stack.push(v);
                on_stack[v] = true;
            }
            if let Some(&w) = adj[v].get(*i) {
                *i += 1;
                if index[w] == usize::MAX {
                    work.push((w, 0));
                } else if on_stack[w] {
                    low[v] = low[v].min(index[w]);
                }
            } else {
                work.pop();
                if let Some(&(parent, _)) = work.last() {
                    low[parent] = low[parent].min(low[v]);
                }
                if low[v] == index[v] {
                    let mut comp = Vec::new();
                    while let Some(w) = stack.pop() {
                        on_stack[w] = false;
                        comp.push(w);
                        if w == v {
                            break;
                        }
                    }
                    out.push(comp);
                }
            }
        }
    }
    out
}

fn has_non_timer_cycle<S>(
    nodes: &[GraphNode<S>],
    members: &[usize],
    local_id: &mut [usize],
) -> Option<Vec<usize>> {
    let n = members.len();
    for (idx, &m) in members.iter().enumerate() {
        local_id[m] = idx;
    }
    let mut adj = vec![Vec::new(); n];
    for (idx, &m) in members.iter().enumerate() {
        for &(_, to, kind) in &nodes[m].edges {
            if kind == EdgeKind::System && local_id[to] != usize::MAX {
                adj[idx].push(local_id[to]);
            }
        }
    }
    let mut found = None;
    for sub in tarjan_scc(&adj) {
        if sub.len() > 1 {
            found = Some(sub.into_iter().map(|i| members[i]).collect());
            break;
        }
        let u = sub[0];
        if adj[u].contains(&u) {
            found = Some(vec![members[u]]);
            break;
        }
    }
    for &m in members {
        local_id[m] = usize::MAX;
    }
    found
}

/// Checks Termination, Stability, Clean-Start Convergence, and an optional
/// per-state declarative invariant across every closed resting component.
pub fn verify_transition_graph_with_invariant<S, O, R, I>(
    graph: &mut TransitionGraph<S>,
    observable_of: O,
    mut oracle_for_resting: R,
    invariant_check: I,
) -> EsrReport
where
    S: Clone + fmt::Debug,
    O: Fn(usize) -> String,
    R: FnMut(usize) -> String,
    I: Fn(usize) -> Option<String>,
{
    let n = graph.nodes.len();
    if n == 0 {
        return EsrReport {
            states: 0,
            edges: 0,
            resting_components: 0,
            violations: Vec::new(),
        };
    }

    // Populate shortest paths from state 0 via BFS across all edges.
    for node in &mut graph.nodes {
        node.parent = None;
    }
    let mut seen = vec![false; n];
    let mut depth = vec![usize::MAX; n];
    seen[0] = true;
    depth[0] = 0;
    let mut queue = VecDeque::from([0usize]);
    while let Some(id) = queue.pop_front() {
        let edge_len = graph.nodes[id].edges.len();
        for edge_idx in 0..edge_len {
            let to = graph.nodes[id].edges[edge_idx].1;
            if !seen[to] {
                seen[to] = true;
                depth[to] = depth[id] + 1;
                let step = graph.nodes[id].edges[edge_idx].0.clone();
                graph.nodes[to].parent = Some((id, step));
                queue.push_back(to);
            }
        }
    }

    let edge_count = graph.nodes.iter().map(|n| n.edges.len()).sum();
    let system_adj: Vec<Vec<usize>> = graph
        .nodes
        .iter()
        .map(|node| {
            node.edges
                .iter()
                .filter(|(_, _, kind)| kind.is_system())
                .map(|(_, to, _)| *to)
                .collect()
        })
        .collect();

    let comps = tarjan_scc(&system_adj);
    let mut comp_of = vec![0usize; n];
    for (cid, members) in comps.iter().enumerate() {
        for &m in members {
            comp_of[m] = cid;
        }
    }

    let mut local_id = vec![usize::MAX; n];
    let mut resting_components = 0usize;
    let mut violations = Vec::new();

    for (cid, members) in comps.iter().enumerate() {
        if !seen[members[0]] {
            continue;
        }
        let has_leaving_system_edge = members
            .iter()
            .any(|&m| system_adj[m].iter().any(|&to| comp_of[to] != cid));
        let has_any_cycle = members.len() > 1 || system_adj[members[0]].contains(&members[0]);

        if has_leaving_system_edge {
            if has_any_cycle {
                let first = *members
                    .iter()
                    .min_by_key(|&&m| depth[m])
                    .expect("non-empty SCC");
                violations.push(EsrViolation::Livelock {
                    trace: path_to(&graph.nodes, first),
                    cycle_nodes: members.clone(),
                });
            }
            continue;
        }

        resting_components += 1;

        if has_any_cycle
            && let Some(cycle_nodes) = has_non_timer_cycle(&graph.nodes, members, &mut local_id)
        {
            let first = *cycle_nodes
                .iter()
                .min_by_key(|&&m| depth[m])
                .expect("non-empty cycle");
            violations.push(EsrViolation::Livelock {
                trace: path_to(&graph.nodes, first),
                cycle_nodes,
            });
            continue;
        }

        let first = *members
            .iter()
            .min_by_key(|&&m| depth[m])
            .expect("non-empty SCC");
        let actual = observable_of(first);
        if members
            .iter()
            .any(|&m| m != first && observable_of(m) != actual)
        {
            violations.push(EsrViolation::UnstableRestingPlace {
                trace: path_to(&graph.nodes, first),
                cycle_nodes: members.clone(),
            });
            continue;
        }

        if let Some((&bad_state, detail)) = members
            .iter()
            .find_map(|m| invariant_check(*m).map(|d| (m, d)))
        {
            violations.push(EsrViolation::InvariantViolation {
                trace: path_to(&graph.nodes, bad_state),
                detail,
            });
            continue;
        }

        let mut ordered_members = members.clone();
        ordered_members.sort_by_key(|&m| (depth[m], m));
        for m in ordered_members {
            let expected = oracle_for_resting(m);
            if actual != expected {
                violations.push(EsrViolation::OracleDivergence {
                    trace: path_to(&graph.nodes, m),
                    actual,
                    expected,
                });
                break;
            }
        }
    }

    EsrReport {
        states: n,
        edges: edge_count,
        resting_components,
        violations,
    }
}

/// Checks Termination, Stability, and Clean-Start Convergence on `graph`.
pub fn verify_transition_graph<S, O, R>(
    graph: &mut TransitionGraph<S>,
    observable_of: O,
    oracle_for_resting: R,
) -> EsrReport
where
    S: Clone + fmt::Debug,
    O: Fn(usize) -> String,
    R: FnMut(usize) -> String,
{
    verify_transition_graph_with_invariant(graph, observable_of, oracle_for_resting, |_| None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_self_loop_with_exit_to_resting_state() {
        let mut g = TransitionGraph::new(2);
        g.add_edge(0, 0, "RetryWithoutTimer", EdgeKind::System);
        g.add_edge(0, 1, "Settle", EdgeKind::System);

        let report = verify_transition_graph(&mut g, |_| "ok".into(), |_| "ok".into());
        assert_eq!(report.resting_components, 1);
        assert!(matches!(
            report.violations.as_slice(),
            [EsrViolation::Livelock { .. }]
        ));
    }

    #[test]
    fn rejects_non_timer_ping_pong_even_with_constant_observable() {
        let mut g = TransitionGraph::new(2);
        g.add_edge(0, 1, "Watch", EdgeKind::System);
        g.add_edge(1, 0, "Reconcile", EdgeKind::System);

        let report = verify_transition_graph(&mut g, |_| "same".into(), |_| "same".into());
        assert!(matches!(
            report.violations.as_slice(),
            [EsrViolation::Livelock { .. }]
        ));
    }

    #[test]
    fn accepts_timer_cycle_with_constant_observable() {
        let mut g = TransitionGraph::new(2);
        g.add_edge(0, 1, "Timer", EdgeKind::SystemTimer);
        g.add_edge(1, 0, "Reconcile", EdgeKind::System);

        let report =
            verify_transition_graph(&mut g, |_| "converged".into(), |_| "converged".into());
        assert!(report.violations.is_empty());
        assert_eq!(report.resting_components, 1);
    }

    #[test]
    fn rejects_timer_cycle_that_moves_observable() {
        let mut g = TransitionGraph::new(2);
        g.add_edge(0, 1, "Timer", EdgeKind::SystemTimer);
        g.add_edge(1, 0, "Reconcile", EdgeKind::System);

        let report = verify_transition_graph(
            &mut g,
            |s| if s == 0 { "A".into() } else { "B".into() },
            |_| "A".into(),
        );
        assert!(matches!(
            report.violations.as_slice(),
            [EsrViolation::UnstableRestingPlace { .. }]
        ));
    }

    #[test]
    fn reports_invariant_violation_on_resting_state() {
        let mut g = TransitionGraph::new(2);
        g.add_edge(0, 1, "Reconcile", EdgeKind::System);

        let report = verify_transition_graph_with_invariant(
            &mut g,
            |_| "same".into(),
            |_| "same".into(),
            |s| (s == 1).then(|| "target left fenced".to_string()),
        );
        assert!(matches!(
            report.violations.as_slice(),
            [EsrViolation::InvariantViolation { detail, .. }] if detail == "target left fenced"
        ));
    }

    #[test]
    fn reports_oracle_divergence_with_shortest_trace() {
        let mut g = TransitionGraph::new(3);
        g.add_edge(0, 1, "UserCreate", EdgeKind::User);
        g.add_edge(1, 2, "Reconcile", EdgeKind::System);

        let report = verify_transition_graph(
            &mut g,
            |s| {
                if s == 2 {
                    "leaked-sandbox".into()
                } else {
                    "clean".into()
                }
            },
            |_| "clean".into(),
        );
        match report.violations.as_slice() {
            [
                EsrViolation::OracleDivergence {
                    trace,
                    actual,
                    expected,
                },
            ] => {
                assert_eq!(
                    trace,
                    &vec!["\"UserCreate\"".to_string(), "\"Reconcile\"".to_string()]
                );
                assert_eq!(actual, "leaked-sandbox");
                assert_eq!(expected, "clean");
            }
            other => panic!("unexpected violations: {other:?}"),
        }
    }

    #[test]
    fn rejects_timer_cycle_when_non_representative_state_diverges_from_oracle() {
        let mut g = TransitionGraph::new(2);
        g.add_edge(0, 1, "Timer", EdgeKind::SystemTimer);
        g.add_edge(1, 0, "Reconcile", EdgeKind::System);

        // Both observables are "A", but node 1 has oracle expectation "B".
        // The checker must inspect every member of the closed resting SCC and
        // report node 1's shortest trace rather than trusting representative node 0 alone.
        let report = verify_transition_graph(
            &mut g,
            |_| "A".into(),
            |s| if s == 0 { "A".into() } else { "B".into() },
        );
        match report.violations.as_slice() {
            [
                EsrViolation::OracleDivergence {
                    trace,
                    actual,
                    expected,
                },
            ] => {
                assert_eq!(trace, &vec!["\"Timer\"".to_string()]);
                assert_eq!(actual, "A");
                assert_eq!(expected, "B");
            }
            other => panic!("expected OracleDivergence for node 1, got: {other:?}"),
        }
    }

    #[test]
    fn ignores_unreachable_scc_outside_root_component() {
        let mut g = TransitionGraph::new(4);
        // Reachable resting state 0 -> 1.
        g.add_edge(0, 1, "Reconcile", EdgeKind::System);
        // Unreachable non-timer livelock cycle 2 <-> 3.
        g.add_edge(2, 3, "Spin", EdgeKind::System);
        g.add_edge(3, 2, "Spin", EdgeKind::System);

        let report = verify_transition_graph(
            &mut g,
            |s| if s <= 1 { "ok".into() } else { "bad".into() },
            |_| "ok".into(),
        );
        assert!(report.violations.is_empty());
        assert_eq!(report.resting_components, 1);
    }
}
