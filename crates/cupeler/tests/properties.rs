//! Property tests that check the checker.
//!
//! Random small graphs are judged twice: by the library, and by a brute-force
//! reading of each property's definition over the transitive closure. The two
//! must agree, and a walk may only reject what exhaustive search also rejects.

#![cfg(not(coverage))]

use std::sync::Arc;

use cupeler::{
    CheckGraph, EdgeKind, EsrModel, EsrOutcome, ExploreConfig, Inconclusive, StepOutcome,
    TraceWorld, WalkError, check_progress, explore_model, explore_trace, verify_check_graph,
    walk_model, walk_trace,
};
use proptest::prelude::*;

/// Most graphs this size contain several components but stay easy to read once
/// shrunk.
const MAX_NODES: usize = 7;

#[derive(Clone, Debug)]
struct Node {
    edges: Vec<Edge>,
    observable: u8,
    /// Node a fresh controller starts from.
    clean_start: usize,
    safe: bool,
    good: bool,
}

#[derive(Clone, Copy, Debug)]
struct Edge {
    to: usize,
    kind: EdgeKind,
    writes: bool,
}

type Graph = Arc<Vec<Node>>;

fn edge_kind() -> impl Strategy<Value = EdgeKind> {
    prop_oneof![
        Just(EdgeKind::System),
        Just(EdgeKind::SystemTimer),
        Just(EdgeKind::User),
    ]
}

/// Generates graphs rooted at node `0`, biased so that a good share converge.
fn graph() -> impl Strategy<Value = Graph> {
    (1..=MAX_NODES).prop_flat_map(|n| {
        let edge = (0..n, edge_kind(), prop::bool::weighted(0.15))
            .prop_map(|(to, kind, writes)| Edge { to, kind, writes });
        let node = (
            prop::collection::vec(edge, 0..3),
            prop_oneof![4 => Just(0u8), 1 => Just(1u8)],
            0..n,
            prop::bool::weighted(0.97),
            prop::bool::weighted(0.8),
        )
            .prop_map(|(edges, observable, clean_start, safe, good)| Node {
                edges,
                observable,
                clean_start,
                safe,
                good,
            });
        prop::collection::vec(node, n).prop_map(Arc::new)
    })
}

fn schedule() -> impl Strategy<Value = Vec<usize>> {
    prop::collection::vec(any::<usize>(), 0..12)
}

fn check_graph(nodes: &[Node]) -> CheckGraph {
    let mut graph = CheckGraph::new(nodes.len());
    for (from, node) in nodes.iter().enumerate() {
        for edge in &node.edges {
            let outcome = if edge.writes {
                StepOutcome::mutated()
            } else {
                StepOutcome::no_op()
            };
            graph.add_edge(from, edge.to, "step", edge.kind, outcome);
        }
    }
    graph
}

/// `reach[a][b]`: a non-empty path leads from `a` to `b` over followed edges.
fn closure(nodes: &[Node], follow: impl Fn(&Edge) -> bool) -> Vec<Vec<bool>> {
    let n = nodes.len();
    let mut reach = vec![vec![false; n]; n];
    for (from, node) in nodes.iter().enumerate() {
        for edge in node.edges.iter().filter(|e| follow(e)) {
            reach[from][edge.to] = true;
        }
    }
    for via in 0..n {
        for from in 0..n {
            for to in 0..n {
                reach[from][to] |= reach[from][via] && reach[via][to];
            }
        }
    }
    reach
}

struct Facts {
    reachable: Vec<usize>,
    system: Vec<Vec<bool>>,
    untimed: Vec<Vec<bool>>,
}

impl Facts {
    fn of(nodes: &[Node]) -> Self {
        let any = closure(nodes, |_| true);
        Self {
            reachable: (0..nodes.len()).filter(|&n| n == 0 || any[0][n]).collect(),
            system: closure(nodes, |e| e.kind.is_system()),
            untimed: closure(nodes, |e| e.kind == EdgeKind::System),
        }
    }

    fn same_component(&self, a: usize, b: usize) -> bool {
        a == b || (self.system[a][b] && self.system[b][a])
    }
}

/// Restates the four ESR properties without components, shortest paths, or
/// early exits.
fn converges_by_definition(nodes: &[Node]) -> bool {
    let facts = Facts::of(nodes);
    let n = nodes.len();
    facts.reachable.iter().all(|&state| {
        let rests = (0..n).all(|to| !facts.system[state][to] || facts.system[to][state]);
        let on_cycle = facts.system[state][state];
        if !rests {
            return !on_cycle;
        }
        let peers: Vec<usize> = (0..n).filter(|&p| facts.same_component(state, p)).collect();
        let terminates = !facts.untimed[state][state];
        let quiet = !nodes[state]
            .edges
            .iter()
            .any(|e| e.kind.is_system() && e.writes);
        let stable = peers
            .iter()
            .all(|&p| nodes[p].observable == nodes[state].observable);
        let clean = nodes[nodes[state].clean_start].observable == nodes[state].observable;
        terminates && quiet && stable && clean && nodes[state].good
    })
}

fn progresses_by_definition(nodes: &[Node]) -> bool {
    let facts = Facts::of(nodes);
    facts.reachable.iter().all(|&state| {
        let node = &nodes[state];
        let on_cycle = facts.system[state][state];
        let stuck = !node.edges.iter().any(|e| e.kind.is_system());
        let quiet = !node
            .edges
            .iter()
            .any(|e| e.kind.is_system() && e.writes && facts.same_component(state, e.to));
        quiet && (node.good || !(on_cycle || stuck))
    })
}

#[derive(Clone, Debug)]
struct Model {
    graph: Graph,
    at: usize,
}

impl EsrModel for Model {
    type Context = ();
    type Step = (usize, EdgeKind);
    type StateKey = usize;
    type Observable = u8;

    fn state_key(&self) -> Result<usize, Inconclusive> {
        Ok(self.at)
    }

    fn observable(&self) -> u8 {
        self.graph[self.at].observable
    }

    fn enabled(&self) -> Vec<Self::Step> {
        let edges = self.graph[self.at].edges.iter().enumerate();
        edges.map(|(i, e)| (i, e.kind)).collect()
    }

    fn edge_kind(step: &Self::Step) -> EdgeKind {
        step.1
    }

    fn apply(&mut self, _: &mut (), step: &Self::Step) -> Result<StepOutcome, Inconclusive> {
        let edge = self.graph[self.at].edges[step.0];
        self.at = edge.to;
        Ok(if edge.writes {
            StepOutcome::mutated()
        } else {
            StepOutcome::no_op()
        })
    }

    fn prepare_clean_start(&self) -> Self {
        Self {
            graph: Arc::clone(&self.graph),
            at: self.graph[self.at].clean_start,
        }
    }

    fn check_resting_invariant(&self) -> Option<String> {
        (!self.graph[self.at].good).then(|| "bad at rest".into())
    }

    fn check_safety_invariant(&self) -> Option<String> {
        (!self.graph[self.at].safe).then(|| "unsafe".into())
    }
}

struct World(Graph);

impl TraceWorld for World {
    type Harness = Model;
    type Key = usize;
    type Step = (usize, EdgeKind);
    /// `(writes, reaches an unsafe node)`
    type Effect = (bool, bool);

    fn name(&self) -> &'static str {
        "random-graph"
    }

    fn max_states(&self) -> usize {
        MAX_NODES
    }

    fn start(&self) -> Result<Model, Inconclusive> {
        Ok(Model {
            graph: Arc::clone(&self.0),
            at: 0,
        })
    }

    fn key(harness: &Model) -> usize {
        harness.at
    }

    fn apply(harness: &mut Model, step: &Self::Step) -> Result<Self::Effect, Inconclusive> {
        let outcome = EsrModel::apply(harness, &mut (), step)?;
        Ok((outcome.mutated_server, !harness.graph[harness.at].safe))
    }

    fn enabled(&self, _: &[Self::Step], &at: &usize) -> Result<Vec<Self::Step>, Inconclusive> {
        let graph = Arc::clone(&self.0);
        Ok(Model { graph, at }.enabled())
    }

    fn edge_kind(step: &Self::Step) -> EdgeKind {
        step.1
    }
}

fn unsafe_step(effect: &(bool, bool)) -> Option<String> {
    effect.1.then(|| "unsafe".into())
}

proptest! {
    // Rare shapes need more than the default of 256 cases to turn up.
    #![proptest_config(ProptestConfig::with_cases(4096))]

    #[test]
    fn components_match_mutual_reachability(nodes in graph()) {
        let n = nodes.len();
        let reach = closure(&nodes, |_| true);
        let graph = check_graph(&nodes);
        let components = graph.components(|_| true);
        for a in 0..n {
            let id = components.component_of(a);
            for b in 0..n {
                let same = a == b || (reach[a][b] && reach[b][a]);
                prop_assert_eq!(id == components.component_of(b), same);
            }
            prop_assert_eq!(components.is_cyclic(id), reach[a][a]);
            prop_assert_eq!(components.is_closed(id), (0..n).all(|b| !reach[a][b] || reach[b][a]));
            let cycle = graph.shortest_cycle(a, components.members(id), |_| true);
            prop_assert_eq!(cycle.is_some(), reach[a][a]);
        }
    }

    #[test]
    fn esr_verdict_matches_its_definition(nodes in graph()) {
        let report = verify_check_graph(
            &check_graph(&nodes),
            |n| nodes[n].observable,
            |n| Ok(nodes[nodes[n].clean_start].observable),
            |n| (!nodes[n].good).then(|| "bad at rest".into()),
        );
        prop_assert_eq!(report.is_converged(), converges_by_definition(&nodes), "{:?}", report);
    }

    #[test]
    fn progress_verdict_matches_its_definition(nodes in graph()) {
        let verdict = check_progress(
            &check_graph(&nodes),
            |n| nodes[n].good,
            |_| None,
            |effect| effect.mutated_server,
        );
        prop_assert_eq!(verdict.is_ok(), progresses_by_definition(&nodes), "{:?}", verdict);
    }

    #[test]
    fn model_walk_rejects_only_what_exploration_rejects(graph in graph(), choices in schedule()) {
        let model = Model { graph, at: 0 };
        let cfg = ExploreConfig::default();
        match walk_model(model.clone(), choices, cfg) {
            Ok(walk) => prop_assert!(model.graph[walk.settled.at].good),
            Err(WalkError::Violation(violation)) => {
                let report = explore_model(model, cfg);
                // A livelocked clean start stops exploration before the
                // verdict, but never turns it into convergence.
                prop_assert!(!report.is_converged(), "walk found {violation}, got {report:?}");
            }
            Err(WalkError::Inconclusive { reason, .. }) => {
                let report = explore_model(model, cfg);
                let stuck_oracle = matches!(report.outcome, EsrOutcome::Inconclusive { .. });
                prop_assert!(
                    stuck_oracle || matches!(report.outcome, EsrOutcome::Violations(_)),
                    "walk stopped with {reason}, got {report:?}"
                );
            }
            Err(other) => prop_assert!(false, "unexpected {other}"),
        }
    }

    #[test]
    fn trace_walk_rejects_only_what_exploration_rejects(graph in graph(), choices in schedule()) {
        let world = World(Arc::clone(&graph));
        let walk = walk_trace(&world, choices, |&n| graph[n].good, unsafe_step, |e| e.0);
        if let Err(violation) = walk {
            let explored = explore_trace(&world)?;
            let verdict = check_progress(
                &explored.graph,
                |n| graph[explored.keys[n]].good,
                unsafe_step,
                |e| e.0,
            );
            prop_assert!(verdict.is_err(), "walk found {violation}, exploration found nothing");
        }
    }
}
