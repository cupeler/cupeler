//! Finite transition-graph primitives, BFS shortest paths, iterative Tarjan
//! strongly connected components, and shortest-cycle search.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::Range;

/// Edge classification in a model-checked transition graph.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EdgeKind {
    /// Bounded user, schedule-trigger, or fault-injection step (excluded when
    /// computing system resting components).
    User,
    /// Non-timer controller or cluster step (e.g., watch delivery, reconcile).
    System,
    /// Idle timed requeue step.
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

/// Stable handle `(from_node, edge_index)` uniquely identifying a directed
/// edge even when parallel edges share the same label.
pub type EdgeRef = (usize, usize);

/// Default per-transition effect summary used for Quietness (`WriteLoop`)
/// checks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct StepOutcome {
    /// Whether the transition mutated authoritative server state.
    pub mutated_server: bool,
    /// Whether a server mutation is exempt as a validated periodic write.
    pub exempt_periodic_write: bool,
}

impl StepOutcome {
    /// Returns an outcome for a step that did not mutate server state.
    #[must_use]
    pub const fn no_op() -> Self {
        Self {
            mutated_server: false,
            exempt_periodic_write: false,
        }
    }

    /// Returns an outcome for a non-exempt server mutation.
    #[must_use]
    pub const fn mutated() -> Self {
        Self {
            mutated_server: true,
            exempt_periodic_write: false,
        }
    }

    /// Returns an outcome for a server mutation exempted by a validated
    /// periodic-write rule.
    #[must_use]
    pub const fn exempt_periodic_write() -> Self {
        Self {
            mutated_server: true,
            exempt_periodic_write: true,
        }
    }
}

/// Single directed transition edge in a [`CheckGraph`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckEdge<E = StepOutcome> {
    /// Target node index.
    pub to: usize,
    /// Human-readable step label used in diagnostic traces.
    pub label: String,
    /// Edge classification (`User`, `System`, or `SystemTimer`).
    pub kind: EdgeKind,
    /// Per-edge effect payload (defaults to [`StepOutcome`]).
    pub effect: E,
}

/// Single state node in a [`CheckGraph`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckNode<E = StepOutcome> {
    /// Outgoing directed edges from this node.
    pub edges: Vec<CheckEdge<E>>,
    /// Whether a sound graph-level partial-order reduction (POR) builder
    /// marked this node as a stub whose resting checks are verified elsewhere.
    ///
    /// # Soundness precondition
    ///
    /// Only set this flag when the builder guarantees every skipped resting
    /// state is checked elsewhere and no pruned system edge can hide a
    /// `Livelock` or `WriteLoop`. Never set it for pruned [`EdgeKind::User`]
    /// edges (a pruned user edge does not make a state non-resting).
    pub sleep_blocked: bool,
}

impl<E> Default for CheckNode<E> {
    fn default() -> Self {
        Self {
            edges: Vec::new(),
            sleep_blocked: false,
        }
    }
}

/// Finite directed transition graph rooted at node `0`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckGraph<E = StepOutcome> {
    /// Indexed state nodes starting at root node `0`.
    pub nodes: Vec<CheckNode<E>>,
}

impl<E> Default for CheckGraph<E> {
    fn default() -> Self {
        Self { nodes: Vec::new() }
    }
}

impl<E> CheckGraph<E> {
    /// Creates a graph pre-allocated with `num_nodes` empty nodes.
    #[must_use]
    pub fn new(num_nodes: usize) -> Self {
        Self {
            nodes: (0..num_nodes).map(|_| CheckNode::default()).collect(),
        }
    }

    /// Appends a new node and returns its index.
    pub fn add_node(&mut self) -> usize {
        let id = self.nodes.len();
        self.nodes.push(CheckNode::default());
        id
    }

    /// Adds a directed edge from `from` to `to` and returns its unique
    /// [`EdgeRef`].
    pub fn add_edge(
        &mut self,
        from: usize,
        to: usize,
        label: impl Into<String>,
        kind: EdgeKind,
        effect: E,
    ) -> EdgeRef {
        let idx = self.nodes[from].edges.len();
        self.nodes[from].edges.push(CheckEdge {
            to,
            label: label.into(),
            kind,
            effect,
        });
        (from, idx)
    }

    /// Marks or clears whether `node` is a sound graph-level POR stub whose
    /// resting checks are verified elsewhere.
    ///
    /// See [`CheckNode::sleep_blocked`] for the soundness precondition.
    pub fn set_sleep_blocked(&mut self, node: usize, blocked: bool) {
        self.nodes[node].sleep_blocked = blocked;
    }

    /// Returns the edge identified by `er`.
    #[must_use]
    pub fn edge(&self, er: EdgeRef) -> &CheckEdge<E> {
        &self.nodes[er.0].edges[er.1]
    }

    /// Resolves a slice of [`EdgeRef`]s into their edge label strings.
    #[must_use]
    pub fn labels(&self, edges: &[EdgeRef]) -> Vec<&str> {
        edges
            .iter()
            .map(|&er| self.edge(er).label.as_str())
            .collect()
    }

    /// Returns the total number of directed edges in the graph.
    #[must_use]
    pub fn edge_count(&self) -> usize {
        self.nodes.iter().map(|node| node.edges.len()).sum()
    }

    /// Computes BFS shortest paths from root node `0` across all edges.
    #[must_use]
    pub fn shortest_paths(&self) -> ShortestPaths {
        let n = self.nodes.len();
        let mut distance = vec![usize::MAX; n];
        let mut parent = vec![None; n];
        if n == 0 {
            return ShortestPaths { distance, parent };
        }

        distance[0] = 0;
        let mut queue = VecDeque::from([0usize]);
        while let Some(u) = queue.pop_front() {
            for (idx, edge) in self.nodes[u].edges.iter().enumerate() {
                let to = edge.to;
                if distance[to] == usize::MAX {
                    distance[to] = distance[u] + 1;
                    parent[to] = Some((u, (u, idx)));
                    queue.push_back(to);
                }
            }
        }
        ShortestPaths { distance, parent }
    }

    /// Computes strongly connected components using iterative Tarjan's
    /// algorithm over edges satisfying `follow`.
    #[must_use]
    pub fn components<F: Fn(&CheckEdge<E>) -> bool>(&self, follow: F) -> Components {
        let n = self.nodes.len();
        let adj: Vec<Vec<usize>> = self
            .nodes
            .iter()
            .map(|node| {
                node.edges
                    .iter()
                    .filter(|edge| follow(edge))
                    .map(|edge| edge.to)
                    .collect()
            })
            .collect();

        let members = tarjan_scc(&adj);
        let mut component_of = vec![0usize; n];
        for (cid, comp) in members.iter().enumerate() {
            for &node in comp {
                component_of[node] = cid;
            }
        }

        let cyclic: Vec<bool> = members
            .iter()
            .map(|comp| comp.len() > 1 || adj[comp[0]].contains(&comp[0]))
            .collect();

        let closed: Vec<bool> = members
            .iter()
            .enumerate()
            .map(|(cid, comp)| {
                !comp
                    .iter()
                    .any(|&node| adj[node].iter().any(|&to| component_of[to] != cid))
            })
            .collect();

        Components {
            members,
            component_of,
            cyclic,
            closed,
        }
    }

    /// Returns `true` if any node in `members` is marked `sleep_blocked`.
    #[must_use]
    pub fn any_sleep_blocked(&self, members: &[usize]) -> bool {
        members.iter().any(|&node| self.nodes[node].sleep_blocked)
    }

    /// Returns a shortest directed cycle starting and ending at `entry`,
    /// staying within `members`, and following only edges satisfying `follow`.
    #[must_use]
    pub fn shortest_cycle<F: Fn(&CheckEdge<E>) -> bool>(
        &self,
        entry: usize,
        members: &[usize],
        follow: F,
    ) -> Option<Vec<EdgeRef>> {
        if !members.contains(&entry) {
            return None;
        }
        let member_set: BTreeSet<usize> = members.iter().copied().collect();
        self.shortest_non_empty_walk(entry, entry, &member_set, follow)
    }

    /// Returns a shortest path over followed edges staying within `members`.
    ///
    /// Checks `members.contains(&from) && members.contains(&to)` before any
    /// zero-length shortcut: returns `Some(Vec::new())` when `from == to` and
    /// `from` is in `members`, and `None` if either endpoint is outside
    /// `members` or unreachable.
    #[must_use]
    pub fn shortest_path_within<F: Fn(&CheckEdge<E>) -> bool>(
        &self,
        from: usize,
        to: usize,
        members: &[usize],
        follow: F,
    ) -> Option<Vec<EdgeRef>> {
        if !members.contains(&from) || !members.contains(&to) {
            return None;
        }
        if from == to {
            return Some(Vec::new());
        }
        let member_set: BTreeSet<usize> = members.iter().copied().collect();
        self.shortest_non_empty_walk(from, to, &member_set, follow)
    }

    /// Returns a reachable system edge staying inside `component` whose effect
    /// satisfies `forbidden_at_rest`, breaking ties deterministically by
    /// `(paths.distance(from), from, edge_index)`.
    #[must_use]
    pub fn forbidden_edge_at_rest<F: Fn(&E) -> bool>(
        &self,
        components: &Components,
        component: usize,
        paths: &ShortestPaths,
        forbidden_at_rest: F,
    ) -> Option<EdgeRef> {
        let forbidden_at_rest = &forbidden_at_rest;
        components
            .members(component)
            .iter()
            .copied()
            .filter(|&from| paths.is_reachable(from))
            .flat_map(|from| {
                self.nodes[from]
                    .edges
                    .iter()
                    .enumerate()
                    .filter(move |(_, edge)| {
                        edge.kind.is_system()
                            && components.component_of(edge.to) == component
                            && forbidden_at_rest(&edge.effect)
                    })
                    .map(move |(idx, _)| (from, idx))
            })
            .min_by_key(|&(from, idx)| (paths.distance(from), from, idx))
    }

    /// Breadth-first search for a non-empty walk from `start` to `goal`,
    /// staying within `member_set` and following only edges satisfying
    /// `follow`.
    fn shortest_non_empty_walk<F: Fn(&CheckEdge<E>) -> bool>(
        &self,
        start: usize,
        goal: usize,
        member_set: &BTreeSet<usize>,
        follow: F,
    ) -> Option<Vec<EdgeRef>> {
        let mut parent: BTreeMap<usize, EdgeRef> = BTreeMap::new();
        let mut queue = VecDeque::from([start]);
        while let Some(u) = queue.pop_front() {
            for (idx, edge) in self.nodes[u].edges.iter().enumerate() {
                if !follow(edge) || !member_set.contains(&edge.to) {
                    continue;
                }
                let er = (u, idx);
                if edge.to == goal {
                    let mut path = vec![er];
                    let mut cur = u;
                    while cur != start {
                        let &prev_er = parent.get(&cur)?;
                        path.push(prev_er);
                        cur = prev_er.0;
                    }
                    path.reverse();
                    return Some(path);
                }
                if edge.to != start && !parent.contains_key(&edge.to) {
                    parent.insert(edge.to, er);
                    queue.push_back(edge.to);
                }
            }
        }
        None
    }
}

/// Shortest-path tree rooted at node `0` produced by
/// [`CheckGraph::shortest_paths`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShortestPaths {
    distance: Vec<usize>,
    parent: Vec<Option<(usize, EdgeRef)>>,
}

impl ShortestPaths {
    /// Returns the shortest distance from node `0` to `node`, or `usize::MAX`
    /// if `node` is unreachable.
    #[must_use]
    pub fn distance(&self, node: usize) -> usize {
        self.distance[node]
    }

    /// Returns `true` if `node` is reachable from root node `0`.
    #[must_use]
    pub fn is_reachable(&self, node: usize) -> bool {
        self.distance[node] != usize::MAX
    }

    /// Reconstructs a shortest sequence of [`EdgeRef`]s from node `0` to
    /// `node` (empty for node `0` or unreachable nodes).
    #[must_use]
    pub fn path_to(&self, node: usize) -> Vec<EdgeRef> {
        let mut path = Vec::new();
        let mut cur = node;
        while let Some((prev, er)) = self.parent[cur] {
            path.push(er);
            cur = prev;
        }
        path.reverse();
        path
    }

    /// Returns the reachable member of `members` with the smallest
    /// `(distance, node_id)`, or `None` if no member is reachable.
    #[must_use]
    pub fn closest(&self, members: &[usize]) -> Option<usize> {
        members
            .iter()
            .copied()
            .filter(|&node| self.is_reachable(node))
            .min_by_key(|&node| (self.distance[node], node))
    }
}

/// Strongly connected component decomposition produced by
/// [`CheckGraph::components`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Components {
    members: Vec<Vec<usize>>,
    component_of: Vec<usize>,
    cyclic: Vec<bool>,
    closed: Vec<bool>,
}

impl Components {
    /// Range of valid component IDs.
    #[must_use]
    pub fn ids(&self) -> Range<usize> {
        0..self.members.len()
    }

    /// Returns the node IDs belonging to `component`.
    #[must_use]
    pub fn members(&self, component: usize) -> &[usize] {
        &self.members[component]
    }

    /// Returns the component ID containing `node`.
    #[must_use]
    pub fn component_of(&self, node: usize) -> usize {
        self.component_of[node]
    }

    /// Returns `true` if `component` contains at least one cycle (including a
    /// self-loop).
    #[must_use]
    pub fn is_cyclic(&self, component: usize) -> bool {
        self.cyclic[component]
    }

    /// Returns `true` if no followed edge leaves `component`.
    #[must_use]
    pub fn is_closed(&self, component: usize) -> bool {
        self.closed[component]
    }
}

pub(crate) fn tarjan_scc(adj: &[Vec<usize>]) -> Vec<Vec<usize>> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edge_kind_and_step_outcome_helpers() {
        assert!(!EdgeKind::User.is_system());
        assert!(!EdgeKind::User.is_timer());
        assert!(EdgeKind::System.is_system());
        assert!(!EdgeKind::System.is_timer());
        assert!(EdgeKind::SystemTimer.is_system());
        assert!(EdgeKind::SystemTimer.is_timer());

        assert_eq!(StepOutcome::default(), StepOutcome::no_op());
        assert!(!StepOutcome::no_op().mutated_server);
        assert!(StepOutcome::mutated().mutated_server);
        assert!(!StepOutcome::mutated().exempt_periodic_write);
        assert!(StepOutcome::exempt_periodic_write().mutated_server);
        assert!(StepOutcome::exempt_periodic_write().exempt_periodic_write);
    }

    #[test]
    fn parallel_edges_with_identical_labels_are_disambiguated_by_edge_ref() {
        let mut g = CheckGraph::new(2);
        let e0 = g.add_edge(0, 1, "Reconcile", EdgeKind::System, StepOutcome::no_op());
        let e1 = g.add_edge(0, 1, "Reconcile", EdgeKind::System, StepOutcome::mutated());

        assert_ne!(e0, e1);
        assert_eq!(g.edge_count(), 2);
        assert!(!g.edge(e0).effect.mutated_server);
        assert!(g.edge(e1).effect.mutated_server);
        assert_eq!(g.labels(&[e0, e1]), vec!["Reconcile", "Reconcile"]);
    }

    #[test]
    fn shortest_paths_and_components_handle_empty_and_unreachable_nodes() {
        let empty: CheckGraph = CheckGraph::default();
        assert_eq!(empty.edge_count(), 0);
        let empty_sp = empty.shortest_paths();
        assert_eq!(empty_sp.closest(&[]), None);

        let mut g = CheckGraph::new(4);
        g.add_edge(0, 1, "User", EdgeKind::User, StepOutcome::no_op());
        g.add_edge(1, 2, "Sys", EdgeKind::System, StepOutcome::no_op());
        g.add_edge(2, 1, "Timer", EdgeKind::SystemTimer, StepOutcome::no_op());
        g.add_edge(3, 3, "Unreach", EdgeKind::System, StepOutcome::no_op());

        let sp = g.shortest_paths();
        assert!(sp.is_reachable(0));
        assert!(sp.is_reachable(2));
        assert!(!sp.is_reachable(3));
        assert_eq!(sp.distance(2), 2);
        assert_eq!(sp.closest(&[2, 1]), Some(1));
        assert_eq!(sp.closest(&[3]), None);
        assert_eq!(g.labels(&sp.path_to(2)), vec!["User", "Sys"]);

        let comps = g.components(|e| e.kind.is_system());
        assert_eq!(comps.component_of(1), comps.component_of(2));
        assert!(comps.is_cyclic(comps.component_of(1)));
        assert!(comps.is_closed(comps.component_of(1)));
        assert!(comps.is_cyclic(comps.component_of(3)));
        assert_eq!(comps.ids().len(), 3);
    }

    #[test]
    fn shortest_cycle_finds_self_loop_and_shortest_multi_hop_cycle() {
        let mut g = CheckGraph::new(4);
        let self_e = g.add_edge(0, 0, "Self", EdgeKind::System, StepOutcome::no_op());
        assert_eq!(
            g.shortest_cycle(0, &[0], |e| e.kind.is_system()),
            Some(vec![self_e])
        );

        let mut h = CheckGraph::new(4);
        let a = h.add_edge(0, 1, "A", EdgeKind::System, StepOutcome::no_op());
        let b = h.add_edge(1, 2, "B", EdgeKind::System, StepOutcome::no_op());
        let c = h.add_edge(2, 3, "C", EdgeKind::System, StepOutcome::no_op());
        let _d = h.add_edge(3, 0, "D", EdgeKind::System, StepOutcome::no_op());
        let short_back = h.add_edge(1, 0, "ShortBack", EdgeKind::System, StepOutcome::no_op());

        let cycle = h
            .shortest_cycle(0, &[0, 1, 2, 3], |e| e.kind.is_system())
            .expect("cycle");
        assert_eq!(cycle, vec![a, short_back]);

        // Restricting members excludes the 2-hop shortcut and still returns none if entry cannot close.
        assert_eq!(
            h.shortest_cycle(0, &[0, 2, 3], |e| e.kind.is_system()),
            None
        );

        // Removing short_back via label filter picks the 4-hop cycle.
        let long_cycle = h
            .shortest_cycle(0, &[0, 1, 2, 3], |e| e.label != "ShortBack")
            .expect("long cycle");
        assert_eq!(long_cycle.len(), 4);
        assert_eq!(&long_cycle[..3], &[a, b, c]);
    }

    #[test]
    fn shortest_cycle_and_path_within_check_membership_before_shortcuts() {
        let mut g = CheckGraph::new(3);
        let self_e = g.add_edge(0, 0, "Self", EdgeKind::System, StepOutcome::no_op());
        let e01 = g.add_edge(0, 1, "E01", EdgeKind::System, StepOutcome::no_op());
        let e12 = g.add_edge(1, 2, "E12", EdgeKind::System, StepOutcome::no_op());
        let _e20 = g.add_edge(2, 0, "E20", EdgeKind::System, StepOutcome::no_op());

        // Excluded entry with self-loop must return None (regression for old bug).
        assert_eq!(g.shortest_cycle(0, &[1, 2], |e| e.kind.is_system()), None);
        // Excluded endpoints for shortest_path_within (including from == to).
        assert_eq!(
            g.shortest_path_within(0, 0, &[1, 2], |e| e.kind.is_system()),
            None
        );
        assert_eq!(
            g.shortest_path_within(0, 1, &[1, 2], |e| e.kind.is_system()),
            None
        );
        assert_eq!(
            g.shortest_path_within(1, 0, &[1, 2], |e| e.kind.is_system()),
            None
        );

        // Included entry: empty path for shortest_path_within vs non-empty cycle.
        assert_eq!(
            g.shortest_path_within(0, 0, &[0, 1], |e| e.kind.is_system()),
            Some(Vec::new())
        );
        assert_eq!(
            g.shortest_cycle(0, &[0, 1], |e| e.kind.is_system()),
            Some(vec![self_e])
        );
        assert_eq!(
            g.shortest_path_within(0, 2, &[0, 1, 2], |e| e.kind.is_system()),
            Some(vec![e01, e12])
        );
        // Blocking intermediate member breaks path.
        assert_eq!(
            g.shortest_path_within(0, 2, &[0, 2], |e| e.kind.is_system()),
            None
        );
        // Non-empty cycle requires following only allowed edges within members.
        assert_eq!(g.shortest_cycle(1, &[0, 1, 2], |e| e.label != "E20"), None);
    }

    #[test]
    fn any_sleep_blocked_and_check_graph_equality() {
        let mut g1 = CheckGraph::new(3);
        g1.add_edge(0, 1, "A", EdgeKind::System, StepOutcome::no_op());
        let mut g2 = g1.clone();
        assert_eq!(g1, g2);
        assert!(!g1.any_sleep_blocked(&[]));
        assert!(!g1.any_sleep_blocked(&[0, 1, 2]));

        g2.set_sleep_blocked(2, true);
        assert_ne!(g1, g2);
        assert_ne!(g1.nodes[2], g2.nodes[2]);
        assert!(!g2.any_sleep_blocked(&[0, 1]));
        assert!(g2.any_sleep_blocked(&[0, 2]));
        assert_eq!(g2.nodes[0], g1.nodes[0]);
    }

    #[test]
    fn forbidden_edge_at_rest_filters_and_breaks_ties_deterministically() {
        // Node 0 -> 1 (dist 1) -> 2 (dist 2) and 0 -> 3 (dist 1).
        // Component {1, 2, 3} is cyclic via system edges.
        // Node 4 is unreachable and has a forbidden self-loop.
        let mut g = CheckGraph::new(6);
        g.add_edge(0, 3, "to3", EdgeKind::User, false);
        g.add_edge(0, 1, "to1", EdgeKind::User, false);
        // Node 1: dist 1, lower node id than 3.
        g.add_edge(1, 2, "1->2-ok", EdgeKind::System, false);
        g.add_edge(1, 2, "1->2-user-bad", EdgeKind::User, true);
        g.add_edge(1, 5, "1->5-exit-bad", EdgeKind::System, true);
        let e1_idx2 = g.add_edge(1, 2, "1->2-bad-first", EdgeKind::System, true);
        let _e1_idx3 = g.add_edge(1, 2, "1->2-bad-second", EdgeKind::System, true);
        g.add_edge(2, 3, "2->3-bad", EdgeKind::System, true);
        let e3_bad = g.add_edge(3, 1, "3->1-bad", EdgeKind::System, true);
        // Unreachable component {4}.
        g.add_edge(4, 4, "4->4-bad", EdgeKind::System, true);
        // Exit target {5}.
        g.add_edge(5, 5, "5->5-ok", EdgeKind::System, false);

        let paths = g.shortest_paths();
        let comps = g.components(|e| e.kind.is_system());
        let cid = comps.component_of(1);
        assert_eq!(cid, comps.component_of(2));
        assert_eq!(cid, comps.component_of(3));

        // Ties between (dist=1, node=1, idx=2), (dist=1, node=1, idx=3), (dist=1, node=3, idx=0),
        // and (dist=2, node=2, idx=0) resolve to e1_idx2.
        assert_eq!(
            g.forbidden_edge_at_rest(&comps, cid, &paths, |&bad| bad),
            Some(e1_idx2)
        );

        // Unreachable component returns None even though it has a forbidden system self-loop.
        let unreach_cid = comps.component_of(4);
        assert_eq!(
            g.forbidden_edge_at_rest(&comps, unreach_cid, &paths, |&bad| bad),
            None
        );

        // When only exit/user edges are forbidden, returns None.
        let mut g2 = CheckGraph::new(3);
        g2.add_edge(0, 1, "to1", EdgeKind::User, false);
        g2.add_edge(1, 1, "user-bad", EdgeKind::User, true);
        g2.add_edge(1, 2, "exit-bad", EdgeKind::System, true);
        g2.add_edge(1, 1, "sys-ok", EdgeKind::System, false);
        let p2 = g2.shortest_paths();
        let c2 = g2.components(|e| e.kind.is_system());
        assert_eq!(
            g2.forbidden_edge_at_rest(&c2, c2.component_of(1), &p2, |&bad| bad),
            None
        );

        // Verify distance beats node ID: add a shorter path to node 3 via a new graph.
        let mut g3 = CheckGraph::new(4);
        g3.add_edge(0, 3, "to3", EdgeKind::User, false); // dist(3) = 1
        g3.add_edge(0, 2, "to2", EdgeKind::User, false); // dist(2) = 1
        g3.add_edge(2, 1, "to1", EdgeKind::User, false); // dist(1) = 2
        g3.add_edge(1, 3, "1->3-bad", EdgeKind::System, true);
        let e3 = g3.add_edge(3, 1, "3->1-bad", EdgeKind::System, true);
        let p3 = g3.shortest_paths();
        let c3 = g3.components(|e| e.kind.is_system());
        assert_eq!(
            g3.forbidden_edge_at_rest(&c3, c3.component_of(1), &p3, |&bad| bad),
            Some(e3)
        );

        // Verify unused variable e3_bad sanity.
        assert_eq!(e3_bad, (3, 0));
    }
}
