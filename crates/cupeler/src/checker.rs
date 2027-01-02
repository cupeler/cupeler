//! MIP-0003 §2.2 Eventually Stable Reconciliation (ESR) transition-graph
//! checker, violation types, and periodic-write exemption rules.
//!
//! Given a [`CheckGraph`], [`verify_check_graph_with_hooks`] computes
//! iterative Tarjan strongly connected components over system edges
//! (`System` + `SystemTimer`) and checks every reachable SCC for:
//! 1. **Termination:** Every cycle of system edges lies inside a closed
//!    resting SCC and contains at least one [`EdgeKind::SystemTimer`] edge.
//! 2. **POR stub exclusion:** Any closed system SCC containing a node marked
//!    `sleep_blocked` is excluded from resting-place counts and checks (after
//!    still checking for non-timer cycles).
//! 3. **Quietness:** No disallowed server-mutating system edge occurs inside a
//!    closed resting SCC (`WriteLoop`).
//! 4. **Stability:** All states within a closed resting SCC share the same
//!    canonical observable (`UnstableRestingPlace`).
//! 5. **Resting invariants:** Optional per-state predicate evaluated on every
//!    member of each closed resting SCC (`InvariantViolation`).
//! 6. **Clean-start convergence:** Every member of each closed resting SCC
//!    matches the oracle observable (`OracleDivergence`).

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use crate::graph::{CheckGraph, EdgeKind, EdgeRef, ShortestPaths, StepOutcome, tarjan_scc};

/// Fail-closed modeling gap, replay divergence, or projection error returned
/// by an ESR model or replay world.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inconclusive(pub String);

impl fmt::Display for Inconclusive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Error for Inconclusive {}

/// Reason bounded ESR verification ended without proving convergence or finding
/// a concrete violation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InconclusiveReason {
    /// State-space exploration reached `ExploreConfig::max_states` (or
    /// `ReplayWorld::max_states`).
    MaxStatesExceeded {
        /// Configured state bound that was reached.
        max_states: usize,
    },
    /// Clean-start oracle evaluation exceeded
    /// `ExploreConfig::oracle_max_steps`.
    OracleStepLimitExceeded {
        /// Configured oracle step limit that was reached.
        max_steps: usize,
    },
    /// The model or replay world reported a fail-closed [`Inconclusive`] error.
    ModelError(Inconclusive),
}

impl fmt::Display for InconclusiveReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MaxStatesExceeded { max_states } => {
                write!(f, "max_states exceeded ({max_states})")
            }
            Self::OracleStepLimitExceeded { max_steps } => {
                write!(f, "oracle_max_steps exceeded ({max_steps})")
            }
            Self::ModelError(err) => write!(f, "model error: {err}"),
        }
    }
}

/// Concrete ESR violation found by [`verify_check_graph_with_hooks`] or an
/// explorer safety check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EsrViolation {
    /// A system cycle exists outside a closed resting SCC or contains no
    /// [`EdgeKind::SystemTimer`] edge.
    Livelock {
        /// Shortest trace from node `0` reaching the cycle entry.
        trace: Vec<String>,
        /// Edge labels forming a shortest cycle from the entry node.
        cycle_edges: Vec<String>,
        /// Node IDs participating in the violating SCC.
        cycle_nodes: Vec<usize>,
    },
    /// A disallowed server-mutating system edge occurred inside a closed
    /// resting SCC.
    WriteLoop {
        /// Shortest trace from node `0` reaching `from_node`.
        trace: Vec<String>,
        /// Label of the disallowed mutating edge.
        write_edge: String,
        /// Source node of the mutating edge.
        from_node: usize,
        /// Target node of the mutating edge.
        to_node: usize,
    },
    /// A closed resting SCC contains states with differing observables.
    UnstableRestingPlace {
        /// Shortest trace from node `0` reaching the SCC.
        trace: Vec<String>,
        /// Node IDs in the unstable component.
        cycle_nodes: Vec<usize>,
    },
    /// A state violated a declared safety or resting invariant.
    InvariantViolation {
        /// Shortest trace from node `0` reaching the violating state.
        trace: Vec<String>,
        /// Human-readable description of the violated invariant.
        detail: String,
    },
    /// A closed resting state's observable diverged from the clean-start
    /// oracle.
    OracleDivergence {
        /// Shortest trace from node `0` reaching the diverging state.
        trace: Vec<String>,
        /// Observable produced by the live controller.
        actual: String,
        /// Observable produced by a fresh controller on sanitized inputs.
        expected: String,
    },
}

impl EsrViolation {
    /// Returns the shortest root-to-violation trace associated with this
    /// violation.
    #[must_use]
    pub fn trace(&self) -> &[String] {
        match self {
            Self::Livelock { trace, .. }
            | Self::WriteLoop { trace, .. }
            | Self::UnstableRestingPlace { trace, .. }
            | Self::InvariantViolation { trace, .. }
            | Self::OracleDivergence { trace, .. } => trace,
        }
    }
}

impl fmt::Display for EsrViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Livelock {
                trace,
                cycle_edges,
                cycle_nodes,
            } => write!(
                f,
                "Livelock at trace {trace:?} over cycle_edges {cycle_edges:?} (nodes {cycle_nodes:?})"
            ),
            Self::WriteLoop {
                trace,
                write_edge,
                from_node,
                to_node,
            } => write!(
                f,
                "WriteLoop at trace {trace:?} on edge {write_edge:?} ({from_node} -> {to_node})"
            ),
            Self::UnstableRestingPlace { trace, cycle_nodes } => write!(
                f,
                "UnstableRestingPlace at trace {trace:?} (nodes {cycle_nodes:?})"
            ),
            Self::InvariantViolation { trace, detail } => {
                write!(f, "InvariantViolation at trace {trace:?}: {detail}")
            }
            Self::OracleDivergence {
                trace,
                actual,
                expected,
            } => write!(
                f,
                "OracleDivergence at trace {trace:?}: actual={actual:?}, expected={expected:?}"
            ),
        }
    }
}

/// Verification result returned inside [`EsrReport`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EsrOutcome {
    /// All reachable resting components converged without violations.
    Converged,
    /// One or more concrete ESR violations were discovered (sorted by shortest
    /// trace length first).
    Violations(Vec<EsrViolation>),
    /// Verification stopped before completing without proving convergence.
    Inconclusive {
        /// States explored before stopping.
        states: usize,
        /// Edges explored before stopping.
        edges: usize,
        /// Reason exploration or oracle evaluation stopped.
        reason: InconclusiveReason,
    },
}

/// Summary report returned by ESR verification and exploration functions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EsrReport {
    /// Total explored states.
    pub states: usize,
    /// Total explored transitions.
    pub edges: usize,
    /// Number of reachable closed resting SCCs (excluding `sleep_blocked`
    /// POR stub components).
    pub resting_components: usize,
    /// Final verification outcome.
    pub outcome: EsrOutcome,
}

impl EsrReport {
    /// Returns `true` if verification proved convergence with zero violations.
    #[must_use]
    pub fn is_converged(&self) -> bool {
        matches!(self.outcome, EsrOutcome::Converged)
    }

    /// Returns the report if verification proved convergence, or an
    /// [`EsrError`] describing the shortest violation or inconclusive reason.
    ///
    /// [`EsrError`] implements [`Error`], so `?` propagates it from any test
    /// that returns a `Result` and from `proptest!` bodies, where the generated
    /// inputs are then shrunk to a minimal failing case.
    ///
    /// # Errors
    ///
    /// Returns [`EsrError`] if `self.outcome` is [`EsrOutcome::Violations`] or
    /// [`EsrOutcome::Inconclusive`]. An inconclusive search is an error because
    /// it proved nothing.
    pub fn into_result(self) -> Result<Self, EsrError> {
        if self.is_converged() {
            Ok(self)
        } else {
            Err(EsrError { report: self })
        }
    }

    /// Panics with the shortest violation trace or inconclusive reason unless
    /// [`Self::is_converged`] is `true`.
    ///
    /// # Panics
    ///
    /// Panics if `self.outcome` is [`EsrOutcome::Violations`] or
    /// [`EsrOutcome::Inconclusive`].
    pub fn assert_converges(&self) {
        if !self.is_converged() {
            panic!("{}", DisplayFailure(self));
        }
    }
}

/// Error returned by [`EsrReport::into_result`] when convergence was not
/// proved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EsrError {
    report: EsrReport,
}

impl EsrError {
    /// Returns the full report, whose outcome is never
    /// [`EsrOutcome::Converged`].
    #[must_use]
    pub fn report(&self) -> &EsrReport {
        &self.report
    }
}

impl fmt::Display for EsrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        DisplayFailure(&self.report).fmt(f)
    }
}

impl Error for EsrError {}

struct DisplayFailure<'a>(&'a EsrReport);

impl fmt::Display for DisplayFailure<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let EsrReport {
            states,
            edges,
            resting_components: resting,
            ref outcome,
        } = *self.0;
        match outcome {
            EsrOutcome::Converged => write!(f, "ESR verification converged"),
            EsrOutcome::Violations(violations) => match violations.first() {
                Some(first) => write!(
                    f,
                    "ESR verification failed with {} violation(s) (states={states}, edges={edges}, resting={resting}): {first}",
                    violations.len(),
                ),
                None => write!(
                    f,
                    "ESR verification failed with empty Violations list (states={states}, edges={edges}, resting={resting})"
                ),
            },
            EsrOutcome::Inconclusive {
                states,
                edges,
                reason,
            } => write!(
                f,
                "ESR verification INCONCLUSIVE (states={states}, edges={edges}, resting={resting}): {reason}"
            ),
        }
    }
}

/// Declarative rule defining a healthy steady-state periodic writer whose
/// writes may set `StepOutcome::exempt_periodic_write = true` when all four
/// CIP-0001 §4.1 conditions hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeriodicWriteRule<'a> {
    /// Exact declared step name allowed to perform the periodic write.
    pub step_name: &'a str,
    /// Allowed RFC 6901 JSON pointer prefixes (exact match or strict
    /// `/`-delimited descendant).
    pub allowed_pointers: &'a [&'a str],
    /// Minimum required interval in seconds between `now_secs` and the next
    /// scheduled deadline after the write.
    pub min_interval_secs: u64,
}

/// Pre/post observations checked against a [`PeriodicWriteRule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeriodicWriteCheck<'a> {
    /// Name of the step that performed the write.
    pub step_name: &'a str,
    /// Whether the due-deadline guard held immediately before the write.
    pub due_before_write: bool,
    /// Whether the step created or deleted any objects.
    pub created_or_deleted_objects: bool,
    /// RFC 6901 JSON pointers modified by the write.
    pub changed_pointers: &'a [&'a str],
    /// Whether the due-deadline guard still holds immediately after the write.
    pub due_after_write: bool,
    /// Current clock timestamp in seconds when the write executed.
    pub now_secs: u64,
    /// Next scheduled deadline in seconds recorded after the write.
    pub next_deadline_after_write: Option<u64>,
}

impl PeriodicWriteRule<'_> {
    /// Returns `true` only when all four CIP-0001 §4.1 conditions hold:
    /// 1. `check.step_name == self.step_name`.
    /// 2. `check.due_before_write` is `true`.
    /// 3. No objects were created or deleted, and every pointer in
    ///    `check.changed_pointers` matches an allowlisted pointer (exact match
    ///    or strict `/`-delimited descendant).
    /// 4. `check.due_after_write` is `false` and
    ///    `check.next_deadline_after_write` is at least
    ///    `now_secs + min_interval_secs`.
    #[must_use]
    pub fn allows(&self, check: &PeriodicWriteCheck<'_>) -> bool {
        if check.step_name != self.step_name || !check.due_before_write {
            return false;
        }
        if check.created_or_deleted_objects {
            return false;
        }
        if !check.changed_pointers.iter().all(|&changed| {
            self.allowed_pointers
                .iter()
                .any(|&allowed| pointer_matches(allowed, changed))
        }) {
            return false;
        }
        if check.due_after_write {
            return false;
        }
        check.next_deadline_after_write.is_some_and(|deadline| {
            u128::from(deadline) >= u128::from(check.now_secs) + u128::from(self.min_interval_secs)
        })
    }
}

fn pointer_matches(allowed: &str, changed: &str) -> bool {
    if allowed == changed {
        return true;
    }
    if allowed.is_empty() {
        return changed.starts_with('/');
    }
    changed.len() > allowed.len()
        && changed.starts_with(allowed)
        && changed.as_bytes()[allowed.len()] == b'/'
}

fn owned_labels<E>(graph: &CheckGraph<E>, edges: &[EdgeRef]) -> Vec<String> {
    graph.labels(edges).into_iter().map(str::to_owned).collect()
}

fn find_non_timer_cycle<E>(
    graph: &CheckGraph<E>,
    members: &[usize],
    sp: &ShortestPaths,
) -> Option<(Vec<usize>, Vec<EdgeRef>)> {
    let local_index: BTreeMap<usize, usize> = members
        .iter()
        .enumerate()
        .map(|(idx, &node)| (node, idx))
        .collect();

    let mut adj = vec![Vec::new(); members.len()];
    for (idx, &node) in members.iter().enumerate() {
        for edge in &graph.nodes[node].edges {
            if edge.kind == EdgeKind::System
                && let Some(&to_idx) = local_index.get(&edge.to)
            {
                adj[idx].push(to_idx);
            }
        }
    }

    for sub in tarjan_scc(&adj) {
        let is_cyclic = sub.len() > 1 || adj[sub[0]].contains(&sub[0]);
        if !is_cyclic {
            continue;
        }
        let sub_nodes: Vec<usize> = sub.into_iter().map(|i| members[i]).collect();
        let entry = sp.closest(&sub_nodes).unwrap_or(sub_nodes[0]);
        let cycle_edges = graph
            .shortest_cycle(entry, &sub_nodes, |e| e.kind == EdgeKind::System)
            .unwrap_or_default();
        return Some((sub_nodes, cycle_edges));
    }
    None
}

pub(crate) fn format_observable_pair<Obs: fmt::Display + fmt::Debug>(
    actual: &Obs,
    expected: &Obs,
) -> (String, String) {
    let actual_disp = actual.to_string();
    let expected_disp = expected.to_string();
    if actual_disp == expected_disp {
        (format!("{actual:?}"), format!("{expected:?}"))
    } else {
        (actual_disp, expected_disp)
    }
}

/// Core graph verifier comparing observables through caller-supplied equality
/// and oracle hooks so explorers can store non-`Clone` typed `Observable`
/// values without stringifying them first.
pub(crate) fn verify_check_graph_core<E, W, S, C, I>(
    graph: &CheckGraph<E>,
    is_disallowed_write: W,
    observables_equal: S,
    mut check_oracle: C,
    resting_invariant: I,
) -> EsrReport
where
    W: Fn(&E) -> bool,
    S: Fn(usize, usize) -> bool,
    C: FnMut(usize, usize) -> Result<Option<(String, String)>, InconclusiveReason>,
    I: Fn(usize) -> Option<String>,
{
    let n = graph.nodes.len();
    if n == 0 {
        return EsrReport {
            states: 0,
            edges: 0,
            resting_components: 0,
            outcome: EsrOutcome::Converged,
        };
    }

    let edge_count = graph.edge_count();
    let sp = graph.shortest_paths();
    let comps = graph.components(|e| e.kind.is_system());

    let mut resting_components = 0usize;
    let mut violations = Vec::new();

    for cid in comps.ids() {
        let members = comps.members(cid);
        let Some(first) = sp.closest(members) else {
            continue;
        };

        if !comps.is_closed(cid) {
            if comps.is_cyclic(cid) {
                let cycle_edges = graph
                    .shortest_cycle(first, members, |e| e.kind.is_system())
                    .unwrap_or_default();
                violations.push(EsrViolation::Livelock {
                    trace: owned_labels(graph, &sp.path_to(first)),
                    cycle_edges: owned_labels(graph, &cycle_edges),
                    cycle_nodes: members.to_vec(),
                });
            }
            continue;
        }

        let has_sleep_blocked = graph.any_sleep_blocked(members);

        if comps.is_cyclic(cid)
            && let Some((cycle_nodes, cycle_edges)) = find_non_timer_cycle(graph, members, &sp)
        {
            let entry = sp.closest(&cycle_nodes).unwrap_or(first);
            violations.push(EsrViolation::Livelock {
                trace: owned_labels(graph, &sp.path_to(entry)),
                cycle_edges: owned_labels(graph, &cycle_edges),
                cycle_nodes,
            });
            continue;
        }

        if has_sleep_blocked {
            continue;
        }

        resting_components += 1;

        let mut ordered_members = members.to_vec();
        ordered_members.sort_by_key(|&m| (sp.distance(m), m));

        // Quietness: disallow non-exempt mutating system edges inside a closed resting SCC.
        if let Some((from_node, edge_idx)) =
            graph.forbidden_edge_at_rest(&comps, cid, &sp, &is_disallowed_write)
        {
            let edge = graph.edge((from_node, edge_idx));
            violations.push(EsrViolation::WriteLoop {
                trace: owned_labels(graph, &sp.path_to(from_node)),
                write_edge: edge.label.clone(),
                from_node,
                to_node: edge.to,
            });
            continue;
        }

        // Stability: all states in the closed resting SCC share one observable.
        if ordered_members
            .iter()
            .any(|&m| m != first && !observables_equal(first, m))
        {
            violations.push(EsrViolation::UnstableRestingPlace {
                trace: owned_labels(graph, &sp.path_to(first)),
                cycle_nodes: members.to_vec(),
            });
            continue;
        }

        // Resting invariants.
        if let Some((bad_state, detail)) = ordered_members
            .iter()
            .find_map(|&m| resting_invariant(m).map(|d| (m, d)))
        {
            violations.push(EsrViolation::InvariantViolation {
                trace: owned_labels(graph, &sp.path_to(bad_state)),
                detail,
            });
            continue;
        }

        // Clean-start convergence: check every member in (distance, node_id) order.
        for m in ordered_members {
            match check_oracle(first, m) {
                Ok(None) => {}
                Ok(Some((actual, expected))) => {
                    violations.push(EsrViolation::OracleDivergence {
                        trace: owned_labels(graph, &sp.path_to(m)),
                        actual,
                        expected,
                    });
                    break;
                }
                Err(reason) => {
                    if !violations.is_empty() {
                        sort_violations(&mut violations);
                        return EsrReport {
                            states: n,
                            edges: edge_count,
                            resting_components,
                            outcome: EsrOutcome::Violations(violations),
                        };
                    }
                    return EsrReport {
                        states: n,
                        edges: edge_count,
                        resting_components,
                        outcome: EsrOutcome::Inconclusive {
                            states: n,
                            edges: edge_count,
                            reason,
                        },
                    };
                }
            }
        }
    }

    let outcome = if violations.is_empty() {
        EsrOutcome::Converged
    } else {
        sort_violations(&mut violations);
        EsrOutcome::Violations(violations)
    };

    EsrReport {
        states: n,
        edges: edge_count,
        resting_components,
        outcome,
    }
}

pub(crate) fn sort_violations(violations: &mut [EsrViolation]) {
    violations.sort_by(|a, b| {
        a.trace()
            .len()
            .cmp(&b.trace().len())
            .then_with(|| format!("{a:?}").cmp(&format!("{b:?}")))
    });
}

/// Checks Termination, POR stub exclusion, Quietness (via
/// `is_disallowed_write`), Stability, resting invariants, and Clean-Start
/// Convergence across every reachable SCC of `graph`.
///
/// Observables are compared with [`Eq`]; [`fmt::Display`] (falling back to
/// [`fmt::Debug`] when `Display` strings collide) is used strictly for
/// diagnostic formatting.
pub fn verify_check_graph_with_hooks<E, Obs, O, R, I, W>(
    graph: &CheckGraph<E>,
    is_disallowed_write: W,
    observable_of: O,
    mut oracle_for_resting: R,
    resting_invariant: I,
) -> EsrReport
where
    W: Fn(&E) -> bool,
    Obs: Eq + fmt::Display + fmt::Debug,
    O: Fn(usize) -> Obs,
    R: FnMut(usize) -> Result<Obs, InconclusiveReason>,
    I: Fn(usize) -> Option<String>,
{
    verify_check_graph_core(
        graph,
        is_disallowed_write,
        |a, b| observable_of(a) == observable_of(b),
        |first, m| {
            let actual = observable_of(first);
            let expected = oracle_for_resting(m)?;
            if actual == expected {
                Ok(None)
            } else {
                Ok(Some(format_observable_pair(&actual, &expected)))
            }
        },
        resting_invariant,
    )
}

/// Checks a [`CheckGraph<StepOutcome>`], treating any edge with
/// `mutated_server && !exempt_periodic_write` as a disallowed write.
pub fn verify_check_graph<Obs, O, R, I>(
    graph: &CheckGraph<StepOutcome>,
    observable_of: O,
    oracle_for_resting: R,
    resting_invariant: I,
) -> EsrReport
where
    Obs: Eq + fmt::Display + fmt::Debug,
    O: Fn(usize) -> Obs,
    R: FnMut(usize) -> Result<Obs, InconclusiveReason>,
    I: Fn(usize) -> Option<String>,
{
    verify_check_graph_with_hooks(
        graph,
        |e| e.mutated_server && !e.exempt_periodic_write,
        observable_of,
        oracle_for_resting,
        resting_invariant,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn periodic_write_rule_enforces_all_four_conditions() {
        let rule = PeriodicWriteRule {
            step_name: "RenewLease",
            allowed_pointers: &["/status/renewTime", "/status/counter"],
            min_interval_secs: 300,
        };

        let ok = PeriodicWriteCheck {
            step_name: "RenewLease",
            due_before_write: true,
            created_or_deleted_objects: false,
            changed_pointers: &["/status/renewTime", "/status/renewTime/nanos"],
            due_after_write: false,
            now_secs: 1000,
            next_deadline_after_write: Some(1300),
        };
        assert!(rule.allows(&ok));

        // Condition 1: wrong step name.
        assert!(!rule.allows(&PeriodicWriteCheck {
            step_name: "OtherStep",
            ..ok
        }));
        // Condition 2: premature write before due deadline.
        assert!(!rule.allows(&PeriodicWriteCheck {
            due_before_write: false,
            ..ok
        }));
        // Condition 3a: created/deleted objects.
        assert!(!rule.allows(&PeriodicWriteCheck {
            created_or_deleted_objects: true,
            ..ok
        }));
        // Condition 3b: sibling prefix collision must be rejected.
        assert!(!rule.allows(&PeriodicWriteCheck {
            changed_pointers: &["/status/renewTimeExtra"],
            ..ok
        }));
        // Condition 4a: still due after write.
        assert!(!rule.allows(&PeriodicWriteCheck {
            due_after_write: true,
            ..ok
        }));
        // Condition 4b: missing deadline or interval too short.
        assert!(!rule.allows(&PeriodicWriteCheck {
            next_deadline_after_write: None,
            ..ok
        }));
        assert!(!rule.allows(&PeriodicWriteCheck {
            next_deadline_after_write: Some(1299),
            ..ok
        }));
    }

    #[test]
    fn rejects_non_exempt_write_loop_and_accepts_exempt_periodic_write() {
        let mut bad = CheckGraph::new(2);
        bad.add_edge(0, 1, "Timer", EdgeKind::SystemTimer, StepOutcome::no_op());
        bad.add_edge(
            1,
            0,
            "RewriteStatus",
            EdgeKind::System,
            StepOutcome::mutated(),
        );
        let report = verify_check_graph(&bad, |_| "ok", |_| Ok("ok"), |_| None);
        assert!(!report.is_converged());
        match &report.outcome {
            EsrOutcome::Violations(vs) => assert!(matches!(
                vs.as_slice(),
                [EsrViolation::WriteLoop { write_edge, from_node: 1, to_node: 0, .. }]
                if write_edge == "RewriteStatus"
            )),
            other => panic!("expected WriteLoop, got {other:?}"),
        }

        let mut good = CheckGraph::new(2);
        good.add_edge(0, 1, "Timer", EdgeKind::SystemTimer, StepOutcome::no_op());
        good.add_edge(
            1,
            0,
            "PeriodicAudit",
            EdgeKind::System,
            StepOutcome::exempt_periodic_write(),
        );
        let good_report = verify_check_graph(&good, |_| "ok", |_| Ok("ok"), |_| None);
        good_report.assert_converges();
        assert_eq!(good_report.resting_components, 1);
    }

    #[test]
    fn excludes_sleep_blocked_closed_scc_unless_non_timer_livelock() {
        let mut stub = CheckGraph::new(1);
        stub.set_sleep_blocked(0, true);
        let r = verify_check_graph(&stub, |_| "ok", |_| Ok("ok"), |_| None);
        r.assert_converges();
        assert_eq!(r.resting_components, 0);

        let mut spin_stub = CheckGraph::new(2);
        spin_stub.set_sleep_blocked(0, true);
        spin_stub.add_edge(0, 1, "SpinA", EdgeKind::System, StepOutcome::no_op());
        spin_stub.add_edge(1, 0, "SpinB", EdgeKind::System, StepOutcome::no_op());
        let spin_r = verify_check_graph(&spin_stub, |_| "ok", |_| Ok("ok"), |_| None);
        assert!(matches!(
            spin_r.outcome,
            EsrOutcome::Violations(ref vs) if matches!(vs.as_slice(), [EsrViolation::Livelock { .. }])
        ));
    }

    #[test]
    fn propagates_oracle_inconclusive_reason() {
        let mut g = CheckGraph::new(1);
        g.add_edge(0, 0, "Timer", EdgeKind::SystemTimer, StepOutcome::no_op());
        let r = verify_check_graph(
            &g,
            |_| "ok",
            |_| Err(InconclusiveReason::OracleStepLimitExceeded { max_steps: 4 }),
            |_| None,
        );
        assert_eq!(
            r.outcome,
            EsrOutcome::Inconclusive {
                states: 1,
                edges: 1,
                reason: InconclusiveReason::OracleStepLimitExceeded { max_steps: 4 },
            }
        );
    }

    #[test]
    fn display_and_pointer_root_edge_cases() {
        let err = Inconclusive("gap".to_string());
        assert_eq!(err.to_string(), "gap");
        assert!(
            InconclusiveReason::ModelError(err)
                .to_string()
                .contains("gap")
        );
        assert!(
            InconclusiveReason::MaxStatesExceeded { max_states: 10 }
                .to_string()
                .contains("10")
        );
        assert!(
            InconclusiveReason::OracleStepLimitExceeded { max_steps: 5 }
                .to_string()
                .contains("5")
        );
        assert!(pointer_matches("", "/status/foo"));
        assert!(pointer_matches("", ""));
        assert!(!pointer_matches("", "status"));
    }
}
