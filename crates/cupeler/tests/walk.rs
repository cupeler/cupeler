//! Pins the exact verdict, trace, and bounds of `walk_model` and `walk_trace`.

use cupeler::{
    EdgeKind, EsrModel, EsrViolation, ExploreConfig, Inconclusive, InconclusiveReason,
    ProgressFailure, ProgressViolation, StepOutcome, TraceWorld, Walk, WalkError, explore_model,
    walk_model, walk_trace,
};

use EdgeKind::{System, SystemTimer, User};

const WRITE: StepOutcome = StepOutcome::mutated();
const IDLE: StepOutcome = StepOutcome::no_op();
const RENEW: StepOutcome = StepOutcome::exempt_periodic_write();

/// `(from, label, kind, outcome, to)`
type Edge = (u8, &'static str, EdgeKind, StepOutcome, u8);

/// A state machine given as an edge list, starting at state `0`.
#[derive(Clone, Copy, Debug)]
struct Table {
    edges: &'static [Edge],
    observable: fn(u8) -> u8,
    clean_start: fn(u8) -> u8,
    resting: fn(u8) -> Option<String>,
    safety: fn(u8) -> Option<String>,
    at: u8,
}

fn table(edges: &'static [Edge]) -> Table {
    Table {
        edges,
        observable: |_| 0,
        clean_start: |at| at,
        resting: |_| None,
        safety: |_| None,
        at: 0,
    }
}

impl Table {
    fn edge(&self, label: &str) -> Result<Edge, Inconclusive> {
        self.edges
            .iter()
            .copied()
            .find(|e| e.0 == self.at && e.1 == label)
            .filter(|e| e.1 != "broken")
            .ok_or_else(|| Inconclusive(format!("cannot run {label}")))
    }

    fn steps(&self) -> Vec<(&'static str, EdgeKind)> {
        let here = self.edges.iter().filter(|e| e.0 == self.at);
        here.map(|e| (e.1, e.2)).collect()
    }
}

impl EsrModel for Table {
    type Context = ();
    type Step = (&'static str, EdgeKind);
    type StateKey = u8;
    type Observable = u8;

    fn state_key(&self) -> Result<u8, Inconclusive> {
        Ok(self.at)
    }

    fn observable(&self) -> u8 {
        (self.observable)(self.at)
    }

    fn enabled(&self) -> Vec<Self::Step> {
        self.steps()
    }

    fn edge_kind(step: &Self::Step) -> EdgeKind {
        step.1
    }

    fn apply(&mut self, _: &mut (), step: &Self::Step) -> Result<StepOutcome, Inconclusive> {
        let (.., outcome, to) = self.edge(step.0)?;
        self.at = to;
        Ok(outcome)
    }

    fn prepare_clean_start(&self) -> Self {
        Self {
            at: (self.clean_start)(self.at),
            ..*self
        }
    }

    fn check_resting_invariant(&self) -> Option<String> {
        (self.resting)(self.at)
    }

    fn check_safety_invariant(&self) -> Option<String> {
        (self.safety)(self.at)
    }
}

fn walk<const N: usize>(
    model: Table,
    choices: [usize; N],
) -> Result<Walk<(&'static str, EdgeKind), Table>, WalkError<EsrViolation>> {
    walk_model(model, choices, ExploreConfig::default())
}

fn labels<const N: usize>(steps: [(&'static str, EdgeKind); N]) -> Vec<String> {
    steps.iter().map(|s| format!("{s:?}")).collect()
}

#[track_caller]
fn violation(model: Table) -> EsrViolation {
    // Exhaustive search must agree that the model is broken.
    assert!(!explore_model(model, ExploreConfig::default()).is_converged());
    match walk(model, []) {
        Err(WalkError::Violation(violation)) => violation,
        other => panic!("expected a violation, got {other:?}"),
    }
}

#[test]
fn choices_wrap_around_and_then_the_system_settles() {
    const EDGES: &[Edge] = &[
        (0, "idle", System, IDLE, 0),
        (0, "edit", User, IDLE, 1),
        (1, "edit", User, IDLE, 2),
        (2, "reconcile", System, WRITE, 3),
        (3, "tick", SystemTimer, IDLE, 3),
    ];
    // Choice 3 of two enabled steps is step 1. The last choice has one option.
    let walk = walk(table(EDGES), [3, usize::MAX]).expect("walk settles");
    assert_eq!(walk.settled.at, 3);
    assert_eq!(
        walk.steps.iter().map(|s| s.0).collect::<Vec<_>>(),
        ["edit", "edit", "reconcile", "tick"]
    );
}

#[test]
fn choices_past_a_dead_end_are_ignored() {
    const EDGES: &[Edge] = &[(0, "go", User, IDLE, 1)];
    let walk = walk(table(EDGES), [0, 0, 0]).expect("walk settles");
    assert_eq!(walk.steps, [("go", User)]);
}

#[test]
fn system_steps_run_before_timers_and_exempt_writes_may_repeat() {
    const EDGES: &[Edge] = &[
        (0, "tick", SystemTimer, WRITE, 9),
        (0, "start", System, WRITE, 1),
        (1, "renew", SystemTimer, RENEW, 1),
    ];
    let walk = walk(table(EDGES), []).expect("walk settles");
    assert_eq!(walk.steps, [("start", System), ("renew", SystemTimer)]);
}

#[test]
fn livelock_reports_the_cycle_without_a_timer() {
    const EDGES: &[Edge] = &[
        (0, "start", System, IDLE, 1),
        (1, "ping", System, IDLE, 2),
        (2, "pong", System, IDLE, 1),
    ];
    assert_eq!(
        violation(table(EDGES)),
        EsrViolation::Livelock {
            trace: labels([("start", System)]),
            cycle_edges: labels([("ping", System), ("pong", System)]),
            cycle_nodes: vec![1, 2],
        }
    );
}

#[test]
fn write_loop_reports_the_repeating_write() {
    const EDGES: &[Edge] = &[
        (0, "tick", SystemTimer, IDLE, 1),
        (1, "rewrite", System, WRITE, 0),
    ];
    assert_eq!(
        violation(table(EDGES)),
        EsrViolation::WriteLoop {
            trace: labels([("tick", SystemTimer)]),
            write_edge: format!("{:?}", ("rewrite", System)),
            from_node: 1,
            to_node: 0,
        }
    );
}

#[test]
fn unstable_resting_place_reports_the_flapping_states() {
    const EDGES: &[Edge] = &[
        (0, "tick", SystemTimer, IDLE, 1),
        (1, "tock", SystemTimer, IDLE, 0),
    ];
    let model = Table {
        observable: |at| at,
        ..table(EDGES)
    };
    assert_eq!(
        violation(model),
        EsrViolation::UnstableRestingPlace {
            trace: vec![],
            cycle_nodes: vec![0, 1],
        }
    );
}

#[test]
fn invariants_report_where_they_first_fail() {
    const EDGES: &[Edge] = &[
        (0, "start", System, IDLE, 1),
        (1, "finish", System, IDLE, 2),
    ];
    let transient = Table {
        safety: |at| (at == 1).then(|| "halfway".into()),
        ..table(EDGES)
    };
    assert_eq!(
        violation(transient),
        EsrViolation::InvariantViolation {
            trace: labels([("start", System)]),
            detail: "halfway".into(),
        }
    );
    let at_rest = Table {
        resting: |at| Some(format!("rested at {at}")),
        ..table(EDGES)
    };
    assert_eq!(
        violation(at_rest),
        EsrViolation::InvariantViolation {
            trace: labels([("start", System), ("finish", System)]),
            detail: "rested at 2".into(),
        }
    );
}

#[test]
fn oracle_divergence_compares_with_a_fresh_controller() {
    const EDGES: &[Edge] = &[(1, "create", System, WRITE, 2)];
    let model = Table {
        observable: |at| at,
        clean_start: |_| 1,
        ..table(EDGES)
    };
    let violation = violation(model);
    assert_eq!(
        violation,
        EsrViolation::OracleDivergence {
            trace: vec![],
            actual: "0".into(),
            expected: "2".into(),
        }
    );
    assert_eq!(
        WalkError::Violation(violation.clone()).to_string(),
        violation.to_string()
    );
}

#[test]
fn bounds_and_model_errors_are_inconclusive() {
    const LINE: &[Edge] = &[(0, "a", System, IDLE, 1), (1, "b", System, IDLE, 2)];
    let bounded = |cfg| walk_model(table(LINE), [], cfg).expect_err("bound is too small");
    let err = bounded(ExploreConfig {
        max_states: 2,
        ..ExploreConfig::default()
    });
    assert_eq!(
        err,
        WalkError::Inconclusive {
            trace: labels([("a", System), ("b", System)]),
            reason: InconclusiveReason::MaxStatesExceeded { max_states: 2 },
        }
    );
    assert!(err.to_string().starts_with("walk INCONCLUSIVE at trace"));

    let slow_oracle = Table {
        clean_start: |_| 0,
        ..table(LINE)
    };
    let cfg = ExploreConfig {
        oracle_max_steps: 1,
        ..ExploreConfig::default()
    };
    assert!(matches!(
        walk_model(slow_oracle, [], cfg),
        Err(WalkError::Inconclusive {
            reason: InconclusiveReason::OracleStepLimitExceeded { max_steps: 1 },
            ..
        })
    ));

    const BROKEN: &[Edge] = &[(0, "broken", System, IDLE, 1)];
    assert_eq!(
        walk(table(BROKEN), []).expect_err("step fails"),
        WalkError::Inconclusive {
            trace: labels([("broken", System)]),
            reason: InconclusiveReason::ModelError(Inconclusive("cannot run broken".into())),
        }
    );
}

#[test]
fn report_converts_into_a_result() {
    let report = explore_model(table(&[]), ExploreConfig::default());
    assert_eq!(report.clone().into_result(), Ok(report));

    const SPIN: &[Edge] = &[(0, "spin", System, IDLE, 0)];
    let report = explore_model(table(SPIN), ExploreConfig::default());
    let err = report.clone().into_result().expect_err("livelock");
    assert_eq!(err.report(), &report);
    assert!(
        err.to_string()
            .contains("failed with 1 violation(s) (states=1, edges=1, resting=0): Livelock"),
        "{err}"
    );
}

/// A dataplane-style world: state `9` is the only good place to stop.
struct Wire(&'static [Edge]);

impl TraceWorld for Wire {
    type Harness = Table;
    type Key = u8;
    type Step = (&'static str, EdgeKind);
    type Effect = &'static str;

    fn name(&self) -> &'static str {
        "wire"
    }

    fn max_states(&self) -> usize {
        3
    }

    fn start(&self) -> Result<Table, Inconclusive> {
        Ok(table(self.0))
    }

    fn key(harness: &Table) -> u8 {
        harness.at
    }

    fn apply(harness: &mut Table, step: &Self::Step) -> Result<&'static str, Inconclusive> {
        EsrModel::apply(harness, &mut (), step)?;
        Ok(step.0)
    }

    fn enabled(&self, _: &[Self::Step], &at: &u8) -> Result<Vec<Self::Step>, Inconclusive> {
        Ok(Table {
            at,
            ..table(self.0)
        }
        .steps())
    }

    fn edge_kind(step: &Self::Step) -> EdgeKind {
        step.1
    }

    fn step_label(step: &Self::Step) -> String {
        step.0.to_owned()
    }
}

fn walk_wire(
    edges: &'static [Edge],
    choices: &[usize],
) -> Result<Vec<&'static str>, WalkError<ProgressViolation>> {
    walk_trace(
        &Wire(edges),
        choices.iter().copied(),
        |&at| at == 9,
        |&effect| (effect == "corrupt").then(|| "bad checksum".into()),
        |&effect| effect == "resend",
    )
    .map(|walk| walk.steps.into_iter().map(|s| s.0).collect())
}

#[track_caller]
fn assert_wire_fails(
    edges: &'static [Edge],
    failure: ProgressFailure,
    trace: &[&str],
    cycle: &[&str],
) {
    match walk_wire(edges, &[0]) {
        Err(WalkError::Violation(v)) => {
            assert_eq!((v.failure, v.trace, v.cycle), {
                let owned = |s: &[&str]| s.iter().map(ToString::to_string).collect::<Vec<_>>();
                (failure, owned(trace), owned(cycle))
            });
        }
        other => panic!("expected {failure:?}, got {other:?}"),
    }
}

#[test]
fn trace_walk_settles_in_a_good_state() {
    const EDGES: &[Edge] = &[
        (0, "connect", User, IDLE, 1),
        (1, "flush", System, IDLE, 9),
        (9, "keepalive", SystemTimer, IDLE, 9),
    ];
    assert_eq!(
        walk_wire(EDGES, &[0]),
        Ok(vec!["connect", "flush", "keepalive"])
    );
}

#[test]
fn trace_walk_reports_each_progress_failure() {
    assert_wire_fails(
        &[(0, "send", User, IDLE, 1), (1, "corrupt", System, IDLE, 9)],
        ProgressFailure::UnsafeStep {
            detail: "bad checksum".into(),
        },
        &["send", "corrupt"],
        &[],
    );
    assert_wire_fails(
        &[(0, "send", User, IDLE, 1)],
        ProgressFailure::BadTerminal,
        &["send"],
        &[],
    );
    // The good state comes first, so the cycle is reported from the bad one.
    assert_wire_fails(
        &[
            (0, "send", User, IDLE, 9),
            (9, "drop", System, IDLE, 1),
            (1, "retry", System, IDLE, 9),
        ],
        ProgressFailure::BadCycle,
        &["send", "drop"],
        &["retry", "drop"],
    );
    assert_wire_fails(
        &[(0, "send", User, IDLE, 9), (9, "resend", System, IDLE, 9)],
        ProgressFailure::RestingEffect,
        &["send"],
        &["resend"],
    );
}

#[test]
fn trace_walk_bounds_and_errors_are_inconclusive() {
    const LINE: &[Edge] = &[
        (0, "a", System, IDLE, 1),
        (1, "b", System, IDLE, 2),
        (2, "c", System, IDLE, 9),
    ];
    let reason = |result| match result {
        Err(WalkError::Inconclusive { trace, reason }) => (trace.len(), reason),
        other => panic!("expected no verdict, got {other:?}"),
    };
    // `max_states` bounds settling only, so the chosen steps do not count.
    assert_eq!(
        reason(walk_wire(LINE, &[])),
        (3, InconclusiveReason::MaxStatesExceeded { max_states: 3 })
    );
    assert_eq!(walk_wire(LINE, &[0]), Ok(vec!["a", "b", "c"]));
    assert_eq!(
        reason(walk_wire(&[(0, "broken", User, IDLE, 1)], &[0])),
        (
            1,
            InconclusiveReason::ModelError(Inconclusive("cannot run broken".into()))
        )
    );

    let err = ProgressFailure::BadCycle;
    let shown = walk_wire(&[(0, "spin", System, IDLE, 0)], &[]).expect_err("spins");
    assert_eq!(
        shown.to_string(),
        format!("{err:?} at trace [] over cycle [\"spin\"]")
    );
}
