//! Phase 1 mandatory mutation and regression tests for `cupeler`
//! (CIP-0001 §7 and §8).

use cupeler::{
    CheckGraph, DeadlineRelation, EdgeKind, EsrModel, EsrOutcome, EsrReport, EsrViolation,
    ExploreConfig, Inconclusive, InconclusiveReason, PeriodicWriteCheck, PeriodicWriteRule,
    RankTable, ReplayWorld, SchedulerBudgets, StepOutcome, TimestampRelation, TraceWorld,
    WorkqueueScheduler, explore_model, explore_replay_world, explore_replay_world_with_threads,
    verify_check_graph,
};

// ---------------------------------------------------------------------------
// 1. Livelock (non-timer cycle and cycle with exit to resting state)
// ---------------------------------------------------------------------------

#[test]
fn livelock_non_timer_closed_cycle_detected() {
    let mut graph = CheckGraph::new(2);
    graph.add_edge(0, 1, "spin_a", EdgeKind::System, StepOutcome::no_op());
    graph.add_edge(1, 0, "spin_b", EdgeKind::System, StepOutcome::no_op());

    let report = verify_check_graph(
        &graph,
        |_| "same".to_owned(),
        |_| Ok("same".to_owned()),
        |_| None,
    );
    match report.outcome {
        EsrOutcome::Violations(vs) => {
            assert!(matches!(vs.first(), Some(EsrViolation::Livelock { .. })));
        }
        other => panic!("expected Livelock, got {other:?}"),
    }
}

#[test]
fn livelock_cycle_with_exit_to_resting_state_detected() {
    // Nodes 0 <-> 1 form a non-closed system cycle with an exit to resting node 2.
    let mut graph = CheckGraph::new(3);
    graph.add_edge(0, 1, "retry", EdgeKind::System, StepOutcome::no_op());
    graph.add_edge(1, 0, "bounce", EdgeKind::System, StepOutcome::no_op());
    graph.add_edge(1, 2, "settle", EdgeKind::System, StepOutcome::no_op());

    let report = verify_check_graph(
        &graph,
        |id| if id == 2 { "done" } else { "busy" }.to_owned(),
        |_| Ok("done".to_owned()),
        |_| None,
    );
    match report.outcome {
        EsrOutcome::Violations(vs) => {
            assert!(matches!(vs.first(), Some(EsrViolation::Livelock { .. })));
        }
        other => panic!("expected Livelock for non-closed cycle, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// 2. WriteLoop (synthetic graph + end-to-end timestamp-only status rewrite)
// ---------------------------------------------------------------------------

#[test]
fn write_loop_detected_on_synthetic_resting_scc() {
    let mut graph = CheckGraph::new(2);
    graph.add_edge(0, 1, "timer", EdgeKind::SystemTimer, StepOutcome::no_op());
    graph.add_edge(
        1,
        0,
        "patch_status_timestamp",
        EdgeKind::System,
        StepOutcome::mutated(),
    );

    let report = verify_check_graph(
        &graph,
        |_| "ready".to_owned(),
        |_| Ok("ready".to_owned()),
        |_| None,
    );
    match report.outcome {
        EsrOutcome::Violations(vs) => {
            assert!(vs.iter().any(|v| matches!(
                v,
                EsrViolation::WriteLoop {
                    write_edge,
                    from_node: 1,
                    to_node: 0,
                    ..
                } if write_edge == "patch_status_timestamp"
            )));
        }
        other => panic!("expected WriteLoop, got {other:?}"),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TimestampRewriteModel {
    now_secs: u64,
    status_stamp: Option<u64>,
    dirty: bool,
    non_clock_timer_budget: usize,
    use_timestamp_relation: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct TimestampRewriteKey {
    stamp_rel: Option<TimestampRelation>,
    dirty: bool,
    non_clock_timer_budget: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum TimestampRewriteStep {
    Reconcile,
    AdvanceIdleClock,
    EarlyNonClockTimer,
}

impl EsrModel for TimestampRewriteModel {
    type Context = ();
    type Step = TimestampRewriteStep;
    type StateKey = TimestampRewriteKey;
    type Observable = &'static str;

    fn state_key(&self) -> Result<Self::StateKey, Inconclusive> {
        let stamp_rel = if self.use_timestamp_relation {
            self.status_stamp
                .map(|s| TimestampRelation::from_stamp_and_now(s, self.now_secs))
        } else {
            None
        };
        Ok(TimestampRewriteKey {
            stamp_rel,
            dirty: self.dirty,
            non_clock_timer_budget: self.non_clock_timer_budget,
        })
    }

    fn observable(&self) -> Self::Observable {
        // Canonical observable strips timestamps, so status looks constant!
        "ready"
    }

    fn enabled(&self) -> Vec<Self::Step> {
        if self.dirty {
            vec![TimestampRewriteStep::Reconcile]
        } else {
            let mut steps = vec![TimestampRewriteStep::AdvanceIdleClock];
            if self.non_clock_timer_budget > 0 {
                steps.push(TimestampRewriteStep::EarlyNonClockTimer);
            }
            steps
        }
    }

    fn edge_kind(step: &Self::Step) -> EdgeKind {
        match step {
            TimestampRewriteStep::Reconcile => EdgeKind::System,
            TimestampRewriteStep::AdvanceIdleClock | TimestampRewriteStep::EarlyNonClockTimer => {
                EdgeKind::SystemTimer
            }
        }
    }

    fn apply(&mut self, _ctx: &mut (), step: &Self::Step) -> Result<StepOutcome, Inconclusive> {
        match step {
            TimestampRewriteStep::Reconcile => {
                self.dirty = false;
                if self.status_stamp != Some(self.now_secs) {
                    self.status_stamp = Some(self.now_secs);
                    Ok(StepOutcome::mutated())
                } else {
                    Ok(StepOutcome::no_op())
                }
            }
            TimestampRewriteStep::AdvanceIdleClock => {
                // Unbudgeted idle SystemTimer clock advance.
                self.now_secs += 10;
                self.dirty = true;
                Ok(StepOutcome::no_op())
            }
            TimestampRewriteStep::EarlyNonClockTimer => {
                self.non_clock_timer_budget -= 1;
                self.dirty = true;
                Ok(StepOutcome::no_op())
            }
        }
    }

    fn prepare_clean_start(&self) -> Self {
        Self {
            now_secs: self.now_secs,
            status_stamp: None,
            dirty: true,
            non_clock_timer_budget: 0,
            use_timestamp_relation: self.use_timestamp_relation,
        }
    }
}

#[test]
fn end_to_end_timestamp_only_status_rewrite_reports_write_loop() {
    let model = TimestampRewriteModel {
        now_secs: 100,
        status_stamp: None,
        dirty: true,
        non_clock_timer_budget: 0,
        use_timestamp_relation: true,
    };
    let report = explore_model(model, ExploreConfig::default());
    match report.outcome {
        EsrOutcome::Violations(vs) => {
            assert!(
                vs.iter()
                    .any(|v| matches!(v, EsrViolation::WriteLoop { .. })),
                "expected WriteLoop, got {vs:?}"
            );
        }
        other => panic!("expected WriteLoop (not Inconclusive), got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// 3. Budget-1 timestamp-loop mutation test
// ---------------------------------------------------------------------------

#[test]
fn budget_one_timestamp_loop_still_reports_write_loop_via_unbudgeted_idle_clock() {
    let model = TimestampRewriteModel {
        now_secs: 100,
        status_stamp: None,
        dirty: true,
        non_clock_timer_budget: 1,
        use_timestamp_relation: true,
    };
    let report = explore_model(model, ExploreConfig::default());
    match report.outcome {
        EsrOutcome::Violations(vs) => {
            assert!(
                vs.iter()
                    .any(|v| matches!(v, EsrViolation::WriteLoop { .. })),
                "expected WriteLoop with non_clock_timer_steps=1, got {vs:?}"
            );
        }
        other => panic!("expected WriteLoop, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// 4 & 5. Healthy periodic controller must-pass tests + negative mutants
// ---------------------------------------------------------------------------

const LEASE_RULE: PeriodicWriteRule<'static> = PeriodicWriteRule {
    step_name: "renew_lease",
    allowed_pointers: &["/spec/renewTime"],
    min_interval_secs: 15,
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct LeaseRenewModel {
    now_secs: u64,
    next_renew_at: u64,
    dirty: bool,
    // Mutation knobs for negative tests:
    premature_write: bool,
    touch_unallowlisted: bool,
    write_interval_secs: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct LeaseRenewKey {
    due_rel: DeadlineRelation,
    dirty: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum LeaseRenewStep {
    RenewLease,
    AdvanceClockToDue,
}

impl EsrModel for LeaseRenewModel {
    type Context = ();
    type Step = LeaseRenewStep;
    type StateKey = LeaseRenewKey;
    type Observable = &'static str;

    fn state_key(&self) -> Result<Self::StateKey, Inconclusive> {
        Ok(LeaseRenewKey {
            due_rel: DeadlineRelation::from_now_and_deadline(self.now_secs, self.next_renew_at),
            dirty: self.dirty,
        })
    }

    fn observable(&self) -> Self::Observable {
        "leader"
    }

    fn enabled(&self) -> Vec<Self::Step> {
        if self.dirty {
            vec![LeaseRenewStep::RenewLease]
        } else {
            vec![LeaseRenewStep::AdvanceClockToDue]
        }
    }

    fn edge_kind(step: &Self::Step) -> EdgeKind {
        match step {
            LeaseRenewStep::RenewLease => EdgeKind::System,
            LeaseRenewStep::AdvanceClockToDue => EdgeKind::SystemTimer,
        }
    }

    fn apply(&mut self, _ctx: &mut (), step: &Self::Step) -> Result<StepOutcome, Inconclusive> {
        match step {
            LeaseRenewStep::RenewLease => {
                self.dirty = false;
                let due_before = self.now_secs >= self.next_renew_at;
                if !due_before && !self.premature_write {
                    return Ok(StepOutcome::no_op());
                }
                let next_deadline = self.now_secs + self.write_interval_secs;
                self.next_renew_at = next_deadline;
                let due_after = self.now_secs >= next_deadline;
                let changed: &[&str] = if self.touch_unallowlisted {
                    &["/spec/renewTime", "/status/conditions/0/lastTransitionTime"]
                } else {
                    &["/spec/renewTime"]
                };
                let exempt = LEASE_RULE.allows(&PeriodicWriteCheck {
                    step_name: "renew_lease",
                    due_before_write: due_before,
                    created_or_deleted_objects: false,
                    changed_pointers: changed,
                    due_after_write: due_after,
                    now_secs: self.now_secs,
                    next_deadline_after_write: Some(next_deadline),
                });
                Ok(if exempt {
                    StepOutcome::exempt_periodic_write()
                } else {
                    StepOutcome::mutated()
                })
            }
            LeaseRenewStep::AdvanceClockToDue => {
                if self.premature_write {
                    self.now_secs = self.now_secs.saturating_add(1);
                } else {
                    self.now_secs = self.now_secs.max(self.next_renew_at);
                }
                self.dirty = true;
                Ok(StepOutcome::no_op())
            }
        }
    }

    fn prepare_clean_start(&self) -> Self {
        self.clone()
    }
}

#[test]
fn healthy_lease_elector_periodic_writer_converges() {
    let model = LeaseRenewModel {
        now_secs: 0,
        next_renew_at: 15,
        dirty: true,
        premature_write: false,
        touch_unallowlisted: false,
        write_interval_secs: 15,
    };
    let report = explore_model(model, ExploreConfig::default());
    report.assert_converges();
}

#[test]
fn periodic_write_premature_mutant_reports_write_loop() {
    let model = LeaseRenewModel {
        now_secs: 0,
        next_renew_at: 15,
        dirty: true,
        premature_write: true,
        touch_unallowlisted: false,
        write_interval_secs: 15,
    };
    let report = explore_model(model, ExploreConfig::default());
    match report.outcome {
        EsrOutcome::Violations(vs) => {
            assert!(
                vs.iter()
                    .any(|v| matches!(v, EsrViolation::WriteLoop { .. }))
            );
        }
        other => panic!("expected WriteLoop for premature write, got {other:?}"),
    }
}

#[test]
fn periodic_write_unallowlisted_field_mutant_reports_write_loop() {
    let model = LeaseRenewModel {
        now_secs: 0,
        next_renew_at: 15,
        dirty: true,
        premature_write: false,
        touch_unallowlisted: true,
        write_interval_secs: 15,
    };
    let report = explore_model(model, ExploreConfig::default());
    match report.outcome {
        EsrOutcome::Violations(vs) => {
            assert!(
                vs.iter()
                    .any(|v| matches!(v, EsrViolation::WriteLoop { .. }))
            );
        }
        other => panic!("expected WriteLoop for unallowlisted field, got {other:?}"),
    }
}

const CUPEL_ASSAY_RULE: PeriodicWriteRule<'static> = PeriodicWriteRule {
    step_name: "run_one_step_assay",
    allowed_pointers: &[
        "/status/assayRunCounter",
        "/status/lastAssay",
        "/status/nextAssayAtSecs",
    ],
    min_interval_secs: 300,
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct CupelPeriodicModel {
    now_secs: u64,
    next_assay_at: u64,
    assay_run_counter: u64,
    last_assay_seq: Option<u64>,
    dirty: bool,
    interval_secs: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CupelPeriodicKey {
    due_rel: DeadlineRelation,
    counter_rank: u32,
    last_assay_rank: u32,
    dirty: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum CupelPeriodicStep {
    ReconcileAssay,
    AdvanceClockToNextAssay,
}

impl EsrModel for CupelPeriodicModel {
    type Context = ();
    type Step = CupelPeriodicStep;
    type StateKey = CupelPeriodicKey;
    type Observable = &'static str;

    fn state_key(&self) -> Result<Self::StateKey, Inconclusive> {
        let mut table = RankTable::new();
        table.insert(self.assay_run_counter);
        if let Some(seq) = self.last_assay_seq {
            table.insert(seq);
        }
        Ok(CupelPeriodicKey {
            due_rel: DeadlineRelation::from_now_and_deadline(self.now_secs, self.next_assay_at),
            counter_rank: table.rank_opt(Some(&self.assay_run_counter)),
            last_assay_rank: table.rank_opt(self.last_assay_seq.as_ref()),
            dirty: self.dirty,
        })
    }

    fn observable(&self) -> Self::Observable {
        "converged"
    }

    fn enabled(&self) -> Vec<Self::Step> {
        if self.dirty {
            vec![CupelPeriodicStep::ReconcileAssay]
        } else {
            vec![CupelPeriodicStep::AdvanceClockToNextAssay]
        }
    }

    fn edge_kind(step: &Self::Step) -> EdgeKind {
        match step {
            CupelPeriodicStep::ReconcileAssay => EdgeKind::System,
            CupelPeriodicStep::AdvanceClockToNextAssay => EdgeKind::SystemTimer,
        }
    }

    fn apply(&mut self, _ctx: &mut (), step: &Self::Step) -> Result<StepOutcome, Inconclusive> {
        match step {
            CupelPeriodicStep::ReconcileAssay => {
                self.dirty = false;
                let due_before = self.now_secs >= self.next_assay_at;
                if !due_before {
                    return Ok(StepOutcome::no_op());
                }
                self.assay_run_counter += 1;
                self.last_assay_seq = Some(self.assay_run_counter);
                let next_deadline = self.now_secs + self.interval_secs;
                self.next_assay_at = next_deadline;
                let exempt = CUPEL_ASSAY_RULE.allows(&PeriodicWriteCheck {
                    step_name: "run_one_step_assay",
                    due_before_write: due_before,
                    created_or_deleted_objects: false,
                    changed_pointers: &[
                        "/status/assayRunCounter",
                        "/status/lastAssay/assayId",
                        "/status/nextAssayAtSecs",
                    ],
                    due_after_write: self.now_secs >= next_deadline,
                    now_secs: self.now_secs,
                    next_deadline_after_write: Some(next_deadline),
                });
                Ok(if exempt {
                    StepOutcome::exempt_periodic_write()
                } else {
                    StepOutcome::mutated()
                })
            }
            CupelPeriodicStep::AdvanceClockToNextAssay => {
                self.now_secs = self.now_secs.max(self.next_assay_at);
                self.dirty = true;
                Ok(StepOutcome::no_op())
            }
        }
    }

    fn prepare_clean_start(&self) -> Self {
        self.clone()
    }
}

#[test]
fn healthy_cupel_periodic_writer_with_rank_table_converges() {
    let model = CupelPeriodicModel {
        now_secs: 0,
        next_assay_at: 300,
        assay_run_counter: 0,
        last_assay_seq: None,
        dirty: true,
        interval_secs: 300,
    };
    let report = explore_model(model, ExploreConfig::default());
    report.assert_converges();
}

#[test]
fn periodic_write_wrong_cadence_mutant_reports_write_loop() {
    let model = CupelPeriodicModel {
        now_secs: 0,
        next_assay_at: 300,
        assay_run_counter: 0,
        last_assay_seq: None,
        dirty: true,
        interval_secs: 60, // wrong interval: 60s instead of min 300s
    };
    let report = explore_model(model, ExploreConfig::default());
    match report.outcome {
        EsrOutcome::Violations(vs) => {
            assert!(
                vs.iter()
                    .any(|v| matches!(v, EsrViolation::WriteLoop { .. }))
            );
        }
        other => panic!("expected WriteLoop for wrong cadence, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// 6. 4-state paused-work clock-advance test
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct PausedWorkModel {
    paused_request: bool,
    completed: bool,
    clock_advanced_while_paused: bool,
    sched: WorkqueueScheduler<&'static str>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct PausedWorkKey {
    paused_request: bool,
    completed: bool,
    clock_advanced_while_paused: bool,
    pending_clock_budget: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum PausedWorkStep {
    AdvanceClockDuringWork,
    ResumePausedWrite,
}

impl EsrModel for PausedWorkModel {
    type Context = ();
    type Step = PausedWorkStep;
    type StateKey = PausedWorkKey;
    type Observable = &'static str;

    fn state_key(&self) -> Result<Self::StateKey, Inconclusive> {
        Ok(PausedWorkKey {
            paused_request: self.paused_request,
            completed: self.completed,
            clock_advanced_while_paused: self.clock_advanced_while_paused,
            pending_clock_budget: self.sched.budgets().pending_work_clock_advance,
        })
    }

    fn observable(&self) -> Self::Observable {
        if self.completed { "done" } else { "paused" }
    }

    fn enabled(&self) -> Vec<Self::Step> {
        let mut steps = Vec::new();
        if self
            .sched
            .pending_work_clock_advance_allowed(false, self.paused_request)
        {
            steps.push(PausedWorkStep::AdvanceClockDuringWork);
        }
        if self.paused_request {
            steps.push(PausedWorkStep::ResumePausedWrite);
        }
        steps
    }

    fn edge_kind(step: &Self::Step) -> EdgeKind {
        match step {
            PausedWorkStep::AdvanceClockDuringWork => EdgeKind::User,
            PausedWorkStep::ResumePausedWrite => EdgeKind::System,
        }
    }

    fn apply(&mut self, _ctx: &mut (), step: &Self::Step) -> Result<StepOutcome, Inconclusive> {
        match step {
            PausedWorkStep::AdvanceClockDuringWork => {
                assert!(self.sched.consume_pending_work_clock_advance());
                self.clock_advanced_while_paused = true;
                Ok(StepOutcome::no_op())
            }
            PausedWorkStep::ResumePausedWrite => {
                self.paused_request = false;
                self.completed = true;
                Ok(StepOutcome::mutated())
            }
        }
    }

    fn prepare_clean_start(&self) -> Self {
        Self {
            paused_request: false,
            completed: true,
            clock_advanced_while_paused: false,
            sched: WorkqueueScheduler::new(SchedulerBudgets::default()),
        }
    }
}

#[test]
fn paused_work_user_clock_advance_avoids_false_livelock() {
    let model = PausedWorkModel {
        paused_request: true,
        completed: false,
        clock_advanced_while_paused: false,
        sched: WorkqueueScheduler::new(SchedulerBudgets {
            pending_work_clock_advance: 1,
            ..SchedulerBudgets::default()
        }),
    };
    let report = explore_model(model, ExploreConfig::default());
    assert_eq!(report.states, 4);
    report.assert_converges();
}

// ---------------------------------------------------------------------------
// 7. Paired-state abstraction soundness (T vs T-1 in BOTH insertion orders)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct PairedStampModel {
    started: bool,
    first_is_stale: bool,
    now_secs: u64,
    stamp_secs: u64,
    dirty: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct PairedStampKey {
    started: bool,
    stamp_rel: TimestampRelation,
    dirty: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum PairedStampStep {
    BranchFresh,
    BranchStale,
    Reconcile,
    IdleTick,
}

impl EsrModel for PairedStampModel {
    type Context = ();
    type Step = PairedStampStep;
    type StateKey = PairedStampKey;
    type Observable = &'static str;

    fn state_key(&self) -> Result<Self::StateKey, Inconclusive> {
        Ok(PairedStampKey {
            started: self.started,
            stamp_rel: TimestampRelation::from_stamp_and_now(self.stamp_secs, self.now_secs),
            dirty: self.dirty,
        })
    }

    fn observable(&self) -> Self::Observable {
        "ok"
    }

    fn enabled(&self) -> Vec<Self::Step> {
        if !self.started {
            if self.first_is_stale {
                vec![PairedStampStep::BranchStale, PairedStampStep::BranchFresh]
            } else {
                vec![PairedStampStep::BranchFresh, PairedStampStep::BranchStale]
            }
        } else if self.dirty {
            vec![PairedStampStep::Reconcile]
        } else {
            vec![PairedStampStep::IdleTick]
        }
    }

    fn edge_kind(step: &Self::Step) -> EdgeKind {
        match step {
            PairedStampStep::BranchFresh | PairedStampStep::BranchStale => EdgeKind::User,
            PairedStampStep::Reconcile => EdgeKind::System,
            PairedStampStep::IdleTick => EdgeKind::SystemTimer,
        }
    }

    fn apply(&mut self, _ctx: &mut (), step: &Self::Step) -> Result<StepOutcome, Inconclusive> {
        match step {
            PairedStampStep::BranchFresh => {
                self.started = true;
                self.stamp_secs = self.now_secs; // stamped T -> no-op
                self.dirty = true;
                Ok(StepOutcome::no_op())
            }
            PairedStampStep::BranchStale => {
                self.started = true;
                self.stamp_secs = self.now_secs - 1; // stamped T-1 -> mutates!
                self.dirty = true;
                Ok(StepOutcome::no_op())
            }
            PairedStampStep::Reconcile => {
                self.dirty = false;
                if self.stamp_secs != self.now_secs {
                    self.stamp_secs = self.now_secs;
                    Ok(StepOutcome::mutated())
                } else {
                    Ok(StepOutcome::no_op())
                }
            }
            PairedStampStep::IdleTick => {
                self.now_secs += 1;
                self.dirty = true;
                Ok(StepOutcome::no_op())
            }
        }
    }

    fn prepare_clean_start(&self) -> Self {
        Self {
            started: true,
            first_is_stale: self.first_is_stale,
            now_secs: self.now_secs,
            stamp_secs: self.now_secs,
            dirty: true,
        }
    }
}

#[test]
fn paired_stamp_soundness_detects_write_loop_in_both_insertion_orders() {
    for first_is_stale in [false, true] {
        let model = PairedStampModel {
            started: false,
            first_is_stale,
            now_secs: 100,
            stamp_secs: 100,
            dirty: false,
        };
        let report = explore_model(model, ExploreConfig::default());
        match report.outcome {
            EsrOutcome::Violations(vs) => {
                assert!(
                    vs.iter()
                        .any(|v| matches!(v, EsrViolation::WriteLoop { .. })),
                    "first_is_stale={first_is_stale}: expected WriteLoop, got {vs:?}"
                );
            }
            other => {
                panic!("first_is_stale={first_is_stale}: expected WriteLoop, got {other:?}")
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 8. Debug-mode one-step bisimulation checks (#[should_panic])
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct UnsoundStampKeyModel {
    started: bool,
    stamp_secs: u64,
    now_secs: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum UnsoundStampStep {
    EnterFresh,
    EnterStale,
    Reconcile,
}

impl EsrModel for UnsoundStampKeyModel {
    type Context = ();
    type Step = UnsoundStampStep;
    type StateKey = bool; // BUG: drops lastTransitionTime completely!
    type Observable = &'static str;

    fn state_key(&self) -> Result<Self::StateKey, Inconclusive> {
        Ok(self.started)
    }

    fn observable(&self) -> Self::Observable {
        "ok"
    }

    fn enabled(&self) -> Vec<Self::Step> {
        if !self.started {
            vec![UnsoundStampStep::EnterFresh, UnsoundStampStep::EnterStale]
        } else {
            vec![UnsoundStampStep::Reconcile]
        }
    }

    fn edge_kind(step: &Self::Step) -> EdgeKind {
        match step {
            UnsoundStampStep::EnterFresh | UnsoundStampStep::EnterStale => EdgeKind::User,
            UnsoundStampStep::Reconcile => EdgeKind::System,
        }
    }

    fn apply(&mut self, _ctx: &mut (), step: &Self::Step) -> Result<StepOutcome, Inconclusive> {
        match step {
            UnsoundStampStep::EnterFresh => {
                self.started = true;
                self.stamp_secs = self.now_secs;
                Ok(StepOutcome::no_op())
            }
            UnsoundStampStep::EnterStale => {
                self.started = true;
                self.stamp_secs = self.now_secs - 1;
                Ok(StepOutcome::no_op())
            }
            UnsoundStampStep::Reconcile => {
                if self.stamp_secs != self.now_secs {
                    self.stamp_secs = self.now_secs;
                    Ok(StepOutcome::mutated())
                } else {
                    Ok(StepOutcome::no_op())
                }
            }
        }
    }

    fn prepare_clean_start(&self) -> Self {
        self.clone()
    }
}

#[test]
#[should_panic(expected = "bisimulation violation")]
fn bisimulation_catches_dropped_last_transition_time() {
    let model = UnsoundStampKeyModel {
        started: false,
        stamp_secs: 100,
        now_secs: 100,
    };
    let _ = explore_model(
        model,
        ExploreConfig {
            check_bisimulation: true,
            ..ExploreConfig::default()
        },
    );
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct UnsoundDueKeyModel {
    started: bool,
    due: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum UnsoundDueStep {
    EnterNotDue,
    EnterDue,
    Write,
}

impl EsrModel for UnsoundDueKeyModel {
    type Context = ();
    type Step = UnsoundDueStep;
    type StateKey = bool; // BUG: merges due and non-due states!
    type Observable = &'static str;

    fn state_key(&self) -> Result<Self::StateKey, Inconclusive> {
        Ok(self.started)
    }

    fn observable(&self) -> Self::Observable {
        "ok"
    }

    fn enabled(&self) -> Vec<Self::Step> {
        if !self.started {
            vec![UnsoundDueStep::EnterNotDue, UnsoundDueStep::EnterDue]
        } else {
            vec![UnsoundDueStep::Write]
        }
    }

    fn edge_kind(step: &Self::Step) -> EdgeKind {
        match step {
            UnsoundDueStep::EnterNotDue | UnsoundDueStep::EnterDue => EdgeKind::User,
            UnsoundDueStep::Write => EdgeKind::System,
        }
    }

    fn apply(&mut self, _ctx: &mut (), step: &Self::Step) -> Result<StepOutcome, Inconclusive> {
        match step {
            UnsoundDueStep::EnterNotDue => {
                self.started = true;
                self.due = false;
                Ok(StepOutcome::no_op())
            }
            UnsoundDueStep::EnterDue => {
                self.started = true;
                self.due = true;
                Ok(StepOutcome::no_op())
            }
            UnsoundDueStep::Write => Ok(if self.due {
                StepOutcome::exempt_periodic_write()
            } else {
                StepOutcome::mutated()
            }),
        }
    }

    fn prepare_clean_start(&self) -> Self {
        self.clone()
    }
}

#[test]
#[should_panic(expected = "bisimulation violation")]
fn bisimulation_catches_merged_due_and_non_due_exempt_outcome() {
    let model = UnsoundDueKeyModel {
        started: false,
        due: false,
    };
    let _ = explore_model(
        model,
        ExploreConfig {
            check_bisimulation: true,
            ..ExploreConfig::default()
        },
    );
}

// ---------------------------------------------------------------------------
// 9. UnstableRestingPlace, InvariantViolation (safety + resting), OracleDivergence
// ---------------------------------------------------------------------------

#[test]
fn unstable_resting_place_detected() {
    let mut graph = CheckGraph::new(2);
    graph.add_edge(0, 1, "timer", EdgeKind::SystemTimer, StepOutcome::no_op());
    graph.add_edge(1, 0, "settle", EdgeKind::System, StepOutcome::no_op());

    let report = verify_check_graph(
        &graph,
        |id| if id == 0 { "a" } else { "b" }.to_owned(),
        |_| Ok("a".to_owned()),
        |_| None,
    );
    match report.outcome {
        EsrOutcome::Violations(vs) => {
            assert!(
                vs.iter()
                    .any(|v| matches!(v, EsrViolation::UnstableRestingPlace { .. }))
            );
        }
        other => panic!("expected UnstableRestingPlace, got {other:?}"),
    }
}

#[test]
fn resting_invariant_and_oracle_divergence_on_non_representative_scc_member() {
    let mut graph = CheckGraph::new(2);
    graph.add_edge(0, 1, "timer", EdgeKind::SystemTimer, StepOutcome::no_op());
    graph.add_edge(1, 0, "settle", EdgeKind::System, StepOutcome::no_op());

    // Node 0 matches oracle; node 1 fails resting invariant.
    let inv_report = verify_check_graph(
        &graph,
        |_| "same".to_owned(),
        |id| Ok(if id == 0 { "same" } else { "expected_other" }.to_owned()),
        |id| (id == 1).then(|| "bad resting state at node 1".to_owned()),
    );
    match inv_report.outcome {
        EsrOutcome::Violations(vs) => {
            assert!(vs.iter().any(
                |v| matches!(v, EsrViolation::InvariantViolation { detail, .. } if detail.contains("node 1"))
            ));
        }
        other => panic!("expected InvariantViolation, got {other:?}"),
    }

    // Without the invariant failure, checker still visits non-representative node 1's oracle.
    let oracle_report = verify_check_graph(
        &graph,
        |_| "same".to_owned(),
        |id| Ok(if id == 0 { "same" } else { "expected_other" }.to_owned()),
        |_| None,
    );
    match oracle_report.outcome {
        EsrOutcome::Violations(vs) => {
            assert!(vs.iter().any(
                |v| matches!(v, EsrViolation::OracleDivergence { expected, .. } if expected == "expected_other")
            ));
        }
        other => panic!("expected OracleDivergence, got {other:?}"),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct EagerSafetyModel {
    step: u8,
}

impl EsrModel for EagerSafetyModel {
    type Context = ();
    type Step = &'static str;
    type StateKey = u8;
    type Observable = u8;

    fn state_key(&self) -> Result<Self::StateKey, Inconclusive> {
        Ok(self.step)
    }

    fn observable(&self) -> Self::Observable {
        self.step
    }

    fn enabled(&self) -> Vec<Self::Step> {
        if self.step < 2 { vec!["next"] } else { vec![] }
    }

    fn edge_kind(_step: &Self::Step) -> EdgeKind {
        EdgeKind::System
    }

    fn apply(&mut self, _ctx: &mut (), _step: &Self::Step) -> Result<StepOutcome, Inconclusive> {
        self.step += 1;
        Ok(StepOutcome::no_op())
    }

    fn prepare_clean_start(&self) -> Self {
        Self { step: 2 }
    }

    fn check_safety_invariant(&self) -> Option<String> {
        (self.step == 1).then(|| "transient forbidden state".to_owned())
    }
}

#[test]
fn eager_safety_invariant_catches_transient_violation() {
    let report = explore_model(EagerSafetyModel { step: 0 }, ExploreConfig::default());
    match report.outcome {
        EsrOutcome::Violations(vs) => {
            assert!(vs.iter().any(|v| matches!(
                v,
                EsrViolation::InvariantViolation { detail, trace }
                    if detail == "transient forbidden state" && trace == &["\"next\""]
            )));
        }
        other => panic!("expected eager InvariantViolation, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// 10. Inconclusive reason & error-channel tests
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum FaultyMode {
    RunawayStates,
    FailInitKey,
    FailStepKey,
    FailApply,
    FailOracleKey,
    FailOracleApply,
    FailBisimApply,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FaultyModel {
    mode: FaultyMode,
    count: usize,
    in_oracle: bool,
    alt_branch: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum FaultyStep {
    Step,
    BranchA,
    BranchB,
    Check,
}

impl EsrModel for FaultyModel {
    type Context = ();
    type Step = FaultyStep;
    type StateKey = usize;
    type Observable = &'static str;

    fn state_key(&self) -> Result<Self::StateKey, Inconclusive> {
        match self.mode {
            FaultyMode::FailInitKey => Err(Inconclusive("init key boom".to_owned())),
            FaultyMode::FailStepKey if self.count > 0 => {
                Err(Inconclusive("step key boom".to_owned()))
            }
            FaultyMode::FailOracleKey if self.in_oracle => {
                Err(Inconclusive("oracle key boom".to_owned()))
            }
            FaultyMode::FailBisimApply => Ok(usize::from(self.count > 0)),
            _ => Ok(self.count),
        }
    }

    fn observable(&self) -> Self::Observable {
        "ok"
    }

    fn enabled(&self) -> Vec<Self::Step> {
        match self.mode {
            FaultyMode::RunawayStates => vec![FaultyStep::Step],
            FaultyMode::FailOracleKey | FaultyMode::FailOracleApply => {
                if self.in_oracle {
                    vec![FaultyStep::Step]
                } else {
                    vec![]
                }
            }
            FaultyMode::FailBisimApply => {
                if self.count == 0 {
                    vec![FaultyStep::BranchA, FaultyStep::BranchB]
                } else {
                    vec![FaultyStep::Check]
                }
            }
            _ => {
                if self.count == 0 {
                    vec![FaultyStep::Step]
                } else {
                    vec![]
                }
            }
        }
    }

    fn edge_kind(step: &Self::Step) -> EdgeKind {
        match step {
            FaultyStep::BranchA | FaultyStep::BranchB => EdgeKind::User,
            FaultyStep::Step | FaultyStep::Check => EdgeKind::System,
        }
    }

    fn apply(&mut self, _ctx: &mut (), step: &Self::Step) -> Result<StepOutcome, Inconclusive> {
        match (&self.mode, step) {
            (FaultyMode::FailApply, _) => Err(Inconclusive("apply boom".to_owned())),
            (FaultyMode::FailOracleApply, _) if self.in_oracle => {
                Err(Inconclusive("oracle apply boom".to_owned()))
            }
            (FaultyMode::FailBisimApply, FaultyStep::BranchA) => {
                self.count = 1;
                self.alt_branch = false;
                Ok(StepOutcome::no_op())
            }
            (FaultyMode::FailBisimApply, FaultyStep::BranchB) => {
                self.count = 1;
                self.alt_branch = true;
                Ok(StepOutcome::no_op())
            }
            (FaultyMode::FailBisimApply, FaultyStep::Check) if self.alt_branch => {
                Err(Inconclusive("bisim apply boom".to_owned()))
            }
            _ => {
                self.count += 1;
                Ok(StepOutcome::no_op())
            }
        }
    }

    fn prepare_clean_start(&self) -> Self {
        Self {
            mode: self.mode.clone(),
            count: 0,
            in_oracle: true,
            alt_branch: false,
        }
    }
}

#[test]
fn inconclusive_max_states_and_zero_bound() {
    let model = FaultyModel {
        mode: FaultyMode::RunawayStates,
        count: 0,
        in_oracle: false,
        alt_branch: false,
    };
    let report = explore_model(
        model.clone(),
        ExploreConfig {
            max_states: 3,
            ..ExploreConfig::default()
        },
    );
    assert!(matches!(
        report.outcome,
        EsrOutcome::Inconclusive {
            reason: InconclusiveReason::MaxStatesExceeded { max_states: 3 },
            ..
        }
    ));

    let zero_report = explore_model(
        model,
        ExploreConfig {
            max_states: 0,
            ..ExploreConfig::default()
        },
    );
    assert!(matches!(
        zero_report.outcome,
        EsrOutcome::Inconclusive {
            reason: InconclusiveReason::MaxStatesExceeded { max_states: 0 },
            ..
        }
    ));
}

#[test]
fn inconclusive_oracle_step_limit_exceeded() {
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct RestThenInfiniteOracle {
        in_oracle: bool,
        count: usize,
    }

    impl EsrModel for RestThenInfiniteOracle {
        type Context = ();
        type Step = &'static str;
        type StateKey = (bool, usize);
        type Observable = &'static str;

        fn state_key(&self) -> Result<Self::StateKey, Inconclusive> {
            Ok((self.in_oracle, self.count))
        }
        fn observable(&self) -> Self::Observable {
            "ok"
        }
        fn enabled(&self) -> Vec<Self::Step> {
            if self.in_oracle { vec!["loop"] } else { vec![] }
        }
        fn edge_kind(_step: &Self::Step) -> EdgeKind {
            EdgeKind::System
        }
        fn apply(
            &mut self,
            _ctx: &mut (),
            _step: &Self::Step,
        ) -> Result<StepOutcome, Inconclusive> {
            self.count += 1;
            Ok(StepOutcome::no_op())
        }
        fn prepare_clean_start(&self) -> Self {
            Self {
                in_oracle: true,
                count: 0,
            }
        }
    }

    let report = explore_model(
        RestThenInfiniteOracle {
            in_oracle: false,
            count: 0,
        },
        ExploreConfig {
            oracle_max_steps: 5,
            ..ExploreConfig::default()
        },
    );
    assert!(matches!(
        report.outcome,
        EsrOutcome::Inconclusive {
            reason: InconclusiveReason::OracleStepLimitExceeded { max_steps: 5 },
            ..
        }
    ));
}

#[test]
fn inconclusive_model_errors_propagate_everywhere() {
    let cases = [
        (FaultyMode::FailInitKey, "init key boom"),
        (FaultyMode::FailStepKey, "step key boom"),
        (FaultyMode::FailApply, "apply boom"),
        (FaultyMode::FailOracleKey, "oracle key boom"),
        (FaultyMode::FailOracleApply, "oracle apply boom"),
        (FaultyMode::FailBisimApply, "bisim apply boom"),
    ];

    for (mode, expected_msg) in cases {
        let model = FaultyModel {
            mode: mode.clone(),
            count: 0,
            in_oracle: false,
            alt_branch: false,
        };
        let report = explore_model(
            model,
            ExploreConfig {
                check_bisimulation: true,
                ..ExploreConfig::default()
            },
        );
        match report.outcome {
            EsrOutcome::Inconclusive {
                reason: InconclusiveReason::ModelError(Inconclusive(msg)),
                ..
            } => assert_eq!(msg, expected_msg, "mode={mode:?}"),
            other => panic!("mode={mode:?}: expected ModelError({expected_msg}), got {other:?}"),
        }
    }
}

// ---------------------------------------------------------------------------
// 11. sleep_blocked POR stub exclusion + Jobs resting-invariant check
// ---------------------------------------------------------------------------

#[test]
fn sleep_blocked_stub_excluded_from_resting_component_checks() {
    let mut graph = CheckGraph::new(2);
    graph.add_edge(0, 1, "skip_branch", EdgeKind::System, StepOutcome::no_op());
    graph.set_sleep_blocked(1, true);

    let report = verify_check_graph(
        &graph,
        |id| if id == 1 { "stub_obs" } else { "ok" }.to_owned(),
        |id| {
            if id == 1 {
                Ok("should_not_be_checked".to_owned())
            } else {
                Ok("ok".to_owned())
            }
        },
        |id| (id == 1).then(|| "stub invariant ignored".to_owned()),
    );
    report.assert_converges();
    assert_eq!(report.resting_components, 0);
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum IndStep {
    RunA,
    RunB,
}

#[test]
fn jobs_resting_invariant_violation_detected_by_explore_model() {
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct Jobs {
        a: bool,
        b: bool,
    }

    impl EsrModel for Jobs {
        type Context = ();
        type Step = IndStep;
        type StateKey = (bool, bool);
        type Observable = String;

        fn state_key(&self) -> Result<Self::StateKey, Inconclusive> {
            Ok((self.a, self.b))
        }
        fn observable(&self) -> Self::Observable {
            format!("{}-{}", self.a, self.b)
        }
        fn enabled(&self) -> Vec<Self::Step> {
            let mut steps = Vec::new();
            if !self.a {
                steps.push(IndStep::RunA);
            }
            if !self.b {
                steps.push(IndStep::RunB);
            }
            steps
        }
        fn edge_kind(_step: &Self::Step) -> EdgeKind {
            EdgeKind::User
        }
        fn apply(&mut self, _ctx: &mut (), step: &Self::Step) -> Result<StepOutcome, Inconclusive> {
            match step {
                IndStep::RunA => self.a = true,
                IndStep::RunB => self.b = true,
            }
            Ok(StepOutcome::no_op())
        }
        fn prepare_clean_start(&self) -> Self {
            self.clone()
        }
        fn check_resting_invariant(&self) -> Option<String> {
            (self.b && !self.a).then(|| "B without A".into())
        }
    }

    let report = explore_model(Jobs { a: false, b: false }, ExploreConfig::default());
    match report.outcome {
        EsrOutcome::Violations(vs) => {
            assert!(
                vs.iter().any(|v| matches!(
                    v,
                    EsrViolation::InvariantViolation { trace, detail }
                        if trace == &vec!["RunB".to_owned()] && detail == "B without A"
                )),
                "expected InvariantViolation at [\"RunB\"], got {vs:?}"
            );
        }
        other => panic!("expected InvariantViolation, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// 12. ReplayWorld tests (single-threaded + 2-threaded deterministic BFS)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReplayScenario {
    Converged,
    WriteLoopAllowed,
    WriteLoopDisallowed,
    OracleDivergence,
    SafetyInvariant,
    RestingInvariant,
    MaxStates,
    ModelError,
}

struct TestReplayWorld {
    scenario: ReplayScenario,
    max_states: usize,
}

struct TestHarness {
    step: usize,
    scenario: ReplayScenario,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ReplayStep {
    Advance,
    PeriodicTick,
    MutateAtRest,
    TickBack,
    BranchLeft,
    BranchRight,
}

impl TraceWorld for TestReplayWorld {
    type Harness = TestHarness;
    type Key = usize;
    type Step = ReplayStep;
    type Effect = StepOutcome;

    fn name(&self) -> &'static str {
        "test-replay-world"
    }

    fn max_states(&self) -> usize {
        self.max_states
    }

    fn start(&self) -> Result<Self::Harness, Inconclusive> {
        Ok(TestHarness {
            step: 0,
            scenario: self.scenario,
        })
    }

    fn key(harness: &Self::Harness) -> Self::Key {
        harness.step
    }

    fn apply(harness: &mut Self::Harness, step: &Self::Step) -> Result<Self::Effect, Inconclusive> {
        if harness.scenario == ReplayScenario::ModelError {
            return Err(Inconclusive("replay boom".to_owned()));
        }
        match step {
            ReplayStep::Advance => {
                harness.step += 1;
                Ok(StepOutcome::mutated())
            }
            ReplayStep::BranchLeft => {
                harness.step = 1;
                Ok(StepOutcome::no_op())
            }
            ReplayStep::BranchRight => {
                harness.step = 2;
                Ok(StepOutcome::no_op())
            }
            ReplayStep::PeriodicTick => {
                harness.step = 3;
                Ok(StepOutcome::exempt_periodic_write())
            }
            ReplayStep::MutateAtRest => {
                harness.step = 3;
                Ok(StepOutcome::mutated())
            }
            ReplayStep::TickBack => {
                harness.step = 2;
                Ok(StepOutcome::no_op())
            }
        }
    }

    fn enabled(
        &self,
        _prefix: &[Self::Step],
        key: &Self::Key,
    ) -> Result<Vec<Self::Step>, Inconclusive> {
        Ok(match (self.scenario, *key) {
            (ReplayScenario::Converged, 0) => {
                vec![ReplayStep::BranchLeft, ReplayStep::BranchRight]
            }
            (ReplayScenario::Converged, 1) => vec![ReplayStep::Advance],
            (ReplayScenario::Converged, _) => vec![],
            (ReplayScenario::WriteLoopAllowed, 0 | 1) => vec![ReplayStep::Advance],
            (ReplayScenario::WriteLoopAllowed, 2) => vec![ReplayStep::PeriodicTick],
            (ReplayScenario::WriteLoopAllowed, _) => vec![ReplayStep::TickBack],
            (ReplayScenario::WriteLoopDisallowed, 0 | 1) => vec![ReplayStep::Advance],
            (ReplayScenario::WriteLoopDisallowed, 2) => vec![ReplayStep::MutateAtRest],
            (ReplayScenario::WriteLoopDisallowed, _) => vec![ReplayStep::TickBack],
            (ReplayScenario::OracleDivergence, 0 | 1) => vec![ReplayStep::Advance],
            (ReplayScenario::OracleDivergence, _) => vec![],
            (ReplayScenario::SafetyInvariant, 0 | 1) => vec![ReplayStep::Advance],
            (ReplayScenario::SafetyInvariant, _) => vec![],
            (ReplayScenario::RestingInvariant, 0 | 1) => vec![ReplayStep::Advance],
            (ReplayScenario::RestingInvariant, _) => vec![],
            (ReplayScenario::MaxStates, _) => vec![ReplayStep::Advance],
            (ReplayScenario::ModelError, _) => vec![ReplayStep::Advance],
        })
    }

    fn edge_kind(step: &Self::Step) -> EdgeKind {
        match step {
            ReplayStep::BranchLeft | ReplayStep::BranchRight => EdgeKind::User,
            ReplayStep::TickBack => EdgeKind::SystemTimer,
            ReplayStep::Advance | ReplayStep::PeriodicTick | ReplayStep::MutateAtRest => {
                EdgeKind::System
            }
        }
    }
}

impl ReplayWorld for TestReplayWorld {
    type Observable = &'static str;

    fn observable(harness: &Self::Harness) -> Self::Observable {
        if harness.step >= 2 { "done" } else { "init" }
    }

    fn mutated_server(effect: &Self::Effect) -> bool {
        effect.mutated_server
    }

    fn exempt_periodic_write(effect: &Self::Effect) -> bool {
        effect.exempt_periodic_write
    }

    fn clean_start_observable(&self, harness: &Self::Harness) -> Option<Self::Observable> {
        match harness.scenario {
            ReplayScenario::OracleDivergence => Some("different"),
            ReplayScenario::WriteLoopAllowed => Some(Self::observable(harness)),
            _ => None,
        }
    }

    fn check_resting_invariant(harness: &Self::Harness) -> Option<String> {
        (harness.scenario == ReplayScenario::RestingInvariant && harness.step == 2)
            .then(|| "bad resting".to_owned())
    }

    fn check_safety_invariant(harness: &Self::Harness) -> Option<String> {
        (harness.scenario == ReplayScenario::SafetyInvariant && harness.step == 1)
            .then(|| "bad safety".to_owned())
    }
}

#[test]
fn replay_world_covers_all_outcomes_and_multithreaded_determinism() {
    let single = explore_replay_world(&TestReplayWorld {
        scenario: ReplayScenario::Converged,
        max_states: 100,
    });
    single.assert_converges();

    let multi = explore_replay_world_with_threads(
        &TestReplayWorld {
            scenario: ReplayScenario::Converged,
            max_states: 100,
        },
        2,
    );
    assert_eq!(single, multi);

    let allowed = explore_replay_world(&TestReplayWorld {
        scenario: ReplayScenario::WriteLoopAllowed,
        max_states: 100,
    });
    allowed.assert_converges();

    let disallowed = explore_replay_world(&TestReplayWorld {
        scenario: ReplayScenario::WriteLoopDisallowed,
        max_states: 100,
    });
    assert!(matches!(
        disallowed.outcome,
        EsrOutcome::Violations(ref vs)
            if vs.iter().any(|v| matches!(v, EsrViolation::WriteLoop { .. }))
    ));

    let oracle = explore_replay_world(&TestReplayWorld {
        scenario: ReplayScenario::OracleDivergence,
        max_states: 100,
    });
    assert!(matches!(
        oracle.outcome,
        EsrOutcome::Violations(ref vs)
            if vs.iter().any(|v| matches!(v, EsrViolation::OracleDivergence { .. }))
    ));

    let safety = explore_replay_world(&TestReplayWorld {
        scenario: ReplayScenario::SafetyInvariant,
        max_states: 100,
    });
    assert!(matches!(
        safety.outcome,
        EsrOutcome::Violations(ref vs)
            if vs.iter().any(|v| matches!(v, EsrViolation::InvariantViolation { detail, .. } if detail == "bad safety"))
    ));

    let resting = explore_replay_world(&TestReplayWorld {
        scenario: ReplayScenario::RestingInvariant,
        max_states: 100,
    });
    assert!(matches!(
        resting.outcome,
        EsrOutcome::Violations(ref vs)
            if vs.iter().any(|v| matches!(v, EsrViolation::InvariantViolation { detail, .. } if detail == "bad resting"))
    ));

    let max_states = explore_replay_world(&TestReplayWorld {
        scenario: ReplayScenario::MaxStates,
        max_states: 2,
    });
    assert!(matches!(
        max_states.outcome,
        EsrOutcome::Inconclusive {
            reason: InconclusiveReason::MaxStatesExceeded { max_states: 2 },
            ..
        }
    ));

    let err = explore_replay_world(&TestReplayWorld {
        scenario: ReplayScenario::ModelError,
        max_states: 100,
    });
    assert!(matches!(
        err.outcome,
        EsrOutcome::Inconclusive {
            reason: InconclusiveReason::ModelError(Inconclusive(ref msg)),
            ..
        } if msg == "replay boom"
    ));
}

// ---------------------------------------------------------------------------
// 11. Merged-key safety collisions, bisimulation invariants, & README sync
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct CollidingInvariantModel {
    done: bool,
    violated: bool,
    resting_mode: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum CollidingStep {
    Good,
    Bad,
}

impl EsrModel for CollidingInvariantModel {
    type Context = ();
    type Step = CollidingStep;
    type StateKey = bool;
    type Observable = &'static str;

    fn state_key(&self) -> Result<Self::StateKey, Inconclusive> {
        Ok(self.done)
    }

    fn observable(&self) -> Self::Observable {
        "ok"
    }

    fn enabled(&self) -> Vec<Self::Step> {
        if self.done {
            Vec::new()
        } else {
            vec![CollidingStep::Good, CollidingStep::Bad]
        }
    }

    fn edge_kind(_step: &Self::Step) -> EdgeKind {
        EdgeKind::User
    }

    fn apply(&mut self, _ctx: &mut (), step: &Self::Step) -> Result<StepOutcome, Inconclusive> {
        self.done = true;
        self.violated = matches!(step, CollidingStep::Bad);
        Ok(StepOutcome::no_op())
    }

    fn prepare_clean_start(&self) -> Self {
        Self {
            done: true,
            violated: false,
            resting_mode: self.resting_mode,
        }
    }

    fn check_safety_invariant(&self) -> Option<String> {
        (!self.resting_mode && self.violated).then(|| "bad safety".to_owned())
    }

    fn check_resting_invariant(&self) -> Option<String> {
        (self.resting_mode && self.violated).then(|| "bad resting".to_owned())
    }
}

#[test]
fn merged_key_safety_violation_reported_with_incoming_trace_for_esr_model() {
    let report = explore_model(
        CollidingInvariantModel {
            done: false,
            violated: false,
            resting_mode: false,
        },
        ExploreConfig {
            check_bisimulation: false,
            ..ExploreConfig::default()
        },
    );
    match report.outcome {
        EsrOutcome::Violations(vs) => {
            assert!(
                vs.iter().any(|v| matches!(
                    v,
                    EsrViolation::InvariantViolation { trace, detail }
                        if trace == &vec!["Bad".to_owned()] && detail == "bad safety"
                )),
                "expected InvariantViolation with trace [\"Bad\"], got {vs:?}"
            );
        }
        other => panic!("expected InvariantViolation, got {other:?}"),
    }
}

#[test]
#[should_panic(expected = "safety invariant differs")]
fn merged_key_safety_mismatch_panics_under_bisimulation() {
    let _ = explore_model(
        CollidingInvariantModel {
            done: false,
            violated: false,
            resting_mode: false,
        },
        ExploreConfig {
            check_bisimulation: true,
            ..ExploreConfig::default()
        },
    );
}

#[test]
#[should_panic(expected = "resting invariant differs")]
fn merged_key_resting_mismatch_panics_under_bisimulation() {
    let _ = explore_model(
        CollidingInvariantModel {
            done: false,
            violated: false,
            resting_mode: true,
        },
        ExploreConfig {
            check_bisimulation: true,
            ..ExploreConfig::default()
        },
    );
}

struct CollidingReplayHarness {
    done: bool,
    violated: bool,
}

struct CollidingReplayWorld;

impl TraceWorld for CollidingReplayWorld {
    type Harness = CollidingReplayHarness;
    type Key = bool;
    type Step = CollidingStep;
    type Effect = StepOutcome;

    fn name(&self) -> &'static str {
        "colliding-replay-world"
    }

    fn max_states(&self) -> usize {
        16
    }

    fn start(&self) -> Result<Self::Harness, Inconclusive> {
        Ok(CollidingReplayHarness {
            done: false,
            violated: false,
        })
    }

    fn key(harness: &Self::Harness) -> Self::Key {
        harness.done
    }

    fn apply(harness: &mut Self::Harness, step: &Self::Step) -> Result<Self::Effect, Inconclusive> {
        harness.done = true;
        harness.violated = matches!(step, CollidingStep::Bad);
        Ok(StepOutcome::no_op())
    }

    fn enabled(
        &self,
        _prefix: &[Self::Step],
        key: &Self::Key,
    ) -> Result<Vec<Self::Step>, Inconclusive> {
        Ok(if *key {
            Vec::new()
        } else {
            vec![CollidingStep::Good, CollidingStep::Bad]
        })
    }

    fn edge_kind(_step: &Self::Step) -> EdgeKind {
        EdgeKind::User
    }
}

impl ReplayWorld for CollidingReplayWorld {
    type Observable = &'static str;

    fn observable(_harness: &Self::Harness) -> Self::Observable {
        "ok"
    }

    fn mutated_server(effect: &Self::Effect) -> bool {
        effect.mutated_server
    }

    fn check_safety_invariant(harness: &Self::Harness) -> Option<String> {
        harness.violated.then(|| "replay bad safety".to_owned())
    }
}

#[test]
fn merged_key_safety_violation_reported_with_incoming_trace_for_replay_world() {
    let single = explore_replay_world(&CollidingReplayWorld);
    let multi = explore_replay_world_with_threads(&CollidingReplayWorld, 2);
    assert_eq!(single, multi);
    match single.outcome {
        EsrOutcome::Violations(vs) => {
            assert!(
                vs.iter().any(|v| matches!(
                    v,
                    EsrViolation::InvariantViolation { trace, detail }
                        if trace == &vec!["Bad".to_owned()] && detail == "replay bad safety"
                )),
                "expected InvariantViolation with trace [\"Bad\"], got {vs:?}"
            );
        }
        other => panic!("expected InvariantViolation, got {other:?}"),
    }
}

#[test]
fn readme_job_lease_example_stays_in_sync() {
    let crate_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let readme = std::fs::read_to_string(crate_dir.join("README.md")).expect("read README.md");
    let example = std::fs::read_to_string(crate_dir.join("examples/job_lease.rs"))
        .expect("read examples/job_lease.rs");

    let start = readme
        .find("```rust\n")
        .expect("README.md must contain a ```rust fenced block")
        + "```rust\n".len();
    let rest = &readme[start..];
    let end = rest
        .find("\n```")
        .expect("README.md ```rust fenced block must be closed");
    let snippet = rest[..end].trim();

    assert_eq!(
        snippet,
        example.trim(),
        "crates/cupeler/README.md rust snippet must match examples/job_lease.rs verbatim"
    );
}

// ---------------------------------------------------------------------------
// 12. Typed Eq observables, clean-start bisimulation, ReplayWorld merge checks,
//     violation preservation on Inconclusive, and checker mutant-kill tests
// ---------------------------------------------------------------------------

/// Non-`Clone` observable whose `Display` intentionally collides on the second
/// field so stringifying before comparison would falsely report `Converged`.
#[derive(Debug, PartialEq, Eq)]
struct Ob(u8, u8);

impl std::fmt::Display for Ob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ObOracleModel {
    clean: bool,
}

impl EsrModel for ObOracleModel {
    type Context = ();
    type Step = &'static str;
    type StateKey = bool;
    type Observable = Ob;

    fn state_key(&self) -> Result<Self::StateKey, Inconclusive> {
        Ok(self.clean)
    }

    fn observable(&self) -> Self::Observable {
        if self.clean { Ob(1, 1) } else { Ob(1, 0) }
    }

    fn enabled(&self) -> Vec<Self::Step> {
        Vec::new()
    }

    fn edge_kind(_step: &Self::Step) -> EdgeKind {
        EdgeKind::System
    }

    fn apply(&mut self, _ctx: &mut (), _step: &Self::Step) -> Result<StepOutcome, Inconclusive> {
        Ok(StepOutcome::no_op())
    }

    fn prepare_clean_start(&self) -> Self {
        Self { clean: true }
    }
}

#[test]
fn typed_eq_observable_detects_oracle_divergence_and_debug_formats_collision() {
    let report = explore_model(ObOracleModel { clean: false }, ExploreConfig::default());
    match report.outcome {
        EsrOutcome::Violations(vs) => assert!(
            matches!(
                vs.as_slice(),
                [EsrViolation::OracleDivergence { trace, actual, expected }]
                    if trace.is_empty() && actual == "Ob(1, 0)" && expected == "Ob(1, 1)"
            ),
            "expected OracleDivergence with Debug-formatted Ob pair, got {vs:?}"
        ),
        other => panic!("expected OracleDivergence, got {other:?}"),
    }
}

#[test]
fn typed_eq_observable_detects_unstable_resting_place_and_graph_divergence() {
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct ObUnstableModel(u8);

    impl EsrModel for ObUnstableModel {
        type Context = ();
        type Step = &'static str;
        type StateKey = u8;
        type Observable = Ob;

        fn state_key(&self) -> Result<Self::StateKey, Inconclusive> {
            Ok(self.0)
        }
        fn observable(&self) -> Self::Observable {
            Ob(1, self.0)
        }
        fn enabled(&self) -> Vec<Self::Step> {
            vec!["tick"]
        }
        fn edge_kind(_step: &Self::Step) -> EdgeKind {
            EdgeKind::SystemTimer
        }
        fn apply(
            &mut self,
            _ctx: &mut (),
            _step: &Self::Step,
        ) -> Result<StepOutcome, Inconclusive> {
            self.0 = 1 - self.0;
            Ok(StepOutcome::no_op())
        }
        fn prepare_clean_start(&self) -> Self {
            self.clone()
        }
    }

    let report = explore_model(ObUnstableModel(0), ExploreConfig::default());
    assert!(matches!(
        report.outcome,
        EsrOutcome::Violations(ref vs)
            if matches!(vs.as_slice(), [EsrViolation::UnstableRestingPlace { .. }])
    ));

    let mut graph = CheckGraph::new(1);
    graph.add_edge(0, 0, "idle", EdgeKind::SystemTimer, StepOutcome::no_op());
    let g_report = verify_check_graph(&graph, |_| Ob(1, 0), |_| Ok(Ob(1, 1)), |_| None);
    match g_report.outcome {
        EsrOutcome::Violations(vs) => assert!(
            matches!(
                vs.as_slice(),
                [EsrViolation::OracleDivergence { actual, expected, .. }]
                    if actual == "Ob(1, 0)" && expected == "Ob(1, 1)"
            ),
            "expected graph OracleDivergence with Ob debug format, got {vs:?}"
        ),
        other => panic!("expected OracleDivergence, got {other:?}"),
    }
}

#[test]
fn replay_world_typed_eq_observable_detects_oracle_divergence() {
    struct ObReplayWorld;
    impl TraceWorld for ObReplayWorld {
        type Harness = ();
        type Key = ();
        type Step = ();
        type Effect = StepOutcome;

        fn name(&self) -> &'static str {
            "ob-replay"
        }
        fn max_states(&self) -> usize {
            4
        }
        fn start(&self) -> Result<(), Inconclusive> {
            Ok(())
        }
        fn key(_harness: &()) {}
        fn apply(_harness: &mut (), _step: &()) -> Result<StepOutcome, Inconclusive> {
            Ok(StepOutcome::no_op())
        }
        fn enabled(&self, _prefix: &[()], _key: &()) -> Result<Vec<()>, Inconclusive> {
            Ok(Vec::new())
        }
        fn edge_kind(_step: &()) -> EdgeKind {
            EdgeKind::System
        }
    }

    impl ReplayWorld for ObReplayWorld {
        type Observable = Ob;

        fn observable(_harness: &()) -> Ob {
            Ob(1, 0)
        }
        fn mutated_server(effect: &StepOutcome) -> bool {
            effect.mutated_server
        }
        fn clean_start_observable(&self, _harness: &()) -> Option<Ob> {
            Some(Ob(1, 1))
        }
    }

    let report = explore_replay_world(&ObReplayWorld);
    match report.outcome {
        EsrOutcome::Violations(vs) => assert!(
            matches!(
                vs.as_slice(),
                [EsrViolation::OracleDivergence { actual, expected, .. }]
                    if actual == "Ob(1, 0)" && expected == "Ob(1, 1)"
            ),
            "expected ReplayWorld OracleDivergence, got {vs:?}"
        ),
        other => panic!("expected OracleDivergence, got {other:?}"),
    }
}

#[test]
#[should_panic(expected = "clean-start StateKey differs")]
fn merged_key_clean_start_mismatch_panics_under_bisimulation() {
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct HiddenCleanStart {
        done: bool,
        hidden: bool,
    }

    impl EsrModel for HiddenCleanStart {
        type Context = ();
        type Step = CollidingStep;
        type StateKey = bool;
        type Observable = &'static str;

        fn state_key(&self) -> Result<Self::StateKey, Inconclusive> {
            Ok(self.done)
        }
        fn observable(&self) -> Self::Observable {
            "ok"
        }
        fn enabled(&self) -> Vec<Self::Step> {
            if self.done {
                Vec::new()
            } else {
                vec![CollidingStep::Good, CollidingStep::Bad]
            }
        }
        fn edge_kind(_step: &Self::Step) -> EdgeKind {
            EdgeKind::User
        }
        fn apply(&mut self, _ctx: &mut (), step: &Self::Step) -> Result<StepOutcome, Inconclusive> {
            self.done = true;
            self.hidden = matches!(step, CollidingStep::Bad);
            Ok(StepOutcome::no_op())
        }
        fn prepare_clean_start(&self) -> Self {
            Self {
                done: self.hidden,
                hidden: self.hidden,
            }
        }
    }

    let _ = explore_model(
        HiddenCleanStart {
            done: false,
            hidden: false,
        },
        ExploreConfig {
            check_bisimulation: true,
            ..ExploreConfig::default()
        },
    );
}

#[test]
#[should_panic(expected = "observables differ")]
fn replay_world_merged_key_observable_mismatch_panics_in_debug() {
    struct BadObsReplay;
    impl TraceWorld for BadObsReplay {
        type Harness = (bool, bool);
        type Key = bool;
        type Step = CollidingStep;
        type Effect = StepOutcome;

        fn name(&self) -> &'static str {
            "bad-obs-replay"
        }
        fn max_states(&self) -> usize {
            8
        }
        fn start(&self) -> Result<(bool, bool), Inconclusive> {
            Ok((false, false))
        }
        fn key(h: &(bool, bool)) -> bool {
            h.0
        }
        fn apply(h: &mut (bool, bool), step: &CollidingStep) -> Result<StepOutcome, Inconclusive> {
            h.0 = true;
            h.1 = matches!(step, CollidingStep::Bad);
            Ok(StepOutcome::no_op())
        }
        fn enabled(
            &self,
            _prefix: &[CollidingStep],
            key: &bool,
        ) -> Result<Vec<CollidingStep>, Inconclusive> {
            Ok(if *key {
                Vec::new()
            } else {
                vec![CollidingStep::Good, CollidingStep::Bad]
            })
        }
        fn edge_kind(_step: &CollidingStep) -> EdgeKind {
            EdgeKind::User
        }
    }

    impl ReplayWorld for BadObsReplay {
        type Observable = &'static str;

        fn observable(h: &(bool, bool)) -> &'static str {
            if h.1 { "bad" } else { "good" }
        }
        fn mutated_server(effect: &StepOutcome) -> bool {
            effect.mutated_server
        }
    }

    let _ = explore_replay_world(&BadObsReplay);
}

#[test]
#[should_panic(expected = "resting invariant differs")]
fn replay_world_merged_key_resting_mismatch_panics_in_debug() {
    struct BadRestingReplay;
    impl TraceWorld for BadRestingReplay {
        type Harness = (bool, bool);
        type Key = bool;
        type Step = CollidingStep;
        type Effect = StepOutcome;

        fn name(&self) -> &'static str {
            "bad-resting-replay"
        }
        fn max_states(&self) -> usize {
            8
        }
        fn start(&self) -> Result<(bool, bool), Inconclusive> {
            Ok((false, false))
        }
        fn key(h: &(bool, bool)) -> bool {
            h.0
        }
        fn apply(h: &mut (bool, bool), step: &CollidingStep) -> Result<StepOutcome, Inconclusive> {
            h.0 = true;
            h.1 = matches!(step, CollidingStep::Bad);
            Ok(StepOutcome::no_op())
        }
        fn enabled(
            &self,
            _prefix: &[CollidingStep],
            key: &bool,
        ) -> Result<Vec<CollidingStep>, Inconclusive> {
            Ok(if *key {
                Vec::new()
            } else {
                vec![CollidingStep::Good, CollidingStep::Bad]
            })
        }
        fn edge_kind(_step: &CollidingStep) -> EdgeKind {
            EdgeKind::User
        }
    }

    impl ReplayWorld for BadRestingReplay {
        type Observable = &'static str;

        fn observable(_h: &(bool, bool)) -> &'static str {
            "ok"
        }
        fn mutated_server(effect: &StepOutcome) -> bool {
            effect.mutated_server
        }
        fn check_resting_invariant(h: &(bool, bool)) -> Option<String> {
            h.1.then(|| "bad resting".to_owned())
        }
    }

    let _ = explore_replay_world(&BadRestingReplay);
}

#[test]
fn oracle_inconclusive_preserves_prior_scc_violations() {
    let mut graph = CheckGraph::new(3);
    graph.add_edge(0, 1, "to_a", EdgeKind::User, StepOutcome::no_op());
    graph.add_edge(0, 2, "to_b", EdgeKind::User, StepOutcome::no_op());

    let mut calls = 0usize;
    let report = verify_check_graph(
        &graph,
        |_| "ok",
        |_| {
            calls += 1;
            if calls == 1 {
                Ok("diverged")
            } else {
                Err(InconclusiveReason::OracleStepLimitExceeded { max_steps: 4 })
            }
        },
        |_| None,
    );
    match report.outcome {
        EsrOutcome::Violations(vs) => assert!(
            matches!(
                vs.as_slice(),
                [EsrViolation::OracleDivergence { actual, expected, .. }]
                    if actual == "ok" && expected == "diverged"
            ),
            "expected preserved OracleDivergence, got {vs:?}"
        ),
        other => panic!("expected preserved Violations, got {other:?}"),
    }
}

#[test]
fn max_states_preserves_prior_safety_violations() {
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct GrowWithSafety(usize);

    impl EsrModel for GrowWithSafety {
        type Context = ();
        type Step = &'static str;
        type StateKey = usize;
        type Observable = &'static str;

        fn state_key(&self) -> Result<usize, Inconclusive> {
            Ok(self.0)
        }
        fn observable(&self) -> &'static str {
            "ok"
        }
        fn enabled(&self) -> Vec<&'static str> {
            vec!["step"]
        }
        fn edge_kind(_step: &&'static str) -> EdgeKind {
            EdgeKind::User
        }
        fn apply(
            &mut self,
            _ctx: &mut (),
            _step: &&'static str,
        ) -> Result<StepOutcome, Inconclusive> {
            self.0 += 1;
            Ok(StepOutcome::no_op())
        }
        fn prepare_clean_start(&self) -> Self {
            self.clone()
        }
        fn check_safety_invariant(&self) -> Option<String> {
            (self.0 == 1).then(|| "hit safety before cap".to_owned())
        }
    }

    let model_report = explore_model(
        GrowWithSafety(0),
        ExploreConfig {
            max_states: 2,
            ..ExploreConfig::default()
        },
    );
    assert!(matches!(
        model_report.outcome,
        EsrOutcome::Violations(ref vs)
            if matches!(
                vs.as_slice(),
                [EsrViolation::InvariantViolation { trace, detail }]
                    if trace == &vec!["\"step\"".to_owned()] && detail == "hit safety before cap"
            )
    ));

    struct GrowReplay;
    impl TraceWorld for GrowReplay {
        type Harness = usize;
        type Key = usize;
        type Step = &'static str;
        type Effect = StepOutcome;

        fn name(&self) -> &'static str {
            "grow-replay"
        }
        fn max_states(&self) -> usize {
            2
        }
        fn start(&self) -> Result<usize, Inconclusive> {
            Ok(0)
        }
        fn key(h: &usize) -> usize {
            *h
        }
        fn apply(h: &mut usize, _step: &&'static str) -> Result<StepOutcome, Inconclusive> {
            *h += 1;
            Ok(StepOutcome::no_op())
        }
        fn enabled(
            &self,
            _prefix: &[&'static str],
            _key: &usize,
        ) -> Result<Vec<&'static str>, Inconclusive> {
            Ok(vec!["step"])
        }
        fn edge_kind(_step: &&'static str) -> EdgeKind {
            EdgeKind::User
        }
    }

    impl ReplayWorld for GrowReplay {
        type Observable = &'static str;

        fn observable(_h: &usize) -> &'static str {
            "ok"
        }
        fn mutated_server(effect: &StepOutcome) -> bool {
            effect.mutated_server
        }
        fn check_safety_invariant(h: &usize) -> Option<String> {
            (*h == 1).then(|| "replay safety before cap".to_owned())
        }
    }

    let replay_report = explore_replay_world(&GrowReplay);
    assert!(matches!(
        replay_report.outcome,
        EsrOutcome::Violations(ref vs)
            if matches!(
                vs.as_slice(),
                [EsrViolation::InvariantViolation { trace, detail }]
                    if trace == &vec!["\"step\"".to_owned()] && detail == "replay safety before cap"
            )
    ));
}

#[test]
#[should_panic(expected = "ESR verification failed with 1 violation(s)")]
fn assert_converges_panics_on_violations() {
    let report = EsrReport {
        states: 1,
        edges: 1,
        resting_components: 1,
        outcome: EsrOutcome::Violations(vec![EsrViolation::InvariantViolation {
            trace: vec!["boom".to_owned()],
            detail: "bad".to_owned(),
        }]),
    };
    report.assert_converges();
}

#[test]
#[should_panic(expected = "empty Violations list")]
fn assert_converges_panics_on_empty_violations() {
    let report = EsrReport {
        states: 1,
        edges: 0,
        resting_components: 0,
        outcome: EsrOutcome::Violations(Vec::new()),
    };
    report.assert_converges();
}

#[test]
#[should_panic(expected = "ESR verification INCONCLUSIVE")]
fn assert_converges_panics_on_inconclusive() {
    let report = EsrReport {
        states: 2,
        edges: 1,
        resting_components: 0,
        outcome: EsrOutcome::Inconclusive {
            states: 2,
            edges: 1,
            reason: InconclusiveReason::MaxStatesExceeded { max_states: 2 },
        },
    };
    report.assert_converges();
}

#[test]
fn checker_reports_exact_traces_and_non_timer_cycle_edges_in_mixed_scc() {
    // Mixed closed SCC: 0 <-> 1 via System edges and 0 <-> 2 via SystemTimer edges.
    let mut mixed = CheckGraph::new(3);
    mixed.add_edge(0, 1, "SysA", EdgeKind::System, StepOutcome::no_op());
    mixed.add_edge(1, 0, "SysB", EdgeKind::System, StepOutcome::no_op());
    mixed.add_edge(0, 2, "TimerA", EdgeKind::SystemTimer, StepOutcome::no_op());
    mixed.add_edge(2, 0, "TimerB", EdgeKind::SystemTimer, StepOutcome::no_op());
    let livelock = verify_check_graph(&mixed, |_| "ok", |_| Ok("ok"), |_| None);
    match livelock.outcome {
        EsrOutcome::Violations(vs) => assert!(
            matches!(
                vs.as_slice(),
                [EsrViolation::Livelock { trace, cycle_edges, .. }]
                    if trace.is_empty() && cycle_edges == &vec!["SysA".to_owned(), "SysB".to_owned()]
            ),
            "expected Livelock over [\"SysA\", \"SysB\"], got {vs:?}"
        ),
        other => panic!("expected Livelock, got {other:?}"),
    }

    // WriteLoop trace.
    let mut wl = CheckGraph::new(3);
    wl.add_edge(0, 1, "enter", EdgeKind::User, StepOutcome::no_op());
    wl.add_edge(1, 2, "tick", EdgeKind::SystemTimer, StepOutcome::no_op());
    wl.add_edge(2, 1, "rewrite", EdgeKind::System, StepOutcome::mutated());
    let wl_r = verify_check_graph(&wl, |_| "ok", |_| Ok("ok"), |_| None);
    assert!(matches!(
        wl_r.outcome,
        EsrOutcome::Violations(ref vs)
            if matches!(
                vs.as_slice(),
                [EsrViolation::WriteLoop { trace, write_edge, .. }]
                    if trace == &vec!["enter".to_owned(), "tick".to_owned()] && write_edge == "rewrite"
            )
    ));

    // UnstableRestingPlace trace.
    let mut unstable = CheckGraph::new(3);
    unstable.add_edge(0, 1, "enter", EdgeKind::User, StepOutcome::no_op());
    unstable.add_edge(1, 2, "tick", EdgeKind::SystemTimer, StepOutcome::no_op());
    unstable.add_edge(2, 1, "back", EdgeKind::SystemTimer, StepOutcome::no_op());
    let unstable_r = verify_check_graph(
        &unstable,
        |id| if id == 2 { "b" } else { "a" },
        |_| Ok("a"),
        |_| None,
    );
    assert!(matches!(
        unstable_r.outcome,
        EsrOutcome::Violations(ref vs)
            if matches!(
                vs.as_slice(),
                [EsrViolation::UnstableRestingPlace { trace, .. }]
                    if trace == &vec!["enter".to_owned()]
            )
    ));

    // InvariantViolation trace.
    let mut inv = CheckGraph::new(2);
    inv.add_edge(0, 1, "enter", EdgeKind::User, StepOutcome::no_op());
    let inv_r = verify_check_graph(
        &inv,
        |_| "ok",
        |_| Ok("ok"),
        |id| (id == 1).then(|| "bad".to_owned()),
    );
    assert!(matches!(
        inv_r.outcome,
        EsrOutcome::Violations(ref vs)
            if matches!(
                vs.as_slice(),
                [EsrViolation::InvariantViolation { trace, .. }]
                    if trace == &vec!["enter".to_owned()]
            )
    ));

    // OracleDivergence trace.
    let mut oracle = CheckGraph::new(2);
    oracle.add_edge(0, 1, "enter", EdgeKind::System, StepOutcome::no_op());
    let oracle_r = verify_check_graph(&oracle, |_| "live", |_| Ok("clean"), |_| None);
    assert!(matches!(
        oracle_r.outcome,
        EsrOutcome::Violations(ref vs)
            if matches!(
                vs.as_slice(),
                [EsrViolation::OracleDivergence { trace, .. }]
                    if trace == &vec!["enter".to_owned()]
            )
    ));
}

#[test]
fn cap_state_safety_violation_is_preserved_at_max_states() {
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct UnsafeAtCap(usize);

    impl EsrModel for UnsafeAtCap {
        type Context = ();
        type Step = &'static str;
        type StateKey = usize;
        type Observable = &'static str;

        fn state_key(&self) -> Result<usize, Inconclusive> {
            Ok(self.0)
        }
        fn observable(&self) -> &'static str {
            "ok"
        }
        fn enabled(&self) -> Vec<&'static str> {
            vec!["step"]
        }
        fn edge_kind(_step: &&'static str) -> EdgeKind {
            EdgeKind::User
        }
        fn apply(
            &mut self,
            _ctx: &mut (),
            _step: &&'static str,
        ) -> Result<StepOutcome, Inconclusive> {
            self.0 += 1;
            Ok(StepOutcome::no_op())
        }
        fn prepare_clean_start(&self) -> Self {
            self.clone()
        }
        fn check_safety_invariant(&self) -> Option<String> {
            (self.0 == 1).then(|| "unsafe at cap".to_owned())
        }
    }

    let model_r = explore_model(
        UnsafeAtCap(0),
        ExploreConfig {
            max_states: 1,
            ..ExploreConfig::default()
        },
    );
    assert!(matches!(
        model_r.outcome,
        EsrOutcome::Violations(ref vs)
            if matches!(
                vs.as_slice(),
                [EsrViolation::InvariantViolation { trace, detail }]
                    if trace == &vec!["\"step\"".to_owned()] && detail == "unsafe at cap"
            )
    ));

    struct UnsafeAtCapReplay;
    impl TraceWorld for UnsafeAtCapReplay {
        type Harness = usize;
        type Key = usize;
        type Step = &'static str;
        type Effect = StepOutcome;

        fn name(&self) -> &'static str {
            "unsafe-at-cap-replay"
        }
        fn max_states(&self) -> usize {
            1
        }
        fn start(&self) -> Result<usize, Inconclusive> {
            Ok(0)
        }
        fn key(h: &usize) -> usize {
            *h
        }
        fn apply(h: &mut usize, _step: &&'static str) -> Result<StepOutcome, Inconclusive> {
            *h += 1;
            Ok(StepOutcome::no_op())
        }
        fn enabled(
            &self,
            _prefix: &[&'static str],
            _key: &usize,
        ) -> Result<Vec<&'static str>, Inconclusive> {
            Ok(vec!["step"])
        }
        fn edge_kind(_step: &&'static str) -> EdgeKind {
            EdgeKind::User
        }
    }

    impl ReplayWorld for UnsafeAtCapReplay {
        type Observable = &'static str;

        fn observable(_h: &usize) -> &'static str {
            "ok"
        }
        fn mutated_server(effect: &StepOutcome) -> bool {
            effect.mutated_server
        }
        fn check_safety_invariant(h: &usize) -> Option<String> {
            (*h == 1).then(|| "replay unsafe at cap".to_owned())
        }
    }

    let replay_r = explore_replay_world(&UnsafeAtCapReplay);
    assert!(matches!(
        replay_r.outcome,
        EsrOutcome::Violations(ref vs)
            if matches!(
                vs.as_slice(),
                [EsrViolation::InvariantViolation { trace, detail }]
                    if trace == &vec!["\"step\"".to_owned()] && detail == "replay unsafe at cap"
            )
    ));
}

// ---------------------------------------------------------------------------
// 13. CIP-0002 Phase 1: worker_init, panic/error ordering, divergent replay,
//     thread-count invariance, and step_label override
// ---------------------------------------------------------------------------

mod cip0002_phase1_tests {
    use std::cell::Cell;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::*;

    thread_local! {
        static TEST_FAULT: Cell<bool> = const { Cell::new(false) };
    }

    fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
        if let Some(s) = payload.downcast_ref::<String>() {
            s.clone()
        } else if let Some(s) = payload.downcast_ref::<&'static str>() {
            (*s).to_owned()
        } else {
            "<non-string panic>".to_owned()
        }
    }

    #[test]
    fn worker_init_propagates_tls_fault_on_single_and_multi_thread() {
        struct FaultWorld {
            init_calls: Arc<AtomicUsize>,
        }

        impl TraceWorld for FaultWorld {
            type Harness = (usize, bool);
            type Key = usize;
            type Step = usize;
            type Effect = StepOutcome;

            fn name(&self) -> &'static str {
                "fault-world"
            }
            fn max_states(&self) -> usize {
                16
            }
            fn start(&self) -> Result<(usize, bool), Inconclusive> {
                Ok((0, false))
            }
            fn key(h: &(usize, bool)) -> usize {
                h.0
            }
            fn apply(h: &mut (usize, bool), step: &usize) -> Result<StepOutcome, Inconclusive> {
                h.0 = *step;
                h.1 = TEST_FAULT.with(Cell::get);
                Ok(StepOutcome::no_op())
            }
            fn enabled(&self, _prefix: &[usize], key: &usize) -> Result<Vec<usize>, Inconclusive> {
                Ok(if *key == 0 { vec![1, 2, 3, 4] } else { vec![] })
            }
            fn edge_kind(_step: &usize) -> EdgeKind {
                EdgeKind::User
            }
            fn worker_init(&self) -> Box<dyn Fn() + Send + Sync + 'static> {
                let captured = TEST_FAULT.with(Cell::get);
                let calls = Arc::clone(&self.init_calls);
                Box::new(move || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    TEST_FAULT.with(|f| f.set(captured));
                })
            }
        }

        impl ReplayWorld for FaultWorld {
            type Observable = &'static str;

            fn observable(_h: &(usize, bool)) -> &'static str {
                "ok"
            }
            fn mutated_server(effect: &StepOutcome) -> bool {
                effect.mutated_server
            }
            fn check_safety_invariant(h: &(usize, bool)) -> Option<String> {
                h.1.then(|| "tls fault propagated".to_owned())
            }
        }

        for threads in [1usize, 4usize] {
            let calls = Arc::new(AtomicUsize::new(0));
            TEST_FAULT.with(|f| f.set(true));
            let report = explore_replay_world_with_threads(
                &FaultWorld {
                    init_calls: Arc::clone(&calls),
                },
                threads,
            );
            TEST_FAULT.with(|f| f.set(false));

            assert!(
                calls.load(Ordering::SeqCst) >= 1,
                "worker_init must run on threads={threads}"
            );
            assert!(
                matches!(
                    report.outcome,
                    EsrOutcome::Violations(ref vs)
                        if vs.iter().any(|v| matches!(
                            v,
                            EsrViolation::InvariantViolation { detail, .. }
                                if detail == "tls fault propagated"
                        ))
                ),
                "expected fault violation on threads={threads}, got {report:?}"
            );
        }
    }

    #[test]
    fn worker_init_panic_beats_task_panic_and_err_and_skips_worker_tasks() {
        struct InitPanicWorld {
            init_calls: Arc<AtomicUsize>,
            tasks_run: Arc<AtomicUsize>,
            panic_first_n: usize,
        }

        impl TraceWorld for InitPanicWorld {
            type Harness = usize;
            type Key = usize;
            type Step = usize;
            type Effect = StepOutcome;

            fn name(&self) -> &'static str {
                "init-panic-world"
            }
            fn max_states(&self) -> usize {
                16
            }
            fn start(&self) -> Result<usize, Inconclusive> {
                Ok(0)
            }
            fn key(h: &usize) -> usize {
                *h
            }
            fn apply(h: &mut usize, step: &usize) -> Result<StepOutcome, Inconclusive> {
                // Only count non-root replays via non-zero steps or step execution.
                *h = *step;
                if *step == 1 {
                    return Err(Inconclusive("task-err".to_owned()));
                }
                if *step == 2 {
                    panic!("task-panic");
                }
                Ok(StepOutcome::no_op())
            }
            fn enabled(&self, _prefix: &[usize], key: &usize) -> Result<Vec<usize>, Inconclusive> {
                Ok(if *key == 0 { vec![1, 2, 3, 4] } else { vec![] })
            }
            fn edge_kind(_step: &usize) -> EdgeKind {
                EdgeKind::User
            }
            fn worker_init(&self) -> Box<dyn Fn() + Send + Sync + 'static> {
                let calls = Arc::clone(&self.init_calls);
                let limit = self.panic_first_n;
                let tasks_run = Arc::clone(&self.tasks_run);
                Box::new(move || {
                    let name = std::thread::current().name().unwrap_or("").to_owned();
                    let worker_idx = name
                        .strip_prefix("cupeler-bfs-")
                        .and_then(|s| s.parse::<usize>().ok());
                    if let Some(w) = worker_idx {
                        calls.fetch_add(1, Ordering::SeqCst);
                        if w < limit {
                            // Make worker 0 finish AFTER worker 1 so .last() fails deterministically.
                            if w == 0 {
                                std::thread::sleep(Duration::from_millis(30));
                            }
                            panic!("init-panic-{w}");
                        }
                        tasks_run.fetch_add(1, Ordering::SeqCst);
                    } else if limit == 1 {
                        // Single-threaded path runs on the calling thread.
                        calls.fetch_add(1, Ordering::SeqCst);
                        panic!("init-panic-caller");
                    }
                })
            }
        }

        impl ReplayWorld for InitPanicWorld {
            type Observable = &'static str;

            fn observable(_h: &usize) -> &'static str {
                "ok"
            }
            fn mutated_server(effect: &StepOutcome) -> bool {
                effect.mutated_server
            }
        }

        // Single-threaded: worker_init panic skips all tasks.
        let single_tasks = Arc::new(AtomicUsize::new(0));
        let single_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            explore_replay_world_with_threads(
                &InitPanicWorld {
                    init_calls: Arc::new(AtomicUsize::new(0)),
                    tasks_run: Arc::clone(&single_tasks),
                    panic_first_n: 1,
                },
                1,
            )
        }));
        assert_eq!(panic_message(single_res.unwrap_err()), "init-panic-caller");
        assert_eq!(single_tasks.load(Ordering::SeqCst), 0);

        // Multi-threaded: worker 0's init panic (even when finishing after worker 1)
        // beats worker 1's init panic, task panic, and Err on other workers.
        let multi_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            explore_replay_world_with_threads(
                &InitPanicWorld {
                    init_calls: Arc::new(AtomicUsize::new(0)),
                    tasks_run: Arc::new(AtomicUsize::new(0)),
                    panic_first_n: 2,
                },
                4,
            )
        }));
        assert_eq!(panic_message(multi_res.unwrap_err()), "init-panic-0");
    }

    #[test]
    fn multi_panic_resumes_lowest_task_index_and_beats_lower_err() {
        struct MultiPanicWorld;

        impl TraceWorld for MultiPanicWorld {
            type Harness = usize;
            type Key = usize;
            type Step = usize;
            type Effect = StepOutcome;

            fn name(&self) -> &'static str {
                "multi-panic-world"
            }
            fn max_states(&self) -> usize {
                32
            }
            fn start(&self) -> Result<usize, Inconclusive> {
                Ok(0)
            }
            fn key(h: &usize) -> usize {
                *h
            }
            fn apply(_h: &mut usize, step: &usize) -> Result<StepOutcome, Inconclusive> {
                // Tasks 1..=7 panic in reverse chronological order so task 7
                // finishes first and task 1 finishes last; task 0 returns Err.
                if *step == 0 {
                    return Err(Inconclusive("err-0".to_owned()));
                }
                let delay_ms = (8 - *step) as u64 * 5;
                std::thread::sleep(Duration::from_millis(delay_ms));
                panic!("panic-{step}");
            }
            fn enabled(&self, _prefix: &[usize], key: &usize) -> Result<Vec<usize>, Inconclusive> {
                Ok(if *key == 0 { (0..8).collect() } else { vec![] })
            }
            fn edge_kind(_step: &usize) -> EdgeKind {
                EdgeKind::User
            }
        }

        impl ReplayWorld for MultiPanicWorld {
            type Observable = &'static str;

            fn observable(_h: &usize) -> &'static str {
                "ok"
            }
            fn mutated_server(effect: &StepOutcome) -> bool {
                effect.mutated_server
            }
        }

        for threads in [1usize, 4usize] {
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                explore_replay_world_with_threads(&MultiPanicWorld, threads)
            }));
            assert_eq!(
                panic_message(res.unwrap_err()),
                "panic-1",
                "lowest panicking task index must win over both higher panics and lower Err on threads={threads}"
            );
        }
    }

    #[test]
    fn key_visible_divergent_replay_detected_on_internal_terminal_and_oracle_nodes() {
        // Shared atomic counters (one per sub-case so tests don't interfere).
        static INTERNAL_ENTER: AtomicUsize = AtomicUsize::new(0);
        static TERMINAL_ROOT_START: AtomicUsize = AtomicUsize::new(0);
        static TERMINAL_DEPTH1_ENTER: AtomicUsize = AtomicUsize::new(0);
        static ORACLE_ENTER: AtomicUsize = AtomicUsize::new(0);

        struct InternalWorld;
        impl TraceWorld for InternalWorld {
            type Harness = usize;
            type Key = usize;
            type Step = &'static str;
            type Effect = StepOutcome;
            fn name(&self) -> &'static str {
                "internal"
            }
            fn max_states(&self) -> usize {
                16
            }
            fn start(&self) -> Result<usize, Inconclusive> {
                Ok(0)
            }
            fn key(h: &usize) -> usize {
                *h
            }
            fn apply(h: &mut usize, step: &&'static str) -> Result<StepOutcome, Inconclusive> {
                match *step {
                    "enter" => {
                        let n = INTERNAL_ENTER.fetch_add(1, Ordering::SeqCst);
                        *h = if n == 0 { 1 } else { 99 };
                    }
                    _ => *h = 2,
                }
                Ok(StepOutcome::no_op())
            }
            fn enabled(
                &self,
                _prefix: &[&'static str],
                key: &usize,
            ) -> Result<Vec<&'static str>, Inconclusive> {
                Ok(match *key {
                    0 => vec!["enter"],
                    1 => vec!["next"],
                    _ => vec![],
                })
            }
            fn edge_kind(_step: &&'static str) -> EdgeKind {
                EdgeKind::System
            }
        }
        impl ReplayWorld for InternalWorld {
            type Observable = &'static str;
            fn observable(_h: &usize) -> &'static str {
                "ok"
            }
            fn mutated_server(e: &StepOutcome) -> bool {
                e.mutated_server
            }
        }
        let r_internal = explore_replay_world(&InternalWorld);
        assert!(matches!(
            r_internal.outcome,
            EsrOutcome::Inconclusive {
                reason: InconclusiveReason::ModelError(Inconclusive(ref msg)),
                ..
            } if msg.starts_with("divergent replay")
        ));

        // 2a. Terminal root node divergence.
        struct TerminalRootWorld;
        impl TraceWorld for TerminalRootWorld {
            type Harness = usize;
            type Key = usize;
            type Step = &'static str;
            type Effect = StepOutcome;
            fn name(&self) -> &'static str {
                "terminal-root"
            }
            fn max_states(&self) -> usize {
                16
            }
            fn start(&self) -> Result<usize, Inconclusive> {
                let n = TERMINAL_ROOT_START.fetch_add(1, Ordering::SeqCst);
                Ok(if n == 0 { 0 } else { 99 })
            }
            fn key(h: &usize) -> usize {
                *h
            }
            fn apply(_h: &mut usize, _step: &&'static str) -> Result<StepOutcome, Inconclusive> {
                Ok(StepOutcome::no_op())
            }
            fn enabled(
                &self,
                _prefix: &[&'static str],
                _key: &usize,
            ) -> Result<Vec<&'static str>, Inconclusive> {
                Ok(vec![])
            }
            fn edge_kind(_step: &&'static str) -> EdgeKind {
                EdgeKind::System
            }
        }
        impl ReplayWorld for TerminalRootWorld {
            type Observable = &'static str;
            fn observable(_h: &usize) -> &'static str {
                "ok"
            }
            fn mutated_server(e: &StepOutcome) -> bool {
                e.mutated_server
            }
        }
        let r_root = explore_replay_world(&TerminalRootWorld);
        assert!(matches!(
            r_root.outcome,
            EsrOutcome::Inconclusive {
                reason: InconclusiveReason::ModelError(Inconclusive(ref msg)),
                ..
            } if msg.starts_with("divergent replay")
        ));

        // 2b. Depth-1 terminal node divergence (no enabled steps after "enter").
        struct TerminalDepth1World;
        impl TraceWorld for TerminalDepth1World {
            type Harness = usize;
            type Key = usize;
            type Step = &'static str;
            type Effect = StepOutcome;
            fn name(&self) -> &'static str {
                "terminal-depth1"
            }
            fn max_states(&self) -> usize {
                16
            }
            fn start(&self) -> Result<usize, Inconclusive> {
                Ok(0)
            }
            fn key(h: &usize) -> usize {
                *h
            }
            fn apply(h: &mut usize, _step: &&'static str) -> Result<StepOutcome, Inconclusive> {
                let n = TERMINAL_DEPTH1_ENTER.fetch_add(1, Ordering::SeqCst);
                *h = if n == 0 { 1 } else { 99 };
                Ok(StepOutcome::no_op())
            }
            fn enabled(
                &self,
                _prefix: &[&'static str],
                key: &usize,
            ) -> Result<Vec<&'static str>, Inconclusive> {
                Ok(if *key == 0 { vec!["enter"] } else { vec![] })
            }
            fn edge_kind(_step: &&'static str) -> EdgeKind {
                EdgeKind::System
            }
        }
        impl ReplayWorld for TerminalDepth1World {
            type Observable = &'static str;
            fn observable(_h: &usize) -> &'static str {
                "ok"
            }
            fn mutated_server(e: &StepOutcome) -> bool {
                e.mutated_server
            }
        }
        let r_term = explore_replay_world(&TerminalDepth1World);
        assert!(matches!(
            r_term.outcome,
            EsrOutcome::Inconclusive {
                reason: InconclusiveReason::ModelError(Inconclusive(ref msg)),
                ..
            } if msg.starts_with("divergent replay")
        ));

        // 3. Clean-start oracle replay divergence (passes discovery & terminal validation).
        struct OracleReplayDiverge;
        impl TraceWorld for OracleReplayDiverge {
            type Harness = usize;
            type Key = usize;
            type Step = &'static str;
            type Effect = StepOutcome;
            fn name(&self) -> &'static str {
                "oracle-diverge"
            }
            fn max_states(&self) -> usize {
                16
            }
            fn start(&self) -> Result<usize, Inconclusive> {
                Ok(0)
            }
            fn key(h: &usize) -> usize {
                *h
            }
            fn apply(h: &mut usize, _step: &&'static str) -> Result<StepOutcome, Inconclusive> {
                let n = ORACLE_ENTER.fetch_add(1, Ordering::SeqCst);
                // 0: discovery of node 1; 1: ValidateNode(1); 2: oracle replay.
                *h = if n < 2 { 1 } else { 99 };
                Ok(StepOutcome::no_op())
            }
            fn enabled(
                &self,
                _prefix: &[&'static str],
                key: &usize,
            ) -> Result<Vec<&'static str>, Inconclusive> {
                Ok(if *key == 0 { vec!["enter"] } else { vec![] })
            }
            fn edge_kind(_step: &&'static str) -> EdgeKind {
                EdgeKind::System
            }
        }
        impl ReplayWorld for OracleReplayDiverge {
            type Observable = &'static str;
            fn observable(_h: &usize) -> &'static str {
                "ok"
            }
            fn mutated_server(e: &StepOutcome) -> bool {
                e.mutated_server
            }
            fn clean_start_observable(&self, _h: &usize) -> Option<&'static str> {
                Some("ok")
            }
        }
        let r_oracle = explore_replay_world(&OracleReplayDiverge);
        assert!(matches!(
            r_oracle.outcome,
            EsrOutcome::Inconclusive {
                reason: InconclusiveReason::ModelError(Inconclusive(ref msg)),
                ..
            } if msg.starts_with("divergent replay")
        ));
        assert_eq!(ORACLE_ENTER.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn thread_count_invariance_across_1_2_5_64() {
        struct WideWorld;
        impl TraceWorld for WideWorld {
            type Harness = usize;
            type Key = usize;
            type Step = usize;
            type Effect = StepOutcome;
            fn name(&self) -> &'static str {
                "wide-world"
            }
            fn max_states(&self) -> usize {
                100
            }
            fn start(&self) -> Result<usize, Inconclusive> {
                Ok(0)
            }
            fn key(h: &usize) -> usize {
                *h
            }
            fn apply(h: &mut usize, step: &usize) -> Result<StepOutcome, Inconclusive> {
                *h = *step;
                Ok(StepOutcome::no_op())
            }
            fn enabled(&self, _prefix: &[usize], key: &usize) -> Result<Vec<usize>, Inconclusive> {
                Ok(match *key {
                    0 => (1..=8).collect(),
                    k @ 1..=8 => vec![k + 8, k + 16],
                    _ => vec![],
                })
            }
            fn edge_kind(step: &usize) -> EdgeKind {
                if *step <= 8 {
                    EdgeKind::User
                } else {
                    EdgeKind::System
                }
            }
        }
        impl ReplayWorld for WideWorld {
            type Observable = &'static str;
            fn observable(_h: &usize) -> &'static str {
                "ok"
            }
            fn mutated_server(e: &StepOutcome) -> bool {
                e.mutated_server
            }
        }

        let baseline = explore_replay_world_with_threads(&WideWorld, 1);
        baseline.assert_converges();
        assert_eq!(baseline.states, 25);
        for threads in [2usize, 5, 64] {
            assert_eq!(
                explore_replay_world_with_threads(&WideWorld, threads),
                baseline,
                "mismatch for threads={threads}"
            );
        }
    }

    #[test]
    fn step_label_override_is_used_in_violation_traces() {
        struct LabelWorld;
        impl TraceWorld for LabelWorld {
            type Harness = usize;
            type Key = usize;
            type Step = usize;
            type Effect = StepOutcome;
            fn name(&self) -> &'static str {
                "label-world"
            }
            fn max_states(&self) -> usize {
                8
            }
            fn start(&self) -> Result<usize, Inconclusive> {
                Ok(0)
            }
            fn key(h: &usize) -> usize {
                *h
            }
            fn apply(h: &mut usize, step: &usize) -> Result<StepOutcome, Inconclusive> {
                *h = *step;
                Ok(StepOutcome::no_op())
            }
            fn enabled(&self, _prefix: &[usize], key: &usize) -> Result<Vec<usize>, Inconclusive> {
                Ok(if *key == 0 { vec![7] } else { vec![] })
            }
            fn edge_kind(_step: &usize) -> EdgeKind {
                EdgeKind::System
            }
            fn step_label(step: &usize) -> String {
                format!("custom:{step}")
            }
        }
        impl ReplayWorld for LabelWorld {
            type Observable = &'static str;
            fn observable(_h: &usize) -> &'static str {
                "ok"
            }
            fn mutated_server(e: &StepOutcome) -> bool {
                e.mutated_server
            }
            fn check_safety_invariant(h: &usize) -> Option<String> {
                (*h == 7).then(|| "boom".to_owned())
            }
        }

        let report = explore_replay_world(&LabelWorld);
        assert!(matches!(
            report.outcome,
            EsrOutcome::Violations(ref vs)
                if matches!(
                    vs.as_slice(),
                    [EsrViolation::InvariantViolation { trace, detail }]
                        if trace == &vec!["custom:7".to_owned()] && detail == "boom"
                )
        ));
    }
}
