//! Formal bounded ESR verification of [`cupeler_kube_runtime::LeaseElector`]
//! driving two real `LeaseElector` instances (`node-a`, `node-b`) against
//! [`cupeler_k8s_model::InMemoryApiServer`] via [`cupeler_k8s_model::KubeHarness`].
//!
//! Closes MIP-0003 Gap 5: verifies Termination, Quietness (`WriteLoop` with a
//! narrow 4-condition `PeriodicWriteExemption` for `spec.renewTime`), Stability,
//! Clean-Start Convergence, and mutual-exclusion safety invariants, plus
//! negative mutation tests confirming premature or unallowlisted renewals
//! trigger `EsrViolation::WriteLoop`.

use std::sync::Arc;
use std::time::Duration;

use cupeler::{
    EdgeKind, EsrModel, EsrOutcome, EsrViolation, ExploreConfig, Inconclusive, StepOutcome,
    explore_model_with_context,
};
use cupeler_k8s_model::{
    ApiFault, Clock, GvrSelector, InMemoryApiServer, KubeHarness, ManualClock, ObjectKey,
    ResourceRegistry, RvDomainTable,
};
use cupeler_kube_runtime::{
    ActiveEpochSlot, LeaderConfig, LeaseElector, LeaseElectorState, ObservedLeaseRecord,
};
use k8s_openapi::api::coordination::v1::Lease;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::MicroTime;
use k8s_openapi::jiff::Timestamp;
use kube::api::{Api, PostParams};
use serde_json::Value;

const LEASE_NS: &str = "default";
const LEASE_NAME: &str = "controller-leader";
const LEASE_DURATION_SECS: u64 = 6;
const RENEW_DEADLINE_SECS: u64 = 4;
const RETRY_PERIOD_SECS: u64 = 2;
const TICK_SECS: u64 = 2;

fn lease_gvr() -> GvrSelector {
    GvrSelector::new("coordination.k8s.io", "v1", "leases")
}

fn lease_key() -> ObjectKey {
    ObjectKey::namespaced(lease_gvr(), LEASE_NS, LEASE_NAME)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum NodeId {
    A,
    B,
}

impl NodeId {
    fn identity(self) -> &'static str {
        match self {
            Self::A => "node-a",
            Self::B => "node-b",
        }
    }

    fn from_holder(holder: Option<&str>) -> HolderKind {
        match holder {
            None => HolderKind::Absent,
            Some("") => HolderKind::Empty,
            Some("node-a") => HolderKind::NodeA,
            Some("node-b") => HolderKind::NodeB,
            Some(_) => HolderKind::Other,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum HolderKind {
    Absent,
    Empty,
    NodeA,
    NodeB,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum MutantMode {
    Clean,
    PrematureRenew,
    MutateAcquireTimeOnRenew,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct NodeModel {
    id: NodeId,
    alive: bool,
    epoch_active: bool,
    next_step_at_secs: u64,
    elector: LeaseElectorState,
}

impl NodeModel {
    fn fresh(id: NodeId, now_secs: u64) -> Self {
        Self {
            id,
            alive: true,
            epoch_active: false,
            next_step_at_secs: now_secs,
            elector: LeaseElectorState::default(),
        }
    }

    fn leader_config(&self) -> LeaderConfig {
        LeaderConfig {
            lease_name: LEASE_NAME.into(),
            lease_namespace: LEASE_NS.into(),
            identity: self.id.identity().into(),
            lease_duration_secs: LEASE_DURATION_SECS,
            renew_deadline_secs: RENEW_DEADLINE_SECS,
            retry_period_secs: RETRY_PERIOD_SECS,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum ObservedKey {
    NoneOrStale,
    MatchingLive { age_ticks: u8 },
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum NodeKey {
    Dead,
    Alive {
        epoch_active: bool,
        due: bool,
        currently_leader: bool,
        lease_healthy: bool,
        renew_remaining_ticks: Option<u8>,
        observed: ObservedKey,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum PendingFault {
    None,
    Get500,
    WriteConflict409,
    LostWrite500,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct LeaseWorldKey {
    lease_exists: bool,
    lease_rv_rank: u32,
    holder: HolderKind,
    renew_is_now: bool,
    nodes: [NodeKey; 2],
    pending_fault: PendingFault,
    faults_left: u8,
    releases_left: u8,
    crashes_left: u8,
    restarts_left: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct LeaseObservable {
    any_alive: bool,
    active_leaders: u8,
    holder_matches_active_leader: bool,
    leader_epoch_active: bool,
    all_alive_healthy: bool,
}

impl std::fmt::Display for LeaseObservable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "any_alive={} leaders={} holder_ok={} epoch_ok={} healthy={}",
            self.any_alive,
            self.active_leaders,
            self.holder_matches_active_leader,
            self.leader_epoch_active,
            self.all_alive_healthy
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum LeaseStep {
    StepNode(NodeId),
    ReleaseNode(NodeId),
    CrashNode(NodeId),
    RestartNode(NodeId),
    InjectTransientError,
    InjectWriteConflict409,
    InjectLostWrite500,
    AdvanceTime,
}

#[derive(Clone, Debug)]
struct LeaseEsrModel {
    server: InMemoryApiServer,
    clock: ManualClock,
    nodes: [NodeModel; 2],
    pending_fault: PendingFault,
    enable_write_faults: bool,
    faults_left: u8,
    releases_left: u8,
    crashes_left: u8,
    restarts_left: u8,
    mutant: MutantMode,
}

impl LeaseEsrModel {
    fn new(
        mutant: MutantMode,
        faults_left: u8,
        releases_left: u8,
        crashes_left: u8,
        restarts_left: u8,
    ) -> Self {
        Self::with_fault_mode(
            mutant,
            false,
            faults_left,
            releases_left,
            crashes_left,
            restarts_left,
        )
    }

    fn with_fault_mode(
        mutant: MutantMode,
        enable_write_faults: bool,
        faults_left: u8,
        releases_left: u8,
        crashes_left: u8,
        restarts_left: u8,
    ) -> Self {
        let now_secs = 1_700_000_000;
        let clock = ManualClock::new(now_secs);
        let server = InMemoryApiServer::new(ResourceRegistry::with_default_builtins());
        Self {
            server,
            clock,
            nodes: [
                NodeModel::fresh(NodeId::A, now_secs),
                NodeModel::fresh(NodeId::B, now_secs),
            ],
            pending_fault: PendingFault::None,
            enable_write_faults,
            faults_left,
            releases_left,
            crashes_left,
            restarts_left,
            mutant,
        }
    }

    fn node(&self, id: NodeId) -> &NodeModel {
        match id {
            NodeId::A => &self.nodes[0],
            NodeId::B => &self.nodes[1],
        }
    }

    fn node_mut(&mut self, id: NodeId) -> &mut NodeModel {
        match id {
            NodeId::A => &mut self.nodes[0],
            NodeId::B => &mut self.nodes[1],
        }
    }

    fn live_lease(&self) -> Option<&Value> {
        self.server.get_object(&lease_key())
    }

    fn live_observed_record(&self) -> Option<ObservedLeaseRecord> {
        let obj = self.live_lease()?;
        let spec = obj.get("spec")?;
        let holder = spec
            .get("holderIdentity")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let acquire_time = spec
            .get("acquireTime")
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<Timestamp>().ok());
        let renew_time = spec
            .get("renewTime")
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<Timestamp>().ok());
        let lease_duration_secs = spec
            .get("leaseDurationSeconds")
            .and_then(Value::as_u64)
            .unwrap_or(LEASE_DURATION_SECS);
        let lease_transitions = spec
            .get("leaseTransitions")
            .and_then(Value::as_i64)
            .and_then(|n| i32::try_from(n).ok());
        Some(ObservedLeaseRecord {
            holder,
            acquire_time,
            renew_time,
            lease_duration_secs,
            lease_transitions,
        })
    }

    fn project_node(&self, node: &NodeModel, live_rec: Option<&ObservedLeaseRecord>) -> NodeKey {
        if !node.alive {
            return NodeKey::Dead;
        }
        let now = self.clock.now_unix_secs();
        let due = now >= node.next_step_at_secs;
        let renew_remaining_ticks = node.elector.renew_deadline_at.map(|dl| {
            let rem = dl.as_secs().saturating_sub(now);
            u8::try_from((rem / TICK_SECS).min(2)).unwrap_or(2)
        });
        let observed = match &node.elector.observed {
            Some((rec, at)) if live_rec.is_some_and(|l| l == rec) => {
                let age = now.saturating_sub(at.as_secs());
                let age_ticks = u8::try_from((age / TICK_SECS).min(3)).unwrap_or(3);
                ObservedKey::MatchingLive { age_ticks }
            }
            _ => ObservedKey::NoneOrStale,
        };
        NodeKey::Alive {
            epoch_active: node.epoch_active,
            due,
            currently_leader: node.elector.currently_leader,
            lease_healthy: node.elector.lease_healthy,
            renew_remaining_ticks,
            observed,
        }
    }

    fn any_node_due(&self) -> bool {
        let now = self.clock.now_unix_secs();
        self.nodes
            .iter()
            .any(|n| n.alive && now >= n.next_step_at_secs)
    }

    fn run_elector_step(
        &mut self,
        ctx: &mut KubeHarness,
        id: NodeId,
    ) -> Result<StepOutcome, Inconclusive> {
        let now_secs = self.clock.now_unix_secs();
        let old_next_step = self.node(id).next_step_at_secs;
        let was_leader = self.node(id).elector.currently_leader;
        let node_cfg = self.node(id).leader_config();
        let init_state = self.node(id).elector.clone();
        let mutant = self.mutant;
        let slot = ActiveEpochSlot::new();
        if self.node(id).epoch_active {
            let _ = slot.activate_new();
        }
        let slot_for_call = slot.clone();
        let wall_ts = Timestamp::from_second(i64::try_from(now_secs).unwrap_or(i64::MAX))
            .unwrap_or(Timestamp::UNIX_EPOCH);
        let mono_dur = Duration::from_secs(now_secs);
        let early_deadline_bail =
            was_leader && init_state.renew_deadline_at.is_none_or(|dl| mono_dur >= dl);

        self.server.reset_step_ledger();
        let (is_leader, next_state, slot_active) = ctx.run_atomic(
            &mut self.server,
            &self.clock,
            &(node_cfg, init_state, wall_ts, mono_dur),
            async move |client, _clk, (cfg, st, ts, mono)| {
                let wall = *ts;
                let mono_val = *mono;
                let mut elector = LeaseElector::with_clocks(
                    client.clone(),
                    cfg.clone(),
                    Arc::new(move || wall),
                    Arc::new(move || mono_val),
                )
                .with_initial_state(st.clone())
                .with_epoch_slot(slot_for_call.clone());
                let leader = elector.step().await;

                // Mutant 2: rewrite acquireTime alongside renewTime via real API replace
                // so the only_renew_time gate itself rejects the renewal.
                if mutant == MutantMode::MutateAcquireTimeOnRenew && was_leader && leader {
                    let api: Api<Lease> = Api::namespaced(client, LEASE_NS);
                    if let Ok(Some(mut lease)) = api.get_opt(LEASE_NAME).await {
                        let bump = Timestamp::from_second(
                            i64::try_from(now_secs.saturating_add(1)).unwrap_or(i64::MAX),
                        )
                        .unwrap_or(Timestamp::UNIX_EPOCH);
                        if let Some(spec) = lease.spec.as_mut() {
                            spec.acquire_time = Some(MicroTime(bump));
                        }
                        let _ = api
                            .replace(LEASE_NAME, &PostParams::default(), &lease)
                            .await;
                    }
                }

                let out_state = elector.state().clone();
                let active_before_drop = slot_for_call.is_active();
                // Prevent Drop from revoking the slot we just inspected.
                std::mem::forget(elector);
                (leader, out_state, active_before_drop)
            },
        )?;
        // LeaseElector polls via GET/CREATE/REPLACE and never consumes watch streams.
        while self.server.pop_watch(&lease_gvr()).is_some() {}
        if !early_deadline_bail {
            self.server.clear_faults();
            self.pending_fault = PendingFault::None;
        }

        let node = self.node_mut(id);
        node.elector = next_state;
        node.epoch_active = if is_leader { true } else { slot_active };
        let new_next_step = now_secs.saturating_add(RETRY_PERIOD_SECS);
        node.next_step_at_secs = new_next_step;

        let mutated = self.server.mutated_server();
        if !mutated {
            return Ok(StepOutcome::no_op());
        }

        // Strict 4-condition PeriodicWriteExemption for healthy Lease renewals:
        // (1) StepNode(id) where node remained leader
        // (2) Due before write (now >= old_next_step)
        // (3) Only `/spec/renewTime` changed (no create/delete, no acquireTime mutation)
        // (4) Minimum cadence preserved (new_next_step >= now + retry_period)
        let only_renew_time = !self.server.created_or_deleted_objects()
            && self.server.last_changed_paths().len() == 1
            && self.server.last_changed_paths()[0].0 == lease_key()
            && self.server.last_changed_paths()[0].1 == vec!["/spec/renewTime".to_string()];
        let is_due = now_secs >= old_next_step;
        let cadence_ok = new_next_step >= now_secs.saturating_add(RETRY_PERIOD_SECS);

        if was_leader && is_leader && is_due && only_renew_time && cadence_ok {
            Ok(StepOutcome::exempt_periodic_write())
        } else {
            Ok(StepOutcome::mutated())
        }
    }

    fn run_release(
        &mut self,
        ctx: &mut KubeHarness,
        id: NodeId,
    ) -> Result<StepOutcome, Inconclusive> {
        let now_secs = self.clock.now_unix_secs();
        let node_cfg = self.node(id).leader_config();
        let init_state = self.node(id).elector.clone();
        let wall_ts = Timestamp::from_second(i64::try_from(now_secs).unwrap_or(i64::MAX))
            .unwrap_or(Timestamp::UNIX_EPOCH);
        let mono_dur = Duration::from_secs(now_secs);

        self.server.reset_step_ledger();
        let next_state = ctx.run_atomic(
            &mut self.server,
            &self.clock,
            &(node_cfg, init_state, wall_ts, mono_dur),
            async move |client, _clk, (cfg, st, ts, mono)| {
                let wall = *ts;
                let mono_val = *mono;
                let mut elector = LeaseElector::with_clocks(
                    client,
                    cfg.clone(),
                    Arc::new(move || wall),
                    Arc::new(move || mono_val),
                )
                .with_initial_state(st.clone());
                elector.release().await;
                elector.state().clone()
            },
        )?;
        // LeaseElector polls via GET/CREATE/REPLACE and never consumes watch streams.
        while self.server.pop_watch(&lease_gvr()).is_some() {}
        self.server.clear_faults();
        self.pending_fault = PendingFault::None;

        let node = self.node_mut(id);
        node.elector = next_state;
        node.epoch_active = false;
        node.next_step_at_secs = now_secs.saturating_add(RETRY_PERIOD_SECS);
        self.releases_left = self.releases_left.saturating_sub(1);
        Ok(if self.server.mutated_server() {
            StepOutcome::mutated()
        } else {
            StepOutcome::no_op()
        })
    }
}

impl EsrModel for LeaseEsrModel {
    type Context = KubeHarness;
    type Step = LeaseStep;
    type StateKey = LeaseWorldKey;
    type Observable = LeaseObservable;

    fn state_key(&self) -> Result<Self::StateKey, Inconclusive> {
        let now = self.clock.now_unix_secs();
        let now_wall = Timestamp::from_second(i64::try_from(now).unwrap_or(i64::MAX))
            .unwrap_or(Timestamp::UNIX_EPOCH);
        let mut rv_domains = RvDomainTable::new();
        rv_domains.record_from_server(&self.server);
        let lease_rv = self
            .live_lease()
            .and_then(|o| o.pointer("/metadata/resourceVersion"))
            .and_then(Value::as_str);
        let lease_rv_rank = rv_domains.rank(&lease_gvr(), lease_rv)?;
        let holder = match self.live_lease() {
            None => HolderKind::Absent,
            Some(o) => {
                NodeId::from_holder(o.pointer("/spec/holderIdentity").and_then(Value::as_str))
            }
        };
        let live_rec = self.live_observed_record();
        let renew_is_now = live_rec
            .as_ref()
            .and_then(|r| r.renew_time)
            .is_some_and(|t| t == now_wall);

        Ok(LeaseWorldKey {
            lease_exists: self.live_lease().is_some(),
            lease_rv_rank,
            holder,
            renew_is_now,
            nodes: [
                self.project_node(&self.nodes[0], live_rec.as_ref()),
                self.project_node(&self.nodes[1], live_rec.as_ref()),
            ],
            pending_fault: self.pending_fault,
            faults_left: self.faults_left,
            releases_left: self.releases_left,
            crashes_left: self.crashes_left,
            restarts_left: self.restarts_left,
        })
    }

    fn observable(&self) -> Self::Observable {
        let alive_nodes: Vec<&NodeModel> = self.nodes.iter().filter(|n| n.alive).collect();
        let leaders: Vec<&NodeModel> = alive_nodes
            .iter()
            .copied()
            .filter(|n| n.elector.currently_leader)
            .collect();
        let holder = self
            .live_lease()
            .and_then(|o| o.pointer("/spec/holderIdentity"))
            .and_then(Value::as_str);
        let holder_matches_active_leader = match leaders.as_slice() {
            [only] => holder == Some(only.id.identity()),
            [] => alive_nodes.is_empty(),
            _ => false,
        };
        let leader_epoch_active = leaders.iter().all(|n| n.epoch_active);
        let all_alive_healthy = alive_nodes.iter().all(|n| n.elector.lease_healthy);
        LeaseObservable {
            any_alive: !alive_nodes.is_empty(),
            active_leaders: u8::try_from(leaders.len()).unwrap_or(u8::MAX),
            holder_matches_active_leader,
            leader_epoch_active,
            all_alive_healthy,
        }
    }

    fn enabled(&self) -> Vec<Self::Step> {
        let mut steps = Vec::new();
        let now = self.clock.now_unix_secs();

        for node in &self.nodes {
            if node.alive
                && (now >= node.next_step_at_secs
                    || (self.mutant == MutantMode::PrematureRenew
                        && node.elector.currently_leader
                        && now >= node.next_step_at_secs.saturating_sub(1)))
            {
                steps.push(LeaseStep::StepNode(node.id));
            }
        }

        if self.releases_left > 0 {
            for node in &self.nodes {
                if node.alive && node.elector.currently_leader {
                    steps.push(LeaseStep::ReleaseNode(node.id));
                }
            }
        }
        if self.crashes_left > 0 {
            for node in &self.nodes {
                if node.alive {
                    steps.push(LeaseStep::CrashNode(node.id));
                }
            }
        }
        if self.restarts_left > 0 {
            for node in &self.nodes {
                if !node.alive {
                    steps.push(LeaseStep::RestartNode(node.id));
                }
            }
        }
        if self.faults_left > 0 && self.pending_fault == PendingFault::None {
            if self.enable_write_faults {
                steps.push(LeaseStep::InjectWriteConflict409);
                steps.push(LeaseStep::InjectLostWrite500);
            } else {
                steps.push(LeaseStep::InjectTransientError);
            }
        }

        if !self.any_node_due() && self.nodes.iter().any(|n| n.alive) {
            steps.push(LeaseStep::AdvanceTime);
        }
        steps
    }

    fn edge_kind(step: &Self::Step) -> EdgeKind {
        match step {
            LeaseStep::StepNode(_) => EdgeKind::System,
            LeaseStep::AdvanceTime => EdgeKind::SystemTimer,
            LeaseStep::ReleaseNode(_)
            | LeaseStep::CrashNode(_)
            | LeaseStep::RestartNode(_)
            | LeaseStep::InjectTransientError
            | LeaseStep::InjectWriteConflict409
            | LeaseStep::InjectLostWrite500 => EdgeKind::User,
        }
    }

    fn apply(
        &mut self,
        ctx: &mut Self::Context,
        step: &Self::Step,
    ) -> Result<StepOutcome, Inconclusive> {
        match *step {
            LeaseStep::StepNode(id) => self.run_elector_step(ctx, id),
            LeaseStep::ReleaseNode(id) => self.run_release(ctx, id),
            LeaseStep::CrashNode(id) => {
                let node = self.node_mut(id);
                node.alive = false;
                node.epoch_active = false;
                node.elector = LeaseElectorState::default();
                self.crashes_left = self.crashes_left.saturating_sub(1);
                Ok(StepOutcome::no_op())
            }
            LeaseStep::RestartNode(id) => {
                let now = self.clock.now_unix_secs();
                *self.node_mut(id) = NodeModel::fresh(id, now);
                self.restarts_left = self.restarts_left.saturating_sub(1);
                Ok(StepOutcome::no_op())
            }
            LeaseStep::InjectTransientError => {
                self.server
                    .inject_fault(ApiFault::ServerError500, false, Some(1));
                self.pending_fault = PendingFault::Get500;
                self.faults_left = self.faults_left.saturating_sub(1);
                Ok(StepOutcome::no_op())
            }
            LeaseStep::InjectWriteConflict409 => {
                self.server
                    .inject_write_fault(ApiFault::Conflict409, true, Some(1));
                self.pending_fault = PendingFault::WriteConflict409;
                self.faults_left = self.faults_left.saturating_sub(1);
                Ok(StepOutcome::no_op())
            }
            LeaseStep::InjectLostWrite500 => {
                self.server
                    .inject_write_fault(ApiFault::ServerError500, false, Some(1));
                self.pending_fault = PendingFault::LostWrite500;
                self.faults_left = self.faults_left.saturating_sub(1);
                Ok(StepOutcome::no_op())
            }
            LeaseStep::AdvanceTime => {
                let tick = if self.mutant == MutantMode::PrematureRenew {
                    1
                } else {
                    TICK_SECS
                };
                self.clock.advance_secs(tick);
                Ok(StepOutcome::no_op())
            }
        }
    }

    fn prepare_clean_start(&self) -> Self {
        let now_secs = 1_700_000_000;
        let mut fresh = Self::new(self.mutant, 0, 0, 0, 0);
        for i in 0..2 {
            fresh.nodes[i].alive = self.nodes[i].alive;
            fresh.nodes[i].next_step_at_secs = now_secs;
        }
        fresh
    }

    fn check_safety_invariant(&self) -> Option<String> {
        let a = &self.nodes[0];
        let b = &self.nodes[1];
        if a.alive && b.alive && a.elector.currently_leader && b.elector.currently_leader {
            return Some("mutual exclusion violated: both nodes hold leadership".into());
        }
        for n in &self.nodes {
            if n.alive && n.elector.currently_leader {
                if !n.epoch_active {
                    return Some(format!("{} is leader with inactive epoch", n.id.identity()));
                }
                if n.elector.renew_deadline_at.is_none() {
                    return Some(format!(
                        "{} is leader without renew_deadline_at",
                        n.id.identity()
                    ));
                }
            }
            if (!n.alive || !n.elector.currently_leader) && n.epoch_active {
                return Some(format!(
                    "{} has active epoch while not leader",
                    n.id.identity()
                ));
            }
        }
        None
    }

    fn check_resting_invariant(&self) -> Option<String> {
        let obs = self.observable();
        if obs.any_alive && obs.active_leaders != 1 {
            return Some(format!(
                "expected exactly 1 active leader at rest, got {obs}"
            ));
        }
        if !obs.holder_matches_active_leader {
            return Some(format!("lease holder mismatch at rest: {obs}"));
        }
        None
    }
}

#[test]
fn lease_elector_two_node_esr_converges_with_mutual_exclusion() {
    let mut harness = KubeHarness::new_paused(LEASE_NS);
    let initial = LeaseEsrModel::new(MutantMode::Clean, 2, 1, 1, 1);
    let report = explore_model_with_context(
        initial,
        &mut harness,
        ExploreConfig {
            max_states: 25_000,
            check_bisimulation: true,
            ..ExploreConfig::default()
        },
    );
    report.assert_converges();
    assert!(report.states > 10);
    assert!(report.resting_components >= 1);
}

#[test]
fn lease_elector_write_conflicts_and_lost_responses_converge() {
    let mut harness = KubeHarness::new_paused(LEASE_NS);
    let initial = LeaseEsrModel::with_fault_mode(MutantMode::Clean, true, 2, 1, 0, 0);
    let report = explore_model_with_context(
        initial,
        &mut harness,
        ExploreConfig {
            max_states: 25_000,
            check_bisimulation: true,
            ..ExploreConfig::default()
        },
    );
    report.assert_converges();
    assert!(report.states > 10);
    assert!(report.resting_components >= 1);
}

#[test]
fn lease_elector_premature_renew_mutant_triggers_write_loop() {
    let mut harness = KubeHarness::new_paused(LEASE_NS);
    let initial = LeaseEsrModel::new(MutantMode::PrematureRenew, 0, 0, 0, 0);
    let report = explore_model_with_context(
        initial,
        &mut harness,
        ExploreConfig {
            max_states: 2_000,
            check_bisimulation: false,
            ..ExploreConfig::default()
        },
    );
    match report.outcome {
        EsrOutcome::Violations(vs) => assert!(
            vs.iter()
                .any(|v| matches!(v, EsrViolation::WriteLoop { .. })),
            "expected WriteLoop violation, got {vs:?}"
        ),
        other => panic!("expected WriteLoop violation, got {other:?}"),
    }
}

#[test]
fn lease_elector_unallowlisted_acquire_time_mutation_triggers_write_loop() {
    let mut harness = KubeHarness::new_paused(LEASE_NS);
    let initial = LeaseEsrModel::new(MutantMode::MutateAcquireTimeOnRenew, 0, 0, 0, 0);
    let report = explore_model_with_context(
        initial,
        &mut harness,
        ExploreConfig {
            max_states: 2_000,
            check_bisimulation: false,
            ..ExploreConfig::default()
        },
    );
    match report.outcome {
        EsrOutcome::Violations(vs) => assert!(
            vs.iter()
                .any(|v| matches!(v, EsrViolation::WriteLoop { .. })),
            "expected WriteLoop violation, got {vs:?}"
        ),
        other => panic!("expected WriteLoop violation, got {other:?}"),
    }
}

/// Random walks with far larger fault budgets than exhaustive search can afford.
#[cfg(not(coverage))]
mod walks {
    use super::*;
    use cupeler::walk_model_with_context;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn lease_elector_survives_long_runs_of_faults(
            write_faults in any::<bool>(),
            (faults, releases, crashes, restarts) in (0..20u8, 0..10u8, 0..10u8, 0..10u8),
            choices in prop::collection::vec(0..32usize, 0..150),
        ) {
            let elector = LeaseEsrModel::with_fault_mode(
                MutantMode::Clean, write_faults, faults, releases, crashes, restarts,
            );
            let mut harness = KubeHarness::new_paused(LEASE_NS);
            walk_model_with_context(elector, &mut harness, choices, ExploreConfig::default())?;
        }
    }
}
