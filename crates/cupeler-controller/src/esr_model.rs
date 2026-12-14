//! Bounded MIP-0003 Eventually Stable Reconciliation (ESR) state-space
//! explorer verifying `cupeler`'s own [`reconcile_cupel_with_mutation`] loop.

use std::collections::{BTreeMap, HashMap};
use std::hash::{DefaultHasher, Hash, Hasher};

use cupeler_core::canonical::canonicalize_value;
use cupeler_core::discovery::{ControllerTargetInfo, RbacRule};
use cupeler_core::sanitize::SanitizedSeed;
use cupeler_core::snapshot::{ClusterSnapshot, StoredObject};
use cupeler_sandbox::backend::{
    InMemorySandboxBackend, SandboxBackend, SandboxError, SandboxRequest, ShadowPollStatus,
};
use cupeler_types::{
    AssayMode, Cupel, CupelPhase, CupelSpec, GvrSelector, ObjectKey, StatusStripRule, TargetRef,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use serde_json::{Value, json};

use crate::esr_checker::{EdgeKind, EsrReport, TransitionGraph, verify_transition_graph};
use crate::port::{InMemoryCluster, TargetWorkloadState, WatchDelta};
use crate::reconciler::{
    BugMutation, CIRCUIT_BROKEN_ANNOTATION, EphemeralControllerMemory, FENCED_BY_ANNOTATION,
    ReconcileOutcome, reconcile_cupel_with_mutation,
};

const TEST_NS: &str = "minkgw-system";
const TEST_CUPEL: &str = "minkgw";
const TEST_TARGET: &str = "minkgw-controller";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum UserAction {
    CreateAudit,
    CreateRemediate,
    SwitchToRemediate,
    DeleteCupel,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Step {
    User(UserAction),
    ControllerRestart,
    WatchCupel,
    ReconcileCupel,
    SandboxAdvance,
    TimerRequeue,
}

impl Step {
    fn edge_kind(&self) -> EdgeKind {
        match self {
            Self::User(_) | Self::ControllerRestart => EdgeKind::User,
            Self::TimerRequeue => EdgeKind::SystemTimer,
            Self::WatchCupel | Self::ReconcileCupel | Self::SandboxAdvance => EdgeKind::System,
        }
    }
}

/// Deterministic shadow operator model invoked inside the scratch sandbox.
/// Computes the clean output for `seed.objects` (Gateway + TCPRoute -> Service + status).
fn simulate_shadow(seed: &SanitizedSeed) -> ClusterSnapshot {
    let gw_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "gateways");
    let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
    let svc_gvr = GvrSelector::core("v1", "services");

    let mut out = ClusterSnapshot {
        objects: seed.objects.clone(),
    };

    let gw_key = ObjectKey::namespaced(gw_gvr, "infra", "gw");
    let route_key = ObjectKey::namespaced(route_gvr, "apps", "r");

    if let Some(gw) = seed.objects.get(&gw_key) {
        let gw_uid = gw.uid().unwrap_or("gw-uid").to_string();
        let svc_key = ObjectKey::namespaced(svc_gvr, "infra", "gw-svc");
        out.insert(StoredObject::new(
            svc_key,
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "gw-svc",
                    "namespace": "infra",
                    "ownerReferences": [{
                        "apiVersion": "gateway.networking.k8s.io/v1",
                        "kind": "Gateway",
                        "name": "gw",
                        "uid": gw_uid,
                        "controller": true
                    }]
                },
                "spec": {"type": "ClusterIP", "ports": [{"port": 9000}]}
            }),
        ));

        if let Some(mut route) = out.get(&route_key).cloned() {
            let status_obj = route
                .raw
                .as_object_mut()
                .expect("object")
                .entry("status")
                .or_insert_with(|| json!({}));
            let parents = status_obj
                .as_object_mut()
                .expect("status object")
                .entry("parents")
                .or_insert_with(|| json!([]));
            if let Some(arr) = parents.as_array_mut() {
                arr.push(json!({
                    "controllerName": "minkgw.io/gw",
                    "parentRef": {"name": "gw", "namespace": "infra"},
                    "conditions": [{"type": "Accepted", "status": "True"}]
                }));
            }
            out.insert(route);
        }
    }

    out
}

/// Sandbox backend wrapper that plugs [`simulate_shadow`] into [`SandboxBackend::ensure_sandbox`].
#[derive(Clone, Debug, Default)]
struct ModelSandboxBackend {
    inner: InMemorySandboxBackend,
}

impl SandboxBackend for ModelSandboxBackend {
    fn ensure_sandbox(
        &mut self,
        req: SandboxRequest,
    ) -> Result<cupeler_sandbox::backend::ActiveSandboxInfo, SandboxError> {
        if let Some(existing) = self.inner.entries.get(&req.assay_id) {
            return Ok(existing.info.clone());
        }
        let shadow_out = simulate_shadow(&req.seed);
        let info = cupeler_sandbox::backend::ActiveSandboxInfo {
            assay_id: req.assay_id.clone(),
            sandbox_namespace: req.sandbox_namespace,
            cupel_ns: req.cupel_ns,
            cupel_name: req.cupel_name,
            started_generation: req.started_generation,
        };
        self.inner.entries.insert(
            req.assay_id,
            cupeler_sandbox::backend::InMemorySandboxEntry {
                info: info.clone(),
                target_status: ShadowPollStatus::Quiescent(shadow_out),
                settling: self.inner.start_settling,
            },
        );
        Ok(info)
    }

    fn poll_sandbox(&self, assay_id: &str) -> Result<ShadowPollStatus, SandboxError> {
        self.inner.poll_sandbox(assay_id)
    }

    fn teardown_sandbox(&mut self, assay_id: &str) -> Result<(), SandboxError> {
        self.inner.teardown_sandbox(assay_id)
    }

    fn active_sandboxes(
        &self,
        cupel_ns: &str,
        cupel_name: &str,
    ) -> Vec<cupeler_sandbox::backend::ActiveSandboxInfo> {
        self.inner.active_sandboxes(cupel_ns, cupel_name)
    }
}

#[derive(Clone, Debug, Default)]
struct ControllerState {
    cache: Option<Cupel>,
    queued: bool,
    timer_pending: bool,
    ephemeral: EphemeralControllerMemory,
}

#[derive(Clone)]
struct Sim {
    cluster: InMemoryCluster,
    sandboxes: ModelSandboxBackend,
    controller: ControllerState,
    allowed_actions: Vec<UserAction>,
    user_budget: u8,
    restart_budget: u8,
    mutation: BugMutation,
}

struct TwinHasher(DefaultHasher, DefaultHasher);

impl Default for TwinHasher {
    fn default() -> Self {
        let mut second = DefaultHasher::new();
        second.write_u8(0x5a);
        Self(DefaultHasher::new(), second)
    }
}

impl Hasher for TwinHasher {
    fn write(&mut self, bytes: &[u8]) {
        self.0.write(bytes);
        self.1.write(bytes);
    }

    fn finish(&self) -> u64 {
        self.0.finish()
    }
}

impl TwinHasher {
    fn finish_u128(&self) -> u128 {
        ((u128::from(self.0.finish())) << 64) | u128::from(self.1.finish())
    }
}

fn hash_canonical_json(v: &Value, h: &mut impl Hasher) {
    canonicalize_value(v, false).to_string().hash(h);
}

fn canonical_cupel_json(c: &Cupel) -> Value {
    canonicalize_value(&serde_json::to_value(c).expect("serialize cupel"), false)
}

impl Sim {
    fn digest(&self) -> u128 {
        let mut h = TwinHasher::default();

        for (k, cupel) in &self.cluster.cupels {
            k.hash(&mut h);
            hash_canonical_json(&serde_json::to_value(cupel).expect("cupel"), &mut h);
        }
        0xa1u8.hash(&mut h);

        for (k, w) in &self.cluster.workloads {
            k.hash(&mut h);
            w.replicas.hash(&mut h);
            w.write_war_active.hash(&mut h);
            w.annotations.hash(&mut h);
            // Only preserve whether a restart was requested, not transient assay id strings
            w.template_annotations
                .contains_key("cupeler.org/restarted-generation")
                .hash(&mut h);
        }
        0xa2u8.hash(&mut h);

        for (k, obj) in &self.cluster.objects.objects {
            k.hash(&mut h);
            hash_canonical_json(&obj.raw, &mut h);
        }
        0xa3u8.hash(&mut h);

        for delta in &self.cluster.watch_queue {
            match delta {
                WatchDelta::Upsert(c) => {
                    1u8.hash(&mut h);
                    hash_canonical_json(&serde_json::to_value(c).expect("delta"), &mut h);
                }
                WatchDelta::Deleted { namespace, name } => {
                    2u8.hash(&mut h);
                    namespace.hash(&mut h);
                    name.hash(&mut h);
                }
            }
        }
        0xa4u8.hash(&mut h);

        for (id, entry) in &self.sandboxes.inner.entries {
            id.hash(&mut h);
            entry.info.hash(&mut h);
            entry.settling.hash(&mut h);
            match &entry.target_status {
                ShadowPollStatus::Settling { elapsed_secs } => {
                    1u8.hash(&mut h);
                    elapsed_secs.hash(&mut h);
                }
                ShadowPollStatus::TimedOut { elapsed_secs } => {
                    2u8.hash(&mut h);
                    elapsed_secs.hash(&mut h);
                }
                ShadowPollStatus::Quiescent(snap) => {
                    3u8.hash(&mut h);
                    for (k, obj) in &snap.objects {
                        k.hash(&mut h);
                        hash_canonical_json(&obj.raw, &mut h);
                    }
                }
            }
        }
        0xa5u8.hash(&mut h);

        if let Some(c) = &self.controller.cache {
            1u8.hash(&mut h);
            hash_canonical_json(&serde_json::to_value(c).expect("cache"), &mut h);
        } else {
            0u8.hash(&mut h);
        }
        self.controller.queued.hash(&mut h);
        self.controller.timer_pending.hash(&mut h);
        self.controller.ephemeral.fenced_targets.hash(&mut h);
        self.user_budget.hash(&mut h);
        self.restart_budget.hash(&mut h);

        h.finish_u128()
    }

    fn observable(&self) -> String {
        let mut out = String::new();

        for ((ns, name), cupel) in &self.cluster.cupels {
            out.push_str(&format!(
                "cupel {ns}/{name}: {}\n",
                canonical_cupel_json(cupel)
            ));
        }

        for id in self.sandboxes.inner.entries.keys() {
            out.push_str(&format!("sandbox: {id}\n"));
        }

        for ((ns, name), w) in &self.cluster.workloads {
            out.push_str(&format!(
                "workload {ns}/{name}: replicas={} anns={:?}\n",
                w.replicas, w.annotations
            ));
            let cupel_converged = self
                .cluster
                .cupels
                .get(&(TEST_NS.into(), TEST_CUPEL.into()))
                .and_then(|c| c.status.as_ref())
                .is_some_and(|s| s.phase == CupelPhase::Converged);
            let cupel_absent = self.cluster.cupels.is_empty();
            let circuit_broken = w
                .annotations
                .get(CIRCUIT_BROKEN_ANNOTATION)
                .is_some_and(|v| v == "true");
            if (cupel_absent || cupel_converged)
                && !circuit_broken
                && (w.replicas == 0
                    || w.annotations.contains_key(FENCED_BY_ANNOTATION)
                    || w.annotations.contains_key("cupeler.org/paused"))
            {
                out.push_str("DECLARATIVE_VIOLATION: target left fenced/paused at rest\n");
            }
        }

        for (k, obj) in &self.cluster.objects.objects {
            out.push_str(&format!(
                "object {k}: {}\n",
                canonicalize_value(&obj.raw, false)
            ));
        }

        out
    }

    fn enabled(&self) -> Vec<Step> {
        let mut steps = Vec::new();

        if self.user_budget > 0 {
            let live = self
                .cluster
                .cupels
                .get(&(TEST_NS.into(), TEST_CUPEL.into()));
            for &action in &self.allowed_actions {
                let valid = match action {
                    UserAction::CreateAudit | UserAction::CreateRemediate => live.is_none(),
                    UserAction::SwitchToRemediate => live.is_some_and(|c| {
                        c.metadata.deletion_timestamp.is_none() && c.spec.mode == AssayMode::Audit
                    }),
                    UserAction::DeleteCupel => {
                        live.is_some_and(|c| c.metadata.deletion_timestamp.is_none())
                    }
                };
                if valid {
                    steps.push(Step::User(action));
                }
            }
        }

        if self.restart_budget > 0
            && (self.controller.cache.is_some()
                || self.controller.queued
                || self.controller.timer_pending)
        {
            steps.push(Step::ControllerRestart);
        }

        if !self.cluster.watch_queue.is_empty() {
            steps.push(Step::WatchCupel);
        }
        if self.controller.queued {
            steps.push(Step::ReconcileCupel);
        }
        if self.sandboxes.inner.entries.values().any(|e| e.settling) {
            steps.push(Step::SandboxAdvance);
        }

        // Timed requeues come due only when no non-timer system step is ready.
        let non_timer_ready = !self.cluster.watch_queue.is_empty()
            || self.controller.queued
            || self.sandboxes.inner.entries.values().any(|e| e.settling);
        if !non_timer_ready && self.controller.timer_pending {
            steps.push(Step::TimerRequeue);
        }

        steps
    }

    fn apply(&mut self, step: &Step) {
        match step {
            Step::User(action) => {
                self.user_budget -= 1;
                match action {
                    UserAction::CreateAudit => {
                        self.cluster.upsert_cupel(make_cupel(AssayMode::Audit));
                    }
                    UserAction::CreateRemediate => {
                        self.cluster.upsert_cupel(make_cupel(AssayMode::Remediate));
                    }
                    UserAction::SwitchToRemediate => {
                        self.cluster.upsert_cupel(make_cupel(AssayMode::Remediate));
                    }
                    UserAction::DeleteCupel => {
                        self.cluster.request_delete_cupel(TEST_NS, TEST_CUPEL);
                    }
                }
            }
            Step::ControllerRestart => {
                self.restart_budget -= 1;
                self.controller = ControllerState::default();
                self.cluster.enqueue_initial_list();
            }
            Step::WatchCupel => {
                if let Some(delta) = self.cluster.watch_queue.pop_front() {
                    match delta {
                        WatchDelta::Upsert(cupel) => {
                            self.controller.cache = Some(*cupel);
                            self.controller.queued = true;
                        }
                        WatchDelta::Deleted { .. } => {
                            self.controller.cache = None;
                            self.controller.queued = false;
                            self.controller.timer_pending = false;
                        }
                    }
                }
            }
            Step::ReconcileCupel => {
                self.controller.queued = false;
                self.controller.timer_pending = false;
                let outcome = reconcile_cupel_with_mutation(
                    TEST_NS,
                    TEST_CUPEL,
                    &mut self.cluster,
                    &mut self.sandboxes,
                    &mut self.controller.ephemeral,
                    self.mutation,
                )
                .expect("reconcile");
                match outcome {
                    ReconcileOutcome::AwaitChange => {}
                    ReconcileOutcome::RequeueImmediate => {
                        self.controller.queued = true;
                    }
                    ReconcileOutcome::RequeueAfterSecs(_) => {
                        self.controller.timer_pending = true;
                    }
                }
            }
            Step::SandboxAdvance => {
                self.sandboxes.inner.advance_all();
                self.controller.queued = true;
            }
            Step::TimerRequeue => {
                self.controller.timer_pending = false;
                self.controller.queued = true;
            }
        }
    }

    fn clean_start_oracle(&self) -> String {
        let mut fresh = self.clone();
        fresh.user_budget = 0;
        fresh.restart_budget = 0;
        fresh.mutation = BugMutation::None;
        fresh.sandboxes.inner.entries.clear();
        fresh.sandboxes.inner.start_settling = false;
        fresh.controller = ControllerState::default();

        for cupel in fresh.cluster.cupels.values_mut() {
            cupel.status = None;
        }
        for w in fresh.cluster.workloads.values_mut() {
            w.annotations.remove(CIRCUIT_BROKEN_ANNOTATION);
            w.annotations.remove(FENCED_BY_ANNOTATION);
            w.annotations.remove("cupeler.org/paused");
            if w.replicas == 0 {
                w.replicas = 1;
            }
        }
        fresh.cluster.enqueue_initial_list();

        for _ in 0..100 {
            let before = fresh.observable();
            let mut timers_left = 2usize;
            while let Some(step) = fresh
                .enabled()
                .into_iter()
                .find(|s| s.edge_kind().is_system())
            {
                if matches!(step, Step::TimerRequeue) {
                    if timers_left == 0 {
                        break;
                    }
                    timers_left -= 1;
                }
                fresh.apply(&step);
            }
            let only_timers = fresh
                .enabled()
                .iter()
                .all(|s| matches!(s, Step::TimerRequeue));
            if only_timers && fresh.observable() == before {
                return fresh.observable();
            }
        }
        panic!(
            "fresh cupeler oracle did not come to rest:\n{}",
            fresh.observable()
        );
    }
}

fn make_cupel(mode: AssayMode) -> Cupel {
    Cupel {
        metadata: ObjectMeta {
            name: Some(TEST_CUPEL.into()),
            namespace: Some(TEST_NS.into()),
            ..Default::default()
        },
        spec: CupelSpec {
            target_ref: TargetRef {
                api_version: "apps/v1".into(),
                kind: "Deployment".into(),
                name: TEST_TARGET.into(),
                namespace: None,
            },
            mode,
            schedule_interval_seconds: 300,
            prod_quiet_period_seconds: 30,
            oracle_quiet_period_seconds: 15,
            max_settle_timeout_seconds: 180,
            discovery: Default::default(),
            status_strip: vec![StatusStripRule::shared_slice_by_field(
                GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes"),
                vec!["status".into(), "parents".into()],
                "controllerName",
                "minkgw.io/gw",
            )],
            replay_external_status: Default::default(),
            pod_overrides: Default::default(),
            sandbox: Default::default(),
            remediation: Default::default(),
        },
        status: None,
    }
}

fn base_cluster(write_war_active: bool) -> InMemoryCluster {
    let mut cluster = InMemoryCluster::default();
    let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
    let route_key = ObjectKey::namespaced(route_gvr, "apps", "r");

    cluster.workloads.insert(
        (TEST_NS.into(), TEST_TARGET.into()),
        TargetWorkloadState {
            info: ControllerTargetInfo {
                deployment_name: TEST_TARGET.into(),
                namespace: TEST_NS.into(),
                service_account: "minkgw-sa".into(),
                container_name: "controller".into(),
                image: "ghcr.io/minkgw/controller:v0.7.0".into(),
                args: vec!["--leader-elect=true".into()],
                rbac_rules: vec![
                    RbacRule {
                        api_groups: vec!["gateway.networking.k8s.io".into()],
                        resources: vec!["gateways".into(), "tcproutes".into()],
                        verbs: vec!["get".into(), "list".into(), "watch".into()],
                    },
                    RbacRule {
                        api_groups: vec!["gateway.networking.k8s.io".into()],
                        resources: vec!["tcproutes/status".into()],
                        verbs: vec!["patch".into()],
                    },
                    RbacRule {
                        api_groups: vec!["".into()],
                        resources: vec!["services".into()],
                        verbs: vec![
                            "get".into(),
                            "list".into(),
                            "watch".into(),
                            "create".into(),
                            "delete".into(),
                        ],
                    },
                ],
            },
            replicas: 1,
            annotations: BTreeMap::new(),
            template_annotations: BTreeMap::new(),
            write_war_active,
            contested_key: write_war_active.then_some(route_key),
        },
    );
    cluster
}

fn explore(initial: Sim, max_states: usize) -> EsrReport {
    let mut ids: HashMap<u128, usize> = HashMap::new();
    let mut states = vec![initial.clone()];
    let mut graph = TransitionGraph::new(1);
    ids.insert(initial.digest(), 0);

    let mut stack = vec![(0usize, initial)];
    while let Some((id, sim)) = stack.pop() {
        for step in sim.enabled() {
            let mut next = sim.clone();
            next.apply(&step);
            let digest = next.digest();
            let next_id = match ids.get(&digest) {
                Some(&known) => known,
                None => {
                    let new_id = graph.add_node();
                    assert!(
                        new_id < max_states,
                        "INCONCLUSIVE: state space exceeded cap {max_states}"
                    );
                    ids.insert(digest, new_id);
                    states.push(next.clone());
                    stack.push((new_id, next));
                    new_id
                }
            };
            let kind = step.edge_kind();
            graph.add_edge(id, next_id, step, kind);
        }
    }

    verify_transition_graph(
        &mut graph,
        |id| states[id].observable(),
        |id| states[id].clean_start_oracle(),
    )
}

#[test]
fn esr_clean_target_converges() {
    let gw_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "gateways");
    let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
    let svc_gvr = GvrSelector::core("v1", "services");

    let mut cluster = base_cluster(false);
    cluster.objects.insert(StoredObject::new(
        ObjectKey::namespaced(gw_gvr, "infra", "gw"),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "gw", "namespace": "infra", "uid": "gw-uid-1", "generation": 1},
            "spec": {"gatewayClassName": "minkgw"}
        }),
    ));
    cluster.objects.insert(StoredObject::new(
        ObjectKey::namespaced(route_gvr, "apps", "r"),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1},
            "spec": {"parentRefs": [{"name": "gw", "namespace": "infra"}]},
            "status": {"parents": [{
                "controllerName": "minkgw.io/gw",
                "parentRef": {"name": "gw", "namespace": "infra"},
                "conditions": [{"type": "Accepted", "status": "True"}]
            }]}
        }),
    ));
    cluster.objects.insert(StoredObject::new(
        ObjectKey::namespaced(svc_gvr, "infra", "gw-svc"),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "gw-svc",
                "namespace": "infra",
                "uid": "svc-uid-1",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "Gateway",
                    "name": "gw",
                    "uid": "gw-uid-1",
                    "controller": true
                }]
            },
            "spec": {"type": "ClusterIP", "ports": [{"port": 9000}]}
        }),
    ));

    let report = explore(
        Sim {
            cluster,
            sandboxes: ModelSandboxBackend {
                inner: InMemorySandboxBackend {
                    start_settling: true,
                    ..Default::default()
                },
            },
            controller: ControllerState::default(),
            allowed_actions: vec![UserAction::CreateAudit, UserAction::DeleteCupel],
            user_budget: 2,
            restart_budget: 1,
            mutation: BugMutation::None,
        },
        10_000,
    );
    assert!(
        report.violations.is_empty(),
        "ESR violations: {:#?}",
        report.violations
    );
    assert!(report.resting_components >= 1);
}

#[test]
fn esr_diverged_target_fence_scrub_restart_converges() {
    let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
    let svc_gvr = GvrSelector::core("v1", "services");

    // Diverged world: Gateway was deleted, yet prod kept leftover TCPRoute
    // status and an orphaned Service owned by the deleted Gateway.
    let mut cluster = base_cluster(false);
    cluster.objects.insert(StoredObject::new(
        ObjectKey::namespaced(route_gvr, "apps", "r"),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1},
            "spec": {"parentRefs": [{"name": "gw", "namespace": "infra"}]},
            "status": {"parents": [{
                "controllerName": "minkgw.io/gw",
                "parentRef": {"name": "gw", "namespace": "infra"},
                "conditions": [{"type": "Accepted", "status": "True"}]
            }]}
        }),
    ));
    cluster.objects.insert(StoredObject::new(
        ObjectKey::namespaced(svc_gvr, "infra", "leaked"),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "leaked",
                "namespace": "infra",
                "uid": "svc-leaked-1",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "Gateway",
                    "name": "gw",
                    "uid": "deleted-gw-uid",
                    "controller": true
                }]
            },
            "spec": {"type": "ClusterIP"}
        }),
    ));

    let report = explore(
        Sim {
            cluster,
            sandboxes: ModelSandboxBackend {
                inner: InMemorySandboxBackend {
                    start_settling: false,
                    ..Default::default()
                },
            },
            controller: ControllerState::default(),
            allowed_actions: vec![
                UserAction::CreateAudit,
                UserAction::SwitchToRemediate,
                UserAction::CreateRemediate,
            ],
            user_budget: 2,
            restart_budget: 1,
            mutation: BugMutation::None,
        },
        15_000,
    );
    assert!(
        report.violations.is_empty(),
        "ESR violations: {:#?}",
        report.violations
    );
}

#[test]
fn esr_oscillating_target_circuit_breaks() {
    let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
    let mut cluster = base_cluster(true);
    cluster.objects.insert(StoredObject::new(
        ObjectKey::namespaced(route_gvr, "apps", "r"),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1}
        }),
    ));

    let report = explore(
        Sim {
            cluster,
            sandboxes: ModelSandboxBackend::default(),
            controller: ControllerState::default(),
            allowed_actions: vec![UserAction::CreateRemediate],
            user_budget: 1,
            restart_budget: 1,
            mutation: BugMutation::None,
        },
        5_000,
    );
    assert!(
        report.violations.is_empty(),
        "ESR violations: {:#?}",
        report.violations
    );
}

#[test]
fn esr_delete_cupel_mid_assay_leaves_zero_sandboxes() {
    let cluster = base_cluster(false);
    let report = explore(
        Sim {
            cluster,
            sandboxes: ModelSandboxBackend {
                inner: InMemorySandboxBackend {
                    start_settling: true,
                    ..Default::default()
                },
            },
            controller: ControllerState::default(),
            allowed_actions: vec![UserAction::CreateAudit, UserAction::DeleteCupel],
            user_budget: 2,
            restart_budget: 1,
            mutation: BugMutation::None,
        },
        10_000,
    );
    assert!(
        report.violations.is_empty(),
        "ESR violations: {:#?}",
        report.violations
    );
}

#[test]
fn esr_mutation_leaked_sandbox_detected() {
    let cluster = base_cluster(false);
    let report = explore(
        Sim {
            cluster,
            sandboxes: ModelSandboxBackend {
                inner: InMemorySandboxBackend {
                    start_settling: true,
                    ..Default::default()
                },
            },
            controller: ControllerState::default(),
            allowed_actions: vec![UserAction::CreateAudit, UserAction::DeleteCupel],
            user_budget: 2,
            restart_budget: 0,
            mutation: BugMutation::SkipSandboxCleanupOnDelete,
        },
        10_000,
    );
    assert!(
        !report.violations.is_empty(),
        "expected SkipSandboxCleanupOnDelete mutation to trigger ESR violation"
    );
}

#[test]
fn esr_mutation_ephemeral_memory_detected() {
    let svc_gvr = GvrSelector::core("v1", "services");
    let mut cluster = base_cluster(false);
    cluster.objects.insert(StoredObject::new(
        ObjectKey::namespaced(svc_gvr, "infra", "leaked"),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "leaked",
                "namespace": "infra",
                "uid": "svc-leaked-1",
                "managedFields": [{"manager": "minkgw-controller"}]
            },
            "spec": {"type": "ClusterIP"}
        }),
    ));

    let report = explore(
        Sim {
            cluster,
            sandboxes: ModelSandboxBackend::default(),
            controller: ControllerState::default(),
            allowed_actions: vec![UserAction::CreateRemediate],
            user_budget: 1,
            restart_budget: 1,
            mutation: BugMutation::EphemeralOnlyFenceMemory,
        },
        10_000,
    );
    assert!(
        !report.violations.is_empty(),
        "expected EphemeralOnlyFenceMemory mutation to trigger ESR violation on restart"
    );
}
