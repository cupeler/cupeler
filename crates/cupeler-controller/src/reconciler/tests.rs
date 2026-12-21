use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use super::*;
use crate::port::{
    CIRCUIT_BROKEN_BY_ANNOTATION, CIRCUIT_BROKEN_GEN_ANNOTATION, DEFAULT_PAUSE_ANNOTATION,
    InMemoryCluster, ObjectPreconditions, PRE_FENCE_REPLICAS_ANNOTATION, RESTARTED_GEN_ANNOTATION,
    TargetExpectedRevision, TargetWorkloadState, TargetWorkloadStatus,
};
use cupeler_core::discovery::{ControllerTargetInfo, DiscoveredFootprint, RbacRule};
use cupeler_core::snapshot::{ClusterSnapshot, StoredObject};
use cupeler_sandbox::backend::{InMemorySandboxBackend, SandboxRequest};
use cupeler_types::{
    ChildSelector, Cupel, CupelSpec, DiffPolicy, GvrSelector, ObjectKey, PodOverrides,
    SandboxImages, StatusStripRule, TargetRef,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use serde_json::json;

fn sample_cupel(mode: AssayMode) -> Cupel {
    Cupel {
        metadata: ObjectMeta {
            name: Some("cpl".into()),
            namespace: Some("minkgw-system".into()),
            ..Default::default()
        },
        spec: CupelSpec {
            target_ref: TargetRef {
                api_version: "apps/v1".into(),
                kind: "Deployment".into(),
                name: "minkgw-controller".into(),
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
            diff: DiffPolicy::default(),
            remediation: Default::default(),
        },
        status: None,
    }
}

fn setup_cluster(mode: AssayMode) -> InMemoryCluster {
    let mut cluster = InMemoryCluster::default();
    cluster.upsert_cupel(sample_cupel(mode));
    cluster.workloads.insert(
        ("minkgw-system".into(), "minkgw-controller".into()),
        TargetWorkloadState {
            info: ControllerTargetInfo {
                deployment_name: "minkgw-controller".into(),
                namespace: "minkgw-system".into(),
                service_account: "minkgw-sa".into(),
                container_name: "controller".into(),
                image: "ghcr.io/minkgw/controller:v0.7.0".into(),
                args: vec!["--leader-elect=true".into()],
                rbac_rules: vec![
                    RbacRule {
                        api_groups: vec!["gateway.networking.k8s.io".into()],
                        resources: vec!["tcproutes".into()],
                        verbs: vec!["get".into(), "list".into(), "watch".into()],
                        ..RbacRule::default()
                    },
                    RbacRule {
                        api_groups: vec!["gateway.networking.k8s.io".into()],
                        resources: vec!["tcproutes/status".into()],
                        verbs: vec!["patch".into()],
                        ..RbacRule::default()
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
                        ..RbacRule::default()
                    },
                ],
                served_versions: BTreeMap::from([
                    (
                        ("gateway.networking.k8s.io".into(), "tcproutes".into()),
                        "v1".into(),
                    ),
                    (
                        ("gateway.networking.k8s.io".into(), "gateways".into()),
                        "v1".into(),
                    ),
                ]),
                ..ControllerTargetInfo::default()
            },
            uid: "deploy-uid-1".into(),
            generation: 1,
            replicas: 1,
            fence_drain_pending: false,
            terminating_replicas: None,
            annotations: BTreeMap::new(),
            template_annotations: BTreeMap::new(),
            write_war_active: false,
            contested_key: None,
            rollout_pending: false,
            surge_replicas: 0,
            unavailable_replicas: 0,
        },
    );
    cluster
}

#[test]
fn clean_audit_converges_and_cleans_up_on_delete() {
    let mut cluster = setup_cluster(AssayMode::Audit);
    let mut sandboxes = InMemorySandboxBackend {
        start_settling: true,
        ..Default::default()
    };

    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin"),
        ReconcileOutcome::RequeueImmediate
    );
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("boot"),
        ReconcileOutcome::RequeueAfterSecs(7)
    );
    assert_eq!(
        sandboxes
            .active_sandboxes("minkgw-system", "cpl")
            .expect("active")
            .len(),
        1
    );

    sandboxes.advance_all();
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("diff"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    assert!(
        sandboxes
            .active_sandboxes("minkgw-system", "cpl")
            .expect("active")
            .is_empty()
    );
    let cpl = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("some");
    let st = cpl.status.expect("st");
    assert_eq!(st.phase, CupelPhase::Converged);
    assert_eq!(st.assay_run_counter, 1);

    cluster.request_delete_cupel("minkgw-system", "cpl");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("del"),
        ReconcileOutcome::AwaitChange
    );
    assert!(
        cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .is_none()
    );
}

#[test]
fn shadow_timeout_records_timeout_verdict() {
    let mut cluster = setup_cluster(AssayMode::Audit);
    let mut sandboxes = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::TimedOut { elapsed_secs: 180 }),
        ..Default::default()
    };
    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("timeout");
    let st = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("some")
        .status
        .expect("st");
    assert_eq!(st.phase, CupelPhase::Diverged);
    assert_eq!(
        st.last_assay.expect("last").verdict,
        AssayVerdict::ShadowTimedOut
    );
    assert!(
        sandboxes
            .active_sandboxes("minkgw-system", "cpl")
            .expect("active")
            .is_empty()
    );
}

#[test]
fn bounce_remediation_runs_on_missed_creation_and_waits_for_quiet_period() {
    let mut cluster = setup_cluster(AssayMode::Remediate);
    let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "infra", "gw-svc");
    let mut shadow = ClusterSnapshot::default();
    shadow.insert(StoredObject::new(
        svc_key,
        json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "gw-svc", "namespace": "infra"}, "spec": {"type": "ClusterIP"}}),
    ));
    let mut sandboxes = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(shadow)),
        ..Default::default()
    };
    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
    let out = reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("rem");
    assert_eq!(out, ReconcileOutcome::RequeueAfterSecs(30));
    let w = &cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert!(
        w.template_annotations
            .contains_key(RESTARTED_GEN_ANNOTATION)
    );
}

#[test]
fn waiting_prod_quiescent_and_oscillation_audit_and_circuit_break() {
    use cupeler_core::quiescence::{ObjectVersionSample, ObservationFrame};

    let mut cluster = setup_cluster(AssayMode::Audit);
    let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "apps", "svc");
    cluster.custom_frames = Some(vec![
        ObservationFrame {
            timestamp_secs: 0,
            versions: BTreeMap::from([(
                svc_key.clone(),
                ObjectVersionSample {
                    generation: Some(1),
                    resource_version: "1".into(),
                    last_manager: None,
                    field_owners: BTreeMap::new(),
                },
            )]),
        },
        ObservationFrame {
            timestamp_secs: 5,
            versions: BTreeMap::from([(
                svc_key.clone(),
                ObjectVersionSample {
                    generation: Some(1),
                    resource_version: "2".into(),
                    last_manager: None,
                    field_owners: BTreeMap::new(),
                },
            )]),
        },
    ]);

    let mut sandboxes = InMemorySandboxBackend::default();
    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
    let wait_out =
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("wait");
    assert_eq!(wait_out, ReconcileOutcome::RequeueAfterSecs(15));
    assert_eq!(
        cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("some")
            .status
            .expect("st")
            .phase,
        CupelPhase::WaitingProdQuiescent
    );

    // Two-controller write war in Audit mode -> Oscillating
    cluster.custom_frames = None;
    let w = cluster
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("workload");
    w.write_war_active = true;
    w.contested_key = Some(svc_key);

    let osc_out =
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("osc");
    assert_eq!(osc_out, ReconcileOutcome::RequeueAfterSecs(300));
    assert_eq!(
        cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("some")
            .status
            .expect("st")
            .phase,
        CupelPhase::Oscillating
    );
    // Terminal Audit Oscillating is idempotent on repeat reconcile.
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("idem"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );

    // Switch Cupel mode to Remediate -> CircuitBreak -> durable latch on repeat.
    cluster.upsert_cupel(sample_cupel(AssayMode::Remediate));
    let cb_out = reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("cb");
    assert_eq!(cb_out, ReconcileOutcome::AwaitChange);
    let w = &cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert_eq!(w.replicas, 0);
    assert_eq!(
        w.annotations
            .get(CIRCUIT_BROKEN_ANNOTATION)
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        w.annotations
            .get(CIRCUIT_BROKEN_BY_ANNOTATION)
            .map(String::as_str),
        Some("minkgw-system/cpl")
    );
    assert_eq!(
        w.annotations
            .get(CIRCUIT_BROKEN_GEN_ANNOTATION)
            .map(String::as_str),
        Some("2")
    );

    // Durable circuit-breaker latch holds at same generation even if Cupel status is cleared.
    let mut cpl = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("some");
    cpl.status = None;
    cluster
        .cupels
        .insert(("minkgw-system".into(), "cpl".into()), cpl);
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("latch"),
        ReconcileOutcome::AwaitChange
    );
    assert_eq!(
        cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("some")
            .status
            .expect("st")
            .phase,
        CupelPhase::CircuitBroken
    );
}

#[test]
fn fence_scrub_restart_and_mid_fence_delete_and_port_conflicts() {
    let mut cluster = setup_cluster(AssayMode::Audit);
    let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
    let svc_gvr = GvrSelector::core("v1", "services");
    let route_key = ObjectKey::namespaced(route_gvr, "apps", "r");
    let orphan_key = ObjectKey::namespaced(svc_gvr, "infra", "leaked");

    cluster.objects.insert(StoredObject::new(
        route_key.clone(),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1, "resourceVersion": "5"},
            "status": {"parents": [{"controllerName": "minkgw.io/gw"}]}
        }),
    ));
    cluster.objects.insert(StoredObject::new(
        orphan_key.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "leaked",
                "namespace": "infra",
                "uid": "svc-leaked-1",
                "resourceVersion": "7",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "TCPRoute",
                    "name": "deleted-route",
                    "uid": "gone-uid",
                    "controller": true
                }]
            },
            "spec": {"type": "ClusterIP"}
        }),
    ));

    let mut clean_shadow = ClusterSnapshot::default();
    clean_shadow.insert(StoredObject::new(
        route_key.clone(),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1}
        }),
    ));

    let mut sandboxes = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(clean_shadow)),
        ..Default::default()
    };

    // Audit mode flags Diverged without touching prod.
    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("audit"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    assert_eq!(
        cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("some")
            .status
            .expect("st")
            .phase,
        CupelPhase::Diverged
    );

    // Switch to Remediate -> fences target cleanly before scrubbing.
    cluster.upsert_cupel(sample_cupel(AssayMode::Remediate));
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fence"),
        ReconcileOutcome::RequeueImmediate
    );
    assert_eq!(
        cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
        0
    );
    assert!(cluster.objects.get(&orphan_key).is_some());

    // Next reconcile drains, executes persisted scrub plan, unfences, and enters quiet period.
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("scrub"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    assert!(cluster.objects.get(&orphan_key).is_none());
    assert!(
        cluster
            .objects
            .get(&route_key)
            .expect("route")
            .raw
            .get("status")
            .is_none()
    );
    assert_eq!(
        cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
        1
    );

    // First poll after unfence observes complete rollout -> starts full 30s quiet window;
    // after quiet period elapses, verification assay converges!
    cluster.now_secs += 30;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("quiet"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    cluster.now_secs += 30;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("verify"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    assert_eq!(
        cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("some")
            .status
            .expect("st")
            .phase,
        CupelPhase::Converged
    );

    // Mid-fence deletion unfences cleanly and removes Cupel; stale sandbox on missing Cupel cleans up.
    let target_ref = sample_cupel(AssayMode::Remediate).spec.target_ref;
    let rev = |c: &InMemoryCluster| {
        TargetExpectedRevision::from_status(
            &c.target_workload_status("minkgw-system", &target_ref)
                .expect("st"),
        )
    };
    let r = rev(&cluster);
    cluster
        .apply_target_fence(
            "minkgw-system",
            &target_ref,
            &r,
            DEFAULT_PAUSE_ANNOTATION,
            Some("minkgw-system/cpl"),
            None,
        )
        .expect("fence");
    // Conflicting fence owner returns Conflict without overwriting fenced-by.
    let r = rev(&cluster);
    assert!(matches!(
        cluster.apply_target_fence(
            "minkgw-system",
            &target_ref,
            &r,
            DEFAULT_PAUSE_ANNOTATION,
            Some("other/cpl"),
            None,
        ),
        Err(PortError::Conflict(_))
    ));
    assert_eq!(
        cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())]
            .annotations
            .get(FENCED_BY_ANNOTATION)
            .map(String::as_str),
        Some("minkgw-system/cpl")
    );
    // Mismatched unfence owner is a safe no-op.
    cluster
        .unfence_and_restart_target(
            "minkgw-system",
            &target_ref,
            DEFAULT_PAUSE_ANNOTATION,
            Some("other/cpl"),
            "tok",
        )
        .expect("noop");
    assert_eq!(
        cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
        0
    );
    // Circuit-breaking while already fenced fails closed with Conflict.
    let r = rev(&cluster);
    assert!(matches!(
        cluster.circuit_break_target(
            "minkgw-system",
            &target_ref,
            &r,
            DEFAULT_PAUSE_ANNOTATION,
            "minkgw-system/cpl",
            1,
            false,
        ),
        Err(PortError::Conflict(_))
    ));
    cluster
        .unfence_and_restart_target(
            "minkgw-system",
            &target_ref,
            DEFAULT_PAUSE_ANNOTATION,
            Some("minkgw-system/cpl"),
            "tok-unfence-for-cb",
        )
        .expect("unfence");
    let r = rev(&cluster);
    cluster
        .circuit_break_target(
            "minkgw-system",
            &target_ref,
            &r,
            DEFAULT_PAUSE_ANNOTATION,
            "minkgw-system/cpl",
            1,
            false,
        )
        .expect("cb");
    let r = rev(&cluster);
    assert!(matches!(
        cluster.circuit_break_target(
            "minkgw-system",
            &target_ref,
            &r,
            DEFAULT_PAUSE_ANNOTATION,
            "other/cpl",
            1,
            false,
        ),
        Err(PortError::Conflict(_))
    ));
    let r = rev(&cluster);
    assert!(matches!(
        cluster.apply_target_fence(
            "minkgw-system",
            &target_ref,
            &r,
            DEFAULT_PAUSE_ANNOTATION,
            Some("other/cpl"),
            None,
        ),
        Err(PortError::Conflict(_))
    ));
    cluster
        .clear_circuit_breaker(
            "minkgw-system",
            &target_ref,
            DEFAULT_PAUSE_ANNOTATION,
            "minkgw-system/cpl",
            "tok-clear",
        )
        .expect("clear-cb");
    let r = rev(&cluster);
    cluster
        .apply_target_fence(
            "minkgw-system",
            &target_ref,
            &r,
            DEFAULT_PAUSE_ANNOTATION,
            Some("minkgw-system/cpl"),
            None,
        )
        .expect("re-fence-before-delete");

    cluster.request_delete_cupel("minkgw-system", "cpl");
    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("del");
    assert_eq!(
        cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
        1
    );

    // Reconciling a deleted/missing Cupel tears down leftover sandboxes.
    sandboxes
        .ensure_sandbox(SandboxRequest {
            assay_id: "orphan-sb".into(),
            run_seq: 1,
            sandbox_namespace: "cupeler-assay-orphan-sb".into(),
            cupel_ns: "minkgw-system".into(),
            cupel_name: "cpl".into(),
            started_generation: 1,
            target_uid: "deploy-uid-1".into(),
            target_generation: 1,
            snapshot_digest: String::new(),
            seed: Default::default(),
            observable_gvrs: BTreeSet::new(),
            images: SandboxImages::default(),
            pod_overrides: PodOverrides::default(),
            target_deployment: None,
            crds: Vec::new(),
            oracle_quiet_period_secs: 15,
            max_settle_timeout_secs: 180,
        })
        .expect("ensure");
    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("gone");
    assert!(
        sandboxes
            .active_sandboxes("minkgw-system", "cpl")
            .expect("active")
            .is_empty()
    );

    // Exercise InMemoryCluster enqueue_initial_list, Conflict, NotFound, and immediate delete.
    cluster.upsert_cupel(sample_cupel(AssayMode::Audit));
    cluster.enqueue_initial_list();
    assert_eq!(cluster.watch_queue.len(), 1);
    assert!(matches!(
        cluster.patch_cupel_finalizers("minkgw-system", "cpl", Some("wrong-rv"), vec![]),
        Err(PortError::Conflict(_))
    ));
    assert!(matches!(
        cluster.update_cupel_status(
            "minkgw-system",
            "cpl",
            Some("wrong-rv"),
            CupelStatus::default()
        ),
        Err(PortError::Conflict(_))
    ));
    cluster.request_delete_cupel("minkgw-system", "cpl");
    assert!(
        cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .is_none()
    );
}

struct FailOnceCluster {
    inner: InMemoryCluster,
    fail_target_read_once: bool,
    fail_strip_once: bool,
    fail_status_update_once: bool,
}

impl ClusterPort for FailOnceCluster {
    fn now_secs(&self) -> u64 {
        self.inner.now_secs()
    }

    fn get_cupel(&self, ns: &str, name: &str) -> Result<Option<Cupel>, PortError> {
        self.inner.get_cupel(ns, name)
    }

    fn patch_cupel_finalizers(
        &mut self,
        ns: &str,
        name: &str,
        resource_version: Option<&str>,
        finalizers: Vec<String>,
    ) -> Result<Cupel, PortError> {
        self.inner
            .patch_cupel_finalizers(ns, name, resource_version, finalizers)
    }

    fn update_cupel_status(
        &mut self,
        ns: &str,
        name: &str,
        resource_version: Option<&str>,
        status: CupelStatus,
    ) -> Result<Cupel, PortError> {
        if self.fail_status_update_once {
            self.fail_status_update_once = false;
            return Err(PortError::Conflict(
                "simulated status write conflict".into(),
            ));
        }
        self.inner
            .update_cupel_status(ns, name, resource_version, status)
    }

    fn inspect_target(
        &self,
        ns: &str,
        target_ref: &TargetRef,
    ) -> Result<ControllerTargetInfo, PortError> {
        self.inner.inspect_target(ns, target_ref)
    }

    fn target_workload_status(
        &self,
        ns: &str,
        target_ref: &TargetRef,
    ) -> Result<TargetWorkloadStatus, PortError> {
        if self.fail_target_read_once {
            return Err(PortError::Transport("transient target read error".into()));
        }
        self.inner.target_workload_status(ns, target_ref)
    }

    fn observation_frames(
        &self,
        ns: &str,
        target_ref: &TargetRef,
        footprint: &DiscoveredFootprint,
        since_ts: Option<u64>,
    ) -> Result<Vec<cupeler_core::quiescence::ObservationFrame>, PortError> {
        self.inner
            .observation_frames(ns, target_ref, footprint, since_ts)
    }

    fn snapshot_cluster(
        &self,
        footprint: &DiscoveredFootprint,
        target_ns: &str,
    ) -> Result<ClusterSnapshot, PortError> {
        self.inner.snapshot_cluster(footprint, target_ns)
    }

    fn apply_target_fence(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        expected: &TargetExpectedRevision,
        pause_annotation: &str,
        fenced_by: Option<&str>,
        fence_plan_json: Option<&str>,
    ) -> Result<(), PortError> {
        self.inner.apply_target_fence(
            ns,
            target_ref,
            expected,
            pause_annotation,
            fenced_by,
            fence_plan_json,
        )
    }

    fn mark_target_scrub_completed(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        fenced_by: Option<&str>,
    ) -> Result<(), PortError> {
        self.inner
            .mark_target_scrub_completed(ns, target_ref, fenced_by)
    }

    fn unfence_and_restart_target(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        pause_annotation: &str,
        fenced_by: Option<&str>,
        restart_token: &str,
    ) -> Result<(), PortError> {
        self.inner.unfence_and_restart_target(
            ns,
            target_ref,
            pause_annotation,
            fenced_by,
            restart_token,
        )
    }

    fn bounce_target_pods(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        expected: &TargetExpectedRevision,
        restart_token: &str,
    ) -> Result<(), PortError> {
        self.inner
            .bounce_target_pods(ns, target_ref, expected, restart_token)
    }

    fn circuit_break_target(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        expected: &TargetExpectedRevision,
        pause_annotation: &str,
        owner: &str,
        generation: i64,
        allow_scale_zero: bool,
    ) -> Result<(), PortError> {
        self.inner.circuit_break_target(
            ns,
            target_ref,
            expected,
            pause_annotation,
            owner,
            generation,
            allow_scale_zero,
        )
    }

    fn clear_circuit_breaker(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        pause_annotation: &str,
        expected_owner: &str,
        restart_token: &str,
    ) -> Result<(), PortError> {
        self.inner.clear_circuit_breaker(
            ns,
            target_ref,
            pause_annotation,
            expected_owner,
            restart_token,
        )
    }

    fn delete_object(
        &mut self,
        target_ns: &str,
        target_ref: &TargetRef,
        guard: &crate::port::ScrubTargetGuard,
        key: &ObjectKey,
        preconditions: &ObjectPreconditions,
    ) -> Result<(), PortError> {
        self.inner
            .delete_object(target_ns, target_ref, guard, key, preconditions)
    }

    fn strip_object_status(
        &mut self,
        target_ns: &str,
        target_ref: &TargetRef,
        guard: &crate::port::ScrubTargetGuard,
        key: &ObjectKey,
        rules: &[StatusStripRule],
        preconditions: &ObjectPreconditions,
    ) -> Result<(), PortError> {
        if self.fail_strip_once {
            self.fail_strip_once = false;
            return Err(PortError::Transport(
                "simulated transient strip transport error".into(),
            ));
        }
        self.inner
            .strip_object_status(target_ns, target_ref, guard, key, rules, preconditions)
    }
}

#[test]
fn failed_target_read_on_delete_keeps_finalizer_and_restores_three_replicas() {
    let mut inner = setup_cluster(AssayMode::Remediate);
    inner
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("workload")
        .replicas = 3;

    let mut sandboxes = InMemorySandboxBackend::default();
    reconcile_cupel("minkgw-system", "cpl", &mut inner, &mut sandboxes).expect("fin");

    let target_ref = sample_cupel(AssayMode::Remediate).spec.target_ref;
    let rev = TargetExpectedRevision::from_status(
        &inner
            .target_workload_status("minkgw-system", &target_ref)
            .expect("st"),
    );
    inner
        .apply_target_fence(
            "minkgw-system",
            &target_ref,
            &rev,
            DEFAULT_PAUSE_ANNOTATION,
            Some("minkgw-system/cpl"),
            None,
        )
        .expect("fence");
    assert_eq!(
        inner.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
        0
    );
    inner.request_delete_cupel("minkgw-system", "cpl");

    let mut cluster = FailOnceCluster {
        inner,
        fail_target_read_once: true,
        fail_strip_once: false,
        fail_status_update_once: false,
    };
    assert!(reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).is_err());

    // Finalizer must still be present and target must remain fenced until read succeeds.
    let cpl = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cupel retained");
    assert!(
        cpl.metadata
            .finalizers
            .unwrap_or_default()
            .contains(&FINALIZER_NAME.to_string())
    );

    cluster.fail_target_read_once = false;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("retry"),
        ReconcileOutcome::AwaitChange
    );
    assert!(
        cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .is_none()
    );
    let w = &cluster.inner.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert_eq!(w.replicas, 3);
    assert!(!w.annotations.contains_key(FENCED_BY_ANNOTATION));
    assert!(!w.annotations.contains_key(PRE_FENCE_REPLICAS_ANNOTATION));
}

#[test]
fn mid_scrub_failure_resumes_incomplete_plan_before_unfencing_and_restores_three_replicas() {
    let mut inner = setup_cluster(AssayMode::Remediate);
    inner
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("workload")
        .replicas = 3;

    let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
    let svc_gvr = GvrSelector::core("v1", "services");
    let route_key = ObjectKey::namespaced(route_gvr, "apps", "r");
    let orphan_key = ObjectKey::namespaced(svc_gvr, "infra", "leaked");

    inner.objects.insert(StoredObject::new(
        route_key.clone(),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1, "resourceVersion": "5"},
            "status": {"parents": [{"controllerName": "minkgw.io/gw"}]}
        }),
    ));
    inner.objects.insert(StoredObject::new(
        orphan_key.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "leaked",
                "namespace": "infra",
                "uid": "svc-leaked-1",
                "resourceVersion": "7",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "TCPRoute",
                    "name": "gone",
                    "uid": "gone-uid",
                    "controller": true
                }]
            },
            "spec": {"type": "ClusterIP"}
        }),
    ));

    let mut clean_shadow = ClusterSnapshot::default();
    clean_shadow.insert(StoredObject::new(
        route_key.clone(),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1}
        }),
    ));
    let mut sandboxes = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(clean_shadow)),
        ..Default::default()
    };

    let mut cluster = FailOnceCluster {
        inner,
        fail_target_read_once: false,
        fail_strip_once: true,
        fail_status_update_once: false,
    };
    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");

    // Pass 1 fences target cleanly; next pass runs drive_active_fence where strip hits transient Transport error.
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fence"),
        ReconcileOutcome::RequeueImmediate
    );
    assert_eq!(
        cluster.inner.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
        0
    );
    assert!(reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).is_err());
    assert!(cluster.inner.objects.get(&orphan_key).is_none());
    assert!(
        cluster
            .inner
            .objects
            .get(&route_key)
            .expect("route")
            .raw
            .get("status")
            .is_some()
    );
    let fenced_w = &cluster.inner.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert_eq!(fenced_w.replicas, 0);
    assert_eq!(
        fenced_w
            .annotations
            .get(PRE_FENCE_REPLICAS_ANNOTATION)
            .map(String::as_str),
        Some("3")
    );

    // Retry replays the incomplete scrub plan BEFORE unfencing back to 3 replicas.
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("resume"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    assert!(
        cluster
            .inner
            .objects
            .get(&route_key)
            .expect("route")
            .raw
            .get("status")
            .is_none()
    );
    let resumed_w = &cluster.inner.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert_eq!(resumed_w.replicas, 3);
    assert!(!resumed_w.annotations.contains_key(FENCED_BY_ANNOTATION));
    assert!(!resumed_w.annotations.contains_key(FENCE_PLAN_ANNOTATION));
    assert!(
        resumed_w
            .template_annotations
            .contains_key(RESTARTED_GEN_ANNOTATION)
    );
}

#[test]
fn zero_replica_target_is_preserved_across_fence_and_unfence() {
    let mut cluster = setup_cluster(AssayMode::Remediate);
    cluster
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("workload")
        .replicas = 0;

    let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "infra", "leaked");
    cluster.objects.insert(StoredObject::new(
        svc_key.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "leaked",
                "namespace": "infra",
                "uid": "svc-zero-1",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "TCPRoute",
                    "name": "gone",
                    "uid": "gone-uid",
                    "controller": true
                }]
            },
            "spec": {"type": "ClusterIP"}
        }),
    ));

    let mut sandboxes = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(ClusterSnapshot::default())),
        ..Default::default()
    };

    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fence"),
        ReconcileOutcome::RequeueImmediate
    );
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("scrub"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    assert!(cluster.objects.get(&svc_key).is_none());
    let w = &cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert_eq!(w.replicas, 0);
    assert!(
        !w.template_annotations
            .contains_key(RESTARTED_GEN_ANNOTATION)
    );

    cluster.now_secs += 30;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("quiet"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    cluster.now_secs += 30;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("conv"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
}

#[test]
fn pod_owned_v1_service_survives_remediate_when_target_reads_configmaps() {
    let cm_gvr = GvrSelector::core("v1", "configmaps");
    let pod_gvr = GvrSelector::core("v1", "pods");
    let svc_gvr = GvrSelector::core("v1", "services");

    let mut cluster = setup_cluster(AssayMode::Remediate);
    cluster
        .cupels
        .get_mut(&("minkgw-system".into(), "cpl".into()))
        .expect("cpl")
        .spec
        .status_strip
        .clear();
    cluster
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("workload")
        .info
        .rbac_rules = vec![
        RbacRule {
            api_groups: vec!["".into()],
            resources: vec!["configmaps".into()],
            verbs: vec!["get".into(), "list".into(), "watch".into()],
            ..RbacRule::default()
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
            ..RbacRule::default()
        },
    ];

    let cm_key = ObjectKey::namespaced(cm_gvr, "apps", "cfg");
    let pod_key = ObjectKey::namespaced(pod_gvr, "apps", "web-0");
    let pod_svc_key = ObjectKey::namespaced(svc_gvr.clone(), "apps", "unrelated-pod-svc");
    let orphan_key = ObjectKey::namespaced(svc_gvr, "apps", "leaked-cm-svc");

    cluster.objects.insert(StoredObject::new(
        cm_key,
        json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "cfg", "namespace": "apps", "uid": "cm-1"}}),
    ));
    cluster.objects.insert(StoredObject::new(
        pod_key,
        json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "web-0", "namespace": "apps", "uid": "pod-1"}}),
    ));
    cluster.objects.insert(StoredObject::new(
        pod_svc_key.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "unrelated-pod-svc",
                "namespace": "apps",
                "uid": "svc-pod",
                "ownerReferences": [{"apiVersion": "v1", "kind": "Pod", "name": "web-0", "uid": "pod-1", "controller": true}]
            },
            "spec": {"type": "ClusterIP"}
        }),
    ));
    cluster.objects.insert(StoredObject::new(
        orphan_key.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "leaked-cm-svc",
                "namespace": "apps",
                "uid": "svc-leaked-cm",
                "ownerReferences": [{
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "name": "deleted-cm",
                    "uid": "deleted-cm-uid",
                    "controller": true
                }]
            },
            "spec": {"type": "ClusterIP"}
        }),
    ));

    // Shadow sees sanitized seed (with Pod-owned Service preserved, leaked-cm-svc stripped).
    let mut sandboxes = InMemorySandboxBackend::default();
    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fence"),
        ReconcileOutcome::RequeueImmediate
    );
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("scrub"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    assert!(cluster.objects.get(&pod_svc_key).is_some());
    assert!(cluster.objects.get(&orphan_key).is_none());
}

#[test]
fn mid_shadow_prod_change_invalidates_stale_sandbox_and_restarts_assay() {
    let mut cluster = setup_cluster(AssayMode::Audit);
    let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
    let route_key = ObjectKey::namespaced(route_gvr, "apps", "r");
    cluster.objects.insert(StoredObject::new(
        route_key.clone(),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "resourceVersion": "10", "generation": 1}
        }),
    ));

    let mut sandboxes = InMemorySandboxBackend {
        start_settling: true,
        ..Default::default()
    };

    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("boot1"),
        ReconcileOutcome::RequeueAfterSecs(7)
    );
    assert_eq!(sandboxes.total_provisioned, 1);

    // While the first sandbox settles, prod mutates quietly to generation 2 / resourceVersion 11.
    cluster.objects.insert(StoredObject::new(
        route_key,
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "resourceVersion": "11", "generation": 2}
        }),
    ));
    sandboxes.advance_all();

    // Must discard stale sandbox with SnapshotChanged -> RequeueImmediate, then provision a fresh sandbox.
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("invalidate"),
        ReconcileOutcome::RequeueImmediate
    );
    assert!(
        sandboxes
            .active_sandboxes("minkgw-system", "cpl")
            .expect("active")
            .is_empty()
    );
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("rebound"),
        ReconcileOutcome::RequeueAfterSecs(7)
    );
    assert_eq!(sandboxes.total_provisioned, 2);
    assert_eq!(
        sandboxes
            .active_sandboxes("minkgw-system", "cpl")
            .expect("active")
            .len(),
        1
    );

    sandboxes.advance_all();
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("conv"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    let st = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cupel")
        .status
        .expect("st");
    assert_eq!(st.phase, CupelPhase::Converged);
    assert_eq!(st.snapshot_invalidation_count, 0);
}

#[test]
fn periodic_timer_skips_early_wakeups_and_runs_fresh_assay_at_deadline() {
    let mut cluster = setup_cluster(AssayMode::Audit);
    cluster.now_secs = 1_000;
    let mut sandboxes = InMemorySandboxBackend::default();

    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("conv1"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    assert_eq!(sandboxes.total_provisioned, 1);
    assert_eq!(
        cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st")
            .next_assay_at_secs,
        Some(1_300)
    );

    // Early wakeup before deadline is an observable-free no-op.
    cluster.now_secs = 1_100;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("early"),
        ReconcileOutcome::RequeueAfterSecs(200)
    );
    assert_eq!(sandboxes.total_provisioned, 1);

    // Once clock reaches deadline, controller runs a fresh assay and schedules next deadline.
    cluster.now_secs = 1_300;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("due"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    assert_eq!(sandboxes.total_provisioned, 2);
    let st = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st.next_assay_at_secs, Some(1_600));
    assert_eq!(st.assay_run_counter, 2);
    assert!(st.last_assay.expect("last").assay_id.ends_with("-g1-r2"));
}

#[test]
fn persistent_spec_mismatch_bounds_retries_and_backs_off() {
    let mut cluster = setup_cluster(AssayMode::Remediate);
    let gw_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "gateways");
    let svc_gvr = GvrSelector::core("v1", "services");
    cluster
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("workload")
        .info
        .rbac_rules
        .push(RbacRule {
            api_groups: vec!["gateway.networking.k8s.io".into()],
            resources: vec!["gateways".into()],
            verbs: vec!["get".into(), "list".into(), "watch".into()],
            ..RbacRule::default()
        });

    cluster.objects.insert(StoredObject::new(
        ObjectKey::namespaced(gw_gvr, "infra", "gw"),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "gw", "namespace": "infra", "uid": "gw-1", "generation": 1}
        }),
    ));
    let svc_key = ObjectKey::namespaced(svc_gvr, "infra", "gw-svc");
    cluster.objects.insert(StoredObject::new(
        svc_key.clone(),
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
                    "uid": "gw-1",
                    "controller": true
                }]
            },
            "spec": {"type": "LoadBalancer"}
        }),
    ));

    let mut shadow = ClusterSnapshot::default();
    shadow.insert(StoredObject::new(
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
                    "uid": "gw-1",
                    "controller": true
                }]
            },
            "spec": {"type": "ClusterIP"}
        }),
    ));
    let mut cluster_crash = cluster.clone();
    cluster_crash.now_secs = 2_000;
    let shadow_crash = shadow.clone();

    let mut sandboxes = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(shadow)),
        ..Default::default()
    };

    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
    // Attempt 1 runs Fence + Unfence across RequeueImmediate -> post-remediation wait.
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("att1"),
        ReconcileOutcome::RequeueImmediate
    );
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("unfence"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );

    cluster.now_secs += 30;
    // First post-unfence poll observes complete rollout -> starts full 30s quiet window.
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("quiet"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    cluster.now_secs += 30;
    // Verification assay still sees SpecMismatch: must back off in Diverged without retrying.
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("backoff"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    let st = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st.phase, CupelPhase::Diverged);
    assert_eq!(st.remediation_attempts, 1);
    assert_eq!(st.remediation_generation, Some(1));
    assert_eq!(st.conditions[0].reason, "RemediationExhausted");

    // Part B (Thread [2]): Controller crashes / hits status conflict immediately after
    // `unfence_and_restart_target` succeeds. Because the attempt receipt was durably
    // persisted BEFORE unfencing, retry must NOT fence a second time, must wait out
    // the post-remediation quiet window, and the verification assay must back off.
    struct FailStatusAfterUnfenceCluster {
        inner: InMemoryCluster,
        fence_count: usize,
        unfence_count: usize,
        fail_status_after_unfence: bool,
    }
    impl ClusterPort for FailStatusAfterUnfenceCluster {
        fn now_secs(&self) -> u64 {
            self.inner.now_secs()
        }
        fn get_cupel(&self, ns: &str, name: &str) -> Result<Option<Cupel>, PortError> {
            self.inner.get_cupel(ns, name)
        }
        fn patch_cupel_finalizers(
            &mut self,
            ns: &str,
            name: &str,
            rv: Option<&str>,
            fin: Vec<String>,
        ) -> Result<Cupel, PortError> {
            self.inner.patch_cupel_finalizers(ns, name, rv, fin)
        }
        fn update_cupel_status(
            &mut self,
            ns: &str,
            name: &str,
            rv: Option<&str>,
            st: CupelStatus,
        ) -> Result<Cupel, PortError> {
            if self.fail_status_after_unfence && self.unfence_count > 0 {
                self.fail_status_after_unfence = false;
                return Err(PortError::Conflict(
                    "simulated crash/conflict right after unfence".into(),
                ));
            }
            self.inner.update_cupel_status(ns, name, rv, st)
        }
        fn inspect_target(
            &self,
            ns: &str,
            target_ref: &TargetRef,
        ) -> Result<ControllerTargetInfo, PortError> {
            self.inner.inspect_target(ns, target_ref)
        }
        fn target_workload_status(
            &self,
            ns: &str,
            target_ref: &TargetRef,
        ) -> Result<TargetWorkloadStatus, PortError> {
            self.inner.target_workload_status(ns, target_ref)
        }
        fn observation_frames(
            &self,
            ns: &str,
            target_ref: &TargetRef,
            footprint: &DiscoveredFootprint,
            since_ts: Option<u64>,
        ) -> Result<Vec<cupeler_core::quiescence::ObservationFrame>, PortError> {
            self.inner
                .observation_frames(ns, target_ref, footprint, since_ts)
        }
        fn snapshot_cluster(
            &self,
            footprint: &DiscoveredFootprint,
            target_ns: &str,
        ) -> Result<ClusterSnapshot, PortError> {
            self.inner.snapshot_cluster(footprint, target_ns)
        }
        fn apply_target_fence(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            pause: &str,
            by: Option<&str>,
            plan: Option<&str>,
        ) -> Result<(), PortError> {
            self.fence_count += 1;
            self.inner
                .apply_target_fence(ns, target_ref, expected, pause, by, plan)
        }
        fn mark_target_scrub_completed(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            by: Option<&str>,
        ) -> Result<(), PortError> {
            self.inner.mark_target_scrub_completed(ns, target_ref, by)
        }
        fn unfence_and_restart_target(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            pause: &str,
            by: Option<&str>,
            tok: &str,
        ) -> Result<(), PortError> {
            self.unfence_count += 1;
            self.inner
                .unfence_and_restart_target(ns, target_ref, pause, by, tok)
        }
        fn bounce_target_pods(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            tok: &str,
        ) -> Result<(), PortError> {
            self.inner.bounce_target_pods(ns, target_ref, expected, tok)
        }
        fn circuit_break_target(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            pause: &str,
            owner: &str,
            gen_n: i64,
            scale_zero: bool,
        ) -> Result<(), PortError> {
            self.inner
                .circuit_break_target(ns, target_ref, expected, pause, owner, gen_n, scale_zero)
        }
        fn clear_circuit_breaker(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            pause: &str,
            owner: &str,
            tok: &str,
        ) -> Result<(), PortError> {
            self.inner
                .clear_circuit_breaker(ns, target_ref, pause, owner, tok)
        }
        fn delete_object(
            &mut self,
            target_ns: &str,
            target_ref: &TargetRef,
            guard: &crate::port::ScrubTargetGuard,
            key: &ObjectKey,
            pre: &ObjectPreconditions,
        ) -> Result<(), PortError> {
            self.inner
                .delete_object(target_ns, target_ref, guard, key, pre)
        }
        fn strip_object_status(
            &mut self,
            target_ns: &str,
            target_ref: &TargetRef,
            guard: &crate::port::ScrubTargetGuard,
            key: &ObjectKey,
            rules: &[StatusStripRule],
            pre: &ObjectPreconditions,
        ) -> Result<(), PortError> {
            self.inner
                .strip_object_status(target_ns, target_ref, guard, key, rules, pre)
        }
    }

    let mut crash_port = FailStatusAfterUnfenceCluster {
        inner: cluster_crash,
        fence_count: 0,
        unfence_count: 0,
        fail_status_after_unfence: true,
    };
    let mut sb_crash = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(shadow_crash)),
        ..Default::default()
    };

    reconcile_cupel("minkgw-system", "cpl", &mut crash_port, &mut sb_crash).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut crash_port, &mut sb_crash).expect("fence"),
        ReconcileOutcome::RequeueImmediate
    );
    assert_eq!(crash_port.fence_count, 1);

    // Unfence succeeds, then the final post-unfence status write conflicts (simulated restart gap).
    assert!(matches!(
        reconcile_cupel("minkgw-system", "cpl", &mut crash_port, &mut sb_crash),
        Err(PortError::Conflict(_))
    ));
    assert_eq!(crash_port.fence_count, 1);
    assert_eq!(crash_port.unfence_count, 1);
    assert_eq!(
        crash_port.inner.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
        1
    );

    // Fresh controller restart sees unfenced workload + durable attempt receipt -> waits quiet window.
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut crash_port, &mut sb_crash)
            .expect("post-restart quiet"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    assert_eq!(crash_port.fence_count, 1);
    assert_eq!(crash_port.unfence_count, 1);

    // First poll after recovery observes complete rollout for the first time ->
    // starts full 30s post-rollout quiet window (WaitingPostRemediationQuiet).
    crash_port.inner.now_secs += 30;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut crash_port, &mut sb_crash)
            .expect("post-rollout quiet"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    assert_eq!(crash_port.fence_count, 1);
    assert_eq!(crash_port.unfence_count, 1);
    assert_eq!(
        crash_port
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st")
            .conditions[0]
            .reason,
        "WaitingPostRemediationQuiet"
    );

    // Once quiet window completes, verification assay still diverges -> backs off with ZERO 2nd fence.
    crash_port.inner.now_secs += 30;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut crash_port, &mut sb_crash)
            .expect("backoff-after-crash"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    assert_eq!(crash_port.fence_count, 1);
    assert_eq!(crash_port.unfence_count, 1);
    let st_crash = crash_port
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_crash.phase, CupelPhase::Diverged);
    assert_eq!(st_crash.remediation_attempts, 1);
    assert_eq!(st_crash.conditions[0].reason, "RemediationExhausted");
    assert!(st_crash.active_target_lock.is_none());
}

#[test]
fn rejects_cross_namespace_target_and_unauthorized_cross_namespace_selectors() {
    // Case A: cross-namespace targetRef fails validation before touching cluster or booting sandbox.
    let mut cluster = setup_cluster(AssayMode::Remediate);
    let mut cpl = sample_cupel(AssayMode::Remediate);
    cpl.spec.target_ref.namespace = Some("kube-system".into());
    cluster.upsert_cupel(cpl);
    let mut sandboxes = InMemorySandboxBackend::default();

    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
    let out = reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("val");
    assert_eq!(out, ReconcileOutcome::AwaitChange);
    assert_eq!(sandboxes.total_provisioned, 0);
    let st = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st.phase, CupelPhase::Inconclusive);
    assert_eq!(st.conditions[0].reason, "InvalidSpec");

    // Case B: unauthorized cross-namespace selector in kube-system (target SA only has namespaced minkgw-system RBAC).
    let mut cluster2 = InMemoryCluster {
        now_secs: 1_000,
        ..Default::default()
    };
    let mut cpl2 = sample_cupel(AssayMode::Remediate);
    cpl2.spec.status_strip.clear();
    cpl2.spec.discovery.extra_child_selectors = vec![ChildSelector {
        gvr: GvrSelector::core("v1", "secrets"),
        namespace: Some("kube-system".into()),
        match_labels: BTreeMap::new(),
    }];
    cluster2.upsert_cupel(cpl2);
    cluster2.workloads.insert(
        ("minkgw-system".into(), "minkgw-controller".into()),
        TargetWorkloadState {
            info: ControllerTargetInfo {
                deployment_name: "minkgw-controller".into(),
                namespace: "minkgw-system".into(),
                service_account: "tenant-sa".into(),
                rbac_rules: vec![RbacRule {
                    api_groups: vec!["".into()],
                    resources: vec!["services".into()],
                    verbs: vec!["get".into(), "list".into(), "watch".into(), "delete".into()],
                    namespace: Some("minkgw-system".into()),
                    ..RbacRule::default()
                }],
                ..ControllerTargetInfo::default()
            },
            uid: "deploy-uid-case-b".into(),
            generation: 1,
            replicas: 1,
            fence_drain_pending: false,
            terminating_replicas: None,
            annotations: BTreeMap::new(),
            template_annotations: BTreeMap::new(),
            write_war_active: false,
            contested_key: None,
            rollout_pending: false,
            surge_replicas: 0,
            unavailable_replicas: 0,
        },
    );
    let mut sb2 = InMemorySandboxBackend::default();
    reconcile_cupel("minkgw-system", "cpl", &mut cluster2, &mut sb2).expect("fin");
    let out2 = reconcile_cupel("minkgw-system", "cpl", &mut cluster2, &mut sb2).expect("unauth");
    assert_eq!(out2, ReconcileOutcome::RequeueAfterSecs(300));
    assert_eq!(sb2.total_provisioned, 0);
    let st2 = cluster2
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st2.phase, CupelPhase::Inconclusive);
    assert_eq!(st2.conditions[0].reason, "UnauthorizedDiscoveryPolicy");
    assert_eq!(st2.next_assay_at_secs, Some(1_300));

    // Once target RBAC is granted externally and the scheduled retry arrives, the unchanged Cupel recovers.
    cluster2
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .info
        .rbac_rules
        .push(RbacRule {
            api_groups: vec!["".into()],
            resources: vec!["secrets".into()],
            verbs: vec!["get".into(), "list".into(), "watch".into(), "delete".into()],
            namespace: Some("kube-system".into()),
            ..RbacRule::default()
        });
    cluster2.now_secs = st2.next_assay_at_secs.expect("scheduled retry");
    let out3 = reconcile_cupel("minkgw-system", "cpl", &mut cluster2, &mut sb2).expect("recovered");
    assert_eq!(out3, ReconcileOutcome::RequeueAfterSecs(300));
    assert_eq!(sb2.total_provisioned, 1);
    let st3 = cluster2
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st3.phase, CupelPhase::Converged);
}

#[test]
fn single_controller_hot_loop_does_not_circuit_break_and_kubelet_writes_are_ignored() {
    use cupeler_core::quiescence::{ObjectVersionSample, ObservationFrame};

    let mut cluster = setup_cluster(AssayMode::Remediate);
    let node_key = ObjectKey::cluster(GvrSelector::core("v1", "nodes"), "worker-1");
    let route_key = ObjectKey::namespaced(
        GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes"),
        "apps",
        "r",
    );

    // Part A: kubelet Node heartbeats (writer not in target_managers) do NOT trigger hot loop or circuit break.
    cluster.custom_frames = Some(
        [10u64, 20, 30, 40]
            .into_iter()
            .enumerate()
            .map(|(i, ts)| ObservationFrame {
                timestamp_secs: ts,
                versions: BTreeMap::from([(
                    node_key.clone(),
                    ObjectVersionSample {
                        generation: None,
                        resource_version: format!("{}", i + 1),
                        last_manager: Some("kubelet".into()),
                        field_owners: BTreeMap::new(),
                    },
                )]),
            })
            .collect(),
    );

    let mut sandboxes = InMemorySandboxBackend::default();
    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
    let wait_out =
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("wait");
    assert_eq!(wait_out, ReconcileOutcome::RequeueAfterSecs(15));
    assert_eq!(
        cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
        1
    );

    // Part B: SingleControllerHotLoop authored by target controller reports Oscillating without scaling to 0.
    cluster.custom_frames = Some(
        [10u64, 20, 30, 40]
            .into_iter()
            .enumerate()
            .map(|(i, ts)| ObservationFrame {
                timestamp_secs: ts,
                versions: BTreeMap::from([(
                    route_key.clone(),
                    ObjectVersionSample {
                        generation: Some(1),
                        resource_version: format!("{}", i + 1),
                        last_manager: Some("minkgw-controller".into()),
                        field_owners: BTreeMap::new(),
                    },
                )]),
            })
            .collect(),
    );

    let osc_out =
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("hot");
    assert_eq!(osc_out, ReconcileOutcome::RequeueAfterSecs(300));
    assert_eq!(
        cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
        1
    );
    let st = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st.phase, CupelPhase::Oscillating);
    assert_eq!(st.conditions[0].reason, "SingleControllerHotLoop");
    assert_eq!(
        st.last_assay.expect("last").recommended_action,
        Some(RemediationActionKind::None)
    );
}

#[test]
fn assay_id_is_collision_free_and_bounded_under_63_chars() {
    let mut c1 = sample_cupel(AssayMode::Audit);
    c1.metadata.uid = Some("uid-1".into());
    c1.metadata.namespace = Some("a-b".into());
    c1.metadata.name = Some("c".into());

    let mut c2 = sample_cupel(AssayMode::Audit);
    c2.metadata.uid = Some("uid-1".into());
    c2.metadata.namespace = Some("a".into());
    c2.metadata.name = Some("b-c".into());

    let mut c_dot = sample_cupel(AssayMode::Audit);
    c_dot.metadata.uid = Some("uid-1".into());
    c_dot.metadata.namespace = Some("ns".into());
    c_dot.metadata.name = Some("my.cupel".into());

    let mut c_dash = sample_cupel(AssayMode::Audit);
    c_dash.metadata.uid = Some("uid-1".into());
    c_dash.metadata.namespace = Some("ns".into());
    c_dash.metadata.name = Some("my-cupel".into());

    let id1 = build_assay_id(&c1, "a-b", "c", 1, 1);
    let id2 = build_assay_id(&c2, "a", "b-c", 1, 1);
    assert_ne!(id1, id2);
    assert_ne!(
        build_assay_id(&c_dot, "ns", "my.cupel", 1, 1),
        build_assay_id(&c_dash, "ns", "my-cupel", 1, 1)
    );

    let long_id = build_assay_id(&c1, &"n".repeat(60), &"m".repeat(60), 123, 999);
    assert!(format!("cupeler-assay-{long_id}").len() <= 63);
}

#[test]
fn post_remediation_waits_for_rollout_completion_and_quiet_period() {
    let mut cluster = setup_cluster(AssayMode::Remediate);
    cluster.now_secs = 1_000;
    let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "infra", "gw-svc");
    let mut shadow = ClusterSnapshot::default();
    shadow.insert(StoredObject::new(
        svc_key.clone(),
        json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "gw-svc", "namespace": "infra"}, "spec": {"type": "ClusterIP"}}),
    ));
    let mut sandboxes = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(shadow)),
        ..Default::default()
    };

    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("bounce"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );

    // Simulate Deployment rollout still in flight: must NOT bounce again or start shadow.
    cluster
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .rollout_pending = true;
    cluster.now_secs = 1_010;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("roll"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    let st1 = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st1.conditions[0].reason, "WaitingPostRemediationRollout");
    assert_eq!(st1.remediation_attempts, 1);

    // Rollout completes at t=1015 -> starts a fresh full quiet window (30s until t=1045).
    cluster
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .rollout_pending = false;
    cluster.now_secs = 1_015;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("quiet"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    let st2 = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st2.conditions[0].reason, "WaitingPostRemediationQuiet");
    assert_eq!(st2.last_remediation_at_secs, Some(1_015));
    assert_eq!(st2.remediation_attempts, 1);

    // Simulate bounced controller having created svc_key once full post-rollout quiet window completes at t=1045.
    cluster.objects.insert(StoredObject::new(
        svc_key,
        json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "gw-svc", "namespace": "infra"}, "spec": {"type": "ClusterIP"}}),
    ));
    cluster.now_secs = 1_045;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("verify"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    assert_eq!(
        cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st")
            .phase,
        CupelPhase::Converged
    );
}

#[test]
fn circuit_breaker_restores_replicas_on_delete_and_rearms_on_generation_bump() {
    let mut cluster = setup_cluster(AssayMode::Remediate);
    cluster.now_secs = 500;
    let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "infra", "war");
    {
        let w = cluster
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w");
        w.replicas = 3;
        w.write_war_active = true;
        w.contested_key = Some(svc_key);
    }

    let mut sandboxes = InMemorySandboxBackend::default();
    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("cb"),
        ReconcileOutcome::AwaitChange
    );
    assert_eq!(
        cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
        0
    );

    // Subtest A: bump Cupel generation after write war cleared -> re-arms latch & restores 3 replicas.
    cluster
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .write_war_active = false;
    let mut next_spec = sample_cupel(AssayMode::Remediate);
    next_spec.spec.schedule_interval_seconds = 600;
    cluster.upsert_cupel(next_spec);

    let rearm =
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("rearm");
    assert_eq!(rearm, ReconcileOutcome::RequeueAfterSecs(30));
    let w = &cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert_eq!(w.replicas, 3);
    assert!(!w.annotations.contains_key(CIRCUIT_BROKEN_ANNOTATION));
    assert!(!w.annotations.contains_key(PRE_FENCE_REPLICAS_ANNOTATION));

    // Subtest B: trigger write war again, circuit break, then delete Cupel -> restores 3 replicas!
    cluster
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .write_war_active = true;
    cluster.now_secs = 600;
    // First poll after rearm observes complete rollout -> starts full 30s quiet window.
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("quiet"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    cluster.now_secs = 630;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("cb2"),
        ReconcileOutcome::AwaitChange
    );
    assert_eq!(
        cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
        0
    );

    cluster.request_delete_cupel("minkgw-system", "cpl");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("del"),
        ReconcileOutcome::AwaitChange
    );
    let w_after = &cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert_eq!(w_after.replicas, 3);
    assert!(!w_after.annotations.contains_key(CIRCUIT_BROKEN_ANNOTATION));
    assert!(!w_after.annotations.contains_key(DEFAULT_PAUSE_ANNOTATION));
}

#[test]
fn scrub_enforces_preconditions_rbac_and_max_scrub_ops_blast_radius() {
    let mut cluster = setup_cluster(AssayMode::Remediate);
    let svc_gvr = GvrSelector::core("v1", "services");
    let k1 = ObjectKey::namespaced(svc_gvr.clone(), "infra", "orphan-1");
    let k2 = ObjectKey::namespaced(svc_gvr, "infra", "orphan-2");
    for (k, uid) in [(&k1, "uid-1"), (&k2, "uid-2")] {
        cluster.objects.insert(StoredObject::new(
            k.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": k.name,
                    "namespace": "infra",
                    "uid": uid,
                    "resourceVersion": "10",
                    "ownerReferences": [{
                        "apiVersion": "gateway.networking.k8s.io/v1",
                        "kind": "TCPRoute",
                        "name": "gone",
                        "uid": "gone-uid",
                        "controller": true
                    }]
                },
                "spec": {"type": "ClusterIP"}
            }),
        ));
    }

    let mut cupel = sample_cupel(AssayMode::Remediate);
    cupel.spec.remediation.max_scrub_ops = 1;
    cluster.upsert_cupel(cupel);

    let mut sandboxes = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(ClusterSnapshot::default())),
        ..Default::default()
    };
    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("cap");
    let st = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st.phase, CupelPhase::Diverged);
    assert_eq!(st.conditions[0].reason, "MaxScrubOpsExceeded");
    assert!(cluster.objects.get(&k1).is_some());
    assert!(cluster.objects.get(&k2).is_some());

    // Preconditions reject UID / RV mismatch, and RBAC rejects unauthorized Secret delete.
    let target_ref = sample_cupel(AssayMode::Remediate).spec.target_ref;
    let guard = {
        let w = cluster
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w");
        w.replicas = 0;
        w.annotations
            .insert(FENCED_BY_ANNOTATION.into(), "minkgw-system/cpl".into());
        w.annotations.insert(
            FENCE_PLAN_ANNOTATION.into(),
            r#"{"assayId":"test-a1","actions":[],"scrubCompleted":false,"generation":1,"fencedAtSecs":1}"#.into(),
        );
        crate::port::ScrubTargetGuard {
            expected: crate::port::TargetExpectedRevision::new(w.uid.clone(), w.generation.max(1)),
            fenced_by: "minkgw-system/cpl".into(),
            assay_id: Some("test-a1".into()),
        }
    };
    assert!(matches!(
        cluster.delete_object(
            "minkgw-system",
            &target_ref,
            &guard,
            &k1,
            &ObjectPreconditions {
                uid: Some("wrong-uid".into()),
                resource_version: Some("10".into()),
            },
        ),
        Err(PortError::Conflict(_))
    ));
    let sec_key = ObjectKey::namespaced(GvrSelector::core("v1", "secrets"), "infra", "sec");
    assert!(matches!(
        cluster.delete_object(
            "minkgw-system",
            &target_ref,
            &guard,
            &sec_key,
            &ObjectPreconditions::default(),
        ),
        Err(PortError::Forbidden(_))
    ));
}

#[test]
fn sandbox_failed_and_wildcard_rbac_empty_footprint_are_surfaced() {
    let mut cluster = setup_cluster(AssayMode::Audit);
    let mut sandboxes = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Failed {
            reason: "apiserver crashed".into(),
        }),
        ..Default::default()
    };
    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fail");
    let st = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st.phase, CupelPhase::Inconclusive);
    assert_eq!(st.conditions[0].reason, "SandboxFailed");
    assert_eq!(
        st.last_assay.expect("last").verdict,
        AssayVerdict::SandboxFailed
    );
    assert!(
        sandboxes
            .active_sandboxes("minkgw-system", "cpl")
            .expect("active")
            .is_empty()
    );

    // Wildcard RBAC producing empty footprint must record DiscoveryIncomplete and NOT Converged.
    let mut cluster_wc = setup_cluster(AssayMode::Audit);
    let mut cpl = sample_cupel(AssayMode::Audit);
    cpl.spec.status_strip.clear();
    cluster_wc.upsert_cupel(cpl);
    cluster_wc
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .info
        .rbac_rules = vec![RbacRule {
        api_groups: vec!["*".into()],
        resources: vec!["*".into()],
        verbs: vec!["*".into()],
        ..RbacRule::default()
    }];
    let mut sb_wc = InMemorySandboxBackend::default();
    reconcile_cupel("minkgw-system", "cpl", &mut cluster_wc, &mut sb_wc).expect("fin");
    let out_wc = reconcile_cupel("minkgw-system", "cpl", &mut cluster_wc, &mut sb_wc).expect("wc");
    assert_eq!(out_wc, ReconcileOutcome::RequeueAfterSecs(300));
    let st_wc = cluster_wc
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_wc.phase, CupelPhase::Inconclusive);
    assert_eq!(st_wc.conditions[0].reason, "DiscoveryIncomplete");
    assert!(
        st_wc
            .conditions
            .iter()
            .any(|c| c.type_ == "DiscoveryIncomplete" && c.status == "True")
    );
}

#[test]
fn active_assay_poll_skips_prod_snapshot_and_status_conflict_keeps_sandbox() {
    struct NoSnapshotOnSettlingCluster(InMemoryCluster);
    impl ClusterPort for NoSnapshotOnSettlingCluster {
        fn now_secs(&self) -> u64 {
            self.0.now_secs()
        }
        fn get_cupel(&self, ns: &str, name: &str) -> Result<Option<Cupel>, PortError> {
            self.0.get_cupel(ns, name)
        }
        fn patch_cupel_finalizers(
            &mut self,
            ns: &str,
            name: &str,
            rv: Option<&str>,
            fin: Vec<String>,
        ) -> Result<Cupel, PortError> {
            self.0.patch_cupel_finalizers(ns, name, rv, fin)
        }
        fn update_cupel_status(
            &mut self,
            ns: &str,
            name: &str,
            rv: Option<&str>,
            st: CupelStatus,
        ) -> Result<Cupel, PortError> {
            self.0.update_cupel_status(ns, name, rv, st)
        }
        fn inspect_target(
            &self,
            _ns: &str,
            _target_ref: &TargetRef,
        ) -> Result<ControllerTargetInfo, PortError> {
            panic!("inspect_target must NOT be called while activeAssay is settling");
        }
        fn target_workload_status(
            &self,
            ns: &str,
            target_ref: &TargetRef,
        ) -> Result<TargetWorkloadStatus, PortError> {
            self.0.target_workload_status(ns, target_ref)
        }
        fn observation_frames(
            &self,
            _ns: &str,
            _target_ref: &TargetRef,
            _footprint: &DiscoveredFootprint,
            _since_ts: Option<u64>,
        ) -> Result<Vec<cupeler_core::quiescence::ObservationFrame>, PortError> {
            panic!("observation_frames must NOT be called while activeAssay is settling");
        }
        fn snapshot_cluster(
            &self,
            _footprint: &DiscoveredFootprint,
            _target_ns: &str,
        ) -> Result<ClusterSnapshot, PortError> {
            panic!("snapshot_cluster must NOT be called while activeAssay is settling");
        }
        fn apply_target_fence(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            pause: &str,
            by: Option<&str>,
            plan: Option<&str>,
        ) -> Result<(), PortError> {
            self.0
                .apply_target_fence(ns, target_ref, expected, pause, by, plan)
        }
        fn mark_target_scrub_completed(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            by: Option<&str>,
        ) -> Result<(), PortError> {
            self.0.mark_target_scrub_completed(ns, target_ref, by)
        }
        fn unfence_and_restart_target(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            pause: &str,
            by: Option<&str>,
            tok: &str,
        ) -> Result<(), PortError> {
            self.0
                .unfence_and_restart_target(ns, target_ref, pause, by, tok)
        }
        fn bounce_target_pods(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            tok: &str,
        ) -> Result<(), PortError> {
            self.0.bounce_target_pods(ns, target_ref, expected, tok)
        }
        fn circuit_break_target(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            pause: &str,
            owner: &str,
            gen_n: i64,
            scale_zero: bool,
        ) -> Result<(), PortError> {
            self.0
                .circuit_break_target(ns, target_ref, expected, pause, owner, gen_n, scale_zero)
        }
        fn clear_circuit_breaker(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            pause: &str,
            owner: &str,
            tok: &str,
        ) -> Result<(), PortError> {
            self.0
                .clear_circuit_breaker(ns, target_ref, pause, owner, tok)
        }
        fn delete_object(
            &mut self,
            target_ns: &str,
            target_ref: &TargetRef,
            guard: &crate::port::ScrubTargetGuard,
            key: &ObjectKey,
            pre: &ObjectPreconditions,
        ) -> Result<(), PortError> {
            self.0.delete_object(target_ns, target_ref, guard, key, pre)
        }
        fn strip_object_status(
            &mut self,
            target_ns: &str,
            target_ref: &TargetRef,
            guard: &crate::port::ScrubTargetGuard,
            key: &ObjectKey,
            rules: &[StatusStripRule],
            pre: &ObjectPreconditions,
        ) -> Result<(), PortError> {
            self.0
                .strip_object_status(target_ns, target_ref, guard, key, rules, pre)
        }
    }

    let mut inner = setup_cluster(AssayMode::Audit);
    let mut sandboxes = InMemorySandboxBackend {
        start_settling: true,
        ..Default::default()
    };
    reconcile_cupel("minkgw-system", "cpl", &mut inner, &mut sandboxes).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut inner, &mut sandboxes).expect("boot"),
        ReconcileOutcome::RequeueAfterSecs(7)
    );

    let mut fast_cluster = NoSnapshotOnSettlingCluster(inner);
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut fast_cluster, &mut sandboxes)
            .expect("fast poll"),
        ReconcileOutcome::RequeueAfterSecs(7)
    );

    // Finished assay status conflict preserves sandbox for seamless retry without re-provisioning.
    let inner_done = setup_cluster(AssayMode::Audit);
    let mut conflict_cluster = FailOnceCluster {
        inner: inner_done,
        fail_target_read_once: false,
        fail_strip_once: false,
        fail_status_update_once: false,
    };
    let mut immediate_sandboxes = InMemorySandboxBackend::default();
    reconcile_cupel(
        "minkgw-system",
        "cpl",
        &mut conflict_cluster,
        &mut immediate_sandboxes,
    )
    .expect("fin");
    conflict_cluster.fail_status_update_once = true;
    assert!(matches!(
        reconcile_cupel(
            "minkgw-system",
            "cpl",
            &mut conflict_cluster,
            &mut immediate_sandboxes,
        ),
        Err(PortError::Conflict(_))
    ));
    assert_eq!(
        immediate_sandboxes
            .active_sandboxes("minkgw-system", "cpl")
            .expect("active")
            .len(),
        1
    );
    assert_eq!(immediate_sandboxes.total_provisioned, 1);

    assert_eq!(
        reconcile_cupel(
            "minkgw-system",
            "cpl",
            &mut conflict_cluster,
            &mut immediate_sandboxes,
        )
        .expect("retry succeeds"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    assert_eq!(immediate_sandboxes.total_provisioned, 1);
    assert!(
        immediate_sandboxes
            .active_sandboxes("minkgw-system", "cpl")
            .expect("active")
            .is_empty()
    );
}

#[test]
fn stale_scrub_plan_conflict_aborts_restores_replicas_and_counts_attempt() {
    let mut cluster = setup_cluster(AssayMode::Remediate);
    cluster
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("workload")
        .replicas = 3;

    let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
    let route_key = ObjectKey::namespaced(route_gvr, "apps", "r");
    cluster.objects.insert(StoredObject::new(
        route_key.clone(),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1, "resourceVersion": "5"},
            "status": {"parents": [{"controllerName": "minkgw.io/gw"}]}
        }),
    ));

    let mut clean_shadow = ClusterSnapshot::default();
    clean_shadow.insert(StoredObject::new(
        route_key.clone(),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1}
        }),
    ));
    let mut sandboxes = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(clean_shadow)),
        ..Default::default()
    };

    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fence"),
        ReconcileOutcome::RequeueImmediate
    );
    assert_eq!(
        cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
        0
    );

    // Concurrent external mutation bumps resourceVersion from 5 to 6 before drive_active_fence executes.
    cluster.objects.insert(StoredObject::new(
        route_key.clone(),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1, "resourceVersion": "6"},
            "status": {"parents": [{"controllerName": "minkgw.io/gw"}]}
        }),
    ));

    let out = reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("abort");
    assert_eq!(out, ReconcileOutcome::RequeueAfterSecs(300));
    let w = &cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert_eq!(w.replicas, 3);
    assert!(!w.annotations.contains_key(FENCED_BY_ANNOTATION));
    assert!(!w.annotations.contains_key(FENCE_PLAN_ANNOTATION));
    assert!(!w.annotations.contains_key(PRE_FENCE_REPLICAS_ANNOTATION));

    let st = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st.phase, CupelPhase::Diverged);
    assert_eq!(st.conditions[0].reason, "ScrubAbandoned");
    assert_eq!(st.remediation_attempts, 1);
    assert!(st.active_target_lock.is_none());
}

#[test]
fn forbidden_scrub_prevented_pre_fence_and_aborted_post_fence() {
    let cm_gvr = GvrSelector::core("v1", "configmaps");
    let orphan_key = ObjectKey::namespaced(cm_gvr, "team-a", "orphan");

    // Part A: SA has create (can own children) but lacks delete -> caught pre-fence without scaling to 0.
    let mut cluster_a = setup_cluster(AssayMode::Remediate);
    cluster_a
        .cupels
        .get_mut(&("minkgw-system".into(), "cpl".into()))
        .expect("cpl")
        .spec
        .status_strip
        .clear();
    {
        let w = cluster_a
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w");
        w.replicas = 3;
        w.info.rbac_rules = vec![
            RbacRule {
                api_groups: vec!["gateway.networking.k8s.io".into()],
                resources: vec!["tcproutes".into()],
                verbs: vec!["get".into(), "list".into(), "watch".into()],
                ..RbacRule::default()
            },
            RbacRule {
                api_groups: vec!["".into()],
                resources: vec!["configmaps".into()],
                verbs: vec!["get".into(), "list".into(), "watch".into(), "create".into()],
                ..RbacRule::default()
            },
        ];
    }
    cluster_a.objects.insert(StoredObject::new(
        orphan_key.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": "orphan",
                "namespace": "team-a",
                "uid": "cm-orphan-1",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "TCPRoute",
                    "name": "gone",
                    "uid": "gone-uid",
                    "controller": true
                }]
            }
        }),
    ));
    let mut sandboxes_a = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(ClusterSnapshot::default())),
        ..Default::default()
    };
    reconcile_cupel("minkgw-system", "cpl", &mut cluster_a, &mut sandboxes_a).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_a, &mut sandboxes_a)
            .expect("precheck"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    let wa = &cluster_a.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert_eq!(wa.replicas, 3);
    assert!(!wa.annotations.contains_key(FENCED_BY_ANNOTATION));
    let st_a = cluster_a
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_a.phase, CupelPhase::Diverged);
    assert_eq!(st_a.conditions[0].reason, "ScrubUnauthorizedByTargetRbac");
    assert!(st_a.active_target_lock.is_none());

    // Part B: RBAC revoked after fence -> drive_active_fence catches Forbidden, unfences to 3, counts attempt.
    let mut cluster_b = setup_cluster(AssayMode::Remediate);
    cluster_b
        .cupels
        .get_mut(&("minkgw-system".into(), "cpl".into()))
        .expect("cpl")
        .spec
        .status_strip
        .clear();
    {
        let w = cluster_b
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w");
        w.replicas = 3;
        w.info.rbac_rules = vec![
            RbacRule {
                api_groups: vec!["gateway.networking.k8s.io".into()],
                resources: vec!["tcproutes".into()],
                verbs: vec!["get".into(), "list".into(), "watch".into()],
                ..RbacRule::default()
            },
            RbacRule {
                api_groups: vec!["".into()],
                resources: vec!["configmaps".into()],
                verbs: vec![
                    "get".into(),
                    "list".into(),
                    "watch".into(),
                    "create".into(),
                    "delete".into(),
                ],
                ..RbacRule::default()
            },
        ];
    }
    cluster_b.objects.insert(StoredObject::new(
        orphan_key,
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": "orphan",
                "namespace": "team-a",
                "uid": "cm-orphan-2",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "TCPRoute",
                    "name": "gone",
                    "uid": "gone-uid",
                    "controller": true
                }]
            }
        }),
    ));
    let mut sandboxes_b = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(ClusterSnapshot::default())),
        ..Default::default()
    };
    reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sandboxes_b).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sandboxes_b).expect("fence"),
        ReconcileOutcome::RequeueImmediate
    );
    // Revoke delete RBAC after fencing.
    cluster_b
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .info
        .rbac_rules[1]
        .verbs
        .retain(|v| v != "delete");

    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sandboxes_b).expect("abort"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    let wb = &cluster_b.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert_eq!(wb.replicas, 3);
    assert!(!wb.annotations.contains_key(FENCED_BY_ANNOTATION));
    let st_b = cluster_b
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_b.phase, CupelPhase::Diverged);
    assert_eq!(st_b.conditions[0].reason, "ScrubAbandoned");
    assert_eq!(st_b.remediation_attempts, 1);
    assert!(st_b.active_target_lock.is_none());

    // Part C: list/watch-only on tcproutes (missing named `get`) + patch on tcproutes/status
    // MUST be rejected pre-fence without scaling the target down.
    let route_key = ObjectKey::namespaced(
        GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes"),
        "infra",
        "r-stale",
    );
    let mut cluster_c = setup_cluster(AssayMode::Remediate);
    {
        let w = cluster_c
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w");
        w.replicas = 3;
        w.info.rbac_rules = vec![
            RbacRule {
                api_groups: vec!["gateway.networking.k8s.io".into()],
                resources: vec!["tcproutes".into()],
                verbs: vec!["list".into(), "watch".into()],
                ..RbacRule::default()
            },
            RbacRule {
                api_groups: vec!["gateway.networking.k8s.io".into()],
                resources: vec!["tcproutes/status".into()],
                verbs: vec!["patch".into()],
                ..RbacRule::default()
            },
        ];
    }
    cluster_c.objects.insert(StoredObject::new(
        route_key.clone(),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r-stale", "namespace": "infra", "uid": "rt-1", "resourceVersion": "5"},
            "spec": {},
            "status": {"parents": [{"controllerName": "minkgw.io/gw", "conditions": []}]}
        }),
    ));
    let mut shadow_clean_route = ClusterSnapshot::default();
    shadow_clean_route.insert(StoredObject::new(
        route_key.clone(),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r-stale", "namespace": "infra", "uid": "rt-1", "resourceVersion": "5"},
            "spec": {},
            "status": {"parents": []}
        }),
    ));
    let mut sandboxes_c = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(shadow_clean_route.clone())),
        ..Default::default()
    };
    reconcile_cupel("minkgw-system", "cpl", &mut cluster_c, &mut sandboxes_c).expect("fin");
    reconcile_cupel("minkgw-system", "cpl", &mut cluster_c, &mut sandboxes_c).expect("precheck");
    let wc = &cluster_c.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert_eq!(wc.replicas, 3);
    let st_c = cluster_c
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_c.conditions[0].reason, "ScrubUnauthorizedByTargetRbac");

    // Part D: adding named `get` with patch-only on tcproutes/status passes pre-fence and fences target.
    let mut cluster_d = setup_cluster(AssayMode::Remediate);
    {
        let w = cluster_d
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w");
        w.replicas = 3;
        w.info.rbac_rules = vec![
            RbacRule {
                api_groups: vec!["gateway.networking.k8s.io".into()],
                resources: vec!["tcproutes".into()],
                verbs: vec!["get".into(), "list".into(), "watch".into()],
                ..RbacRule::default()
            },
            RbacRule {
                api_groups: vec!["gateway.networking.k8s.io".into()],
                resources: vec!["tcproutes/status".into()],
                verbs: vec!["patch".into()],
                ..RbacRule::default()
            },
        ];
    }
    cluster_d.objects.insert(StoredObject::new(
        route_key,
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r-stale", "namespace": "infra", "uid": "rt-1", "resourceVersion": "5"},
            "spec": {},
            "status": {"parents": [{"controllerName": "minkgw.io/gw", "conditions": []}]}
        }),
    ));
    let mut sandboxes_d = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(shadow_clean_route)),
        ..Default::default()
    };
    reconcile_cupel("minkgw-system", "cpl", &mut cluster_d, &mut sandboxes_d).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_d, &mut sandboxes_d).expect("fence"),
        ReconcileOutcome::RequeueImmediate
    );
    let wd = &cluster_d.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert_eq!(wd.replicas, 0);
    assert!(wd.annotations.contains_key(FENCED_BY_ANNOTATION));
}

#[test]
fn fence_waits_for_pod_termination_drain_before_scrubbing() {
    let rs_key = ObjectKey::namespaced(
        GvrSelector::new("apps", "v1", "replicasets"),
        "minkgw-system",
        "minkgw-rs-1",
    );
    let pod_key = ObjectKey::namespaced(
        GvrSelector::core("v1", "pods"),
        "minkgw-system",
        "minkgw-pod-terminating",
    );
    let orphan_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "infra", "leak");

    // Part A: Deployment reports status.replicas == 0 and terminatingReplicas == None,
    // while a terminating owned Pod still exists via ReplicaSet -> waits until both Pod
    // and terminatingReplicas drain before scrubbing.
    let mut cluster = setup_cluster(AssayMode::Remediate);
    cluster
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .replicas = 3;
    cluster.objects.insert(StoredObject::new(
        rs_key.clone(),
        json!({
            "apiVersion": "apps/v1",
            "kind": "ReplicaSet",
            "metadata": {
                "name": "minkgw-rs-1",
                "namespace": "minkgw-system",
                "uid": "rs-uid-1",
                "ownerReferences": [{
                    "apiVersion": "apps/v1",
                    "kind": "Deployment",
                    "name": "minkgw-controller",
                    "uid": "deploy-uid-1",
                    "controller": true
                }]
            }
        }),
    ));
    cluster.objects.insert(StoredObject::new(
        orphan_key.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "leak",
                "namespace": "infra",
                "uid": "svc-leak-drain",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "TCPRoute",
                    "name": "gone",
                    "uid": "gone-uid",
                    "controller": true
                }]
            },
            "spec": {"type": "ClusterIP"}
        }),
    ));
    let mut sandboxes = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(ClusterSnapshot::default())),
        ..Default::default()
    };

    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fence"),
        ReconcileOutcome::RequeueImmediate
    );
    cluster.objects.insert(StoredObject::new(
        pod_key.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "minkgw-pod-terminating",
                "namespace": "minkgw-system",
                "uid": "pod-term-1",
                "deletionTimestamp": "2026-12-14T12:00:00Z",
                "ownerReferences": [{
                    "apiVersion": "apps/v1",
                    "kind": "ReplicaSet",
                    "name": "minkgw-rs-1",
                    "uid": "rs-uid-1",
                    "controller": true
                }]
            }
        }),
    ));

    // Even though status.replicas == 0, live owned terminating Pod still exists -> wait!
    let st_check = cluster
        .target_workload_status(
            "minkgw-system",
            &sample_cupel(AssayMode::Remediate).spec.target_ref,
        )
        .expect("target status");
    assert_eq!(st_check.status_replicas, 0);
    assert_eq!(st_check.terminating_replicas, None);
    assert_eq!(st_check.live_owned_pods, Some(1));
    assert!(!st_check.are_pods_terminated());

    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("drain-pod"),
        ReconcileOutcome::RequeueAfterSecs(2)
    );
    assert!(cluster.objects.get(&orphan_key).is_some());
    let st_drain = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_drain.phase, CupelPhase::Remediating);
    assert_eq!(st_drain.conditions[0].reason, "WaitingTargetFenceDrain");
    assert!(st_drain.active_target_lock.is_some());

    // Even if Pod disappears from list, terminatingReplicas == Some(1) still waits.
    cluster.objects.remove(&pod_key);
    cluster
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .terminating_replicas = Some(1);
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("drain-term"),
        ReconcileOutcome::RequeueAfterSecs(2)
    );
    assert!(cluster.objects.get(&orphan_key).is_some());

    // Both Pod and terminatingReplicas reach 0 -> scrub runs and unfences back to 3 replicas.
    cluster
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .terminating_replicas = Some(0);
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("scrub"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    assert!(cluster.objects.get(&orphan_key).is_none());
    let w_after = &cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert_eq!(w_after.replicas, 3);
    assert!(!w_after.annotations.contains_key(FENCED_BY_ANNOTATION));

    // Part B: If a terminating Pod stalls past MAX_FENCE_DRAIN_WAIT_SECS, abort scrub & unfence.
    let mut cluster_to = setup_cluster(AssayMode::Remediate);
    cluster_to.now_secs = 1_000;
    cluster_to
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .replicas = 3;
    cluster_to.objects.insert(StoredObject::new(
        orphan_key.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "leak",
                "namespace": "infra",
                "uid": "svc-leak-timeout",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "TCPRoute",
                    "name": "gone",
                    "uid": "gone-uid",
                    "controller": true
                }]
            },
            "spec": {"type": "ClusterIP"}
        }),
    ));
    let mut sb_to = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(ClusterSnapshot::default())),
        ..Default::default()
    };
    reconcile_cupel("minkgw-system", "cpl", &mut cluster_to, &mut sb_to).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_to, &mut sb_to).expect("fence"),
        ReconcileOutcome::RequeueImmediate
    );
    cluster_to
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .terminating_replicas = Some(1);
    cluster_to.now_secs += MAX_FENCE_DRAIN_WAIT_SECS;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_to, &mut sb_to).expect("timeout"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    let w_to = &cluster_to.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert_eq!(w_to.replicas, 3);
    assert!(!w_to.annotations.contains_key(FENCED_BY_ANNOTATION));
    assert!(cluster_to.objects.get(&orphan_key).is_some());
    let st_to = cluster_to
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_to.phase, CupelPhase::Diverged);
    assert_eq!(st_to.conditions[0].reason, "ScrubAbandoned");
    assert_eq!(st_to.remediation_attempts, 1);
    assert!(st_to.active_target_lock.is_none());
}

#[test]
fn target_edit_and_invalid_spec_while_locked_clean_up_original_target() {
    let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "infra", "war");

    // Part A: Invalid spec edit while circuit-broken releases original target lock before AwaitChange.
    let mut cluster_a = setup_cluster(AssayMode::Remediate);
    {
        let w = cluster_a
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w");
        w.replicas = 3;
        w.write_war_active = true;
        w.contested_key = Some(svc_key.clone());
    }
    let mut sb_a = InMemorySandboxBackend::default();
    reconcile_cupel("minkgw-system", "cpl", &mut cluster_a, &mut sb_a).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_a, &mut sb_a).expect("cb"),
        ReconcileOutcome::AwaitChange
    );
    assert_eq!(
        cluster_a.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
        0
    );

    let mut invalid = sample_cupel(AssayMode::Remediate);
    invalid.spec.status_strip[0].slice_path = vec!["status".into()];
    cluster_a.upsert_cupel(invalid);
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_a, &mut sb_a).expect("invalid"),
        ReconcileOutcome::AwaitChange
    );
    let wa = &cluster_a.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert_eq!(wa.replicas, 3);
    assert!(!wa.annotations.contains_key(CIRCUIT_BROKEN_ANNOTATION));
    let st_a = cluster_a
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_a.conditions[0].reason, "InvalidSpec");
    assert!(st_a.active_target_lock.is_none());

    // Part B: Retargeting to missing Deployment while circuit-broken releases original Deployment first.
    let mut cluster_b = setup_cluster(AssayMode::Remediate);
    {
        let w = cluster_b
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w");
        w.replicas = 3;
        w.write_war_active = true;
        w.contested_key = Some(svc_key);
    }
    let mut sb_b = InMemorySandboxBackend::default();
    reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sb_b).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sb_b).expect("cb"),
        ReconcileOutcome::AwaitChange
    );
    let mut retargeted = sample_cupel(AssayMode::Remediate);
    retargeted.spec.target_ref.name = "missing-controller".into();
    cluster_b.upsert_cupel(retargeted);
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sb_b).expect("retarget"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    let wb = &cluster_b.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert_eq!(wb.replicas, 3);
    assert!(!wb.annotations.contains_key(CIRCUIT_BROKEN_ANNOTATION));
    let st_b = cluster_b
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_b.conditions[0].reason, "TargetNotFound");
    assert!(st_b.active_target_lock.is_none());
}

#[test]
fn active_sandbox_invalidated_on_target_rollout_uid_change_and_status_noise_ignored() {
    let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
    let route_key = ObjectKey::namespaced(route_gvr, "apps", "r");

    // Part A: Status + RV noise does NOT change SanitizedSeed::digest -> single sandbox converges!
    let mut cluster_a = setup_cluster(AssayMode::Audit);
    cluster_a.objects.insert(StoredObject::new(
        route_key.clone(),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "resourceVersion": "10", "generation": 1}
        }),
    ));
    let mut clean_shadow = ClusterSnapshot::default();
    clean_shadow.insert(StoredObject::new(
        route_key.clone(),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "resourceVersion": "1", "generation": 1}
        }),
    ));
    let mut sb_a = InMemorySandboxBackend {
        start_settling: true,
        default_outcome: Some(ShadowPollStatus::Quiescent(clean_shadow)),
        ..Default::default()
    };
    reconcile_cupel("minkgw-system", "cpl", &mut cluster_a, &mut sb_a).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_a, &mut sb_a).expect("boot"),
        ReconcileOutcome::RequeueAfterSecs(7)
    );
    // Bump resourceVersion and managedFields only (inputs unchanged).
    cluster_a.objects.insert(StoredObject::new(
        route_key.clone(),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {
                "name": "r",
                "namespace": "apps",
                "resourceVersion": "99",
                "generation": 1,
                "managedFields": [{"manager": "minkgw-controller", "fieldsV1": {"f:status": {}}}]
            }
        }),
    ));
    sb_a.advance_all();
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_a, &mut sb_a).expect("conv"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    assert_eq!(sb_a.total_provisioned, 1);
    assert_eq!(
        cluster_a
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st")
            .phase,
        CupelPhase::Converged
    );

    // Part B & C: rollout_pending, UID change, and persistent seed change bound to MAX_SNAPSHOT_INVALIDATIONS.
    let mut cluster_b = setup_cluster(AssayMode::Audit);
    cluster_b.objects.insert(StoredObject::new(
        route_key.clone(),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "resourceVersion": "1", "generation": 1}
        }),
    ));
    let mut sb_b = InMemorySandboxBackend {
        start_settling: true,
        ..Default::default()
    };
    reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sb_b).expect("fin");
    reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sb_b).expect("boot1");

    // Invalidation 1: target rollout begins while sandbox settles -> must invalidate!
    cluster_b
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .rollout_pending = true;
    sb_b.advance_all();
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sb_b).expect("inv1"),
        ReconcileOutcome::RequeueImmediate
    );
    let st1 = cluster_b
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st1.snapshot_invalidation_count, 1);
    assert!(
        st1.conditions
            .iter()
            .any(|c| c.type_ == "SnapshotChanged" && c.reason == "SnapshotInvalidated")
    );

    // Invalidation 2: rollout completes, boot sandbox 2, then target UID rotates.
    cluster_b
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .rollout_pending = false;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sb_b).expect("boot2"),
        ReconcileOutcome::RequeueAfterSecs(7)
    );
    cluster_b
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .uid = "deploy-uid-2".into();
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sb_b).expect("inv2"),
        ReconcileOutcome::RequeueImmediate
    );

    // Invalidation 3: boot sandbox 3, mutate seed input -> hits MAX_SNAPSHOT_INVALIDATIONS and backs off.
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sb_b).expect("boot3"),
        ReconcileOutcome::RequeueAfterSecs(7)
    );
    cluster_b.objects.insert(StoredObject::new(
        route_key,
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "resourceVersion": "2", "generation": 2}
        }),
    ));
    sb_b.advance_all();
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sb_b).expect("limit"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    let st_lim = cluster_b
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_lim.phase, CupelPhase::Inconclusive);
    assert_eq!(
        st_lim.last_assay.expect("last").verdict,
        AssayVerdict::Inconclusive
    );
    assert_eq!(
        st_lim.conditions[0].reason,
        "SnapshotInvalidationLimitReached"
    );
    assert_eq!(st_lim.snapshot_invalidation_count, 0);
    assert!(st_lim.next_assay_at_secs.is_some());
}

#[test]
fn status_conflict_on_run_two_preserves_run_sequence() {
    let mut inner = setup_cluster(AssayMode::Audit);
    inner.now_secs = 1_000;
    let mut cluster = FailOnceCluster {
        inner,
        fail_target_read_once: false,
        fail_strip_once: false,
        fail_status_update_once: false,
    };
    let mut sandboxes = InMemorySandboxBackend::default();

    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("run1"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );

    cluster.inner.now_secs = 1_300;
    cluster.fail_status_update_once = true;
    assert!(matches!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes),
        Err(PortError::Conflict(_))
    ));
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("run2"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    let st = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st.assay_run_counter, 2);
    assert!(st.last_assay.expect("last").assay_id.ends_with("-g1-r2"));
}

#[test]
fn missing_seed_namespace_surfaces_sandbox_failed_verdict() {
    let mut cluster = setup_cluster(AssayMode::Audit);
    let route_key = ObjectKey::namespaced(
        GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes"),
        "apps",
        "r",
    );
    cluster.objects.insert(StoredObject::new(
        route_key,
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "uid": "r-1", "generation": 1}
        }),
    ));
    cluster.unseedable_namespaces = BTreeSet::from(["apps".into()]);

    let mut sandboxes = InMemorySandboxBackend::default();
    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes)
            .expect("sandbox_failed"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    let st = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st.phase, CupelPhase::Inconclusive);
    assert_eq!(st.conditions[0].reason, "SandboxFailed");
    assert_eq!(
        st.last_assay.expect("last").verdict,
        AssayVerdict::SandboxFailed
    );
    assert!(st.next_assay_at_secs.is_some());
}

#[test]
fn mode_switch_or_generation_change_during_fence_drain_cancels_scrub_and_restores_replicas() {
    let orphan_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "infra", "leak");

    // Part A: Switch to Audit while old pod is draining -> restores 3 replicas WITHOUT deleting Service.
    let mut cluster_a = setup_cluster(AssayMode::Remediate);
    cluster_a.now_secs = 1_000;
    cluster_a
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .replicas = 3;
    cluster_a.objects.insert(StoredObject::new(
        orphan_key.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "leak",
                "namespace": "infra",
                "uid": "svc-cancel-a",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "TCPRoute",
                    "name": "gone",
                    "uid": "gone-uid",
                    "controller": true
                }]
            },
            "spec": {"type": "ClusterIP"}
        }),
    ));
    let mut sb_a = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(ClusterSnapshot::default())),
        ..Default::default()
    };
    reconcile_cupel("minkgw-system", "cpl", &mut cluster_a, &mut sb_a).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_a, &mut sb_a).expect("fence"),
        ReconcileOutcome::RequeueImmediate
    );
    cluster_a
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .terminating_replicas = Some(1);
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_a, &mut sb_a).expect("drain"),
        ReconcileOutcome::RequeueAfterSecs(2)
    );

    let audit_cpl = sample_cupel(AssayMode::Audit);
    cluster_a.upsert_cupel(audit_cpl);
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_a, &mut sb_a).expect("cancel"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    let wa = &cluster_a.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert_eq!(wa.replicas, 3);
    assert!(!wa.annotations.contains_key(FENCED_BY_ANNOTATION));
    assert!(!wa.annotations.contains_key(FENCE_PLAN_ANNOTATION));
    assert!(cluster_a.objects.get(&orphan_key).is_some());
    let st_a = cluster_a
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_a.phase, CupelPhase::WaitingProdQuiescent);
    assert_eq!(st_a.conditions[0].reason, "FenceCancelled");
    assert!(st_a.active_target_lock.is_none());

    // Part B: Spec generation advance in Remediate while draining also cancels obsolete scrub.
    let mut cluster_b = setup_cluster(AssayMode::Remediate);
    cluster_b.now_secs = 2_000;
    cluster_b
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .replicas = 3;
    cluster_b.objects.insert(StoredObject::new(
        orphan_key.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "leak",
                "namespace": "infra",
                "uid": "svc-cancel-b",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "TCPRoute",
                    "name": "gone",
                    "uid": "gone-uid",
                    "controller": true
                }]
            },
            "spec": {"type": "ClusterIP"}
        }),
    ));
    let mut sb_b = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(ClusterSnapshot::default())),
        ..Default::default()
    };
    reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sb_b).expect("fin");
    reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sb_b).expect("fence");
    cluster_b
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .terminating_replicas = Some(1);
    reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sb_b).expect("drain");

    let mut updated = sample_cupel(AssayMode::Remediate);
    updated.spec.schedule_interval_seconds = 600;
    cluster_b.upsert_cupel(updated);
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sb_b).expect("cancel-gen"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    let wb = &cluster_b.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert_eq!(wb.replicas, 3);
    assert!(cluster_b.objects.get(&orphan_key).is_some());
}

#[test]
fn circuit_breaker_persists_lock_ahead_of_scale_down_and_recovers_after_status_conflict() {
    struct BreakerFaultCluster {
        inner: InMemoryCluster,
        fail_phase_status_once: Option<CupelPhase>,
        fail_circuit_break_once: bool,
    }
    impl ClusterPort for BreakerFaultCluster {
        fn now_secs(&self) -> u64 {
            self.inner.now_secs()
        }
        fn get_cupel(&self, ns: &str, name: &str) -> Result<Option<Cupel>, PortError> {
            self.inner.get_cupel(ns, name)
        }
        fn patch_cupel_finalizers(
            &mut self,
            ns: &str,
            name: &str,
            resource_version: Option<&str>,
            finalizers: Vec<String>,
        ) -> Result<Cupel, PortError> {
            self.inner
                .patch_cupel_finalizers(ns, name, resource_version, finalizers)
        }
        fn update_cupel_status(
            &mut self,
            ns: &str,
            name: &str,
            resource_version: Option<&str>,
            status: CupelStatus,
        ) -> Result<Cupel, PortError> {
            if self.fail_phase_status_once == Some(status.phase) {
                self.fail_phase_status_once = None;
                return Err(PortError::Conflict("injected post-break conflict".into()));
            }
            self.inner
                .update_cupel_status(ns, name, resource_version, status)
        }
        fn inspect_target(
            &self,
            ns: &str,
            target_ref: &TargetRef,
        ) -> Result<ControllerTargetInfo, PortError> {
            self.inner.inspect_target(ns, target_ref)
        }
        fn target_workload_status(
            &self,
            ns: &str,
            target_ref: &TargetRef,
        ) -> Result<TargetWorkloadStatus, PortError> {
            self.inner.target_workload_status(ns, target_ref)
        }
        fn observation_frames(
            &self,
            ns: &str,
            target_ref: &TargetRef,
            footprint: &DiscoveredFootprint,
            since_ts: Option<u64>,
        ) -> Result<Vec<cupeler_core::quiescence::ObservationFrame>, PortError> {
            self.inner
                .observation_frames(ns, target_ref, footprint, since_ts)
        }
        fn snapshot_cluster(
            &self,
            footprint: &DiscoveredFootprint,
            target_ns: &str,
        ) -> Result<ClusterSnapshot, PortError> {
            self.inner.snapshot_cluster(footprint, target_ns)
        }
        fn apply_target_fence(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            pause_annotation: &str,
            fenced_by: Option<&str>,
            fence_plan_json: Option<&str>,
        ) -> Result<(), PortError> {
            self.inner.apply_target_fence(
                ns,
                target_ref,
                expected,
                pause_annotation,
                fenced_by,
                fence_plan_json,
            )
        }
        fn mark_target_scrub_completed(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            fenced_by: Option<&str>,
        ) -> Result<(), PortError> {
            self.inner
                .mark_target_scrub_completed(ns, target_ref, fenced_by)
        }
        fn unfence_and_restart_target(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            pause_annotation: &str,
            fenced_by: Option<&str>,
            restart_token: &str,
        ) -> Result<(), PortError> {
            self.inner.unfence_and_restart_target(
                ns,
                target_ref,
                pause_annotation,
                fenced_by,
                restart_token,
            )
        }
        fn bounce_target_pods(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            restart_token: &str,
        ) -> Result<(), PortError> {
            self.inner
                .bounce_target_pods(ns, target_ref, expected, restart_token)
        }
        fn circuit_break_target(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            pause_annotation: &str,
            owner: &str,
            generation: i64,
            allow_scale_zero: bool,
        ) -> Result<(), PortError> {
            if self.fail_circuit_break_once {
                self.fail_circuit_break_once = false;
                return Err(PortError::Transport("injected breaker RPC error".into()));
            }
            self.inner.circuit_break_target(
                ns,
                target_ref,
                expected,
                pause_annotation,
                owner,
                generation,
                allow_scale_zero,
            )
        }
        fn clear_circuit_breaker(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            pause_annotation: &str,
            expected_owner: &str,
            restart_token: &str,
        ) -> Result<(), PortError> {
            self.inner.clear_circuit_breaker(
                ns,
                target_ref,
                pause_annotation,
                expected_owner,
                restart_token,
            )
        }
        fn delete_object(
            &mut self,
            target_ns: &str,
            target_ref: &TargetRef,
            guard: &crate::port::ScrubTargetGuard,
            key: &ObjectKey,
            preconditions: &ObjectPreconditions,
        ) -> Result<(), PortError> {
            self.inner
                .delete_object(target_ns, target_ref, guard, key, preconditions)
        }
        fn strip_object_status(
            &mut self,
            target_ns: &str,
            target_ref: &TargetRef,
            guard: &crate::port::ScrubTargetGuard,
            key: &ObjectKey,
            rules: &[StatusStripRule],
            preconditions: &ObjectPreconditions,
        ) -> Result<(), PortError> {
            self.inner
                .strip_object_status(target_ns, target_ref, guard, key, rules, preconditions)
        }
    }

    let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "infra", "war");
    let mut inner = setup_cluster(AssayMode::Remediate);
    {
        let w = inner
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w");
        w.replicas = 3;
        w.write_war_active = true;
        w.contested_key = Some(svc_key.clone());
    }
    let mut cluster = BreakerFaultCluster {
        inner,
        fail_phase_status_once: Some(CupelPhase::CircuitBroken),
        fail_circuit_break_once: false,
    };
    let mut sb = InMemorySandboxBackend::default();
    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("fin");

    // Post-break status write conflicts, but write-ahead activeTargetLock ALREADY persisted.
    assert!(matches!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb),
        Err(PortError::Conflict(_))
    ));
    assert_eq!(
        cluster.inner.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
        0
    );
    let st_mid = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert!(st_mid.active_target_lock.is_some());

    // Retarget to missing Deployment and immediately delete Cupel -> original target restores to 3 replicas!
    let mut missing_target = sample_cupel(AssayMode::Remediate);
    missing_target.spec.target_ref.name = "missing-controller".into();
    cluster.inner.upsert_cupel(missing_target);
    cluster.inner.request_delete_cupel("minkgw-system", "cpl");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("finalize"),
        ReconcileOutcome::AwaitChange
    );
    assert!(
        cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .is_none()
    );
    let w_restored =
        &cluster.inner.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert_eq!(w_restored.replicas, 3);
    assert!(
        !w_restored
            .annotations
            .contains_key(CIRCUIT_BROKEN_ANNOTATION)
    );

    // Also test transient circuit_break_target failure retries from Remediating cleanly.
    let mut inner2 = setup_cluster(AssayMode::Remediate);
    {
        let w = inner2
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w");
        w.replicas = 3;
        w.write_war_active = true;
        w.contested_key = Some(svc_key);
    }
    let mut cluster2 = BreakerFaultCluster {
        inner: inner2,
        fail_phase_status_once: None,
        fail_circuit_break_once: true,
    };
    let mut sb2 = InMemorySandboxBackend::default();
    reconcile_cupel("minkgw-system", "cpl", &mut cluster2, &mut sb2).expect("fin");
    assert!(matches!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster2, &mut sb2),
        Err(PortError::Transport(_))
    ));
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster2, &mut sb2).expect("retry-cb"),
        ReconcileOutcome::AwaitChange
    );
    let st2 = cluster2
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st2.phase, CupelPhase::CircuitBroken);
    assert_eq!(
        cluster2.inner.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
        0
    );
}

#[test]
fn sibling_audit_cupel_recovers_after_breaker_owner_deletes_latch() {
    let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "infra", "war");
    let mut cluster = setup_cluster(AssayMode::Remediate);
    cluster.now_secs = 100;
    {
        let w = cluster
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w");
        w.replicas = 3;
        w.write_war_active = true;
        w.contested_key = Some(svc_key);
    }
    let mut audit_b = sample_cupel(AssayMode::Audit);
    audit_b.metadata.name = Some("cpl-b".into());
    cluster.upsert_cupel(audit_b);
    let mut sb = InMemorySandboxBackend::default();

    // Owner Cupel A (`cpl`) trips the circuit breaker.
    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("fin-a");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("cb-a"),
        ReconcileOutcome::AwaitChange
    );
    assert_eq!(
        cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
        0
    );

    // Sibling Audit Cupel B observes CircuitBroken without claiming A's target lock,
    // and schedules a bounded requeue so it recovers once A clears the latch.
    reconcile_cupel("minkgw-system", "cpl-b", &mut cluster, &mut sb).expect("fin-b");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl-b", &mut cluster, &mut sb).expect("obs-b"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    let st_b1 = cluster
        .get_cupel("minkgw-system", "cpl-b")
        .expect("get")
        .expect("b")
        .status
        .expect("st");
    assert_eq!(st_b1.phase, CupelPhase::CircuitBroken);
    assert!(st_b1.active_target_lock.is_none());

    // Resolve write war & delete owner Cupel A -> Deployment returns to 3 replicas with no latch.
    cluster
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .write_war_active = false;
    cluster.request_delete_cupel("minkgw-system", "cpl");
    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("del-a");
    assert_eq!(
        cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
        3
    );

    // After 500s, B reconciles, exits CircuitBroken, re-assays cleanly, and converges!
    cluster.now_secs += 500;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl-b", &mut cluster, &mut sb).expect("reassess-b"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    let st_b2 = cluster
        .get_cupel("minkgw-system", "cpl-b")
        .expect("get")
        .expect("b")
        .status
        .expect("st");
    assert_eq!(st_b2.phase, CupelPhase::Converged);
    assert!(st_b2.active_target_lock.is_none());
}

#[test]
fn kubebuilder_default_manager_and_comanaged_pod_labels_classify_accurately() {
    let myapp_gvr = GvrSelector::new("example.io", "v1", "myapps");
    let dep_gvr = GvrSelector::new("apps", "v1", "deployments");
    let rs_gvr = GvrSelector::new("apps", "v1", "replicasets");
    let pod_gvr = GvrSelector::core("v1", "pods");
    let cm_gvr = GvrSelector::core("v1", "configmaps");

    let myapp_key = ObjectKey::namespaced(myapp_gvr, "apps", "web");
    let dep_key = ObjectKey::namespaced(dep_gvr, "apps", "web-dep");
    let helm_cm_key = ObjectKey::namespaced(cm_gvr.clone(), "apps", "web-helm-cm");
    let stale_cm_key = ObjectKey::namespaced(cm_gvr.clone(), "apps", "web-stale-cm");
    let orphan_cm_key = ObjectKey::namespaced(cm_gvr, "apps", "gone-orphan-cm");
    let rs_key = ObjectKey::namespaced(rs_gvr, "apps", "web-dep-rs");
    let pod_key = ObjectKey::namespaced(pod_gvr, "apps", "web-dep-pod");

    let mut cluster = InMemoryCluster::default();
    let mut cpl = sample_cupel(AssayMode::Audit);
    cpl.metadata.namespace = Some("apps".into());
    cpl.spec.target_ref.name = "myapp-controller-manager".into();
    cpl.spec.status_strip.clear();
    cluster.upsert_cupel(cpl);
    cluster.workloads.insert(
        ("apps".into(), "myapp-controller-manager".into()),
        TargetWorkloadState {
            info: ControllerTargetInfo {
                deployment_name: "myapp-controller-manager".into(),
                namespace: "apps".into(),
                service_account: "myapp-controller-manager".into(),
                container_name: "manager".into(),
                served_versions: BTreeMap::from([(
                    ("example.io".into(), "myapps".into()),
                    "v1".into(),
                )]),
                rbac_rules: vec![
                    RbacRule {
                        api_groups: vec!["authentication.k8s.io".into()],
                        resources: vec!["tokenreviews".into()],
                        verbs: vec!["create".into()],
                        ..Default::default()
                    },
                    RbacRule {
                        api_groups: vec!["authorization.k8s.io".into()],
                        resources: vec!["subjectaccessreviews".into()],
                        verbs: vec!["create".into()],
                        ..Default::default()
                    },
                    RbacRule {
                        api_groups: vec!["scheduling.k8s.io".into()],
                        resources: vec!["priorityclasses".into()],
                        verbs: vec!["get".into(), "list".into(), "watch".into()],
                        ..Default::default()
                    },
                    RbacRule {
                        api_groups: vec!["example.io".into()],
                        resources: vec!["myapps".into()],
                        verbs: vec!["get".into(), "list".into(), "watch".into()],
                        ..Default::default()
                    },
                    RbacRule {
                        api_groups: vec!["apps".into()],
                        resources: vec!["deployments".into()],
                        verbs: vec![
                            "get".into(),
                            "list".into(),
                            "watch".into(),
                            "create".into(),
                            "delete".into(),
                        ],
                        ..Default::default()
                    },
                    RbacRule {
                        api_groups: vec!["apps".into()],
                        resources: vec!["replicasets".into()],
                        verbs: vec!["get".into(), "list".into(), "watch".into()],
                        ..Default::default()
                    },
                    RbacRule {
                        api_groups: vec!["".into()],
                        resources: vec!["pods".into(), "configmaps".into()],
                        verbs: vec![
                            "get".into(),
                            "list".into(),
                            "watch".into(),
                            "create".into(),
                            "patch".into(),
                            "delete".into(),
                        ],
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
            uid: "myapp-deploy-uid".into(),
            generation: 1,
            replicas: 1,
            fence_drain_pending: false,
            terminating_replicas: None,
            annotations: BTreeMap::new(),
            template_annotations: BTreeMap::new(),
            write_war_active: false,
            contested_key: None,
            rollout_pending: false,
            surge_replicas: 0,
            unavailable_replicas: 0,
        },
    );
    cluster.objects.insert(StoredObject::new(
        myapp_key,
        json!({"apiVersion": "example.io/v1", "kind": "MyApp", "metadata": {"name": "web", "namespace": "apps", "uid": "myapp-1"}}),
    ));
    cluster.objects.insert(StoredObject::new(
        dep_key,
        json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {
                "name": "web-dep",
                "namespace": "apps",
                "uid": "dep-1",
                "ownerReferences": [{"apiVersion": "example.io/v1", "kind": "MyApp", "name": "web", "uid": "myapp-1", "controller": true}],
                "managedFields": [{"manager": "manager", "fieldsV1": {"f:spec": {}}}]
            },
            "spec": {"replicas": 1}
        }),
    ));
    cluster.objects.insert(StoredObject::new(
        helm_cm_key,
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": "web-helm-cm",
                "namespace": "apps",
                "uid": "cm-helm-1",
                "ownerReferences": [{"apiVersion": "example.io/v1", "kind": "MyApp", "name": "web", "uid": "myapp-1", "controller": true}],
                "managedFields": [{"manager": "helm", "fieldsV1": {"f:data": {}}}]
            },
            "data": {"helm": "keep"}
        }),
    ));
    cluster.objects.insert(StoredObject::new(
        stale_cm_key.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": "web-stale-cm",
                "namespace": "apps",
                "uid": "cm-1",
                "ownerReferences": [{"apiVersion": "example.io/v1", "kind": "MyApp", "name": "web", "uid": "myapp-1", "controller": true}],
                "managedFields": [{"manager": "manager", "fieldsV1": {"f:data": {}}}]
            },
            "data": {"k": "v"}
        }),
    ));
    cluster.objects.insert(StoredObject::new(
        orphan_cm_key.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": "gone-orphan-cm",
                "namespace": "apps",
                "uid": "cm-2",
                "ownerReferences": [{"apiVersion": "example.io/v1", "kind": "MyApp", "name": "gone", "uid": "deleted-myapp", "controller": true}],
                "managedFields": [{"manager": "manager", "fieldsV1": {"f:data": {}}}]
            },
            "data": {"k": "orphan"}
        }),
    ));
    cluster.objects.insert(StoredObject::new(
        rs_key,
        json!({
            "apiVersion": "apps/v1",
            "kind": "ReplicaSet",
            "metadata": {
                "name": "web-dep-rs",
                "namespace": "apps",
                "uid": "rs-1",
                "ownerReferences": [{"apiVersion": "apps/v1", "kind": "Deployment", "name": "web-dep", "uid": "dep-1", "controller": true}],
                "managedFields": [{"manager": "kube-controller-manager"}]
            }
        }),
    ));
    cluster.objects.insert(StoredObject::new(
        pod_key.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "web-dep-pod",
                "namespace": "apps",
                "uid": "pod-1",
                "labels": {"pod-template-hash": "abc", "role": "worker"},
                "ownerReferences": [{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "web-dep-rs", "uid": "rs-1", "controller": true}],
                "managedFields": [
                    {"manager": "kube-controller-manager", "fieldsV1": {"f:metadata": {"f:labels": {"f:pod-template-hash": {}}}}},
                    {"manager": "manager", "fieldsV1": {"f:metadata": {"f:labels": {"f:role": {}}}}}
                ]
            }
        }),
    ));

    let mut sb = InMemorySandboxBackend::with_simulator(|req| {
        let myapp_key = ObjectKey::namespaced(
            GvrSelector::new("example.io", "v1", "myapps"),
            "apps",
            "web",
        );
        let dep_key = ObjectKey::namespaced(
            GvrSelector::new("apps", "v1", "deployments"),
            "apps",
            "web-dep",
        );
        let pod_key = ObjectKey::namespaced(GvrSelector::core("v1", "pods"), "apps", "web-dep-pod");
        let mut shadow = ClusterSnapshot {
            objects: req.seed.objects.clone(),
        };
        if let Some(myapp) = req.seed.objects.get(&myapp_key) {
            let uid = myapp.uid().unwrap_or("myapp-1");
            shadow.insert(StoredObject::new(
                dep_key,
                json!({
                    "apiVersion": "apps/v1",
                    "kind": "Deployment",
                    "metadata": {
                        "name": "web-dep",
                        "namespace": "apps",
                        "uid": "shadow-dep-1",
                        "ownerReferences": [{
                            "apiVersion": "example.io/v1",
                            "kind": "MyApp",
                            "name": "web",
                            "uid": uid,
                            "controller": true
                        }],
                        "managedFields": [{"manager": "manager", "fieldsV1": {"f:spec": {}}}]
                    },
                    "spec": {"replicas": 1}
                }),
            ));
        }
        if let Some(mut pod) = shadow.get(&pod_key).cloned() {
            if let Some(meta) = pod.raw.get_mut("metadata").and_then(|m| m.as_object_mut()) {
                let labels = meta
                    .entry("labels")
                    .or_insert_with(|| json!({}))
                    .as_object_mut()
                    .expect("labels map");
                labels.insert("role".into(), json!("worker"));
                let mfs = meta
                    .entry("managedFields")
                    .or_insert_with(|| json!([]))
                    .as_array_mut()
                    .expect("managedFields array");
                mfs.push(json!({
                    "manager": "manager",
                    "fieldsV1": {"f:metadata": {"f:labels": {"f:role": {}}}}
                }));
            }
            shadow.insert(pod);
        }
        ShadowPollStatus::Quiescent(shadow)
    });
    reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("fin");

    // Pass 1 learns "manager" and triggers 1-pass refinement because preserving the helm-managed
    // ConfigMap as an input changes the sanitized seed.
    assert_eq!(
        reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("refine"),
        ReconcileOutcome::RequeueImmediate
    );
    let st_refining = cluster
        .get_cupel("apps", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_refining.conditions[0].reason, "RefiningFieldManagers");
    assert_eq!(
        st_refining.observed_field_managers,
        vec!["manager".to_string()]
    );
    assert_eq!(
        st_refining.observed_managers_target_uid.as_deref(),
        Some("myapp-deploy-uid")
    );
    assert_eq!(st_refining.observed_managers_target_generation, Some(1));

    // Pass 2 completes with confirmed "manager", preserves helm ConfigMap and Pod, and catches ONLY the 2 ConfigMaps!
    assert_eq!(
        reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("assay"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    let st = cluster
        .get_cupel("apps", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st.phase, CupelPhase::Diverged);
    assert!(!st.discovery_has_unversioned_crd);
    assert_eq!(st.observed_field_managers, vec!["manager".to_string()]);
    assert_eq!(
        st.observed_managers_target_uid.as_deref(),
        Some("myapp-deploy-uid")
    );
    assert_eq!(st.observed_managers_target_generation, Some(1));
    let summary = st.last_assay.expect("summary");
    let diverged_keys: BTreeSet<ObjectKey> =
        summary.divergences.iter().map(|d| d.key.clone()).collect();
    assert_eq!(diverged_keys, BTreeSet::from([stale_cm_key, orphan_cm_key]));
    assert!(!diverged_keys.contains(&pod_key));
}

#[test]
fn concurrent_cupels_enforce_fence_and_breaker_mutual_exclusion_and_reassess_after_release() {
    let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
    let svc_gvr = GvrSelector::core("v1", "services");
    let route_key = ObjectKey::namespaced(route_gvr, "apps", "r");
    let orphan_key = ObjectKey::namespaced(svc_gvr, "infra", "leaked");

    let mut cluster = setup_cluster(AssayMode::Remediate);
    cluster.now_secs = 200;
    {
        let w = cluster
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w");
        w.replicas = 3;
        w.fence_drain_pending = true;
    }
    cluster.objects.insert(StoredObject::new(
        route_key.clone(),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1, "resourceVersion": "5"},
            "status": {"parents": [{"controllerName": "minkgw.io/gw"}]}
        }),
    ));
    cluster.objects.insert(StoredObject::new(
        orphan_key.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "leaked",
                "namespace": "infra",
                "uid": "svc-leaked-1",
                "resourceVersion": "7",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "TCPRoute",
                    "name": "deleted-route",
                    "uid": "gone-uid",
                    "controller": true
                }]
            },
            "spec": {"type": "ClusterIP"}
        }),
    ));

    let mut clean_shadow = ClusterSnapshot::default();
    clean_shadow.insert(StoredObject::new(
        route_key.clone(),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "uid": "r-uid-1", "generation": 1}
        }),
    ));
    let mut sb = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(clean_shadow)),
        ..Default::default()
    };

    // Cupel A places a scrub fence and stays mid-drain (fence_drain_pending = true).
    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("fin-a");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("fence-a"),
        ReconcileOutcome::RequeueImmediate
    );
    assert_eq!(
        cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())]
            .annotations
            .get(FENCED_BY_ANNOTATION)
            .map(String::as_str),
        Some("minkgw-system/cpl")
    );

    // Concurrent Cupel B sees recent write-war frames while A holds the fence:
    // B must wait cleanly instead of also setting circuit-broken-by=B.
    let war_frames: Vec<cupeler_core::quiescence::ObservationFrame> = [0u64, 1, 2, 3]
        .into_iter()
        .map(|offset| {
            let mgr = if offset % 2 == 0 {
                "minkgw-controller"
            } else {
                "rival-controller"
            };
            cupeler_core::quiescence::ObservationFrame {
                timestamp_secs: 200 + offset,
                versions: BTreeMap::from([(
                    route_key.clone(),
                    cupeler_core::quiescence::ObjectVersionSample {
                        generation: Some(1),
                        resource_version: format!("{}", 50 + offset),
                        last_manager: Some(mgr.into()),
                        field_owners: BTreeMap::from([("f:spec".into(), mgr.into())]),
                    },
                )]),
            }
        })
        .collect();
    cluster.custom_frames = Some(war_frames.clone());

    let mut cupel_b = sample_cupel(AssayMode::Remediate);
    cupel_b.metadata.name = Some("cpl-b".into());
    cluster.upsert_cupel(cupel_b);
    reconcile_cupel("minkgw-system", "cpl-b", &mut cluster, &mut sb).expect("fin-b");
    let b_wait = reconcile_cupel("minkgw-system", "cpl-b", &mut cluster, &mut sb).expect("wait-b");
    assert_eq!(b_wait, ReconcileOutcome::RequeueAfterSecs(30));

    let st_b_wait = cluster
        .get_cupel("minkgw-system", "cpl-b")
        .expect("get")
        .expect("b")
        .status
        .expect("st");
    assert_eq!(st_b_wait.phase, CupelPhase::WaitingProdQuiescent);
    assert_eq!(st_b_wait.conditions[0].reason, "WaitingSiblingFenceRelease");
    assert!(st_b_wait.active_target_lock.is_none());

    let w_mid = &cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert_eq!(
        w_mid
            .annotations
            .get(FENCED_BY_ANNOTATION)
            .map(String::as_str),
        Some("minkgw-system/cpl")
    );
    assert!(!w_mid.annotations.contains_key(CIRCUIT_BROKEN_ANNOTATION));
    assert!(!w_mid.annotations.contains_key(CIRCUIT_BROKEN_BY_ANNOTATION));

    // Direct Conflict during a concurrent race between status read and breaker/fence write
    // also tears down lock cleanly and enters WaitingSiblingTargetControl.
    struct ConcurrentConflictCluster {
        inner: InMemoryCluster,
        conflict_breaker: bool,
    }
    impl ClusterPort for ConcurrentConflictCluster {
        fn now_secs(&self) -> u64 {
            self.inner.now_secs()
        }
        fn get_cupel(&self, ns: &str, name: &str) -> Result<Option<Cupel>, PortError> {
            self.inner.get_cupel(ns, name)
        }
        fn patch_cupel_finalizers(
            &mut self,
            ns: &str,
            name: &str,
            rv: Option<&str>,
            fin: Vec<String>,
        ) -> Result<Cupel, PortError> {
            self.inner.patch_cupel_finalizers(ns, name, rv, fin)
        }
        fn update_cupel_status(
            &mut self,
            ns: &str,
            name: &str,
            rv: Option<&str>,
            st: CupelStatus,
        ) -> Result<Cupel, PortError> {
            self.inner.update_cupel_status(ns, name, rv, st)
        }
        fn inspect_target(
            &self,
            ns: &str,
            target_ref: &TargetRef,
        ) -> Result<ControllerTargetInfo, PortError> {
            self.inner.inspect_target(ns, target_ref)
        }
        fn target_workload_status(
            &self,
            ns: &str,
            target_ref: &TargetRef,
        ) -> Result<TargetWorkloadStatus, PortError> {
            self.inner.target_workload_status(ns, target_ref)
        }
        fn observation_frames(
            &self,
            ns: &str,
            target_ref: &TargetRef,
            fp: &DiscoveredFootprint,
            since: Option<u64>,
        ) -> Result<Vec<cupeler_core::quiescence::ObservationFrame>, PortError> {
            self.inner.observation_frames(ns, target_ref, fp, since)
        }
        fn snapshot_cluster(
            &self,
            fp: &DiscoveredFootprint,
            target_ns: &str,
        ) -> Result<ClusterSnapshot, PortError> {
            self.inner.snapshot_cluster(fp, target_ns)
        }
        fn apply_target_fence(
            &mut self,
            ns: &str,
            tr: &TargetRef,
            expected: &TargetExpectedRevision,
            pause: &str,
            by: Option<&str>,
            plan: Option<&str>,
        ) -> Result<(), PortError> {
            self.inner
                .apply_target_fence(ns, tr, expected, pause, by, plan)
        }
        fn mark_target_scrub_completed(
            &mut self,
            ns: &str,
            tr: &TargetRef,
            by: Option<&str>,
        ) -> Result<(), PortError> {
            self.inner.mark_target_scrub_completed(ns, tr, by)
        }
        fn unfence_and_restart_target(
            &mut self,
            ns: &str,
            tr: &TargetRef,
            pause: &str,
            by: Option<&str>,
            tok: &str,
        ) -> Result<(), PortError> {
            self.inner
                .unfence_and_restart_target(ns, tr, pause, by, tok)
        }
        fn bounce_target_pods(
            &mut self,
            ns: &str,
            tr: &TargetRef,
            expected: &TargetExpectedRevision,
            tok: &str,
        ) -> Result<(), PortError> {
            self.inner.bounce_target_pods(ns, tr, expected, tok)
        }
        fn circuit_break_target(
            &mut self,
            ns: &str,
            tr: &TargetRef,
            expected: &TargetExpectedRevision,
            pause: &str,
            owner: &str,
            gen_n: i64,
            scale: bool,
        ) -> Result<(), PortError> {
            if self.conflict_breaker {
                return Err(PortError::Conflict(
                    "concurrent sibling acquired fence".into(),
                ));
            }
            self.inner
                .circuit_break_target(ns, tr, expected, pause, owner, gen_n, scale)
        }
        fn clear_circuit_breaker(
            &mut self,
            ns: &str,
            tr: &TargetRef,
            pause: &str,
            owner: &str,
            tok: &str,
        ) -> Result<(), PortError> {
            self.inner.clear_circuit_breaker(ns, tr, pause, owner, tok)
        }
        fn delete_object(
            &mut self,
            target_ns: &str,
            tr: &TargetRef,
            guard: &crate::port::ScrubTargetGuard,
            key: &ObjectKey,
            pre: &ObjectPreconditions,
        ) -> Result<(), PortError> {
            self.inner.delete_object(target_ns, tr, guard, key, pre)
        }
        fn strip_object_status(
            &mut self,
            target_ns: &str,
            tr: &TargetRef,
            guard: &crate::port::ScrubTargetGuard,
            key: &ObjectKey,
            rules: &[StatusStripRule],
            pre: &ObjectPreconditions,
        ) -> Result<(), PortError> {
            self.inner
                .strip_object_status(target_ns, tr, guard, key, rules, pre)
        }
    }

    let mut race_cluster = ConcurrentConflictCluster {
        inner: setup_cluster(AssayMode::Remediate),
        conflict_breaker: true,
    };
    race_cluster.inner.now_secs = 200;
    race_cluster.inner.custom_frames = Some(war_frames.clone());
    reconcile_cupel("minkgw-system", "cpl", &mut race_cluster, &mut sb).expect("fin-race");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut race_cluster, &mut sb).expect("race"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    let st_race = race_cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("c")
        .status
        .expect("st");
    assert_eq!(st_race.phase, CupelPhase::WaitingProdQuiescent);
    assert_eq!(st_race.conditions[0].reason, "WaitingSiblingTargetControl");
    assert!(st_race.active_target_lock.is_none());

    // Drain completes -> Cupel A scrubs cleanly and unfences target back to 3 replicas.
    cluster
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .fence_drain_pending = false;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("scrub-a"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    assert!(cluster.objects.get(&orphan_key).is_none());
    let w_after_a = &cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert_eq!(w_after_a.replicas, 3);
    assert!(!w_after_a.annotations.contains_key(FENCED_BY_ANNOTATION));

    // After A releases its fence, B reassesses the write war and acquires circuit-breaker cleanly.
    cluster.custom_frames = Some(
        [0u64, 1, 2, 3]
            .into_iter()
            .map(|offset| {
                let mgr = if offset % 2 == 0 {
                    "minkgw-controller"
                } else {
                    "rival-controller"
                };
                cupeler_core::quiescence::ObservationFrame {
                    timestamp_secs: 250 + offset,
                    versions: BTreeMap::from([(
                        route_key.clone(),
                        cupeler_core::quiescence::ObjectVersionSample {
                            generation: Some(1),
                            resource_version: format!("{}", 60 + offset),
                            last_manager: Some(mgr.into()),
                            field_owners: BTreeMap::from([("f:spec".into(), mgr.into())]),
                        },
                    )]),
                }
            })
            .collect(),
    );
    cluster.now_secs = 260;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl-b", &mut cluster, &mut sb).expect("break-b"),
        ReconcileOutcome::AwaitChange
    );
    let w_after_b = &cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert_eq!(w_after_b.replicas, 0);
    assert_eq!(
        w_after_b
            .annotations
            .get(CIRCUIT_BROKEN_BY_ANNOTATION)
            .map(String::as_str),
        Some("minkgw-system/cpl-b")
    );
    assert_eq!(
        w_after_b
            .annotations
            .get(PRE_FENCE_REPLICAS_ANNOTATION)
            .map(String::as_str),
        Some("3")
    );
}

#[test]
fn surge_rollout_blocks_assay_until_old_replicaset_scales_down() {
    let mut cluster = setup_cluster(AssayMode::Audit);
    cluster
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .surge_replicas = 1;
    let mut sb = InMemorySandboxBackend::default();

    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("surge-wait"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    assert_eq!(sb.total_provisioned, 0);
    let st_wait = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("c")
        .status
        .expect("st");
    assert_eq!(st_wait.phase, CupelPhase::WaitingProdQuiescent);
    assert_eq!(st_wait.conditions[0].reason, "WaitingTargetRollout");

    // Old ReplicaSet scales down (`status.replicas == spec.replicas`): assay proceeds and converges.
    cluster
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .surge_replicas = 0;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("converge"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    assert_eq!(sb.total_provisioned, 1);
    let st_done = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("c")
        .status
        .expect("st");
    assert_eq!(st_done.phase, CupelPhase::Converged);
}

#[test]
fn shared_kubebuilder_manager_preserves_root_input_spec_and_foreign_operator_configmap_in_remediate()
 {
    let myapp_gvr = GvrSelector::new("example.io", "v1", "myapps");
    let dep_gvr = GvrSelector::new("apps", "v1", "deployments");
    let cm_gvr = GvrSelector::core("v1", "configmaps");

    let myapp_key = ObjectKey::namespaced(myapp_gvr, "apps", "platform-app");
    let dep_key = ObjectKey::namespaced(dep_gvr, "apps", "platform-app-dep");
    let other_owner_key = ObjectKey::namespaced(
        GvrSelector::new("other.io", "v1", "otherapps"),
        "team-b",
        "other-app",
    );
    let foreign_cm_key = ObjectKey::namespaced(cm_gvr, "team-b", "other-cm");

    let mut cluster = InMemoryCluster::default();
    let mut cpl = sample_cupel(AssayMode::Remediate);
    cpl.metadata.namespace = Some("apps".into());
    cpl.spec.target_ref.name = "myapp-controller-manager".into();
    cpl.spec.status_strip.clear();
    cluster.upsert_cupel(cpl);
    cluster.workloads.insert(
        ("apps".into(), "myapp-controller-manager".into()),
        TargetWorkloadState {
            info: ControllerTargetInfo {
                deployment_name: "myapp-controller-manager".into(),
                namespace: "apps".into(),
                service_account: "myapp-controller-manager".into(),
                container_name: "manager".into(),
                served_versions: BTreeMap::from([(
                    ("example.io".into(), "myapps".into()),
                    "v1".into(),
                )]),
                rbac_rules: vec![
                    RbacRule {
                        api_groups: vec!["example.io".into()],
                        resources: vec!["myapps".into()],
                        verbs: vec![
                            "get".into(),
                            "list".into(),
                            "watch".into(),
                            "update".into(),
                            "patch".into(),
                        ],
                        ..Default::default()
                    },
                    RbacRule {
                        api_groups: vec!["apps".into()],
                        resources: vec!["deployments".into()],
                        verbs: vec![
                            "get".into(),
                            "list".into(),
                            "watch".into(),
                            "create".into(),
                            "delete".into(),
                        ],
                        ..Default::default()
                    },
                    RbacRule {
                        api_groups: vec!["".into()],
                        resources: vec!["configmaps".into()],
                        verbs: vec![
                            "get".into(),
                            "list".into(),
                            "watch".into(),
                            "create".into(),
                            "patch".into(),
                            "delete".into(),
                        ],
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
            uid: "myapp-deploy-uid".into(),
            generation: 1,
            replicas: 1,
            fence_drain_pending: false,
            terminating_replicas: None,
            annotations: BTreeMap::new(),
            template_annotations: BTreeMap::new(),
            write_war_active: false,
            contested_key: None,
            rollout_pending: false,
            surge_replicas: 0,
            unavailable_replicas: 0,
        },
    );
    // Root input created by a platform kubebuilder operator with `"manager"` owning `spec.replicas`.
    cluster.objects.insert(StoredObject::new(
        myapp_key,
        json!({
            "apiVersion": "example.io/v1",
            "kind": "MyApp",
            "metadata": {
                "name": "platform-app",
                "namespace": "apps",
                "uid": "myapp-1",
                "managedFields": [{"manager": "manager", "fieldsV1": {"f:spec": {"f:replicas": {}}}}]
            },
            "spec": {"replicas": 2}
        }),
    ));
    cluster.objects.insert(StoredObject::new(
        dep_key.clone(),
        json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {
                "name": "platform-app-dep",
                "namespace": "apps",
                "uid": "dep-1",
                "ownerReferences": [{"apiVersion": "example.io/v1", "kind": "MyApp", "name": "platform-app", "uid": "myapp-1", "controller": true}],
                "managedFields": [{"manager": "manager", "fieldsV1": {"f:spec": {"f:replicas": {}}}}]
            },
            "spec": {"replicas": 2}
        }),
    ));
    cluster.objects.insert(StoredObject::new(
        other_owner_key,
        json!({
            "apiVersion": "other.io/v1",
            "kind": "OtherApp",
            "metadata": {"name": "other-app", "namespace": "team-b", "uid": "other-uid-1"}
        }),
    ));
    // Another kubebuilder operator's ConfigMap in team-b written as `"manager"`.
    cluster.objects.insert(StoredObject::new(
        foreign_cm_key.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": "other-cm",
                "namespace": "team-b",
                "uid": "cm-foreign-1",
                "ownerReferences": [{"apiVersion": "other.io/v1", "kind": "OtherApp", "name": "other-app", "uid": "other-uid-1", "controller": true}],
                "managedFields": [{"manager": "manager", "fieldsV1": {"f:data": {"f:k": {}}}}]
            },
            "data": {"k": "v"}
        }),
    ));

    let mut sb = InMemorySandboxBackend::with_simulator(|req| {
        let myapp_key = ObjectKey::namespaced(
            GvrSelector::new("example.io", "v1", "myapps"),
            "apps",
            "platform-app",
        );
        let dep_key = ObjectKey::namespaced(
            GvrSelector::new("apps", "v1", "deployments"),
            "apps",
            "platform-app-dep",
        );
        let mut shadow = ClusterSnapshot {
            objects: req.seed.objects.clone(),
        };
        if let Some(myapp) = req.seed.objects.get(&myapp_key)
            && let Some(replicas) = myapp.raw.pointer("/spec/replicas").and_then(|v| v.as_i64())
        {
            let uid = myapp.uid().unwrap_or("myapp-1");
            shadow.insert(StoredObject::new(
                dep_key,
                json!({
                    "apiVersion": "apps/v1",
                    "kind": "Deployment",
                    "metadata": {
                        "name": "platform-app-dep",
                        "namespace": "apps",
                        "uid": "shadow-dep-1",
                        "ownerReferences": [{
                            "apiVersion": "example.io/v1",
                            "kind": "MyApp",
                            "name": "platform-app",
                            "uid": uid,
                            "controller": true
                        }],
                        "managedFields": [{"manager": "manager", "fieldsV1": {"f:spec": {"f:replicas": {}}}}]
                    },
                    "spec": {"replicas": replicas}
                }),
            ));
        }
        ShadowPollStatus::Quiescent(shadow)
    });
    reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("fin");
    assert_eq!(
        reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("assay"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    let st = cluster
        .get_cupel("apps", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st.phase, CupelPhase::Converged);
    assert_eq!(st.observed_field_managers, vec!["manager".to_string()]);
    assert!(cluster.objects.get(&dep_key).is_some());
    assert!(cluster.objects.get(&foreign_cm_key).is_some());
    assert_eq!(sb.total_provisioned, 1);
}

#[test]
fn kubelet_heartbeat_during_settling_shadow_is_not_learned_as_target_manager() {
    let myapp_gvr = GvrSelector::new("example.io", "v1", "myapps");
    let dep_gvr = GvrSelector::new("apps", "v1", "deployments");
    let node_gvr = GvrSelector::core("v1", "nodes");

    let myapp_key = ObjectKey::namespaced(myapp_gvr, "apps", "web");
    let dep_key = ObjectKey::namespaced(dep_gvr, "apps", "web-dep");
    let node_key = ObjectKey::cluster(node_gvr, "worker-1");

    let mut cluster = InMemoryCluster::default();
    let mut cpl = sample_cupel(AssayMode::Audit);
    cpl.metadata.namespace = Some("apps".into());
    cpl.spec.target_ref.name = "myapp-controller-manager".into();
    cpl.spec.status_strip.clear();
    cluster.upsert_cupel(cpl);
    cluster.workloads.insert(
        ("apps".into(), "myapp-controller-manager".into()),
        TargetWorkloadState {
            info: ControllerTargetInfo {
                deployment_name: "myapp-controller-manager".into(),
                namespace: "apps".into(),
                service_account: "myapp-controller-manager".into(),
                container_name: "manager".into(),
                served_versions: BTreeMap::from([(
                    ("example.io".into(), "myapps".into()),
                    "v1".into(),
                )]),
                rbac_rules: vec![
                    RbacRule {
                        api_groups: vec!["example.io".into()],
                        resources: vec!["myapps".into()],
                        verbs: vec!["get".into(), "list".into(), "watch".into()],
                        ..Default::default()
                    },
                    RbacRule {
                        api_groups: vec!["apps".into()],
                        resources: vec!["deployments".into()],
                        verbs: vec![
                            "get".into(),
                            "list".into(),
                            "watch".into(),
                            "create".into(),
                            "delete".into(),
                        ],
                        ..Default::default()
                    },
                    RbacRule {
                        api_groups: vec!["".into()],
                        resources: vec!["nodes".into()],
                        verbs: vec!["get".into(), "list".into(), "watch".into(), "patch".into()],
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
            uid: "myapp-deploy-uid".into(),
            generation: 1,
            replicas: 1,
            fence_drain_pending: false,
            terminating_replicas: None,
            annotations: BTreeMap::new(),
            template_annotations: BTreeMap::new(),
            write_war_active: false,
            contested_key: None,
            rollout_pending: false,
            surge_replicas: 0,
            unavailable_replicas: 0,
        },
    );
    cluster.objects.insert(StoredObject::new(
        myapp_key,
        json!({"apiVersion": "example.io/v1", "kind": "MyApp", "metadata": {"name": "web", "namespace": "apps", "uid": "myapp-1"}}),
    ));
    cluster.objects.insert(StoredObject::new(
        dep_key,
        json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {
                "name": "web-dep",
                "namespace": "apps",
                "uid": "dep-1",
                "ownerReferences": [{"apiVersion": "example.io/v1", "kind": "MyApp", "name": "web", "uid": "myapp-1", "controller": true}],
                "managedFields": [{"manager": "manager", "fieldsV1": {"f:spec": {}}}]
            },
            "spec": {"replicas": 1}
        }),
    ));
    cluster.objects.insert(StoredObject::new(
        node_key.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": {
                "name": "worker-1",
                "uid": "node-1",
                "labels": {"kubernetes.io/hostname": "worker-1"},
                "managedFields": [
                    {
                        "manager": "kubelet",
                        "operation": "Update",
                        "apiVersion": "v1",
                        "time": "2026-12-15T00:00:00Z",
                        "fieldsType": "FieldsV1",
                        "fieldsV1": {"f:metadata": {"f:labels": {"f:kubernetes.io/hostname": {}}}}
                    },
                    {
                        "manager": "kubelet",
                        "operation": "Update",
                        "apiVersion": "v1",
                        "subresource": "status",
                        "time": "2026-12-15T00:00:00Z",
                        "fieldsType": "FieldsV1",
                        "fieldsV1": {"f:status": {"f:conditions": {}}}
                    }
                ]
            },
            "status": {"conditions": [{"type": "Ready", "status": "True", "lastHeartbeatTime": "2026-12-15T00:00:00Z"}]}
        }),
    ));

    let mut sb = InMemorySandboxBackend::with_simulator(|req| {
        let myapp_key = ObjectKey::namespaced(
            GvrSelector::new("example.io", "v1", "myapps"),
            "apps",
            "web",
        );
        let dep_key = ObjectKey::namespaced(
            GvrSelector::new("apps", "v1", "deployments"),
            "apps",
            "web-dep",
        );
        let mut shadow = ClusterSnapshot {
            objects: req.seed.objects.clone(),
        };
        if let Some(myapp) = req.seed.objects.get(&myapp_key) {
            let uid = myapp.uid().unwrap_or("myapp-1");
            shadow.insert(StoredObject::new(
                dep_key,
                json!({
                    "apiVersion": "apps/v1",
                    "kind": "Deployment",
                    "metadata": {
                        "name": "web-dep",
                        "namespace": "apps",
                        "uid": "shadow-dep-1",
                        "ownerReferences": [{
                            "apiVersion": "example.io/v1",
                            "kind": "MyApp",
                            "name": "web",
                            "uid": uid,
                            "controller": true
                        }],
                        "managedFields": [{"manager": "manager", "fieldsV1": {"f:spec": {}}}]
                    },
                    "spec": {"replicas": 1}
                }),
            ));
        }
        ShadowPollStatus::Quiescent(shadow)
    });
    sb.start_settling = true;
    reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("fin");
    assert_eq!(
        reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("boot"),
        ReconcileOutcome::RequeueAfterSecs(7)
    );

    // Simulate a kubelet heartbeat in live prod while shadow is settling (digest remains equal).
    cluster.objects.insert(StoredObject::new(
        node_key.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": {
                "name": "worker-1",
                "uid": "node-1",
                "labels": {"kubernetes.io/hostname": "worker-1"},
                "managedFields": [
                    {
                        "manager": "kubelet",
                        "operation": "Update",
                        "apiVersion": "v1",
                        "time": "2026-12-15T00:05:00Z",
                        "fieldsType": "FieldsV1",
                        "fieldsV1": {"f:metadata": {"f:labels": {"f:kubernetes.io/hostname": {}}}}
                    },
                    {
                        "manager": "kubelet",
                        "operation": "Update",
                        "apiVersion": "v1",
                        "subresource": "status",
                        "time": "2026-12-15T00:05:00Z",
                        "fieldsType": "FieldsV1",
                        "fieldsV1": {"f:status": {"f:conditions": {}}}
                    }
                ]
            },
            "status": {"conditions": [{"type": "Ready", "status": "True", "lastHeartbeatTime": "2026-12-15T00:05:00Z"}]}
        }),
    ));

    sb.advance_all();
    assert_eq!(
        reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("finish"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    let st = cluster
        .get_cupel("apps", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st.phase, CupelPhase::Converged);
    assert_eq!(st.observed_field_managers, vec!["manager".to_string()]);
    assert!(!st.observed_field_managers.contains(&"kubelet".to_string()));
    assert!(cluster.objects.get(&node_key).is_some());
}

#[test]
fn periodic_scheduled_assays_reuse_observed_managers_in_single_sandbox_and_reset_on_new_target_generation()
 {
    let myapp_gvr = GvrSelector::new("example.io", "v1", "myapps");
    let myapp_key = ObjectKey::namespaced(myapp_gvr, "apps", "web");

    let mut cluster = InMemoryCluster {
        now_secs: 100,
        ..Default::default()
    };
    let mut cpl = sample_cupel(AssayMode::Audit);
    cpl.metadata.namespace = Some("apps".into());
    cpl.spec.target_ref.name = "custom-op-deploy".into();
    cpl.spec.status_strip.clear();
    cluster.upsert_cupel(cpl);
    cluster.workloads.insert(
        ("apps".into(), "custom-op-deploy".into()),
        TargetWorkloadState {
            info: ControllerTargetInfo {
                deployment_name: "custom-op-deploy".into(),
                namespace: "apps".into(),
                service_account: "custom-op-sa".into(),
                container_name: "op".into(),
                served_versions: BTreeMap::from([(
                    ("example.io".into(), "myapps".into()),
                    "v1".into(),
                )]),
                rbac_rules: vec![RbacRule {
                    api_groups: vec!["example.io".into()],
                    resources: vec!["myapps".into()],
                    verbs: vec!["get".into(), "list".into(), "watch".into(), "patch".into()],
                    ..Default::default()
                }],
                ..Default::default()
            },
            uid: "deploy-uid-1".into(),
            generation: 1,
            replicas: 1,
            fence_drain_pending: false,
            terminating_replicas: None,
            annotations: BTreeMap::new(),
            template_annotations: BTreeMap::new(),
            write_war_active: false,
            contested_key: None,
            rollout_pending: false,
            surge_replicas: 0,
            unavailable_replicas: 0,
        },
    );
    cluster.objects.insert(StoredObject::new(
        myapp_key.clone(),
        json!({
            "apiVersion": "example.io/v1",
            "kind": "MyApp",
            "metadata": {
                "name": "web",
                "namespace": "apps",
                "uid": "myapp-1",
                "labels": {"example.io/reconciled": "true"},
                "managedFields": [{
                    "manager": "myapp-reconciler-v1",
                    "operation": "Apply",
                    "apiVersion": "example.io/v1",
                    "time": "2026-12-15T00:00:00Z",
                    "fieldsType": "FieldsV1",
                    "fieldsV1": {"f:metadata": {"f:labels": {"f:example.io/reconciled": {}}}}
                }]
            }
        }),
    ));

    let manager_name = Arc::new(Mutex::new("myapp-reconciler-v1".to_string()));
    let manager_name_sim = Arc::clone(&manager_name);
    let mut sb = InMemorySandboxBackend::with_simulator(move |req| {
        let mgr = manager_name_sim.lock().expect("lock").clone();
        let myapp_key = ObjectKey::namespaced(
            GvrSelector::new("example.io", "v1", "myapps"),
            "apps",
            "web",
        );
        let mut shadow = ClusterSnapshot {
            objects: req.seed.objects.clone(),
        };
        if let Some(mut myapp) = shadow.get(&myapp_key).cloned() {
            if let Some(meta) = myapp
                .raw
                .get_mut("metadata")
                .and_then(|m| m.as_object_mut())
            {
                meta.entry("labels")
                    .or_insert_with(|| json!({}))
                    .as_object_mut()
                    .expect("labels")
                    .insert("example.io/reconciled".into(), json!("true"));
                let mfs = meta
                    .entry("managedFields")
                    .or_insert_with(|| json!([]))
                    .as_array_mut()
                    .expect("managedFields");
                mfs.retain(|e| e.get("manager").and_then(|v| v.as_str()) != Some(mgr.as_str()));
                mfs.push(json!({
                    "manager": mgr,
                    "operation": "Apply",
                    "apiVersion": "example.io/v1",
                    "time": "2026-12-15T00:01:00Z",
                    "fieldsType": "FieldsV1",
                    "fieldsV1": {"f:metadata": {"f:labels": {"f:example.io/reconciled": {}}}}
                }));
            }
            shadow.insert(myapp);
        }
        ShadowPollStatus::Quiescent(shadow)
    });
    reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("fin");

    // Initial assay: Pass 1 learns "myapp-reconciler-v1" and triggers 1-pass refinement;
    // Pass 2 converges cleanly (2 sandboxes total).
    assert_eq!(
        reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("pass1"),
        ReconcileOutcome::RequeueImmediate
    );
    assert_eq!(
        reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("pass2"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    let mut st = cluster
        .get_cupel("apps", "cpl")
        .expect("get")
        .expect("c")
        .status
        .expect("st");
    assert_eq!(st.phase, CupelPhase::Converged);
    assert_eq!(st.assay_run_counter, 2);
    assert_eq!(sb.total_provisioned, 2);
    assert_eq!(
        st.observed_field_managers,
        vec!["myapp-reconciler-v1".to_string()]
    );
    assert_eq!(
        st.observed_managers_target_uid.as_deref(),
        Some("deploy-uid-1")
    );
    assert_eq!(st.observed_managers_target_generation, Some(1));

    // Three consecutive scheduled assays with unchanged target UID & generation each boot
    // exactly 1 sandbox and increment `assay_run_counter` by 1.
    for cycle in 1..=3u64 {
        cluster.now_secs = st.next_assay_at_secs.expect("deadline");
        assert_eq!(
            reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("scheduled"),
            ReconcileOutcome::RequeueAfterSecs(300)
        );
        st = cluster
            .get_cupel("apps", "cpl")
            .expect("get")
            .expect("c")
            .status
            .expect("st");
        assert_eq!(st.phase, CupelPhase::Converged);
        assert_eq!(st.assay_run_counter, 2 + cycle);
        assert_eq!(sb.total_provisioned, usize::try_from(2 + cycle).expect("u"));
        assert_eq!(
            st.observed_field_managers,
            vec!["myapp-reconciler-v1".to_string()]
        );
    }

    // Rolling out a new target image (generation = 2, new field manager "myapp-reconciler-v2")
    // invalidates cached v1 managers and re-learns cleanly.
    cluster
        .workloads
        .get_mut(&("apps".into(), "custom-op-deploy".into()))
        .expect("w")
        .generation = 2;
    *manager_name.lock().expect("lock") = "myapp-reconciler-v2".into();
    cluster.objects.insert(StoredObject::new(
        myapp_key,
        json!({
            "apiVersion": "example.io/v1",
            "kind": "MyApp",
            "metadata": {
                "name": "web",
                "namespace": "apps",
                "uid": "myapp-1",
                "labels": {"example.io/reconciled": "true"},
                "managedFields": [{
                    "manager": "myapp-reconciler-v2",
                    "operation": "Apply",
                    "apiVersion": "example.io/v1",
                    "time": "2026-12-15T00:00:00Z",
                    "fieldsType": "FieldsV1",
                    "fieldsV1": {"f:metadata": {"f:labels": {"f:example.io/reconciled": {}}}}
                }]
            }
        }),
    ));
    cluster.now_secs = st.next_assay_at_secs.expect("deadline");
    assert_eq!(
        reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("v2-pass1"),
        ReconcileOutcome::RequeueImmediate
    );
    assert_eq!(
        reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("v2-pass2"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    let st_v2 = cluster
        .get_cupel("apps", "cpl")
        .expect("get")
        .expect("c")
        .status
        .expect("st");
    assert_eq!(st_v2.phase, CupelPhase::Converged);
    assert_eq!(
        st_v2.observed_field_managers,
        vec!["myapp-reconciler-v2".to_string()]
    );
    assert_eq!(
        st_v2.observed_managers_target_uid.as_deref(),
        Some("deploy-uid-1")
    );
    assert_eq!(st_v2.observed_managers_target_generation, Some(2));
}

#[test]
fn separate_creator_and_patcher_managers_detect_comanaged_drift_without_global_ownership() {
    let svc_gvr = GvrSelector::core("v1", "services");
    let child_svc_key = ObjectKey::namespaced(svc_gvr.clone(), "apps", "child-svc");
    let shared_svc_key = ObjectKey::namespaced(svc_gvr.clone(), "apps", "shared-svc");
    let foreign_svc_key = ObjectKey::namespaced(svc_gvr.clone(), "apps", "foreign-svc");

    let mut cluster = InMemoryCluster::default();
    let mut cpl = sample_cupel(AssayMode::Audit);
    cpl.metadata.namespace = Some("apps".into());
    cpl.spec.target_ref.name = "dual-op-controller".into();
    cpl.spec.status_strip.clear();
    cpl.spec.discovery.extra_child_selectors = vec![ChildSelector {
        gvr: svc_gvr,
        namespace: Some("apps".into()),
        match_labels: BTreeMap::from([("managed-by".into(), "dual-op".into())]),
    }];
    cluster.upsert_cupel(cpl);
    cluster.workloads.insert(
        ("apps".into(), "dual-op-controller".into()),
        TargetWorkloadState {
            info: ControllerTargetInfo {
                deployment_name: "dual-op-controller".into(),
                namespace: "apps".into(),
                service_account: "dual-op-sa".into(),
                container_name: "manager".into(),
                rbac_rules: vec![RbacRule {
                    api_groups: vec!["".into()],
                    resources: vec!["services".into()],
                    verbs: vec![
                        "get".into(),
                        "list".into(),
                        "watch".into(),
                        "create".into(),
                        "patch".into(),
                        "delete".into(),
                    ],
                    ..Default::default()
                }],
                ..Default::default()
            },
            uid: "dual-op-uid".into(),
            generation: 1,
            replicas: 1,
            fence_drain_pending: false,
            terminating_replicas: None,
            annotations: BTreeMap::new(),
            template_annotations: BTreeMap::new(),
            write_war_active: false,
            contested_key: None,
            rollout_pending: false,
            surge_replicas: 0,
            unavailable_replicas: 0,
        },
    );
    cluster.objects.insert(StoredObject::new(
        child_svc_key,
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "child-svc",
                "namespace": "apps",
                "uid": "prod-child-1",
                "labels": {"managed-by": "dual-op"},
                "managedFields": [{
                    "manager": "svc-creator",
                    "operation": "Apply",
                    "apiVersion": "v1",
                    "fieldsType": "FieldsV1",
                    "fieldsV1": {"f:spec": {"f:type": {}}}
                }]
            },
            "spec": {"type": "ClusterIP"}
        }),
    ));
    cluster.objects.insert(StoredObject::new(
        shared_svc_key.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "shared-svc",
                "namespace": "apps",
                "uid": "prod-shared-1",
                "labels": {"app": "shared"}
            },
            "spec": {"type": "ClusterIP"}
        }),
    ));
    // Unrelated Service carrying `label-patcher` in prod that the shadow never touches:
    // keeping patcher evidence object-local avoids stripping or flagging this Service.
    cluster.objects.insert(StoredObject::new(
        foreign_svc_key.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "foreign-svc",
                "namespace": "apps",
                "uid": "prod-foreign-1",
                "labels": {"foreign": "keep"},
                "managedFields": [{
                    "manager": "label-patcher",
                    "operation": "Apply",
                    "apiVersion": "v1",
                    "fieldsType": "FieldsV1",
                    "fieldsV1": {"f:metadata": {"f:labels": {"f:foreign": {}}}}
                }]
            },
            "spec": {"type": "ClusterIP"}
        }),
    ));

    let mut sb = InMemorySandboxBackend::with_simulator(|req| {
        let svc_gvr = GvrSelector::core("v1", "services");
        let child_svc_key = ObjectKey::namespaced(svc_gvr.clone(), "apps", "child-svc");
        let shared_svc_key = ObjectKey::namespaced(svc_gvr, "apps", "shared-svc");

        let mut shadow = ClusterSnapshot {
            objects: req.seed.objects.clone(),
        };
        // Recreate selector-matched child Service identically as `svc-creator`.
        shadow.insert(StoredObject::new(
            child_svc_key,
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "child-svc",
                    "namespace": "apps",
                    "uid": "shadow-child-1",
                    "labels": {"managed-by": "dual-op"},
                    "managedFields": [{
                        "manager": "svc-creator",
                        "operation": "Apply",
                        "apiVersion": "v1",
                        "fieldsType": "FieldsV1",
                        "fieldsV1": {"f:spec": {"f:type": {}}}
                    }]
                },
                "spec": {"type": "ClusterIP"}
            }),
        ));
        // Patch `metadata.labels.synced = "true"` onto `shared-svc` via SSA as `label-patcher`.
        if let Some(mut shared) = shadow.get(&shared_svc_key).cloned() {
            if let Some(meta) = shared
                .raw
                .get_mut("metadata")
                .and_then(|m| m.as_object_mut())
            {
                meta.entry("labels")
                    .or_insert_with(|| json!({}))
                    .as_object_mut()
                    .expect("labels")
                    .insert("synced".into(), json!("true"));
                meta.entry("managedFields")
                    .or_insert_with(|| json!([]))
                    .as_array_mut()
                    .expect("managedFields")
                    .push(json!({
                        "manager": "label-patcher",
                        "operation": "Apply",
                        "apiVersion": "v1",
                        "fieldsType": "FieldsV1",
                        "fieldsV1": {"f:metadata": {"f:labels": {"f:synced": {}}}}
                    }));
            }
            shadow.insert(shared);
        }
        ShadowPollStatus::Quiescent(shadow)
    });
    sb.start_settling = true;
    reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("fin");
    assert_eq!(
        reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("boot"),
        ReconcileOutcome::RequeueAfterSecs(7)
    );
    sb.advance_all();
    assert_eq!(
        reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("finish"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );

    let st = cluster
        .get_cupel("apps", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st.phase, CupelPhase::Diverged);
    // Creation evidence stays scoped to `svc-creator` (not granting `label-patcher` cluster-wide ownership).
    assert_eq!(st.observed_field_managers, vec!["svc-creator".to_string()]);
    let summary = st.last_assay.expect("summary");
    assert_eq!(summary.divergences.len(), 1);
    assert_eq!(summary.divergences[0].key, shared_svc_key);
    assert_eq!(
        summary.divergences[0].kind,
        cupeler_types::DivergenceKind::SpecMismatch
    );
    assert_ne!(summary.divergences[0].key, foreign_svc_key);
}

#[test]
fn target_mutation_write_boundary_swap_returns_conflict_and_leaves_replacement_untouched() {
    #[derive(Clone, Copy)]
    enum SwapBoundary {
        Fence,
        CircuitBreak,
        Bounce,
    }

    struct SwapAtWriteBoundaryCluster {
        inner: InMemoryCluster,
        boundary: SwapBoundary,
        swapped: bool,
    }

    impl SwapAtWriteBoundaryCluster {
        fn swap_target(&mut self, ns: &str, name: &str) {
            if self.swapped {
                return;
            }
            self.swapped = true;
            if let Some(w) = self.inner.workloads.get_mut(&(ns.into(), name.into())) {
                w.uid = "deploy-uid-replacement".into();
                w.generation = 1;
                w.replicas = 2;
                w.annotations.clear();
                w.template_annotations.clear();
            }
        }
    }

    impl ClusterPort for SwapAtWriteBoundaryCluster {
        fn now_secs(&self) -> u64 {
            self.inner.now_secs()
        }
        fn get_cupel(&self, ns: &str, name: &str) -> Result<Option<Cupel>, PortError> {
            self.inner.get_cupel(ns, name)
        }
        fn patch_cupel_finalizers(
            &mut self,
            ns: &str,
            name: &str,
            rv: Option<&str>,
            fin: Vec<String>,
        ) -> Result<Cupel, PortError> {
            self.inner.patch_cupel_finalizers(ns, name, rv, fin)
        }
        fn update_cupel_status(
            &mut self,
            ns: &str,
            name: &str,
            rv: Option<&str>,
            st: CupelStatus,
        ) -> Result<Cupel, PortError> {
            self.inner.update_cupel_status(ns, name, rv, st)
        }
        fn inspect_target(
            &self,
            ns: &str,
            target_ref: &TargetRef,
        ) -> Result<ControllerTargetInfo, PortError> {
            self.inner.inspect_target(ns, target_ref)
        }
        fn target_workload_status(
            &self,
            ns: &str,
            target_ref: &TargetRef,
        ) -> Result<TargetWorkloadStatus, PortError> {
            self.inner.target_workload_status(ns, target_ref)
        }
        fn observation_frames(
            &self,
            ns: &str,
            target_ref: &TargetRef,
            footprint: &DiscoveredFootprint,
            since_ts: Option<u64>,
        ) -> Result<Vec<cupeler_core::quiescence::ObservationFrame>, PortError> {
            self.inner
                .observation_frames(ns, target_ref, footprint, since_ts)
        }
        fn snapshot_cluster(
            &self,
            footprint: &DiscoveredFootprint,
            target_ns: &str,
        ) -> Result<ClusterSnapshot, PortError> {
            self.inner.snapshot_cluster(footprint, target_ns)
        }
        fn apply_target_fence(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            pause: &str,
            by: Option<&str>,
            plan: Option<&str>,
        ) -> Result<(), PortError> {
            if matches!(self.boundary, SwapBoundary::Fence) {
                self.swap_target(ns, &target_ref.name);
            }
            self.inner
                .apply_target_fence(ns, target_ref, expected, pause, by, plan)
        }
        fn mark_target_scrub_completed(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            by: Option<&str>,
        ) -> Result<(), PortError> {
            self.inner.mark_target_scrub_completed(ns, target_ref, by)
        }
        fn unfence_and_restart_target(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            pause: &str,
            by: Option<&str>,
            tok: &str,
        ) -> Result<(), PortError> {
            self.inner
                .unfence_and_restart_target(ns, target_ref, pause, by, tok)
        }
        fn bounce_target_pods(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            tok: &str,
        ) -> Result<(), PortError> {
            if matches!(self.boundary, SwapBoundary::Bounce) {
                self.swap_target(ns, &target_ref.name);
            }
            self.inner.bounce_target_pods(ns, target_ref, expected, tok)
        }
        fn circuit_break_target(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            pause: &str,
            owner: &str,
            gen_n: i64,
            scale_zero: bool,
        ) -> Result<(), PortError> {
            if matches!(self.boundary, SwapBoundary::CircuitBreak) {
                self.swap_target(ns, &target_ref.name);
            }
            self.inner
                .circuit_break_target(ns, target_ref, expected, pause, owner, gen_n, scale_zero)
        }
        fn clear_circuit_breaker(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            pause: &str,
            owner: &str,
            tok: &str,
        ) -> Result<(), PortError> {
            self.inner
                .clear_circuit_breaker(ns, target_ref, pause, owner, tok)
        }
        fn delete_object(
            &mut self,
            target_ns: &str,
            target_ref: &TargetRef,
            guard: &crate::port::ScrubTargetGuard,
            key: &ObjectKey,
            pre: &ObjectPreconditions,
        ) -> Result<(), PortError> {
            self.inner
                .delete_object(target_ns, target_ref, guard, key, pre)
        }
        fn strip_object_status(
            &mut self,
            target_ns: &str,
            target_ref: &TargetRef,
            guard: &crate::port::ScrubTargetGuard,
            key: &ObjectKey,
            rules: &[StatusStripRule],
            pre: &ObjectPreconditions,
        ) -> Result<(), PortError> {
            self.inner
                .strip_object_status(target_ns, target_ref, guard, key, rules, pre)
        }
    }

    // Case A: Swap right at apply_target_fence boundary.
    let mut c_fence = setup_cluster(AssayMode::Remediate);
    let orphan_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "infra", "leak");
    c_fence.objects.insert(StoredObject::new(
        orphan_key,
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "leak",
                "namespace": "infra",
                "uid": "svc-leak-swap",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "TCPRoute",
                    "name": "gone",
                    "uid": "gone-uid",
                    "controller": true
                }]
            },
            "spec": {"type": "ClusterIP"}
        }),
    ));
    let mut port_fence = SwapAtWriteBoundaryCluster {
        inner: c_fence,
        boundary: SwapBoundary::Fence,
        swapped: false,
    };
    let mut sb_fence = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(ClusterSnapshot::default())),
        ..Default::default()
    };
    reconcile_cupel("minkgw-system", "cpl", &mut port_fence, &mut sb_fence).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut port_fence, &mut sb_fence).expect("swap"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    assert!(port_fence.swapped);
    let wf = &port_fence.inner.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert_eq!(wf.uid, "deploy-uid-replacement");
    assert_eq!(wf.replicas, 2);
    assert!(wf.annotations.is_empty());
    let st_f = port_fence
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_f.conditions[0].reason, "WaitingSiblingTargetControl");
    assert!(st_f.active_target_lock.is_none());

    // Case B: Swap right at circuit_break_target boundary.
    let mut c_cb = setup_cluster(AssayMode::Remediate);
    {
        let w = c_cb
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w");
        w.write_war_active = true;
        w.contested_key = Some(ObjectKey::namespaced(
            GvrSelector::core("v1", "services"),
            "infra",
            "war",
        ));
    }
    let mut port_cb = SwapAtWriteBoundaryCluster {
        inner: c_cb,
        boundary: SwapBoundary::CircuitBreak,
        swapped: false,
    };
    let mut sb_cb = InMemorySandboxBackend::default();
    reconcile_cupel("minkgw-system", "cpl", &mut port_cb, &mut sb_cb).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut port_cb, &mut sb_cb).expect("swap-cb"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    assert!(port_cb.swapped);
    let wcb = &port_cb.inner.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert_eq!(wcb.uid, "deploy-uid-replacement");
    assert_eq!(wcb.replicas, 2);
    assert!(wcb.annotations.is_empty());

    // Case C: Swap right at bounce_target_pods boundary.
    let c_bounce = setup_cluster(AssayMode::Remediate);
    let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "infra", "gw-svc");
    let mut shadow_bounce = ClusterSnapshot::default();
    shadow_bounce.insert(StoredObject::new(
        svc_key,
        json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "gw-svc", "namespace": "infra"}, "spec": {"type": "ClusterIP"}}),
    ));
    let mut port_bounce = SwapAtWriteBoundaryCluster {
        inner: c_bounce,
        boundary: SwapBoundary::Bounce,
        swapped: false,
    };
    let mut sb_bounce = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(shadow_bounce)),
        ..Default::default()
    };
    reconcile_cupel("minkgw-system", "cpl", &mut port_bounce, &mut sb_bounce).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut port_bounce, &mut sb_bounce)
            .expect("swap-bounce"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    assert!(port_bounce.swapped);
    let wb = &port_bounce.inner.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert_eq!(wb.uid, "deploy-uid-replacement");
    assert_eq!(wb.replicas, 2);
    assert!(wb.template_annotations.is_empty());
}

#[test]
fn post_remediation_slow_rollout_manager_preservation_and_stale_poll_invalidation() {
    // Part A: Slow rollout (>= prodQuietPeriodSeconds, e.g. 40s vs 30s) plus lingering
    // terminatingReplicas waits until BOTH rollout and termination finish, then enforces
    // a full fresh 30s quiet window before running the verification assay.
    let mut cluster = setup_cluster(AssayMode::Remediate);
    cluster.now_secs = 1_000;
    let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "infra", "gw-svc");
    let mut shadow = ClusterSnapshot::default();
    shadow.insert(StoredObject::new(
        svc_key.clone(),
        json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "gw-svc", "namespace": "infra"}, "spec": {"type": "ClusterIP"}}),
    ));
    let mut sandboxes = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(shadow)),
        ..Default::default()
    };

    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("bounce"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    assert_eq!(sandboxes.total_provisioned, 1);

    // Rollout stays pending for 40s (> 30s quiet period), with terminatingReplicas = Some(1).
    {
        let w = cluster
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w");
        w.rollout_pending = true;
        w.terminating_replicas = Some(1);
    }
    cluster.now_secs = 1_040;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("slow-roll"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    assert_eq!(sandboxes.total_provisioned, 1);
    let st_slow = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(
        st_slow.conditions[0].reason,
        "WaitingPostRemediationRollout"
    );
    assert_eq!(st_slow.last_remediation_at_secs, Some(1_040));

    // Rollout completes, but old pod is STILL terminating (terminatingReplicas == Some(1)).
    cluster
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .rollout_pending = false;
    cluster.now_secs = 1_050;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("term-wait"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    assert_eq!(sandboxes.total_provisioned, 1);
    let st_term = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(
        st_term.conditions[0].reason,
        "WaitingPostRemediationRollout"
    );
    assert_eq!(st_term.last_remediation_at_secs, Some(1_050));

    // Old pod terminates at t=1060 -> transitions to WaitingPostRemediationQuiet for a FULL 30s.
    cluster
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .terminating_replicas = Some(0);
    cluster.now_secs = 1_060;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fresh-quiet"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    assert_eq!(sandboxes.total_provisioned, 1);
    let st_q = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_q.conditions[0].reason, "WaitingPostRemediationQuiet");
    assert_eq!(st_q.last_remediation_at_secs, Some(1_060));

    // Verification assay runs only once full post-rollout quiet window finishes at t=1090.
    cluster.objects.insert(StoredObject::new(
        svc_key,
        json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "gw-svc", "namespace": "infra"}, "spec": {"type": "ClusterIP"}}),
    ));
    cluster.now_secs = 1_090;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("verify"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    assert_eq!(sandboxes.total_provisioned, 2);

    // Part B: Pass-2 manager refinement where shadow makes zero non-status writes preserves
    // `status.observedFieldManagers`, AND input-only `SnapshotChanged` preserves it too.
    let mut c_mgr = setup_cluster(AssayMode::Audit);
    c_mgr.now_secs = 1_000;
    let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
    let svc_gvr = GvrSelector::core("v1", "services");
    let route_key = ObjectKey::namespaced(route_gvr, "apps", "r");
    let orphan_svc_key = ObjectKey::namespaced(svc_gvr.clone(), "apps", "stale-svc");
    c_mgr.objects.insert(StoredObject::new(
        route_key.clone(),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "uid": "r-1", "generation": 1, "resourceVersion": "1"}
        }),
    ));
    // Stale Service owned by a non-target manager ("other-op") in prod -> before learning target's
    // manager it is treated as Strong (stripped in Pass 1); once Pass 1 learns "custom-op", Pass 2
    // keeps "stale-svc" in seed and makes zero writes.
    c_mgr.objects.insert(StoredObject::new(
        orphan_svc_key.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "stale-svc",
                "namespace": "apps",
                "uid": "svc-other-1",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "TCPRoute",
                    "name": "r",
                    "uid": "r-1",
                    "controller": true
                }],
                "managedFields": [{
                    "manager": "other-op",
                    "operation": "Apply",
                    "apiVersion": "v1",
                    "fieldsType": "FieldsV1",
                    "fieldsV1": {"f:spec": {"f:type": {}}}
                }]
            },
            "spec": {"type": "ClusterIP"}
        }),
    ));
    let pass = Arc::new(Mutex::new(0usize));
    let pass_cb = Arc::clone(&pass);
    let mut sb_mgr = InMemorySandboxBackend::with_simulator(move |req| {
        let mut p = pass_cb.lock().expect("lock");
        *p += 1;
        let mut out = ClusterSnapshot {
            objects: req.seed.objects.clone(),
        };
        if *p == 1 {
            // Pass 1 creates a child as "custom-op" so cupeler confirms "custom-op" and re-seeds Pass 2.
            out.insert(StoredObject::new(
                ObjectKey::namespaced(GvrSelector::core("v1", "services"), "apps", "temp-child"),
                json!({
                    "apiVersion": "v1",
                    "kind": "Service",
                    "metadata": {
                        "name": "temp-child",
                        "namespace": "apps",
                        "uid": "temp-1",
                        "managedFields": [{
                            "manager": "custom-op",
                            "operation": "Apply",
                            "apiVersion": "v1",
                            "fieldsType": "FieldsV1",
                            "fieldsV1": {"f:spec": {"f:type": {}}}
                        }]
                    },
                    "spec": {"type": "ClusterIP"}
                }),
            ));
        }
        // Pass 2 makes ZERO non-status writes (returns seed verbatim).
        ShadowPollStatus::Quiescent(out)
    });
    sb_mgr.start_settling = true;

    reconcile_cupel("minkgw-system", "cpl", &mut c_mgr, &mut sb_mgr).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut c_mgr, &mut sb_mgr).expect("boot-p1"),
        ReconcileOutcome::RequeueAfterSecs(7)
    );
    sb_mgr.advance_all();
    // Pass 1 learns "custom-op" -> refines seed directly into Pass 2 sandbox (no re-LIST).
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut c_mgr, &mut sb_mgr).expect("refine-p2"),
        ReconcileOutcome::RequeueAfterSecs(7)
    );
    assert_eq!(sb_mgr.total_provisioned, 2);
    sb_mgr.advance_all();
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut c_mgr, &mut sb_mgr).expect("finish-p2"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    let st_mgr = c_mgr
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_mgr.phase, CupelPhase::Converged);
    assert_eq!(
        st_mgr.observed_field_managers,
        vec!["custom-op".to_string()]
    );

    // On next scheduled run, an input-only SnapshotChanged invalidation preserves observedFieldManagers.
    c_mgr.now_secs = 1_300;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut c_mgr, &mut sb_mgr).expect("boot-sched"),
        ReconcileOutcome::RequeueAfterSecs(7)
    );
    c_mgr.objects.insert(StoredObject::new(
        route_key.clone(),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "uid": "r-1", "generation": 2, "resourceVersion": "2"}
        }),
    ));
    sb_mgr.advance_all();
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut c_mgr, &mut sb_mgr).expect("inv-input"),
        ReconcileOutcome::RequeueImmediate
    );
    let st_inv = c_mgr
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_inv.conditions[0].reason, "SnapshotChanged");
    assert_eq!(
        st_inv.observed_field_managers,
        vec!["custom-op".to_string()]
    );

    // Part C: poll_active_assay invalidates TimedOut and Failed sandboxes when target UID/generation
    // changed mid-assay, AND invalidates Quiescent shadow when prod is no longer quiescent (Settling).
    for terminal_outcome in [
        ShadowPollStatus::TimedOut { elapsed_secs: 180 },
        ShadowPollStatus::Failed {
            reason: "old rollout crash".into(),
        },
    ] {
        let mut c_stale = setup_cluster(AssayMode::Audit);
        let mut sb_stale = InMemorySandboxBackend {
            start_settling: true,
            default_outcome: Some(terminal_outcome),
            ..Default::default()
        };
        reconcile_cupel("minkgw-system", "cpl", &mut c_stale, &mut sb_stale).expect("fin");
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut c_stale, &mut sb_stale).expect("boot"),
            ReconcileOutcome::RequeueAfterSecs(7)
        );
        // Target rolls to generation 2 mid-assay BEFORE sandbox finishes with TimedOut/Failed.
        c_stale
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w")
            .generation = 2;
        sb_stale.advance_all();
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut c_stale, &mut sb_stale).expect("inv"),
            ReconcileOutcome::RequeueImmediate
        );
        let st_stale = c_stale
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st");
        assert_eq!(st_stale.phase, CupelPhase::WaitingProdQuiescent);
        assert_eq!(st_stale.conditions[0].reason, "SnapshotChanged");
        assert!(st_stale.last_assay.is_none());
    }

    // Quiescent shadow invalidated when prod has mid-flight churn (Settling).
    use cupeler_core::quiescence::{ObjectVersionSample, ObservationFrame};
    let mut c_unq = setup_cluster(AssayMode::Audit);
    let mut sb_unq = InMemorySandboxBackend {
        start_settling: true,
        ..Default::default()
    };
    reconcile_cupel("minkgw-system", "cpl", &mut c_unq, &mut sb_unq).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut c_unq, &mut sb_unq).expect("boot"),
        ReconcileOutcome::RequeueAfterSecs(7)
    );
    // Prod becomes actively settling (change within quiet window) without altering sanitized seed.
    c_unq.custom_frames = Some(vec![
        ObservationFrame {
            timestamp_secs: 100,
            versions: BTreeMap::from([(
                ObjectKey::namespaced(svc_gvr.clone(), "apps", "busy-svc"),
                ObjectVersionSample {
                    generation: Some(1),
                    resource_version: "1".into(),
                    last_manager: Some("minkgw-controller".into()),
                    field_owners: BTreeMap::new(),
                },
            )]),
        },
        ObservationFrame {
            timestamp_secs: 110,
            versions: BTreeMap::from([(
                ObjectKey::namespaced(svc_gvr, "apps", "busy-svc"),
                ObjectVersionSample {
                    generation: Some(1),
                    resource_version: "2".into(),
                    last_manager: Some("minkgw-controller".into()),
                    field_owners: BTreeMap::new(),
                },
            )]),
        },
    ]);
    sb_unq.advance_all();
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut c_unq, &mut sb_unq).expect("unq-inv"),
        ReconcileOutcome::RequeueImmediate
    );
    let st_unq = c_unq
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_unq.phase, CupelPhase::WaitingProdQuiescent);
    assert_eq!(st_unq.conditions[0].reason, "SnapshotChanged");
    assert!(st_unq.last_assay.is_none());
}

#[test]
fn unowned_circuit_breaker_pause_only_breaker_and_invalid_target_ref_finalizer_cleanup() {
    // Part A: Unowned manual `cupeler.org/circuit-broken: "true"` (no circuit-broken-by) is NOT
    // cleared by an Audit Cupel; replicas stay 0 and observer polls via RequeueAfterSecs(30).
    let mut c_unowned = setup_cluster(AssayMode::Audit);
    {
        let w = c_unowned
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w");
        w.replicas = 0;
        w.annotations
            .insert(CIRCUIT_BROKEN_ANNOTATION.into(), "true".into());
        w.annotations
            .insert(PRE_FENCE_REPLICAS_ANNOTATION.into(), "2".into());
    }
    let mut sb_unowned = InMemorySandboxBackend::default();
    reconcile_cupel("minkgw-system", "cpl", &mut c_unowned, &mut sb_unowned).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut c_unowned, &mut sb_unowned).expect("observe"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    let wu = &c_unowned.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert_eq!(wu.replicas, 0);
    assert_eq!(
        wu.annotations
            .get(CIRCUIT_BROKEN_ANNOTATION)
            .map(String::as_str),
        Some("true")
    );
    let stu = c_unowned
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(stu.phase, CupelPhase::CircuitBroken);
    assert!(stu.active_target_lock.is_none());

    // Part B: allowScaleToZeroCircuitBreak: false in Remediate mode applies pause-only
    // circuit breaker (replicas unchanged, settles on AwaitChange, clears on generation bump).
    let mut c_pause = setup_cluster(AssayMode::Remediate);
    c_pause
        .cupels
        .get_mut(&("minkgw-system".into(), "cpl".into()))
        .expect("cpl")
        .spec
        .remediation
        .allow_scale_to_zero_circuit_break = false;
    {
        let w = c_pause
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w");
        w.replicas = 3;
        w.write_war_active = true;
        w.contested_key = Some(ObjectKey::namespaced(
            GvrSelector::core("v1", "services"),
            "infra",
            "war",
        ));
    }
    let mut sb_pause = InMemorySandboxBackend::default();
    reconcile_cupel("minkgw-system", "cpl", &mut c_pause, &mut sb_pause).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut c_pause, &mut sb_pause).expect("pause-cb"),
        ReconcileOutcome::AwaitChange
    );
    let wp = &c_pause.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert_eq!(wp.replicas, 3);
    assert_eq!(
        wp.annotations
            .get(CIRCUIT_BROKEN_ANNOTATION)
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        wp.annotations
            .get(DEFAULT_PAUSE_ANNOTATION)
            .map(String::as_str),
        Some("true")
    );
    let stp = c_pause
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(stp.phase, CupelPhase::CircuitBroken);
    assert!(stp.active_target_lock.is_some());
    // Re-reconciling the settled generation stays idempotently on AwaitChange (no liveloop).
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut c_pause, &mut sb_pause).expect("settled"),
        ReconcileOutcome::AwaitChange
    );

    // Part C: Invalid targetRef (StatefulSet, empty name) and omitted metadata.namespace with
    // cross-namespace targetRef.namespace mark InvalidSpec and delete cleanly without wedging finalizer.
    for (bad_kind, bad_name, bad_ns, omit_meta_ns) in [
        ("StatefulSet", "my-sts", None, false),
        ("Deployment", "", None, false),
        ("Deployment", "minkgw-controller", Some("other-ns"), true),
    ] {
        let mut c_inv = InMemoryCluster::default();
        let mut bad = sample_cupel(AssayMode::Remediate);
        bad.spec.target_ref.kind = bad_kind.into();
        bad.spec.target_ref.name = bad_name.into();
        bad.spec.target_ref.namespace = bad_ns.map(str::to_string);
        c_inv.upsert_cupel(bad);
        if omit_meta_ns {
            c_inv
                .cupels
                .get_mut(&("minkgw-system".into(), "cpl".into()))
                .expect("cpl")
                .metadata
                .namespace = None;
        }
        let mut sb_inv = InMemorySandboxBackend::default();
        reconcile_cupel("minkgw-system", "cpl", &mut c_inv, &mut sb_inv).expect("fin");
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut c_inv, &mut sb_inv).expect("invalid"),
            ReconcileOutcome::AwaitChange
        );
        let sti = c_inv
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st");
        assert_eq!(sti.phase, CupelPhase::Inconclusive);
        assert_eq!(sti.conditions[0].reason, "InvalidSpec");

        // Deleting the invalid Cupel removes finalizer cleanly without PortError::Invalid wedge.
        c_inv.request_delete_cupel("minkgw-system", "cpl");
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut c_inv, &mut sb_inv).expect("delete"),
            ReconcileOutcome::AwaitChange
        );
        assert!(
            c_inv
                .get_cupel("minkgw-system", "cpl")
                .expect("get")
                .is_none()
        );
    }
}

#[test]
fn missing_or_corrupt_fence_plan_finalizing_orphan_retry_and_oversized_plan_cap() {
    let svc_gvr = GvrSelector::core("v1", "services");

    // Part A: Missing and malformed `cupeler.org/fence-plan` while fenced (both draining and drained)
    // aborts cleanly via `ScrubAbandoned` and restores replicas instead of stalling or silently unfencing.
    for (plan_value, draining) in [
        (None, true),
        (None, false),
        (Some("{corrupt-json"), true),
        (Some("{corrupt-json"), false),
    ] {
        let mut c = setup_cluster(AssayMode::Remediate);
        c.workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w")
            .replicas = 3;
        let orphan_key = ObjectKey::namespaced(svc_gvr.clone(), "infra", "leak");
        c.objects.insert(StoredObject::new(
            orphan_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": "leak",
                    "namespace": "infra",
                    "uid": "svc-corrupt-plan",
                    "ownerReferences": [{
                        "apiVersion": "gateway.networking.k8s.io/v1",
                        "kind": "TCPRoute",
                        "name": "gone",
                        "uid": "gone-uid",
                        "controller": true
                    }]
                },
                "spec": {"type": "ClusterIP"}
            }),
        ));
        let mut sb = InMemorySandboxBackend {
            default_outcome: Some(ShadowPollStatus::Quiescent(ClusterSnapshot::default())),
            ..Default::default()
        };
        reconcile_cupel("minkgw-system", "cpl", &mut c, &mut sb).expect("fin");
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut c, &mut sb).expect("fence"),
            ReconcileOutcome::RequeueImmediate
        );
        {
            let w = c
                .workloads
                .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
                .expect("w");
            match plan_value {
                Some(v) => {
                    w.annotations.insert(FENCE_PLAN_ANNOTATION.into(), v.into());
                }
                None => {
                    w.annotations.remove(FENCE_PLAN_ANNOTATION);
                }
            }
            if draining {
                w.terminating_replicas = Some(1);
            }
        }
        assert_eq!(
            reconcile_cupel("minkgw-system", "cpl", &mut c, &mut sb).expect("abort-corrupt"),
            ReconcileOutcome::RequeueAfterSecs(300)
        );
        let w = &c.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
        assert_eq!(w.replicas, 3);
        assert!(!w.annotations.contains_key(FENCED_BY_ANNOTATION));
        assert!(c.objects.get(&orphan_key).is_some());
        let st = c
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st");
        assert_eq!(st.phase, CupelPhase::Diverged);
        assert_eq!(st.conditions[0].reason, "ScrubAbandoned");
        assert_eq!(st.remediation_attempts, 1);
    }

    // Part B: Finalizer-bearing orphaned Service retried after a transient Transport failure on
    // a subsequent scrub action succeeds idempotently (no 409 Conflict abort).
    struct FailSecondDeleteTransport {
        inner: InMemoryCluster,
        delete_calls: usize,
        fail_second_delete_once: bool,
    }
    impl ClusterPort for FailSecondDeleteTransport {
        fn now_secs(&self) -> u64 {
            self.inner.now_secs()
        }
        fn get_cupel(&self, ns: &str, name: &str) -> Result<Option<Cupel>, PortError> {
            self.inner.get_cupel(ns, name)
        }
        fn patch_cupel_finalizers(
            &mut self,
            ns: &str,
            name: &str,
            rv: Option<&str>,
            fin: Vec<String>,
        ) -> Result<Cupel, PortError> {
            self.inner.patch_cupel_finalizers(ns, name, rv, fin)
        }
        fn update_cupel_status(
            &mut self,
            ns: &str,
            name: &str,
            rv: Option<&str>,
            st: CupelStatus,
        ) -> Result<Cupel, PortError> {
            self.inner.update_cupel_status(ns, name, rv, st)
        }
        fn inspect_target(
            &self,
            ns: &str,
            target_ref: &TargetRef,
        ) -> Result<ControllerTargetInfo, PortError> {
            self.inner.inspect_target(ns, target_ref)
        }
        fn target_workload_status(
            &self,
            ns: &str,
            target_ref: &TargetRef,
        ) -> Result<TargetWorkloadStatus, PortError> {
            self.inner.target_workload_status(ns, target_ref)
        }
        fn observation_frames(
            &self,
            ns: &str,
            target_ref: &TargetRef,
            footprint: &DiscoveredFootprint,
            since_ts: Option<u64>,
        ) -> Result<Vec<cupeler_core::quiescence::ObservationFrame>, PortError> {
            self.inner
                .observation_frames(ns, target_ref, footprint, since_ts)
        }
        fn snapshot_cluster(
            &self,
            footprint: &DiscoveredFootprint,
            target_ns: &str,
        ) -> Result<ClusterSnapshot, PortError> {
            self.inner.snapshot_cluster(footprint, target_ns)
        }
        fn apply_target_fence(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            pause: &str,
            by: Option<&str>,
            plan: Option<&str>,
        ) -> Result<(), PortError> {
            self.inner
                .apply_target_fence(ns, target_ref, expected, pause, by, plan)
        }
        fn mark_target_scrub_completed(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            by: Option<&str>,
        ) -> Result<(), PortError> {
            self.inner.mark_target_scrub_completed(ns, target_ref, by)
        }
        fn unfence_and_restart_target(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            pause: &str,
            by: Option<&str>,
            tok: &str,
        ) -> Result<(), PortError> {
            self.inner
                .unfence_and_restart_target(ns, target_ref, pause, by, tok)
        }
        fn bounce_target_pods(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            tok: &str,
        ) -> Result<(), PortError> {
            self.inner.bounce_target_pods(ns, target_ref, expected, tok)
        }
        fn circuit_break_target(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            pause: &str,
            owner: &str,
            gen_n: i64,
            scale_zero: bool,
        ) -> Result<(), PortError> {
            self.inner
                .circuit_break_target(ns, target_ref, expected, pause, owner, gen_n, scale_zero)
        }
        fn clear_circuit_breaker(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            pause: &str,
            owner: &str,
            tok: &str,
        ) -> Result<(), PortError> {
            self.inner
                .clear_circuit_breaker(ns, target_ref, pause, owner, tok)
        }
        fn delete_object(
            &mut self,
            target_ns: &str,
            target_ref: &TargetRef,
            guard: &crate::port::ScrubTargetGuard,
            key: &ObjectKey,
            pre: &ObjectPreconditions,
        ) -> Result<(), PortError> {
            self.delete_calls += 1;
            if self.fail_second_delete_once && self.delete_calls == 2 {
                self.fail_second_delete_once = false;
                return Err(PortError::Transport("transient blip on 2nd scrub".into()));
            }
            self.inner
                .delete_object(target_ns, target_ref, guard, key, pre)
        }
        fn strip_object_status(
            &mut self,
            target_ns: &str,
            target_ref: &TargetRef,
            guard: &crate::port::ScrubTargetGuard,
            key: &ObjectKey,
            rules: &[StatusStripRule],
            pre: &ObjectPreconditions,
        ) -> Result<(), PortError> {
            self.inner
                .strip_object_status(target_ns, target_ref, guard, key, rules, pre)
        }
    }

    let mut c_fin = setup_cluster(AssayMode::Remediate);
    c_fin
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .replicas = 2;
    let svc_a = ObjectKey::namespaced(svc_gvr.clone(), "infra", "a-finalizer-svc");
    let svc_b = ObjectKey::namespaced(svc_gvr.clone(), "infra", "b-plain-svc");
    c_fin.objects.insert(StoredObject::new(
        svc_a.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "a-finalizer-svc",
                "namespace": "infra",
                "uid": "svc-a-fin",
                "resourceVersion": "10",
                "finalizers": ["service.kubernetes.io/load-balancer-cleanup"],
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "TCPRoute",
                    "name": "gone",
                    "uid": "gone-uid",
                    "controller": true
                }]
            },
            "spec": {"type": "LoadBalancer"}
        }),
    ));
    c_fin.objects.insert(StoredObject::new(
        svc_b.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "b-plain-svc",
                "namespace": "infra",
                "uid": "svc-b-plain",
                "resourceVersion": "11",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "TCPRoute",
                    "name": "gone",
                    "uid": "gone-uid",
                    "controller": true
                }]
            },
            "spec": {"type": "ClusterIP"}
        }),
    ));
    let mut port_fin = FailSecondDeleteTransport {
        inner: c_fin,
        delete_calls: 0,
        fail_second_delete_once: true,
    };
    let mut sb_fin = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(ClusterSnapshot::default())),
        ..Default::default()
    };
    reconcile_cupel("minkgw-system", "cpl", &mut port_fin, &mut sb_fin).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut port_fin, &mut sb_fin).expect("fence"),
        ReconcileOutcome::RequeueImmediate
    );
    // First scrub attempt deletes svc_a (sets deletionTimestamp & bumps RV), then hits transient Transport on svc_b.
    assert!(matches!(
        reconcile_cupel("minkgw-system", "cpl", &mut port_fin, &mut sb_fin),
        Err(PortError::Transport(_))
    ));
    assert!(
        port_fin
            .inner
            .objects
            .get(&svc_a)
            .expect("svc_a terminating")
            .raw
            .pointer("/metadata/deletionTimestamp")
            .is_some()
    );
    assert!(port_fin.inner.objects.get(&svc_b).is_some());

    // Retry replays Action 0 idempotently on terminating svc_a, deletes svc_b, and unfences cleanly.
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut port_fin, &mut sb_fin).expect("retry-ok"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    assert!(port_fin.inner.objects.get(&svc_b).is_none());
    let w_fin = &port_fin.inner.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert_eq!(w_fin.replicas, 2);
    assert!(!w_fin.annotations.contains_key(FENCED_BY_ANNOTATION));

    // Part C: Oversized scrub plan exceeding MAX_FENCE_PLAN_BYTES reports Diverged (FencePlanTooLarge)
    // without entering Remediating or scaling the target to 0.
    let mut c_big = setup_cluster(AssayMode::Remediate);
    c_big
        .cupels
        .get_mut(&("minkgw-system".into(), "cpl".into()))
        .expect("cpl")
        .spec
        .remediation
        .max_scrub_ops = 1_000;
    c_big
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .replicas = 2;
    let long_suffix = "x".repeat(160);
    for i in 0..450 {
        let name = format!("orphan-{i:04}-{long_suffix}");
        let key = ObjectKey::namespaced(svc_gvr.clone(), "infra", &name);
        c_big.objects.insert(StoredObject::new(
            key,
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {
                    "name": name,
                    "namespace": "infra",
                    "uid": format!("uid-{i:04}-{long_suffix}"),
                    "resourceVersion": "999",
                    "ownerReferences": [{
                        "apiVersion": "gateway.networking.k8s.io/v1",
                        "kind": "TCPRoute",
                        "name": "gone",
                        "uid": "gone-uid",
                        "controller": true
                    }]
                },
                "spec": {"type": "ClusterIP"}
            }),
        ));
    }
    let mut sb_big = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(ClusterSnapshot::default())),
        ..Default::default()
    };
    reconcile_cupel("minkgw-system", "cpl", &mut c_big, &mut sb_big).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut c_big, &mut sb_big).expect("too-large"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    let w_big = &c_big.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert_eq!(w_big.replicas, 2);
    assert!(!w_big.annotations.contains_key(FENCED_BY_ANNOTATION));
    let st_big = c_big
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_big.phase, CupelPhase::Diverged);
    assert_eq!(st_big.conditions[0].reason, "FencePlanTooLarge");
    assert!(st_big.active_target_lock.is_none());
}

#[test]
fn interrupted_abort_on_drain_timeout_never_resumes_abandoned_scrub_actions() {
    struct FailUnfenceOnceCluster {
        inner: InMemoryCluster,
        fail_unfence_once: bool,
        fail_diverged_status_once: bool,
    }
    impl ClusterPort for FailUnfenceOnceCluster {
        fn now_secs(&self) -> u64 {
            self.inner.now_secs()
        }
        fn get_cupel(&self, ns: &str, name: &str) -> Result<Option<Cupel>, PortError> {
            self.inner.get_cupel(ns, name)
        }
        fn patch_cupel_finalizers(
            &mut self,
            ns: &str,
            name: &str,
            rv: Option<&str>,
            fin: Vec<String>,
        ) -> Result<Cupel, PortError> {
            self.inner.patch_cupel_finalizers(ns, name, rv, fin)
        }
        fn update_cupel_status(
            &mut self,
            ns: &str,
            name: &str,
            rv: Option<&str>,
            st: CupelStatus,
        ) -> Result<Cupel, PortError> {
            if self.fail_diverged_status_once && st.phase == CupelPhase::Diverged {
                self.fail_diverged_status_once = false;
                return Err(PortError::Conflict(
                    "simulated conflict after abort unfence".into(),
                ));
            }
            self.inner.update_cupel_status(ns, name, rv, st)
        }
        fn inspect_target(
            &self,
            ns: &str,
            target_ref: &TargetRef,
        ) -> Result<ControllerTargetInfo, PortError> {
            self.inner.inspect_target(ns, target_ref)
        }
        fn target_workload_status(
            &self,
            ns: &str,
            target_ref: &TargetRef,
        ) -> Result<TargetWorkloadStatus, PortError> {
            self.inner.target_workload_status(ns, target_ref)
        }
        fn observation_frames(
            &self,
            ns: &str,
            target_ref: &TargetRef,
            footprint: &DiscoveredFootprint,
            since_ts: Option<u64>,
        ) -> Result<Vec<cupeler_core::quiescence::ObservationFrame>, PortError> {
            self.inner
                .observation_frames(ns, target_ref, footprint, since_ts)
        }
        fn snapshot_cluster(
            &self,
            footprint: &DiscoveredFootprint,
            target_ns: &str,
        ) -> Result<ClusterSnapshot, PortError> {
            self.inner.snapshot_cluster(footprint, target_ns)
        }
        fn apply_target_fence(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            pause: &str,
            by: Option<&str>,
            plan: Option<&str>,
        ) -> Result<(), PortError> {
            self.inner
                .apply_target_fence(ns, target_ref, expected, pause, by, plan)
        }
        fn mark_target_scrub_completed(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            by: Option<&str>,
        ) -> Result<(), PortError> {
            self.inner.mark_target_scrub_completed(ns, target_ref, by)
        }
        fn unfence_and_restart_target(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            pause: &str,
            by: Option<&str>,
            tok: &str,
        ) -> Result<(), PortError> {
            if self.fail_unfence_once {
                self.fail_unfence_once = false;
                return Err(PortError::Transport(
                    "transient unfence transport failure".into(),
                ));
            }
            self.inner
                .unfence_and_restart_target(ns, target_ref, pause, by, tok)
        }
        fn bounce_target_pods(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            tok: &str,
        ) -> Result<(), PortError> {
            self.inner.bounce_target_pods(ns, target_ref, expected, tok)
        }
        fn circuit_break_target(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            pause: &str,
            owner: &str,
            gen_n: i64,
            scale_zero: bool,
        ) -> Result<(), PortError> {
            self.inner
                .circuit_break_target(ns, target_ref, expected, pause, owner, gen_n, scale_zero)
        }
        fn clear_circuit_breaker(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            pause: &str,
            owner: &str,
            tok: &str,
        ) -> Result<(), PortError> {
            self.inner
                .clear_circuit_breaker(ns, target_ref, pause, owner, tok)
        }
        fn delete_object(
            &mut self,
            target_ns: &str,
            target_ref: &TargetRef,
            guard: &crate::port::ScrubTargetGuard,
            key: &ObjectKey,
            pre: &ObjectPreconditions,
        ) -> Result<(), PortError> {
            self.inner
                .delete_object(target_ns, target_ref, guard, key, pre)
        }
        fn strip_object_status(
            &mut self,
            target_ns: &str,
            target_ref: &TargetRef,
            guard: &crate::port::ScrubTargetGuard,
            key: &ObjectKey,
            rules: &[StatusStripRule],
            pre: &ObjectPreconditions,
        ) -> Result<(), PortError> {
            self.inner
                .strip_object_status(target_ns, target_ref, guard, key, rules, pre)
        }
    }

    let orphan_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "infra", "leak");
    let mut inner = setup_cluster(AssayMode::Remediate);
    inner.now_secs = 1_000;
    inner
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .replicas = 3;
    inner.objects.insert(StoredObject::new(
        orphan_key.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "leak",
                "namespace": "infra",
                "uid": "svc-leak-abort",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "TCPRoute",
                    "name": "gone",
                    "uid": "gone-uid",
                    "controller": true
                }]
            },
            "spec": {"type": "ClusterIP"}
        }),
    ));
    let mut port = FailUnfenceOnceCluster {
        inner,
        fail_unfence_once: true,
        fail_diverged_status_once: true,
    };
    let mut sb = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(ClusterSnapshot::default())),
        ..Default::default()
    };

    reconcile_cupel("minkgw-system", "cpl", &mut port, &mut sb).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut port, &mut sb).expect("fence"),
        ReconcileOutcome::RequeueImmediate
    );
    // Keep 1 pod terminating past MAX_FENCE_DRAIN_WAIT_SECS (121s), then inject Transport on unfence.
    port.inner
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .terminating_replicas = Some(1);
    port.inner.now_secs += MAX_FENCE_DRAIN_WAIT_SECS + 1;
    assert!(matches!(
        reconcile_cupel("minkgw-system", "cpl", &mut port, &mut sb),
        Err(PortError::Transport(_))
    ));
    let st_mid = port
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(
        st_mid.last_remediation_outcome,
        Some(cupeler_types::RemediationReceiptOutcome::Aborted)
    );
    assert_eq!(st_mid.remediation_attempts, 1);

    // Last pod exits BEFORE retry! Retry MUST NOT run plan.actions / delete Service;
    // it goes straight to unfence, then hits our injected Conflict on the final Diverged write.
    port.inner
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .terminating_replicas = Some(0);
    assert!(matches!(
        reconcile_cupel("minkgw-system", "cpl", &mut port, &mut sb),
        Err(PortError::Conflict(_))
    ));
    assert!(
        port.inner.objects.get(&orphan_key).is_some(),
        "abandoned scrub must never delete the Service after pod exits"
    );
    let w_unfenced = &port.inner.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert_eq!(w_unfenced.replicas, 3);
    assert!(!w_unfenced.annotations.contains_key(FENCED_BY_ANNOTATION));

    // Next reconcile finalizes the interrupted abort cleanly in Diverged (ScrubAbandoned).
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut port, &mut sb).expect("finalize-abort"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    assert!(port.inner.objects.get(&orphan_key).is_some());
    let st_done = port
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_done.phase, CupelPhase::Diverged);
    assert_eq!(st_done.conditions[0].reason, "ScrubAbandoned");
    assert_eq!(st_done.remediation_attempts, 1);
    assert!(st_done.active_target_lock.is_none());
}

#[test]
fn bounce_status_conflict_reconciles_pending_bounce_without_exceeding_max_attempts() {
    struct FailPostBounceStatusOnce {
        inner: InMemoryCluster,
        bounced: bool,
        fail_after_bounce_once: bool,
    }
    impl ClusterPort for FailPostBounceStatusOnce {
        fn now_secs(&self) -> u64 {
            self.inner.now_secs()
        }
        fn get_cupel(&self, ns: &str, name: &str) -> Result<Option<Cupel>, PortError> {
            self.inner.get_cupel(ns, name)
        }
        fn patch_cupel_finalizers(
            &mut self,
            ns: &str,
            name: &str,
            rv: Option<&str>,
            fin: Vec<String>,
        ) -> Result<Cupel, PortError> {
            self.inner.patch_cupel_finalizers(ns, name, rv, fin)
        }
        fn update_cupel_status(
            &mut self,
            ns: &str,
            name: &str,
            rv: Option<&str>,
            st: CupelStatus,
        ) -> Result<Cupel, PortError> {
            if self.bounced && self.fail_after_bounce_once {
                self.fail_after_bounce_once = false;
                return Err(PortError::Conflict("post-bounce status conflict".into()));
            }
            self.inner.update_cupel_status(ns, name, rv, st)
        }
        fn inspect_target(
            &self,
            ns: &str,
            target_ref: &TargetRef,
        ) -> Result<ControllerTargetInfo, PortError> {
            self.inner.inspect_target(ns, target_ref)
        }
        fn target_workload_status(
            &self,
            ns: &str,
            target_ref: &TargetRef,
        ) -> Result<TargetWorkloadStatus, PortError> {
            self.inner.target_workload_status(ns, target_ref)
        }
        fn observation_frames(
            &self,
            ns: &str,
            target_ref: &TargetRef,
            footprint: &DiscoveredFootprint,
            since_ts: Option<u64>,
        ) -> Result<Vec<cupeler_core::quiescence::ObservationFrame>, PortError> {
            self.inner
                .observation_frames(ns, target_ref, footprint, since_ts)
        }
        fn snapshot_cluster(
            &self,
            footprint: &DiscoveredFootprint,
            target_ns: &str,
        ) -> Result<ClusterSnapshot, PortError> {
            self.inner.snapshot_cluster(footprint, target_ns)
        }
        fn apply_target_fence(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            pause: &str,
            by: Option<&str>,
            plan: Option<&str>,
        ) -> Result<(), PortError> {
            self.inner
                .apply_target_fence(ns, target_ref, expected, pause, by, plan)
        }
        fn mark_target_scrub_completed(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            by: Option<&str>,
        ) -> Result<(), PortError> {
            self.inner.mark_target_scrub_completed(ns, target_ref, by)
        }
        fn unfence_and_restart_target(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            pause: &str,
            by: Option<&str>,
            tok: &str,
        ) -> Result<(), PortError> {
            self.inner
                .unfence_and_restart_target(ns, target_ref, pause, by, tok)
        }
        fn bounce_target_pods(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            tok: &str,
        ) -> Result<(), PortError> {
            self.inner
                .bounce_target_pods(ns, target_ref, expected, tok)?;
            self.bounced = true;
            Ok(())
        }
        fn circuit_break_target(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            pause: &str,
            owner: &str,
            gen_n: i64,
            scale_zero: bool,
        ) -> Result<(), PortError> {
            self.inner
                .circuit_break_target(ns, target_ref, expected, pause, owner, gen_n, scale_zero)
        }
        fn clear_circuit_breaker(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            pause: &str,
            owner: &str,
            tok: &str,
        ) -> Result<(), PortError> {
            self.inner
                .clear_circuit_breaker(ns, target_ref, pause, owner, tok)
        }
        fn delete_object(
            &mut self,
            target_ns: &str,
            target_ref: &TargetRef,
            guard: &crate::port::ScrubTargetGuard,
            key: &ObjectKey,
            pre: &ObjectPreconditions,
        ) -> Result<(), PortError> {
            self.inner
                .delete_object(target_ns, target_ref, guard, key, pre)
        }
        fn strip_object_status(
            &mut self,
            target_ns: &str,
            target_ref: &TargetRef,
            guard: &crate::port::ScrubTargetGuard,
            key: &ObjectKey,
            rules: &[StatusStripRule],
            pre: &ObjectPreconditions,
        ) -> Result<(), PortError> {
            self.inner
                .strip_object_status(target_ns, target_ref, guard, key, rules, pre)
        }
    }

    let mut inner = setup_cluster(AssayMode::Remediate);
    inner.now_secs = 1_000;
    let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "infra", "gw-svc");
    let mut shadow = ClusterSnapshot::default();
    shadow.insert(StoredObject::new(
        svc_key,
        json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "gw-svc", "namespace": "infra"}, "spec": {"type": "ClusterIP"}}),
    ));
    let mut sb = InMemorySandboxBackend {
        start_settling: true,
        default_outcome: Some(ShadowPollStatus::Quiescent(shadow)),
        ..Default::default()
    };
    let mut port = FailPostBounceStatusOnce {
        inner,
        bounced: false,
        fail_after_bounce_once: true,
    };

    reconcile_cupel("minkgw-system", "cpl", &mut port, &mut sb).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut port, &mut sb).expect("boot1"),
        ReconcileOutcome::RequeueAfterSecs(7)
    );
    sb.advance_all();
    // Write-ahead pending_bounce succeeds, bounce_target_pods bumps Deployment gen 1 -> 2,
    // then post-bounce status update hits Conflict!
    assert!(matches!(
        reconcile_cupel("minkgw-system", "cpl", &mut port, &mut sb),
        Err(PortError::Conflict(_))
    ));
    assert_eq!(
        port.inner.workloads[&("minkgw-system".into(), "minkgw-controller".into())].generation,
        2
    );

    // Retry reconciles pending_bounce against RESTARTED_GEN_ANNOTATION -> commits attempt 1
    // without invalidating into a 2nd bounce!
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut port, &mut sb).expect("confirm-bounce"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    assert_eq!(
        port.inner.workloads[&("minkgw-system".into(), "minkgw-controller".into())].generation,
        2
    );
    let st1 = port
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert!(st1.pending_bounce.is_none());
    assert_eq!(st1.remediation_attempts, 1);

    // First post-bounce poll enters WaitingPostRemediationQuiet, second runs verification assay.
    port.inner.now_secs += 30;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut port, &mut sb).expect("start-quiet"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    port.inner.now_secs += 30;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut port, &mut sb).expect("boot2"),
        ReconcileOutcome::RequeueAfterSecs(7)
    );
    sb.advance_all();
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut port, &mut sb).expect("exhausted"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    assert_eq!(
        port.inner.workloads[&("minkgw-system".into(), "minkgw-controller".into())].generation,
        2,
        "Deployment must NOT be bounced a second time (generation stays 2, never 3)"
    );
    let st_final = port
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_final.phase, CupelPhase::Diverged);
    assert_eq!(st_final.conditions[0].reason, "RemediationExhausted");
    assert_eq!(st_final.remediation_attempts, 1);
}

#[test]
fn partial_fence_plan_missing_fenced_at_secs_aborts_instead_of_stalling_at_zero() {
    let orphan_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "infra", "leak");
    let mut c = setup_cluster(AssayMode::Remediate);
    c.now_secs = 1_000;
    c.workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .replicas = 3;
    c.objects.insert(StoredObject::new(
        orphan_key.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "leak",
                "namespace": "infra",
                "uid": "svc-partial-plan",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "TCPRoute",
                    "name": "gone",
                    "uid": "gone-uid",
                    "controller": true
                }]
            },
            "spec": {"type": "ClusterIP"}
        }),
    ));
    let mut sb = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(ClusterSnapshot::default())),
        ..Default::default()
    };

    reconcile_cupel("minkgw-system", "cpl", &mut c, &mut sb).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut c, &mut sb).expect("fence"),
        ReconcileOutcome::RequeueImmediate
    );

    // Strip ONLY `fencedAtSecs` from the valid JSON fence plan and keep 1 pod terminating.
    {
        let w = c
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w");
        let raw = w
            .annotations
            .get(FENCE_PLAN_ANNOTATION)
            .expect("fence plan")
            .clone();
        let mut plan_val: serde_json::Value = serde_json::from_str(&raw).expect("valid json");
        plan_val
            .as_object_mut()
            .expect("obj")
            .remove("fencedAtSecs");
        w.annotations.insert(
            FENCE_PLAN_ANNOTATION.into(),
            serde_json::to_string(&plan_val).expect("serialize"),
        );
        w.terminating_replicas = Some(1);
    }

    // Must immediately abort via ScrubAbandoned and restore 3 replicas (never stall at 0).
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut c, &mut sb).expect("abort-partial"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    let w = &c.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert_eq!(w.replicas, 3);
    assert!(!w.annotations.contains_key(FENCED_BY_ANNOTATION));
    assert!(c.objects.get(&orphan_key).is_some());
    let st = c
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st.phase, CupelPhase::Diverged);
    assert_eq!(st.conditions[0].reason, "ScrubAbandoned");
    assert_eq!(st.remediation_attempts, 1);
}

#[test]
fn deletecollection_only_rbac_blocks_pre_fence_and_keeps_original_replicas() {
    let orphan_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "infra", "leak");
    let mut c = setup_cluster(AssayMode::Remediate);
    {
        let w = c
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w");
        w.replicas = 3;
        // Replace `delete` with `deletecollection` on services.
        for rule in &mut w.info.rbac_rules {
            if rule.resources.iter().any(|r| r == "services") {
                for verb in &mut rule.verbs {
                    if verb == "delete" {
                        *verb = "deletecollection".into();
                    }
                }
            }
        }
    }
    c.objects.insert(StoredObject::new(
        orphan_key.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "leak",
                "namespace": "infra",
                "uid": "svc-delcol",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "TCPRoute",
                    "name": "gone",
                    "uid": "gone-uid",
                    "controller": true
                }]
            },
            "spec": {"type": "ClusterIP"}
        }),
    ));
    let mut sb = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(ClusterSnapshot::default())),
        ..Default::default()
    };

    reconcile_cupel("minkgw-system", "cpl", &mut c, &mut sb).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut c, &mut sb).expect("preflight"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    let w = &c.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert_eq!(
        w.replicas, 3,
        "deletecollection-only RBAC must never scale Deployment to 0"
    );
    assert!(!w.annotations.contains_key(FENCED_BY_ANNOTATION));
    assert!(c.objects.get(&orphan_key).is_some());
    let st = c
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st.phase, CupelPhase::Diverged);
    assert_eq!(st.conditions[0].reason, "ScrubUnauthorizedByTargetRbac");
}

#[test]
fn rollout_finishing_between_polls_starts_full_quiet_window_on_first_observed_completion() {
    let mut cluster = setup_cluster(AssayMode::Remediate);
    cluster.now_secs = 1_000;
    let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "infra", "gw-svc");
    let mut shadow = ClusterSnapshot::default();
    shadow.insert(StoredObject::new(
        svc_key.clone(),
        json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "gw-svc", "namespace": "infra"}, "spec": {"type": "ClusterIP"}}),
    ));
    let mut sandboxes = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(shadow)),
        ..Default::default()
    };

    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
    // Bounce lands at t=1000 -> WaitingPostRemediationSettle, requeues at t=1030.
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("bounce"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    assert_eq!(sandboxes.total_provisioned, 1);

    // Rollout finishes between polls at t=1029 (no intermediate poll saw WaitingTargetRollout).
    // Poll at t=1030 observes complete rollout for the first time -> starts full 30s quiet window until t=1060.
    cluster.now_secs = 1_030;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("start-quiet"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    assert_eq!(
        sandboxes.total_provisioned, 1,
        "Sandbox #2 must NOT start immediately at t=1030"
    );
    let st_quiet = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_quiet.conditions[0].reason, "WaitingPostRemediationQuiet");
    assert_eq!(st_quiet.last_remediation_at_secs, Some(1_030));

    // Verification assay runs only once the full quiet window elapses at t=1060.
    cluster.objects.insert(StoredObject::new(
        svc_key,
        json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "gw-svc", "namespace": "infra"}, "spec": {"type": "ClusterIP"}}),
    ));
    cluster.now_secs = 1_060;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("verify"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    assert_eq!(sandboxes.total_provisioned, 2);
    assert_eq!(
        cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st")
            .phase,
        CupelPhase::Converged
    );
}

#[test]
fn unchanged_metadata_only_recovery_marker_converges_without_fencing_or_deleting() {
    let cm_gvr = GvrSelector::core("v1", "configmaps");
    let marker_key = ObjectKey::namespaced(cm_gvr.clone(), "apps", "migration-marker");

    let mut cluster = setup_cluster(AssayMode::Remediate);
    cluster
        .cupels
        .get_mut(&("minkgw-system".into(), "cpl".into()))
        .expect("cpl")
        .spec
        .discovery
        .recovery_evidence = vec![ChildSelector {
        gvr: cm_gvr,
        match_labels: BTreeMap::from([("recovery".into(), "marker".into())]),
        namespace: None,
    }];
    {
        let w = cluster
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w");
        w.replicas = 2;
        w.info.rbac_rules.push(RbacRule {
            api_groups: vec!["".into()],
            resources: vec!["configmaps".into()],
            verbs: vec![
                "get".into(),
                "list".into(),
                "watch".into(),
                "create".into(),
                "delete".into(),
            ],
            ..RbacRule::default()
        });
    }
    cluster.objects.insert(StoredObject::new(
        marker_key.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": "migration-marker",
                "namespace": "apps",
                "uid": "cm-rec-marker",
                "resourceVersion": "7",
                "labels": {"recovery": "marker"}
            }
        }),
    ));

    // Shadow performs an existence check and leaves the seeded metadata-only marker untouched.
    let mut sb = InMemorySandboxBackend::with_simulator(|req| {
        ShadowPollStatus::Quiescent(ClusterSnapshot {
            objects: req.seed.objects.clone(),
        })
    });
    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("converge"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    assert!(
        cluster.objects.get(&marker_key).is_some(),
        "unchanged metadata-only recovery marker must never be deleted"
    );
    let w = &cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert_eq!(w.replicas, 2);
    assert!(!w.annotations.contains_key(FENCED_BY_ANNOTATION));
    let st = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st.phase, CupelPhase::Converged);
}

#[test]
fn refining_field_managers_status_failure_and_digest_shift_never_collide_namespace() {
    let gw_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "gateways");
    let svc_gvr = GvrSelector::core("v1", "services");

    // Part A: Status write conflict during RefiningFieldManagers keeps Pass 1 alive
    // and never loses learned managers or collides on a terminating Namespace.
    let mut inner = setup_cluster(AssayMode::Audit);
    inner
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .info
        .rbac_rules[0]
        .resources
        .push("gateways".into());
    inner.objects.insert(StoredObject::new(
        ObjectKey::namespaced(gw_gvr.clone(), "infra", "gw"),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "gw", "namespace": "infra", "uid": "gw-uid-1", "generation": 1}
        }),
    ));
    inner.objects.insert(StoredObject::new(
        ObjectKey::namespaced(svc_gvr.clone(), "infra", "helm-svc"),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "helm-svc",
                "namespace": "infra",
                "uid": "helm-svc-1",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "Gateway",
                    "name": "gw",
                    "uid": "gw-uid-1",
                    "controller": true
                }],
                "managedFields": [{"manager": "helm", "fieldsV1": {"f:spec": {}}}]
            },
            "spec": {"type": "ClusterIP", "ports": [{"port": 8080}]}
        }),
    ));
    inner.objects.insert(StoredObject::new(
        ObjectKey::namespaced(svc_gvr.clone(), "infra", "gw-svc"),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "gw-svc",
                "namespace": "infra",
                "uid": "gw-svc-1",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "Gateway",
                    "name": "gw",
                    "uid": "gw-uid-1",
                    "controller": true
                }],
                "managedFields": [{"manager": "manager", "fieldsV1": {"f:spec": {}}}]
            },
            "spec": {"type": "ClusterIP", "ports": [{"port": 9000}]}
        }),
    ));
    let mut cluster = FailOnceCluster {
        inner,
        fail_target_read_once: false,
        fail_strip_once: false,
        fail_status_update_once: false,
    };
    let svc_gvr_sim = svc_gvr.clone();
    let mut sb = InMemorySandboxBackend::with_simulator(move |req| {
        let mut out = ClusterSnapshot {
            objects: req.seed.objects.clone(),
        };
        let gw_key = ObjectKey::namespaced(
            GvrSelector::new("gateway.networking.k8s.io", "v1", "gateways"),
            "infra",
            "gw",
        );
        if let Some(gw) = req.seed.objects.get(&gw_key) {
            let gw_uid = gw.uid().unwrap_or("gw-uid-1");
            out.insert(StoredObject::new(
                ObjectKey::namespaced(svc_gvr_sim.clone(), "infra", "gw-svc"),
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
                        }],
                        "managedFields": [{"manager": "manager", "fieldsV1": {"f:spec": {}}}]
                    },
                    "spec": {"type": "ClusterIP", "ports": [{"port": 9000}]}
                }),
            ));
        }
        ShadowPollStatus::Quiescent(out)
    });
    sb.start_settling = true;

    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("fin");
    // Boot Pass 1 (settling).
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("boot pass1"),
        ReconcileOutcome::RequeueAfterSecs(7)
    );
    let pass1_id = sb.active_sandboxes("minkgw-system", "cpl").expect("active")[0]
        .assay_id
        .clone();
    assert_eq!(sb.total_provisioned, 1);

    // Advance Pass 1 to Quiescent and inject status-write failure during RefiningFieldManagers.
    sb.advance_all();
    cluster.fail_status_update_once = true;
    assert!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).is_err(),
        "status write conflict during RefiningFieldManagers should surface error"
    );
    // Pass 1 sandbox MUST still be intact (not torn down) and Pass 2 MUST NOT have been provisioned yet!
    let active_after_err = sb.active_sandboxes("minkgw-system", "cpl").expect("active");
    assert_eq!(active_after_err.len(), 1);
    assert_eq!(active_after_err[0].assay_id, pass1_id);
    assert_eq!(sb.total_provisioned, 1);

    // Retry succeeds cleanly: persists learned manager, tears down Pass 1, boots Pass 2 (r2), settles & converges.
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("retry refine"),
        ReconcileOutcome::RequeueAfterSecs(7)
    );
    let pass2_info = sb.active_sandboxes("minkgw-system", "cpl").expect("active")[0].clone();
    assert_eq!(pass2_info.run_seq, 2);
    assert_ne!(pass2_info.assay_id, pass1_id);
    let st_refining = cluster
        .inner
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_refining.observed_field_managers, vec!["manager"]);
    assert_eq!(st_refining.assay_run_counter, 2);

    sb.advance_all();
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("converge"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    assert_eq!(sb.total_provisioned, 2);
    assert_eq!(
        cluster
            .inner
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st")
            .phase,
        CupelPhase::Converged
    );

    // Part B: Status write failure at Step 12 (`RunningShadow`) followed by a
    // snapshot_digest shift must tear down r1 and allocate r2 (never reusing r1's Namespace).
    let mut inner_b = setup_cluster(AssayMode::Audit);
    inner_b
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .info
        .rbac_rules[0]
        .resources
        .push("gateways".into());
    let gw_key = ObjectKey::namespaced(gw_gvr, "infra", "gw");
    inner_b.objects.insert(StoredObject::new(
        gw_key.clone(),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "gw", "namespace": "infra", "uid": "gw-uid-1", "generation": 1},
            "spec": {"gatewayClassName": "minkgw"}
        }),
    ));
    let mut cluster_b = FailOnceCluster {
        inner: inner_b,
        fail_target_read_once: false,
        fail_strip_once: false,
        fail_status_update_once: false,
    };
    let mut sb_b = InMemorySandboxBackend::with_simulator(|req| {
        ShadowPollStatus::Quiescent(ClusterSnapshot {
            objects: req.seed.objects.clone(),
        })
    });
    sb_b.start_settling = true;

    reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sb_b).expect("fin b");
    cluster_b.fail_status_update_once = true;
    assert!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sb_b).is_err(),
        "Step 12 RunningShadow status conflict should fail after provisioning r1"
    );
    let orphaned_r1 = sb_b
        .active_sandboxes("minkgw-system", "cpl")
        .expect("active")[0]
        .clone();
    assert_eq!(orphaned_r1.run_seq, 1);

    // Mutate prod input so snapshot_digest shifts before retry.
    cluster_b.inner.objects.insert(StoredObject::new(
        gw_key,
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "gw", "namespace": "infra", "uid": "gw-uid-1", "generation": 2},
            "spec": {"gatewayClassName": "minkgw-v2"}
        }),
    ));
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster_b, &mut sb_b).expect("retry shifted"),
        ReconcileOutcome::RequeueAfterSecs(7)
    );
    let active_b = sb_b
        .active_sandboxes("minkgw-system", "cpl")
        .expect("active");
    assert_eq!(active_b.len(), 1);
    assert_eq!(
        active_b[0].run_seq, 2,
        "must advance past orphaned r1 rather than colliding on terminating Namespace"
    );
    assert_ne!(active_b[0].sandbox_namespace, orphaned_r1.sandbox_namespace);
}

#[test]
fn observed_field_managers_survive_self_initiated_bounce_and_fence_restarts() {
    let gw_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "gateways");
    let svc_gvr = GvrSelector::core("v1", "services");
    let gw_key = ObjectKey::namespaced(gw_gvr, "infra", "gw");
    let svc_key = ObjectKey::namespaced(svc_gvr.clone(), "infra", "gw-svc");
    let helm_key = ObjectKey::namespaced(svc_gvr.clone(), "infra", "helm-svc");
    let orphan_key = ObjectKey::namespaced(svc_gvr.clone(), "infra", "orphan-svc");

    let make_sim = move |svc_gvr_sim: GvrSelector| {
        InMemorySandboxBackend::with_simulator(move |req| {
            let mut out = ClusterSnapshot {
                objects: req.seed.objects.clone(),
            };
            let gw_k = ObjectKey::namespaced(
                GvrSelector::new("gateway.networking.k8s.io", "v1", "gateways"),
                "infra",
                "gw",
            );
            if let Some(gw) = req.seed.objects.get(&gw_k) {
                let gw_uid = gw.uid().unwrap_or("gw-uid-1");
                out.insert(StoredObject::new(
                    ObjectKey::namespaced(svc_gvr_sim.clone(), "infra", "gw-svc"),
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
                            }],
                            "managedFields": [{"manager": "manager", "fieldsV1": {"f:spec": {}}}]
                        },
                        "spec": {"type": "ClusterIP", "ports": [{"port": 9000}]}
                    }),
                ));
            }
            ShadowPollStatus::Quiescent(out)
        })
    };

    // Part A: BounceTargetPods preserves observedFieldManagers ("manager") onto the
    // post-bounce Deployment generation so verification completes in ONE sandbox pass.
    let mut cluster = setup_cluster(AssayMode::Remediate);
    cluster
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .info
        .rbac_rules[0]
        .resources
        .push("gateways".into());
    cluster.objects.insert(StoredObject::new(
        gw_key.clone(),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "gw", "namespace": "infra", "uid": "gw-uid-1", "generation": 1}
        }),
    ));
    cluster.objects.insert(StoredObject::new(
        helm_key.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "helm-svc",
                "namespace": "infra",
                "uid": "helm-svc-1",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "Gateway",
                    "name": "gw",
                    "uid": "gw-uid-1",
                    "controller": true
                }],
                "managedFields": [{"manager": "helm", "fieldsV1": {"f:spec": {}}}]
            },
            "spec": {"type": "ClusterIP", "ports": [{"port": 8080}]}
        }),
    ));
    // Missing `gw-svc` in prod -> BounceTargetPods after Pass 1 learns "manager" and Pass 2 refines helm-svc.
    let mut sb = make_sim(svc_gvr.clone());
    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("fin");
    // Pass 1 discovers "manager" and boots Pass 2 (RefiningFieldManagers).
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("pass1 refine"),
        ReconcileOutcome::RequeueImmediate
    );
    // Pass 2 detects missing `gw-svc` and executes BounceTargetPods.
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("pass2 bounce"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    assert_eq!(sb.total_provisioned, 2);
    let post_bounce_gen =
        cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())].generation;
    let st_post_bounce = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_post_bounce.observed_field_managers, vec!["manager"]);
    assert_eq!(
        st_post_bounce.observed_managers_target_generation,
        Some(post_bounce_gen)
    );

    // Simulate bounced controller recreating `gw-svc`, settle quiet window, and verify in 1 pass!
    cluster.objects.insert(StoredObject::new(
        svc_key.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "gw-svc",
                "namespace": "infra",
                "uid": "gw-svc-1",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "Gateway",
                    "name": "gw",
                    "uid": "gw-uid-1",
                    "controller": true
                }],
                "managedFields": [{"manager": "manager", "fieldsV1": {"f:spec": {}}}]
            },
            "spec": {"type": "ClusterIP", "ports": [{"port": 9000}]}
        }),
    ));
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("start quiet"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    cluster.now_secs += 30;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("verify 1 pass"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    assert_eq!(
        sb.total_provisioned, 3,
        "post-bounce verification should reuse preserved observedFieldManagers in 1 sandbox pass"
    );

    // Part B: Fence -> scrub -> unfence preserves observedFieldManagers across both
    // the scale-to-0 fence generation bump AND the unfence/restart generation bump.
    cluster.objects.insert(StoredObject::new(
        orphan_key,
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "orphan-svc",
                "namespace": "infra",
                "uid": "orphan-1",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "Gateway",
                    "name": "deleted-gw",
                    "uid": "deleted-uid",
                    "controller": true
                }]
            },
            "spec": {"type": "ClusterIP"}
        }),
    ));
    cluster.now_secs += 300;
    // Periodic re-assay runs in 1 pass (reuses "manager"), detects orphan, and fences target.
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("fence"),
        ReconcileOutcome::RequeueImmediate
    );
    assert_eq!(sb.total_provisioned, 4);
    // Scrub + unfence preserves "manager" onto post-unfence generation.
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("scrub unfence"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    let post_unfence_gen =
        cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())].generation;
    let st_post_unfence = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_post_unfence.observed_field_managers, vec!["manager"]);
    assert_eq!(
        st_post_unfence.observed_managers_target_generation,
        Some(post_unfence_gen)
    );

    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("start quiet2"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    cluster.now_secs += 30;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("verify unfence"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    assert_eq!(
        sb.total_provisioned, 5,
        "post-unfence verification must also reuse observedFieldManagers in 1 sandbox pass"
    );

    // Part C: A subsequent external human rollout (generation + 1) STILL invalidates
    // observedFieldManagers and triggers fresh 2-pass discovery.
    cluster
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .generation += 1;
    cluster.now_secs += 300;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("external rollout"),
        ReconcileOutcome::RequeueImmediate
    );
    assert_eq!(
        sb.total_provisioned, 7,
        "external rollout must invalidate cached managers and run Pass 1 + RefiningFieldManagers Pass 2"
    );
}

#[test]
fn post_remediation_waiting_prod_quiescent_does_not_reset_quiet_anchor_or_livelock() {
    struct SettlingOnceCluster {
        inner: InMemoryCluster,
        return_settling_once: bool,
    }

    impl ClusterPort for SettlingOnceCluster {
        fn now_secs(&self) -> u64 {
            self.inner.now_secs()
        }
        fn get_cupel(&self, ns: &str, name: &str) -> Result<Option<Cupel>, PortError> {
            self.inner.get_cupel(ns, name)
        }
        fn patch_cupel_finalizers(
            &mut self,
            ns: &str,
            name: &str,
            rv: Option<&str>,
            finalizers: Vec<String>,
        ) -> Result<Cupel, PortError> {
            self.inner.patch_cupel_finalizers(ns, name, rv, finalizers)
        }
        fn update_cupel_status(
            &mut self,
            ns: &str,
            name: &str,
            rv: Option<&str>,
            status: CupelStatus,
        ) -> Result<Cupel, PortError> {
            self.inner.update_cupel_status(ns, name, rv, status)
        }
        fn inspect_target(
            &self,
            ns: &str,
            target_ref: &TargetRef,
        ) -> Result<ControllerTargetInfo, PortError> {
            self.inner.inspect_target(ns, target_ref)
        }
        fn target_workload_status(
            &self,
            ns: &str,
            target_ref: &TargetRef,
        ) -> Result<TargetWorkloadStatus, PortError> {
            self.inner.target_workload_status(ns, target_ref)
        }
        fn observation_frames(
            &self,
            ns: &str,
            target_ref: &TargetRef,
            footprint: &DiscoveredFootprint,
            since_ts: Option<u64>,
        ) -> Result<Vec<cupeler_core::quiescence::ObservationFrame>, PortError> {
            if self.return_settling_once {
                return Ok(vec![cupeler_core::quiescence::ObservationFrame {
                    timestamp_secs: self.inner.now_secs,
                    versions: BTreeMap::new(),
                }]);
            }
            self.inner
                .observation_frames(ns, target_ref, footprint, since_ts)
        }
        fn snapshot_cluster(
            &self,
            footprint: &DiscoveredFootprint,
            target_ns: &str,
        ) -> Result<ClusterSnapshot, PortError> {
            self.inner.snapshot_cluster(footprint, target_ns)
        }
        fn apply_target_fence(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            pause_annotation: &str,
            fenced_by: Option<&str>,
            fence_plan_json: Option<&str>,
        ) -> Result<(), PortError> {
            self.inner.apply_target_fence(
                ns,
                target_ref,
                expected,
                pause_annotation,
                fenced_by,
                fence_plan_json,
            )
        }
        fn mark_target_scrub_completed(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            fenced_by: Option<&str>,
        ) -> Result<(), PortError> {
            self.inner
                .mark_target_scrub_completed(ns, target_ref, fenced_by)
        }
        fn unfence_and_restart_target(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            pause_annotation: &str,
            fenced_by: Option<&str>,
            restart_token: &str,
        ) -> Result<(), PortError> {
            self.inner.unfence_and_restart_target(
                ns,
                target_ref,
                pause_annotation,
                fenced_by,
                restart_token,
            )
        }
        fn bounce_target_pods(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            restart_token: &str,
        ) -> Result<(), PortError> {
            self.inner
                .bounce_target_pods(ns, target_ref, expected, restart_token)
        }
        fn circuit_break_target(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            pause_annotation: &str,
            owner: &str,
            generation: i64,
            allow_scale_zero: bool,
        ) -> Result<(), PortError> {
            self.inner.circuit_break_target(
                ns,
                target_ref,
                expected,
                pause_annotation,
                owner,
                generation,
                allow_scale_zero,
            )
        }
        fn clear_circuit_breaker(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            pause_annotation: &str,
            expected_owner: &str,
            restart_token: &str,
        ) -> Result<(), PortError> {
            self.inner.clear_circuit_breaker(
                ns,
                target_ref,
                pause_annotation,
                expected_owner,
                restart_token,
            )
        }
        fn delete_object(
            &mut self,
            target_ns: &str,
            target_ref: &TargetRef,
            guard: &crate::port::ScrubTargetGuard,
            key: &ObjectKey,
            preconditions: &ObjectPreconditions,
        ) -> Result<(), PortError> {
            self.inner
                .delete_object(target_ns, target_ref, guard, key, preconditions)
        }
        fn strip_object_status(
            &mut self,
            target_ns: &str,
            target_ref: &TargetRef,
            guard: &crate::port::ScrubTargetGuard,
            key: &ObjectKey,
            rules: &[StatusStripRule],
            preconditions: &ObjectPreconditions,
        ) -> Result<(), PortError> {
            self.inner
                .strip_object_status(target_ns, target_ref, guard, key, rules, preconditions)
        }
    }

    let svc_gvr = GvrSelector::core("v1", "services");
    let svc_key = ObjectKey::namespaced(svc_gvr, "infra", "gw-svc");
    let mut inner = setup_cluster(AssayMode::Remediate);
    inner.now_secs = 1_000;
    let mut shadow_snap = ClusterSnapshot::default();
    shadow_snap.insert(StoredObject::new(
        svc_key.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "gw-svc", "namespace": "infra"},
            "spec": {"type": "ClusterIP"}
        }),
    ));
    let mut sb = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(shadow_snap)),
        ..Default::default()
    };
    let mut cluster = SettlingOnceCluster {
        inner,
        return_settling_once: false,
    };

    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("fin");
    // Assay 1 bounces target pods (WaitingPostRemediationSettle).
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("bounce"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    // Rollout completes at t = 1_010 -> anchors quiet window to 1_010 (WaitingPostRemediationQuiet).
    cluster.inner.now_secs = 1_010;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("anchor quiet"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    let st_quiet = cluster
        .inner
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_quiet.last_remediation_at_secs, Some(1_010));
    assert_eq!(st_quiet.conditions[0].reason, "WaitingPostRemediationQuiet");

    // At t = 1_040 (quiet window elapsed), evaluate_quiescence returns InsufficientSamples ->
    // writes WaitingProdQuiescent while keeping last_remediation_at_secs == Some(1_010).
    cluster.inner.now_secs = 1_040;
    cluster.return_settling_once = true;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("insufficient"),
        ReconcileOutcome::RequeueAfterSecs(15)
    );
    let st_wait = cluster
        .inner
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_wait.conditions[0].reason, "WaitingProdQuiescent");
    assert_eq!(st_wait.last_remediation_at_secs, Some(1_010));

    // At t = 1_045, prod is now quiescent and healed: Step 9 MUST NOT reset
    // last_remediation_at_secs = 1_045 or re-enter WaitingPostRemediationQuiet!
    cluster.return_settling_once = false;
    cluster.inner.now_secs = 1_045;
    cluster.inner.objects.insert(StoredObject::new(
        svc_key,
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "gw-svc", "namespace": "infra", "uid": "svc-1"},
            "spec": {"type": "ClusterIP"}
        }),
    ));
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("converge"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    let st_conv = cluster
        .inner
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_conv.phase, CupelPhase::Converged);
}

#[test]
fn finish_interrupted_abort_does_not_misfire_on_later_bounce_on_same_generation() {
    let svc_gvr = GvrSelector::core("v1", "services");
    let orphan_key = ObjectKey::namespaced(svc_gvr.clone(), "infra", "leak");
    let missing_key = ObjectKey::namespaced(svc_gvr, "infra", "gw-svc");

    let mut inner = setup_cluster(AssayMode::Remediate);
    inner.now_secs = 1_000;
    inner
        .cupels
        .get_mut(&("minkgw-system".into(), "cpl".into()))
        .expect("cpl")
        .spec
        .remediation
        .max_remediation_attempts = 2;
    inner.objects.insert(StoredObject::new(
        orphan_key.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "leak",
                "namespace": "infra",
                "uid": "leak-1",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "TCPRoute",
                    "name": "gone",
                    "uid": "gone-uid",
                    "controller": true
                }]
            },
            "spec": {"type": "ClusterIP"}
        }),
    ));
    let mut cluster = FailOnceCluster {
        inner,
        fail_target_read_once: false,
        fail_strip_once: false,
        fail_status_update_once: false,
    };
    let mut sb = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(ClusterSnapshot::default())),
        ..Default::default()
    };

    // Assay 1: fence -> drain timeout -> ScrubAbandoned (attempts=1, outcome=Aborted, gen=1).
    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("fin");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("fence"),
        ReconcileOutcome::RequeueImmediate
    );
    cluster
        .inner
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .terminating_replicas = Some(1);
    cluster.inner.now_secs += MAX_FENCE_DRAIN_WAIT_SECS;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("abort"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    let st_aborted = cluster
        .inner
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_aborted.phase, CupelPhase::Diverged);
    assert_eq!(
        st_aborted.last_remediation_outcome,
        Some(cupeler_types::RemediationReceiptOutcome::Aborted)
    );
    assert_eq!(st_aborted.remediation_attempts, 1);

    // Clear orphan and switch to missed-event drift (BounceTargetPods) on the SAME generation 1.
    cluster.inner.objects.remove(&orphan_key);
    cluster
        .inner
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .terminating_replicas = Some(0);
    let mut shadow_missing = ClusterSnapshot::default();
    shadow_missing.insert(StoredObject::new(
        missing_key,
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "gw-svc", "namespace": "infra"},
            "spec": {"type": "ClusterIP"}
        }),
    ));
    sb.default_outcome = Some(ShadowPollStatus::Quiescent(shadow_missing));

    // Advance past schedule deadline; Assay 2 writes BouncingTarget (pendingBounce) then
    // bounces pods, and we simulate the post-bounce status write conflicting.
    cluster.inner.now_secs += 300;
    let mut wrapped = FailOnStatusWriteCluster::new(cluster.inner, 2);
    assert!(
        reconcile_cupel("minkgw-system", "cpl", &mut wrapped, &mut sb).is_err(),
        "post-bounce status write must fail after bounce landed"
    );
    let st_mid = wrapped
        .inner
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert!(st_mid.pending_bounce.is_some());
    assert_eq!(st_mid.conditions[0].reason, "BouncingTarget");

    // Retry MUST confirm the bounce (attempts = 2, Completed) and MUST NOT misfire
    // `finish_interrupted_abort` into ScrubAbandoned!
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut wrapped.inner, &mut sb).expect("confirm"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    let st_confirmed = wrapped
        .inner
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_confirmed.phase, CupelPhase::Remediating);
    assert_eq!(
        st_confirmed.conditions[0].reason,
        "WaitingPostRemediationSettle"
    );
    assert!(st_confirmed.pending_bounce.is_none());
    assert_eq!(st_confirmed.remediation_attempts, 2);
    assert_eq!(
        st_confirmed.last_remediation_outcome,
        Some(cupeler_types::RemediationReceiptOutcome::Completed)
    );
}

/// Forwarding [`ClusterPort`] test fixture that injects a single transient
/// `PortError::Conflict` on the `fail_on_write`-th `update_cupel_status` call.
struct FailOnStatusWriteCluster {
    inner: InMemoryCluster,
    status_writes: usize,
    fail_on_write: usize,
}

impl FailOnStatusWriteCluster {
    fn new(inner: InMemoryCluster, fail_on_write: usize) -> Self {
        Self {
            inner,
            status_writes: 0,
            fail_on_write,
        }
    }
}

impl ClusterPort for FailOnStatusWriteCluster {
    fn now_secs(&self) -> u64 {
        self.inner.now_secs()
    }
    fn get_cupel(&self, ns: &str, name: &str) -> Result<Option<Cupel>, PortError> {
        self.inner.get_cupel(ns, name)
    }
    fn patch_cupel_finalizers(
        &mut self,
        ns: &str,
        name: &str,
        rv: Option<&str>,
        finalizers: Vec<String>,
    ) -> Result<Cupel, PortError> {
        self.inner.patch_cupel_finalizers(ns, name, rv, finalizers)
    }
    fn update_cupel_status(
        &mut self,
        ns: &str,
        name: &str,
        rv: Option<&str>,
        status: CupelStatus,
    ) -> Result<Cupel, PortError> {
        self.status_writes += 1;
        if self.status_writes == self.fail_on_write {
            return Err(PortError::Conflict("simulated status conflict".into()));
        }
        self.inner.update_cupel_status(ns, name, rv, status)
    }
    fn inspect_target(
        &self,
        ns: &str,
        target_ref: &TargetRef,
    ) -> Result<ControllerTargetInfo, PortError> {
        self.inner.inspect_target(ns, target_ref)
    }
    fn target_workload_status(
        &self,
        ns: &str,
        target_ref: &TargetRef,
    ) -> Result<TargetWorkloadStatus, PortError> {
        self.inner.target_workload_status(ns, target_ref)
    }
    fn observation_frames(
        &self,
        ns: &str,
        target_ref: &TargetRef,
        footprint: &DiscoveredFootprint,
        since_ts: Option<u64>,
    ) -> Result<Vec<cupeler_core::quiescence::ObservationFrame>, PortError> {
        self.inner
            .observation_frames(ns, target_ref, footprint, since_ts)
    }
    fn snapshot_cluster(
        &self,
        footprint: &DiscoveredFootprint,
        target_ns: &str,
    ) -> Result<ClusterSnapshot, PortError> {
        self.inner.snapshot_cluster(footprint, target_ns)
    }
    fn apply_target_fence(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        expected: &TargetExpectedRevision,
        pause_annotation: &str,
        fenced_by: Option<&str>,
        fence_plan_json: Option<&str>,
    ) -> Result<(), PortError> {
        self.inner.apply_target_fence(
            ns,
            target_ref,
            expected,
            pause_annotation,
            fenced_by,
            fence_plan_json,
        )
    }
    fn mark_target_scrub_completed(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        fenced_by: Option<&str>,
    ) -> Result<(), PortError> {
        self.inner
            .mark_target_scrub_completed(ns, target_ref, fenced_by)
    }
    fn unfence_and_restart_target(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        pause_annotation: &str,
        fenced_by: Option<&str>,
        restart_token: &str,
    ) -> Result<(), PortError> {
        self.inner.unfence_and_restart_target(
            ns,
            target_ref,
            pause_annotation,
            fenced_by,
            restart_token,
        )
    }
    fn bounce_target_pods(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        expected: &TargetExpectedRevision,
        restart_token: &str,
    ) -> Result<(), PortError> {
        self.inner
            .bounce_target_pods(ns, target_ref, expected, restart_token)
    }
    fn circuit_break_target(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        expected: &TargetExpectedRevision,
        pause_annotation: &str,
        owner: &str,
        generation: i64,
        allow_scale_zero: bool,
    ) -> Result<(), PortError> {
        self.inner.circuit_break_target(
            ns,
            target_ref,
            expected,
            pause_annotation,
            owner,
            generation,
            allow_scale_zero,
        )
    }
    fn clear_circuit_breaker(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        pause_annotation: &str,
        expected_owner: &str,
        restart_token: &str,
    ) -> Result<(), PortError> {
        self.inner.clear_circuit_breaker(
            ns,
            target_ref,
            pause_annotation,
            expected_owner,
            restart_token,
        )
    }
    fn delete_object(
        &mut self,
        target_ns: &str,
        target_ref: &TargetRef,
        guard: &crate::port::ScrubTargetGuard,
        key: &ObjectKey,
        preconditions: &ObjectPreconditions,
    ) -> Result<(), PortError> {
        self.inner
            .delete_object(target_ns, target_ref, guard, key, preconditions)
    }
    fn strip_object_status(
        &mut self,
        target_ns: &str,
        target_ref: &TargetRef,
        guard: &crate::port::ScrubTargetGuard,
        key: &ObjectKey,
        rules: &[StatusStripRule],
        preconditions: &ObjectPreconditions,
    ) -> Result<(), PortError> {
        self.inner
            .strip_object_status(target_ns, target_ref, guard, key, rules, preconditions)
    }
}

#[test]
fn sibling_fence_after_applied_bounce_conflict_preserves_attempt_and_uid_check_guards_replacement()
{
    let svc_gvr = GvrSelector::core("v1", "services");
    let svc_key = ObjectKey::namespaced(svc_gvr, "infra", "gw-svc");

    let mut inner = setup_cluster(AssayMode::Remediate);
    inner.now_secs = 1_000;
    inner
        .cupels
        .get_mut(&("minkgw-system".into(), "cpl".into()))
        .expect("cpl")
        .spec
        .remediation
        .max_remediation_attempts = 1;

    let mut shadow_missing = ClusterSnapshot::default();
    shadow_missing.insert(StoredObject::new(
        svc_key,
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "gw-svc", "namespace": "infra"},
            "spec": {"type": "ClusterIP"}
        }),
    ));
    let mut sb = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(shadow_missing)),
        ..Default::default()
    };

    reconcile_cupel("minkgw-system", "cpl", &mut inner, &mut sb).expect("fin");

    // Simulate post-bounce status write conflict (write 1 = BouncingTarget succeeds,
    // bounce_target_pods lands on Deployment gen 1 -> 2, write 2 conflicts).
    let mut wrapped = FailOnStatusWriteCluster::new(inner, 2);
    assert!(reconcile_cupel("minkgw-system", "cpl", &mut wrapped, &mut sb).is_err());
    let mut cluster = wrapped.inner;

    // Sibling Cupel B fences the target Deployment before Cupel A retries;
    // the pod template STILL carries Cupel A's bounce token.
    let target_ref = sample_cupel(AssayMode::Remediate).spec.target_ref;
    let w_pre_fence = cluster
        .target_workload_status("minkgw-system", &target_ref)
        .expect("w");
    assert_eq!(w_pre_fence.generation, 2);
    cluster
        .apply_target_fence(
            "minkgw-system",
            &target_ref,
            &TargetExpectedRevision::from_status(&w_pre_fence),
            DEFAULT_PAUSE_ANNOTATION,
            Some("minkgw-system/sibling"),
            Some("{\"assayId\":\"sib-1\",\"generation\":1,\"fencedAtSecs\":1000,\"actions\":[]}"),
        )
        .expect("sibling fence");
    assert_eq!(
        cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())].generation,
        3
    );

    // Part A: Cupel A retries while sibling fence is active. Step 5c MUST commit
    // Cupel A's bounce receipt (attempts=1, pendingBounce=None) BEFORE Step 6b.
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("confirm before sib"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    let st_counted = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert!(st_counted.pending_bounce.is_none());
    assert_eq!(st_counted.remediation_attempts, 1);

    // Next poll while sibling still holds fence enters WaitingSiblingFenceRelease
    // while keeping remediation_attempts == 1.
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("wait sibling"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    let st_waiting = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(
        st_waiting.conditions[0].reason,
        "WaitingSiblingFenceRelease"
    );
    assert_eq!(st_waiting.remediation_attempts, 1);

    // Sibling releases fence (overwriting RESTARTED_GEN_ANNOTATION, bumping gen 3 -> 4).
    cluster
        .unfence_and_restart_target(
            "minkgw-system",
            &target_ref,
            DEFAULT_PAUSE_ANNOTATION,
            Some("minkgw-system/sibling"),
            "sibling-resume-1",
        )
        .expect("sibling unfence");
    let gen_after_sibling =
        cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())].generation;
    assert_eq!(gen_after_sibling, 4);

    // Cupel A reassesses: drift still present, but maxRemediationAttempts = 1 is ALREADY
    // exhausted -> reports Diverged WITHOUT bouncing again; Deployment generation stays 4!
    cluster.now_secs += 30;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("exhausted"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    assert_eq!(
        cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())].generation,
        gen_after_sibling,
        "must not issue a second bounce exceeding maxRemediationAttempts = 1"
    );
    let st_final = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_final.phase, CupelPhase::Diverged);
    assert_eq!(st_final.remediation_attempts, 1);

    // Part B: Same-name replacement Deployment with a NEW UID carrying a copied
    // RESTARTED_GEN_ANNOTATION must NOT confirm the old pendingBounce!
    let mut repl_cluster = setup_cluster(AssayMode::Remediate);
    repl_cluster.now_secs = 2_000;
    reconcile_cupel("minkgw-system", "cpl", &mut repl_cluster, &mut sb).expect("fin repl");
    let mut cpl = repl_cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl");
    cpl.status = Some(CupelStatus {
        phase: CupelPhase::Remediating,
        assay_run_counter: 1,
        remediation_generation: Some(1),
        remediation_attempts: 1,
        pending_bounce: Some(cupeler_types::PendingBounceStatus {
            assay_id: "copied-token-r1".into(),
            generation: 1,
            target_uid: "deploy-uid-1".into(),
            target_generation: 1,
            attempt_number: 1,
        }),
        ..Default::default()
    });
    repl_cluster
        .cupels
        .insert(("minkgw-system".into(), "cpl".into()), cpl);
    {
        let w = repl_cluster
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w");
        w.uid = "deploy-uid-replacement".into();
        w.template_annotations
            .insert(RESTARTED_GEN_ANNOTATION.into(), "copied-token-r1".into());
    }
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut repl_cluster, &mut sb).expect("uid mismatch"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    let st_repl = repl_cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(
        st_repl.remediation_attempts, 0,
        "mismatched workload UID must refund reserved bounce and never credit a copied token"
    );
    assert_eq!(st_repl.conditions[0].reason, "WaitingSiblingTargetControl");
    assert!(st_repl.pending_bounce.is_none());
}

#[test]
fn sibling_fence_finishing_before_bounce_recovery_keeps_budget_at_generation_four() {
    let svc_gvr = GvrSelector::core("v1", "services");
    let svc_key = ObjectKey::namespaced(svc_gvr, "infra", "gw-svc");

    let mut inner = setup_cluster(AssayMode::Remediate);
    inner.now_secs = 1_000;
    inner
        .cupels
        .get_mut(&("minkgw-system".into(), "cpl".into()))
        .expect("cpl")
        .spec
        .remediation
        .max_remediation_attempts = 1;

    let mut shadow_missing = ClusterSnapshot::default();
    shadow_missing.insert(StoredObject::new(
        svc_key,
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "gw-svc", "namespace": "infra"},
            "spec": {"type": "ClusterIP"}
        }),
    ));
    let mut sb = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(shadow_missing)),
        ..Default::default()
    };

    reconcile_cupel("minkgw-system", "cpl", &mut inner, &mut sb).expect("fin");

    // Cupel A writes BouncingTarget (reserving attempt 1), bounces Deployment gen 1 -> 2,
    // and hits a status-write conflict on the post-bounce commit.
    let mut wrapped = FailOnStatusWriteCluster::new(inner, 2);
    assert!(reconcile_cupel("minkgw-system", "cpl", &mut wrapped, &mut sb).is_err());
    let mut cluster = wrapped.inner;

    // Sibling B fences (gen 2 -> 3) AND unfences (gen 3 -> 4, overwriting Cupel A's
    // RESTARTED_GEN_ANNOTATION) completely BEFORE Cupel A polls again.
    let target_ref = sample_cupel(AssayMode::Remediate).spec.target_ref;
    let w_pre_fence = cluster
        .target_workload_status("minkgw-system", &target_ref)
        .expect("w");
    assert_eq!(w_pre_fence.generation, 2);
    cluster
        .apply_target_fence(
            "minkgw-system",
            &target_ref,
            &TargetExpectedRevision::from_status(&w_pre_fence),
            DEFAULT_PAUSE_ANNOTATION,
            Some("minkgw-system/sibling"),
            Some("{\"assayId\":\"sib-1\",\"generation\":1,\"fencedAtSecs\":1000,\"actions\":[]}"),
        )
        .expect("sibling fence");
    cluster
        .unfence_and_restart_target(
            "minkgw-system",
            &target_ref,
            DEFAULT_PAUSE_ANNOTATION,
            Some("minkgw-system/sibling"),
            "sibling-resume-1",
        )
        .expect("sibling unfence");
    assert_eq!(
        cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())].generation,
        4
    );

    // Cupel A recovers: same Deployment UID, generation advanced past pending.target_generation
    // with sibling's token. Must clear pendingBounce while KEEPING attempt 1 reserved.
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("deferred recovery"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    let st_wait = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_wait.conditions[0].reason, "WaitingSiblingTargetControl");
    assert!(st_wait.pending_bounce.is_none());
    assert_eq!(st_wait.remediation_attempts, 1);

    // 30s later, Cupel A reassesses: drift still present, but maxRemediationAttempts = 1
    // is already exhausted -> must report Diverged WITHOUT bouncing to generation 5!
    cluster.now_secs += 30;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("reassess"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    assert_eq!(
        cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())].generation,
        4,
        "Deployment must stay at generation 4 instead of bouncing past maxRemediationAttempts"
    );
    let st_final = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_final.phase, CupelPhase::Diverged);
    assert_eq!(st_final.remediation_attempts, 1);
}

#[test]
fn orphan_sandbox_status_before_teardown_preserves_monotonic_run_seq_and_quiet_window_cleans_orphans()
 {
    let mut base_cluster = setup_cluster(AssayMode::Audit);
    let mut sb = InMemorySandboxBackend::default();
    reconcile_cupel("minkgw-system", "cpl", &mut base_cluster, &mut sb).expect("finalizer");

    // Seed an unrecorded orphan sandbox (run_seq = 1 while CupelStatus still has counter = 0)
    // and mark target rollout incomplete so Step 9 enters WaitingTargetRollout.
    sb.ensure_sandbox(cupeler_sandbox::backend::SandboxRequest {
        assay_id: "orphan-g1-r1".into(),
        run_seq: 1,
        sandbox_namespace: "cupeler-assay-orphan-g1-r1".into(),
        cupel_ns: "minkgw-system".into(),
        cupel_name: "cpl".into(),
        started_generation: 1,
        target_uid: "deploy-uid-1".into(),
        target_generation: 1,
        snapshot_digest: "stale-digest".into(),
        seed: std::sync::Arc::new(cupeler_core::sanitize::SanitizedSeed::default()),
        observable_gvrs: BTreeSet::new(),
        images: cupeler_types::SandboxImages::default(),
        pod_overrides: cupeler_types::PodOverrides::default(),
        target_deployment: None,
        crds: Vec::new(),
        oracle_quiet_period_secs: 5,
        max_settle_timeout_secs: 30,
    })
    .expect("seed orphan r1");
    base_cluster
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .terminating_replicas = Some(1);

    // Inject a transient status-write conflict on WaitingTargetRollout: the orphan
    // sandbox MUST NOT be torn down before status persists `assay_run_counter = 1`.
    let mut cluster = FailOnStatusWriteCluster::new(base_cluster, 1);
    assert!(matches!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb),
        Err(PortError::Conflict(_))
    ));
    assert_eq!(
        sb.active_sandboxes("minkgw-system", "cpl")
            .expect("active")
            .len(),
        1,
        "status-write failure must leave orphan sandbox alive so floor_run_seq survives retry"
    );

    // Retry succeeds: persists assay_run_counter = 1 BEFORE tearing down orphan-g1-r1.
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("rollout retry"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    assert!(
        sb.active_sandboxes("minkgw-system", "cpl")
            .expect("active")
            .is_empty()
    );
    let st_rollout = cluster
        .inner
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_rollout.assay_run_counter, 1);
    assert_eq!(st_rollout.conditions[0].reason, "WaitingTargetRollout");

    // Now finish rollout, set `last_remediation_at_secs = Some(now)` so Step 9 enters
    // WaitingPostRemediationQuiet, and plant an unrecorded orphan sandbox (run_seq = 2).
    cluster
        .inner
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .terminating_replicas = Some(0);
    {
        let cpl = cluster
            .inner
            .cupels
            .get_mut(&("minkgw-system".into(), "cpl".into()))
            .expect("cpl");
        cpl.status.as_mut().expect("st").last_remediation_at_secs = Some(cluster.inner.now_secs);
    }
    sb.ensure_sandbox(cupeler_sandbox::backend::SandboxRequest {
        assay_id: "orphan-g1-r2".into(),
        run_seq: 2,
        sandbox_namespace: "cupeler-assay-orphan-g1-r2".into(),
        cupel_ns: "minkgw-system".into(),
        cupel_name: "cpl".into(),
        started_generation: 1,
        target_uid: "deploy-uid-1".into(),
        target_generation: 1,
        snapshot_digest: "stale-digest-2".into(),
        seed: std::sync::Arc::new(cupeler_core::sanitize::SanitizedSeed::default()),
        observable_gvrs: BTreeSet::new(),
        images: cupeler_types::SandboxImages::default(),
        pod_overrides: cupeler_types::PodOverrides::default(),
        target_deployment: None,
        crds: Vec::new(),
        oracle_quiet_period_secs: 5,
        max_settle_timeout_secs: 30,
    })
    .expect("seed orphan r2");

    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("quiet wait"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    assert!(
        sb.active_sandboxes("minkgw-system", "cpl")
            .expect("active")
            .is_empty(),
        "WaitingPostRemediationQuiet must tear down unrecorded orphan sandboxes"
    );
    let st_quiet = cluster
        .inner
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_quiet.assay_run_counter, 2);
    assert_eq!(st_quiet.conditions[0].reason, "WaitingPostRemediationQuiet");
}

#[test]
fn generic_confirmed_manager_detects_hot_loop_and_write_war_only_on_owned_keys() {
    let myapp_gvr = GvrSelector::new("example.io", "v1", "myapps");
    let dep_gvr = GvrSelector::new("apps", "v1", "deployments");
    let cm_gvr = GvrSelector::core("v1", "configmaps");

    let myapp_key = ObjectKey::namespaced(myapp_gvr, "apps", "web");
    let dep_key = ObjectKey::namespaced(dep_gvr, "apps", "web-dep");
    let other_cm_key = ObjectKey::namespaced(cm_gvr, "apps", "other-op-cm");

    let mut cluster = InMemoryCluster {
        now_secs: 100,
        ..Default::default()
    };
    let mut cupel = sample_cupel(AssayMode::Audit);
    cupel.metadata.namespace = Some("apps".into());
    cupel.spec.target_ref.name = "myapp-operator".into();
    cupel.spec.status_strip.clear();
    cupel.spec.schedule_interval_seconds = 300;
    cluster.upsert_cupel(cupel);

    cluster.workloads.insert(
        ("apps".into(), "myapp-operator".into()),
        TargetWorkloadState {
            info: ControllerTargetInfo {
                deployment_name: "myapp-operator".into(),
                namespace: "apps".into(),
                service_account: "myapp-sa".into(),
                served_versions: BTreeMap::from([(
                    ("example.io".into(), "myapps".into()),
                    "v1".into(),
                )]),
                rbac_rules: vec![
                    RbacRule {
                        api_groups: vec!["example.io".into()],
                        resources: vec!["myapps".into()],
                        verbs: vec!["get".into(), "list".into(), "watch".into()],
                        ..Default::default()
                    },
                    RbacRule {
                        api_groups: vec!["example.io".into()],
                        resources: vec!["myapps/status".into()],
                        verbs: vec!["get".into(), "patch".into(), "update".into()],
                        ..Default::default()
                    },
                    RbacRule {
                        api_groups: vec!["apps".into()],
                        resources: vec!["deployments".into()],
                        verbs: vec![
                            "get".into(),
                            "list".into(),
                            "watch".into(),
                            "create".into(),
                            "patch".into(),
                            "delete".into(),
                        ],
                        ..Default::default()
                    },
                    RbacRule {
                        api_groups: vec!["".into()],
                        resources: vec!["configmaps".into()],
                        verbs: vec![
                            "get".into(),
                            "list".into(),
                            "watch".into(),
                            "create".into(),
                            "patch".into(),
                            "delete".into(),
                        ],
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
            uid: "myapp-deploy-uid".into(),
            generation: 1,
            replicas: 1,
            fence_drain_pending: false,
            terminating_replicas: None,
            annotations: BTreeMap::new(),
            template_annotations: BTreeMap::new(),
            write_war_active: false,
            contested_key: None,
            rollout_pending: false,
            surge_replicas: 0,
            unavailable_replicas: 0,
        },
    );

    cluster.objects.insert(StoredObject::new(
        myapp_key.clone(),
        json!({
            "apiVersion": "example.io/v1",
            "kind": "MyApp",
            "metadata": {"name": "web", "namespace": "apps", "uid": "myapp-1", "generation": 1}
        }),
    ));
    cluster.objects.insert(StoredObject::new(
        dep_key.clone(),
        json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {
                "name": "web-dep",
                "namespace": "apps",
                "uid": "dep-1",
                "generation": 1,
                "ownerReferences": [{
                    "apiVersion": "example.io/v1",
                    "kind": "MyApp",
                    "name": "web",
                    "uid": "myapp-1",
                    "controller": true
                }],
                "managedFields": [{"manager": "manager", "fieldsV1": {"f:spec": {}}}]
            },
            "spec": {"replicas": 1}
        }),
    ));
    cluster.objects.insert(StoredObject::new(
        other_cm_key.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": "other-op-cm",
                "namespace": "apps",
                "uid": "other-cm-1",
                "generation": 1,
                "managedFields": [{"manager": "manager", "fieldsV1": {"f:data": {}}}]
            },
            "data": {"k": "v"}
        }),
    ));

    let mut sb = InMemorySandboxBackend::with_simulator(|req| {
        let myapp_key = ObjectKey::namespaced(
            GvrSelector::new("example.io", "v1", "myapps"),
            "apps",
            "web",
        );
        let dep_key = ObjectKey::namespaced(
            GvrSelector::new("apps", "v1", "deployments"),
            "apps",
            "web-dep",
        );
        let mut shadow = ClusterSnapshot {
            objects: req.seed.objects.clone(),
        };
        if let Some(myapp) = req.seed.objects.get(&myapp_key) {
            let uid = myapp.uid().unwrap_or("myapp-1");
            shadow.insert(StoredObject::new(
                dep_key,
                json!({
                    "apiVersion": "apps/v1",
                    "kind": "Deployment",
                    "metadata": {
                        "name": "web-dep",
                        "namespace": "apps",
                        "uid": "shadow-dep-1",
                        "ownerReferences": [{
                            "apiVersion": "example.io/v1",
                            "kind": "MyApp",
                            "name": "web",
                            "uid": uid,
                            "controller": true
                        }],
                        "managedFields": [{"manager": "manager", "fieldsV1": {"f:spec": {}}}]
                    },
                    "spec": {"replicas": 1}
                }),
            ));
        }
        ShadowPollStatus::Quiescent(shadow)
    });

    // Step A: initial assay learns generic "manager" and converges.
    reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("fin");
    assert_eq!(
        reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("assay 1"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    let st1 = cluster
        .get_cupel("apps", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st1.phase, CupelPhase::Converged);
    assert_eq!(st1.observed_field_managers, vec!["manager".to_string()]);

    // Step B: advance past schedule interval; unrelated operator's "manager" churning
    // an unowned ConfigMap must NOT trigger hot-loop or write-war.
    cluster.now_secs = 450;
    let unrelated_frames: Vec<cupeler_core::quiescence::ObservationFrame> = (0u64..5)
        .map(|i| cupeler_core::quiescence::ObservationFrame {
            timestamp_secs: 450 + i,
            versions: BTreeMap::from([(
                other_cm_key.clone(),
                cupeler_core::quiescence::ObjectVersionSample {
                    generation: Some(1),
                    resource_version: format!("{}", 10 + i),
                    last_manager: Some("manager".into()),
                    field_owners: BTreeMap::from([("f:data".into(), "manager".into())]),
                },
            )]),
        })
        .collect();
    cluster.custom_frames = Some(unrelated_frames);
    reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("unrelated churn");
    let st_wait = cluster
        .get_cupel("apps", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_wait.phase, CupelPhase::WaitingProdQuiescent);
    assert_eq!(st_wait.conditions[0].reason, "WaitingProdQuiescent");
    assert_eq!(
        st_wait.observed_field_managers,
        vec!["manager".to_string()],
        "waiting for quiescence must keep confirmed generic manager for subsequent polls"
    );

    // Step C: "manager" hot-looping on strongly-owned child Deployment/web-dep IS caught.
    let hot_loop_frames: Vec<cupeler_core::quiescence::ObservationFrame> = (0u64..5)
        .map(|i| cupeler_core::quiescence::ObservationFrame {
            timestamp_secs: 460 + i,
            versions: BTreeMap::from([(
                dep_key.clone(),
                cupeler_core::quiescence::ObjectVersionSample {
                    generation: Some(1),
                    resource_version: format!("{}", 20 + i),
                    last_manager: Some("manager".into()),
                    field_owners: BTreeMap::from([("f:spec".into(), "manager".into())]),
                },
            )]),
        })
        .collect();
    cluster.custom_frames = Some(hot_loop_frames);
    assert_eq!(
        reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("hot loop"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    let st_hot = cluster
        .get_cupel("apps", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_hot.phase, CupelPhase::Oscillating);
    assert_eq!(st_hot.conditions[0].reason, "SingleControllerHotLoop");

    // Step D: switch to Remediate, re-learn "manager", then verify a write war between
    // generic "manager" and a rival controller on owned Deployment/web-dep trips the breaker.
    cluster.custom_frames = None;
    cluster.now_secs = 800;
    {
        let cpl = cluster
            .cupels
            .get_mut(&("apps".into(), "cpl".into()))
            .expect("cpl");
        cpl.spec.mode = AssayMode::Remediate;
        cpl.metadata.generation = Some(2);
    }
    assert_eq!(
        reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("relearn"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    cluster.now_secs = 1150;
    let war_frames: Vec<cupeler_core::quiescence::ObservationFrame> = (0u64..4)
        .map(|i| {
            let mgr = if i % 2 == 0 {
                "manager"
            } else {
                "rival-controller"
            };
            cupeler_core::quiescence::ObservationFrame {
                timestamp_secs: 1150 + i,
                versions: BTreeMap::from([(
                    dep_key.clone(),
                    cupeler_core::quiescence::ObjectVersionSample {
                        generation: Some(1),
                        resource_version: format!("{}", 40 + i),
                        last_manager: Some(mgr.into()),
                        field_owners: BTreeMap::from([("f:spec".into(), mgr.into())]),
                    },
                )]),
            }
        })
        .collect();
    cluster.custom_frames = Some(war_frames);
    assert_eq!(
        reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("circuit break"),
        ReconcileOutcome::AwaitChange
    );
    let st_cb = cluster
        .get_cupel("apps", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_cb.phase, CupelPhase::CircuitBroken);
    let w = &cluster.workloads[&("apps".into(), "myapp-operator".into())];
    assert_eq!(w.replicas, 0);
    assert_eq!(
        w.annotations
            .get(CIRCUIT_BROKEN_ANNOTATION)
            .map(String::as_str),
        Some("true")
    );
}

#[test]
fn degraded_progressed_target_is_assayed_while_stuck_rollout_times_out_to_target_unavailable() {
    let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
    let svc_gvr = GvrSelector::core("v1", "services");
    let route_key = ObjectKey::namespaced(route_gvr, "apps", "r");
    let orphan_key = ObjectKey::namespaced(svc_gvr, "infra", "leaked");

    let mut cluster = setup_cluster(AssayMode::Audit);
    cluster.now_secs = 100;
    {
        let cpl = cluster
            .cupels
            .get_mut(&("minkgw-system".into(), "cpl".into()))
            .expect("cpl");
        cpl.spec.max_settle_timeout_seconds = 60;
        cpl.spec.prod_quiet_period_seconds = 20;
        cpl.spec.schedule_interval_seconds = 300;
    }
    // Target has 2 of 3 replicas available (degraded, but rollout progressed).
    {
        let w = cluster
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w");
        w.replicas = 3;
        w.unavailable_replicas = 1;
    }
    cluster.objects.insert(StoredObject::new(
        route_key.clone(),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "uid": "r-1", "generation": 1}
        }),
    ));
    cluster.objects.insert(StoredObject::new(
        orphan_key.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "leaked",
                "namespace": "infra",
                "uid": "svc-1",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "TCPRoute",
                    "name": "deleted-route",
                    "uid": "gone-uid",
                    "controller": true
                }]
            }
        }),
    ));

    let mut snap = ClusterSnapshot::default();
    snap.insert(StoredObject::new(
        route_key.clone(),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "uid": "r-1", "generation": 1}
        }),
    ));
    let mut sb = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(snap)),
        start_settling: true,
        ..Default::default()
    };

    // Subcase A: Degraded-but-progressed target outside post-remediation proceeds through
    // Step 9 AND poll_active_assay without hanging in WaitingTargetRollout or invalidating.
    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("fin");
    let start_out = reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("boot");
    assert!(matches!(start_out, ReconcileOutcome::RequeueAfterSecs(_)));
    let st_running = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_running.phase, CupelPhase::RunningShadow);

    for entry in sb.entries.values_mut() {
        entry.settling = false;
    }
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("finish"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    let st_div = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_div.phase, CupelPhase::Diverged);
    assert_eq!(
        st_div.last_assay.expect("summary").divergences[0].key,
        orphan_key
    );

    // Subcase B: Permanently stuck rollout is bounded by maxSettleTimeoutSeconds (60s)
    // and settles in Inconclusive/TargetUnavailable with a periodic schedule deadline.
    cluster
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .rollout_pending = true;
    cluster.now_secs = 1000;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("wait 1"),
        ReconcileOutcome::RequeueAfterSecs(20)
    );
    let st_w1 = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_w1.conditions[0].reason, "WaitingTargetRollout");
    assert_eq!(st_w1.rollout_wait_started_at_secs, Some(1000));

    cluster.now_secs = 1030;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("wait 2"),
        ReconcileOutcome::RequeueAfterSecs(20)
    );
    let st_w2 = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_w2.conditions[0].reason, "WaitingTargetRollout");
    assert_eq!(st_w2.rollout_wait_started_at_secs, Some(1000));

    cluster.now_secs = 1060;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("timeout"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    let st_unavail = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_unavail.phase, CupelPhase::Inconclusive);
    assert_eq!(st_unavail.conditions[0].reason, "TargetUnavailable");
    assert_eq!(st_unavail.observed_generation, Some(1));
    assert_eq!(st_unavail.rollout_wait_started_at_secs, None);
    assert_eq!(st_unavail.next_assay_at_secs, Some(1360));

    // Reconciling before nextAssayAtSecs remains settled (no busy spin).
    cluster.now_secs = 1100;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("settled"),
        ReconcileOutcome::RequeueAfterSecs(260)
    );

    // Subcase C: Inside a post-remediation settle window, unavailable_replicas = 1 DOES
    // wait for full availability (is_rollout_complete) and also terminates at TargetUnavailable.
    cluster
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .rollout_pending = false;
    cluster.now_secs = 2000;
    {
        let cpl = cluster
            .cupels
            .get_mut(&("minkgw-system".into(), "cpl".into()))
            .expect("cpl");
        cpl.spec.mode = AssayMode::Remediate;
        cpl.metadata.generation = Some(2);
        let st = cpl.status.as_mut().expect("st");
        st.phase = CupelPhase::Remediating;
        st.last_remediation_at_secs = Some(2000);
        st.rollout_wait_started_at_secs = None;
        st.conditions[0].reason = "WaitingPostRemediationSettle".into();
    }
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("post-rem wait"),
        ReconcileOutcome::RequeueAfterSecs(20)
    );
    let st_pr_wait = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(
        st_pr_wait.conditions[0].reason,
        "WaitingPostRemediationRollout"
    );
    assert_eq!(st_pr_wait.rollout_wait_started_at_secs, Some(2000));

    cluster.now_secs = 2060;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("post-rem timeout"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    let st_pr_unavail = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_pr_unavail.phase, CupelPhase::Inconclusive);
    assert_eq!(
        st_pr_unavail.conditions[0].reason,
        "PostRemediationTargetUnavailable"
    );
    assert_eq!(st_pr_unavail.last_remediation_at_secs, None);
    assert_eq!(st_pr_unavail.rollout_wait_started_at_secs, None);

    // A watch event 1s later while `unavailable_replicas == 1` (`is_rollout_progressed() == true`
    // but `is_rollout_complete() == false`) MUST NOT bypass `scheduleIntervalSeconds` or self-clear!
    cluster.now_secs = 2061;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("still unavailable"),
        ReconcileOutcome::RequeueAfterSecs(299)
    );
    let st_still = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_still.phase, CupelPhase::Inconclusive);
    assert_eq!(
        st_still.conditions[0].reason,
        "PostRemediationTargetUnavailable"
    );

    // Same in one-shot mode (`scheduleIntervalSeconds = 0`): stays AwaitChange until full
    // availability (`unavailable_replicas == 0`), then immediately recovers on watch event!
    let mut one_shot_pr = cluster.clone();
    one_shot_pr
        .cupels
        .get_mut(&("minkgw-system".into(), "cpl".into()))
        .expect("cpl")
        .spec
        .schedule_interval_seconds = 0;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut one_shot_pr, &mut sb)
            .expect("one-shot still unavailable"),
        ReconcileOutcome::AwaitChange
    );
    one_shot_pr
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .unavailable_replicas = 0;
    one_shot_pr.now_secs = 2070;
    let mut sb_clean = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(ClusterSnapshot::default())),
        ..Default::default()
    };
    reconcile_cupel("minkgw-system", "cpl", &mut one_shot_pr, &mut sb_clean)
        .expect("one-shot recovered");
    let st_pr_rec = one_shot_pr
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_ne!(
        st_pr_rec.phase,
        CupelPhase::Inconclusive,
        "full availability after PostRemediationTargetUnavailable must trigger immediate recovery"
    );
}

#[test]
fn shared_generic_field_manager_emits_coverage_reduced_condition_unless_explicitly_opted_in() {
    let myapp_gvr = GvrSelector::new("example.io", "v1", "myapps");
    let dep_gvr = GvrSelector::new("apps", "v1", "deployments");
    let myapp_key = ObjectKey::namespaced(myapp_gvr, "apps", "web");
    let dep_key = ObjectKey::namespaced(dep_gvr, "apps", "web-dep");

    let run_case = |shadow_mgr: &'static str, explicit_managers: Vec<String>| {
        let mut cluster = InMemoryCluster {
            now_secs: 100,
            ..Default::default()
        };
        let mut cupel = sample_cupel(AssayMode::Audit);
        cupel.metadata.namespace = Some("apps".into());
        cupel.spec.target_ref.name = "myapp-operator".into();
        cupel.spec.status_strip.clear();
        cupel.spec.discovery.field_managers = explicit_managers;
        cluster.upsert_cupel(cupel);

        cluster.workloads.insert(
            ("apps".into(), "myapp-operator".into()),
            TargetWorkloadState {
                info: ControllerTargetInfo {
                    deployment_name: "myapp-operator".into(),
                    namespace: "apps".into(),
                    service_account: "myapp-sa".into(),
                    served_versions: BTreeMap::from([(
                        ("example.io".into(), "myapps".into()),
                        "v1".into(),
                    )]),
                    rbac_rules: vec![
                        RbacRule {
                            api_groups: vec!["example.io".into()],
                            resources: vec!["myapps".into()],
                            verbs: vec!["get".into(), "list".into(), "watch".into()],
                            ..Default::default()
                        },
                        RbacRule {
                            api_groups: vec!["apps".into()],
                            resources: vec!["deployments".into()],
                            verbs: vec![
                                "get".into(),
                                "list".into(),
                                "watch".into(),
                                "create".into(),
                                "patch".into(),
                                "delete".into(),
                            ],
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                },
                uid: "myapp-deploy-uid".into(),
                generation: 1,
                replicas: 1,
                fence_drain_pending: false,
                terminating_replicas: None,
                annotations: BTreeMap::new(),
                template_annotations: BTreeMap::new(),
                write_war_active: false,
                contested_key: None,
                rollout_pending: false,
                surge_replicas: 0,
                unavailable_replicas: 0,
            },
        );
        cluster.objects.insert(StoredObject::new(
            myapp_key.clone(),
            json!({
                "apiVersion": "example.io/v1",
                "kind": "MyApp",
                "metadata": {"name": "web", "namespace": "apps", "uid": "myapp-1"}
            }),
        ));
        cluster.objects.insert(StoredObject::new(
            dep_key.clone(),
            json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {
                    "name": "web-dep",
                    "namespace": "apps",
                    "uid": "dep-1",
                    "ownerReferences": [{
                        "apiVersion": "example.io/v1",
                        "kind": "MyApp",
                        "name": "web",
                        "uid": "myapp-1",
                        "controller": true
                    }],
                    "managedFields": [{"manager": shadow_mgr, "fieldsV1": {"f:spec": {}}}]
                },
                "spec": {"replicas": 1}
            }),
        ));

        let mut sb = InMemorySandboxBackend::with_simulator(move |req| {
            let dep_key = ObjectKey::namespaced(
                GvrSelector::new("apps", "v1", "deployments"),
                "apps",
                "web-dep",
            );
            let mut shadow = ClusterSnapshot {
                objects: req.seed.objects.clone(),
            };
            shadow.insert(StoredObject::new(
                dep_key,
                json!({
                    "apiVersion": "apps/v1",
                    "kind": "Deployment",
                    "metadata": {
                        "name": "web-dep",
                        "namespace": "apps",
                        "uid": "shadow-dep-1",
                        "ownerReferences": [{
                            "apiVersion": "example.io/v1",
                            "kind": "MyApp",
                            "name": "web",
                            "uid": "myapp-1",
                            "controller": true
                        }],
                        "managedFields": [{"manager": shadow_mgr, "fieldsV1": {"f:spec": {}}}]
                    },
                    "spec": {"replicas": 1}
                }),
            ));
            ShadowPollStatus::Quiescent(shadow)
        });

        reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("fin");
        assert_eq!(
            reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("assay"),
            ReconcileOutcome::RequeueAfterSecs(300)
        );
        cluster
            .get_cupel("apps", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st")
    };

    // Generic "manager" without explicit opt-in emits CoverageReduced/SharedFieldManagerName.
    let st_generic = run_case("manager", Vec::new());
    assert_eq!(st_generic.phase, CupelPhase::Converged);
    let cov = st_generic
        .conditions
        .iter()
        .find(|c| c.type_ == "CoverageReduced")
        .expect("CoverageReduced condition must be emitted for unopted generic manager");
    assert_eq!(cov.status, "True");
    assert_eq!(cov.reason, "SharedFieldManagerName");
    assert!(cov.message.contains("manager"));
    assert!(cov.message.contains("spec.discovery.fieldManagers"));

    // Explicit opt-in suppresses CoverageReduced.
    let st_opted_in = run_case("manager", vec!["manager".into()]);
    assert_eq!(st_opted_in.phase, CupelPhase::Converged);
    assert!(
        !st_opted_in
            .conditions
            .iter()
            .any(|c| c.type_ == "CoverageReduced"),
        "explicit spec.discovery.fieldManagers opt-in must not emit CoverageReduced"
    );

    // Unique manager name does not emit CoverageReduced.
    let st_unique = run_case("myapp-operator", Vec::new());
    assert_eq!(st_unique.phase, CupelPhase::Converged);
    assert!(
        !st_unique
            .conditions
            .iter()
            .any(|c| c.type_ == "CoverageReduced"),
        "unique operator field manager must not emit CoverageReduced"
    );
}

#[test]
fn audit_oscillation_preserves_observed_managers_for_repeat_polls_and_remediate_circuit_break() {
    let myapp_gvr = GvrSelector::new("example.io", "v1", "myapps");
    let dep_gvr = GvrSelector::new("apps", "v1", "deployments");
    let myapp_key = ObjectKey::namespaced(myapp_gvr, "apps", "web");
    let dep_key = ObjectKey::namespaced(dep_gvr, "apps", "web-dep");

    let mut cluster = InMemoryCluster {
        now_secs: 100,
        ..Default::default()
    };
    let mut cupel = sample_cupel(AssayMode::Audit);
    cupel.metadata.namespace = Some("apps".into());
    cupel.spec.target_ref.name = "myapp-operator".into();
    cupel.spec.status_strip.clear();
    cupel.spec.schedule_interval_seconds = 300;
    cluster.upsert_cupel(cupel);

    cluster.workloads.insert(
        ("apps".into(), "myapp-operator".into()),
        TargetWorkloadState {
            info: ControllerTargetInfo {
                deployment_name: "myapp-operator".into(),
                namespace: "apps".into(),
                service_account: "myapp-sa".into(),
                served_versions: BTreeMap::from([(
                    ("example.io".into(), "myapps".into()),
                    "v1".into(),
                )]),
                rbac_rules: vec![
                    RbacRule {
                        api_groups: vec!["example.io".into()],
                        resources: vec!["myapps".into()],
                        verbs: vec!["get".into(), "list".into(), "watch".into()],
                        ..Default::default()
                    },
                    RbacRule {
                        api_groups: vec!["example.io".into()],
                        resources: vec!["myapps/status".into()],
                        verbs: vec!["get".into(), "patch".into(), "update".into()],
                        ..Default::default()
                    },
                    RbacRule {
                        api_groups: vec!["apps".into()],
                        resources: vec!["deployments".into()],
                        verbs: vec![
                            "get".into(),
                            "list".into(),
                            "watch".into(),
                            "create".into(),
                            "patch".into(),
                            "delete".into(),
                        ],
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
            uid: "myapp-deploy-uid".into(),
            generation: 1,
            replicas: 1,
            fence_drain_pending: false,
            terminating_replicas: None,
            annotations: BTreeMap::new(),
            template_annotations: BTreeMap::new(),
            write_war_active: false,
            contested_key: None,
            rollout_pending: false,
            surge_replicas: 0,
            unavailable_replicas: 0,
        },
    );
    cluster.objects.insert(StoredObject::new(
        myapp_key.clone(),
        json!({
            "apiVersion": "example.io/v1",
            "kind": "MyApp",
            "metadata": {"name": "web", "namespace": "apps", "uid": "myapp-1", "generation": 1}
        }),
    ));
    cluster.objects.insert(StoredObject::new(
        dep_key.clone(),
        json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {
                "name": "web-dep",
                "namespace": "apps",
                "uid": "dep-1",
                "generation": 1,
                "ownerReferences": [{
                    "apiVersion": "example.io/v1",
                    "kind": "MyApp",
                    "name": "web",
                    "uid": "myapp-1",
                    "controller": true
                }],
                "managedFields": [{"manager": "manager", "fieldsV1": {"f:spec": {}}}]
            },
            "spec": {"replicas": 1}
        }),
    ));

    let mut sb = InMemorySandboxBackend::with_simulator(|req| {
        let dep_key = ObjectKey::namespaced(
            GvrSelector::new("apps", "v1", "deployments"),
            "apps",
            "web-dep",
        );
        let mut shadow = ClusterSnapshot {
            objects: req.seed.objects.clone(),
        };
        shadow.insert(StoredObject::new(
            dep_key,
            json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {
                    "name": "web-dep",
                    "namespace": "apps",
                    "uid": "shadow-dep-1",
                    "ownerReferences": [{
                        "apiVersion": "example.io/v1",
                        "kind": "MyApp",
                        "name": "web",
                        "uid": "myapp-1",
                        "controller": true
                    }],
                    "managedFields": [{"manager": "manager", "fieldsV1": {"f:spec": {}}}]
                },
                "spec": {"replicas": 1}
            }),
        ));
        ShadowPollStatus::Quiescent(shadow)
    });

    // Initial calm assay learns generic "manager" bound to (myapp-deploy-uid, gen 1).
    reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("fin");
    assert_eq!(
        reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("learn"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );

    // A write war starts on status-output CR MyApp/web (which requires shadow-confirmed "manager").
    let status_war_frames = |base_ts: u64| -> Vec<cupeler_core::quiescence::ObservationFrame> {
        (0u64..4)
            .map(|i| {
                let mgr = if i % 2 == 0 {
                    "manager"
                } else {
                    "rival-controller"
                };
                cupeler_core::quiescence::ObservationFrame {
                    timestamp_secs: base_ts + i,
                    versions: BTreeMap::from([(
                        myapp_key.clone(),
                        cupeler_core::quiescence::ObjectVersionSample {
                            generation: Some(1),
                            resource_version: format!("{}", 100 + base_ts + i),
                            last_manager: Some(mgr.into()),
                            field_owners: BTreeMap::from([("f:status".into(), mgr.into())]),
                        },
                    )]),
                }
            })
            .collect()
    };

    // Poll 1 in Audit mode detects Oscillating AND preserves observedFieldManagers = ["manager"].
    cluster.now_secs = 450;
    cluster.custom_frames = Some(status_war_frames(450));
    assert_eq!(
        reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("audit osc 1"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    let st_osc1 = cluster
        .get_cupel("apps", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_osc1.phase, CupelPhase::Oscillating);
    assert_eq!(st_osc1.conditions[0].reason, "Oscillating");
    assert_eq!(
        st_osc1.observed_field_managers,
        vec!["manager".to_string()],
        "Audit-mode Oscillating must preserve learned managers for unchanged target"
    );

    // Next scheduled poll while write war continues still detects Oscillating (no blindness!).
    cluster.now_secs = 800;
    cluster.custom_frames = Some(status_war_frames(800));
    assert_eq!(
        reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("audit osc 2"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    let st_osc2 = cluster
        .get_cupel("apps", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_osc2.phase, CupelPhase::Oscillating);
    assert_eq!(st_osc2.observed_field_managers, vec!["manager".to_string()]);

    // Operator switches mode Audit -> Remediate while write war is STILL active (no calm re-learn):
    // MUST immediately circuit-break the target Deployment!
    {
        let cpl = cluster
            .cupels
            .get_mut(&("apps".into(), "cpl".into()))
            .expect("cpl");
        cpl.spec.mode = AssayMode::Remediate;
        cpl.metadata.generation = Some(2);
    }
    cluster.now_secs = 810;
    cluster.custom_frames = Some(status_war_frames(810));
    assert_eq!(
        reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("immediate breaker"),
        ReconcileOutcome::AwaitChange
    );
    let st_cb = cluster
        .get_cupel("apps", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_cb.phase, CupelPhase::CircuitBroken);
    assert_eq!(
        cluster.workloads[&("apps".into(), "myapp-operator".into())].replicas,
        0
    );
}

#[test]
fn fresh_cupel_detects_active_generic_manager_oscillation_on_strong_children_only() {
    let myapp_gvr = GvrSelector::new("example.io", "v1", "myapps");
    let dep_gvr = GvrSelector::new("apps", "v1", "deployments");
    let cm_gvr = GvrSelector::core("v1", "configmaps");
    let myapp_key = ObjectKey::namespaced(myapp_gvr, "apps", "web");
    let dep_key = ObjectKey::namespaced(dep_gvr, "apps", "web-dep");
    let unowned_cm_key = ObjectKey::namespaced(cm_gvr, "apps", "other-cm");

    let mut cluster = InMemoryCluster {
        now_secs: 100,
        ..Default::default()
    };
    let mut cupel = sample_cupel(AssayMode::Audit);
    cupel.metadata.namespace = Some("apps".into());
    cupel.spec.target_ref.name = "myapp-operator".into();
    cupel.spec.status_strip.clear();
    cluster.upsert_cupel(cupel);

    cluster.workloads.insert(
        ("apps".into(), "myapp-operator".into()),
        TargetWorkloadState {
            info: ControllerTargetInfo {
                deployment_name: "myapp-operator".into(),
                namespace: "apps".into(),
                service_account: "myapp-sa".into(),
                served_versions: BTreeMap::from([(
                    ("example.io".into(), "myapps".into()),
                    "v1".into(),
                )]),
                rbac_rules: vec![
                    RbacRule {
                        api_groups: vec!["example.io".into()],
                        resources: vec!["myapps".into()],
                        verbs: vec!["get".into(), "list".into(), "watch".into()],
                        ..Default::default()
                    },
                    RbacRule {
                        api_groups: vec!["example.io".into()],
                        resources: vec!["myapps/status".into()],
                        verbs: vec!["get".into(), "patch".into(), "update".into()],
                        ..Default::default()
                    },
                    RbacRule {
                        api_groups: vec!["apps".into()],
                        resources: vec!["deployments".into()],
                        verbs: vec![
                            "get".into(),
                            "list".into(),
                            "watch".into(),
                            "create".into(),
                            "patch".into(),
                            "delete".into(),
                        ],
                        ..Default::default()
                    },
                    RbacRule {
                        api_groups: vec!["".into()],
                        resources: vec!["configmaps".into()],
                        verbs: vec![
                            "get".into(),
                            "list".into(),
                            "watch".into(),
                            "create".into(),
                            "patch".into(),
                            "delete".into(),
                        ],
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
            uid: "myapp-deploy-uid".into(),
            generation: 1,
            replicas: 1,
            fence_drain_pending: false,
            terminating_replicas: None,
            annotations: BTreeMap::new(),
            template_annotations: BTreeMap::new(),
            write_war_active: false,
            contested_key: None,
            rollout_pending: false,
            surge_replicas: 0,
            unavailable_replicas: 0,
        },
    );
    cluster.objects.insert(StoredObject::new(
        myapp_key.clone(),
        json!({
            "apiVersion": "example.io/v1",
            "kind": "MyApp",
            "metadata": {"name": "web", "namespace": "apps", "uid": "myapp-1", "generation": 1}
        }),
    ));
    cluster.objects.insert(StoredObject::new(
        dep_key.clone(),
        json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {
                "name": "web-dep",
                "namespace": "apps",
                "uid": "dep-1",
                "generation": 1,
                "ownerReferences": [{
                    "apiVersion": "example.io/v1",
                    "kind": "MyApp",
                    "name": "web",
                    "uid": "myapp-1",
                    "controller": true
                }]
            },
            "spec": {"replicas": 1}
        }),
    ));
    cluster.objects.insert(StoredObject::new(
        unowned_cm_key.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "other-cm", "namespace": "apps", "uid": "cm-1", "generation": 1}
        }),
    ));

    let mut sb = InMemorySandboxBackend::default();
    reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("fin");

    let make_churn = |key: &ObjectKey, mgr: &str, field: &str| {
        (0u64..5)
            .map(|i| cupeler_core::quiescence::ObservationFrame {
                timestamp_secs: 100 + i,
                versions: BTreeMap::from([(
                    key.clone(),
                    cupeler_core::quiescence::ObjectVersionSample {
                        generation: Some(1),
                        resource_version: format!("{}", 10 + i),
                        last_manager: Some(mgr.into()),
                        field_owners: BTreeMap::from([(field.into(), mgr.into())]),
                    },
                )]),
            })
            .collect::<Vec<_>>()
    };

    // Unowned ConfigMap churn by "manager" before confirmation stays WaitingProdQuiescent.
    cluster.custom_frames = Some(make_churn(&unowned_cm_key, "manager", "f:data"));
    reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("unowned");
    assert_eq!(
        cluster
            .get_cupel("apps", "cpl")
            .unwrap()
            .unwrap()
            .status
            .unwrap()
            .phase,
        CupelPhase::WaitingProdQuiescent
    );

    // Status-output CR churn by "manager" before shadow confirmation stays WaitingProdQuiescent
    // so third-party shared-status wars are never misattributed.
    cluster.custom_frames = Some(make_churn(&myapp_key, "manager", "f:status"));
    reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("status unconfirmed");
    assert_eq!(
        cluster
            .get_cupel("apps", "cpl")
            .unwrap()
            .unwrap()
            .status
            .unwrap()
            .phase,
        CupelPhase::WaitingProdQuiescent
    );

    // Interactive CLI ("kubectl") churning a Strong child before confirmation is NOT attributed.
    cluster.custom_frames = Some(make_churn(&dep_key, "kubectl", "f:spec"));
    reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("kubectl");
    assert_eq!(
        cluster
            .get_cupel("apps", "cpl")
            .unwrap()
            .unwrap()
            .status
            .unwrap()
            .phase,
        CupelPhase::WaitingProdQuiescent
    );

    // Generic controller "manager" hot-looping on Strong child Deployment/web-dep IS caught
    // immediately on a brand-new Cupel with zero prior shadow assays!
    cluster.custom_frames = Some(make_churn(&dep_key, "manager", "f:spec"));
    assert_eq!(
        reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("strong child hot loop"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    let st_hot = cluster
        .get_cupel("apps", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_hot.phase, CupelPhase::Oscillating);
    assert_eq!(st_hot.conditions[0].reason, "SingleControllerHotLoop");

    // In Remediate mode on a fresh generation, an active "manager" vs "rival" write war on
    // Strong child Deployment/web-dep immediately triggers CircuitBroken without deadlocking.
    {
        let cpl = cluster
            .cupels
            .get_mut(&("apps".into(), "cpl".into()))
            .expect("cpl");
        cpl.spec.mode = AssayMode::Remediate;
        cpl.metadata.generation = Some(2);
    }
    let war_frames: Vec<cupeler_core::quiescence::ObservationFrame> = (0u64..4)
        .map(|i| {
            let mgr = if i % 2 == 0 { "manager" } else { "rival" };
            cupeler_core::quiescence::ObservationFrame {
                timestamp_secs: 200 + i,
                versions: BTreeMap::from([(
                    dep_key.clone(),
                    cupeler_core::quiescence::ObjectVersionSample {
                        generation: Some(1),
                        resource_version: format!("{}", 50 + i),
                        last_manager: Some(mgr.into()),
                        field_owners: BTreeMap::from([("f:spec".into(), mgr.into())]),
                    },
                )]),
            }
        })
        .collect();
    cluster.now_secs = 205;
    cluster.custom_frames = Some(war_frames);
    assert_eq!(
        reconcile_cupel("apps", "cpl", &mut cluster, &mut sb).expect("fresh breaker"),
        ReconcileOutcome::AwaitChange
    );
    assert_eq!(
        cluster
            .get_cupel("apps", "cpl")
            .unwrap()
            .unwrap()
            .status
            .unwrap()
            .phase,
        CupelPhase::CircuitBroken
    );
    assert_eq!(
        cluster.workloads[&("apps".into(), "myapp-operator".into())].replicas,
        0
    );
}

#[test]
fn ordinary_rollout_after_prior_remediation_does_not_upgrade_to_post_remediation_rollout() {
    let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
    let route_key = ObjectKey::namespaced(route_gvr, "apps", "r");

    let mut cluster = setup_cluster(AssayMode::Remediate);
    cluster.now_secs = 1_500;
    cluster.objects.insert(StoredObject::new(
        route_key.clone(),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "uid": "r-1", "generation": 1}
        }),
    ));
    let mut clean_shadow = ClusterSnapshot::default();
    clean_shadow.insert(StoredObject::new(
        route_key,
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"name": "r", "namespace": "apps", "uid": "r-1", "generation": 1}
        }),
    ));
    let mut sb = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(clean_shadow)),
        ..Default::default()
    };

    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("fin");

    // Seed a prior CupelStatus that still holds an old `last_remediation_at_secs`
    // (e.g. while in WaitingProdQuiescent after a previous post-remediation window elapsed).
    {
        let cpl = cluster
            .cupels
            .get_mut(&("minkgw-system".into(), "cpl".into()))
            .expect("cpl");
        cpl.status = Some(CupelStatus {
            phase: CupelPhase::WaitingProdQuiescent,
            last_remediation_at_secs: Some(1_010),
            conditions: vec![cupeler_types::CupelCondition {
                type_: "Ready".into(),
                status: "False".into(),
                reason: "WaitingProdQuiescent".into(),
                message: "waiting".into(),
                observed_generation: None,
                last_transition_time: k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
                    k8s_openapi::jiff::Timestamp::UNIX_EPOCH,
                ),
            }],
            ..Default::default()
        });
    }

    // External v2 rollout starts: Poll 1 sees an old pod still terminating (not progressed yet).
    {
        let w = cluster
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w");
        w.generation = 2;
        w.replicas = 3;
        w.terminating_replicas = Some(1);
        w.unavailable_replicas = 1;
    }
    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("poll 1");
    let st1 = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st1.conditions[0].reason, "WaitingTargetRollout");
    assert_eq!(
        st1.last_remediation_at_secs,
        Some(1_010),
        "ordinary rollout wait must NOT refresh last_remediation_at_secs to now"
    );

    // Poll 2: old pod finished terminating (is_rollout_progressed() == true), while 1 of 3
    // v2 pods stays crash-looping (unavailable_replicas == 1, is_rollout_complete() == false).
    // Must NOT upgrade into post-remediation rollout wait or inject WaitingPostRemediationQuiet!
    cluster
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .terminating_replicas = Some(0);
    cluster.now_secs = 1_510;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("poll 2 assay"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    let st2 = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st2.phase, CupelPhase::Converged);
    assert_eq!(st2.last_remediation_at_secs, None);
}

#[test]
fn sibling_breaker_and_fence_refund_provably_unapplied_pending_bounce_attempt() {
    let mut sb = InMemorySandboxBackend::default();

    // Subcase A: Cupel A pre-charged attempt 1 in `BouncingTarget` at (deploy-uid-1, gen 1)
    // and crashed before `bounce_target_pods` ran. Sibling B applied a pause-only circuit
    // breaker (`allowScaleZero: false`), which updates Deployment `metadata.annotations` and
    // therefore increments `metadata.generation` to 2 (matching real kube-apiserver).
    // Step 6 (`handle_circuit_breaker`) drops `pendingBounce` and conservatively keeps attempt 1
    // reserved on the ambiguous same-UID generation advance.
    let mut cb_cluster = setup_cluster(AssayMode::Remediate);
    cb_cluster.now_secs = 1_000;
    reconcile_cupel("minkgw-system", "cpl", &mut cb_cluster, &mut sb).expect("fin cb");
    {
        let cpl = cb_cluster
            .cupels
            .get_mut(&("minkgw-system".into(), "cpl".into()))
            .expect("cpl");
        cpl.status = Some(CupelStatus {
            phase: CupelPhase::Remediating,
            assay_run_counter: 1,
            remediation_generation: Some(1),
            remediation_attempts: 1,
            pending_bounce: Some(cupeler_types::PendingBounceStatus {
                assay_id: "unapplied-r1".into(),
                generation: 1,
                target_uid: "deploy-uid-1".into(),
                target_generation: 1,
                attempt_number: 1,
            }),
            ..Default::default()
        });
    }
    let target_ref = sample_cupel(AssayMode::Remediate).spec.target_ref;
    let w_st = cb_cluster
        .target_workload_status("minkgw-system", &target_ref)
        .expect("w");
    cb_cluster
        .circuit_break_target(
            "minkgw-system",
            &target_ref,
            &TargetExpectedRevision::from_status(&w_st),
            DEFAULT_PAUSE_ANNOTATION,
            "minkgw-system/sibling",
            1,
            false,
        )
        .expect("pause-only sibling breaker");
    assert_eq!(
        cb_cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())].generation,
        2,
        "pause-only breaker bumps Deployment generation via metadata.annotations mutation"
    );
    reconcile_cupel("minkgw-system", "cpl", &mut cb_cluster, &mut sb).expect("cb step 6");
    let st_cb = cb_cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_cb.phase, CupelPhase::CircuitBroken);
    assert!(st_cb.pending_bounce.is_none());
    assert_eq!(
        st_cb.remediation_attempts, 1,
        "ambiguous same-UID generation advance conservatively keeps attempt reserved"
    );

    // Subcase A2: When the sibling breaker is already present at an unchanged generation
    // matching `pendingBounce.targetGeneration`, Step 6 proves the bounce never applied
    // and refunds the pre-charged attempt back to 0.
    let mut cb_same_gen = setup_cluster(AssayMode::Remediate);
    cb_same_gen.now_secs = 1_000;
    reconcile_cupel("minkgw-system", "cpl", &mut cb_same_gen, &mut sb).expect("fin cb2");
    {
        let w_st2 = cb_same_gen
            .target_workload_status("minkgw-system", &target_ref)
            .expect("w2");
        cb_same_gen
            .circuit_break_target(
                "minkgw-system",
                &target_ref,
                &TargetExpectedRevision::from_status(&w_st2),
                DEFAULT_PAUSE_ANNOTATION,
                "minkgw-system/sibling",
                1,
                false,
            )
            .expect("sibling breaker");
        let gen_after_cb =
            cb_same_gen.workloads[&("minkgw-system".into(), "minkgw-controller".into())].generation;
        let cpl = cb_same_gen
            .cupels
            .get_mut(&("minkgw-system".into(), "cpl".into()))
            .expect("cpl");
        cpl.status = Some(CupelStatus {
            phase: CupelPhase::Remediating,
            assay_run_counter: 1,
            remediation_generation: Some(1),
            remediation_attempts: 1,
            pending_bounce: Some(cupeler_types::PendingBounceStatus {
                assay_id: "unapplied-r1-same-gen".into(),
                generation: 1,
                target_uid: "deploy-uid-1".into(),
                target_generation: gen_after_cb,
                attempt_number: 1,
            }),
            ..Default::default()
        });
    }
    reconcile_cupel("minkgw-system", "cpl", &mut cb_same_gen, &mut sb).expect("cb2 step 6");
    let st_cb2 = cb_same_gen
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_cb2.phase, CupelPhase::CircuitBroken);
    assert!(st_cb2.pending_bounce.is_none());
    assert_eq!(
        st_cb2.remediation_attempts, 0,
        "sibling breaker at unchanged generation proves bounce never applied"
    );

    // Subcase B: Cupel A pre-charged attempt 1 on `deploy-uid-1` (gen 1) and crashed before
    // `bounce_target_pods` ran. Target was recreated with a new UID and fenced by sibling B.
    // Step 6b (`WaitingSiblingFenceRelease`) drops `pendingBounce` and MUST refund to 0!
    let mut fence_cluster = setup_cluster(AssayMode::Remediate);
    fence_cluster.now_secs = 1_000;
    reconcile_cupel("minkgw-system", "cpl", &mut fence_cluster, &mut sb).expect("fin fence");
    {
        let cpl = fence_cluster
            .cupels
            .get_mut(&("minkgw-system".into(), "cpl".into()))
            .expect("cpl");
        cpl.status = Some(CupelStatus {
            phase: CupelPhase::Remediating,
            assay_run_counter: 1,
            remediation_generation: Some(1),
            remediation_attempts: 1,
            pending_bounce: Some(cupeler_types::PendingBounceStatus {
                assay_id: "unapplied-r1".into(),
                generation: 1,
                target_uid: "deploy-uid-1".into(),
                target_generation: 1,
                attempt_number: 1,
            }),
            ..Default::default()
        });
    }
    {
        let w = fence_cluster
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w");
        w.uid = "deploy-uid-recreated".into();
        w.annotations
            .insert(FENCED_BY_ANNOTATION.into(), "minkgw-system/sibling".into());
    }
    reconcile_cupel("minkgw-system", "cpl", &mut fence_cluster, &mut sb).expect("fence step 6b");
    let st_fence = fence_cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_fence.conditions[0].reason, "WaitingSiblingFenceRelease");
    assert!(st_fence.pending_bounce.is_none());
    assert_eq!(
        st_fence.remediation_attempts, 0,
        "sibling fence on recreated Deployment UID proves bounce never applied"
    );
}

#[test]
fn scrub_abandoned_and_interrupted_abort_preserve_last_remediation_at_for_quiet_and_filtering() {
    let mut sb = InMemorySandboxBackend::default();
    let mut cluster = setup_cluster(AssayMode::Remediate);
    cluster.now_secs = 1_000;
    {
        let cpl = cluster
            .cupels
            .get_mut(&("minkgw-system".into(), "cpl".into()))
            .expect("cpl");
        // scheduleIntervalSeconds < prodQuietPeriodSeconds is valid and must still enforce
        // post-unfence quiet window + since_ts frame filtering after ScrubAbandoned.
        cpl.spec.schedule_interval_seconds = 10;
        cpl.spec.prod_quiet_period_seconds = 30;
    }
    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("fin");

    // Seed an active fence whose pod fails to terminate past MAX_FENCE_DRAIN_WAIT_SECS.
    let plan_json = serde_json::to_string(&crate::port::PersistedFencePlan {
        assay_id: Some("abort-quiet-r1".into()),
        generation: Some(1),
        fenced_at_secs: Some(1_000),
        scrub_completed: false,
        actions: Vec::new(),
        target_uid: Some("deploy-uid-1".into()),
        target_generation: Some(2),
    })
    .expect("plan json");
    {
        let w = cluster
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w");
        w.replicas = 0;
        w.generation = 2;
        w.terminating_replicas = Some(1);
        w.annotations
            .insert(FENCED_BY_ANNOTATION.into(), "minkgw-system/cpl".into());
        w.annotations
            .insert(FENCE_PLAN_ANNOTATION.into(), plan_json);
        w.annotations.insert(
            crate::port::PRE_FENCE_REPLICAS_ANNOTATION.into(),
            "3".into(),
        );
    }

    let t_abort = 1_000 + MAX_FENCE_DRAIN_WAIT_SECS;
    cluster.now_secs = t_abort;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("drain timeout"),
        ReconcileOutcome::RequeueAfterSecs(10)
    );
    let st_abandoned = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_abandoned.phase, CupelPhase::Diverged);
    assert_eq!(st_abandoned.conditions[0].reason, "ScrubAbandoned");
    assert_eq!(
        st_abandoned.last_remediation_at_secs,
        Some(t_abort),
        "abort_fence_scrub must retain accounted_rem_at for post-unfence quiet & since_ts filtering"
    );

    // Next scheduled poll at t_abort + 10 (< t_abort + 30 quiet period) must enter
    // WaitingPostRemediationQuiet instead of immediately probing prod.
    let key = ObjectKey::namespaced(GvrSelector::core("v1", "configmaps"), "apps", "cm1");
    cluster.now_secs = t_abort + 10;
    cluster.custom_frames = Some(vec![
        cupeler_core::quiescence::ObservationFrame {
            timestamp_secs: t_abort - 5,
            versions: BTreeMap::from([(
                key.clone(),
                cupeler_core::quiescence::ObjectVersionSample {
                    generation: Some(1),
                    resource_version: "10".into(),
                    last_manager: None,
                    field_owners: BTreeMap::new(),
                },
            )]),
        },
        cupeler_core::quiescence::ObservationFrame {
            timestamp_secs: t_abort + 10,
            versions: BTreeMap::from([(
                key.clone(),
                cupeler_core::quiescence::ObjectVersionSample {
                    generation: Some(1),
                    resource_version: "10".into(),
                    last_manager: None,
                    field_owners: BTreeMap::new(),
                },
            )]),
        },
    ]);
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("post-abort quiet"),
        ReconcileOutcome::RequeueAfterSecs(20)
    );
    let st_quiet = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_quiet.conditions[0].reason, "WaitingPostRemediationQuiet");
    assert_eq!(st_quiet.last_remediation_at_secs, Some(t_abort));

    // Once quiet period elapses at t_abort + 35, the pre-unfence frame at t_abort - 5 must be
    // filtered out by since_ts = Some(t_abort), so a single post-unfence sample at t_abort + 35
    // stays WaitingProdQuiescent (InsufficientSamples) instead of falsely passing quiescence.
    cluster.now_secs = t_abort + 35;
    cluster.custom_frames = Some(vec![
        cupeler_core::quiescence::ObservationFrame {
            timestamp_secs: t_abort - 5,
            versions: BTreeMap::from([(
                key.clone(),
                cupeler_core::quiescence::ObjectVersionSample {
                    generation: Some(1),
                    resource_version: "10".into(),
                    last_manager: None,
                    field_owners: BTreeMap::new(),
                },
            )]),
        },
        cupeler_core::quiescence::ObservationFrame {
            timestamp_secs: t_abort + 35,
            versions: BTreeMap::from([(
                key,
                cupeler_core::quiescence::ObjectVersionSample {
                    generation: Some(1),
                    resource_version: "10".into(),
                    last_manager: None,
                    field_owners: BTreeMap::new(),
                },
            )]),
        },
    ]);
    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("since_ts filter");
    let st_filtered = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_filtered.phase, CupelPhase::WaitingProdQuiescent);
    assert_eq!(st_filtered.conditions[0].reason, "WaitingProdQuiescent");

    // finish_interrupted_abort must also preserve prev_last_rem_at when finalizing AbortingScrub.
    let mut intr_cluster = setup_cluster(AssayMode::Remediate);
    intr_cluster.now_secs = 2_005;
    reconcile_cupel("minkgw-system", "cpl", &mut intr_cluster, &mut sb).expect("fin intr");
    {
        let cpl = intr_cluster
            .cupels
            .get_mut(&("minkgw-system".into(), "cpl".into()))
            .expect("cpl");
        cpl.status = Some(CupelStatus {
            phase: CupelPhase::Remediating,
            remediation_generation: Some(1),
            remediation_attempts: 1,
            last_remediation_at_secs: Some(2_000),
            last_remediation_assay_id: Some("intr-r1".into()),
            last_remediation_outcome: Some(cupeler_types::RemediationReceiptOutcome::Aborted),
            conditions: vec![k8s_openapi::apimachinery::pkg::apis::meta::v1::Condition {
                type_: "Ready".into(),
                status: "False".into(),
                reason: "AbortingScrub".into(),
                message: "persisting aborted scrub".into(),
                observed_generation: Some(1),
                last_transition_time: k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
                    k8s_openapi::jiff::Timestamp::UNIX_EPOCH,
                ),
            }],
            ..Default::default()
        });
    }
    reconcile_cupel("minkgw-system", "cpl", &mut intr_cluster, &mut sb).expect("finish intr abort");
    let st_intr = intr_cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_intr.phase, CupelPhase::Diverged);
    assert_eq!(st_intr.conditions[0].reason, "ScrubAbandoned");
    assert_eq!(
        st_intr.last_remediation_at_secs,
        Some(2_000),
        "finish_interrupted_abort must preserve prev_last_rem_at"
    );
}

#[test]
fn observed_field_managers_survive_fence_cancelled_and_circuit_breaker_rearm_but_clear_on_image_upgrade()
 {
    let mut sb = InMemorySandboxBackend::default();

    // Subcase A: Active fence with shadow-learned generic manager ["manager"] pinned at pre-fence
    // gen 1 (Deployment scaled to gen 2 by fence). Switching mode Remediate -> Audit cancels the
    // fence (gen 2 -> 3) and MUST preserve ["manager"] pinned to ("deploy-uid-1", 3).
    let mut fc_cluster = setup_cluster(AssayMode::Remediate);
    fc_cluster.now_secs = 1_000;
    reconcile_cupel("minkgw-system", "cpl", &mut fc_cluster, &mut sb).expect("fin fc");
    let fence_plan = serde_json::to_string(&crate::port::PersistedFencePlan {
        assay_id: Some("fc-r1".into()),
        generation: Some(1),
        fenced_at_secs: Some(1_000),
        scrub_completed: false,
        actions: Vec::new(),
        target_uid: Some("deploy-uid-1".into()),
        target_generation: Some(2),
    })
    .expect("plan");
    {
        let w = fc_cluster
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w");
        w.replicas = 0;
        w.generation = 2;
        w.annotations
            .insert(FENCED_BY_ANNOTATION.into(), "minkgw-system/cpl".into());
        w.annotations
            .insert(FENCE_PLAN_ANNOTATION.into(), fence_plan);
        w.annotations.insert(
            crate::port::PRE_FENCE_REPLICAS_ANNOTATION.into(),
            "3".into(),
        );
    }
    {
        let cpl = fc_cluster
            .cupels
            .get_mut(&("minkgw-system".into(), "cpl".into()))
            .expect("cpl");
        cpl.spec.mode = AssayMode::Audit;
        cpl.metadata.generation = Some(2);
        cpl.status = Some(CupelStatus {
            phase: CupelPhase::Remediating,
            observed_field_managers: vec!["manager".into()],
            observed_managers_target_uid: Some("deploy-uid-1".into()),
            observed_managers_target_generation: Some(1),
            ..Default::default()
        });
    }
    reconcile_cupel("minkgw-system", "cpl", &mut fc_cluster, &mut sb).expect("fence cancelled");
    let st_fc = fc_cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_fc.conditions[0].reason, "FenceCancelled");
    assert_eq!(st_fc.observed_field_managers, vec!["manager".to_string()]);
    assert_eq!(
        st_fc.observed_managers_target_uid.as_deref(),
        Some("deploy-uid-1")
    );
    assert_eq!(st_fc.observed_managers_target_generation, Some(3));

    // Subcase B: CircuitBreakingTarget -> CircuitBroken -> re-reconcile while latched ->
    // switch Remediate -> Audit (CircuitBreakerRearmed) preserves ["manager"] across the entire
    // lifecycle (gen 1 -> 2 -> 3).
    let mut cb_cluster = setup_cluster(AssayMode::Remediate);
    cb_cluster.now_secs = 1_000;
    reconcile_cupel("minkgw-system", "cpl", &mut cb_cluster, &mut sb).expect("fin cb");
    {
        let cpl = cb_cluster
            .cupels
            .get_mut(&("minkgw-system".into(), "cpl".into()))
            .expect("cpl");
        cpl.status = Some(CupelStatus {
            phase: CupelPhase::WaitingProdQuiescent,
            observed_field_managers: vec!["manager".into()],
            observed_managers_target_uid: Some("deploy-uid-1".into()),
            observed_managers_target_generation: Some(1),
            ..Default::default()
        });
    }
    let route_key = ObjectKey::namespaced(
        GvrSelector::new("gateway.networking.k8s.io", "v1", "httproutes"),
        "apps",
        "api",
    );
    cb_cluster.custom_frames = Some(
        (0u64..4)
            .map(|i| {
                let mgr = if i % 2 == 0 {
                    "minkgw-controller"
                } else {
                    "rival-controller"
                };
                cupeler_core::quiescence::ObservationFrame {
                    timestamp_secs: 1_000 + i,
                    versions: BTreeMap::from([(
                        route_key.clone(),
                        cupeler_core::quiescence::ObjectVersionSample {
                            generation: Some(1),
                            resource_version: format!("{}", 500 + i),
                            last_manager: Some(mgr.into()),
                            field_owners: BTreeMap::from([("f:status".into(), mgr.into())]),
                        },
                    )]),
                }
            })
            .collect(),
    );
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cb_cluster, &mut sb).expect("trip cb"),
        ReconcileOutcome::AwaitChange
    );
    let st_cb1 = cb_cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_cb1.phase, CupelPhase::CircuitBroken);
    assert_eq!(st_cb1.observed_field_managers, vec!["manager".to_string()]);
    assert_eq!(st_cb1.observed_managers_target_generation, Some(2));

    // Re-reconcile while still latched keeps ["manager"] at gen 2.
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cb_cluster, &mut sb).expect("latched cb"),
        ReconcileOutcome::AwaitChange
    );
    let st_cb2 = cb_cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_cb2.observed_field_managers, vec!["manager".to_string()]);
    assert_eq!(st_cb2.observed_managers_target_generation, Some(2));

    // Switch Remediate -> Audit triggers CircuitBreakerRearmed (gen 2 -> 3) and preserves ["manager"].
    let mut cb_upgrade_cluster = cb_cluster.clone();
    {
        let cpl = cb_cluster
            .cupels
            .get_mut(&("minkgw-system".into(), "cpl".into()))
            .expect("cpl");
        cpl.spec.mode = AssayMode::Audit;
        cpl.metadata.generation = Some(2);
    }
    reconcile_cupel("minkgw-system", "cpl", &mut cb_cluster, &mut sb).expect("rearm cb");
    let st_rearm = cb_cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_rearm.conditions[0].reason, "CircuitBreakerRearmed");
    assert_eq!(
        st_rearm.observed_field_managers,
        vec!["manager".to_string()]
    );
    assert_eq!(st_rearm.observed_managers_target_generation, Some(3));

    // Subcase C: If the operator upgraded the Deployment image (gen 2 -> 3) while CircuitBroken,
    // rearming MUST clear stale observed_field_managers instead of carrying them across an upgrade.
    {
        let w = cb_upgrade_cluster
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w");
        w.generation = 3;
    }
    {
        let cpl = cb_upgrade_cluster
            .cupels
            .get_mut(&("minkgw-system".into(), "cpl".into()))
            .expect("cpl");
        cpl.metadata.generation = Some(2);
    }
    reconcile_cupel("minkgw-system", "cpl", &mut cb_upgrade_cluster, &mut sb)
        .expect("rearm after upgrade");
    let st_upgraded = cb_upgrade_cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_upgraded.conditions[0].reason, "CircuitBreakerRearmed");
    assert!(
        st_upgraded.observed_field_managers.is_empty(),
        "external Deployment generation advance while CircuitBroken must invalidate learned managers"
    );
}

#[test]
fn shared_slice_scoped_generic_manager_ignores_other_operators_route_write_war() {
    let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "httproutes");
    let own_route = ObjectKey::namespaced(route_gvr.clone(), "team-a", "my-route");
    let other_route = ObjectKey::namespaced(route_gvr.clone(), "team-b", "other-route");

    let mut cluster = setup_cluster(AssayMode::Remediate);
    cluster.now_secs = 1_000;
    {
        let w = cluster
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w");
        w.replicas = 3;
        w.info.rbac_rules.push(RbacRule {
            api_groups: vec!["gateway.networking.k8s.io".into()],
            resources: vec!["httproutes".into()],
            verbs: vec!["get".into(), "list".into(), "watch".into()],
            ..RbacRule::default()
        });
        w.info.rbac_rules.push(RbacRule {
            api_groups: vec!["gateway.networking.k8s.io".into()],
            resources: vec!["httproutes/status".into()],
            verbs: vec!["patch".into(), "update".into()],
            ..RbacRule::default()
        });
        w.info.served_versions.insert(
            ("gateway.networking.k8s.io".into(), "httproutes".into()),
            "v1".into(),
        );
    }
    {
        let cpl = cluster
            .cupels
            .get_mut(&("minkgw-system".into(), "cpl".into()))
            .expect("cpl");
        cpl.spec.status_strip = vec![StatusStripRule {
            gvr: route_gvr.clone(),
            kind: cupeler_types::StatusStripKind::SharedSliceByField,
            slice_path: vec!["status".into(), "parents".into()],
            field: Some("controllerName".into()),
            value: Some("example.com/controller-a".into()),
        }];
    }
    cluster.objects.insert(StoredObject::new(
        own_route.clone(),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": {"name": "my-route", "namespace": "team-a", "uid": "uid-r-a", "generation": 1},
            "status": {
                "parents": [
                    {"controllerName": "example.com/controller-a", "conditions": []}
                ]
            }
        }),
    ));
    cluster.objects.insert(StoredObject::new(
        other_route.clone(),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": {"name": "other-route", "namespace": "team-b", "uid": "uid-r-b", "generation": 1},
            "status": {
                "parents": [
                    {"controllerName": "example.com/controller-b", "conditions": []}
                ]
            }
        }),
    ));

    let mut sb = InMemorySandboxBackend::default();
    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("fin");
    // Pretend initial assay learned generic manager "manager" bound to (deploy-uid-1, gen 1).
    {
        let cpl = cluster
            .cupels
            .get_mut(&("minkgw-system".into(), "cpl".into()))
            .expect("cpl");
        cpl.status = Some(CupelStatus {
            phase: CupelPhase::WaitingProdQuiescent,
            observed_field_managers: vec!["manager".into()],
            observed_managers_target_uid: Some("deploy-uid-1".into()),
            observed_managers_target_generation: Some(1),
            ..Default::default()
        });
    }

    let make_war_frames = |target_key: &ObjectKey, base_ts: u64| {
        (0u64..4)
            .map(|i| {
                let mgr = if i % 2 == 0 {
                    "manager"
                } else {
                    "third-controller"
                };
                cupeler_core::quiescence::ObservationFrame {
                    timestamp_secs: base_ts + i * 10,
                    versions: BTreeMap::from([(
                        target_key.clone(),
                        cupeler_core::quiescence::ObjectVersionSample {
                            generation: Some(1),
                            resource_version: format!("{}", 200 + base_ts + i),
                            last_manager: Some(mgr.into()),
                            field_owners: BTreeMap::from([("f:status".into(), mgr.into())]),
                        },
                    )]),
                }
            })
            .collect::<Vec<_>>()
    };

    // Write war on team-b/other-route (owned only by controller-b) MUST NOT trip our breaker!
    cluster.now_secs = 1_030;
    cluster.custom_frames = Some(make_war_frames(&other_route, 1_000));
    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("other route war");
    let st_other = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_other.phase, CupelPhase::WaitingProdQuiescent);
    assert_eq!(
        cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
        3,
        "another operator's HTTPRoute write war must never scale target to 0"
    );

    // Write war on team-a/my-route (carrying example.com/controller-a) MUST trip our breaker!
    cluster.now_secs = 1_130;
    cluster.custom_frames = Some(make_war_frames(&own_route, 1_100));
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sb).expect("own route war"),
        ReconcileOutcome::AwaitChange
    );
    let st_own = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_own.phase, CupelPhase::CircuitBroken);
    assert_eq!(
        cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
        0
    );
}

#[test]
fn target_unavailable_recovers_on_watch_in_one_shot_and_never_flaps_in_periodic() {
    let mut sb = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(ClusterSnapshot::default())),
        ..Default::default()
    };

    // Subcase A: One-shot Cupel (scheduleIntervalSeconds = 0) hits TargetUnavailable at t+60s,
    // stays AwaitChange while stalled, then immediately recovers & converges when rollout finishes!
    let mut one_shot = setup_cluster(AssayMode::Audit);
    one_shot.now_secs = 1_000;
    {
        let cpl = one_shot
            .cupels
            .get_mut(&("minkgw-system".into(), "cpl".into()))
            .expect("cpl");
        cpl.spec.schedule_interval_seconds = 0;
        cpl.spec.max_settle_timeout_seconds = 60;
    }
    one_shot
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .rollout_pending = true;
    reconcile_cupel("minkgw-system", "cpl", &mut one_shot, &mut sb).expect("fin");
    reconcile_cupel("minkgw-system", "cpl", &mut one_shot, &mut sb).expect("wait start");
    one_shot.now_secs = 1_060;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut one_shot, &mut sb).expect("timeout"),
        ReconcileOutcome::AwaitChange
    );
    let st_u = one_shot
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_u.phase, CupelPhase::Inconclusive);
    assert_eq!(st_u.conditions[0].reason, "TargetUnavailable");

    // Reconcile while still stalled remains settled at AwaitChange.
    one_shot.now_secs = 1_100;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut one_shot, &mut sb).expect("still stalled"),
        ReconcileOutcome::AwaitChange
    );

    // Rollout finishes at t=2170 -> watch event triggers immediate recovery and convergence!
    one_shot.now_secs = 2_170;
    one_shot
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .rollout_pending = false;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut one_shot, &mut sb).expect("recovered"),
        ReconcileOutcome::AwaitChange
    );
    let st_conv = one_shot
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(
        st_conv.phase,
        CupelPhase::Converged,
        "one-shot Cupel must recover from TargetUnavailable once rollout completes"
    );

    // Subcase A2: One-shot Cupel recovers from TargetNotFound once the target Deployment appears.
    let mut missing = setup_cluster(AssayMode::Audit);
    missing.now_secs = 1_000;
    missing
        .cupels
        .get_mut(&("minkgw-system".into(), "cpl".into()))
        .expect("cpl")
        .spec
        .schedule_interval_seconds = 0;
    let saved_workload = missing
        .workloads
        .remove(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w");
    reconcile_cupel("minkgw-system", "cpl", &mut missing, &mut sb).expect("fin missing");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut missing, &mut sb).expect("not found"),
        ReconcileOutcome::AwaitChange
    );
    assert_eq!(
        missing
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st")
            .conditions[0]
            .reason,
        "TargetNotFound"
    );
    missing.workloads.insert(
        ("minkgw-system".into(), "minkgw-controller".into()),
        saved_workload,
    );
    missing.now_secs = 1_050;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut missing, &mut sb).expect("appeared"),
        ReconcileOutcome::AwaitChange
    );
    assert_eq!(
        missing
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cpl")
            .status
            .expect("st")
            .phase,
        CupelPhase::Converged,
        "one-shot Cupel must recover from TargetNotFound once target Deployment appears"
    );

    // Subcase B: Periodic Cupel (scheduleIntervalSeconds = 300) stays in Inconclusive /
    // TargetUnavailable across periodic re-checks without flapping to WaitingTargetRollout,
    // and recovers immediately on a watch event once the rollout completes!
    let mut periodic = setup_cluster(AssayMode::Audit);
    periodic.now_secs = 1_000;
    {
        let cpl = periodic
            .cupels
            .get_mut(&("minkgw-system".into(), "cpl".into()))
            .expect("cpl");
        cpl.spec.schedule_interval_seconds = 300;
        cpl.spec.max_settle_timeout_seconds = 60;
    }
    periodic
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .rollout_pending = true;
    reconcile_cupel("minkgw-system", "cpl", &mut periodic, &mut sb).expect("fin per");
    reconcile_cupel("minkgw-system", "cpl", &mut periodic, &mut sb).expect("per wait");
    periodic.now_secs = 1_060;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut periodic, &mut sb).expect("per timeout"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );

    // At next deadline (t=1360) while rollout is STILL stalled, stay Inconclusive / TargetUnavailable
    // directly instead of reopening a 60s WaitingTargetRollout cycle!
    periodic.now_secs = 1_360;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut periodic, &mut sb).expect("per recheck"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    let st_recheck = periodic
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_recheck.phase, CupelPhase::Inconclusive);
    assert_eq!(st_recheck.conditions[0].reason, "TargetUnavailable");
    assert_eq!(st_recheck.next_assay_at_secs, Some(1_660));

    // Watch event at t=1400 (before deadline 1660) when rollout completes immediately converges!
    periodic.now_secs = 1_400;
    periodic
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .rollout_pending = false;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut periodic, &mut sb).expect("per recovered"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    let st_per_conv = periodic
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_per_conv.phase, CupelPhase::Converged);
}

#[test]
fn settling_poll_with_learned_generic_manager_skips_snapshot_until_churn_hits_threshold() {
    struct CountingSnapshotCluster {
        inner: InMemoryCluster,
        snapshot_calls: std::cell::Cell<usize>,
    }
    impl ClusterPort for CountingSnapshotCluster {
        fn now_secs(&self) -> u64 {
            self.inner.now_secs()
        }
        fn get_cupel(&self, ns: &str, name: &str) -> Result<Option<Cupel>, PortError> {
            self.inner.get_cupel(ns, name)
        }
        fn patch_cupel_finalizers(
            &mut self,
            ns: &str,
            name: &str,
            rv: Option<&str>,
            fin: Vec<String>,
        ) -> Result<Cupel, PortError> {
            self.inner.patch_cupel_finalizers(ns, name, rv, fin)
        }
        fn update_cupel_status(
            &mut self,
            ns: &str,
            name: &str,
            rv: Option<&str>,
            st: CupelStatus,
        ) -> Result<Cupel, PortError> {
            self.inner.update_cupel_status(ns, name, rv, st)
        }
        fn inspect_target(
            &self,
            ns: &str,
            target_ref: &TargetRef,
        ) -> Result<ControllerTargetInfo, PortError> {
            self.inner.inspect_target(ns, target_ref)
        }
        fn target_workload_status(
            &self,
            ns: &str,
            target_ref: &TargetRef,
        ) -> Result<TargetWorkloadStatus, PortError> {
            self.inner.target_workload_status(ns, target_ref)
        }
        fn observation_frames(
            &self,
            ns: &str,
            target_ref: &TargetRef,
            footprint: &DiscoveredFootprint,
            since_ts: Option<u64>,
        ) -> Result<Vec<cupeler_core::quiescence::ObservationFrame>, PortError> {
            self.inner
                .observation_frames(ns, target_ref, footprint, since_ts)
        }
        fn snapshot_cluster(
            &self,
            footprint: &DiscoveredFootprint,
            target_ns: &str,
        ) -> Result<ClusterSnapshot, PortError> {
            self.snapshot_calls.set(self.snapshot_calls.get() + 1);
            self.inner.snapshot_cluster(footprint, target_ns)
        }
        fn apply_target_fence(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            pause: &str,
            by: Option<&str>,
            plan: Option<&str>,
        ) -> Result<(), PortError> {
            self.inner
                .apply_target_fence(ns, target_ref, expected, pause, by, plan)
        }
        fn mark_target_scrub_completed(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            by: Option<&str>,
        ) -> Result<(), PortError> {
            self.inner.mark_target_scrub_completed(ns, target_ref, by)
        }
        fn unfence_and_restart_target(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            pause: &str,
            by: Option<&str>,
            tok: &str,
        ) -> Result<(), PortError> {
            self.inner
                .unfence_and_restart_target(ns, target_ref, pause, by, tok)
        }
        fn bounce_target_pods(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            tok: &str,
        ) -> Result<(), PortError> {
            self.inner.bounce_target_pods(ns, target_ref, expected, tok)
        }
        fn circuit_break_target(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            pause: &str,
            owner: &str,
            gen_n: i64,
            scale_zero: bool,
        ) -> Result<(), PortError> {
            self.inner
                .circuit_break_target(ns, target_ref, expected, pause, owner, gen_n, scale_zero)
        }
        fn clear_circuit_breaker(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            pause: &str,
            owner: &str,
            tok: &str,
        ) -> Result<(), PortError> {
            self.inner
                .clear_circuit_breaker(ns, target_ref, pause, owner, tok)
        }
        fn delete_object(
            &mut self,
            target_ns: &str,
            target_ref: &TargetRef,
            guard: &crate::port::ScrubTargetGuard,
            key: &ObjectKey,
            pre: &ObjectPreconditions,
        ) -> Result<(), PortError> {
            self.inner
                .delete_object(target_ns, target_ref, guard, key, pre)
        }
        fn strip_object_status(
            &mut self,
            target_ns: &str,
            target_ref: &TargetRef,
            guard: &crate::port::ScrubTargetGuard,
            key: &ObjectKey,
            rules: &[StatusStripRule],
            pre: &ObjectPreconditions,
        ) -> Result<(), PortError> {
            self.inner
                .strip_object_status(target_ns, target_ref, guard, key, rules, pre)
        }
    }

    let mut inner = setup_cluster(AssayMode::Audit);
    inner.now_secs = 1_000;
    let cm_key = ObjectKey::namespaced(GvrSelector::core("v1", "configmaps"), "apps", "busy-cm");
    let mut sb = InMemorySandboxBackend::default();
    reconcile_cupel("minkgw-system", "cpl", &mut inner, &mut sb).expect("fin");
    {
        let cpl = inner
            .cupels
            .get_mut(&("minkgw-system".into(), "cpl".into()))
            .expect("cpl");
        cpl.status = Some(CupelStatus {
            phase: CupelPhase::WaitingProdQuiescent,
            observed_field_managers: vec!["manager".into()],
            observed_managers_target_uid: Some("deploy-uid-1".into()),
            observed_managers_target_generation: Some(1),
            ..Default::default()
        });
    }

    // Ordinary Settling frames (external controller writing or single write by "manager" below
    // PROD_OSCILLATION_CHURN_THRESHOLD) must NOT call snapshot_cluster at all!
    inner.custom_frames = Some(vec![
        cupeler_core::quiescence::ObservationFrame {
            timestamp_secs: 990,
            versions: BTreeMap::from([(
                cm_key.clone(),
                cupeler_core::quiescence::ObjectVersionSample {
                    generation: Some(1),
                    resource_version: "1".into(),
                    last_manager: Some("other-op".into()),
                    field_owners: BTreeMap::new(),
                },
            )]),
        },
        cupeler_core::quiescence::ObservationFrame {
            timestamp_secs: 1_000,
            versions: BTreeMap::from([(
                cm_key.clone(),
                cupeler_core::quiescence::ObjectVersionSample {
                    generation: Some(1),
                    resource_version: "2".into(),
                    last_manager: Some("manager".into()),
                    field_owners: BTreeMap::new(),
                },
            )]),
        },
    ]);
    let mut port = CountingSnapshotCluster {
        inner,
        snapshot_calls: std::cell::Cell::new(0),
    };
    reconcile_cupel("minkgw-system", "cpl", &mut port, &mut sb).expect("ordinary settling");
    assert_eq!(
        port.snapshot_calls.get(),
        0,
        "ordinary Settling poll with learned generic manager must not snapshot the cluster"
    );

    // Once same-generation writes by "manager" hit PROD_OSCILLATION_CHURN_THRESHOLD, the pre-check
    // triggers a single snapshot to verify ownership.
    port.inner.now_secs = 1_040;
    port.inner.custom_frames = Some(
        (0u64..=PROD_OSCILLATION_CHURN_THRESHOLD as u64)
            .map(|i| cupeler_core::quiescence::ObservationFrame {
                timestamp_secs: 1_010 + i * 5,
                versions: BTreeMap::from([(
                    cm_key.clone(),
                    cupeler_core::quiescence::ObjectVersionSample {
                        generation: Some(1),
                        resource_version: format!("{}", 10 + i),
                        last_manager: Some("manager".into()),
                        field_owners: BTreeMap::new(),
                    },
                )]),
            })
            .collect(),
    );
    reconcile_cupel("minkgw-system", "cpl", &mut port, &mut sb).expect("threshold reached");
    assert_eq!(
        port.snapshot_calls.get(),
        1,
        "threshold-crossing generic manager churn must take exactly one ownership snapshot"
    );
}

#[test]
fn finalize_retains_finalizer_until_malformed_namespace_cleanup_succeeds() {
    use cupeler_sandbox::backend::{
        ActiveSandboxInfo, SandboxError, SandboxRequest, ShadowPollStatus, UnusableCleanupReport,
    };

    struct MalformedSandboxBackend {
        malformed_present: bool,
        fail_cleanup: bool,
        cleanup_calls: usize,
        deleted_ns: Option<String>,
    }

    impl SandboxBackend for MalformedSandboxBackend {
        fn ensure_sandbox(
            &mut self,
            _req: SandboxRequest,
        ) -> Result<ActiveSandboxInfo, SandboxError> {
            unreachable!("not used during delete")
        }

        fn poll_sandbox(&self, _assay_id: &str) -> Result<ShadowPollStatus, SandboxError> {
            unreachable!("not used during delete")
        }

        fn teardown_sandbox(&mut self, _assay_id: &str) -> Result<(), SandboxError> {
            Ok(())
        }

        fn active_sandboxes(
            &self,
            _cupel_ns: &str,
            _cupel_name: &str,
        ) -> Result<Vec<ActiveSandboxInfo>, SandboxError> {
            if self.malformed_present {
                Err(SandboxError::MalformedNamespace {
                    namespace: "cupeler-assay-legacy-custom".into(),
                    reason: "missing or invalid integer annotation `cupeler.org/run-seq`".into(),
                    max_run_seq: Some(4),
                })
            } else {
                Ok(Vec::new())
            }
        }

        fn cleanup_unusable_sandboxes(
            &mut self,
            _cupel_ns: &str,
            _cupel_name: &str,
        ) -> Result<UnusableCleanupReport, SandboxError> {
            self.cleanup_calls += 1;
            if self.fail_cleanup {
                return Err(SandboxError::Api("injected namespace delete error".into()));
            }
            self.malformed_present = false;
            self.deleted_ns = Some("cupeler-assay-legacy-custom".into());
            Ok(UnusableCleanupReport {
                deleted: 1,
                max_run_seq: Some(4),
            })
        }
    }

    let mut port = setup_cluster(AssayMode::Audit);
    let mut cupel = port.get_cupel("minkgw-system", "cpl").unwrap().unwrap();
    cupel.metadata.finalizers = Some(vec![FINALIZER_NAME.to_string()]);
    cupel.metadata.deletion_timestamp = Some(k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
        k8s_openapi::jiff::Timestamp::UNIX_EPOCH,
    ));
    port.upsert_cupel(cupel);

    let mut sb = MalformedSandboxBackend {
        malformed_present: true,
        fail_cleanup: true,
        cleanup_calls: 0,
        deleted_ns: None,
    };

    // First attempt: cleanup fails -> reconcile errors and finalizer MUST remain.
    assert!(reconcile_cupel("minkgw-system", "cpl", &mut port, &mut sb).is_err());
    assert_eq!(sb.cleanup_calls, 1);
    assert!(
        port.get_cupel("minkgw-system", "cpl")
            .unwrap()
            .unwrap()
            .metadata
            .finalizers
            .unwrap_or_default()
            .contains(&FINALIZER_NAME.to_string()),
        "finalizer must remain while malformed sandbox namespace cleanup fails"
    );

    // Second attempt: cleanup succeeds -> actual namespace deleted and finalizer removed.
    sb.fail_cleanup = false;
    let outcome = reconcile_cupel("minkgw-system", "cpl", &mut port, &mut sb).expect("finalized");
    assert_eq!(outcome, ReconcileOutcome::AwaitChange);
    assert_eq!(sb.cleanup_calls, 2);
    assert_eq!(
        sb.deleted_ns.as_deref(),
        Some("cupeler-assay-legacy-custom")
    );
    assert!(
        port.get_cupel("minkgw-system", "cpl")
            .unwrap()
            .is_none_or(|c| !c
                .metadata
                .finalizers
                .unwrap_or_default()
                .contains(&FINALIZER_NAME.to_string())),
        "finalizer must be removed (and terminating Cupel deleted) once malformed sandbox namespace is deleted"
    );
}

#[test]
fn incomplete_namespace_persists_run_seq_before_cleanup_even_if_relist_fails() {
    use cupeler_sandbox::backend::{
        ActiveSandboxInfo, SandboxError, SandboxRequest, ShadowPollStatus, UnusableCleanupReport,
    };

    struct PersistBeforeDeleteSandbox {
        incomplete_present: bool,
        fail_relist_once: bool,
        saw_post_delete_list: bool,
        list_calls: std::cell::Cell<usize>,
        allocated_seqs: Vec<u64>,
    }

    impl SandboxBackend for PersistBeforeDeleteSandbox {
        fn ensure_sandbox(
            &mut self,
            req: SandboxRequest,
        ) -> Result<ActiveSandboxInfo, SandboxError> {
            self.allocated_seqs.push(req.run_seq);
            Ok(ActiveSandboxInfo {
                assay_id: req.assay_id,
                run_seq: req.run_seq,
                sandbox_namespace: req.sandbox_namespace,
                cupel_ns: req.cupel_ns,
                cupel_name: req.cupel_name,
                started_generation: req.started_generation,
                target_uid: req.target_uid,
                target_generation: req.target_generation,
                snapshot_digest: req.snapshot_digest,
            })
        }

        fn poll_sandbox(&self, _assay_id: &str) -> Result<ShadowPollStatus, SandboxError> {
            Ok(ShadowPollStatus::Settling { elapsed_secs: 0 })
        }

        fn teardown_sandbox(&mut self, _assay_id: &str) -> Result<(), SandboxError> {
            Ok(())
        }

        fn active_sandboxes(
            &self,
            _cupel_ns: &str,
            _cupel_name: &str,
        ) -> Result<Vec<ActiveSandboxInfo>, SandboxError> {
            self.list_calls.set(self.list_calls.get() + 1);
            if self.incomplete_present {
                return Err(SandboxError::MalformedNamespace {
                    namespace: "cupeler-assay-r4".into(),
                    reason: "missing `cupeler.org/provisioned=true` commit marker".into(),
                    max_run_seq: Some(4),
                });
            }
            if self.fail_relist_once && self.saw_post_delete_list {
                return Err(SandboxError::Api("injected re-list failure".into()));
            }
            Ok(Vec::new())
        }

        fn cleanup_unusable_sandboxes(
            &mut self,
            _cupel_ns: &str,
            _cupel_name: &str,
        ) -> Result<UnusableCleanupReport, SandboxError> {
            self.incomplete_present = false;
            self.saw_post_delete_list = true;
            Ok(UnusableCleanupReport {
                deleted: 1,
                max_run_seq: Some(4),
            })
        }
    }

    let mut port = setup_cluster(AssayMode::Audit);
    let mut cupel = port.get_cupel("minkgw-system", "cpl").unwrap().unwrap();
    cupel.metadata.finalizers = Some(vec![FINALIZER_NAME.to_string()]);
    let mut st = cupel.status.unwrap_or_default();
    st.assay_run_counter = 3;
    cupel.status = Some(st);
    port.upsert_cupel(cupel);

    let mut sb = PersistBeforeDeleteSandbox {
        incomplete_present: true,
        fail_relist_once: true,
        saw_post_delete_list: false,
        list_calls: std::cell::Cell::new(0),
        allocated_seqs: Vec::new(),
    };

    // Reconcile 1 persists status.assay_run_counter=4, deletes the incomplete namespace,
    // and requeues immediately without issuing a redundant discarded list.
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut port, &mut sb).expect("requeue"),
        ReconcileOutcome::RequeueImmediate
    );
    assert_eq!(sb.list_calls.get(), 1);
    assert_eq!(
        port.get_cupel("minkgw-system", "cpl")
            .unwrap()
            .unwrap()
            .status
            .unwrap()
            .assay_run_counter,
        4
    );

    // Reconcile 2 (the immediate requeue) fails on re-list, yet counter remains 4.
    assert!(reconcile_cupel("minkgw-system", "cpl", &mut port, &mut sb).is_err());
    assert_eq!(
        port.get_cupel("minkgw-system", "cpl")
            .unwrap()
            .unwrap()
            .status
            .unwrap()
            .assay_run_counter,
        4
    );

    // Reconcile 3 succeeds and allocates run_seq == 5 (never reusing -r4).
    sb.fail_relist_once = false;
    reconcile_cupel("minkgw-system", "cpl", &mut port, &mut sb).expect("retry");
    assert_eq!(sb.allocated_seqs, vec![5]);
}

#[test]
fn steady_state_reconcile_calls_active_sandboxes_once() {
    use cupeler_sandbox::backend::{
        ActiveSandboxInfo, SandboxError, SandboxRequest, ShadowPollStatus,
    };
    use std::cell::Cell;

    struct CountingSandbox {
        inner: InMemorySandboxBackend,
        list_calls: Cell<usize>,
    }

    impl SandboxBackend for CountingSandbox {
        fn ensure_sandbox(
            &mut self,
            req: SandboxRequest,
        ) -> Result<ActiveSandboxInfo, SandboxError> {
            self.inner.ensure_sandbox(req)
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
        ) -> Result<Vec<ActiveSandboxInfo>, SandboxError> {
            self.list_calls.set(self.list_calls.get() + 1);
            self.inner.active_sandboxes(cupel_ns, cupel_name)
        }

        fn boot_seed(&self, assay_id: &str) -> Option<Arc<cupeler_core::sanitize::SanitizedSeed>> {
            self.inner.boot_seed(assay_id)
        }
    }

    let mut port = setup_cluster(AssayMode::Audit);
    let inner = InMemorySandboxBackend {
        start_settling: true,
        ..Default::default()
    };
    let mut sb = CountingSandbox {
        inner,
        list_calls: Cell::new(0),
    };

    // Add finalizer, then provision an active settling assay.
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut port, &mut sb).expect("finalizer"),
        ReconcileOutcome::RequeueImmediate
    );
    sb.list_calls.set(0);
    reconcile_cupel("minkgw-system", "cpl", &mut port, &mut sb).expect("provision");
    assert_eq!(
        sb.list_calls.get(),
        1,
        "provisioning reconcile must list active sandboxes at most once"
    );

    // Steady-state polling of an active settling assay must list once.
    sb.list_calls.set(0);
    reconcile_cupel("minkgw-system", "cpl", &mut port, &mut sb).expect("poll settling");
    assert_eq!(
        sb.list_calls.get(),
        1,
        "steady-state active assay poll must list active sandboxes once"
    );

    // Advance sandbox to quiescent; settled idle Cupel must list once.
    sb.inner.advance_all();
    reconcile_cupel("minkgw-system", "cpl", &mut port, &mut sb).expect("converge");
    sb.list_calls.set(0);
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut port, &mut sb).expect("idle"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    assert_eq!(
        sb.list_calls.get(),
        1,
        "settled idle reconcile must list active sandboxes once"
    );
}

#[test]
fn provision_sandbox_forwards_deployment_and_crds_and_rejects_drifted_target() {
    use cupeler_sandbox::backend::{
        ActiveSandboxInfo, SandboxError, SandboxRequest, ShadowPollStatus,
    };
    use k8s_openapi::api::apps::v1::Deployment;

    struct CustomTargetPort {
        inner: InMemoryCluster,
        deployment: Deployment,
        crds: Vec<serde_json::Value>,
    }

    impl ClusterPort for CustomTargetPort {
        fn now_secs(&self) -> u64 {
            self.inner.now_secs()
        }
        fn get_cupel(&self, ns: &str, name: &str) -> Result<Option<Cupel>, PortError> {
            self.inner.get_cupel(ns, name)
        }
        fn patch_cupel_finalizers(
            &mut self,
            ns: &str,
            name: &str,
            rv: Option<&str>,
            finalizers: Vec<String>,
        ) -> Result<Cupel, PortError> {
            self.inner.patch_cupel_finalizers(ns, name, rv, finalizers)
        }
        fn update_cupel_status(
            &mut self,
            ns: &str,
            name: &str,
            rv: Option<&str>,
            status: CupelStatus,
        ) -> Result<Cupel, PortError> {
            self.inner.update_cupel_status(ns, name, rv, status)
        }
        fn inspect_target(
            &self,
            ns: &str,
            target_ref: &TargetRef,
        ) -> Result<ControllerTargetInfo, PortError> {
            self.inner.inspect_target(ns, target_ref)
        }
        fn target_workload_status(
            &self,
            ns: &str,
            target_ref: &TargetRef,
        ) -> Result<TargetWorkloadStatus, PortError> {
            self.inner.target_workload_status(ns, target_ref)
        }
        fn observation_frames(
            &self,
            ns: &str,
            target_ref: &TargetRef,
            fp: &DiscoveredFootprint,
            since_ts: Option<u64>,
        ) -> Result<Vec<ObservationFrame>, PortError> {
            self.inner.observation_frames(ns, target_ref, fp, since_ts)
        }
        fn snapshot_cluster(
            &self,
            fp: &DiscoveredFootprint,
            target_ns: &str,
        ) -> Result<ClusterSnapshot, PortError> {
            self.inner.snapshot_cluster(fp, target_ns)
        }
        fn apply_target_fence(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            pause: &str,
            fenced_by: Option<&str>,
            plan: Option<&str>,
        ) -> Result<(), PortError> {
            self.inner
                .apply_target_fence(ns, target_ref, expected, pause, fenced_by, plan)
        }
        fn mark_target_scrub_completed(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            fenced_by: Option<&str>,
        ) -> Result<(), PortError> {
            self.inner
                .mark_target_scrub_completed(ns, target_ref, fenced_by)
        }
        fn unfence_and_restart_target(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            pause: &str,
            fenced_by: Option<&str>,
            token: &str,
        ) -> Result<(), PortError> {
            self.inner
                .unfence_and_restart_target(ns, target_ref, pause, fenced_by, token)
        }
        fn bounce_target_pods(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            token: &str,
        ) -> Result<(), PortError> {
            self.inner
                .bounce_target_pods(ns, target_ref, expected, token)
        }
        fn circuit_break_target(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            pause: &str,
            owner: &str,
            generation: i64,
            allow_scale_zero: bool,
        ) -> Result<(), PortError> {
            self.inner.circuit_break_target(
                ns,
                target_ref,
                expected,
                pause,
                owner,
                generation,
                allow_scale_zero,
            )
        }
        fn clear_circuit_breaker(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            pause: &str,
            owner: &str,
            token: &str,
        ) -> Result<(), PortError> {
            self.inner
                .clear_circuit_breaker(ns, target_ref, pause, owner, token)
        }
        fn delete_object(
            &mut self,
            target_ns: &str,
            target_ref: &TargetRef,
            guard: &crate::port::ScrubTargetGuard,
            key: &ObjectKey,
            pre: &ObjectPreconditions,
        ) -> Result<(), PortError> {
            self.inner
                .delete_object(target_ns, target_ref, guard, key, pre)
        }
        fn strip_object_status(
            &mut self,
            target_ns: &str,
            target_ref: &TargetRef,
            guard: &crate::port::ScrubTargetGuard,
            key: &ObjectKey,
            rules: &[StatusStripRule],
            pre: &ObjectPreconditions,
        ) -> Result<(), PortError> {
            self.inner
                .strip_object_status(target_ns, target_ref, guard, key, rules, pre)
        }
        fn target_deployment(
            &self,
            _ns: &str,
            _target_ref: &TargetRef,
        ) -> Result<Option<Arc<Deployment>>, PortError> {
            Ok(Some(Arc::new(self.deployment.clone())))
        }
        fn crd_manifests_for_gvrs(
            &self,
            _gvrs: &BTreeSet<GvrSelector>,
        ) -> Result<Vec<serde_json::Value>, PortError> {
            Ok(self.crds.clone())
        }
    }

    struct CaptureSandbox {
        captured: Option<SandboxRequest>,
    }

    impl SandboxBackend for CaptureSandbox {
        fn ensure_sandbox(
            &mut self,
            req: SandboxRequest,
        ) -> Result<ActiveSandboxInfo, SandboxError> {
            let info = ActiveSandboxInfo {
                assay_id: req.assay_id.clone(),
                run_seq: req.run_seq,
                sandbox_namespace: req.sandbox_namespace.clone(),
                cupel_ns: req.cupel_ns.clone(),
                cupel_name: req.cupel_name.clone(),
                started_generation: req.started_generation,
                target_uid: req.target_uid.clone(),
                target_generation: req.target_generation,
                snapshot_digest: req.snapshot_digest.clone(),
            };
            self.captured = Some(req);
            Ok(info)
        }
        fn poll_sandbox(&self, _assay_id: &str) -> Result<ShadowPollStatus, SandboxError> {
            Ok(ShadowPollStatus::Settling { elapsed_secs: 0 })
        }
        fn teardown_sandbox(&mut self, _assay_id: &str) -> Result<(), SandboxError> {
            Ok(())
        }
        fn active_sandboxes(
            &self,
            _cupel_ns: &str,
            _cupel_name: &str,
        ) -> Result<Vec<ActiveSandboxInfo>, SandboxError> {
            Ok(Vec::new())
        }
    }

    let base = setup_cluster(AssayMode::Audit);
    let target_st = base
        .target_workload_status(
            "minkgw-system",
            &TargetRef {
                api_version: "apps/v1".into(),
                kind: "Deployment".into(),
                name: "minkgw-controller".into(),
                namespace: None,
            },
        )
        .expect("target status");

    let mut matching_dep = Deployment::default();
    matching_dep.metadata.name = Some("minkgw-controller".into());
    matching_dep.metadata.uid = Some(target_st.uid.clone());
    matching_dep.metadata.generation = Some(target_st.generation);
    let crd = json!({"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition", "metadata": {"name": "tcproutes.gateway.networking.k8s.io"}});

    let mut port = CustomTargetPort {
        inner: base.clone(),
        deployment: matching_dep,
        crds: vec![crd.clone()],
    };
    let mut sb = CaptureSandbox { captured: None };
    reconcile_cupel("minkgw-system", "cpl", &mut port, &mut sb).expect("add fin");
    reconcile_cupel("minkgw-system", "cpl", &mut port, &mut sb).expect("provision");
    let req = sb.captured.expect("captured request");
    assert_eq!(
        req.target_deployment
            .as_ref()
            .and_then(|d| d.metadata.uid.as_deref()),
        Some(target_st.uid.as_str())
    );
    assert_eq!(req.crds, vec![crd.clone()]);

    // Drifted Deployment UID must fail closed with PortError::Conflict without provisioning.
    let mut drifted_dep = Deployment::default();
    drifted_dep.metadata.name = Some("minkgw-controller".into());
    drifted_dep.metadata.uid = Some("drifted-uid".into());
    drifted_dep.metadata.generation = Some(target_st.generation);
    let mut drifted_port = CustomTargetPort {
        inner: base,
        deployment: drifted_dep,
        crds: vec![crd],
    };
    let mut drifted_sb = CaptureSandbox { captured: None };
    reconcile_cupel("minkgw-system", "cpl", &mut drifted_port, &mut drifted_sb).expect("add fin");
    assert!(matches!(
        reconcile_cupel("minkgw-system", "cpl", &mut drifted_port, &mut drifted_sb),
        Err(PortError::Conflict(_))
    ));
    assert!(drifted_sb.captured.is_none());
}

#[test]
fn reconcile_cupel_maps_crd_invalid_manifest_to_sandbox_failed() {
    struct InvalidCrdPort {
        inner: InMemoryCluster,
    }
    impl ClusterPort for InvalidCrdPort {
        fn now_secs(&self) -> u64 {
            self.inner.now_secs()
        }
        fn get_cupel(&self, ns: &str, name: &str) -> Result<Option<Cupel>, PortError> {
            self.inner.get_cupel(ns, name)
        }
        fn patch_cupel_finalizers(
            &mut self,
            ns: &str,
            name: &str,
            rv: Option<&str>,
            finalizers: Vec<String>,
        ) -> Result<Cupel, PortError> {
            self.inner.patch_cupel_finalizers(ns, name, rv, finalizers)
        }
        fn update_cupel_status(
            &mut self,
            ns: &str,
            name: &str,
            rv: Option<&str>,
            status: CupelStatus,
        ) -> Result<Cupel, PortError> {
            self.inner.update_cupel_status(ns, name, rv, status)
        }
        fn inspect_target(
            &self,
            ns: &str,
            target_ref: &TargetRef,
        ) -> Result<ControllerTargetInfo, PortError> {
            self.inner.inspect_target(ns, target_ref)
        }
        fn target_workload_status(
            &self,
            ns: &str,
            target_ref: &TargetRef,
        ) -> Result<TargetWorkloadStatus, PortError> {
            self.inner.target_workload_status(ns, target_ref)
        }
        fn observation_frames(
            &self,
            ns: &str,
            target_ref: &TargetRef,
            footprint: &DiscoveredFootprint,
            since_ts: Option<u64>,
        ) -> Result<Vec<ObservationFrame>, PortError> {
            self.inner
                .observation_frames(ns, target_ref, footprint, since_ts)
        }
        fn snapshot_cluster(
            &self,
            footprint: &DiscoveredFootprint,
            target_ns: &str,
        ) -> Result<ClusterSnapshot, PortError> {
            self.inner.snapshot_cluster(footprint, target_ns)
        }
        fn apply_target_fence(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            pause_annotation: &str,
            fenced_by: Option<&str>,
            fence_plan_json: Option<&str>,
        ) -> Result<(), PortError> {
            self.inner.apply_target_fence(
                ns,
                target_ref,
                expected,
                pause_annotation,
                fenced_by,
                fence_plan_json,
            )
        }
        fn mark_target_scrub_completed(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            fenced_by: Option<&str>,
        ) -> Result<(), PortError> {
            self.inner
                .mark_target_scrub_completed(ns, target_ref, fenced_by)
        }
        fn unfence_and_restart_target(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            pause_annotation: &str,
            fenced_by: Option<&str>,
            restart_token: &str,
        ) -> Result<(), PortError> {
            self.inner.unfence_and_restart_target(
                ns,
                target_ref,
                pause_annotation,
                fenced_by,
                restart_token,
            )
        }
        fn bounce_target_pods(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            restart_token: &str,
        ) -> Result<(), PortError> {
            self.inner
                .bounce_target_pods(ns, target_ref, expected, restart_token)
        }
        fn circuit_break_target(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            expected: &TargetExpectedRevision,
            pause_annotation: &str,
            owner: &str,
            generation: i64,
            allow_scale_zero: bool,
        ) -> Result<(), PortError> {
            self.inner.circuit_break_target(
                ns,
                target_ref,
                expected,
                pause_annotation,
                owner,
                generation,
                allow_scale_zero,
            )
        }
        fn clear_circuit_breaker(
            &mut self,
            ns: &str,
            target_ref: &TargetRef,
            pause_annotation: &str,
            expected_owner: &str,
            restart_token: &str,
        ) -> Result<(), PortError> {
            self.inner.clear_circuit_breaker(
                ns,
                target_ref,
                pause_annotation,
                expected_owner,
                restart_token,
            )
        }
        fn delete_object(
            &mut self,
            target_ns: &str,
            target_ref: &TargetRef,
            guard: &crate::port::ScrubTargetGuard,
            key: &ObjectKey,
            preconditions: &ObjectPreconditions,
        ) -> Result<(), PortError> {
            self.inner
                .delete_object(target_ns, target_ref, guard, key, preconditions)
        }
        fn strip_object_status(
            &mut self,
            target_ns: &str,
            target_ref: &TargetRef,
            guard: &crate::port::ScrubTargetGuard,
            key: &ObjectKey,
            rules: &[StatusStripRule],
            preconditions: &ObjectPreconditions,
        ) -> Result<(), PortError> {
            self.inner
                .strip_object_status(target_ns, target_ref, guard, key, rules, preconditions)
        }
        fn crd_manifests_for_gvrs(
            &self,
            _gvrs: &BTreeSet<GvrSelector>,
        ) -> Result<Vec<serde_json::Value>, PortError> {
            Err(PortError::Sandbox(SandboxError::InvalidManifest(
                "CRD uses Webhook conversion across multiple versions".into(),
            )))
        }
    }

    let mut port = InvalidCrdPort {
        inner: setup_cluster(AssayMode::Audit),
    };
    let mut sb = InMemorySandboxBackend::default();
    reconcile_cupel("minkgw-system", "cpl", &mut port, &mut sb).expect("add fin");
    reconcile_cupel("minkgw-system", "cpl", &mut port, &mut sb).expect("sandbox failed");
    let cupel = port
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("some");
    let status = cupel.status.expect("status");
    assert_eq!(status.phase, CupelPhase::Inconclusive);
    let last = status.last_assay.expect("last assay");
    assert_eq!(last.verdict, AssayVerdict::SandboxFailed);
    assert!(
        last.message
            .as_deref()
            .is_some_and(|m| m.contains("Webhook conversion"))
    );
}

#[test]
fn target_mutated_during_drain_wait_aborts_without_child_mutations() {
    let orphan_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "infra", "leak");
    let mut c = setup_cluster(AssayMode::Remediate);
    c.now_secs = 1_000;
    c.workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("w")
        .replicas = 3;
    c.objects.insert(StoredObject::new(
        orphan_key.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "leak",
                "namespace": "infra",
                "uid": "svc-drain-mutate",
                "ownerReferences": [{
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "TCPRoute",
                    "name": "gone",
                    "uid": "gone-uid",
                    "controller": true
                }]
            },
            "spec": {"type": "ClusterIP"}
        }),
    ));
    let mut sb = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(ClusterSnapshot::default())),
        ..Default::default()
    };

    reconcile_cupel("minkgw-system", "cpl", &mut c, &mut sb).expect("fin");
    // Reconcile 1: fences target (gen 1 -> 2, replicas 3 -> 0) and parks in drain wait.
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut c, &mut sb).expect("fence"),
        ReconcileOutcome::RequeueImmediate
    );
    {
        let w = c
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w");
        assert_eq!(w.replicas, 0);
        assert_eq!(w.generation, 2);
        w.terminating_replicas = Some(1);
    }
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut c, &mut sb).expect("drain wait"),
        ReconcileOutcome::RequeueAfterSecs(2)
    );
    let st_waiting = c
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_waiting.conditions[0].reason, "WaitingTargetFenceDrain");

    // Mutate target Pod template while still fenced at replicas=0 (gen 2 -> 3),
    // keeping fence annotations intact and reporting pods drained.
    {
        let w = c
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w");
        w.generation = 3;
        w.terminating_replicas = Some(0);
    }

    // Reconcile 2: must detect generation drift from PersistedFencePlan, abort
    // via ScrubAbandoned, restore replicas, and perform ZERO child deletes/strips.
    reconcile_cupel("minkgw-system", "cpl", &mut c, &mut sb).expect("abort on target mutation");
    let w = &c.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert_eq!(w.replicas, 3, "pre-fence replicas must be restored");
    assert!(!w.annotations.contains_key(FENCED_BY_ANNOTATION));
    assert!(
        c.objects.get(&orphan_key).is_some(),
        "orphan child object must not be deleted after target mutation during drain wait"
    );
    let st_aborted = c
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st");
    assert_eq!(st_aborted.phase, CupelPhase::Diverged);
    assert_eq!(st_aborted.conditions[0].reason, "ScrubAbandoned");
}

#[test]
fn finish_interrupted_completed_unfence_recovers_managers_and_enforces_rollout() {
    let mut c = setup_cluster(AssayMode::Remediate);
    c.now_secs = 2_010;
    let mut sb = InMemorySandboxBackend::default();
    reconcile_cupel("minkgw-system", "cpl", &mut c, &mut sb).expect("fin");

    // Simulate crash right after unfence_and_restart_target bumped Deployment gen G=2 -> G+1=3
    // while Cupel status remained stuck at RecordingRemediationAttempt (with targetLock set).
    {
        let w = c
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w");
        w.generation = 3;
        w.rollout_pending = false;
        w.replicas = 1;
        w.unavailable_replicas = 1;
        w.annotations.clear();
    }
    {
        let cpl = c
            .cupels
            .get_mut(&("minkgw-system".into(), "cpl".into()))
            .expect("cpl");
        cpl.status = Some(CupelStatus {
            phase: CupelPhase::Remediating,
            active_target_lock: Some(cupeler_types::ActiveTargetLock {
                target_namespace: "minkgw-system".into(),
                target_ref: cpl.spec.target_ref.clone(),
                pause_annotation: "cupeler.org/paused".into(),
            }),
            observed_field_managers: vec!["manager".into()],
            observed_managers_target_uid: Some("deploy-uid-1".into()),
            observed_managers_target_generation: Some(2),
            remediation_generation: Some(1),
            remediation_attempts: 1,
            last_remediation_at_secs: Some(2_000),
            last_remediation_assay_id: Some("comp-r1".into()),
            last_remediation_outcome: Some(cupeler_types::RemediationReceiptOutcome::Completed),
            conditions: vec![k8s_openapi::apimachinery::pkg::apis::meta::v1::Condition {
                type_: "Ready".into(),
                status: "False".into(),
                reason: "RecordingRemediationAttempt".into(),
                message: "persisting remediation attempt receipt before unfencing target workload"
                    .into(),
                observed_generation: Some(1),
                last_transition_time: k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
                    k8s_openapi::jiff::Timestamp::UNIX_EPOCH,
                ),
            }],
            ..Default::default()
        });
    }

    // Reconcile 1: recovers observedFieldManagers across G=2 -> G+1=3, clears activeTargetLock,
    // and transitions Ready.reason to WaitingPostRemediationSettle.
    let out1 = reconcile_cupel("minkgw-system", "cpl", &mut c, &mut sb).expect("recover unfence");
    assert_eq!(out1, ReconcileOutcome::RequeueAfterSecs(30));
    let st1 = c
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st1");
    assert_eq!(st1.phase, CupelPhase::Remediating);
    assert_eq!(st1.active_target_lock, None);
    assert_eq!(st1.observed_field_managers, vec!["manager".to_string()]);
    assert_eq!(st1.observed_managers_target_generation, Some(3));
    assert_eq!(st1.last_remediation_at_secs, Some(2_000));
    assert_eq!(st1.remediation_attempts, 1);
    assert_eq!(st1.last_remediation_assay_id.as_deref(), Some("comp-r1"));
    assert_eq!(
        st1.last_remediation_outcome,
        Some(cupeler_types::RemediationReceiptOutcome::Completed)
    );
    assert_eq!(st1.conditions[0].reason, "WaitingPostRemediationSettle");

    // Reconcile 2: enforces full availability (is_rollout_complete() == false ->
    // WaitingPostRemediationRollout and refreshes last_remediation_at_secs).
    c.now_secs = 2_050;
    let out2 = reconcile_cupel("minkgw-system", "cpl", &mut c, &mut sb).expect("wait rollout");
    assert_eq!(out2, ReconcileOutcome::RequeueAfterSecs(30));
    let st2 = c
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st2");
    assert_eq!(st2.conditions[0].reason, "WaitingPostRemediationRollout");
    assert_eq!(st2.last_remediation_at_secs, Some(2_050));
    assert_eq!(st2.observed_field_managers, vec!["manager".to_string()]);

    // External rollout (G + 2 = 4) during interrupted completed unfence drops observedFieldManagers.
    let mut ext_cluster = setup_cluster(AssayMode::Remediate);
    ext_cluster.now_secs = 2_010;
    reconcile_cupel("minkgw-system", "cpl", &mut ext_cluster, &mut sb).expect("fin ext");
    {
        let w = ext_cluster
            .workloads
            .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
            .expect("w");
        w.generation = 4;
        w.rollout_pending = false;
        w.annotations.clear();
    }
    {
        let cpl = ext_cluster
            .cupels
            .get_mut(&("minkgw-system".into(), "cpl".into()))
            .expect("cpl");
        cpl.status = Some(CupelStatus {
            phase: CupelPhase::Remediating,
            active_target_lock: Some(cupeler_types::ActiveTargetLock {
                target_namespace: "minkgw-system".into(),
                target_ref: cpl.spec.target_ref.clone(),
                pause_annotation: "cupeler.org/paused".into(),
            }),
            observed_field_managers: vec!["manager".into()],
            observed_managers_target_uid: Some("deploy-uid-1".into()),
            observed_managers_target_generation: Some(2),
            remediation_generation: Some(1),
            remediation_attempts: 1,
            last_remediation_at_secs: Some(2_000),
            last_remediation_assay_id: Some("comp-r1".into()),
            last_remediation_outcome: Some(cupeler_types::RemediationReceiptOutcome::Completed),
            conditions: vec![k8s_openapi::apimachinery::pkg::apis::meta::v1::Condition {
                type_: "Ready".into(),
                status: "False".into(),
                reason: "RecordingRemediationAttempt".into(),
                message: "persisting remediation attempt receipt before unfencing target workload"
                    .into(),
                observed_generation: Some(1),
                last_transition_time: k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
                    k8s_openapi::jiff::Timestamp::UNIX_EPOCH,
                ),
            }],
            ..Default::default()
        });
    }
    reconcile_cupel("minkgw-system", "cpl", &mut ext_cluster, &mut sb)
        .expect("recover unfence external rollout");
    let st_ext = ext_cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("cpl")
        .status
        .expect("st_ext");
    assert_eq!(st_ext.conditions[0].reason, "WaitingPostRemediationSettle");
    assert!(
        st_ext.observed_field_managers.is_empty(),
        "external rollout (G+2) must drop observedFieldManagers"
    );
}
