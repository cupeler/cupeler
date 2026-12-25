use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use super::*;
use crate::port::{
    DEFAULT_PAUSE_ANNOTATION, InMemoryCluster, ObjectPreconditions, PRE_FENCE_REPLICAS_ANNOTATION,
    TargetExpectedRevision, TargetWorkloadState, TargetWorkloadStatus,
};
use cupeler_core::discovery::{ControllerTargetInfo, DiscoveredFootprint, RbacRule};
use cupeler_core::snapshot::{ClusterSnapshot, StoredObject};
use cupeler_sandbox::backend::InMemorySandboxBackend;
use cupeler_types::{
    ChildSelector, Cupel, CupelSpec, DiffPolicy, GvrSelector, ObjectKey, StatusStripRule, TargetRef,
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

struct HookedClusterPort {
    inner: InMemoryCluster,
    fail_target_read_once: bool,
    fail_status_update_once: bool,
    fail_status_on_nth: Option<usize>,
    status_writes: usize,
    forbid_settling_reads: bool,
    fail_delete_on_nth: Option<usize>,
    delete_calls: usize,
    snapshot_calls: Cell<usize>,
    custom_target_deployment: Option<Arc<k8s_openapi::api::apps::v1::Deployment>>,
    custom_crds: Option<Result<Vec<serde_json::Value>, String>>,
}

impl HookedClusterPort {
    fn new(inner: InMemoryCluster) -> Self {
        Self {
            inner,
            fail_target_read_once: false,
            fail_status_update_once: false,
            fail_status_on_nth: None,
            status_writes: 0,
            forbid_settling_reads: false,
            fail_delete_on_nth: None,
            delete_calls: 0,
            snapshot_calls: Cell::new(0),
            custom_target_deployment: None,
            custom_crds: None,
        }
    }

    fn fail_status_on(inner: InMemoryCluster, nth: usize) -> Self {
        let mut p = Self::new(inner);
        p.fail_status_on_nth = Some(nth);
        p
    }
}

impl ClusterPort for HookedClusterPort {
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
        self.status_writes += 1;
        if self.fail_status_update_once {
            self.fail_status_update_once = false;
            return Err(PortError::Conflict(
                "simulated status write conflict".into(),
            ));
        }
        if self.fail_status_on_nth == Some(self.status_writes) {
            self.fail_status_on_nth = None;
            return Err(PortError::Conflict(
                "simulated nth status write conflict".into(),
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
        if self.forbid_settling_reads {
            panic!("inspect_target must NOT be called while activeAssay is settling");
        }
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
        if self.forbid_settling_reads {
            panic!("observation_frames must NOT be called while activeAssay is settling");
        }
        self.inner
            .observation_frames(ns, target_ref, footprint, since_ts)
    }

    fn snapshot_cluster(
        &self,
        footprint: &DiscoveredFootprint,
        target_ns: &str,
    ) -> Result<ClusterSnapshot, PortError> {
        if self.forbid_settling_reads {
            panic!("snapshot_cluster must NOT be called while activeAssay is settling");
        }
        self.snapshot_calls.set(self.snapshot_calls.get() + 1);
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
        self.delete_calls += 1;
        if self.fail_delete_on_nth == Some(self.delete_calls) {
            self.fail_delete_on_nth = None;
            return Err(PortError::Transport("transient blip on 2nd scrub".into()));
        }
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

    fn target_deployment(
        &self,
        ns: &str,
        target_ref: &TargetRef,
    ) -> Result<Option<Arc<k8s_openapi::api::apps::v1::Deployment>>, PortError> {
        if let Some(dep) = &self.custom_target_deployment {
            return Ok(Some(Arc::clone(dep)));
        }
        self.inner.target_deployment(ns, target_ref)
    }

    fn crd_manifests_for_gvrs(
        &self,
        gvrs: &BTreeSet<GvrSelector>,
    ) -> Result<Vec<serde_json::Value>, PortError> {
        match &self.custom_crds {
            Some(Ok(crds)) => Ok(crds.clone()),
            Some(Err(msg)) => Err(PortError::Sandbox(SandboxError::InvalidManifest(
                msg.clone(),
            ))),
            None => self.inner.crd_manifests_for_gvrs(gvrs),
        }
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

    let mut cluster = HookedClusterPort::new(inner);
    cluster.fail_target_read_once = true;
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

    let mut fast_cluster = HookedClusterPort::new(inner);
    fast_cluster.forbid_settling_reads = true;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut fast_cluster, &mut sandboxes)
            .expect("fast poll"),
        ReconcileOutcome::RequeueAfterSecs(7)
    );

    // Finished assay status conflict preserves sandbox for seamless retry without re-provisioning.
    let inner_done = setup_cluster(AssayMode::Audit);
    let mut conflict_cluster = HookedClusterPort::new(inner_done);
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
    let mut port_fin = HookedClusterPort::new(c_fin);
    port_fin.fail_delete_on_nth = Some(2);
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
    let mut wrapped = HookedClusterPort::fail_status_on(inner, 2);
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
fn settling_poll_with_learned_generic_manager_skips_snapshot_until_churn_hits_threshold() {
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
    let mut port = HookedClusterPort::new(inner);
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

    let mut port = HookedClusterPort::new(base.clone());
    port.custom_target_deployment = Some(Arc::new(matching_dep));
    port.custom_crds = Some(Ok(vec![crd.clone()]));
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
    let mut drifted_port = HookedClusterPort::new(base);
    drifted_port.custom_target_deployment = Some(Arc::new(drifted_dep));
    drifted_port.custom_crds = Some(Ok(vec![crd]));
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
    let mut port = HookedClusterPort::new(setup_cluster(AssayMode::Audit));
    port.custom_crds = Some(Err(
        "CRD uses Webhook conversion across multiple versions".into()
    ));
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
