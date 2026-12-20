use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use cupeler::cli::run_cli;
use cupeler_controller::http_server::{RuntimeMetrics, spawn_http_server};
use cupeler_controller::port::{
    CIRCUIT_BROKEN_ANNOTATION, CIRCUIT_BROKEN_BY_ANNOTATION, CIRCUIT_BROKEN_GEN_ANNOTATION,
    ClusterPort, InMemoryCluster, RESTARTED_GEN_ANNOTATION, TargetWorkloadState,
};
use cupeler_controller::reconciler::{ReconcileOutcome, reconcile_cupel};
use cupeler_core::discovery::{ControllerTargetInfo, RbacRule};
use cupeler_core::snapshot::{ClusterSnapshot, StoredObject};
use cupeler_sandbox::backend::{InMemorySandboxBackend, SandboxBackend, ShadowPollStatus};
use cupeler_types::{
    AssayMode, Cupel, CupelPhase, CupelSpec, DiffPolicy, GvrSelector, ObjectKey, StatusStripRule,
    TargetRef,
};
use kube::core::ObjectMeta;
use serde_json::json;
use serde_yaml_ng::Value as YamlValue;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn load_yaml_docs(rel_path: &str) -> Vec<YamlValue> {
    let path = repo_root().join(rel_path);
    let content = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {rel_path}: {e}"));
    serde_yaml_ng::Deserializer::from_str(&content)
        .filter_map(|doc| {
            let v: YamlValue =
                serde::Deserialize::deserialize(doc).unwrap_or_else(|e| panic!("{rel_path}: {e}"));
            (!v.is_null()).then_some(v)
        })
        .collect()
}

fn yaml_str<'a>(v: &'a YamlValue, key: &str) -> Option<&'a str> {
    v.get(key).and_then(YamlValue::as_str)
}

fn yaml_str_seq(v: &YamlValue, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(YamlValue::as_sequence)
        .map(|seq| {
            seq.iter()
                .filter_map(YamlValue::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn find_doc<'a>(docs: &'a [YamlValue], kind: &str, name: &str) -> &'a YamlValue {
    docs.iter()
        .find(|d| {
            yaml_str(d, "kind") == Some(kind)
                && d.get("metadata")
                    .and_then(|m| yaml_str(m, "name"))
                    .is_some_and(|n| n == name)
        })
        .unwrap_or_else(|| panic!("missing manifest {kind}/{name}"))
}

fn rule_allows(rules: &[YamlValue], group: &str, resource: &str, verb: &str) -> bool {
    rules.iter().any(|r| {
        let groups = yaml_str_seq(r, "apiGroups");
        let resources = yaml_str_seq(r, "resources");
        let verbs = yaml_str_seq(r, "verbs");
        groups.iter().any(|g| g == group)
            && resources.iter().any(|res| res == resource)
            && verbs.iter().any(|v| v == verb)
    })
}

#[test]
fn deploy_crd_matches_generated_cupel_crd_exactly() {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli(["crd"], &mut out, &mut err);
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    assert!(err.is_empty());

    let on_disk = fs::read(repo_root().join("deploy/crd.yaml")).expect("read deploy/crd.yaml");
    assert_eq!(
        on_disk, out,
        "deploy/crd.yaml must match `cupeler crd` stdout byte-for-byte"
    );
}

#[test]
fn deploy_examples_pass_cupeler_validate() {
    let examples_dir = repo_root().join("deploy/examples");
    let mut files: Vec<PathBuf> = fs::read_dir(&examples_dir)
        .expect("read deploy/examples")
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| {
            p.extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext == "yaml" || ext == "yml")
        })
        .collect();
    files.sort();
    assert!(
        files.len() >= 3,
        "expected at least 3 example manifests, got {files:?}"
    );

    for file in files {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let file_str = file.to_str().expect("utf8 path");
        let code = run_cli(["validate", file_str], &mut out, &mut err);
        assert_eq!(
            code,
            0,
            "example {} failed validate: {}",
            file.display(),
            String::from_utf8_lossy(&err)
        );
        assert!(
            !out.is_empty(),
            "example {} produced empty stdout",
            file.display()
        );
    }
}

#[test]
fn deploy_manifests_satisfy_security_rbac_and_network_policy_invariants() {
    // 1. Namespace invariants.
    let ns_docs = load_yaml_docs("deploy/namespace.yaml");
    let ns = find_doc(&ns_docs, "Namespace", "cupeler-system");
    let ns_labels = ns["metadata"]["labels"]
        .as_mapping()
        .expect("namespace labels");
    let label = |k: &str| {
        ns_labels
            .get(YamlValue::String(k.into()))
            .and_then(YamlValue::as_str)
    };
    assert_eq!(
        label("pod-security.kubernetes.io/enforce"),
        Some("restricted")
    );
    assert_eq!(
        label("pod-security.kubernetes.io/audit"),
        Some("restricted")
    );
    assert_eq!(label("pod-security.kubernetes.io/warn"), Some("restricted"));
    assert_eq!(label("app.kubernetes.io/name"), Some("cupeler"));
    assert_eq!(
        label("cupeler.org/managed-by"),
        None,
        "controller namespace must NOT carry sandbox label cupeler.org/managed-by"
    );

    // 2. RBAC invariants.
    let rbac_docs = load_yaml_docs("deploy/rbac.yaml");
    let sa = find_doc(&rbac_docs, "ServiceAccount", "cupeler-controller");
    assert_eq!(
        yaml_str(&sa["metadata"], "namespace"),
        Some("cupeler-system")
    );

    let cr = find_doc(&rbac_docs, "ClusterRole", "cupeler-controller");
    let cr_rules = cr["rules"].as_sequence().expect("ClusterRole rules");
    for verb in ["get", "list", "watch", "patch"] {
        assert!(
            rule_allows(cr_rules, "cupeler.org", "cupels", verb),
            "missing cupels {verb}"
        );
    }
    assert!(rule_allows(cr_rules, "cupeler.org", "cupels/status", "get"));
    assert!(rule_allows(
        cr_rules,
        "cupeler.org",
        "cupels/status",
        "update"
    ));
    assert!(rule_allows(
        cr_rules,
        "cupeler.org",
        "cupels/finalizers",
        "update"
    ));
    for verb in ["get", "list", "create", "patch", "delete"] {
        assert!(rule_allows(cr_rules, "", "namespaces", verb));
    }
    for verb in ["get", "list", "create"] {
        assert!(rule_allows(cr_rules, "", "pods", verb));
    }
    assert!(rule_allows(cr_rules, "", "services", "create"));
    assert!(rule_allows(cr_rules, "", "secrets", "get"));
    assert!(rule_allows(cr_rules, "", "secrets", "create"));
    assert!(rule_allows(cr_rules, "", "serviceaccounts", "impersonate"));
    assert!(rule_allows(cr_rules, "", "groups", "impersonate"));
    assert!(!rule_allows(cr_rules, "", "users", "impersonate"));
    assert!(rule_allows(cr_rules, "apps", "deployments", "get"));
    assert!(rule_allows(cr_rules, "apps", "deployments", "patch"));
    assert!(rule_allows(cr_rules, "apps", "replicasets", "list"));
    assert!(rule_allows(
        cr_rules,
        "networking.k8s.io",
        "networkpolicies",
        "create"
    ));
    assert!(rule_allows(
        cr_rules,
        "coordination.k8s.io",
        "leases",
        "list"
    ));
    assert!(rule_allows(
        cr_rules,
        "apiextensions.k8s.io",
        "customresourcedefinitions",
        "get"
    ));
    assert!(rule_allows(
        cr_rules,
        "rbac.authorization.k8s.io",
        "clusterroles",
        "get"
    ));
    assert!(rule_allows(
        cr_rules,
        "rbac.authorization.k8s.io",
        "roles",
        "get"
    ));
    assert!(rule_allows(
        cr_rules,
        "rbac.authorization.k8s.io",
        "clusterrolebindings",
        "list"
    ));
    assert!(rule_allows(
        cr_rules,
        "rbac.authorization.k8s.io",
        "rolebindings",
        "list"
    ));

    // Wildcard read-only rule must not grant mutating verbs.
    assert!(rule_allows(cr_rules, "*", "*", "get"));
    assert!(rule_allows(cr_rules, "*", "*", "list"));
    for forbidden_verb in [
        "create",
        "update",
        "patch",
        "delete",
        "deletecollection",
        "watch",
    ] {
        assert!(
            !rule_allows(cr_rules, "*", "*", forbidden_verb),
            "ClusterRole must not grant {forbidden_verb} on */*"
        );
    }
    for forbidden_sub in [
        "pods/exec",
        "pods/log",
        "pods/portforward",
        "services/proxy",
    ] {
        assert!(
            !cr_rules.iter().any(|r| yaml_str_seq(r, "resources")
                .iter()
                .any(|res| res == forbidden_sub)),
            "ClusterRole must not reference {forbidden_sub}"
        );
    }

    let crb = find_doc(&rbac_docs, "ClusterRoleBinding", "cupeler-controller");
    assert_eq!(yaml_str(&crb["roleRef"], "kind"), Some("ClusterRole"));
    assert_eq!(
        yaml_str(&crb["roleRef"], "name"),
        Some("cupeler-controller")
    );

    let role = find_doc(&rbac_docs, "Role", "cupeler-leader-election");
    assert_eq!(
        yaml_str(&role["metadata"], "namespace"),
        Some("cupeler-system")
    );
    let role_rules = role["rules"].as_sequence().expect("Role rules");
    for verb in ["get", "create", "update", "patch", "delete"] {
        assert!(rule_allows(
            role_rules,
            "coordination.k8s.io",
            "leases",
            verb
        ));
    }

    let rb = find_doc(&rbac_docs, "RoleBinding", "cupeler-leader-election");
    assert_eq!(
        yaml_str(&rb["metadata"], "namespace"),
        Some("cupeler-system")
    );
    assert_eq!(yaml_str(&rb["roleRef"], "kind"), Some("Role"));
    assert_eq!(
        yaml_str(&rb["roleRef"], "name"),
        Some("cupeler-leader-election")
    );

    // 3. Deployment & Service invariants.
    let dep_docs = load_yaml_docs("deploy/deployment.yaml");
    let dep = find_doc(&dep_docs, "Deployment", "cupeler-controller");
    assert_eq!(
        yaml_str(&dep["metadata"], "namespace"),
        Some("cupeler-system")
    );
    let pod_labels = &dep["spec"]["template"]["metadata"]["labels"];
    assert_eq!(
        yaml_str(pod_labels, "app.kubernetes.io/name"),
        Some("cupeler"),
        "pod label required by scratch-apiserver-lockdown NetworkPolicy"
    );

    let pod_spec = &dep["spec"]["template"]["spec"];
    assert_eq!(
        yaml_str(pod_spec, "serviceAccountName"),
        Some("cupeler-controller")
    );
    assert_eq!(
        pod_spec["automountServiceAccountToken"].as_bool(),
        Some(true)
    );
    let pod_sc = &pod_spec["securityContext"];
    assert_eq!(pod_sc["runAsNonRoot"].as_bool(), Some(true));
    assert_eq!(pod_sc["runAsUser"].as_i64(), Some(65532));
    assert_eq!(pod_sc["runAsGroup"].as_i64(), Some(65532));
    assert_eq!(pod_sc["fsGroup"].as_i64(), Some(65532));
    assert_eq!(
        yaml_str(&pod_sc["seccompProfile"], "type"),
        Some("RuntimeDefault")
    );

    let container = &pod_spec["containers"][0];
    assert_eq!(yaml_str(container, "name"), Some("cupeler"));
    let args = yaml_str_seq(container, "args");
    assert!(args.iter().any(|a| a == "run"));
    assert!(args.iter().any(|a| a == "--leader-elect=true"));
    assert!(args.iter().any(|a| a == "--metrics-bind-addr=0.0.0.0:8080"));

    let c_sc = &container["securityContext"];
    assert_eq!(c_sc["allowPrivilegeEscalation"].as_bool(), Some(false));
    assert_eq!(c_sc["readOnlyRootFilesystem"].as_bool(), Some(true));
    let drops = yaml_str_seq(&c_sc["capabilities"], "drop");
    assert!(drops.iter().any(|c| c == "ALL"));

    assert_eq!(
        yaml_str(&container["livenessProbe"]["httpGet"], "path"),
        Some("/healthz")
    );
    assert_eq!(
        yaml_str(&container["readinessProbe"]["httpGet"], "path"),
        Some("/readyz")
    );

    let env_names: Vec<String> = container["env"]
        .as_sequence()
        .expect("env")
        .iter()
        .filter_map(|e| yaml_str(e, "name").map(str::to_owned))
        .collect();
    assert!(env_names.iter().any(|n| n == "POD_NAMESPACE"));
    assert!(env_names.iter().any(|n| n == "POD_NAME"));

    let tmp_mount = container["volumeMounts"]
        .as_sequence()
        .expect("volumeMounts")
        .iter()
        .find(|m| yaml_str(m, "mountPath") == Some("/tmp"))
        .expect("writable /tmp mount required for kine SQLite seeding");
    let tmp_vol_name = yaml_str(tmp_mount, "name").expect("tmp mount name");
    let tmp_vol = pod_spec["volumes"]
        .as_sequence()
        .expect("volumes")
        .iter()
        .find(|v| yaml_str(v, "name") == Some(tmp_vol_name))
        .expect("tmp volume definition");
    assert!(tmp_vol["emptyDir"].is_mapping());
    assert!(
        yaml_str(&tmp_vol["emptyDir"], "sizeLimit").is_some(),
        "/tmp emptyDir must set sizeLimit"
    );

    let svc = find_doc(&dep_docs, "Service", "cupeler-metrics");
    assert_eq!(
        yaml_str(&svc["metadata"], "namespace"),
        Some("cupeler-system")
    );
    assert_eq!(
        yaml_str(&svc["spec"]["selector"], "app.kubernetes.io/name"),
        Some("cupeler")
    );
    assert_eq!(svc["spec"]["ports"][0]["port"].as_i64(), Some(8080));
}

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
fn e2e_audit_clean_converges() {
    let mut cluster = setup_cluster(AssayMode::Audit);
    let mut sandboxes = InMemorySandboxBackend {
        start_settling: true,
        ..Default::default()
    };

    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("finalizer"),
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
    let status = cluster
        .get_cupel("minkgw-system", "cpl")
        .expect("get")
        .expect("some")
        .status
        .expect("status");
    assert_eq!(status.phase, CupelPhase::Converged);
    assert_eq!(status.assay_run_counter, 1);
}

#[test]
fn e2e_remediate_missing_child_bounces_and_reassays_to_converged() {
    let mut cluster = setup_cluster(AssayMode::Remediate);
    let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "infra", "gw-svc");
    let svc_obj = StoredObject::new(
        svc_key.clone(),
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "gw-svc", "namespace": "infra", "uid": "svc-1"},
            "spec": {"type": "ClusterIP"}
        }),
    );

    let mut shadow = ClusterSnapshot::default();
    shadow.insert(svc_obj.clone());
    let mut sandboxes = InMemorySandboxBackend {
        default_outcome: Some(ShadowPollStatus::Quiescent(shadow)),
        ..Default::default()
    };

    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("finalizer");
    let bounce =
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("bounce");
    assert_eq!(bounce, ReconcileOutcome::RequeueAfterSecs(30));
    assert!(
        cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())]
            .template_annotations
            .contains_key(RESTARTED_GEN_ANNOTATION)
    );

    // Simulate the bounced controller recreating the missing Service in prod.
    cluster.objects.insert(svc_obj);
    cluster.now_secs += 30;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("quiet"),
        ReconcileOutcome::RequeueAfterSecs(30)
    );
    cluster.now_secs += 30;
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("re-assay"),
        ReconcileOutcome::RequeueAfterSecs(300)
    );
    assert_eq!(
        cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("some")
            .status
            .expect("status")
            .phase,
        CupelPhase::Converged
    );
}

#[test]
fn e2e_remediate_orphan_and_stale_status_fence_scrub_unfence_converges() {
    let mut cluster = setup_cluster(AssayMode::Remediate);
    let route_key = ObjectKey::namespaced(
        GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes"),
        "apps",
        "r",
    );
    let orphan_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "infra", "leaked");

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

    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("finalizer");
    // Step 1: Fence target (scale to 0) before mutating prod.
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fence"),
        ReconcileOutcome::RequeueImmediate
    );
    assert_eq!(
        cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())].replicas,
        0
    );
    assert!(cluster.objects.get(&orphan_key).is_some());

    // Step 2: Drain, scrub orphan + stale status, unfence target.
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

    // Step 3: Quiet period + verification re-assay -> Converged.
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
            .expect("status")
            .phase,
        CupelPhase::Converged
    );
}

#[test]
fn e2e_write_war_circuit_breaks_and_clears_on_cupel_deletion() {
    let mut cluster = setup_cluster(AssayMode::Remediate);
    let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "apps", "contested");
    let w = cluster
        .workloads
        .get_mut(&("minkgw-system".into(), "minkgw-controller".into()))
        .expect("workload");
    w.write_war_active = true;
    w.contested_key = Some(svc_key);

    let mut sandboxes = InMemorySandboxBackend::default();
    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("finalizer");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("cb"),
        ReconcileOutcome::AwaitChange
    );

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
        Some("1")
    );
    assert_eq!(
        cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("some")
            .status
            .expect("status")
            .phase,
        CupelPhase::CircuitBroken
    );

    // Deleting the Cupel clears the circuit-breaker annotations and restores replicas.
    cluster.request_delete_cupel("minkgw-system", "cpl");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("delete"),
        ReconcileOutcome::AwaitChange
    );
    let w = &cluster.workloads[&("minkgw-system".into(), "minkgw-controller".into())];
    assert_eq!(w.replicas, 1);
    assert!(!w.annotations.contains_key(CIRCUIT_BROKEN_ANNOTATION));
    assert!(!w.annotations.contains_key(CIRCUIT_BROKEN_BY_ANNOTATION));
    assert!(!w.annotations.contains_key(CIRCUIT_BROKEN_GEN_ANNOTATION));
    assert!(
        cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .is_none()
    );
}

#[test]
fn e2e_cupel_deletion_finalizes_orphan_sandbox_cleanup() {
    let mut cluster = setup_cluster(AssayMode::Audit);
    let mut sandboxes = InMemorySandboxBackend {
        start_settling: true,
        ..Default::default()
    };

    reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("finalizer");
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

    // Request deletion while a shadow sandbox is still active.
    cluster.request_delete_cupel("minkgw-system", "cpl");
    assert_eq!(
        reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("finalize"),
        ReconcileOutcome::AwaitChange
    );
    assert!(
        sandboxes
            .active_sandboxes("minkgw-system", "cpl")
            .expect("active")
            .is_empty(),
        "orphan sandbox must be torn down before removing Cupel finalizer"
    );
    assert!(
        cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .is_none()
    );
}

async fn http_get(addr: std::net::SocketAddr, path: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.expect("write");
    let mut buf = String::new();
    stream.read_to_string(&mut buf).await.expect("read");
    buf
}

#[test]
fn e2e_http_probes_and_metrics_reflect_reconcile_lifecycle() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    rt.block_on(async {
        let metrics = Arc::new(RuntimeMetrics::new());
        metrics.set_live(true);
        let server = spawn_http_server("127.0.0.1:0".parse().unwrap(), Arc::clone(&metrics))
            .await
            .expect("spawn http server");
        let addr = server.local_addr();

        assert!(http_get(addr, "/healthz").await.starts_with("HTTP/1.1 200"));
        assert!(http_get(addr, "/readyz").await.starts_with("HTTP/1.1 503"));

        metrics.set_leader_elected(true);
        metrics.set_ready(true);
        let mut cluster = setup_cluster(AssayMode::Audit);
        let mut sandboxes = InMemorySandboxBackend {
            start_settling: true,
            ..Default::default()
        };
        let outcome =
            reconcile_cupel("minkgw-system", "cpl", &mut cluster, &mut sandboxes).expect("fin");
        metrics.record_reconcile_success(outcome, Duration::from_millis(4));

        assert!(http_get(addr, "/readyz").await.starts_with("HTTP/1.1 200"));
        let body = http_get(addr, "/metrics").await;
        assert!(body.starts_with("HTTP/1.1 200"));
        assert!(body.contains("cupeler_reconciles_total 1"));
        assert!(body.contains("cupeler_ready 1"));
        assert!(body.contains("cupeler_leader_elected 1"));

        server.shutdown().await;
    });
}
