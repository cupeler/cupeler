use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cupeler::cli::run_cli;
use cupeler_controller::leader::LeaderConfig;
use cupeler_controller::port::{
    CIRCUIT_BROKEN_ANNOTATION, CIRCUIT_BROKEN_BY_ANNOTATION, CIRCUIT_BROKEN_GEN_ANNOTATION,
    ClusterPort, InMemoryCluster, RESTARTED_GEN_ANNOTATION, TargetWorkloadState,
};
use cupeler_controller::reconciler::{ReconcileOutcome, reconcile_cupel};
use cupeler_controller::runtime::{
    RuntimeConfig, RuntimePorts, run_controller_with_ports_and_bound_addr,
};
use cupeler_core::discovery::{ControllerTargetInfo, RbacRule};
use cupeler_core::snapshot::{ClusterSnapshot, StoredObject};
use cupeler_sandbox::backend::{InMemorySandboxBackend, SandboxBackend, ShadowPollStatus};
use cupeler_types::{
    AssayMode, Cupel, CupelPhase, CupelSpec, DiffPolicy, GvrSelector, ObjectKey, StatusStripRule,
    TargetRef,
};
use futures::future::{Either, select};
use futures::pin_mut;
use kube::core::ObjectMeta;
use serde_json::{Value as JsonValue, json};
use serde_yaml_ng::Value as YamlValue;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, oneshot};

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

fn rbac_resource_matches(pattern: &str, resource: &str) -> bool {
    if pattern == "*" || pattern == resource {
        return true;
    }
    if let (Some((pat_res, pat_sub)), Some((req_res, req_sub))) =
        (pattern.split_once('/'), resource.split_once('/'))
    {
        let res_match = pat_res == "*" || pat_res == req_res;
        let sub_match = pat_sub == "*" || pat_sub == req_sub;
        return res_match && sub_match;
    }
    false
}

fn rbac_allows_inner(
    rules: &[YamlValue],
    group: &str,
    resource: &str,
    name: Option<&str>,
    verb: &str,
) -> bool {
    rules.iter().any(|r| {
        let groups = yaml_str_seq(r, "apiGroups");
        let resources = yaml_str_seq(r, "resources");
        let resource_names = yaml_str_seq(r, "resourceNames");
        let verbs = yaml_str_seq(r, "verbs");

        let group_ok = groups.iter().any(|g| g == "*" || g == group);
        let res_ok = resources
            .iter()
            .any(|res| rbac_resource_matches(res, resource));
        let verb_ok = verbs.iter().any(|v| v == "*" || v == verb);
        let name_ok = if resource_names.is_empty() {
            true
        } else {
            match name {
                Some(n) => resource_names.iter().any(|rn| rn == n),
                None => false,
            }
        };
        group_ok && res_ok && name_ok && verb_ok
    })
}

fn rbac_allows(rules: &[YamlValue], group: &str, resource: &str, verb: &str) -> bool {
    rbac_allows_inner(rules, group, resource, None, verb)
}

fn rbac_allows_named(
    rules: &[YamlValue],
    group: &str,
    resource: &str,
    name: &str,
    verb: &str,
) -> bool {
    rbac_allows_inner(rules, group, resource, Some(name), verb)
}

fn assert_no_rbac_wildcards(rules: &[YamlValue], label: &str) {
    for (idx, r) in rules.iter().enumerate() {
        for field in ["apiGroups", "resources", "verbs"] {
            for val in yaml_str_seq(r, field) {
                assert!(
                    !val.contains('*'),
                    "{label} rule[{idx}].{field} must not contain wildcard entry {val:?}"
                );
            }
        }
    }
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
    assert_no_rbac_wildcards(cr_rules, "ClusterRole/cupeler-controller");

    // Controller core permissions.
    for verb in ["get", "list", "watch", "patch"] {
        assert!(
            rbac_allows(cr_rules, "cupeler.org", "cupels", verb),
            "missing cupels {verb}"
        );
    }
    assert!(rbac_allows(cr_rules, "cupeler.org", "cupels/status", "get"));
    assert!(rbac_allows(
        cr_rules,
        "cupeler.org",
        "cupels/status",
        "update"
    ));
    assert!(rbac_allows(
        cr_rules,
        "cupeler.org",
        "cupels/finalizers",
        "update"
    ));
    for verb in ["get", "list", "create", "patch", "delete"] {
        assert!(rbac_allows(cr_rules, "", "namespaces", verb));
    }
    for verb in ["get", "list", "create"] {
        assert!(rbac_allows(cr_rules, "", "pods", verb));
    }
    for verb in ["get", "list", "create"] {
        assert!(rbac_allows(cr_rules, "", "services", verb));
    }
    assert!(rbac_allows(cr_rules, "", "secrets", "get"));
    assert!(rbac_allows(cr_rules, "", "secrets", "create"));
    assert!(rbac_allows(cr_rules, "", "serviceaccounts", "impersonate"));
    assert!(rbac_allows(cr_rules, "apps", "deployments", "get"));
    assert!(rbac_allows(cr_rules, "apps", "deployments", "list"));
    assert!(rbac_allows(cr_rules, "apps", "deployments", "patch"));
    for verb in ["get", "list", "create"] {
        assert!(rbac_allows(
            cr_rules,
            "networking.k8s.io",
            "networkpolicies",
            verb
        ));
    }
    assert!(rbac_allows(
        cr_rules,
        "apiextensions.k8s.io",
        "customresourcedefinitions",
        "get"
    ));

    // Explicit read-only snapshot resources (zero `*/*` wildcards).
    for (group, resources) in [
        (
            "",
            vec![
                "configmaps",
                "endpoints",
                "persistentvolumeclaims",
                "persistentvolumes",
                "serviceaccounts",
                "services",
            ],
        ),
        (
            "apps",
            vec!["daemonsets", "deployments", "replicasets", "statefulsets"],
        ),
        ("batch", vec!["cronjobs", "jobs"]),
        ("coordination.k8s.io", vec!["leases"]),
        ("discovery.k8s.io", vec!["endpointslices"]),
        (
            "networking.k8s.io",
            vec!["ingressclasses", "ingresses", "networkpolicies"],
        ),
        ("policy", vec!["poddisruptionbudgets"]),
        ("autoscaling", vec!["horizontalpodautoscalers"]),
        (
            "rbac.authorization.k8s.io",
            vec![
                "clusterroles",
                "roles",
                "clusterrolebindings",
                "rolebindings",
            ],
        ),
        (
            "gateway.networking.k8s.io",
            vec![
                "gatewayclasses",
                "gateways",
                "httproutes",
                "tcproutes",
                "tlsroutes",
                "udproutes",
                "grpcroutes",
                "referencegrants",
            ],
        ),
    ] {
        for res in resources {
            for verb in ["get", "list"] {
                assert!(
                    rbac_allows(cr_rules, group, res, verb),
                    "missing snapshot read permission {group}/{res} {verb}"
                );
            }
        }
    }

    // Effective negative RBAC invariants (evaluated with wildcard & subresource matching).
    for (group, res, verb) in [
        ("", "pods/log", "get"),
        ("", "services/proxy", "get"),
        ("", "pods/exec", "create"),
        ("", "pods/exec", "get"),
        ("", "pods/attach", "create"),
        ("", "pods/attach", "get"),
        ("", "pods/portforward", "create"),
        ("", "pods/portforward", "get"),
        ("", "nodes/proxy", "get"),
        ("", "users", "impersonate"),
        ("", "groups", "impersonate"),
    ] {
        assert!(
            !rbac_allows(cr_rules, group, res, verb),
            "ClusterRole must NOT grant {verb} on {group}/{res}"
        );
    }

    // Opt-in custom CRD example must also avoid wildcards and mutating verbs.
    let custom_crd_docs = load_yaml_docs("deploy/rbac-custom-crds-example.yaml");
    let custom_cr = find_doc(
        &custom_crd_docs,
        "ClusterRole",
        "cupeler-controller-custom-crds",
    );
    let custom_rules = custom_cr["rules"]
        .as_sequence()
        .expect("custom CRD ClusterRole rules");
    assert_no_rbac_wildcards(custom_rules, "ClusterRole/cupeler-controller-custom-crds");
    for rule in custom_rules {
        for verb in yaml_str_seq(rule, "verbs") {
            assert!(
                verb == "get" || verb == "list",
                "custom CRD example must be read-only (got verb {verb:?})"
            );
        }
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
    assert_no_rbac_wildcards(role_rules, "Role/cupeler-leader-election");
    assert!(rbac_allows(
        role_rules,
        "coordination.k8s.io",
        "leases",
        "create"
    ));
    assert!(rbac_allows_named(
        role_rules,
        "coordination.k8s.io",
        "leases",
        "cupeler-controller-leader",
        "get"
    ));
    assert!(rbac_allows_named(
        role_rules,
        "coordination.k8s.io",
        "leases",
        "cupeler-controller-leader",
        "update"
    ));
    assert!(!rbac_allows_named(
        role_rules,
        "coordination.k8s.io",
        "leases",
        "other-lease",
        "get"
    ));
    assert!(!rbac_allows_named(
        role_rules,
        "coordination.k8s.io",
        "leases",
        "other-lease",
        "update"
    ));
    for forbidden in ["patch", "delete", "list", "watch"] {
        assert!(
            !rbac_allows_named(
                role_rules,
                "coordination.k8s.io",
                "leases",
                "cupeler-controller-leader",
                forbidden
            ),
            "leader-election Role must not grant {forbidden}"
        );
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
    let anti_affinity = &pod_spec["affinity"]["podAntiAffinity"]["preferredDuringSchedulingIgnoredDuringExecution"]
        [0];
    assert_eq!(anti_affinity["weight"].as_i64(), Some(100));
    assert_eq!(
        yaml_str(&anti_affinity["podAffinityTerm"], "topologyKey"),
        Some("kubernetes.io/hostname")
    );
    assert_eq!(
        yaml_str(
            &anti_affinity["podAffinityTerm"]["labelSelector"]["matchLabels"],
            "app.kubernetes.io/name"
        ),
        Some("cupeler")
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
        yaml_str(&svc["spec"], "clusterIP"),
        Some("None"),
        "cupeler-metrics must be headless so Prometheus scrapes each replica IP independently"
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

#[test]
fn rbac_matcher_evaluates_wildcards_and_subresources() {
    let wildcard_all: Vec<YamlValue> = serde_yaml_ng::from_str(
        r#"
- apiGroups: ["*"]
  resources: ["*"]
  verbs: ["get", "list"]
"#,
    )
    .expect("yaml");
    assert!(rbac_allows(&wildcard_all, "", "pods/log", "get"));
    assert!(rbac_allows(&wildcard_all, "", "services/proxy", "get"));
    assert!(rbac_allows(&wildcard_all, "", "nodes/proxy", "get"));
    assert!(rbac_allows(&wildcard_all, "", "pods/exec", "get"));
    assert!(!rbac_allows(&wildcard_all, "", "pods/exec", "create"));

    let sub_wildcard: Vec<YamlValue> = serde_yaml_ng::from_str(
        r#"
- apiGroups: [""]
  resources: ["*/log", "pods/*"]
  verbs: ["*"]
"#,
    )
    .expect("yaml");
    assert!(rbac_allows(&sub_wildcard, "", "pods/log", "get"));
    assert!(rbac_allows(&sub_wildcard, "", "pods/exec", "create"));
    assert!(rbac_allows(&sub_wildcard, "", "pods/attach", "create"));
    assert!(rbac_allows(&sub_wildcard, "", "pods/portforward", "create"));
    assert!(!rbac_allows(&sub_wildcard, "", "services/proxy", "get"));
}

fn binds_controller_sa(binding: &YamlValue) -> bool {
    binding["subjects"].as_sequence().is_some_and(|subjects| {
        subjects.iter().any(|s| {
            yaml_str(s, "kind") == Some("ServiceAccount")
                && yaml_str(s, "name") == Some("cupeler-controller")
                && yaml_str(s, "namespace") == Some("cupeler-system")
        })
    })
}

fn effective_rbac_allows(
    docs: &[YamlValue],
    namespace: Option<&str>,
    group: &str,
    resource: &str,
    verb: &str,
) -> bool {
    for doc in docs {
        match yaml_str(doc, "kind") {
            Some("ClusterRoleBinding") if binds_controller_sa(doc) => {
                if yaml_str(&doc["roleRef"], "kind") != Some("ClusterRole") {
                    continue;
                }
                let Some(role_name) = yaml_str(&doc["roleRef"], "name") else {
                    continue;
                };
                if let Some(cr) = docs.iter().find(|d| {
                    yaml_str(d, "kind") == Some("ClusterRole")
                        && yaml_str(&d["metadata"], "name") == Some(role_name)
                }) && let Some(rules) = cr["rules"].as_sequence()
                    && rbac_allows(rules, group, resource, verb)
                {
                    return true;
                }
            }
            Some("RoleBinding") if binds_controller_sa(doc) => {
                let Some(req_ns) = namespace else {
                    continue;
                };
                if yaml_str(&doc["metadata"], "namespace") != Some(req_ns) {
                    continue;
                }
                if yaml_str(&doc["roleRef"], "kind") != Some("Role") {
                    continue;
                }
                let Some(role_name) = yaml_str(&doc["roleRef"], "name") else {
                    continue;
                };
                if let Some(role) = docs.iter().find(|d| {
                    yaml_str(d, "kind") == Some("Role")
                        && yaml_str(&d["metadata"], "namespace") == Some(req_ns)
                        && yaml_str(&d["metadata"], "name") == Some(role_name)
                }) && let Some(rules) = role["rules"].as_sequence()
                    && rbac_allows(rules, group, resource, verb)
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

#[test]
fn namespaced_secret_and_custom_crd_opt_in_rbac_matches_footprint() {
    // Mirrors the `namespaced_rbac_scopes_inputs_and_flags_unversioned_custom_resources`
    // footprint in cupeler-core: `apps-system` v1/secrets + `custom.example.io/widgets`.
    let default_docs = load_yaml_docs("deploy/rbac.yaml");
    let secret_docs = load_yaml_docs("deploy/rbac-secret-snapshots-example.yaml");
    let custom_crd_docs = load_yaml_docs("deploy/rbac-custom-crds-example.yaml");

    // 1. Default RBAC alone: zero wildcards, denies cluster-wide and namespaced secrets `list`.
    let default_cr = find_doc(&default_docs, "ClusterRole", "cupeler-controller");
    assert_no_rbac_wildcards(
        default_cr["rules"].as_sequence().expect("default rules"),
        "ClusterRole/cupeler-controller",
    );
    for ns in [
        None,
        Some("apps-system"),
        Some("kube-system"),
        Some("default"),
    ] {
        assert!(
            !effective_rbac_allows(&default_docs, ns, "", "secrets", "list"),
            "default deploy/rbac.yaml must deny secrets list in scope {ns:?}"
        );
    }
    assert!(!effective_rbac_allows(
        &default_docs,
        None,
        "custom.example.io",
        "widgets",
        "list"
    ));

    // 2. Opt-in Secret snapshots Role/RoleBinding: zero wildcards, bound to controller SA,
    // read-only get/list ONLY inside `apps-system`.
    let secret_role = find_doc(&secret_docs, "Role", "cupeler-controller-secret-snapshots");
    assert_eq!(
        yaml_str(&secret_role["metadata"], "namespace"),
        Some("apps-system")
    );
    let secret_rules = secret_role["rules"]
        .as_sequence()
        .expect("secret role rules");
    assert_no_rbac_wildcards(secret_rules, "Role/cupeler-controller-secret-snapshots");
    for rule in secret_rules {
        for verb in yaml_str_seq(rule, "verbs") {
            assert!(
                verb == "get" || verb == "list",
                "secret snapshots Role must be read-only (got verb {verb:?})"
            );
        }
    }
    let secret_rb = find_doc(
        &secret_docs,
        "RoleBinding",
        "cupeler-controller-secret-snapshots",
    );
    assert_eq!(
        yaml_str(&secret_rb["metadata"], "namespace"),
        Some("apps-system")
    );
    assert_eq!(yaml_str(&secret_rb["roleRef"], "kind"), Some("Role"));
    assert_eq!(
        yaml_str(&secret_rb["roleRef"], "name"),
        Some("cupeler-controller-secret-snapshots")
    );
    assert!(
        binds_controller_sa(secret_rb),
        "secret snapshots RoleBinding must bind ServiceAccount/cupeler-controller in cupeler-system"
    );

    assert!(effective_rbac_allows(
        &secret_docs,
        Some("apps-system"),
        "",
        "secrets",
        "get"
    ));
    assert!(effective_rbac_allows(
        &secret_docs,
        Some("apps-system"),
        "",
        "secrets",
        "list"
    ));
    for forbidden_ns in [None, Some("kube-system"), Some("default")] {
        for verb in ["get", "list"] {
            assert!(
                !effective_rbac_allows(&secret_docs, forbidden_ns, "", "secrets", verb),
                "secret snapshots manifest must deny secrets {verb} outside apps-system (got {forbidden_ns:?})"
            );
        }
    }

    // 3. Opt-in custom CRD template: zero wildcards, bound to controller SA, read-only.
    let custom_cr = find_doc(
        &custom_crd_docs,
        "ClusterRole",
        "cupeler-controller-custom-crds",
    );
    assert_no_rbac_wildcards(
        custom_cr["rules"].as_sequence().expect("custom CRD rules"),
        "ClusterRole/cupeler-controller-custom-crds",
    );
    let custom_crb = find_doc(
        &custom_crd_docs,
        "ClusterRoleBinding",
        "cupeler-controller-custom-crds",
    );
    assert!(
        binds_controller_sa(custom_crb),
        "custom CRD ClusterRoleBinding must bind ServiceAccount/cupeler-controller in cupeler-system"
    );
    assert!(effective_rbac_allows(
        &custom_crd_docs,
        None,
        "example.org",
        "widgets",
        "get"
    ));
    assert!(effective_rbac_allows(
        &custom_crd_docs,
        None,
        "example.org",
        "widgets",
        "list"
    ));
    assert!(!effective_rbac_allows(
        &custom_crd_docs,
        None,
        "custom.example.io",
        "widgets",
        "list"
    ));

    // 4. Combined manifests (with custom CRD template customized from `example.org` to
    // `custom.example.io`) satisfy the full footprint without leaking secrets `list` outside
    // `apps-system` or granting mutating verbs on inputs.
    let customized_custom_crd_docs: Vec<YamlValue> = custom_crd_docs
        .into_iter()
        .map(|mut doc| {
            if let Some(rules) = doc.get_mut("rules").and_then(YamlValue::as_sequence_mut) {
                for rule in rules {
                    if let Some(groups) = rule
                        .get_mut("apiGroups")
                        .and_then(YamlValue::as_sequence_mut)
                    {
                        for g in groups {
                            if g.as_str() == Some("example.org") {
                                *g = YamlValue::String("custom.example.io".into());
                            }
                        }
                    }
                }
            }
            doc
        })
        .collect();

    let mut combined = default_docs;
    combined.extend(secret_docs);
    combined.extend(customized_custom_crd_docs);

    assert!(effective_rbac_allows(
        &combined,
        Some("apps-system"),
        "",
        "secrets",
        "get"
    ));
    assert!(effective_rbac_allows(
        &combined,
        Some("apps-system"),
        "",
        "secrets",
        "list"
    ));
    for forbidden_ns in [None, Some("kube-system"), Some("default")] {
        assert!(
            !effective_rbac_allows(&combined, forbidden_ns, "", "secrets", "list"),
            "combined RBAC must deny secrets list outside apps-system (got {forbidden_ns:?})"
        );
    }
    for verb in ["get", "list"] {
        assert!(effective_rbac_allows(
            &combined,
            None,
            "custom.example.io",
            "widgets",
            verb
        ));
    }
    for mutating in ["create", "patch", "update", "delete", "watch"] {
        assert!(
            !effective_rbac_allows(&combined, None, "custom.example.io", "widgets", mutating),
            "combined RBAC must not grant {mutating} on custom.example.io/widgets"
        );
        assert!(
            !effective_rbac_allows(&combined, Some("apps-system"), "", "secrets", mutating)
                || mutating == "create",
            "combined RBAC must not grant {mutating} on secrets in apps-system"
        );
    }
}

async fn try_http_get(addr: SocketAddr, path: &str) -> Option<String> {
    let mut stream = TcpStream::connect(addr).await.ok()?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.ok()?;
    let mut buf = String::new();
    stream.read_to_string(&mut buf).await.ok()?;
    Some(buf)
}

fn parse_http_status(resp: &str) -> Option<u16> {
    resp.lines()
        .next()?
        .split_whitespace()
        .nth(1)?
        .parse::<u16>()
        .ok()
}

fn parse_prom_metric(resp: &str, metric_name: &str) -> Option<u64> {
    let body = resp.split("\r\n\r\n").nth(1).unwrap_or(resp);
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(metric_name)
            && let Some(val) = rest.strip_prefix(' ')
        {
            return val.trim().parse::<u64>().ok();
        }
    }
    None
}

async fn wait_for_condition<F, Fut>(timeout: Duration, desc: &str, mut cond: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if cond().await {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {desc}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

struct MockK8sState {
    lease: Option<JsonValue>,
    next_rv: u64,
    cupels: Vec<JsonValue>,
    watch_tx: broadcast::Sender<String>,
}

impl MockK8sState {
    fn new() -> Self {
        let (watch_tx, _) = broadcast::channel(32);
        Self {
            lease: None,
            next_rv: 1,
            cupels: Vec::new(),
            watch_tx,
        }
    }
}

async fn write_http_json(stream: &mut TcpStream, status: u16, reason: &str, body: &JsonValue) {
    let payload = body.to_string();
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        payload.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(payload.as_bytes()).await;
    let _ = stream.flush().await;
}

async fn read_http_request(stream: &mut TcpStream) -> Option<(String, String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(4096);
    let header_end = loop {
        let mut chunk = [0u8; 2048];
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
    };
    let head_str = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = head_str.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();

    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_length = v.trim().parse::<usize>().unwrap_or(0);
        }
    }
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length {
        let mut chunk = [0u8; 2048];
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);
    Some((method, target, body))
}

fn spawn_mock_k8s_server(
    state: Arc<Mutex<MockK8sState>>,
) -> (SocketAddr, oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind mock k8s");
    std_listener.set_nonblocking(true).expect("nonblocking");
    let addr = std_listener.local_addr().expect("mock addr");
    let listener = TcpListener::from_std(std_listener).expect("tokio listener");
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    let handle = tokio::spawn(async move {
        loop {
            let accept_fut = listener.accept();
            pin_mut!(accept_fut);
            let accepted = match select(&mut shutdown_rx, accept_fut).await {
                Either::Left(_) => break,
                Either::Right((res, _)) => res,
            };
            let Ok((mut stream, _)) = accepted else { break };
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                while let Some((method, target, body)) = read_http_request(&mut stream).await {
                    let (path, query) = target.split_once('?').unwrap_or((target.as_str(), ""));
                    if path.contains("/leases") {
                        let (status, reason, resp) = {
                            let mut st = state.lock().expect("lock");
                            match method.as_str() {
                                "GET" => match st.lease.clone() {
                                    Some(l) => (200, "OK", l),
                                    None => (
                                        404,
                                        "Not Found",
                                        json!({
                                            "kind": "Status",
                                            "apiVersion": "v1",
                                            "status": "Failure",
                                            "reason": "NotFound",
                                            "message": "lease not found",
                                            "code": 404
                                        }),
                                    ),
                                },
                                "POST" => {
                                    if st.lease.is_some() {
                                        (
                                            409,
                                            "Conflict",
                                            json!({
                                                "kind": "Status",
                                                "apiVersion": "v1",
                                                "status": "Failure",
                                                "reason": "AlreadyExists",
                                                "message": "lease already exists",
                                                "code": 409
                                            }),
                                        )
                                    } else {
                                        let mut doc: JsonValue =
                                            serde_json::from_slice(&body).expect("lease json");
                                        let rv = st.next_rv.to_string();
                                        st.next_rv += 1;
                                        doc["metadata"]["resourceVersion"] = json!(rv);
                                        st.lease = Some(doc.clone());
                                        (201, "Created", doc)
                                    }
                                }
                                "PUT" => match st.lease.clone() {
                                    None => (
                                        404,
                                        "Not Found",
                                        json!({
                                            "kind": "Status",
                                            "apiVersion": "v1",
                                            "status": "Failure",
                                            "reason": "NotFound",
                                            "message": "lease not found",
                                            "code": 404
                                        }),
                                    ),
                                    Some(existing) => {
                                        let mut doc: JsonValue =
                                            serde_json::from_slice(&body).expect("lease json");
                                        let cur_rv =
                                            existing["metadata"]["resourceVersion"].as_str();
                                        let req_rv = doc["metadata"]["resourceVersion"].as_str();
                                        if cur_rv != req_rv {
                                            (
                                                409,
                                                "Conflict",
                                                json!({
                                                    "kind": "Status",
                                                    "apiVersion": "v1",
                                                    "status": "Failure",
                                                    "reason": "Conflict",
                                                    "message": "resourceVersion mismatch",
                                                    "code": 409
                                                }),
                                            )
                                        } else {
                                            let rv = st.next_rv.to_string();
                                            st.next_rv += 1;
                                            doc["metadata"]["resourceVersion"] = json!(rv);
                                            st.lease = Some(doc.clone());
                                            (200, "OK", doc)
                                        }
                                    }
                                },
                                _ => (
                                    405,
                                    "Method Not Allowed",
                                    json!({
                                        "kind": "Status",
                                        "apiVersion": "v1",
                                        "status": "Failure",
                                        "code": 405
                                    }),
                                ),
                            }
                        };
                        write_http_json(&mut stream, status, reason, &resp).await;
                        continue;
                    }

                    if path.contains("/cupels") && query.contains("watch=true") {
                        let mut rx = state.lock().expect("lock").watch_tx.subscribe();
                        let head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n";
                        if stream.write_all(head.as_bytes()).await.is_err() {
                            break;
                        }
                        let _ = stream.flush().await;
                        while let Ok(evt_line) = rx.recv().await {
                            let chunk = format!("{:x}\r\n{evt_line}\r\n", evt_line.len());
                            if stream.write_all(chunk.as_bytes()).await.is_err() {
                                return;
                            }
                            if stream.flush().await.is_err() {
                                return;
                            }
                        }
                        let _ = stream.write_all(b"0\r\n\r\n").await;
                        break;
                    }

                    if path.contains("/cupels") {
                        let (rv, items) = {
                            let st = state.lock().expect("lock");
                            (st.next_rv.to_string(), st.cupels.clone())
                        };
                        let list = json!({
                            "apiVersion": "cupeler.org/v1alpha1",
                            "kind": "CupelList",
                            "metadata": { "resourceVersion": rv },
                            "items": items
                        });
                        write_http_json(&mut stream, 200, "OK", &list).await;
                        continue;
                    }

                    write_http_json(
                        &mut stream,
                        404,
                        "Not Found",
                        &json!({
                            "kind": "Status",
                            "apiVersion": "v1",
                            "status": "Failure",
                            "reason": "NotFound",
                            "code": 404
                        }),
                    )
                    .await;
                }
            });
        }
    });

    (addr, shutdown_tx, handle)
}

fn mock_kube_client(api_addr: SocketAddr) -> kube::Client {
    let cfg = kube::Config::new(format!("http://{api_addr}").parse().expect("api uri"));
    kube::Client::try_from(cfg).expect("kube client")
}

#[test]
fn runtime_drives_watch_reconcile_http_metrics_and_leadership_loss() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");

    rt.block_on(async {
        let state = Arc::new(Mutex::new(MockK8sState::new()));
        let (api_addr, api_stop, api_task) = spawn_mock_k8s_server(Arc::clone(&state));
        let metrics_bind_addr: SocketAddr = "127.0.0.1:0".parse().expect("ephemeral bind addr");

        let cluster = setup_cluster(AssayMode::Audit);
        let mut cupel = cluster
            .get_cupel("minkgw-system", "cpl")
            .expect("get")
            .expect("cupel");
        cupel.metadata.resource_version = Some("2".into());
        cupel.metadata.generation = Some(1);
        let cupel_json = serde_json::to_value(&cupel).expect("cupel json");
        let sandboxes = InMemorySandboxBackend {
            start_settling: true,
            ..Default::default()
        };

        let cfg = RuntimeConfig {
            namespace: Some("minkgw-system".into()),
            leader_elect: true,
            leader: LeaderConfig {
                lease_name: "cupeler-controller-leader".into(),
                lease_namespace: "cupeler-system".into(),
                identity: "pod-alpha".into(),
                lease_duration_secs: 5,
                renew_deadline_secs: 3,
                retry_period_secs: 1,
            },
            metrics_bind_addr,
            concurrency: 1,
            error_requeue_secs: 1,
            ..RuntimeConfig::default()
        };

        let (addr_tx, addr_rx) = oneshot::channel();
        let (shut_tx, shut_rx) = oneshot::channel::<()>();
        let controller_task = tokio::spawn(run_controller_with_ports_and_bound_addr(
            cfg,
            mock_kube_client(api_addr),
            RuntimePorts { cluster, sandboxes },
            async move {
                let _ = shut_rx.await;
            },
            addr_tx,
        ));
        let metrics_addr = addr_rx.await.expect("bound metrics addr");
        assert_ne!(metrics_addr.port(), 0);

        // Wait until runtime acquires leadership and completes initial watch sync (empty list).
        wait_for_condition(Duration::from_secs(10), "leader ready", || async {
            let Some(ready_resp) = try_http_get(metrics_addr, "/readyz").await else {
                return false;
            };
            let Some(metrics_resp) = try_http_get(metrics_addr, "/metrics").await else {
                return false;
            };
            parse_http_status(&ready_resp) == Some(200)
                && parse_prom_metric(&metrics_resp, "cupeler_leader_elected") == Some(1)
        })
        .await;

        // Wait until the controller's live watch stream is subscribed before emitting ADDED.
        wait_for_condition(
            Duration::from_secs(10),
            "mock watch subscriber connected",
            || {
                let state = Arc::clone(&state);
                async move { state.lock().expect("lock").watch_tx.receiver_count() > 0 }
            },
        )
        .await;

        // Feed an actual Cupel ADDED event over the live watch stream (no manual metric setters).
        {
            let mut st = state.lock().expect("lock");
            st.cupels.push(cupel_json.clone());
            let evt = json!({
                "type": "ADDED",
                "object": cupel_json
            })
            .to_string()
                + "\n";
            let delivered = st
                .watch_tx
                .send(evt)
                .expect("watch subscriber must receive ADDED event");
            assert!(delivered >= 1);
        }

        wait_for_condition(
            Duration::from_secs(10),
            "watch-driven reconcile metric >= 1",
            || async {
                let Some(metrics_resp) = try_http_get(metrics_addr, "/metrics").await else {
                    return false;
                };
                parse_prom_metric(&metrics_resp, "cupeler_reconciles_total").is_some_and(|n| n >= 1)
                    && parse_prom_metric(&metrics_resp, "cupeler_leader_elected") == Some(1)
            },
        )
        .await;
        let metrics_resp = try_http_get(metrics_addr, "/metrics")
            .await
            .expect("metrics after reconcile");
        assert_eq!(
            parse_prom_metric(&metrics_resp, "cupeler_reconcile_errors_total"),
            Some(0)
        );

        // Simulate peer taking over the Lease (bumps resourceVersion + replaces holderIdentity).
        {
            let mut st = state.lock().expect("lock");
            let mut lease = st.lease.clone().expect("active lease");
            let rv = st.next_rv.to_string();
            st.next_rv += 1;
            lease["metadata"]["resourceVersion"] = json!(rv);
            lease["spec"]["holderIdentity"] = json!("peer-pod");
            lease["spec"]["leaseDurationSeconds"] = json!(60);
            st.lease = Some(lease);
        }

        wait_for_condition(
            Duration::from_secs(10),
            "leadership loss reflected in /metrics",
            || async {
                let Some(metrics_resp) = try_http_get(metrics_addr, "/metrics").await else {
                    return false;
                };
                parse_prom_metric(&metrics_resp, "cupeler_leader_elected") == Some(0)
            },
        )
        .await;

        let _ = shut_tx.send(());
        controller_task.await.expect("join").expect("clean exit");
        let _ = api_stop.send(());
        let _ = api_task.await;
    });
}

#[test]
fn ha_two_replica_readiness_and_rolling_restart_failover() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");

    rt.block_on(async {
        let state = Arc::new(Mutex::new(MockK8sState::new()));
        let (api_addr, api_stop, api_task) = spawn_mock_k8s_server(Arc::clone(&state));
        let metrics_bind_addr: SocketAddr = "127.0.0.1:0".parse().expect("ephemeral bind addr");

        let make_cfg = |identity: &str| RuntimeConfig {
            namespace: Some("minkgw-system".into()),
            leader_elect: true,
            leader: LeaderConfig {
                lease_name: "cupeler-controller-leader".into(),
                lease_namespace: "cupeler-system".into(),
                identity: identity.into(),
                lease_duration_secs: 5,
                renew_deadline_secs: 3,
                retry_period_secs: 1,
            },
            metrics_bind_addr,
            concurrency: 1,
            error_requeue_secs: 1,
            ..RuntimeConfig::default()
        };

        let (addr_a_tx, addr_a_rx) = oneshot::channel();
        let (shut_a_tx, shut_a_rx) = oneshot::channel::<()>();
        let task_a = tokio::spawn(run_controller_with_ports_and_bound_addr(
            make_cfg("pod-a"),
            mock_kube_client(api_addr),
            RuntimePorts {
                cluster: setup_cluster(AssayMode::Audit),
                sandboxes: InMemorySandboxBackend::default(),
            },
            async move {
                let _ = shut_a_rx.await;
            },
            addr_a_tx,
        ));

        let (addr_b_tx, addr_b_rx) = oneshot::channel();
        let (shut_b_tx, shut_b_rx) = oneshot::channel::<()>();
        let task_b = tokio::spawn(run_controller_with_ports_and_bound_addr(
            make_cfg("pod-b"),
            mock_kube_client(api_addr),
            RuntimePorts {
                cluster: setup_cluster(AssayMode::Audit),
                sandboxes: InMemorySandboxBackend::default(),
            },
            async move {
                let _ = shut_b_rx.await;
            },
            addr_b_tx,
        ));

        let addr_a = addr_a_rx.await.expect("bound addr a");
        let addr_b = addr_b_rx.await.expect("bound addr b");
        assert_ne!(addr_a.port(), 0);
        assert_ne!(addr_b.port(), 0);

        // Wait until BOTH replicas report 200 on /readyz simultaneously, with exact leader count == 1.
        wait_for_condition(
            Duration::from_secs(10),
            "2/2 replicas ready with exactly one leader",
            || async {
                let (Some(ra), Some(rb), Some(ma), Some(mb)) = (
                    try_http_get(addr_a, "/readyz").await,
                    try_http_get(addr_b, "/readyz").await,
                    try_http_get(addr_a, "/metrics").await,
                    try_http_get(addr_b, "/metrics").await,
                ) else {
                    return false;
                };
                let ready_ok =
                    parse_http_status(&ra) == Some(200) && parse_http_status(&rb) == Some(200);
                let la = parse_prom_metric(&ma, "cupeler_leader_elected");
                let lb = parse_prom_metric(&mb, "cupeler_leader_elected");
                ready_ok && matches!((la, lb), (Some(1), Some(0)) | (Some(0), Some(1)))
            },
        )
        .await;

        let ma = try_http_get(addr_a, "/metrics").await.expect("metrics a");
        let mb = try_http_get(addr_b, "/metrics").await.expect("metrics b");
        assert_eq!(
            parse_prom_metric(&ma, "cupeler_reconcile_errors_total"),
            Some(0)
        );
        assert_eq!(
            parse_prom_metric(&mb, "cupeler_reconcile_errors_total"),
            Some(0)
        );
        let a_is_leader = parse_prom_metric(&ma, "cupeler_leader_elected") == Some(1);

        // Gracefully shut down whichever replica currently holds leadership (rolling restart).
        let (survivor_addr, survivor_stop, survivor_task) = if a_is_leader {
            let _ = shut_a_tx.send(());
            task_a.await.expect("join a").expect("a clean exit");
            (addr_b, shut_b_tx, task_b)
        } else {
            let _ = shut_b_tx.send(());
            task_b.await.expect("join b").expect("b clean exit");
            (addr_a, shut_a_tx, task_a)
        };

        // Standby must acquire leadership while staying /readyz == 200.
        wait_for_condition(
            Duration::from_secs(10),
            "standby failover to leader while staying ready",
            || async {
                let (Some(ready), Some(metrics)) = (
                    try_http_get(survivor_addr, "/readyz").await,
                    try_http_get(survivor_addr, "/metrics").await,
                ) else {
                    return false;
                };
                parse_http_status(&ready) == Some(200)
                    && parse_prom_metric(&metrics, "cupeler_leader_elected") == Some(1)
            },
        )
        .await;
        let survivor_metrics = try_http_get(survivor_addr, "/metrics")
            .await
            .expect("survivor metrics after failover");
        assert_eq!(
            parse_prom_metric(&survivor_metrics, "cupeler_reconcile_errors_total"),
            Some(0)
        );

        let _ = survivor_stop.send(());
        survivor_task
            .await
            .expect("join survivor")
            .expect("survivor clean exit");
        let _ = api_stop.send(());
        let _ = api_task.await;
    });
}

struct DockerignoreRule {
    negated: bool,
    pattern: String,
}

fn parse_dockerignore(content: &str) -> Vec<DockerignoreRule> {
    content
        .lines()
        .filter_map(|raw| {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                return None;
            }
            let (negated, rest) = match trimmed.strip_prefix('!') {
                Some(r) => (true, r.trim()),
                None => (false, trimmed),
            };
            let cleaned = rest
                .trim_start_matches("./")
                .trim_start_matches('/')
                .trim_end_matches('/');
            if cleaned.is_empty() {
                return None;
            }
            Some(DockerignoreRule {
                negated,
                pattern: cleaned.to_owned(),
            })
        })
        .collect()
}

fn dockerignore_glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();

    fn inner(p: &[char], t: &[char], pi: usize, ti: usize) -> bool {
        if pi == p.len() {
            return ti == t.len();
        }
        if p[pi] == '*' && pi + 1 < p.len() && p[pi + 1] == '*' {
            let mut next_pi = pi + 2;
            if next_pi < p.len() && p[next_pi] == '/' {
                next_pi += 1;
                if inner(p, t, next_pi, ti) {
                    return true;
                }
                for j in ti..t.len() {
                    if t[j] == '/' && inner(p, t, next_pi, j + 1) {
                        return true;
                    }
                }
                return false;
            }
            for j in ti..=t.len() {
                if inner(p, t, next_pi, j) {
                    return true;
                }
            }
            return false;
        }
        match p[pi] {
            '*' => {
                if inner(p, t, pi + 1, ti) {
                    return true;
                }
                let mut j = ti;
                while j < t.len() && t[j] != '/' {
                    j += 1;
                    if inner(p, t, pi + 1, j) {
                        return true;
                    }
                }
                false
            }
            '?' => ti < t.len() && t[ti] != '/' && inner(p, t, pi + 1, ti + 1),
            c => ti < t.len() && t[ti] == c && inner(p, t, pi + 1, ti + 1),
        }
    }

    inner(&p, &t, 0, 0)
}

fn dockerignore_excludes(rules: &[DockerignoreRule], rel_path: &str) -> bool {
    let norm = rel_path.trim_start_matches("./").trim_start_matches('/');
    let mut prefixes: Vec<&str> = Vec::new();
    for (idx, ch) in norm.char_indices() {
        if ch == '/' {
            prefixes.push(&norm[..idx]);
        }
    }
    prefixes.push(norm);

    let mut excluded = false;
    for rule in rules {
        if prefixes
            .iter()
            .any(|candidate| dockerignore_glob_match(&rule.pattern, candidate))
        {
            excluded = !rule.negated;
        }
    }
    excluded
}

fn join_dockerfile_lines(content: &str) -> Vec<String> {
    let mut logical = Vec::new();
    let mut current = String::new();
    for raw in content.lines() {
        let trimmed_start = raw.trim_start();
        if trimmed_start.starts_with('#') || (current.is_empty() && trimmed_start.is_empty()) {
            continue;
        }
        let trimmed_end = raw.trim_end();
        if let Some(without_slash) = trimmed_end.strip_suffix('\\') {
            current.push_str(without_slash.trim_end());
            current.push(' ');
        } else {
            current.push_str(trimmed_end);
            let done = std::mem::take(&mut current).trim().to_owned();
            if !done.is_empty() {
                logical.push(done);
            }
        }
    }
    if !current.trim().is_empty() {
        logical.push(current.trim().to_owned());
    }
    logical
}

fn parse_builder_copy_instructions(dockerfile: &str) -> Vec<(Vec<String>, String)> {
    let mut stages = 0usize;
    let mut copies = Vec::new();
    for line in join_dockerfile_lines(dockerfile) {
        let mut parts = line.split_whitespace();
        let Some(cmd) = parts.next() else {
            continue;
        };
        if cmd.eq_ignore_ascii_case("FROM") {
            stages += 1;
            if stages >= 2 {
                break;
            }
            continue;
        }
        if stages == 1 && cmd.eq_ignore_ascii_case("COPY") {
            let mut is_cross_stage = false;
            let mut args = Vec::new();
            for tok in parts {
                if let Some(flag) = tok.strip_prefix("--") {
                    if flag.starts_with("from=") {
                        is_cross_stage = true;
                    }
                    continue;
                }
                args.push(tok.to_owned());
            }
            if is_cross_stage {
                continue;
            }
            assert!(
                args.len() >= 2,
                "Dockerfile COPY instruction must have source and destination: {line:?}"
            );
            let dest = args.pop().expect("dest");
            copies.push((args, dest));
        }
    }
    copies
}

fn copy_filtered_dir(
    repo_root: &std::path::Path,
    src_dir: &std::path::Path,
    dst_dir: &std::path::Path,
    rules: &[DockerignoreRule],
) {
    for entry in fs::read_dir(src_dir).unwrap_or_else(|e| panic!("read {}: {e}", src_dir.display()))
    {
        let entry = entry.expect("dir entry");
        let src_path = entry.path();
        let rel = src_path
            .strip_prefix(repo_root)
            .expect("relative to repo root")
            .to_string_lossy()
            .replace('\\', "/");
        if dockerignore_excludes(rules, &rel) && !rules.iter().any(|r| r.negated) {
            continue;
        }
        let dst_path = dst_dir.join(entry.file_name());
        let file_type = entry.file_type().expect("file type");
        if file_type.is_dir() {
            copy_filtered_dir(repo_root, &src_path, &dst_path, rules);
        } else if file_type.is_file() && !dockerignore_excludes(rules, &rel) {
            if let Some(parent) = dst_path.parent() {
                fs::create_dir_all(parent).expect("create parent");
            }
            fs::copy(&src_path, &dst_path).unwrap_or_else(|e| {
                panic!("copy {} -> {}: {e}", src_path.display(), dst_path.display())
            });
        }
    }
}

fn collect_rs_files(dir: &std::path::Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap_or_else(|e| panic!("read {}: {e}", dir.display())) {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        let file_type = entry.file_type().expect("file type");
        if file_type.is_dir() {
            collect_rs_files(&path, out);
        } else if file_type.is_file() && path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn read_rust_string_literal(bytes: &[u8], start: usize) -> Option<(String, usize)> {
    if bytes.get(start) == Some(&b'"') {
        let mut i = start + 1;
        let mut out = String::new();
        while i < bytes.len() {
            match bytes[i] {
                b'\\' if i + 1 < bytes.len() => {
                    let next = bytes[i + 1];
                    match next {
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'\\' => out.push('\\'),
                        b'"' => out.push('"'),
                        b'\'' => out.push('\''),
                        b'0' => out.push('\0'),
                        other => out.push(other as char),
                    }
                    i += 2;
                }
                b'"' => return Some((out, i + 1)),
                _ => {
                    let ch = std::str::from_utf8(&bytes[i..]).ok()?.chars().next()?;
                    out.push(ch);
                    i += ch.len_utf8();
                }
            }
        }
        return None;
    }
    if bytes.get(start) == Some(&b'r') {
        let mut i = start + 1;
        let mut hashes = 0usize;
        while bytes.get(i) == Some(&b'#') {
            hashes += 1;
            i += 1;
        }
        if bytes.get(i) != Some(&b'"') {
            return None;
        }
        i += 1;
        let content_start = i;
        while i < bytes.len() {
            if bytes[i] == b'"'
                && i + hashes < bytes.len()
                && bytes[i + 1..=i + hashes].iter().all(|&b| b == b'#')
            {
                let content = std::str::from_utf8(&bytes[content_start..i]).ok()?;
                return Some((content.to_owned(), i + 1 + hashes));
            }
            i += 1;
        }
    }
    None
}

fn extract_include_macro_paths(source: &str) -> Vec<String> {
    let bytes = source.as_bytes();
    let mut i = 0usize;
    let mut found = Vec::new();

    let is_ident_char = |b: u8| b.is_ascii_alphanumeric() || b == b'_';

    while i < bytes.len() {
        // Line comment
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment (nested)
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            let mut depth = 1usize;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        // Raw string literal (`r"..."`, `r#"..."#`, `br"..."`, `br#"..."#`)
        if (bytes[i] == b'r'
            && (i == 0 || !is_ident_char(bytes[i - 1]))
            && (bytes.get(i + 1) == Some(&b'"') || bytes.get(i + 1) == Some(&b'#')))
            || (bytes[i] == b'b'
                && bytes.get(i + 1) == Some(&b'r')
                && (i == 0 || !is_ident_char(bytes[i - 1]))
                && (bytes.get(i + 2) == Some(&b'"') || bytes.get(i + 2) == Some(&b'#')))
        {
            let r_pos = if bytes[i] == b'b' { i + 1 } else { i };
            if let Some((_, end)) = read_rust_string_literal(bytes, r_pos) {
                i = end;
                continue;
            }
        }
        // Normal string literal (`"..."` or `b"..."`)
        if bytes[i] == b'"' {
            if let Some((_, end)) = read_rust_string_literal(bytes, i) {
                i = end;
                continue;
            }
            i += 1;
            continue;
        }
        // Char literal (avoid swallowing lifetimes like `'a`)
        if bytes[i] == b'\'' {
            if bytes.get(i + 1) == Some(&b'\\') {
                if let Some(rel_end) = bytes[i + 2..].iter().take(12).position(|&b| b == b'\'') {
                    i += 2 + rel_end + 1;
                    continue;
                }
            } else if let Some(ch) = std::str::from_utf8(&bytes[i + 1..])
                .ok()
                .and_then(|s| s.chars().next())
                && bytes.get(i + 1 + ch.len_utf8()) == Some(&b'\'')
            {
                i += 1 + ch.len_utf8() + 1;
                continue;
            }
            i += 1;
            continue;
        }
        // Identifier -> check for `include_str!` or `include_bytes!`
        if is_ident_char(bytes[i]) {
            let start = i;
            while i < bytes.len() && is_ident_char(bytes[i]) {
                i += 1;
            }
            let ident = &source[start..i];
            if ident == "include_str" || ident == "include_bytes" {
                let mut j = i;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if bytes.get(j) == Some(&b'!') {
                    j += 1;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if matches!(bytes.get(j), Some(b'(' | b'[' | b'{')) {
                        j += 1;
                        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                            j += 1;
                        }
                        if let Some((literal, end)) = read_rust_string_literal(bytes, j) {
                            found.push(literal);
                            i = end;
                        }
                    }
                }
            }
            continue;
        }
        i += 1;
    }

    found
}

fn normalize_relative_path(path: &std::path::Path) -> Option<PathBuf> {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    return None;
                }
            }
            Component::Normal(seg) => out.push(seg),
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(out)
}

#[test]
fn dockerfile_builder_copies_all_required_compile_inputs() {
    let root = repo_root();
    let dockerignore = fs::read_to_string(root.join(".dockerignore")).expect("read .dockerignore");
    let rules = parse_dockerignore(&dockerignore);
    assert!(
        !dockerignore_excludes(&rules, "README.md"),
        ".dockerignore must keep README.md"
    );
    assert!(
        dockerignore_excludes(&rules, "AGENTS.md"),
        ".dockerignore should exclude AGENTS.md"
    );
    assert!(
        dockerignore_excludes(&rules, "target/debug/cupeler"),
        ".dockerignore should exclude target/"
    );

    let dockerfile = fs::read_to_string(root.join("Dockerfile")).expect("read Dockerfile");
    let copies = parse_builder_copy_instructions(&dockerfile);
    let copied_sources: Vec<&str> = copies
        .iter()
        .flat_map(|(srcs, _)| srcs.iter().map(String::as_str))
        .collect();
    for required in ["Cargo.toml", "Cargo.lock", "README.md", "crates"] {
        assert!(
            copied_sources.contains(&required),
            "Dockerfile builder stage must COPY {required}; got {copied_sources:?}"
        );
        assert!(
            !dockerignore_excludes(&rules, required),
            ".dockerignore must not exclude required builder input {required}"
        );
    }

    // Stage strictly the filtered builder COPY inputs into a clean temp dir.
    let stage = tempfile::tempdir().expect("stage tempdir");
    for (srcs, dest) in &copies {
        let dest_rel = dest.trim_start_matches("./").trim_end_matches('/');
        let dest_root = if dest_rel.is_empty() || dest_rel == "." {
            stage.path().to_path_buf()
        } else {
            stage.path().join(dest_rel)
        };
        for src in srcs {
            let src_rel = src.trim_start_matches("./").trim_end_matches('/');
            if dockerignore_excludes(&rules, src_rel) {
                continue;
            }
            let src_path = root.join(src_rel);
            assert!(
                src_path.exists(),
                "Dockerfile COPY source does not exist: {src_rel}"
            );
            if src_path.is_dir() {
                fs::create_dir_all(&dest_root).expect("create staged dir");
                copy_filtered_dir(&root, &src_path, &dest_root, &rules);
            } else {
                fs::create_dir_all(&dest_root).expect("create staged parent");
                let file_name = src_path.file_name().expect("file name");
                fs::copy(&src_path, dest_root.join(file_name)).expect("copy staged file");
            }
        }
    }

    // Verify every include_str!/include_bytes! target under crates/ exists in the staged context.
    let mut rs_files = Vec::new();
    collect_rs_files(&root.join("crates"), &mut rs_files);
    rs_files.sort();
    let mut checked_includes = Vec::new();
    for rs_file in rs_files {
        let content = fs::read_to_string(&rs_file)
            .unwrap_or_else(|e| panic!("read {}: {e}", rs_file.display()));
        let parent = rs_file.parent().expect("source parent");
        for inc_path in extract_include_macro_paths(&content) {
            let joined = parent.join(&inc_path);
            let rel_raw = joined
                .strip_prefix(&root)
                .unwrap_or_else(|_| panic!("include path escaped repo root: {}", joined.display()));
            let rel = normalize_relative_path(rel_raw).unwrap_or_else(|| {
                panic!(
                    "include path {} in {} escapes repo root",
                    inc_path,
                    rs_file.display()
                )
            });
            assert!(
                stage.path().join(&rel).is_file(),
                "include target {} (from {}) missing from staged Dockerfile builder context",
                rel.display(),
                rs_file.display()
            );
            checked_includes.push(rel);
        }
    }
    assert!(
        checked_includes.contains(&PathBuf::from("README.md")),
        "expected README.md among discovered include_str!/include_bytes! targets, got {checked_includes:?}"
    );

    // Verify cargo metadata resolves the workspace strictly from staged inputs.
    let manifest = stage.path().join("Cargo.toml");
    let output = std::process::Command::new(env!("CARGO"))
        .args([
            "metadata",
            "--offline",
            "--locked",
            "--no-deps",
            "--manifest-path",
        ])
        .arg(&manifest)
        .output()
        .expect("run cargo metadata on staged builder context");
    assert!(
        output.status.success(),
        "cargo metadata failed on staged Dockerfile builder context:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
