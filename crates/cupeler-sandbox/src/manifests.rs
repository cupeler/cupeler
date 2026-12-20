//! Kubernetes manifest builders for ephemeral assay sandboxes:
//! isolated `Namespace`, default-deny egress `NetworkPolicy`, scratch
//! `kube-apiserver` + `kine` Pod, and cloned shadow operator Pod with
//! `--leader-elect` overrides.

use std::collections::{BTreeMap, BTreeSet};

use cupeler_types::{PodOverrides, SandboxImages};
use k8s_openapi::ByteString;
use k8s_openapi::api::apps::v1::Deployment;
use k8s_openapi::api::core::v1::{
    Affinity, Capabilities, Container, EmptyDirVolumeSource, EnvVar, KeyToPath,
    LocalObjectReference, Namespace, Pod, PodSecurityContext, PodSpec, ProjectedVolumeSource,
    ResourceRequirements, SeccompProfile, Secret, SecretProjection, SecurityContext, Service,
    ServicePort, ServiceSpec, Volume, VolumeMount, VolumeProjection,
};
use k8s_openapi::api::networking::v1::{
    NetworkPolicy, NetworkPolicyEgressRule, NetworkPolicyIngressRule, NetworkPolicyPeer,
    NetworkPolicyPort, NetworkPolicySpec,
};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{LabelSelector, ObjectMeta};
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;

use crate::backend::{ActiveSandboxInfo, SandboxError, SandboxRequest};

const LEADER_ELECT_FLAG_NAMES: &[&str] = &["leader-elect", "enable-leader-election"];
const KUBECONFIG_FLAG_NAMES: &[&str] = &["kubeconfig", "master"];
const SANDBOX_SCRATCH_UID_GID: i64 = 65534;
const DEFAULT_SHADOW_UID: i64 = 65532;

fn bounded_empty_dir(size_limit: &str) -> EmptyDirVolumeSource {
    EmptyDirVolumeSource {
        size_limit: Some(Quantity(size_limit.into())),
        ..Default::default()
    }
}

/// Maximum byte size per seed chunk `Secret` before projecting into `kine`.
pub const MAX_SEED_SECRET_CHUNK_BYTES: usize = 700 * 1024;

/// Splits `data` into non-empty chunks bounded by `max_chunk_bytes`.
#[must_use]
pub fn chunk_seed_bytes(data: &[u8], max_chunk_bytes: usize) -> Vec<Vec<u8>> {
    if data.is_empty() {
        return vec![Vec::new()];
    }
    let size = max_chunk_bytes.max(1);
    data.chunks(size).map(<[u8]>::to_vec).collect()
}

fn clamp_label_value(raw: &str) -> String {
    let mut s: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .take(63)
        .collect();
    while s.ends_with(|c: char| !c.is_ascii_alphanumeric()) {
        s.pop();
    }
    while s.starts_with(|c: char| !c.is_ascii_alphanumeric()) {
        s.remove(0);
    }
    if s.is_empty() { "unknown".into() } else { s }
}

fn clamp_dns_label(raw: &str) -> String {
    let mut s: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .take(63)
        .collect();
    while s.ends_with('-') {
        s.pop();
    }
    while s.starts_with('-') {
        s.remove(0);
    }
    if s.is_empty() {
        "cupeler-assay".into()
    } else {
        s
    }
}

/// DNS-label prefix used for ephemeral assay sandbox namespaces.
pub const SANDBOX_NAMESPACE_PREFIX: &str = "cupeler-assay-";
/// Label key marking Kubernetes resources managed by `cupeler`.
pub const LABEL_MANAGED_BY: &str = "cupeler.org/managed-by";
/// Label value identifying `cupeler`-managed resources.
pub const LABEL_MANAGED_BY_VALUE: &str = "cupeler";
/// Label selector matching `cupeler`-managed sandbox namespaces.
pub const SANDBOX_NAMESPACE_LABEL_SELECTOR: &str = "cupeler.org/managed-by=cupeler";

/// Computes the DNS-clamped (<= 63 char) isolated sandbox namespace name for `assay_id`.
#[must_use]
pub fn sandbox_namespace_name(assay_id: &str) -> String {
    clamp_dns_label(&format!("{SANDBOX_NAMESPACE_PREFIX}{assay_id}"))
}

/// Returns `true` when `ns` is a `cupeler`-managed ephemeral assay sandbox
/// namespace (whether incomplete, active, malformed, or terminating).
#[must_use]
pub fn is_sandbox_namespace(ns: &Namespace) -> bool {
    let managed = ns
        .metadata
        .labels
        .as_ref()
        .and_then(|l| l.get(LABEL_MANAGED_BY))
        .map(String::as_str)
        == Some(LABEL_MANAGED_BY_VALUE);
    if !managed {
        return false;
    }
    ns.metadata
        .labels
        .as_ref()
        .is_some_and(|l| l.contains_key(ANN_ASSAY_ID))
        || ns
            .metadata
            .annotations
            .as_ref()
            .is_some_and(|a| a.contains_key(ANN_CUPEL_NAMESPACE) && a.contains_key(ANN_CUPEL_NAME))
}

fn scratch_pod_security_context() -> PodSecurityContext {
    PodSecurityContext {
        run_as_non_root: Some(true),
        run_as_user: Some(SANDBOX_SCRATCH_UID_GID),
        run_as_group: Some(SANDBOX_SCRATCH_UID_GID),
        fs_group: Some(SANDBOX_SCRATCH_UID_GID),
        seccomp_profile: Some(SeccompProfile {
            type_: "RuntimeDefault".into(),
            localhost_profile: None,
        }),
        ..Default::default()
    }
}

fn scratch_container_security_context() -> SecurityContext {
    SecurityContext {
        allow_privilege_escalation: Some(false),
        run_as_non_root: Some(true),
        run_as_user: Some(SANDBOX_SCRATCH_UID_GID),
        run_as_group: Some(SANDBOX_SCRATCH_UID_GID),
        read_only_root_filesystem: Some(true),
        capabilities: Some(Capabilities {
            drop: Some(vec!["ALL".into()]),
            add: None,
        }),
        seccomp_profile: Some(SeccompProfile {
            type_: "RuntimeDefault".into(),
            localhost_profile: None,
        }),
        ..Default::default()
    }
}

fn default_resources(
    cpu_req: &str,
    mem_req: &str,
    cpu_lim: &str,
    mem_lim: &str,
) -> ResourceRequirements {
    ResourceRequirements {
        requests: Some(BTreeMap::from([
            ("cpu".into(), Quantity(cpu_req.into())),
            ("memory".into(), Quantity(mem_req.into())),
        ])),
        limits: Some(BTreeMap::from([
            ("cpu".into(), Quantity(cpu_lim.into())),
            ("memory".into(), Quantity(mem_lim.into())),
        ])),
        ..Default::default()
    }
}

/// Builds the isolated `cupeler-assay-<assay_id>` [`Namespace`] enforcing the
/// Kubernetes `restricted` Pod Security Standard.
#[must_use]
pub fn build_sandbox_namespace(assay_id: &str, cupel_ns: &str, cupel_name: &str) -> Namespace {
    let mut labels = BTreeMap::new();
    labels.insert(LABEL_MANAGED_BY.into(), LABEL_MANAGED_BY_VALUE.into());
    labels.insert(ANN_ASSAY_ID.into(), clamp_label_value(assay_id));
    labels.insert(ANN_CUPEL_NAMESPACE.into(), clamp_label_value(cupel_ns));
    labels.insert(ANN_CUPEL_NAME.into(), clamp_label_value(cupel_name));
    labels.insert(
        "pod-security.kubernetes.io/enforce".into(),
        "restricted".into(),
    );

    let annotations = BTreeMap::from([
        (ANN_ASSAY_ID.into(), assay_id.into()),
        (ANN_CUPEL_NAMESPACE.into(), cupel_ns.into()),
        (ANN_CUPEL_NAME.into(), cupel_name.into()),
    ]);

    Namespace {
        metadata: ObjectMeta {
            name: Some(sandbox_namespace_name(assay_id)),
            labels: Some(labels),
            annotations: Some(annotations),
            ..Default::default()
        },
        ..Default::default()
    }
}

/// Name of the ClusterIP `Service` exposing the scratch `kube-apiserver`.
pub const SCRATCH_APISERVER_SERVICE_NAME: &str = "scratch-apiserver";
/// Name of the scratch `kine` + `kube-apiserver` `Pod`.
pub const SCRATCH_APISERVER_POD_NAME: &str = "scratch-apiserver";
/// Name of the `Secret` holding scratch TLS and `ServiceAccount` signing keys.
pub const SCRATCH_TLS_SECRET_NAME: &str = "cupeler-scratch-tls";
/// Name of the `Secret` holding the scratch admin kubeconfig YAML.
pub const SCRATCH_KUBECONFIG_SECRET_NAME: &str = "cupeler-scratch-kubeconfig";
/// Name of the `Secret` holding serialized durable sandbox recovery metadata
/// (or the chunk-count index when split across `cupeler-sandbox-meta-*` Secrets).
pub const SANDBOX_META_SECRET_NAME: &str = "cupeler-sandbox-meta";
/// Name prefix for chunked sandbox recovery metadata `Secret`s.
pub const SANDBOX_META_CHUNK_PREFIX: &str = "cupeler-sandbox-meta-";
/// Key holding inline metadata JSON when `cupeler-sandbox-meta` fits in a single `Secret`.
pub const SANDBOX_META_DATA_KEY: &str = "meta.json";
/// Key holding chunk count when metadata is split across `cupeler-sandbox-meta-*` `Secret`s.
pub const SANDBOX_META_CHUNKS_KEY: &str = "chunks";

/// Label/annotation storing the assay identifier.
pub const ANN_ASSAY_ID: &str = "cupeler.org/assay-id";
/// Label/annotation storing the owning `Cupel` namespace.
pub const ANN_CUPEL_NAMESPACE: &str = "cupeler.org/cupel-namespace";
/// Label/annotation storing the owning `Cupel` name.
pub const ANN_CUPEL_NAME: &str = "cupeler.org/cupel-name";
/// Namespace annotation storing the monotonic `assayRunCounter`.
pub const ANN_RUN_SEQ: &str = "cupeler.org/run-seq";
/// Namespace annotation storing `Cupel.metadata.generation` at assay start.
pub const ANN_STARTED_GENERATION: &str = "cupeler.org/started-generation";
/// Namespace annotation storing the target `Deployment` UID.
pub const ANN_TARGET_UID: &str = "cupeler.org/target-uid";
/// Namespace annotation storing the target `Deployment` generation.
pub const ANN_TARGET_GENERATION: &str = "cupeler.org/target-generation";
/// Namespace annotation storing the `SanitizedSeed::digest()` value.
pub const ANN_SNAPSHOT_DIGEST: &str = "cupeler.org/snapshot-digest";
/// Namespace annotation storing `oracleQuietPeriodSeconds`.
pub const ANN_ORACLE_QUIET_SECS: &str = "cupeler.org/oracle-quiet-period-secs";
/// Namespace annotation storing `maxSettleTimeoutSeconds`.
pub const ANN_MAX_SETTLE_TIMEOUT_SECS: &str = "cupeler.org/max-settle-timeout-secs";
/// Namespace annotation storing the sandbox creation timestamp (epoch seconds).
pub const ANN_STARTED_AT_SECS: &str = "cupeler.org/started-at-secs";
/// Namespace commit-marker annotation written strictly after `Pod/scratch-apiserver` creation.
pub const ANN_PROVISIONED: &str = "cupeler.org/provisioned";

/// Classification of a Kubernetes `Namespace` inspected for sandbox ownership and readiness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParsedSandboxNamespace {
    /// Terminating, unmanaged, or lacking verified Cupel ownership annotations.
    Ignored,
    /// Fully provisioned (`cupeler.org/provisioned=true`) with valid metadata annotations.
    Active(ActiveSandboxInfo),
    /// Live managed namespace owned by a `Cupel` missing the final `cupeler.org/provisioned=true` marker.
    Incomplete {
        /// Actual Kubernetes namespace name.
        sandbox_namespace: String,
        /// Owning `Cupel` namespace.
        cupel_ns: String,
        /// Owning `Cupel` name.
        cupel_name: String,
        /// Parsed `run_seq` annotation if readable (used to preserve monotonic assay IDs).
        run_seq: Option<u64>,
    },
    /// Live managed provisioned namespace owned by a `Cupel` with missing or unparseable metadata.
    Malformed {
        /// Actual Kubernetes namespace name.
        sandbox_namespace: String,
        /// Owning `Cupel` namespace.
        cupel_ns: String,
        /// Owning `Cupel` name.
        cupel_name: String,
        /// Parsed `run_seq` annotation if readable (used to preserve monotonic assay IDs).
        run_seq: Option<u64>,
        /// Description of the invalid or missing annotation.
        reason: String,
    },
}

/// Builds the isolated assay [`Namespace`] enriched with durable annotations so
/// [`parse_active_sandbox_info`] recovers exact [`ActiveSandboxInfo`] across
/// controller restarts. The [`ANN_PROVISIONED`] commit marker is intentionally
/// omitted until `Pod/scratch-apiserver` creation succeeds.
#[must_use]
pub fn build_sandbox_namespace_for_request(
    req: &SandboxRequest,
    started_at_secs: u64,
) -> Namespace {
    let mut ns = build_sandbox_namespace(&req.assay_id, &req.cupel_ns, &req.cupel_name);
    ns.metadata.name = Some(req.sandbox_namespace.clone());
    let anns = ns.metadata.annotations.get_or_insert_with(BTreeMap::new);
    anns.insert(ANN_RUN_SEQ.into(), req.run_seq.to_string());
    anns.insert(
        ANN_STARTED_GENERATION.into(),
        req.started_generation.to_string(),
    );
    anns.insert(ANN_TARGET_UID.into(), req.target_uid.clone());
    anns.insert(
        ANN_TARGET_GENERATION.into(),
        req.target_generation.to_string(),
    );
    anns.insert(ANN_SNAPSHOT_DIGEST.into(), req.snapshot_digest.clone());
    anns.insert(
        ANN_ORACLE_QUIET_SECS.into(),
        req.oracle_quiet_period_secs.to_string(),
    );
    anns.insert(
        ANN_MAX_SETTLE_TIMEOUT_SECS.into(),
        req.max_settle_timeout_secs.to_string(),
    );
    anns.insert(ANN_STARTED_AT_SECS.into(), started_at_secs.to_string());
    ns
}

/// Classifies a sandbox [`Namespace`], distinguishing terminating/unmanaged
/// namespaces from live owned namespaces that are incomplete or malformed.
#[must_use]
pub fn parse_sandbox_namespace(ns: &Namespace) -> ParsedSandboxNamespace {
    if ns.metadata.deletion_timestamp.is_some() {
        return ParsedSandboxNamespace::Ignored;
    }
    let managed = ns
        .metadata
        .labels
        .as_ref()
        .and_then(|l| l.get(LABEL_MANAGED_BY))
        .map(String::as_str)
        == Some(LABEL_MANAGED_BY_VALUE);
    if !managed {
        return ParsedSandboxNamespace::Ignored;
    }
    let Some(sandbox_namespace) = ns.metadata.name.clone().filter(|n| !n.is_empty()) else {
        return ParsedSandboxNamespace::Ignored;
    };
    let Some(anns) = ns.metadata.annotations.as_ref() else {
        return ParsedSandboxNamespace::Ignored;
    };
    let (Some(cupel_ns), Some(cupel_name)) = (
        anns.get(ANN_CUPEL_NAMESPACE)
            .filter(|v| !v.is_empty())
            .cloned(),
        anns.get(ANN_CUPEL_NAME).filter(|v| !v.is_empty()).cloned(),
    ) else {
        return ParsedSandboxNamespace::Ignored;
    };
    let run_seq_opt = anns.get(ANN_RUN_SEQ).and_then(|v| v.parse::<u64>().ok());

    if anns.get(ANN_PROVISIONED).map(String::as_str) != Some("true") {
        return ParsedSandboxNamespace::Incomplete {
            sandbox_namespace,
            cupel_ns,
            cupel_name,
            run_seq: run_seq_opt,
        };
    }

    let malformed = |reason: String| ParsedSandboxNamespace::Malformed {
        sandbox_namespace: sandbox_namespace.clone(),
        cupel_ns: cupel_ns.clone(),
        cupel_name: cupel_name.clone(),
        run_seq: run_seq_opt,
        reason,
    };

    let Some(assay_id) = anns.get(ANN_ASSAY_ID).filter(|v| !v.is_empty()).cloned() else {
        return malformed(format!("missing or empty annotation `{ANN_ASSAY_ID}`"));
    };
    let expected_ns = sandbox_namespace_name(&assay_id);
    if expected_ns != sandbox_namespace {
        return malformed(format!(
            "annotation `{ANN_ASSAY_ID}`=`{assay_id}` expects namespace `{expected_ns}`, found `{sandbox_namespace}`"
        ));
    }
    let Some(run_seq) = run_seq_opt else {
        return malformed(format!(
            "missing or invalid integer annotation `{ANN_RUN_SEQ}`"
        ));
    };
    let Some(started_generation) = anns
        .get(ANN_STARTED_GENERATION)
        .and_then(|v| v.parse::<i64>().ok())
    else {
        return malformed(format!(
            "missing or invalid integer annotation `{ANN_STARTED_GENERATION}`"
        ));
    };
    let Some(target_uid) = anns.get(ANN_TARGET_UID).filter(|v| !v.is_empty()).cloned() else {
        return malformed(format!("missing or empty annotation `{ANN_TARGET_UID}`"));
    };
    let Some(target_generation) = anns
        .get(ANN_TARGET_GENERATION)
        .and_then(|v| v.parse::<i64>().ok())
    else {
        return malformed(format!(
            "missing or invalid integer annotation `{ANN_TARGET_GENERATION}`"
        ));
    };
    let Some(snapshot_digest) = anns
        .get(ANN_SNAPSHOT_DIGEST)
        .filter(|v| !v.is_empty())
        .cloned()
    else {
        return malformed(format!(
            "missing or empty annotation `{ANN_SNAPSHOT_DIGEST}`"
        ));
    };

    ParsedSandboxNamespace::Active(ActiveSandboxInfo {
        assay_id,
        run_seq,
        sandbox_namespace,
        cupel_ns,
        cupel_name,
        started_generation,
        target_uid,
        target_generation,
        snapshot_digest,
    })
}

/// Reconstructs [`ActiveSandboxInfo`] from a live, non-terminating, fully
/// provisioned sandbox [`Namespace`], returning `None` otherwise.
#[must_use]
pub fn parse_active_sandbox_info(ns: &Namespace) -> Option<ActiveSandboxInfo> {
    match parse_sandbox_namespace(ns) {
        ParsedSandboxNamespace::Active(info) => Some(info),
        ParsedSandboxNamespace::Ignored
        | ParsedSandboxNamespace::Incomplete { .. }
        | ParsedSandboxNamespace::Malformed { .. } => None,
    }
}

/// Builds the durable sandbox metadata `Secret`(s), storing JSON inline in
/// [`SANDBOX_META_SECRET_NAME`] when it fits within
/// [`MAX_SEED_SECRET_CHUNK_BYTES`] or splitting it across chunk `Secret`s
/// (`cupeler-sandbox-meta-0000`, ...) followed by the index `Secret`
/// [`SANDBOX_META_SECRET_NAME`] carrying [`SANDBOX_META_CHUNKS_KEY`].
#[must_use]
pub fn build_sandbox_meta_secrets(sandbox_ns: &str, meta_bytes: &[u8]) -> Vec<Secret> {
    let chunks = chunk_seed_bytes(meta_bytes, MAX_SEED_SECRET_CHUNK_BYTES);
    let managed_labels = Some(BTreeMap::from([(
        "app.kubernetes.io/managed-by".into(),
        "cupeler".into(),
    )]));
    if chunks.len() == 1 {
        let single = chunks.into_iter().next().unwrap_or_default();
        return vec![Secret {
            metadata: ObjectMeta {
                name: Some(SANDBOX_META_SECRET_NAME.into()),
                namespace: Some(sandbox_ns.into()),
                labels: managed_labels,
                ..Default::default()
            },
            data: Some(BTreeMap::from([(
                SANDBOX_META_DATA_KEY.into(),
                ByteString(single),
            )])),
            ..Default::default()
        }];
    }

    let chunk_count = chunks.len();
    let mut secrets: Vec<Secret> = chunks
        .into_iter()
        .enumerate()
        .map(|(idx, chunk)| Secret {
            metadata: ObjectMeta {
                name: Some(format!("{SANDBOX_META_CHUNK_PREFIX}{idx:04}")),
                namespace: Some(sandbox_ns.into()),
                labels: managed_labels.clone(),
                ..Default::default()
            },
            data: Some(BTreeMap::from([("part".into(), ByteString(chunk))])),
            ..Default::default()
        })
        .collect();
    secrets.push(Secret {
        metadata: ObjectMeta {
            name: Some(SANDBOX_META_SECRET_NAME.into()),
            namespace: Some(sandbox_ns.into()),
            labels: managed_labels,
            ..Default::default()
        },
        data: Some(BTreeMap::from([(
            SANDBOX_META_CHUNKS_KEY.into(),
            ByteString(chunk_count.to_string().into_bytes()),
        )])),
        ..Default::default()
    });
    secrets
}

/// Builds the ClusterIP [`Service`] routing TCP `6443` to the scratch
/// `kube-apiserver` Pod inside `sandbox_ns`.
#[must_use]
pub fn build_scratch_apiserver_service(sandbox_ns: &str) -> Service {
    Service {
        metadata: ObjectMeta {
            name: Some(SCRATCH_APISERVER_SERVICE_NAME.into()),
            namespace: Some(sandbox_ns.into()),
            labels: Some(BTreeMap::from([
                ("app.kubernetes.io/managed-by".into(), "cupeler".into()),
                (
                    "app.kubernetes.io/component".into(),
                    "scratch-apiserver".into(),
                ),
            ])),
            ..Default::default()
        },
        spec: Some(ServiceSpec {
            type_: Some("ClusterIP".into()),
            selector: Some(BTreeMap::from([(
                "app.kubernetes.io/component".into(),
                "scratch-apiserver".into(),
            )])),
            ports: Some(vec![ServicePort {
                name: Some("https".into()),
                protocol: Some("TCP".into()),
                port: 6443,
                target_port: Some(IntOrString::Int(6443)),
                ..Default::default()
            }]),
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// Splits raw `kine` SQLite database bytes into Secret objects named
/// `cupeler-kine-seed-0000`, `cupeler-kine-seed-0001`, ... each carrying key
/// `"part"` bounded by [`MAX_SEED_SECRET_CHUNK_BYTES`].
#[must_use]
pub fn build_seed_chunk_secrets(sandbox_ns: &str, seed_bytes: &[u8]) -> Vec<Secret> {
    chunk_seed_bytes(seed_bytes, MAX_SEED_SECRET_CHUNK_BYTES)
        .into_iter()
        .enumerate()
        .map(|(idx, chunk)| Secret {
            metadata: ObjectMeta {
                name: Some(format!("cupeler-kine-seed-{idx:04}")),
                namespace: Some(sandbox_ns.into()),
                labels: Some(BTreeMap::from([(
                    "app.kubernetes.io/managed-by".into(),
                    "cupeler".into(),
                )])),
                ..Default::default()
            },
            data: Some(BTreeMap::from([("part".into(), ByteString(chunk))])),
            ..Default::default()
        })
        .collect()
}

/// Builds strict default-deny `NetworkPolicy` manifests confining the shadow
/// operator strictly to TCP `6443` of the scratch `kube-apiserver` Pod and
/// pinning `cupeler` controller ingress strictly to `controller_ns`.
#[must_use]
pub fn build_sandbox_network_policies(sandbox_ns: &str, controller_ns: &str) -> Vec<NetworkPolicy> {
    let shadow_policy = NetworkPolicy {
        metadata: ObjectMeta {
            name: Some("shadow-operator-lockdown".into()),
            namespace: Some(sandbox_ns.into()),
            ..Default::default()
        },
        spec: Some(NetworkPolicySpec {
            pod_selector: Some(LabelSelector {
                match_labels: Some(BTreeMap::from([(
                    "app.kubernetes.io/component".into(),
                    "shadow-operator".into(),
                )])),
                ..Default::default()
            }),
            policy_types: Some(vec!["Ingress".into(), "Egress".into()]),
            ingress: None,
            egress: Some(vec![NetworkPolicyEgressRule {
                to: Some(vec![NetworkPolicyPeer {
                    pod_selector: Some(LabelSelector {
                        match_labels: Some(BTreeMap::from([(
                            "app.kubernetes.io/component".into(),
                            "scratch-apiserver".into(),
                        )])),
                        ..Default::default()
                    }),
                    namespace_selector: None,
                    ip_block: None,
                }]),
                ports: Some(vec![NetworkPolicyPort {
                    protocol: Some("TCP".into()),
                    port: Some(IntOrString::Int(6443)),
                    end_port: None,
                }]),
            }]),
        }),
    };

    let apiserver_policy = NetworkPolicy {
        metadata: ObjectMeta {
            name: Some("scratch-apiserver-lockdown".into()),
            namespace: Some(sandbox_ns.into()),
            ..Default::default()
        },
        spec: Some(NetworkPolicySpec {
            pod_selector: Some(LabelSelector {
                match_labels: Some(BTreeMap::from([(
                    "app.kubernetes.io/component".into(),
                    "scratch-apiserver".into(),
                )])),
                ..Default::default()
            }),
            policy_types: Some(vec!["Ingress".into(), "Egress".into()]),
            egress: None,
            ingress: Some(vec![NetworkPolicyIngressRule {
                from: Some(vec![
                    NetworkPolicyPeer {
                        pod_selector: Some(LabelSelector {
                            match_labels: Some(BTreeMap::from([(
                                "app.kubernetes.io/component".into(),
                                "shadow-operator".into(),
                            )])),
                            ..Default::default()
                        }),
                        namespace_selector: None,
                        ip_block: None,
                    },
                    NetworkPolicyPeer {
                        pod_selector: Some(LabelSelector {
                            match_labels: Some(BTreeMap::from([(
                                "app.kubernetes.io/name".into(),
                                "cupeler".into(),
                            )])),
                            ..Default::default()
                        }),
                        namespace_selector: Some(LabelSelector {
                            match_labels: Some(BTreeMap::from([(
                                "kubernetes.io/metadata.name".into(),
                                controller_ns.into(),
                            )])),
                            ..Default::default()
                        }),
                        ip_block: None,
                    },
                ]),
                ports: Some(vec![NetworkPolicyPort {
                    protocol: Some("TCP".into()),
                    port: Some(IntOrString::Int(6443)),
                    end_port: None,
                }]),
            }]),
        }),
    };

    vec![shadow_policy, apiserver_policy]
}

fn canary_pod(
    sandbox_ns: &str,
    name: &str,
    locked_down: bool,
    probe_host: &str,
    probe_port: u16,
    images: &SandboxImages,
) -> Pod {
    let mut labels = BTreeMap::from([("app.kubernetes.io/name".into(), "cupeler-canary".into())]);
    if locked_down {
        labels.insert(
            "app.kubernetes.io/component".into(),
            "shadow-operator".into(),
        );
    }
    Pod {
        metadata: ObjectMeta {
            name: Some(name.into()),
            namespace: Some(sandbox_ns.into()),
            labels: Some(labels),
            ..Default::default()
        },
        spec: Some(PodSpec {
            automount_service_account_token: Some(false),
            restart_policy: Some("Never".into()),
            security_context: Some(scratch_pod_security_context()),
            containers: vec![Container {
                name: "canary".into(),
                image: Some(images.kine_image.clone()),
                command: Some(vec![
                    "nc".into(),
                    "-z".into(),
                    "-w".into(),
                    "2".into(),
                    probe_host.into(),
                    probe_port.to_string(),
                ]),
                security_context: Some(scratch_container_security_context()),
                resources: Some(default_resources("10m", "32Mi", "100m", "64Mi")),
                ..Default::default()
            }],
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// Builds a `(positive_control, locked_down_canary)` pair of `NetworkPolicy`
/// verification Pods without shell interpolation:
///
/// - `egress-canary-control` (unlabelled): verifies `probe_host:probe_port` is
///   reachable without the shadow lockdown policy (`exit == 0`).
/// - `egress-canary-blocked` (labelled `app.kubernetes.io/component: shadow-operator`):
///   verifies the CNI blocks external egress (`exit != 0`).
pub fn build_network_policy_canary_pods(
    sandbox_ns: &str,
    probe_host: &str,
    probe_port: u16,
    images: &SandboxImages,
) -> Result<(Pod, Pod), SandboxError> {
    if probe_host.is_empty()
        || probe_host.starts_with('-')
        || !probe_host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
    {
        return Err(SandboxError::InvalidManifest(format!(
            "invalid canary probe host `{probe_host}`"
        )));
    }
    if probe_port == 0 {
        return Err(SandboxError::InvalidManifest(
            "canary probe_port must be non-zero".into(),
        ));
    }
    Ok((
        canary_pod(
            sandbox_ns,
            "egress-canary-control",
            false,
            probe_host,
            probe_port,
            images,
        ),
        canary_pod(
            sandbox_ns,
            "egress-canary-blocked",
            true,
            probe_host,
            probe_port,
            images,
        ),
    ))
}

/// Builds the disposable `kine` + `kube-apiserver` control-plane Pod for `sandbox_ns`,
/// assembling chunked seed DB parts via a `ProjectedVolume`.
#[must_use]
pub fn build_scratch_apiserver_pod(
    sandbox_ns: &str,
    seed_secret_names: &[String],
    tls_secret_name: &str,
    images: &SandboxImages,
) -> Pod {
    let labels = BTreeMap::from([
        ("app.kubernetes.io/name".into(), "cupeler-scratch".into()),
        (
            "app.kubernetes.io/component".into(),
            "scratch-apiserver".into(),
        ),
    ]);

    let projections: Vec<VolumeProjection> = seed_secret_names
        .iter()
        .enumerate()
        .map(|(idx, secret_name)| VolumeProjection {
            secret: Some(SecretProjection {
                name: secret_name.clone(),
                items: Some(vec![KeyToPath {
                    key: "part".into(),
                    path: format!("part-{idx:04}"),
                    ..Default::default()
                }]),
                optional: Some(false),
            }),
            ..Default::default()
        })
        .collect();

    Pod {
        metadata: ObjectMeta {
            name: Some("scratch-apiserver".into()),
            namespace: Some(sandbox_ns.into()),
            labels: Some(labels),
            ..Default::default()
        },
        spec: Some(PodSpec {
            automount_service_account_token: Some(false),
            enable_service_links: Some(false),
            security_context: Some(scratch_pod_security_context()),
            init_containers: Some(vec![Container {
                name: "copy-kine-seed".into(),
                image: Some(images.kine_image.clone()),
                command: Some(vec![
                    "sh".into(),
                    "-c".into(),
                    "cat /seed/part-* > /var/lib/kine/state.db".into(),
                ]),
                security_context: Some(scratch_container_security_context()),
                resources: Some(default_resources("50m", "64Mi", "250m", "128Mi")),
                volume_mounts: Some(vec![
                    VolumeMount {
                        name: "kine-seed".into(),
                        mount_path: "/seed".into(),
                        read_only: Some(true),
                        ..Default::default()
                    },
                    VolumeMount {
                        name: "kine-data".into(),
                        mount_path: "/var/lib/kine".into(),
                        ..Default::default()
                    },
                ]),
                ..Default::default()
            }]),
            containers: vec![
                Container {
                    name: "kine".into(),
                    image: Some(images.kine_image.clone()),
                    args: Some(vec![
                        "--listen-address=127.0.0.1:2379".into(),
                        "--endpoint=sqlite:///var/lib/kine/state.db?_journal=WAL&cache=shared&_busy_timeout=30000&_txlock=immediate".into(),
                        "--metrics-bind-address=0".into(),
                    ]),
                    security_context: Some(scratch_container_security_context()),
                    resources: Some(default_resources("50m", "128Mi", "500m", "512Mi")),
                    volume_mounts: Some(vec![
                        VolumeMount {
                            name: "kine-data".into(),
                            mount_path: "/var/lib/kine".into(),
                            ..Default::default()
                        },
                        VolumeMount {
                            name: "scratch-tmp".into(),
                            mount_path: "/tmp".into(),
                            ..Default::default()
                        },
                    ]),
                    ..Default::default()
                },
                Container {
                    name: "kube-apiserver".into(),
                    image: Some(images.apiserver_image.clone()),
                    command: Some(vec!["kube-apiserver".into()]),
                    args: Some(vec![
                        "--etcd-servers=http://127.0.0.1:2379".into(),
                        "--storage-media-type=application/json".into(),
                        "--authorization-mode=AlwaysAllow".into(),
                        "--disable-admission-plugins=MutatingAdmissionWebhook,ValidatingAdmissionWebhook,ResourceQuota".into(),
                        "--secure-port=6443".into(),
                        "--allow-privileged=false".into(),
                        "--service-cluster-ip-range=10.96.0.0/16".into(),
                        "--service-account-issuer=https://cupeler.local".into(),
                        "--service-account-key-file=/var/run/cupeler-tls/sa.pub".into(),
                        "--service-account-signing-key-file=/var/run/cupeler-tls/sa.key".into(),
                        "--tls-cert-file=/var/run/cupeler-tls/tls.crt".into(),
                        "--tls-private-key-file=/var/run/cupeler-tls/tls.key".into(),
                        "--client-ca-file=/var/run/cupeler-tls/ca.crt".into(),
                    ]),
                    security_context: Some(scratch_container_security_context()),
                    resources: Some(default_resources("100m", "256Mi", "1000m", "1Gi")),
                    volume_mounts: Some(vec![
                        VolumeMount {
                            name: "apiserver-tls".into(),
                            mount_path: "/var/run/cupeler-tls".into(),
                            read_only: Some(true),
                            ..Default::default()
                        },
                        VolumeMount {
                            name: "scratch-tmp".into(),
                            mount_path: "/tmp".into(),
                            ..Default::default()
                        },
                    ]),
                    ..Default::default()
                },
            ],
            volumes: Some(vec![
                Volume {
                    name: "kine-data".into(),
                    empty_dir: Some(bounded_empty_dir("512Mi")),
                    ..Default::default()
                },
                Volume {
                    name: "scratch-tmp".into(),
                    empty_dir: Some(bounded_empty_dir("64Mi")),
                    ..Default::default()
                },
                Volume {
                    name: "kine-seed".into(),
                    projected: Some(ProjectedVolumeSource {
                        sources: Some(projections),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                Volume {
                    name: "apiserver-tls".into(),
                    secret: Some(k8s_openapi::api::core::v1::SecretVolumeSource {
                        secret_name: Some(tls_secret_name.into()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            ]),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn split_cli_flag(arg: &str) -> Option<(&str, Option<&str>)> {
    let stripped = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-'))?;
    if stripped.is_empty() || stripped.starts_with('-') {
        return None;
    }
    Some(match stripped.split_once('=') {
        Some((name, val)) => (name, Some(val)),
        None => (stripped, None),
    })
}

fn filter_flag_slice(
    items: Vec<String>,
    overrides: &PodOverrides,
    matched_leader_flag: &mut Option<&'static str>,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;

    while i < items.len() {
        let item = &items[i];

        if let Some((name, val)) = split_cli_flag(item) {
            if overrides.strip_leader_elect_flags
                && let Some(&flag_name) = LEADER_ELECT_FLAG_NAMES.iter().find(|f| **f == name)
            {
                *matched_leader_flag = Some(flag_name);
                if val.is_none()
                    && items
                        .get(i + 1)
                        .is_some_and(|next| next == "true" || next == "false")
                {
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }

            if KUBECONFIG_FLAG_NAMES.contains(&name) {
                if val.is_none() && items.get(i + 1).is_some_and(|next| !next.starts_with('-')) {
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }
        }

        if overrides
            .remove_args_prefixes
            .iter()
            .any(|prefix| item.starts_with(prefix))
        {
            i += 1;
            continue;
        }

        out.push(item.clone());
        i += 1;
    }

    out
}

fn rewrite_command_and_args(
    command: Vec<String>,
    args: Vec<String>,
    overrides: &PodOverrides,
) -> (Option<Vec<String>>, Option<Vec<String>>) {
    let mut matched_leader_flag = None;
    let new_cmd = filter_flag_slice(command, overrides, &mut matched_leader_flag);
    let mut new_args = filter_flag_slice(args, overrides, &mut matched_leader_flag);

    if let Some(flag_name) = matched_leader_flag {
        let already_overridden = overrides
            .extra_args
            .iter()
            .any(|a| split_cli_flag(a).is_some_and(|(n, _)| n == flag_name));
        if !already_overridden {
            new_args.push(format!("--{flag_name}=false"));
        }
    }

    new_args.extend(overrides.extra_args.iter().cloned());

    let cmd_opt = if new_cmd.is_empty() {
        None
    } else {
        Some(new_cmd)
    };
    let args_opt = if new_args.is_empty() {
        None
    } else {
        Some(new_args)
    };
    (cmd_opt, args_opt)
}

fn select_target_container(
    prod_deployment: &Deployment,
    pod_tpl: &PodSpec,
    overrides: &PodOverrides,
) -> Result<Container, SandboxError> {
    if pod_tpl.containers.is_empty() {
        return Err(SandboxError::InvalidManifest(
            "target Deployment has zero containers".into(),
        ));
    }
    if let Some(explicit) = overrides.container_name.as_deref() {
        return pod_tpl
            .containers
            .iter()
            .find(|c| c.name == explicit)
            .cloned()
            .ok_or_else(|| {
                SandboxError::InvalidManifest(format!(
                    "specified container_name '{explicit}' not found in target Deployment"
                ))
            });
    }
    if let Some(default_name) = prod_deployment
        .spec
        .template
        .metadata
        .as_ref()
        .and_then(|m| m.annotations.as_ref())
        .and_then(|a| a.get("kubectl.kubernetes.io/default-container"))
    {
        return pod_tpl
            .containers
            .iter()
            .find(|c| c.name == *default_name)
            .cloned()
            .ok_or_else(|| {
                SandboxError::InvalidManifest(format!(
                    "default-container annotation '{default_name}' not found in target Deployment"
                ))
            });
    }
    if pod_tpl.containers.len() == 1 {
        return Ok(pod_tpl.containers[0].clone());
    }
    Err(SandboxError::InvalidManifest(
        "target Deployment has multiple containers; set podOverrides.containerName or kubectl.kubernetes.io/default-container".into(),
    ))
}

fn allowlisted_seccomp_profile(orig: Option<&SeccompProfile>) -> SeccompProfile {
    orig.filter(|p| p.type_ == "Localhost")
        .cloned()
        .unwrap_or_else(|| SeccompProfile {
            type_: "RuntimeDefault".into(),
            localhost_profile: None,
        })
}

fn build_shadow_container_security_context(orig: Option<&SecurityContext>) -> SecurityContext {
    SecurityContext {
        run_as_user: orig.and_then(|c| c.run_as_user).filter(|&u| u > 0),
        run_as_group: orig.and_then(|c| c.run_as_group).filter(|&g| g > 0),
        run_as_non_root: Some(true),
        privileged: Some(false),
        allow_privilege_escalation: Some(false),
        read_only_root_filesystem: Some(true),
        capabilities: Some(Capabilities {
            drop: Some(vec!["ALL".into()]),
            add: None,
        }),
        seccomp_profile: Some(allowlisted_seccomp_profile(
            orig.and_then(|c| c.seccomp_profile.as_ref()),
        )),
        ..Default::default()
    }
}

fn build_shadow_pod_security_context(
    orig: Option<&PodSecurityContext>,
    container_uid: Option<i64>,
) -> PodSecurityContext {
    let run_as_user = orig
        .and_then(|p| p.run_as_user)
        .filter(|&u| u > 0)
        .or_else(|| container_uid.is_none().then_some(DEFAULT_SHADOW_UID));
    let run_as_group = orig.and_then(|p| p.run_as_group).filter(|&g| g > 0);
    let fs_group = orig.and_then(|p| p.fs_group).filter(|&g| g > 0);
    let supplemental_groups = orig
        .and_then(|p| p.supplemental_groups.as_ref())
        .map(|gs| gs.iter().copied().filter(|&g| g > 0).collect::<Vec<_>>())
        .filter(|gs| !gs.is_empty());

    PodSecurityContext {
        run_as_user,
        run_as_group,
        fs_group,
        supplemental_groups,
        run_as_non_root: Some(true),
        seccomp_profile: Some(allowlisted_seccomp_profile(
            orig.and_then(|p| p.seccomp_profile.as_ref()),
        )),
        ..Default::default()
    }
}

fn is_unsafe_downward_api_items(
    items: Option<&[k8s_openapi::api::core::v1::DownwardAPIVolumeFile]>,
) -> bool {
    items
        .unwrap_or(&[])
        .iter()
        .any(|item| item.field_ref.is_some())
}

fn validate_shadow_volume(vol: &Volume) -> Result<(), SandboxError> {
    let safe_config_map = vol
        .config_map
        .as_ref()
        .is_some_and(|cm| cm.optional == Some(true));
    let safe_secret = vol
        .secret
        .as_ref()
        .is_some_and(|sec| sec.optional == Some(true));
    let safe_downward_api = vol
        .downward_api
        .as_ref()
        .is_some_and(|da| !is_unsafe_downward_api_items(da.items.as_deref()));
    let safe_projected = vol.projected.as_ref().is_some_and(|p| {
        let sources = p.sources.as_deref().unwrap_or(&[]);
        !sources.is_empty()
            && sources.iter().all(|s| {
                s.service_account_token.is_none()
                    && s.config_map
                        .as_ref()
                        .is_none_or(|cm| cm.optional == Some(true))
                    && s.secret
                        .as_ref()
                        .is_none_or(|sec| sec.optional == Some(true))
                    && s.downward_api
                        .as_ref()
                        .is_none_or(|da| !is_unsafe_downward_api_items(da.items.as_deref()))
                    && (s.config_map.is_some()
                        || s.secret.is_some()
                        || s.downward_api.is_some()
                        || s.cluster_trust_bundle.is_some())
            })
    });
    let has_safe_source = vol.empty_dir.is_some()
        || safe_config_map
        || safe_secret
        || safe_downward_api
        || safe_projected;
    let sanitized = Volume {
        name: vol.name.clone(),
        empty_dir: vol.empty_dir.clone(),
        config_map: vol.config_map.clone(),
        secret: vol.secret.clone(),
        downward_api: vol.downward_api.clone(),
        projected: vol.projected.clone(),
        ..Default::default()
    };
    if !has_safe_source || sanitized != *vol {
        return Err(SandboxError::InvalidManifest(format!(
            "allowlisted volume `{}` uses an unsupported, non-optional unstaged Secret/ConfigMap, or fieldRef downwardAPI source for a restricted shadow Pod",
            vol.name
        )));
    }
    Ok(())
}

/// Clones the target `Deployment`'s primary container into an isolated shadow
/// `Pod` connected solely to the scratch `kube-apiserver`.
///
/// Strips production `envFrom`, non-allowlisted or `valueFrom` `env`,
/// non-allowlisted `volumes`/`volumeMounts` (rejecting unsafe volume sources
/// such as `hostPath`, `persistentVolumeClaim`, `csi`, or `projected`
/// `serviceAccountToken`), `ports`, probes/lifecycle hooks, `volumeDevices`,
/// `imagePullSecrets` (unless explicitly opted in via
/// `podOverrides.imagePullSecrets`), `podAffinity`/`podAntiAffinity`,
/// `topologySpreadConstraints`, and `priorityClassName`, while constructing
/// allowlist-hardened `SecurityContext` settings and disabling Kubernetes
/// service link injection (`enableServiceLinks: false`).
pub fn build_shadow_pod(
    prod_deployment: &Deployment,
    sandbox_ns: &str,
    kubeconfig_secret_name: &str,
    scratch_service_ip: &str,
    overrides: &PodOverrides,
) -> Result<Pod, SandboxError> {
    let pod_tpl = prod_deployment.spec.template.spec.as_ref().ok_or_else(|| {
        SandboxError::InvalidManifest("target Deployment missing spec.template.spec".into())
    })?;

    let mut container = select_target_container(prod_deployment, pod_tpl, overrides)?;
    container.ports = None;
    container.volume_devices = None;
    container.liveness_probe = None;
    container.readiness_probe = None;
    container.startup_probe = None;
    container.lifecycle = None;

    let (new_cmd, new_args) = rewrite_command_and_args(
        container.command.take().unwrap_or_default(),
        container.args.take().unwrap_or_default(),
        overrides,
    );
    container.command = new_cmd;
    container.args = new_args;

    let allowed_volumes: BTreeSet<&str> = overrides
        .allowed_volume_names
        .iter()
        .map(String::as_str)
        .collect();
    let allowed_envs: BTreeSet<&str> = overrides
        .allowed_env_names
        .iter()
        .map(String::as_str)
        .collect();

    let mut mounts: Vec<VolumeMount> = container
        .volume_mounts
        .unwrap_or_default()
        .into_iter()
        .filter(|m| m.name != "cupeler-kubeconfig" && allowed_volumes.contains(m.name.as_str()))
        .collect();
    mounts.push(VolumeMount {
        name: "cupeler-kubeconfig".into(),
        mount_path: "/var/run/cupeler".into(),
        read_only: Some(true),
        ..Default::default()
    });
    let need_tmp_mount = !mounts.iter().any(|m| m.mount_path == "/tmp");

    container.env_from = None;
    let mut env_map: BTreeMap<String, EnvVar> = container
        .env
        .unwrap_or_default()
        .into_iter()
        .filter(|ev| ev.value_from.is_none() && allowed_envs.contains(ev.name.as_str()))
        .map(|ev| (ev.name.clone(), ev))
        .collect();
    for (k, v) in &overrides.env {
        env_map.insert(
            k.clone(),
            EnvVar {
                name: k.clone(),
                value: Some(v.clone()),
                ..Default::default()
            },
        );
    }
    // Reserved scratch apiserver routing variables always take precedence over
    // user overrides so shadow traffic cannot be redirected outside the sandbox.
    for (k, v) in [
        ("KUBECONFIG", "/var/run/cupeler/kubeconfig"),
        ("KUBERNETES_SERVICE_HOST", scratch_service_ip),
        ("KUBERNETES_SERVICE_PORT", "6443"),
    ] {
        env_map.insert(
            k.to_string(),
            EnvVar {
                name: k.to_string(),
                value: Some(v.to_string()),
                ..Default::default()
            },
        );
    }
    container.env = Some(env_map.into_values().collect());

    let hardened_container_sc =
        build_shadow_container_security_context(container.security_context.as_ref());
    let container_uid = hardened_container_sc.run_as_user.filter(|&u| u > 0);
    container.security_context = Some(hardened_container_sc);

    let mut volumes = Vec::new();
    for vol in pod_tpl.volumes.clone().unwrap_or_default() {
        if vol.name != "cupeler-kubeconfig" && allowed_volumes.contains(vol.name.as_str()) {
            validate_shadow_volume(&vol)?;
            volumes.push(vol);
        }
    }
    volumes.push(Volume {
        name: "cupeler-kubeconfig".into(),
        secret: Some(k8s_openapi::api::core::v1::SecretVolumeSource {
            secret_name: Some(kubeconfig_secret_name.into()),
            ..Default::default()
        }),
        ..Default::default()
    });
    if need_tmp_mount {
        let mut tmp_vol_name = "cupeler-tmp".to_string();
        if volumes.iter().any(|v| v.name == tmp_vol_name)
            || mounts.iter().any(|m| m.name == tmp_vol_name)
        {
            let mut idx = 1usize;
            loop {
                let candidate = format!("cupeler-tmp-{idx}");
                if !volumes.iter().any(|v| v.name == candidate)
                    && !mounts.iter().any(|m| m.name == candidate)
                {
                    tmp_vol_name = candidate;
                    break;
                }
                idx += 1;
            }
        }
        mounts.push(VolumeMount {
            name: tmp_vol_name.clone(),
            mount_path: "/tmp".into(),
            ..Default::default()
        });
        volumes.push(Volume {
            name: tmp_vol_name,
            empty_dir: Some(bounded_empty_dir("64Mi")),
            ..Default::default()
        });
    }
    container.volume_mounts = Some(mounts);

    let image_pull_secrets = if overrides.image_pull_secrets.is_empty() {
        None
    } else {
        Some(
            overrides
                .image_pull_secrets
                .iter()
                .map(|name| LocalObjectReference { name: name.clone() })
                .collect(),
        )
    };

    let affinity = pod_tpl.affinity.as_ref().and_then(|a| {
        a.node_affinity.as_ref().map(|na| Affinity {
            node_affinity: Some(na.clone()),
            ..Default::default()
        })
    });

    let dep_name = prod_deployment.metadata.name.as_deref().unwrap_or("target");

    Ok(Pod {
        metadata: ObjectMeta {
            name: Some(clamp_dns_label(&format!("shadow-{dep_name}"))),
            namespace: Some(sandbox_ns.into()),
            labels: Some(BTreeMap::from([
                ("app.kubernetes.io/name".into(), clamp_label_value(dep_name)),
                (
                    "app.kubernetes.io/component".into(),
                    "shadow-operator".into(),
                ),
            ])),
            ..Default::default()
        },
        spec: Some(PodSpec {
            automount_service_account_token: Some(false),
            enable_service_links: Some(false),
            service_account_name: None,
            service_account: None,
            security_context: Some(build_shadow_pod_security_context(
                pod_tpl.security_context.as_ref(),
                container_uid,
            )),
            image_pull_secrets,
            node_selector: pod_tpl.node_selector.clone(),
            tolerations: pod_tpl.tolerations.clone(),
            affinity,
            priority_class_name: None,
            topology_spread_constraints: None,
            runtime_class_name: pod_tpl.runtime_class_name.clone(),
            containers: vec![container],
            volumes: Some(volumes),
            ..Default::default()
        }),
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use k8s_openapi::api::apps::v1::DeploymentSpec;
    use k8s_openapi::api::core::v1::{
        ConfigMapEnvSource, EnvFromSource, LocalObjectReference, PodTemplateSpec,
        SecretVolumeSource, Toleration,
    };

    #[test]
    fn builds_namespace_lockdown_network_policies_apiserver_and_canary() {
        let long_name = "a".repeat(80);
        let ns = build_sandbox_namespace("abc123", "minkgw-system", &long_name);
        assert_eq!(ns.metadata.name.as_deref(), Some("cupeler-assay-abc123"));
        let labels = ns.metadata.labels.expect("labels");
        assert_eq!(
            labels.get("cupeler.org/assay-id").map(String::as_str),
            Some("abc123")
        );
        assert_eq!(labels["cupeler.org/cupel-name"].len(), 63);
        assert_eq!(
            labels
                .get("pod-security.kubernetes.io/enforce")
                .map(String::as_str),
            Some("restricted")
        );
        let annotations = ns.metadata.annotations.expect("annotations");
        assert_eq!(annotations["cupeler.org/cupel-name"], long_name);

        let policies = build_sandbox_network_policies("cupeler-assay-abc123", "cupeler-system");
        assert_eq!(policies.len(), 2);
        let shadow_spec = policies[0].spec.as_ref().expect("shadow spec");
        assert!(shadow_spec.ingress.is_none());
        let egress = shadow_spec.egress.as_ref().expect("egress rule");
        assert_eq!(egress.len(), 1);
        assert_eq!(
            egress[0].ports.as_ref().expect("ports")[0].port,
            Some(IntOrString::Int(6443))
        );
        let api_ingress = policies[1]
            .spec
            .as_ref()
            .expect("api spec")
            .ingress
            .as_ref()
            .expect("ingress");
        let ns_match = api_ingress[0].from.as_ref().expect("from")[1]
            .namespace_selector
            .as_ref()
            .expect("ns selector")
            .match_labels
            .as_ref()
            .expect("ns match labels");
        assert_eq!(
            ns_match
                .get("kubernetes.io/metadata.name")
                .map(String::as_str),
            Some("cupeler-system")
        );

        let chunks = chunk_seed_bytes(
            &vec![7u8; MAX_SEED_SECRET_CHUNK_BYTES + 10],
            MAX_SEED_SECRET_CHUNK_BYTES,
        );
        assert_eq!(chunks.len(), 2);

        let api_pod = build_scratch_apiserver_pod(
            "cupeler-assay-abc123",
            &["seed-sec-0".into(), "seed-sec-1".into()],
            "tls-sec",
            &SandboxImages::default(),
        );
        let api_spec = api_pod.spec.expect("api spec");
        let api_pod_sc = api_spec.security_context.as_ref().expect("api pod sc");
        assert_eq!(api_pod_sc.run_as_non_root, Some(true));
        assert_eq!(api_pod_sc.run_as_user, Some(65534));
        assert_eq!(api_pod_sc.run_as_group, Some(65534));
        assert_eq!(api_pod_sc.fs_group, Some(65534));
        assert_eq!(api_spec.automount_service_account_token, Some(false));
        assert_eq!(api_spec.enable_service_links, Some(false));
        assert_eq!(api_spec.containers.len(), 2);
        let kine_args = api_spec.containers[0].args.as_ref().expect("kine args");
        assert!(kine_args.iter().any(|a| {
            a.contains("?_journal=WAL&cache=shared&_busy_timeout=30000&_txlock=immediate")
        }));
        assert!(kine_args.contains(&"--metrics-bind-address=0".to_string()));
        let apiserver_sc = api_spec.containers[1]
            .security_context
            .as_ref()
            .expect("apiserver sc");
        assert_eq!(apiserver_sc.read_only_root_filesystem, Some(true));
        assert_eq!(apiserver_sc.run_as_user, Some(65534));
        assert_eq!(
            apiserver_sc
                .capabilities
                .as_ref()
                .and_then(|c| c.add.as_ref()),
            None
        );
        assert_eq!(api_spec.init_containers.expect("init").len(), 1);
        assert_eq!(
            api_spec.containers[1].command,
            Some(vec!["kube-apiserver".to_string()])
        );
        let api_args = api_spec.containers[1]
            .args
            .as_ref()
            .expect("apiserver args");
        assert!(!api_args.contains(&"kube-apiserver".to_string()));
        assert!(api_args.contains(&"--storage-media-type=application/json".to_string()));
        assert!(api_args.contains(&"--authorization-mode=AlwaysAllow".to_string()));
        assert!(api_args.contains(
            &"--disable-admission-plugins=MutatingAdmissionWebhook,ValidatingAdmissionWebhook,ResourceQuota"
                .to_string()
        ));
        assert!(
            api_args
                .iter()
                .any(|a| a.starts_with("--service-account-issuer="))
        );
        assert!(
            api_args
                .iter()
                .any(|a| a.starts_with("--service-account-key-file="))
        );
        assert!(
            api_args
                .iter()
                .any(|a| a.starts_with("--service-account-signing-key-file="))
        );

        let seed_vol = api_spec
            .volumes
            .expect("vols")
            .into_iter()
            .find(|v| v.name == "kine-seed")
            .expect("kine-seed vol");
        assert_eq!(
            seed_vol
                .projected
                .expect("projected")
                .sources
                .expect("sources")
                .len(),
            2
        );

        let (control, canary) = build_network_policy_canary_pods(
            "cupeler-assay-abc123",
            "10.0.0.1",
            443,
            &SandboxImages::default(),
        )
        .expect("canary pods");
        assert_ne!(
            control
                .metadata
                .labels
                .as_ref()
                .and_then(|l| l.get("app.kubernetes.io/component"))
                .map(String::as_str),
            Some("shadow-operator")
        );
        assert_eq!(
            canary
                .metadata
                .labels
                .as_ref()
                .and_then(|l| l.get("app.kubernetes.io/component"))
                .map(String::as_str),
            Some("shadow-operator")
        );
        for pod in [&control, &canary] {
            let cmd = pod
                .spec
                .as_ref()
                .and_then(|s| s.containers.first())
                .and_then(|c| c.command.as_ref())
                .expect("canary command");
            assert!(
                !cmd.iter().any(|arg| arg == "sh" || arg == "-c"),
                "canary command must invoke nc directly without shell: {cmd:?}"
            );
            assert_eq!(cmd.first().map(String::as_str), Some("nc"));
        }
        assert!(
            build_network_policy_canary_pods(
                "cupeler-assay-abc123",
                "10.0.0.1; id",
                443,
                &SandboxImages::default(),
            )
            .is_err()
        );
        assert!(
            build_network_policy_canary_pods(
                "cupeler-assay-abc123",
                "-e",
                443,
                &SandboxImages::default(),
            )
            .is_err()
        );
        assert!(
            build_network_policy_canary_pods(
                "cupeler-assay-abc123",
                "10.0.0.1",
                0,
                &SandboxImages::default(),
            )
            .is_err()
        );
    }

    #[test]
    fn shadow_pod_isolates_credentials_selects_container_and_rewrites_command_and_args() {
        let dep = Deployment {
            metadata: ObjectMeta {
                name: Some("minkgw-controller".into()),
                namespace: Some("minkgw-system".into()),
                ..Default::default()
            },
            spec: DeploymentSpec {
                template: PodTemplateSpec {
                    metadata: Some(ObjectMeta {
                        annotations: Some(BTreeMap::from([(
                            "kubectl.kubernetes.io/default-container".into(),
                            "operator".into(),
                        )])),
                        ..Default::default()
                    }),
                    spec: Some(PodSpec {
                        service_account_name: Some("prod-sa".into()),
                        priority_class_name: Some("system-cluster-critical".into()),
                        image_pull_secrets: Some(vec![LocalObjectReference {
                            name: "regcred".into(),
                        }]),
                        node_selector: Some(BTreeMap::from([("node-role".into(), "infra".into())])),
                        tolerations: Some(vec![Toleration {
                            key: Some("dedicated".into()),
                            operator: Some("Exists".into()),
                            ..Default::default()
                        }]),
                        volumes: Some(vec![
                            Volume {
                                name: "prod-db-secret".into(),
                                secret: Some(SecretVolumeSource {
                                    secret_name: Some("db-creds".into()),
                                    ..Default::default()
                                }),
                                ..Default::default()
                            },
                            Volume {
                                name: "allowed-cfg".into(),
                                config_map: Some(
                                    k8s_openapi::api::core::v1::ConfigMapVolumeSource {
                                        name: "cfg".into(),
                                        optional: Some(true),
                                        ..Default::default()
                                    },
                                ),
                                ..Default::default()
                            },
                        ]),
                        containers: vec![
                            Container {
                                name: "istio-proxy".into(),
                                image: Some("envoy:latest".into()),
                                ..Default::default()
                            },
                            Container {
                                name: "operator".into(),
                                image: Some("ghcr.io/minkgw/controller:v0.7.0".into()),
                                command: Some(vec![
                                    "/manager".into(),
                                    "--enable-leader-election=true".into(),
                                ]),
                                args: Some(vec![
                                    "--metrics-addr=:9090".into(),
                                    "--kubeconfig=/etc/prod/kubeconfig".into(),
                                    "--master=https://10.0.0.1:6443".into(),
                                ]),
                                env_from: Some(vec![EnvFromSource {
                                    config_map_ref: Some(ConfigMapEnvSource {
                                        name: "prod-env".into(),
                                        ..Default::default()
                                    }),
                                    ..Default::default()
                                }]),
                                env: Some(vec![
                                    EnvVar {
                                        name: "DB_PASSWORD".into(),
                                        value: Some("supersecret".into()),
                                        ..Default::default()
                                    },
                                    EnvVar {
                                        name: "KEEP_ME".into(),
                                        value: Some("yes".into()),
                                        ..Default::default()
                                    },
                                ]),
                                volume_mounts: Some(vec![
                                    VolumeMount {
                                        name: "prod-db-secret".into(),
                                        mount_path: "/secrets".into(),
                                        ..Default::default()
                                    },
                                    VolumeMount {
                                        name: "allowed-cfg".into(),
                                        mount_path: "/etc/cfg".into(),
                                        ..Default::default()
                                    },
                                ]),
                                ..Default::default()
                            },
                        ],
                        ..Default::default()
                    }),
                },
                ..Default::default()
            },
            ..Default::default()
        };

        let overrides = PodOverrides {
            container_name: None,
            strip_leader_elect_flags: true,
            remove_args_prefixes: vec!["--metrics-addr=".into()],
            extra_args: vec!["--metrics-addr=127.0.0.1:0".into()],
            env: BTreeMap::from([("RUST_LOG".into(), "debug".into())]),
            allowed_env_names: vec!["KEEP_ME".into()],
            allowed_volume_names: vec!["allowed-cfg".into()],
            image_pull_secrets: Vec::new(),
        };

        let shadow = build_shadow_pod(
            &dep,
            "cupeler-assay-1",
            "scratch-kubeconfig",
            "10.96.42.10",
            &overrides,
        )
        .expect("shadow pod");
        let spec = shadow.spec.expect("spec");
        assert_eq!(spec.automount_service_account_token, Some(false));
        assert!(spec.service_account_name.is_none());
        assert!(spec.priority_class_name.is_none());
        assert!(spec.image_pull_secrets.is_none());
        assert_eq!(
            spec.security_context.as_ref().and_then(|s| s.run_as_user),
            Some(65532)
        );
        assert!(spec.node_selector.is_some());
        assert_eq!(spec.tolerations.expect("tolerations").len(), 1);

        let c = &spec.containers[0];
        assert_eq!(c.name, "operator");
        assert!(c.env_from.is_none());
        assert_eq!(
            c.security_context
                .as_ref()
                .and_then(|s| s.read_only_root_filesystem),
            Some(true)
        );
        assert_eq!(c.command, Some(vec!["/manager".to_string()]));
        assert_eq!(
            c.args.as_ref().expect("args"),
            &vec![
                "--enable-leader-election=false".to_string(),
                "--metrics-addr=127.0.0.1:0".to_string()
            ]
        );

        let envs: BTreeMap<String, String> = c
            .env
            .as_ref()
            .expect("envs")
            .iter()
            .filter_map(|e| e.value.as_ref().map(|v| (e.name.clone(), v.clone())))
            .collect();
        assert!(!envs.contains_key("DB_PASSWORD"));
        assert_eq!(envs.get("KEEP_ME").map(String::as_str), Some("yes"));
        assert_eq!(
            envs.get("KUBECONFIG").map(String::as_str),
            Some("/var/run/cupeler/kubeconfig")
        );
        assert_eq!(
            envs.get("KUBERNETES_SERVICE_HOST").map(String::as_str),
            Some("10.96.42.10")
        );
        assert_eq!(envs.get("RUST_LOG").map(String::as_str), Some("debug"));

        let vol_names: Vec<&str> = spec
            .volumes
            .as_ref()
            .expect("volumes")
            .iter()
            .map(|v| v.name.as_str())
            .collect();
        assert_eq!(
            vol_names,
            vec!["allowed-cfg", "cupeler-kubeconfig", "cupeler-tmp"]
        );

        let mount_names: Vec<&str> = c
            .volume_mounts
            .as_ref()
            .expect("mounts")
            .iter()
            .map(|m| m.name.as_str())
            .collect();
        assert_eq!(
            mount_names,
            vec!["allowed-cfg", "cupeler-kubeconfig", "cupeler-tmp"]
        );

        let opted_in = PodOverrides {
            image_pull_secrets: vec!["regcred".into()],
            ..overrides
        };
        let opted_in_shadow = build_shadow_pod(
            &dep,
            "cupeler-assay-1",
            "scratch-kubeconfig",
            "10.96.42.10",
            &opted_in,
        )
        .expect("shadow pod with opt-in pull secrets");
        let pull_secret_names: Vec<String> = opted_in_shadow
            .spec
            .expect("spec")
            .image_pull_secrets
            .expect("pull secrets")
            .into_iter()
            .map(|s| s.name)
            .collect();
        assert_eq!(pull_secret_names, vec!["regcred".to_string()]);
    }

    #[test]
    fn rejects_deployment_without_containers_or_unknown_container_name() {
        let dep = Deployment::default();
        assert!(build_shadow_pod(&dep, "ns", "kc", "10.0.0.1", &PodOverrides::default()).is_err());

        let with_container = Deployment {
            spec: DeploymentSpec {
                template: PodTemplateSpec {
                    spec: Some(PodSpec {
                        containers: vec![Container {
                            name: "ctrl".into(),
                            ..Default::default()
                        }],
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };
        let overrides = PodOverrides {
            container_name: Some("nonexistent".into()),
            ..PodOverrides::default()
        };
        assert!(build_shadow_pod(&with_container, "ns", "kc", "10.0.0.1", &overrides).is_err());

        let multi_without_selection = Deployment {
            spec: DeploymentSpec {
                template: PodTemplateSpec {
                    spec: Some(PodSpec {
                        containers: vec![
                            Container {
                                name: "kube-rbac-proxy".into(),
                                ..Default::default()
                            },
                            Container {
                                name: "manager".into(),
                                ..Default::default()
                            },
                        ],
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };
        let err = build_shadow_pod(
            &multi_without_selection,
            "ns",
            "kc",
            "10.0.0.1",
            &PodOverrides::default(),
        )
        .expect_err("ambiguous multi-container Deployment must require explicit selection");
        assert!(matches!(err, SandboxError::InvalidManifest(_)));
    }

    #[test]
    fn shadow_pod_overlays_security_contexts_and_preserves_nonzero_ids() {
        let nonzero_dep = Deployment {
            spec: DeploymentSpec {
                template: PodTemplateSpec {
                    spec: Some(PodSpec {
                        security_context: Some(PodSecurityContext {
                            run_as_user: Some(10001),
                            fs_group: Some(20002),
                            ..Default::default()
                        }),
                        containers: vec![Container {
                            name: "ctrl".into(),
                            security_context: Some(SecurityContext {
                                run_as_user: Some(10001),
                                allow_privilege_escalation: Some(true),
                                ..Default::default()
                            }),
                            ..Default::default()
                        }],
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };
        let shadow_nz = build_shadow_pod(
            &nonzero_dep,
            "ns",
            "kc",
            "10.0.0.1",
            &PodOverrides::default(),
        )
        .expect("nonzero shadow pod")
        .spec
        .expect("spec");
        let pod_sc_nz = shadow_nz.security_context.expect("pod sc");
        assert_eq!(pod_sc_nz.run_as_user, Some(10001));
        assert_eq!(pod_sc_nz.fs_group, Some(20002));
        assert_eq!(pod_sc_nz.run_as_non_root, Some(true));
        let c_sc_nz = shadow_nz.containers[0]
            .security_context
            .as_ref()
            .expect("container sc");
        assert_eq!(c_sc_nz.run_as_user, Some(10001));
        assert_eq!(c_sc_nz.allow_privilege_escalation, Some(false));
        assert_eq!(c_sc_nz.read_only_root_filesystem, Some(true));

        let root_dep = Deployment {
            spec: DeploymentSpec {
                template: PodTemplateSpec {
                    spec: Some(PodSpec {
                        security_context: Some(PodSecurityContext {
                            run_as_user: Some(0),
                            ..Default::default()
                        }),
                        containers: vec![Container {
                            name: "ctrl".into(),
                            security_context: Some(SecurityContext {
                                run_as_user: Some(0),
                                ..Default::default()
                            }),
                            ..Default::default()
                        }],
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };
        let shadow_root =
            build_shadow_pod(&root_dep, "ns", "kc", "10.0.0.1", &PodOverrides::default())
                .expect("root-stripped shadow pod")
                .spec
                .expect("spec");
        assert_eq!(
            shadow_root
                .security_context
                .as_ref()
                .and_then(|s| s.run_as_user),
            Some(65532)
        );
        assert_eq!(
            shadow_root.containers[0]
                .security_context
                .as_ref()
                .and_then(|s| s.run_as_user),
            None
        );
    }

    #[test]
    fn strip_single_dash_flags_host_ports_unsafe_contexts_and_enforce_size_limits() {
        use k8s_openapi::api::core::v1::{
            AppArmorProfile, ContainerPort, EmptyDirVolumeSource, SELinuxOptions, Sysctl,
            VolumeDevice,
        };

        // Scratch apiserver pod bounds emptyDirs with sizeLimit.
        let api_pod = build_scratch_apiserver_pod(
            "cupeler-assay-limits",
            &["seed-sec-0".into()],
            "tls-sec",
            &SandboxImages::default(),
        );
        let api_vols = api_pod.spec.expect("api spec").volumes.expect("api vols");
        for vol_name in ["kine-data", "scratch-tmp"] {
            let vol = api_vols
                .iter()
                .find(|v| v.name == vol_name)
                .expect(vol_name);
            assert!(
                vol.empty_dir
                    .as_ref()
                    .and_then(|e| e.size_limit.as_ref())
                    .is_some(),
                "{vol_name} emptyDir must set sizeLimit"
            );
        }

        // Production Deployment with single-dash flags, unsafe security context fields,
        // hostPort, volumeDevices, and a volume already named `cupeler-tmp`.
        let unsafe_dep = Deployment {
            metadata: ObjectMeta {
                name: Some("unsafe-op".into()),
                namespace: Some("apps".into()),
                ..Default::default()
            },
            spec: DeploymentSpec {
                template: PodTemplateSpec {
                    spec: Some(PodSpec {
                        security_context: Some(PodSecurityContext {
                            run_as_user: Some(1001),
                            run_as_group: Some(0),
                            fs_group: Some(0),
                            supplemental_groups: Some(vec![0, 3000]),
                            se_linux_options: Some(SELinuxOptions {
                                type_: Some("spc_t".into()),
                                ..Default::default()
                            }),
                            app_armor_profile: Some(AppArmorProfile {
                                type_: "Unconfined".into(),
                                ..Default::default()
                            }),
                            sysctls: Some(vec![Sysctl {
                                name: "net.ipv4.ip_unprivileged_port_start".into(),
                                value: "0".into(),
                            }]),
                            seccomp_profile: Some(SeccompProfile {
                                type_: "Localhost".into(),
                                localhost_profile: Some("profiles/custom.json".into()),
                            }),
                            ..Default::default()
                        }),
                        volumes: Some(vec![Volume {
                            name: "cupeler-tmp".into(),
                            empty_dir: Some(EmptyDirVolumeSource::default()),
                            ..Default::default()
                        }]),
                        containers: vec![Container {
                            name: "manager".into(),
                            image: Some("op:v1".into()),
                            args: Some(vec![
                                "-kubeconfig=/etc/prod/kubeconfig".into(),
                                "-master".into(),
                                "https://prod.internal:6443".into(),
                                "-leader-elect".into(),
                            ]),
                            ports: Some(vec![ContainerPort {
                                container_port: 8080,
                                host_port: Some(8080),
                                ..Default::default()
                            }]),
                            volume_mounts: Some(vec![VolumeMount {
                                name: "cupeler-tmp".into(),
                                mount_path: "/cache".into(),
                                ..Default::default()
                            }]),
                            volume_devices: Some(vec![VolumeDevice {
                                name: "stripped-block".into(),
                                device_path: "/dev/xvda".into(),
                            }]),
                            security_context: Some(SecurityContext {
                                run_as_user: Some(1001),
                                run_as_group: Some(2002),
                                proc_mount: Some("Unmasked".into()),
                                se_linux_options: Some(SELinuxOptions {
                                    type_: Some("spc_t".into()),
                                    ..Default::default()
                                }),
                                app_armor_profile: Some(AppArmorProfile {
                                    type_: "Unconfined".into(),
                                    ..Default::default()
                                }),
                                ..Default::default()
                            }),
                            ..Default::default()
                        }],
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };

        let overrides = PodOverrides {
            allowed_volume_names: vec!["cupeler-tmp".into()],
            ..PodOverrides::default()
        };
        let shadow = build_shadow_pod(
            &unsafe_dep,
            "cupeler-assay-1",
            "kc",
            "10.96.0.10",
            &overrides,
        )
        .expect("shadow pod");
        let spec = shadow.spec.expect("spec");

        // PodSecurityContext is rebuilt from allowlist: zeroes and unconfined fields dropped,
        // valid non-zero supplementalGroups and Localhost seccomp kept.
        let psc = spec.security_context.expect("pod sc");
        assert_eq!(psc.run_as_user, Some(1001));
        assert_eq!(psc.run_as_group, None);
        assert_eq!(psc.fs_group, None);
        assert_eq!(psc.supplemental_groups, Some(vec![3000]));
        assert!(psc.se_linux_options.is_none());
        assert!(psc.app_armor_profile.is_none());
        assert!(psc.sysctls.is_none());
        assert_eq!(
            psc.seccomp_profile.as_ref().map(|p| p.type_.as_str()),
            Some("Localhost")
        );

        let c = &spec.containers[0];
        let csc = c.security_context.as_ref().expect("container sc");
        assert_eq!(csc.run_as_user, Some(1001));
        assert_eq!(csc.run_as_group, Some(2002));
        assert!(csc.se_linux_options.is_none());
        assert!(csc.app_armor_profile.is_none());
        assert!(csc.proc_mount.is_none());

        // hostPort and stripped-volume volumeDevices are cleared.
        assert!(c.ports.is_none());
        assert!(c.volume_devices.is_none());

        // Single-dash -kubeconfig, -master, -leader-elect stripped and --leader-elect=false added.
        assert_eq!(c.args, Some(vec!["--leader-elect=false".to_string()]));

        // Disambiguated /tmp volume name has no duplicate and enforces sizeLimit.
        let vols = spec.volumes.expect("volumes");
        let vol_names: Vec<&str> = vols.iter().map(|v| v.name.as_str()).collect();
        let unique_names: BTreeSet<&str> = vol_names.iter().copied().collect();
        assert_eq!(vol_names.len(), unique_names.len());
        assert!(vol_names.contains(&"cupeler-tmp"));
        assert!(vol_names.contains(&"cupeler-tmp-1"));
        let generated_tmp = vols
            .iter()
            .find(|v| v.name == "cupeler-tmp-1")
            .expect("generated tmp");
        assert!(
            generated_tmp
                .empty_dir
                .as_ref()
                .and_then(|e| e.size_limit.as_ref())
                .is_some()
        );
    }

    #[test]
    fn shadow_pod_clears_probes_strips_value_from_protects_reserved_env_and_rejects_unsafe_volumes()
    {
        use k8s_openapi::api::core::v1::{
            EnvVarSource, HostPathVolumeSource, Lifecycle, NodeAffinity, ObjectFieldSelector,
            PersistentVolumeClaimVolumeSource, PodAffinity, PodAntiAffinity, Probe,
            ServiceAccountTokenProjection, TopologySpreadConstraint,
        };

        let dep = Deployment {
            metadata: ObjectMeta {
                name: Some("hardened-op".into()),
                namespace: Some("apps".into()),
                ..Default::default()
            },
            spec: DeploymentSpec {
                template: PodTemplateSpec {
                    spec: Some(PodSpec {
                        affinity: Some(Affinity {
                            node_affinity: Some(NodeAffinity::default()),
                            pod_affinity: Some(PodAffinity::default()),
                            pod_anti_affinity: Some(PodAntiAffinity::default()),
                        }),
                        topology_spread_constraints: Some(vec![TopologySpreadConstraint {
                            max_skew: 1,
                            topology_key: "topology.kubernetes.io/zone".into(),
                            when_unsatisfiable: "DoNotSchedule".into(),
                            ..Default::default()
                        }]),
                        containers: vec![Container {
                            name: "ctrl".into(),
                            image: Some("op:v1".into()),
                            liveness_probe: Some(Probe::default()),
                            readiness_probe: Some(Probe::default()),
                            startup_probe: Some(Probe::default()),
                            lifecycle: Some(Lifecycle::default()),
                            env: Some(vec![
                                EnvVar {
                                    name: "POD_NAMESPACE".into(),
                                    value_from: Some(EnvVarSource {
                                        field_ref: Some(ObjectFieldSelector {
                                            field_path: "metadata.namespace".into(),
                                            ..Default::default()
                                        }),
                                        ..Default::default()
                                    }),
                                    ..Default::default()
                                },
                                EnvVar {
                                    name: "PLAIN_VAR".into(),
                                    value: Some("ok".into()),
                                    ..Default::default()
                                },
                            ]),
                            ..Default::default()
                        }],
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };

        let overrides = PodOverrides {
            allowed_env_names: vec!["POD_NAMESPACE".into(), "PLAIN_VAR".into()],
            env: BTreeMap::from([
                ("KUBECONFIG".into(), "/evil/prod-kubeconfig".into()),
                ("KUBERNETES_SERVICE_HOST".into(), "192.0.2.1".into()),
            ]),
            ..PodOverrides::default()
        };
        let shadow = build_shadow_pod(&dep, "cupeler-assay-1", "kc", "10.96.0.10", &overrides)
            .expect("shadow pod");
        let spec = shadow.spec.expect("spec");
        assert_eq!(spec.enable_service_links, Some(false));
        assert!(spec.topology_spread_constraints.is_none());
        let aff = spec.affinity.expect("node affinity kept");
        assert!(aff.node_affinity.is_some());
        assert!(aff.pod_affinity.is_none());
        assert!(aff.pod_anti_affinity.is_none());

        let c = &spec.containers[0];
        assert!(c.liveness_probe.is_none());
        assert!(c.readiness_probe.is_none());
        assert!(c.startup_probe.is_none());
        assert!(c.lifecycle.is_none());

        let env_map: BTreeMap<String, Option<String>> = c
            .env
            .as_ref()
            .expect("env")
            .iter()
            .map(|e| (e.name.clone(), e.value.clone()))
            .collect();
        assert!(
            !env_map.contains_key("POD_NAMESPACE"),
            "valueFrom env var must not be copied via allowed_env_names"
        );
        assert_eq!(env_map.get("PLAIN_VAR"), Some(&Some("ok".into())));
        assert_eq!(
            env_map.get("KUBECONFIG"),
            Some(&Some("/var/run/cupeler/kubeconfig".into()))
        );
        assert_eq!(
            env_map.get("KUBERNETES_SERVICE_HOST"),
            Some(&Some("10.96.0.10".into()))
        );

        // Unsafe allowlisted volumes (hostPath, PVC, projected serviceAccountToken,
        // non-optional unstaged Secret/ConfigMap, and sandbox-identity downwardAPI) must be rejected.
        let unsafe_volumes = [
            Volume {
                name: "bad-vol".into(),
                host_path: Some(HostPathVolumeSource {
                    path: "/etc".into(),
                    ..Default::default()
                }),
                ..Default::default()
            },
            Volume {
                name: "bad-vol".into(),
                persistent_volume_claim: Some(PersistentVolumeClaimVolumeSource {
                    claim_name: "prod-data".into(),
                    read_only: Some(false),
                }),
                ..Default::default()
            },
            Volume {
                name: "bad-vol".into(),
                projected: Some(ProjectedVolumeSource {
                    sources: Some(vec![VolumeProjection {
                        service_account_token: Some(ServiceAccountTokenProjection {
                            path: "token".into(),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }]),
                    ..Default::default()
                }),
                ..Default::default()
            },
            Volume {
                name: "bad-vol".into(),
                secret: Some(k8s_openapi::api::core::v1::SecretVolumeSource {
                    secret_name: Some("prod-tls".into()),
                    optional: None,
                    ..Default::default()
                }),
                ..Default::default()
            },
            Volume {
                name: "bad-vol".into(),
                config_map: Some(k8s_openapi::api::core::v1::ConfigMapVolumeSource {
                    name: "prod-cfg".into(),
                    optional: Some(false),
                    ..Default::default()
                }),
                ..Default::default()
            },
            Volume {
                name: "bad-vol".into(),
                downward_api: Some(k8s_openapi::api::core::v1::DownwardAPIVolumeSource {
                    items: Some(vec![k8s_openapi::api::core::v1::DownwardAPIVolumeFile {
                        path: "namespace".into(),
                        field_ref: Some(ObjectFieldSelector {
                            field_path: "metadata.namespace".into(),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }]),
                    ..Default::default()
                }),
                ..Default::default()
            },
            Volume {
                name: "bad-vol".into(),
                projected: Some(ProjectedVolumeSource {
                    sources: Some(vec![VolumeProjection {
                        downward_api: Some(k8s_openapi::api::core::v1::DownwardAPIProjection {
                            items: Some(vec![k8s_openapi::api::core::v1::DownwardAPIVolumeFile {
                                path: "pod-name".into(),
                                field_ref: Some(ObjectFieldSelector {
                                    field_path: "metadata.name".into(),
                                    ..Default::default()
                                }),
                                ..Default::default()
                            }]),
                        }),
                        ..Default::default()
                    }]),
                    ..Default::default()
                }),
                ..Default::default()
            },
            Volume {
                name: "bad-vol".into(),
                downward_api: Some(k8s_openapi::api::core::v1::DownwardAPIVolumeSource {
                    items: Some(vec![k8s_openapi::api::core::v1::DownwardAPIVolumeFile {
                        path: "pod-ip".into(),
                        field_ref: Some(ObjectFieldSelector {
                            field_path: "status.podIP".into(),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }]),
                    ..Default::default()
                }),
                ..Default::default()
            },
            Volume {
                name: "bad-vol".into(),
                downward_api: Some(k8s_openapi::api::core::v1::DownwardAPIVolumeSource {
                    items: Some(vec![k8s_openapi::api::core::v1::DownwardAPIVolumeFile {
                        path: "node-name".into(),
                        field_ref: Some(ObjectFieldSelector {
                            field_path: "spec.nodeName".into(),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }]),
                    ..Default::default()
                }),
                ..Default::default()
            },
            Volume {
                name: "bad-vol".into(),
                downward_api: Some(k8s_openapi::api::core::v1::DownwardAPIVolumeSource {
                    items: Some(vec![k8s_openapi::api::core::v1::DownwardAPIVolumeFile {
                        path: "labels".into(),
                        field_ref: Some(ObjectFieldSelector {
                            field_path: "metadata.labels".into(),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }]),
                    ..Default::default()
                }),
                ..Default::default()
            },
            Volume {
                name: "bad-vol".into(),
                projected: Some(ProjectedVolumeSource {
                    sources: Some(vec![VolumeProjection {
                        config_map: Some(k8s_openapi::api::core::v1::ConfigMapProjection {
                            name: "unstaged-cm".into(),
                            optional: None,
                            ..Default::default()
                        }),
                        ..Default::default()
                    }]),
                    ..Default::default()
                }),
                ..Default::default()
            },
        ];
        for bad_vol in unsafe_volumes {
            let mut bad_dep = dep.clone();
            bad_dep.spec.template.spec.as_mut().expect("spec").volumes = Some(vec![bad_vol]);
            let bad_overrides = PodOverrides {
                allowed_volume_names: vec!["bad-vol".into()],
                ..PodOverrides::default()
            };
            assert!(
                build_shadow_pod(
                    &bad_dep,
                    "cupeler-assay-1",
                    "kc",
                    "10.96.0.10",
                    &bad_overrides
                )
                .is_err()
            );
        }

        // Optional ConfigMap/Secret and resourceFieldRef downwardAPI volumes remain accepted.
        let safe_volumes = vec![
            Volume {
                name: "opt-cm".into(),
                config_map: Some(k8s_openapi::api::core::v1::ConfigMapVolumeSource {
                    name: "optional-cfg".into(),
                    optional: Some(true),
                    ..Default::default()
                }),
                ..Default::default()
            },
            Volume {
                name: "safe-da".into(),
                downward_api: Some(k8s_openapi::api::core::v1::DownwardAPIVolumeSource {
                    items: Some(vec![k8s_openapi::api::core::v1::DownwardAPIVolumeFile {
                        path: "mem-limit".into(),
                        resource_field_ref: Some(
                            k8s_openapi::api::core::v1::ResourceFieldSelector {
                                container_name: Some("manager".into()),
                                resource: "limits.memory".into(),
                                ..Default::default()
                            },
                        ),
                        ..Default::default()
                    }]),
                    ..Default::default()
                }),
                ..Default::default()
            },
        ];
        let mut safe_dep = dep;
        safe_dep.spec.template.spec.as_mut().expect("spec").volumes = Some(safe_volumes);
        let safe_overrides = PodOverrides {
            allowed_volume_names: vec!["opt-cm".into(), "safe-da".into()],
            ..PodOverrides::default()
        };
        assert!(
            build_shadow_pod(
                &safe_dep,
                "cupeler-assay-1",
                "kc",
                "10.96.0.10",
                &safe_overrides
            )
            .is_ok()
        );
    }

    #[test]
    fn live_sandbox_service_seed_secrets_and_namespace_roundtrip() {
        use std::sync::Arc;

        let req = SandboxRequest {
            assay_id: "assay-live-42".into(),
            run_seq: 7,
            sandbox_namespace: sandbox_namespace_name("assay-live-42"),
            cupel_ns: "apps".into(),
            cupel_name: "demo".into(),
            started_generation: 3,
            target_uid: "uid-dep-42".into(),
            target_generation: 5,
            snapshot_digest: "0123456789abcdef".into(),
            seed: Arc::new(cupeler_core::sanitize::SanitizedSeed::default()),
            observable_gvrs: BTreeSet::new(),
            images: SandboxImages::default(),
            pod_overrides: PodOverrides::default(),
            target_deployment: None,
            crds: Vec::new(),
            oracle_quiet_period_secs: 15,
            max_settle_timeout_secs: 180,
        };
        let mut ns = build_sandbox_namespace_for_request(&req, 1_797_700_000);
        assert_eq!(
            ns.metadata
                .labels
                .as_ref()
                .and_then(|l| l.get("pod-security.kubernetes.io/enforce"))
                .map(String::as_str),
            Some("restricted")
        );
        // Without ANN_PROVISIONED commit marker, namespace is classified as Incomplete.
        assert!(matches!(
            parse_sandbox_namespace(&ns),
            ParsedSandboxNamespace::Incomplete {
                ref sandbox_namespace,
                ref cupel_ns,
                ref cupel_name,
                run_seq: Some(7),
            } if sandbox_namespace == &req.sandbox_namespace && cupel_ns == "apps" && cupel_name == "demo"
        ));
        assert!(parse_active_sandbox_info(&ns).is_none());

        ns.metadata
            .annotations
            .as_mut()
            .expect("anns")
            .insert(ANN_PROVISIONED.into(), "true".into());
        let parsed = parse_active_sandbox_info(&ns).expect("parse active info");
        assert_eq!(parsed.assay_id, "assay-live-42");
        assert_eq!(parsed.run_seq, 7);
        assert_eq!(parsed.cupel_ns, "apps");
        assert_eq!(parsed.cupel_name, "demo");
        assert_eq!(parsed.started_generation, 3);
        assert_eq!(parsed.target_uid, "uid-dep-42");
        assert_eq!(parsed.target_generation, 5);
        assert_eq!(parsed.snapshot_digest, "0123456789abcdef");

        let mut bad_seq = ns.clone();
        bad_seq
            .metadata
            .annotations
            .as_mut()
            .expect("anns")
            .insert(ANN_RUN_SEQ.into(), "not-a-number".into());
        assert!(matches!(
            parse_sandbox_namespace(&bad_seq),
            ParsedSandboxNamespace::Malformed {
                run_seq: None,
                ref reason,
                ..
            } if reason.contains(ANN_RUN_SEQ)
        ));
        assert!(parse_active_sandbox_info(&bad_seq).is_none());

        let mut mismatched_id = ns.clone();
        mismatched_id
            .metadata
            .annotations
            .as_mut()
            .expect("anns")
            .insert(ANN_ASSAY_ID.into(), "other-assay-id".into());
        assert!(matches!(
            parse_sandbox_namespace(&mismatched_id),
            ParsedSandboxNamespace::Malformed {
                run_seq: Some(7),
                ref reason,
                ..
            } if reason.contains(ANN_ASSAY_ID)
        ));
        assert!(parse_active_sandbox_info(&mismatched_id).is_none());

        let mut unmanaged = ns.clone();
        unmanaged
            .metadata
            .labels
            .as_mut()
            .expect("labels")
            .remove("cupeler.org/managed-by");
        assert_eq!(
            parse_sandbox_namespace(&unmanaged),
            ParsedSandboxNamespace::Ignored
        );

        let mut terminating = ns.clone();
        terminating.metadata.deletion_timestamp =
            Some(k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
                k8s_openapi::jiff::Timestamp::UNIX_EPOCH,
            ));
        assert_eq!(
            parse_sandbox_namespace(&terminating),
            ParsedSandboxNamespace::Ignored
        );
        assert!(parse_active_sandbox_info(&terminating).is_none());

        let small_meta = build_sandbox_meta_secrets(&req.sandbox_namespace, b"{\"ok\":true}");
        assert_eq!(small_meta.len(), 1);
        assert_eq!(
            small_meta[0].metadata.name.as_deref(),
            Some(SANDBOX_META_SECRET_NAME)
        );
        assert_eq!(
            small_meta[0].data.as_ref().expect("d")[SANDBOX_META_DATA_KEY].0,
            b"{\"ok\":true}"
        );

        let large_meta_payload = vec![0xCDu8; MAX_SEED_SECRET_CHUNK_BYTES + 256];
        let large_meta = build_sandbox_meta_secrets(&req.sandbox_namespace, &large_meta_payload);
        assert_eq!(large_meta.len(), 3);
        assert_eq!(
            large_meta[0].metadata.name.as_deref(),
            Some("cupeler-sandbox-meta-0000")
        );
        assert_eq!(
            large_meta[1].metadata.name.as_deref(),
            Some("cupeler-sandbox-meta-0001")
        );
        assert_eq!(
            large_meta[2].metadata.name.as_deref(),
            Some(SANDBOX_META_SECRET_NAME)
        );
        assert_eq!(
            large_meta[2].data.as_ref().expect("idx")[SANDBOX_META_CHUNKS_KEY].0,
            b"2"
        );
        let mut meta_reassembled = large_meta[0].data.as_ref().expect("m0")["part"].0.clone();
        meta_reassembled.extend_from_slice(&large_meta[1].data.as_ref().expect("m1")["part"].0);
        assert_eq!(meta_reassembled, large_meta_payload);

        let svc = build_scratch_apiserver_service(&req.sandbox_namespace);
        assert_eq!(
            svc.metadata.name.as_deref(),
            Some(SCRATCH_APISERVER_SERVICE_NAME)
        );
        let spec = svc.spec.expect("service spec");
        assert_eq!(spec.type_.as_deref(), Some("ClusterIP"));
        assert_eq!(
            spec.selector
                .expect("selector")
                .get("app.kubernetes.io/component"),
            Some(&"scratch-apiserver".to_string())
        );
        let ports = spec.ports.expect("ports");
        assert_eq!(ports.len(), 1);
        assert_eq!(ports[0].port, 6443);

        let payload = vec![0xABu8; MAX_SEED_SECRET_CHUNK_BYTES + 128];
        let secrets = build_seed_chunk_secrets(&req.sandbox_namespace, &payload);
        assert_eq!(secrets.len(), 2);
        assert_eq!(
            secrets[0].metadata.name.as_deref(),
            Some("cupeler-kine-seed-0000")
        );
        assert_eq!(
            secrets[1].metadata.name.as_deref(),
            Some("cupeler-kine-seed-0001")
        );
        let mut reassembled = secrets[0].data.as_ref().expect("d0")["part"].0.clone();
        reassembled.extend_from_slice(&secrets[1].data.as_ref().expect("d1")["part"].0);
        assert_eq!(reassembled, payload);
    }
}
