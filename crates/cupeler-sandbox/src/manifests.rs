//! Kubernetes manifest builders for ephemeral assay sandboxes:
//! isolated `Namespace`, default-deny egress `NetworkPolicy`, scratch
//! `kube-apiserver` + `kine` Pod, and cloned shadow operator Pod with
//! `--leader-elect` overrides.

use std::collections::{BTreeMap, BTreeSet};

use cupeler_types::{PodOverrides, SandboxImages};
use k8s_openapi::api::apps::v1::Deployment;
use k8s_openapi::api::core::v1::{
    Capabilities, Container, EnvVar, KeyToPath, LocalObjectReference, Namespace, Pod,
    PodSecurityContext, PodSpec, ProjectedVolumeSource, ResourceRequirements, SeccompProfile,
    SecretProjection, SecurityContext, Volume, VolumeMount, VolumeProjection,
};
use k8s_openapi::api::networking::v1::{
    NetworkPolicy, NetworkPolicyEgressRule, NetworkPolicyIngressRule, NetworkPolicyPeer,
    NetworkPolicyPort, NetworkPolicySpec,
};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{LabelSelector, ObjectMeta};
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;

use crate::backend::SandboxError;

const LEADER_ELECT_FLAGS: &[&str] = &["--leader-elect", "--enable-leader-election"];
const KUBECONFIG_FLAGS: &[&str] = &["--kubeconfig", "--master"];
const SANDBOX_SCRATCH_UID_GID: i64 = 65534;
const DEFAULT_SHADOW_UID: i64 = 65532;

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

fn scratch_container_security_context(add_net_bind_service: bool) -> SecurityContext {
    SecurityContext {
        allow_privilege_escalation: Some(false),
        run_as_non_root: Some(true),
        run_as_user: Some(SANDBOX_SCRATCH_UID_GID),
        run_as_group: Some(SANDBOX_SCRATCH_UID_GID),
        read_only_root_filesystem: Some(true),
        capabilities: Some(Capabilities {
            drop: Some(vec!["ALL".into()]),
            add: add_net_bind_service.then(|| vec!["NET_BIND_SERVICE".into()]),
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

/// Builds the isolated `cupeler-assay-<assay_id>` [`Namespace`].
#[must_use]
pub fn build_sandbox_namespace(assay_id: &str, cupel_ns: &str, cupel_name: &str) -> Namespace {
    let mut labels = BTreeMap::new();
    labels.insert("cupeler.org/managed-by".into(), "cupeler".into());
    labels.insert("cupeler.org/assay-id".into(), clamp_label_value(assay_id));
    labels.insert(
        "cupeler.org/cupel-namespace".into(),
        clamp_label_value(cupel_ns),
    );
    labels.insert(
        "cupeler.org/cupel-name".into(),
        clamp_label_value(cupel_name),
    );

    let annotations = BTreeMap::from([
        ("cupeler.org/assay-id".into(), assay_id.into()),
        ("cupeler.org/cupel-namespace".into(), cupel_ns.into()),
        ("cupeler.org/cupel-name".into(), cupel_name.into()),
    ]);

    Namespace {
        metadata: ObjectMeta {
            name: Some(clamp_dns_label(&format!("cupeler-assay-{assay_id}"))),
            labels: Some(labels),
            annotations: Some(annotations),
            ..Default::default()
        },
        ..Default::default()
    }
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
                security_context: Some(scratch_container_security_context(false)),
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
            security_context: Some(scratch_pod_security_context()),
            init_containers: Some(vec![Container {
                name: "copy-kine-seed".into(),
                image: Some(images.kine_image.clone()),
                command: Some(vec![
                    "sh".into(),
                    "-c".into(),
                    "cat /seed/part-* > /var/lib/kine/state.db".into(),
                ]),
                security_context: Some(scratch_container_security_context(false)),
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
                        "--endpoint=sqlite:///var/lib/kine/state.db".into(),
                    ]),
                    security_context: Some(scratch_container_security_context(false)),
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
                    args: Some(vec![
                        "kube-apiserver".into(),
                        "--etcd-servers=http://127.0.0.1:2379".into(),
                        "--storage-media-type=application/json".into(),
                        "--authorization-mode=AlwaysAllow".into(),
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
                    security_context: Some(scratch_container_security_context(true)),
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
                    empty_dir: Some(Default::default()),
                    ..Default::default()
                },
                Volume {
                    name: "scratch-tmp".into(),
                    empty_dir: Some(Default::default()),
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

fn filter_flag_slice(
    items: Vec<String>,
    overrides: &PodOverrides,
    matched_leader_flag: &mut Option<&'static str>,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;

    while i < items.len() {
        let item = &items[i];

        if overrides.strip_leader_elect_flags
            && let Some(&flag) = LEADER_ELECT_FLAGS
                .iter()
                .find(|f| item == *f || item.starts_with(&format!("{f}=")))
        {
            *matched_leader_flag = Some(flag);
            if item == flag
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

        if let Some(&kc_flag) = KUBECONFIG_FLAGS
            .iter()
            .find(|f| item == *f || item.starts_with(&format!("{f}=")))
        {
            if item == kc_flag && items.get(i + 1).is_some_and(|next| !next.starts_with('-')) {
                i += 2;
                continue;
            }
            i += 1;
            continue;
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

    if let Some(flag) = matched_leader_flag {
        let already_overridden = overrides
            .extra_args
            .iter()
            .any(|a| a.starts_with(&format!("{flag}=")));
        if !already_overridden {
            new_args.push(format!("{flag}=false"));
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

fn overlay_shadow_container_security_context(orig: Option<&SecurityContext>) -> SecurityContext {
    let mut ctx = orig.cloned().unwrap_or_default();
    if ctx.run_as_user == Some(0) {
        ctx.run_as_user = None;
    }
    ctx.run_as_non_root = Some(true);
    ctx.privileged = Some(false);
    ctx.allow_privilege_escalation = Some(false);
    ctx.read_only_root_filesystem = Some(true);
    ctx.capabilities = Some(Capabilities {
        drop: Some(vec!["ALL".into()]),
        add: None,
    });
    if ctx
        .seccomp_profile
        .as_ref()
        .is_none_or(|p| p.type_ != "Localhost")
    {
        ctx.seccomp_profile = Some(SeccompProfile {
            type_: "RuntimeDefault".into(),
            localhost_profile: None,
        });
    }
    ctx
}

fn overlay_shadow_pod_security_context(
    orig: Option<&PodSecurityContext>,
    container_uid: Option<i64>,
) -> PodSecurityContext {
    let mut ctx = orig.cloned().unwrap_or_default();
    if ctx.run_as_user == Some(0) {
        ctx.run_as_user = None;
    }
    if ctx.run_as_user.is_none() && container_uid.is_none() {
        ctx.run_as_user = Some(DEFAULT_SHADOW_UID);
    }
    ctx.run_as_non_root = Some(true);
    if ctx
        .seccomp_profile
        .as_ref()
        .is_none_or(|p| p.type_ != "Localhost")
    {
        ctx.seccomp_profile = Some(SeccompProfile {
            type_: "RuntimeDefault".into(),
            localhost_profile: None,
        });
    }
    ctx
}

/// Clones the target `Deployment`'s primary container into an isolated shadow
/// `Pod` connected solely to the scratch `kube-apiserver`.
///
/// Strips production `envFrom`, non-allowlisted `env`, non-allowlisted
/// `volumes`/`volumeMounts`, `imagePullSecrets` (unless explicitly opted in via
/// `podOverrides.imagePullSecrets`), and `priorityClassName`, while overlaying
/// hardened non-root security settings onto any non-zero UID/fsGroup from the
/// target workload.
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
        .filter(|m| allowed_volumes.contains(m.name.as_str()))
        .collect();
    mounts.push(VolumeMount {
        name: "cupeler-kubeconfig".into(),
        mount_path: "/var/run/cupeler".into(),
        read_only: Some(true),
        ..Default::default()
    });
    let need_tmp_mount = !mounts.iter().any(|m| m.mount_path == "/tmp");
    if need_tmp_mount {
        mounts.push(VolumeMount {
            name: "cupeler-tmp".into(),
            mount_path: "/tmp".into(),
            ..Default::default()
        });
    }
    container.volume_mounts = Some(mounts);

    container.env_from = None;
    let mut env_map: BTreeMap<String, EnvVar> = container
        .env
        .unwrap_or_default()
        .into_iter()
        .filter(|ev| allowed_envs.contains(ev.name.as_str()))
        .map(|ev| (ev.name.clone(), ev))
        .collect();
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
    container.env = Some(env_map.into_values().collect());

    let overlaid_container_sc =
        overlay_shadow_container_security_context(container.security_context.as_ref());
    let container_uid = overlaid_container_sc.run_as_user.filter(|&u| u > 0);
    container.security_context = Some(overlaid_container_sc);

    let mut volumes: Vec<Volume> = pod_tpl
        .volumes
        .clone()
        .unwrap_or_default()
        .into_iter()
        .filter(|v| v.name != "cupeler-kubeconfig" && allowed_volumes.contains(v.name.as_str()))
        .collect();
    volumes.push(Volume {
        name: "cupeler-kubeconfig".into(),
        secret: Some(k8s_openapi::api::core::v1::SecretVolumeSource {
            secret_name: Some(kubeconfig_secret_name.into()),
            ..Default::default()
        }),
        ..Default::default()
    });
    if need_tmp_mount {
        volumes.push(Volume {
            name: "cupeler-tmp".into(),
            empty_dir: Some(Default::default()),
            ..Default::default()
        });
    }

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
            service_account_name: None,
            service_account: None,
            security_context: Some(overlay_shadow_pod_security_context(
                pod_tpl.security_context.as_ref(),
                container_uid,
            )),
            image_pull_secrets,
            node_selector: pod_tpl.node_selector.clone(),
            tolerations: pod_tpl.tolerations.clone(),
            affinity: pod_tpl.affinity.clone(),
            priority_class_name: None,
            topology_spread_constraints: pod_tpl.topology_spread_constraints.clone(),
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
        assert_eq!(api_spec.containers.len(), 2);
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
            Some(&vec!["NET_BIND_SERVICE".to_string()])
        );
        assert_eq!(api_spec.init_containers.expect("init").len(), 1);
        let api_args = api_spec.containers[1]
            .args
            .as_ref()
            .expect("apiserver args");
        assert!(api_args.contains(&"--storage-media-type=application/json".to_string()));
        assert!(api_args.contains(&"--authorization-mode=AlwaysAllow".to_string()));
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
}
