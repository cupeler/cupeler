//! Kubernetes manifest builders for ephemeral assay sandboxes:
//! isolated `Namespace`, default-deny egress `NetworkPolicy`, scratch
//! `kube-apiserver` + `kine` Pod, and cloned shadow operator Pod with
//! `--leader-elect` overrides.

use std::collections::BTreeMap;

use cupeler_types::{PodOverrides, SandboxImages};
use k8s_openapi::api::apps::v1::Deployment;
use k8s_openapi::api::core::v1::{Container, EnvVar, Namespace, Pod, PodSpec, Volume, VolumeMount};
use k8s_openapi::api::networking::v1::{
    NetworkPolicy, NetworkPolicyEgressRule, NetworkPolicyIngressRule, NetworkPolicyPeer,
    NetworkPolicyPort, NetworkPolicySpec,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{LabelSelector, ObjectMeta};
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;

use crate::backend::SandboxError;

const LEADER_ELECT_FLAGS: &[&str] = &["--leader-elect", "--enable-leader-election"];

/// Builds the isolated `cupeler-assay-<assay_id>` [`Namespace`].
#[must_use]
pub fn build_sandbox_namespace(assay_id: &str, cupel_ns: &str, cupel_name: &str) -> Namespace {
    let mut labels = BTreeMap::new();
    labels.insert("cupeler.org/managed-by".into(), "cupeler".into());
    labels.insert("cupeler.org/assay-id".into(), assay_id.into());
    labels.insert("cupeler.org/cupel-namespace".into(), cupel_ns.into());
    labels.insert("cupeler.org/cupel-name".into(), cupel_name.into());

    Namespace {
        metadata: ObjectMeta {
            name: Some(format!("cupeler-assay-{assay_id}")),
            labels: Some(labels),
            ..Default::default()
        },
        ..Default::default()
    }
}

/// Builds strict default-deny `NetworkPolicy` manifests confining the shadow
/// operator strictly to TCP `6443` of the scratch `kube-apiserver` Pod.
#[must_use]
pub fn build_sandbox_network_policies(sandbox_ns: &str) -> Vec<NetworkPolicy> {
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
                        namespace_selector: Some(LabelSelector::default()),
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

/// Builds the disposable `kine` + `kube-apiserver` control-plane Pod for `sandbox_ns`.
#[must_use]
pub fn build_scratch_apiserver_pod(
    sandbox_ns: &str,
    seed_secret_name: &str,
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

    Pod {
        metadata: ObjectMeta {
            name: Some("scratch-apiserver".into()),
            namespace: Some(sandbox_ns.into()),
            labels: Some(labels),
            ..Default::default()
        },
        spec: Some(PodSpec {
            automount_service_account_token: Some(false),
            init_containers: Some(vec![Container {
                name: "copy-kine-seed".into(),
                image: Some(images.kine_image.clone()),
                command: Some(vec![
                    "sh".into(),
                    "-c".into(),
                    "cp /seed/state.db /var/lib/kine/state.db".into(),
                ]),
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
                    volume_mounts: Some(vec![VolumeMount {
                        name: "kine-data".into(),
                        mount_path: "/var/lib/kine".into(),
                        ..Default::default()
                    }]),
                    ..Default::default()
                },
                Container {
                    name: "kube-apiserver".into(),
                    image: Some(images.apiserver_image.clone()),
                    args: Some(vec![
                        "kube-apiserver".into(),
                        "--etcd-servers=http://127.0.0.1:2379".into(),
                        "--secure-port=6443".into(),
                        "--allow-privileged=false".into(),
                        "--service-cluster-ip-range=10.96.0.0/16".into(),
                        "--tls-cert-file=/var/run/cupeler-tls/tls.crt".into(),
                        "--tls-private-key-file=/var/run/cupeler-tls/tls.key".into(),
                        "--client-ca-file=/var/run/cupeler-tls/ca.crt".into(),
                    ]),
                    volume_mounts: Some(vec![VolumeMount {
                        name: "apiserver-tls".into(),
                        mount_path: "/var/run/cupeler-tls".into(),
                        read_only: Some(true),
                        ..Default::default()
                    }]),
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
                    name: "kine-seed".into(),
                    secret: Some(k8s_openapi::api::core::v1::SecretVolumeSource {
                        secret_name: Some(seed_secret_name.into()),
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

fn rewrite_container_args(existing: Vec<String>, overrides: &PodOverrides) -> Vec<String> {
    let mut out = Vec::new();
    let mut matched_leader_flag: Option<&str> = None;
    let mut i = 0;

    while i < existing.len() {
        let arg = &existing[i];

        if overrides.strip_leader_elect_flags
            && let Some(flag) = LEADER_ELECT_FLAGS
                .iter()
                .copied()
                .find(|f| arg == f || arg.starts_with(&format!("{f}=")))
        {
            matched_leader_flag = Some(flag);
            if arg == flag
                && existing
                    .get(i + 1)
                    .is_some_and(|next| next == "true" || next == "false")
            {
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }

        if overrides
            .remove_args_prefixes
            .iter()
            .any(|prefix| arg.starts_with(prefix))
        {
            i += 1;
            continue;
        }

        out.push(arg.clone());
        i += 1;
    }

    if let Some(flag) = matched_leader_flag {
        let already_overridden = overrides
            .extra_args
            .iter()
            .any(|a| a.starts_with(&format!("{flag}=")));
        if !already_overridden {
            out.push(format!("{flag}=false"));
        }
    }

    out.extend(overrides.extra_args.iter().cloned());
    out
}

/// Clones the target `Deployment`'s primary container into an isolated shadow
/// `Pod` connected solely to the scratch `kube-apiserver`.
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

    let mut container = pod_tpl.containers.first().cloned().ok_or_else(|| {
        SandboxError::InvalidManifest("target Deployment has zero containers".into())
    })?;

    let new_args = rewrite_container_args(container.args.unwrap_or_default(), overrides);
    container.args = if new_args.is_empty() {
        None
    } else {
        Some(new_args)
    };

    let mut mounts = container.volume_mounts.unwrap_or_default();
    mounts.push(VolumeMount {
        name: "cupeler-kubeconfig".into(),
        mount_path: "/var/run/cupeler".into(),
        read_only: Some(true),
        ..Default::default()
    });
    container.volume_mounts = Some(mounts);

    let mut env_map: BTreeMap<String, EnvVar> = container
        .env
        .unwrap_or_default()
        .into_iter()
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

    let mut volumes = pod_tpl.volumes.clone().unwrap_or_default();
    volumes.retain(|v| v.name != "cupeler-kubeconfig");
    volumes.push(Volume {
        name: "cupeler-kubeconfig".into(),
        secret: Some(k8s_openapi::api::core::v1::SecretVolumeSource {
            secret_name: Some(kubeconfig_secret_name.into()),
            ..Default::default()
        }),
        ..Default::default()
    });

    let dep_name = prod_deployment.metadata.name.as_deref().unwrap_or("target");

    Ok(Pod {
        metadata: ObjectMeta {
            name: Some(format!("shadow-{dep_name}")),
            namespace: Some(sandbox_ns.into()),
            labels: Some(BTreeMap::from([
                ("app.kubernetes.io/name".into(), dep_name.into()),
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
    use k8s_openapi::api::core::v1::PodTemplateSpec;

    #[test]
    fn builds_namespace_lockdown_network_policies_and_apiserver() {
        let ns = build_sandbox_namespace("abc123", "minkgw-system", "minkgw");
        assert_eq!(ns.metadata.name.as_deref(), Some("cupeler-assay-abc123"));
        let labels = ns.metadata.labels.expect("labels");
        assert_eq!(
            labels.get("cupeler.org/assay-id").map(String::as_str),
            Some("abc123")
        );

        let policies = build_sandbox_network_policies("cupeler-assay-abc123");
        assert_eq!(policies.len(), 2);
        let shadow_spec = policies[0].spec.as_ref().expect("shadow spec");
        assert!(shadow_spec.ingress.is_none());
        let egress = shadow_spec.egress.as_ref().expect("egress rule");
        assert_eq!(egress.len(), 1);
        assert_eq!(
            egress[0].ports.as_ref().expect("ports")[0].port,
            Some(IntOrString::Int(6443))
        );

        let api_pod = build_scratch_apiserver_pod(
            "cupeler-assay-abc123",
            "seed-sec",
            "tls-sec",
            &SandboxImages::default(),
        );
        let api_spec = api_pod.spec.expect("api spec");
        assert_eq!(api_spec.automount_service_account_token, Some(false));
        assert_eq!(api_spec.containers.len(), 2);
        assert_eq!(api_spec.init_containers.expect("init").len(), 1);
    }

    #[test]
    fn shadow_pod_isolates_credentials_and_rewrites_leader_election() {
        let dep = Deployment {
            metadata: ObjectMeta {
                name: Some("minkgw-controller".into()),
                namespace: Some("minkgw-system".into()),
                ..Default::default()
            },
            spec: DeploymentSpec {
                template: PodTemplateSpec {
                    spec: Some(PodSpec {
                        service_account_name: Some("prod-sa".into()),
                        containers: vec![Container {
                            name: "controller".into(),
                            image: Some("ghcr.io/minkgw/controller:v0.7.0".into()),
                            args: Some(vec![
                                "--leader-elect".into(),
                                "true".into(),
                                "--metrics-addr=:9090".into(),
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
            strip_leader_elect_flags: true,
            remove_args_prefixes: vec!["--metrics-addr=".into()],
            extra_args: vec!["--metrics-addr=127.0.0.1:0".into()],
            env: BTreeMap::from([("RUST_LOG".into(), "debug".into())]),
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

        let args = spec.containers[0].args.as_ref().expect("args");
        assert_eq!(
            args,
            &vec![
                "--leader-elect=false".to_string(),
                "--metrics-addr=127.0.0.1:0".to_string()
            ]
        );

        let envs: BTreeMap<String, String> = spec.containers[0]
            .env
            .as_ref()
            .expect("envs")
            .iter()
            .filter_map(|e| e.value.as_ref().map(|v| (e.name.clone(), v.clone())))
            .collect();
        assert_eq!(
            envs.get("KUBECONFIG").map(String::as_str),
            Some("/var/run/cupeler/kubeconfig")
        );
        assert_eq!(
            envs.get("KUBERNETES_SERVICE_HOST").map(String::as_str),
            Some("10.96.42.10")
        );
        assert_eq!(envs.get("RUST_LOG").map(String::as_str), Some("debug"));
    }

    #[test]
    fn rejects_deployment_without_containers() {
        let dep = Deployment::default();
        assert!(build_shadow_pod(&dep, "ns", "kc", "10.0.0.1", &PodOverrides::default()).is_err());
    }
}
