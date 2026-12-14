//! Auto-discovery of a target operator's watched input GVRs, candidate
//! output GVRs, controller-owned `.status` subresources, and SSA field managers.

use std::collections::BTreeSet;

use cupeler_types::{DiscoveryPolicy, GvrSelector};

use crate::snapshot::ClusterSnapshot;

/// Single RBAC policy rule bound to the target controller's `ServiceAccount`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RbacRule {
    /// Allowed API groups (`""` for core).
    pub api_groups: Vec<String>,
    /// Allowed resources (e.g., `"tcproutes"`, `"tcproutes/status"`).
    pub resources: Vec<String>,
    /// Allowed verbs (e.g., `"get"`, `"list"`, `"watch"`, `"patch"`).
    pub verbs: Vec<String>,
}

/// Introspected metadata for the target controller `Deployment`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControllerTargetInfo {
    /// Target workload `metadata.name`.
    pub deployment_name: String,
    /// Target workload `metadata.namespace`.
    pub namespace: String,
    /// `ServiceAccount` name mounted by the target workload.
    pub service_account: String,
    /// Primary container name.
    pub container_name: String,
    /// Container image reference.
    pub image: String,
    /// Container command-line arguments.
    pub args: Vec<String>,
    /// Aggregated RBAC rules granted to `service_account`.
    pub rbac_rules: Vec<RbacRule>,
}

/// Discovered input/output footprint for a target operator.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscoveredFootprint {
    /// Resources read/watched as inputs (`get`/`list`/`watch` + overrides).
    pub input_gvrs: BTreeSet<GvrSelector>,
    /// Resources potentially created/mutated (`create`/`update`/`patch`/`delete` + overrides).
    pub output_gvrs: BTreeSet<GvrSelector>,
    /// Resources whose `/status` subresource this controller writes.
    pub status_output_gvrs: BTreeSet<GvrSelector>,
    /// `metadata.managedFields[].manager` names attributed to this target.
    pub field_managers: BTreeSet<String>,
}

fn infer_version(group: &str, resource: &str, sample: &ClusterSnapshot) -> String {
    sample
        .objects
        .keys()
        .find(|k| k.gvr.group == group && k.gvr.resource == resource)
        .map_or_else(|| "v1".to_string(), |k| k.gvr.version.clone())
}

fn is_noise_resource(group: &str, resource: &str) -> bool {
    (group.is_empty() && resource == "events")
        || (group == "events.k8s.io" && resource == "events")
        || (group == "coordination.k8s.io" && resource == "leases")
}

fn has_read_verb(verbs: &[String]) -> bool {
    verbs
        .iter()
        .any(|v| matches!(v.as_str(), "get" | "list" | "watch" | "*"))
}

fn has_write_verb(verbs: &[String]) -> bool {
    verbs
        .iter()
        .any(|v| matches!(v.as_str(), "create" | "update" | "patch" | "delete" | "*"))
}

fn manager_matches_target(manager: &str, target: &ControllerTargetInfo) -> bool {
    let m = manager.to_ascii_lowercase();
    let candidates = [
        target.deployment_name.to_ascii_lowercase(),
        target.container_name.to_ascii_lowercase(),
        target.service_account.to_ascii_lowercase(),
    ];
    candidates
        .iter()
        .filter(|c| !c.is_empty())
        .any(|c| m == *c || m.starts_with(c.as_str()) || c.starts_with(m.as_str()))
}

/// Discovers input GVRs, output GVRs, `/status` outputs, and field managers
/// from RBAC rules, sample `managedFields`, and explicit [`DiscoveryPolicy`].
#[must_use]
pub fn discover_footprint(
    target: &ControllerTargetInfo,
    policy: &DiscoveryPolicy,
    sample: &ClusterSnapshot,
) -> DiscoveredFootprint {
    let mut fp = DiscoveredFootprint::default();

    for mgr in &policy.field_managers {
        if !mgr.is_empty() {
            fp.field_managers.insert(mgr.clone());
        }
    }
    if !target.deployment_name.is_empty() {
        fp.field_managers.insert(target.deployment_name.clone());
    }
    if !target.container_name.is_empty() {
        fp.field_managers.insert(target.container_name.clone());
    }
    if !target.service_account.is_empty() {
        fp.field_managers.insert(target.service_account.clone());
    }
    for name in &policy.controller_names {
        if !name.is_empty() {
            fp.field_managers.insert(name.clone());
        }
    }

    if policy.auto_rbac {
        for rule in &target.rbac_rules {
            let is_read = has_read_verb(&rule.verbs);
            let is_write = has_write_verb(&rule.verbs);
            for group in &rule.api_groups {
                if group == "*" {
                    continue;
                }
                for res in &rule.resources {
                    if res == "*" {
                        continue;
                    }
                    if let Some(base) = res.strip_suffix("/status") {
                        if is_write && !is_noise_resource(group, base) {
                            let ver = infer_version(group, base, sample);
                            fp.status_output_gvrs
                                .insert(GvrSelector::new(group, ver, base));
                        }
                        continue;
                    }
                    if res.contains('/') || is_noise_resource(group, res) {
                        continue;
                    }
                    let ver = infer_version(group, res, sample);
                    let gvr = GvrSelector::new(group, ver, res);
                    if is_read {
                        fp.input_gvrs.insert(gvr.clone());
                    }
                    if is_write {
                        fp.output_gvrs.insert(gvr);
                    }
                }
            }
        }
    }

    for obj in sample.objects.values() {
        for mgr in obj.managed_field_managers() {
            if manager_matches_target(&mgr, target) {
                fp.field_managers.insert(mgr);
            }
        }
    }

    for gvr in &policy.extra_input_gvrs {
        fp.input_gvrs.insert(gvr.clone());
    }
    for gvr in &policy.extra_output_gvrs {
        fp.output_gvrs.insert(gvr.clone());
    }

    fp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot::StoredObject;
    use cupeler_types::ObjectKey;
    use serde_json::json;

    #[test]
    fn discovers_inputs_outputs_status_and_field_managers_from_rbac() {
        let mut sample = ClusterSnapshot::default();
        let tcp_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
        sample.insert(StoredObject::new(
            ObjectKey::namespaced(tcp_gvr.clone(), "apps", "r"),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TCPRoute",
                "metadata": {
                    "name": "r",
                    "namespace": "apps",
                    "managedFields": [
                        {"manager": "minkgw-controller-ssa", "operation": "Apply"},
                        {"manager": "kubectl", "operation": "Apply"}
                    ]
                }
            }),
        ));

        let target = ControllerTargetInfo {
            deployment_name: "minkgw-controller".into(),
            namespace: "minkgw-system".into(),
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
                    verbs: vec!["patch".into(), "update".into()],
                },
                RbacRule {
                    api_groups: vec!["".into()],
                    resources: vec!["services".into(), "events".into()],
                    verbs: vec![
                        "get".into(),
                        "list".into(),
                        "watch".into(),
                        "create".into(),
                        "patch".into(),
                        "delete".into(),
                    ],
                },
                RbacRule {
                    api_groups: vec!["coordination.k8s.io".into()],
                    resources: vec!["leases".into()],
                    verbs: vec!["get".into(), "create".into(), "update".into()],
                },
            ],
        };

        let policy = DiscoveryPolicy {
            extra_input_gvrs: vec![GvrSelector::core("v1", "configmaps")],
            extra_output_gvrs: vec![GvrSelector::new("apps", "v1", "deployments")],
            field_managers: vec!["explicit-mgr".into()],
            ..DiscoveryPolicy::default()
        };

        let fp = discover_footprint(&target, &policy, &sample);
        assert!(fp.input_gvrs.contains(&tcp_gvr));
        assert!(
            fp.input_gvrs
                .contains(&GvrSelector::core("v1", "configmaps"))
        );
        assert!(
            fp.output_gvrs
                .contains(&GvrSelector::core("v1", "services"))
        );
        assert!(
            fp.output_gvrs
                .contains(&GvrSelector::new("apps", "v1", "deployments"))
        );
        assert!(fp.status_output_gvrs.contains(&tcp_gvr));
        assert!(!fp.input_gvrs.contains(&GvrSelector::core("v1", "events")));
        assert!(
            !fp.output_gvrs
                .contains(&GvrSelector::new("coordination.k8s.io", "v1", "leases"))
        );
        assert!(fp.field_managers.contains("minkgw-controller-ssa"));
        assert!(fp.field_managers.contains("explicit-mgr"));
        assert!(!fp.field_managers.contains("kubectl"));
    }

    #[test]
    fn auto_rbac_disabled_uses_only_explicit_overrides() {
        let target = ControllerTargetInfo {
            deployment_name: "op".into(),
            namespace: "ns".into(),
            service_account: "sa".into(),
            container_name: "op".into(),
            image: "op:latest".into(),
            args: vec![],
            rbac_rules: vec![RbacRule {
                api_groups: vec!["".into()],
                resources: vec!["secrets".into()],
                verbs: vec!["get".into(), "create".into()],
            }],
        };
        let policy = DiscoveryPolicy {
            auto_rbac: false,
            extra_input_gvrs: vec![GvrSelector::core("v1", "services")],
            ..DiscoveryPolicy::default()
        };
        let fp = discover_footprint(&target, &policy, &ClusterSnapshot::default());
        assert_eq!(fp.input_gvrs.len(), 1);
        assert!(fp.output_gvrs.is_empty());
    }
}
