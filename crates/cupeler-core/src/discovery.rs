//! Auto-discovery of a target operator's watched input GVRs, candidate
//! output GVRs, controller-owned `.status` subresources, and SSA field managers.

use std::collections::{BTreeMap, BTreeSet};

use cupeler_types::{AssayMode, CupelSpec, DiscoveryPolicy, GvrSelector};

use crate::ownership::is_noise_resource;
use crate::snapshot::ClusterSnapshot;

/// Single RBAC policy rule bound to the target controller's `ServiceAccount`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RbacRule {
    /// Allowed API groups (`""` for core).
    pub api_groups: Vec<String>,
    /// Allowed resources (e.g., `"tcproutes"`, `"tcproutes/status"`).
    pub resources: Vec<String>,
    /// Allowed verbs (e.g., `"get"`, `"list"`, `"watch"`, `"patch"`).
    pub verbs: Vec<String>,
    /// `None` for a `ClusterRoleBinding`, `Some(ns)` for a namespaced `RoleBinding`.
    pub namespace: Option<String>,
    /// Optional `resourceNames` restriction; empty means all names.
    pub resource_names: Vec<String>,
}

/// Introspected metadata for the target controller `Deployment`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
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
    /// Optional preferred API versions reported by API discovery (`(group, resource) -> version`).
    pub served_versions: BTreeMap<(String, String), String>,
}

impl ControllerTargetInfo {
    /// Returns `true` if the target workload's `ServiceAccount` RBAC grants any
    /// verb in `required_any_verb` on `gvr` (and optional `subresource`) within
    /// `object_ns` (`None` requires a cluster-scoped `ClusterRoleBinding` rule).
    #[must_use]
    pub fn allows_gvr(
        &self,
        gvr: &GvrSelector,
        object_ns: Option<&str>,
        required_any_verb: &[&str],
        subresource: Option<&str>,
    ) -> bool {
        let wanted_resource = match subresource {
            Some(sub) => format!("{}/{sub}", gvr.resource),
            None => gvr.resource.clone(),
        };
        let wildcard_subresource = subresource.map(|sub| format!("*/{sub}"));

        self.rbac_rules.iter().any(|rule| {
            let scope_ok = match (&rule.namespace, object_ns) {
                (None, _) => true,
                (Some(rns), Some(ons)) => rns == ons,
                (Some(_), None) => false,
            };
            if !scope_ok || !rule.resource_names.is_empty() {
                return false;
            }
            let group_ok = rule.api_groups.iter().any(|g| g == "*" || g == &gvr.group);
            let res_ok = rule.resources.iter().any(|r| {
                r == "*"
                    || *r == wanted_resource
                    || wildcard_subresource.as_ref().is_some_and(|w| r == w)
            });
            let verb_ok = required_any_verb
                .iter()
                .any(|req| rule.verbs.iter().any(|v| v == "*" || v == *req));
            group_ok && res_ok && verb_ok
        })
    }
}

/// Validates that any explicit discovery selectors/GVRs in `spec` stay within
/// the target controller's granted RBAC permissions.
pub fn validate_discovery_rbac(
    target: &ControllerTargetInfo,
    spec: &CupelSpec,
    cupel_ns: &str,
) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    let read_verbs = ["get", "list", "watch"];
    let write_verbs = ["create", "update", "patch", "delete", "deletecollection"];
    let delete_verbs = ["delete", "deletecollection"];

    for gvr in &spec.discovery.extra_input_gvrs {
        if !target.allows_gvr(gvr, Some(cupel_ns), &read_verbs, None) {
            errors.push(format!(
                "target ServiceAccount is not authorized to read extraInputGvr `{gvr}`"
            ));
        }
    }

    for gvr in &spec.discovery.extra_output_gvrs {
        if !target.allows_gvr(gvr, Some(cupel_ns), &write_verbs, None) {
            errors.push(format!(
                "target ServiceAccount is not authorized to write extraOutputGvr `{gvr}`"
            ));
        }
    }

    for sel in &spec.discovery.extra_child_selectors {
        let ns_scope = sel.namespace.as_deref();
        if !target.allows_gvr(&sel.gvr, ns_scope, &read_verbs, None) {
            errors.push(format!(
                "target ServiceAccount is not authorized to read extraChildSelector `{}` in scope {:?}",
                sel.gvr, sel.namespace
            ));
        }
        let needed_write = if spec.mode == AssayMode::Remediate {
            &delete_verbs[..]
        } else {
            &write_verbs[..]
        };
        if !target.allows_gvr(&sel.gvr, ns_scope, needed_write, None) {
            errors.push(format!(
                "target ServiceAccount is not authorized to mutate/delete extraChildSelector `{}` in scope {:?}",
                sel.gvr, sel.namespace
            ));
        }
    }

    for sel in &spec.discovery.recovery_evidence {
        let ns_scope = sel.namespace.as_deref();
        if !target.allows_gvr(&sel.gvr, ns_scope, &read_verbs, None) {
            errors.push(format!(
                "target ServiceAccount is not authorized to read recoveryEvidence `{}` in scope {:?}",
                sel.gvr, sel.namespace
            ));
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Discovered input/output footprint for a target operator.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscoveredFootprint {
    /// Resources read/watched as inputs (`get`/`list`/`watch` + overrides).
    pub input_gvrs: BTreeSet<GvrSelector>,
    /// Resources potentially created/mutated (`create`/`update`/`patch`/`delete`/`deletecollection` + overrides).
    pub output_gvrs: BTreeSet<GvrSelector>,
    /// Resources whose `/status` subresource this controller writes.
    pub status_output_gvrs: BTreeSet<GvrSelector>,
    /// Field managers explicitly configured via `spec.discovery.fieldManagers`.
    pub explicit_field_managers: BTreeSet<String>,
    /// Exact controller manager names used for Lease and quiescence attribution.
    pub target_managers: BTreeSet<String>,
    /// `true` if any RBAC rule carried a wildcard (`*`) that cannot be expanded offline.
    pub has_wildcard_rbac: bool,
    /// Number of skipped wildcard RBAC entries.
    pub skipped_wildcard_rules: usize,
}

fn infer_versions(
    group: &str,
    resource: &str,
    sample: &ClusterSnapshot,
    served_versions: &BTreeMap<(String, String), String>,
) -> Vec<String> {
    let observed: BTreeSet<String> = sample
        .objects
        .keys()
        .filter(|k| k.gvr.group == group && k.gvr.resource == resource)
        .map(|k| k.gvr.version.clone())
        .collect();
    if !observed.is_empty() {
        return observed.into_iter().collect();
    }
    if let Some(preferred) = served_versions.get(&(group.to_string(), resource.to_string())) {
        return vec![preferred.clone()];
    }
    vec!["v1".to_string()]
}

fn has_read_verb(verbs: &[String]) -> bool {
    verbs
        .iter()
        .any(|v| matches!(v.as_str(), "get" | "list" | "watch" | "*"))
}

fn has_write_verb(verbs: &[String]) -> bool {
    verbs.iter().any(|v| {
        matches!(
            v.as_str(),
            "create" | "update" | "patch" | "delete" | "deletecollection" | "*"
        )
    })
}

/// Discovers input GVRs, output GVRs, `/status` outputs, and field managers
/// from RBAC rules, API discovery versions, and explicit [`DiscoveryPolicy`].
#[must_use]
pub fn discover_footprint(
    target: &ControllerTargetInfo,
    policy: &DiscoveryPolicy,
    sample: &ClusterSnapshot,
) -> DiscoveredFootprint {
    let mut fp = DiscoveredFootprint::default();

    for mgr in &policy.field_managers {
        if !mgr.is_empty() {
            fp.explicit_field_managers.insert(mgr.clone());
            fp.target_managers.insert(mgr.clone());
        }
    }
    if !target.deployment_name.is_empty() {
        fp.target_managers.insert(target.deployment_name.clone());
    }
    if !target.service_account.is_empty() {
        fp.target_managers.insert(target.service_account.clone());
    }
    // Generic kubebuilder container name `"manager"` is shared across unrelated
    // operators and must never be used to identify this specific target.
    if !target.container_name.is_empty() && target.container_name != "manager" {
        fp.target_managers.insert(target.container_name.clone());
    }
    for name in &policy.controller_names {
        if !name.is_empty() {
            fp.target_managers.insert(name.clone());
        }
    }

    if policy.auto_rbac {
        for rule in &target.rbac_rules {
            if !rule.resource_names.is_empty() {
                continue;
            }
            let is_read = has_read_verb(&rule.verbs);
            let is_write = has_write_verb(&rule.verbs);
            for group in &rule.api_groups {
                if group == "*" {
                    fp.has_wildcard_rbac = true;
                    fp.skipped_wildcard_rules += 1;
                    continue;
                }
                for res in &rule.resources {
                    if res == "*" || res == "*/status" {
                        fp.has_wildcard_rbac = true;
                        fp.skipped_wildcard_rules += 1;
                        continue;
                    }
                    if let Some(base) = res.strip_suffix("/status") {
                        if is_write && !is_noise_resource(group, base) {
                            for ver in infer_versions(group, base, sample, &target.served_versions)
                            {
                                fp.status_output_gvrs
                                    .insert(GvrSelector::new(group, ver, base));
                            }
                        }
                        continue;
                    }
                    if res.contains('/') || is_noise_resource(group, res) {
                        continue;
                    }
                    for ver in infer_versions(group, res, sample, &target.served_versions) {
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
    use cupeler_types::{ChildSelector, CupelSpec, ObjectKey, TargetRef};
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
            container_name: "manager".into(),
            image: "ghcr.io/minkgw/controller:v0.7.0".into(),
            args: vec!["--leader-elect=true".into()],
            served_versions: BTreeMap::from([(
                ("gateway.networking.k8s.io".into(), "gateways".into()),
                "v1beta1".into(),
            )]),
            rbac_rules: vec![
                RbacRule {
                    api_groups: vec!["gateway.networking.k8s.io".into()],
                    resources: vec!["gateways".into(), "tcproutes".into()],
                    verbs: vec!["get".into(), "list".into(), "watch".into()],
                    ..Default::default()
                },
                RbacRule {
                    api_groups: vec!["gateway.networking.k8s.io".into()],
                    resources: vec!["tcproutes/status".into()],
                    verbs: vec!["patch".into(), "update".into()],
                    ..Default::default()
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
                        "deletecollection".into(),
                    ],
                    ..Default::default()
                },
                RbacRule {
                    api_groups: vec!["coordination.k8s.io".into()],
                    resources: vec!["leases".into()],
                    verbs: vec!["get".into(), "create".into(), "update".into()],
                    ..Default::default()
                },
                RbacRule {
                    api_groups: vec!["".into()],
                    resources: vec!["configmaps".into()],
                    verbs: vec!["get".into()],
                    namespace: None,
                    resource_names: vec!["only-one".into()],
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
        assert!(fp.input_gvrs.contains(&GvrSelector::new(
            "gateway.networking.k8s.io",
            "v1beta1",
            "gateways"
        )));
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
        assert_eq!(
            fp.explicit_field_managers,
            BTreeSet::from(["explicit-mgr".to_string()])
        );
        assert!(fp.target_managers.contains("minkgw-controller"));
        assert!(!fp.target_managers.contains("manager"));
        assert!(!fp.target_managers.contains("minkgw-controller-ssa"));
        assert!(!fp.has_wildcard_rbac);
    }

    #[test]
    fn wildcard_rbac_is_flagged_and_cross_namespace_selectors_rejected() {
        let target = ControllerTargetInfo {
            deployment_name: "op".into(),
            namespace: "tenant".into(),
            service_account: "sa".into(),
            container_name: "op".into(),
            image: "op:latest".into(),
            args: vec![],
            served_versions: BTreeMap::new(),
            rbac_rules: vec![
                RbacRule {
                    api_groups: vec!["*".into()],
                    resources: vec!["*".into()],
                    verbs: vec!["get".into(), "list".into(), "watch".into()],
                    namespace: Some("tenant".into()),
                    resource_names: Vec::new(),
                },
                RbacRule {
                    api_groups: vec!["".into()],
                    resources: vec!["secrets".into()],
                    verbs: vec!["get".into(), "list".into(), "delete".into()],
                    namespace: Some("tenant".into()),
                    resource_names: Vec::new(),
                },
            ],
        };

        let fp = discover_footprint(
            &target,
            &DiscoveryPolicy::default(),
            &ClusterSnapshot::default(),
        );
        assert!(fp.has_wildcard_rbac);
        assert_eq!(fp.skipped_wildcard_rules, 1);

        let malicious = CupelSpec {
            target_ref: TargetRef {
                api_version: "apps/v1".into(),
                kind: "Deployment".into(),
                name: "op".into(),
                namespace: None,
            },
            mode: AssayMode::Remediate,
            schedule_interval_seconds: 300,
            prod_quiet_period_seconds: 30,
            oracle_quiet_period_seconds: 15,
            max_settle_timeout_seconds: 180,
            discovery: DiscoveryPolicy {
                extra_child_selectors: vec![ChildSelector {
                    gvr: GvrSelector::core("v1", "secrets"),
                    match_labels: BTreeMap::new(),
                    namespace: Some("kube-system".into()),
                }],
                ..Default::default()
            },
            status_strip: Vec::new(),
            replay_external_status: Default::default(),
            pod_overrides: Default::default(),
            diff: Default::default(),
            sandbox: Default::default(),
            remediation: Default::default(),
        };
        assert!(validate_discovery_rbac(&target, &malicious, "tenant").is_err());

        let allowed = CupelSpec {
            discovery: DiscoveryPolicy {
                extra_child_selectors: vec![ChildSelector {
                    gvr: GvrSelector::core("v1", "secrets"),
                    match_labels: BTreeMap::new(),
                    namespace: Some("tenant".into()),
                }],
                ..Default::default()
            },
            ..malicious
        };
        assert!(validate_discovery_rbac(&target, &allowed, "tenant").is_ok());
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
            served_versions: BTreeMap::new(),
            rbac_rules: vec![RbacRule {
                api_groups: vec!["".into()],
                resources: vec!["secrets".into()],
                verbs: vec!["get".into(), "create".into()],
                ..Default::default()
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
