//! Drift classification and ordered guarded remediation planning.

use cupeler_types::{
    AssayMode, CupelSpec, DivergenceKind, DriftClass, ObjectKey, RemediationActionKind,
    ResourceDivergence, StatusStripRule,
};

use crate::ownership::StatusOwnership;
use crate::sanitize::SanitizedSeed;
use crate::snapshot::ClusterSnapshot;

/// Optimistic concurrency preconditions checked before mutating/deleting a prod object.
#[derive(serde::Deserialize, serde::Serialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ObjectPreconditions {
    /// Expected `metadata.uid` of the target object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<String>,
    /// Expected `metadata.resourceVersion` of the target object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_version: Option<String>,
}

/// Atomic remediation action emitted in strict execution order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RemediationStep {
    /// Pause/fence the target controller before scrubbing dirty state.
    FenceTarget {
        /// Annotation placed on the target `Deployment`.
        pause_annotation: String,
    },
    /// Delete an orphaned child object that clean shadow did not produce.
    ScrubOrphanedObject {
        /// Key of the orphaned child object to delete.
        key: ObjectKey,
        /// Optimistic concurrency preconditions captured from the prod snapshot.
        preconditions: ObjectPreconditions,
    },
    /// Remove controller-owned `.status` on a diverged object before restart.
    ScrubStaleStatus {
        /// Object whose `.status` must be scrubbed.
        key: ObjectKey,
        /// Strip rules (`WholeStatus` or `SharedSliceByField`) to apply.
        rules: Vec<StatusStripRule>,
        /// Optimistic concurrency preconditions captured from the prod snapshot.
        preconditions: ObjectPreconditions,
    },
    /// Unfence and roll the target controller so it starts from scrubbed inputs.
    UnfenceAndRestartTarget,
    /// Bounce target controller pods when prod merely missed an event/create.
    BounceTargetPods,
    /// Apply pause annotation and optionally scale target controller to zero on write wars.
    CircuitBreak {
        /// Annotation placed on the target `Deployment`.
        pause_annotation: String,
        /// Whether replicas should also be scaled to `0`.
        allow_scale_zero: bool,
    },
}

/// Complete remediation assessment and ordered execution plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemediationPlan {
    /// Classified drift kind (`None` when converged).
    pub drift_class: Option<DriftClass>,
    /// Recommended strategy (`None` when converged).
    pub recommended_action: RemediationActionKind,
    /// Steps to execute (`empty` in `AssayMode::Audit`).
    pub executable_steps: Vec<RemediationStep>,
}

fn preconditions_for(key: &ObjectKey, prod: &ClusterSnapshot) -> ObjectPreconditions {
    prod.get(key)
        .map(|obj| ObjectPreconditions {
            uid: obj.uid().map(ToString::to_string),
            resource_version: obj.resource_version().map(ToString::to_string),
        })
        .unwrap_or_default()
}

/// Plans remediation for an oscillation or write war.
#[must_use]
pub fn plan_oscillation_remediation(spec: &CupelSpec) -> RemediationPlan {
    let executable_steps = if spec.mode == AssayMode::Remediate {
        vec![RemediationStep::CircuitBreak {
            pause_annotation: spec.remediation.pause_annotation.clone(),
            allow_scale_zero: spec.remediation.allow_scale_to_zero_circuit_break,
        }]
    } else {
        Vec::new()
    };

    RemediationPlan {
        drift_class: Some(DriftClass::WriteWarOrHotLoop),
        recommended_action: RemediationActionKind::CircuitBreak,
        executable_steps,
    }
}

/// Classifies observable divergences and builds an ordered remediation plan.
///
/// Any concrete leftover `.status` mismatch, deletable orphaned child, or
/// `SpecMismatch` produces **FenceTarget -> Scrub -> UnfenceAndRestartTarget**,
/// ensuring a restarted controller never inherits dirty cluster state. Objects
/// stripped on weaker evidence, such as an explicit field manager
/// (`seed.manager_only_stripped`), are never emitted as `ScrubOrphanedObject` deletes (and never trigger a
/// pointless scale-to-0 fence when no other scrub/spec drift exists). Pure
/// `UnexpectedInShadow` or missing-in-prod status drift produces
/// `BounceTargetPods`.
#[must_use]
pub fn plan_divergence_remediation(
    divergences: &[ResourceDivergence],
    seed: &SanitizedSeed,
    prod: &ClusterSnapshot,
    spec: &CupelSpec,
) -> RemediationPlan {
    if divergences.is_empty() {
        return RemediationPlan {
            drift_class: None,
            recommended_action: RemediationActionKind::None,
            executable_steps: Vec::new(),
        };
    }

    let mut scrub_steps = Vec::new();
    let mut has_spec_mismatch = false;
    let mut has_non_deletable_orphan = false;
    let mut has_missed_event_drift = false;

    for div in divergences {
        if seed.recovery_evidence_keys.contains(&div.key) {
            has_non_deletable_orphan = true;
            continue;
        }
        match div.kind {
            DivergenceKind::MissingInShadow => {
                if seed.manager_only_stripped.contains(&div.key) {
                    has_non_deletable_orphan = true;
                } else {
                    scrub_steps.push(RemediationStep::ScrubOrphanedObject {
                        key: div.key.clone(),
                        preconditions: preconditions_for(&div.key, prod),
                    });
                }
            }
            DivergenceKind::StatusMismatch => {
                let candidate_rules = if div.mismatched_status_rules.is_empty() {
                    StatusOwnership::rules_for_spec(spec, &div.key.gvr)
                } else {
                    div.mismatched_status_rules.clone()
                };
                let scrubbable_rules: Vec<StatusStripRule> = match prod.get(&div.key) {
                    Some(prod_obj) => candidate_rules
                        .into_iter()
                        .filter(|rule| StatusOwnership::rule_present_in_object(prod_obj, rule))
                        .collect(),
                    None => candidate_rules,
                };
                if scrubbable_rules.is_empty() {
                    has_missed_event_drift = true;
                } else {
                    scrub_steps.push(RemediationStep::ScrubStaleStatus {
                        key: div.key.clone(),
                        rules: scrubbable_rules,
                        preconditions: preconditions_for(&div.key, prod),
                    });
                }
            }
            DivergenceKind::SpecMismatch => {
                has_spec_mismatch = true;
            }
            DivergenceKind::UnexpectedInShadow => {
                has_missed_event_drift = true;
            }
        }
    }

    if !scrub_steps.is_empty() || has_spec_mismatch {
        let mut steps = Vec::new();
        if spec.mode == AssayMode::Remediate {
            steps.push(RemediationStep::FenceTarget {
                pause_annotation: spec.remediation.pause_annotation.clone(),
            });
            steps.extend(scrub_steps);
            steps.push(RemediationStep::UnfenceAndRestartTarget);
        }
        return RemediationPlan {
            drift_class: Some(DriftClass::StaleStateOrOrphanedChildren),
            recommended_action: RemediationActionKind::FenceScrubRestart,
            executable_steps: steps,
        };
    }

    if has_missed_event_drift {
        let executable_steps = if spec.mode == AssayMode::Remediate {
            vec![RemediationStep::BounceTargetPods]
        } else {
            Vec::new()
        };
        return RemediationPlan {
            drift_class: Some(DriftClass::InMemoryOrMissedEventDrift),
            recommended_action: RemediationActionKind::BounceController,
            executable_steps,
        };
    }

    // Only non-deletable ManagerOnly or recoveryEvidence orphans exist: report without
    // a pointless zero-scrub fence/unfence outage or destructive marker deletion.
    debug_assert!(has_non_deletable_orphan);
    RemediationPlan {
        drift_class: Some(DriftClass::StaleStateOrOrphanedChildren),
        recommended_action: RemediationActionKind::None,
        executable_steps: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cupeler_types::{DiffPolicy, GvrSelector, TargetRef};
    use serde_json::json;

    use crate::diff::diff_observables;
    use crate::discovery::DiscoveredFootprint;
    use crate::sanitize::sanitize_snapshot;
    use crate::snapshot::StoredObject;
    use std::collections::BTreeSet;

    fn spec_with_mode(mode: AssayMode) -> CupelSpec {
        CupelSpec {
            target_ref: TargetRef {
                api_version: "apps/v1".into(),
                kind: "Deployment".into(),
                name: "op".into(),
                namespace: None,
            },
            mode,
            schedule_interval_seconds: 300,
            prod_quiet_period_seconds: 30,
            oracle_quiet_period_seconds: 15,
            max_settle_timeout_seconds: 180,
            discovery: Default::default(),
            status_strip: vec![],
            replay_external_status: Default::default(),
            pod_overrides: Default::default(),
            sandbox: Default::default(),
            diff: DiffPolicy::default(),
            remediation: Default::default(),
        }
    }

    #[test]
    fn audit_mode_recommends_without_executable_steps() {
        let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "apps", "orphan");
        let divs = vec![ResourceDivergence {
            key: svc_key,
            kind: DivergenceKind::MissingInShadow,
            detail: "orphaned".into(),
            mismatched_status_rules: Vec::new(),
        }];
        let plan = plan_divergence_remediation(
            &divs,
            &SanitizedSeed::default(),
            &ClusterSnapshot::default(),
            &spec_with_mode(AssayMode::Audit),
        );
        assert_eq!(
            plan.drift_class,
            Some(DriftClass::StaleStateOrOrphanedChildren)
        );
        assert_eq!(
            plan.recommended_action,
            RemediationActionKind::FenceScrubRestart
        );
        assert!(plan.executable_steps.is_empty());
    }

    #[test]
    fn remediate_mode_enforces_fence_before_scrub_before_restart() {
        let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "apps", "orphan");
        let route_key = ObjectKey::namespaced(
            GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes"),
            "apps",
            "r",
        );
        let divs = vec![
            ResourceDivergence {
                key: svc_key.clone(),
                kind: DivergenceKind::MissingInShadow,
                detail: "orphaned".into(),
                mismatched_status_rules: Vec::new(),
            },
            ResourceDivergence {
                key: route_key.clone(),
                kind: DivergenceKind::StatusMismatch,
                detail: "leftover status".into(),
                mismatched_status_rules: Vec::new(),
            },
        ];
        let plan = plan_divergence_remediation(
            &divs,
            &SanitizedSeed::default(),
            &ClusterSnapshot::default(),
            &spec_with_mode(AssayMode::Remediate),
        );
        assert!(matches!(
            plan.executable_steps.first(),
            Some(RemediationStep::FenceTarget { .. })
        ));
        assert!(matches!(
            plan.executable_steps.last(),
            Some(RemediationStep::UnfenceAndRestartTarget)
        ));
        assert!(plan.executable_steps.iter().any(|s| matches!(
            s,
            RemediationStep::ScrubOrphanedObject { key, .. } if *key == svc_key
        )));
        assert!(plan.executable_steps.iter().any(|s| matches!(
            s,
            RemediationStep::ScrubStaleStatus { key, .. } if *key == route_key
        )));
    }

    #[test]
    fn remediate_targets_only_divergent_shared_slice_rule_on_same_gvr() {
        let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
        let route_key = ObjectKey::namespaced(route_gvr.clone(), "apps", "r");
        let rule_a = StatusStripRule::shared_slice_by_field(
            route_gvr.clone(),
            vec!["status".into(), "parents".into()],
            "controllerName",
            "minkgw.io/a",
        );
        let rule_b = StatusStripRule::shared_slice_by_field(
            route_gvr,
            vec!["status".into(), "parents".into()],
            "controllerName",
            "minkgw.io/b",
        );

        let mut spec = spec_with_mode(AssayMode::Remediate);
        spec.status_strip = vec![rule_a.clone(), rule_b.clone()];

        let divs = vec![ResourceDivergence {
            key: route_key.clone(),
            kind: DivergenceKind::StatusMismatch,
            detail: "second slice stale".into(),
            mismatched_status_rules: vec![rule_b.clone()],
        }];

        let plan = plan_divergence_remediation(
            &divs,
            &SanitizedSeed::default(),
            &ClusterSnapshot::default(),
            &spec,
        );
        let scrub_rules: Vec<&StatusStripRule> = plan
            .executable_steps
            .iter()
            .filter_map(|s| match s {
                RemediationStep::ScrubStaleStatus { key, rules, .. } if *key == route_key => {
                    Some(rules.iter())
                }
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(scrub_rules, vec![&rule_b]);
        assert!(!scrub_rules.contains(&&rule_a));
    }

    #[test]
    fn manager_only_stripped_never_plans_delete_and_preconditions_capture_uid_rv() {
        let svc_gvr = GvrSelector::core("v1", "services");
        let cm_gvr = GvrSelector::core("v1", "configmaps");
        let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");

        let strong_orphan = ObjectKey::namespaced(svc_gvr, "apps", "strong-orphan");
        let weak_orphan = ObjectKey::namespaced(cm_gvr, "apps", "weak-cm");
        let route_key = ObjectKey::namespaced(route_gvr.clone(), "apps", "r");

        let mut prod = ClusterSnapshot::default();
        prod.insert(StoredObject::new(
            strong_orphan.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "strong-orphan", "namespace": "apps", "uid": "u-svc", "resourceVersion": "42"}
            }),
        ));
        prod.insert(StoredObject::new(
            weak_orphan.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "weak-cm", "namespace": "apps", "uid": "u-cm", "resourceVersion": "11"}
            }),
        ));
        prod.insert(StoredObject::new(
            route_key.clone(),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TCPRoute",
                "metadata": {"name": "r", "namespace": "apps", "uid": "u-route", "resourceVersion": "77"},
                "status": {"accepted": true}
            }),
        ));

        let mut seed = SanitizedSeed::default();
        seed.stripped_children.insert(strong_orphan.clone());
        seed.stripped_children.insert(weak_orphan.clone());
        seed.manager_only_stripped.insert(weak_orphan.clone());

        let divs = vec![
            ResourceDivergence {
                key: strong_orphan.clone(),
                kind: DivergenceKind::MissingInShadow,
                detail: "strong orphan".into(),
                mismatched_status_rules: Vec::new(),
            },
            ResourceDivergence {
                key: weak_orphan.clone(),
                kind: DivergenceKind::MissingInShadow,
                detail: "weak orphan".into(),
                mismatched_status_rules: Vec::new(),
            },
            ResourceDivergence {
                key: route_key.clone(),
                kind: DivergenceKind::StatusMismatch,
                detail: "stale".into(),
                mismatched_status_rules: Vec::new(),
            },
        ];

        let plan =
            plan_divergence_remediation(&divs, &seed, &prod, &spec_with_mode(AssayMode::Remediate));
        assert!(!plan.executable_steps.iter().any(|s| matches!(
            s,
            RemediationStep::ScrubOrphanedObject { key, .. } if *key == weak_orphan
        )));
        assert!(
            plan.executable_steps
                .contains(&RemediationStep::ScrubOrphanedObject {
                    key: strong_orphan,
                    preconditions: ObjectPreconditions {
                        uid: Some("u-svc".into()),
                        resource_version: Some("42".into()),
                    },
                })
        );
        assert!(
            plan.executable_steps
                .contains(&RemediationStep::ScrubStaleStatus {
                    key: route_key,
                    rules: vec![StatusStripRule::whole_status(route_gvr)],
                    preconditions: ObjectPreconditions {
                        uid: Some("u-route".into()),
                        resource_version: Some("77".into()),
                    },
                })
        );
    }

    #[test]
    fn missed_creation_plans_bounce_and_write_war_plans_circuit_break() {
        let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "apps", "missing");
        let bounce = plan_divergence_remediation(
            &[ResourceDivergence {
                key: svc_key,
                kind: DivergenceKind::UnexpectedInShadow,
                detail: "missed".into(),
                mismatched_status_rules: Vec::new(),
            }],
            &SanitizedSeed::default(),
            &ClusterSnapshot::default(),
            &spec_with_mode(AssayMode::Remediate),
        );
        assert_eq!(
            bounce.recommended_action,
            RemediationActionKind::BounceController
        );
        assert_eq!(
            bounce.executable_steps,
            vec![RemediationStep::BounceTargetPods]
        );

        let cb = plan_oscillation_remediation(&spec_with_mode(AssayMode::Remediate));
        assert_eq!(cb.recommended_action, RemediationActionKind::CircuitBreak);
        assert_eq!(
            cb.executable_steps,
            vec![RemediationStep::CircuitBreak {
                pause_annotation: "cupeler.org/paused".into(),
                allow_scale_zero: true,
            }]
        );

        let mut pause_only_spec = spec_with_mode(AssayMode::Remediate);
        pause_only_spec
            .remediation
            .allow_scale_to_zero_circuit_break = false;
        let pause_cb = plan_oscillation_remediation(&pause_only_spec);
        assert_eq!(
            pause_cb.executable_steps,
            vec![RemediationStep::CircuitBreak {
                pause_annotation: "cupeler.org/paused".into(),
                allow_scale_zero: false,
            }]
        );
    }

    #[test]
    fn missing_in_prod_status_bounces_and_manager_only_orphan_avoids_zero_scrub_fence() {
        let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
        let mut prod = ClusterSnapshot::default();
        let mut divs = Vec::new();
        // 11 routes missing `.status` in prod (exceeds default maxScrubOps=10 if wrongly scrubbed).
        for i in 0..11 {
            let key = ObjectKey::namespaced(route_gvr.clone(), "apps", format!("r-{i}"));
            prod.insert(StoredObject::new(
                key.clone(),
                json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "TCPRoute",
                    "metadata": {"name": format!("r-{i}"), "namespace": "apps", "uid": format!("u-{i}")}
                }),
            ));
            divs.push(ResourceDivergence {
                key,
                kind: DivergenceKind::StatusMismatch,
                detail: "missing status in prod".into(),
                mismatched_status_rules: Vec::new(),
            });
        }
        let plan = plan_divergence_remediation(
            &divs,
            &SanitizedSeed::default(),
            &prod,
            &spec_with_mode(AssayMode::Remediate),
        );
        assert_eq!(
            plan.drift_class,
            Some(DriftClass::InMemoryOrMissedEventDrift)
        );
        assert_eq!(
            plan.recommended_action,
            RemediationActionKind::BounceController
        );
        assert_eq!(
            plan.executable_steps,
            vec![RemediationStep::BounceTargetPods]
        );

        // ManagerOnly-only orphan must not emit a pointless zero-scrub [Fence, Unfence].
        let weak_key = ObjectKey::namespaced(GvrSelector::core("v1", "configmaps"), "apps", "weak");
        let mut seed = SanitizedSeed::default();
        seed.stripped_children.insert(weak_key.clone());
        seed.manager_only_stripped.insert(weak_key.clone());
        let weak_plan = plan_divergence_remediation(
            &[ResourceDivergence {
                key: weak_key,
                kind: DivergenceKind::MissingInShadow,
                detail: "weak orphan".into(),
                mismatched_status_rules: Vec::new(),
            }],
            &seed,
            &prod,
            &spec_with_mode(AssayMode::Remediate),
        );
        assert_eq!(weak_plan.recommended_action, RemediationActionKind::None);
        assert!(weak_plan.executable_steps.is_empty());

        // recoveryEvidence SpecMismatch must also remain report-only (never scale-to-zero fence).
        let rec_key =
            ObjectKey::namespaced(GvrSelector::core("v1", "configmaps"), "apps", "marker");
        let mut rec_seed = SanitizedSeed::default();
        rec_seed.recovery_evidence_keys.insert(rec_key.clone());
        for kind in [
            DivergenceKind::SpecMismatch,
            DivergenceKind::MissingInShadow,
            DivergenceKind::StatusMismatch,
            DivergenceKind::UnexpectedInShadow,
        ] {
            let rec_plan = plan_divergence_remediation(
                &[ResourceDivergence {
                    key: rec_key.clone(),
                    kind,
                    detail: "recovery marker differed".into(),
                    mismatched_status_rules: Vec::new(),
                }],
                &rec_seed,
                &prod,
                &spec_with_mode(AssayMode::Remediate),
            );
            assert_eq!(rec_plan.recommended_action, RemediationActionKind::None);
            assert!(
                rec_plan.executable_steps.is_empty(),
                "recoveryEvidence divergence {kind:?} must remain report-only"
            );
        }
    }

    /// Diffs `chain` against a shadow run that adds nothing to the seed, as when
    /// the target no longer creates its first object. Every link is a controller
    /// reference to the object before it, and every object is written by `op`,
    /// which watches Services and may create all three kinds.
    fn leftover_chain(chain: &[(&str, &str)]) -> (Vec<DivergenceKind>, RemediationPlan) {
        let mut prod = ClusterSnapshot::default();
        let mut owners = json!([]);
        for (kind, name) in chain {
            let gvr = GvrSelector::core("v1", format!("{}s", kind.to_lowercase()));
            let uid = format!("uid-{name}");
            prod.insert(StoredObject::new(
                ObjectKey::namespaced(gvr, "apps", *name),
                json!({
                    "apiVersion": "v1",
                    "kind": kind,
                    "metadata": {
                        "name": name,
                        "namespace": "apps",
                        "uid": uid,
                        "managedFields": [{
                            "manager": "op",
                            "operation": "Apply",
                            "apiVersion": "v1",
                            "fieldsType": "FieldsV1",
                            "fieldsV1": {"f:data": {"f:k": {}}}
                        }],
                        "ownerReferences": owners,
                    },
                    "data": {"k": "v"}
                }),
            ));
            owners = json!([{"apiVersion": "v1", "kind": kind, "name": name, "uid": uid, "controller": true}]);
        }

        let mut spec = spec_with_mode(AssayMode::Remediate);
        spec.discovery.field_managers = vec!["op".into()];
        let footprint = DiscoveredFootprint {
            input_gvrs: BTreeSet::from([GvrSelector::core("v1", "services")]),
            output_gvrs: ["configmaps", "secrets", "services"]
                .map(|resource| GvrSelector::core("v1", resource))
                .into(),
            explicit_field_managers: BTreeSet::from(["op".into()]),
            ..DiscoveredFootprint::default()
        };
        let seed = sanitize_snapshot(&prod, &footprint, &spec);
        let shadow = ClusterSnapshot {
            objects: seed.objects.clone(),
        };
        let divergences = diff_observables(&prod, &shadow, &seed, &footprint, &spec);
        let plan = plan_divergence_remediation(&divergences, &seed, &prod, &spec);
        (divergences.iter().map(|d| d.kind).collect(), plan)
    }

    /// Restarting the target cannot remove an object that remediation will not
    /// delete, so a leftover chain must be reported without an outage.
    #[test]
    fn orphaned_manager_only_chain_is_reported_without_an_outage() {
        let (kinds, plan) = leftover_chain(&[("ConfigMap", "parent"), ("ConfigMap", "child")]);
        assert_eq!(kinds, [DivergenceKind::MissingInShadow; 2]);
        assert_eq!(plan.recommended_action, RemediationActionKind::None);
        assert!(plan.executable_steps.is_empty());
    }

    /// The live target still sees a watched object that the shadow run lacks, so
    /// it would recreate whatever remediation deletes below that object.
    #[test]
    fn children_of_a_manager_only_input_are_reported_without_an_outage() {
        let chain = [("ConfigMap", "p"), ("Service", "s"), ("Secret", "c")];
        for chain in [&chain[..], &chain[1..]] {
            let (kinds, plan) = leftover_chain(chain);
            assert_eq!(kinds, vec![DivergenceKind::MissingInShadow; chain.len()]);
            assert_eq!(
                plan.recommended_action,
                RemediationActionKind::None,
                "{chain:?}: {:?}",
                plan.executable_steps
            );
            assert!(plan.executable_steps.is_empty());
        }
    }
}
