//! Property tests for the pure sanitize, diff, and remediate pipeline.
//!
//! The ESR model in `cupeler-controller` explores every event order over a few
//! fixed clusters. These tests cover the other axis: arbitrary ownership,
//! field management, and status, with no notion of time.

#![cfg(not(coverage))]

use std::collections::{BTreeMap, BTreeSet};

use cupeler_core::diff::diff_observables;
use cupeler_core::discovery::{
    ControllerTargetInfo, DiscoveredFootprint, RbacRule, discover_footprint,
};
use cupeler_core::model_conv::from_model_object_key;
use cupeler_core::remediate::{RemediationPlan, RemediationStep, plan_divergence_remediation};
use cupeler_core::sanitize::{SanitizedSeed, apply_status_strip_rule, sanitize_snapshot};
use cupeler_core::snapshot::{ClusterSnapshot, StoredObject};
use cupeler_k8s_model::strategies::{ResourceShape, SnapshotShape, cluster_snapshot, conditions};
use cupeler_types::{AssayMode, Cupel, CupelSpec, GvrSelector, ObjectKey, StatusStripRule};
use proptest::prelude::*;
use serde_json::{Value, json};

const GATEWAY_GROUP: &str = "gateway.networking.k8s.io";
/// The operator being assayed: its Deployment, field manager, and status slice.
const TARGET: &str = "gateway-operator";
/// Kinds that its RBAC lets it create.
const CREATABLE: [&str; 2] = ["Service", "ConfigMap"];

/// Input and status kinds, then kinds the operator creates, then a kind outside
/// its RBAC.
fn shape() -> SnapshotShape {
    let gvr = cupeler_k8s_model::GvrSelector::new;
    let size = || (0..3u8).prop_map(|size| json!({ "size": size }));
    let ready = || conditions(["Accepted", "Ready"]);
    let parent = (any::<bool>(), 0..2u8, ready()).prop_map(|(ours, section, conditions)| {
        json!({
            "controllerName": if ours { TARGET } else { "another-operator" },
            "parentRef": { "name": "gateways-0", "sectionName": section.to_string() },
            "conditions": conditions,
        })
    });
    SnapshotShape::new([
        ResourceShape::new(gvr(GATEWAY_GROUP, "v1", "gateways"), "Gateway")
            .spec(size())
            .status(ready().prop_map(|c| json!({ "conditions": c }))),
        ResourceShape::new(gvr(GATEWAY_GROUP, "v1", "tcproutes"), "TCPRoute")
            .spec(size())
            .status(prop::collection::vec(parent, 0..4).prop_map(|p| json!({ "parents": p }))),
        ResourceShape::new(gvr("", "v1", "services"), "Service").spec(size()),
        ResourceShape::new(gvr("", "v1", "configmaps"), "ConfigMap").spec(size()),
        ResourceShape::new(gvr("", "v1", "pods"), "Pod").spec(size()),
    ])
    .managers([TARGET, "user", "kubectl"])
    .max_objects(8)
}

fn cluster() -> impl Strategy<Value = ClusterSnapshot> {
    cluster_snapshot(&shape()).prop_map(|cluster| ClusterSnapshot {
        objects: cluster
            .objects
            .into_iter()
            .map(|(key, object)| {
                let key = from_model_object_key(&key);
                (key.clone(), StoredObject::new(key, object.raw))
            })
            .collect(),
    })
}

#[derive(Clone, Debug)]
struct Setup {
    spec: CupelSpec,
    footprint: DiscoveredFootprint,
}

fn setup() -> impl Strategy<Value = Setup> {
    setup_with(any::<bool>())
}

fn setup_with(shared_status: impl Strategy<Value = bool>) -> impl Strategy<Value = Setup> {
    (shared_status, any::<bool>()).prop_map(|(shared_status, explicit_managers)| {
        let cupel: Cupel = serde_json::from_value(json!({
            "apiVersion": "cupeler.org/v1alpha1",
            "kind": "Cupel",
            "metadata": { "name": "c", "namespace": "system" },
            "spec": { "targetRef": { "name": TARGET } },
        }))
        .expect("minimal Cupel");
        let mut spec = cupel.spec;
        spec.mode = AssayMode::Remediate;
        if shared_status {
            spec.status_strip = vec![StatusStripRule::shared_slice_by_field(
                GvrSelector::new(GATEWAY_GROUP, "v1", "tcproutes"),
                vec!["status".into(), "parents".into()],
                "controllerName",
                TARGET,
            )];
        }
        if explicit_managers {
            spec.discovery.field_managers = vec![TARGET.into()];
        }
        let footprint = discover_footprint(&target(), &spec);
        Setup { spec, footprint }
    })
}

fn target() -> ControllerTargetInfo {
    let rule = |group: &str, resources: &[&str], verbs: &[&str]| {
        let owned = |list: &[&str]| list.iter().map(ToString::to_string).collect();
        RbacRule {
            api_groups: vec![group.into()],
            resources: owned(resources),
            verbs: owned(verbs),
            ..RbacRule::default()
        }
    };
    let served = |resource: &str| ((GATEWAY_GROUP.into(), resource.into()), "v1".into());
    ControllerTargetInfo {
        deployment_name: TARGET.into(),
        namespace: "system".into(),
        rbac_rules: vec![
            rule(
                GATEWAY_GROUP,
                &["gateways", "tcproutes"],
                &["get", "list", "watch", "patch"],
            ),
            rule(
                GATEWAY_GROUP,
                &["gateways/status", "tcproutes/status"],
                &["patch"],
            ),
            rule(
                "",
                &["services"],
                &["get", "list", "watch", "create", "patch", "delete"],
            ),
            rule("", &["configmaps"], &["create", "patch", "delete"]),
        ],
        served_versions: BTreeMap::from([served("gateways"), served("tcproutes")]),
        ..ControllerTargetInfo::default()
    }
}

impl Setup {
    fn sanitize(&self, prod: &ClusterSnapshot) -> SanitizedSeed {
        sanitize_snapshot(prod, &self.footprint, &self.spec)
    }

    fn plan(
        &self,
        prod: &ClusterSnapshot,
        shadow: &ClusterSnapshot,
        seed: &SanitizedSeed,
    ) -> RemediationPlan {
        let divergences = diff_observables(prod, shadow, seed, &self.footprint, &self.spec);
        plan_divergence_remediation(&divergences, seed, prod, &self.spec)
    }
}

/// What an operator leaves behind when it recreates `prod` exactly: new children
/// get new UIDs, and every object gets a new resource version.
fn faithful_shadow(prod: &ClusterSnapshot, seed: &SanitizedSeed) -> ClusterSnapshot {
    let objects: Vec<_> = prod.objects.iter().map(|(k, o)| (k, &o.raw)).collect();
    let mut text = serde_json::to_string(&objects).expect("serializes");
    for child in &seed.stripped_children {
        let uid = prod.get(child).and_then(StoredObject::uid).expect("uid");
        text = text.replace(&format!("\"{uid}\""), &format!("\"shadow-{uid}\""));
    }
    let mut shadow = ClusterSnapshot::default();
    for (key, mut raw) in serde_json::from_str::<Vec<(ObjectKey, Value)>>(&text).expect("parses") {
        raw["metadata"]["resourceVersion"] = json!("1000");
        shadow.insert(StoredObject::new(key, raw));
    }
    shadow
}

/// An arbitrary operator: keeps its inputs, but writes the children and status
/// found in an unrelated cluster.
fn arbitrary_shadow(seed: &SanitizedSeed, other: &ClusterSnapshot) -> ClusterSnapshot {
    let mut shadow = ClusterSnapshot {
        objects: seed.objects.clone(),
    };
    for (key, object) in &other.objects {
        match shadow.objects.get_mut(key) {
            Some(input) => {
                if let Some(status) = object.raw.get("status") {
                    input.raw["status"] = status.clone();
                }
            }
            None if seed.stripped_children.contains(key) => shadow.insert(object.clone()),
            None => {}
        }
    }
    shadow
}

/// Deletes `keys` the way a cluster does: background garbage collection then
/// deletes dependents left without a live owner, and unlinks the others.
fn delete<'a>(cluster: &mut ClusterSnapshot, keys: impl IntoIterator<Item = &'a ObjectKey>) {
    let mut deleted: Vec<_> = keys.into_iter().cloned().collect();
    while let Some(key) = deleted.pop() {
        let removed = cluster.remove(&key);
        let Some(uid) = removed.as_ref().and_then(StoredObject::uid) else {
            continue;
        };
        let live: BTreeSet<_> = cluster
            .objects
            .values()
            .filter_map(|object| object.uid().map(ToOwned::to_owned))
            .collect();
        for (dependent, object) in &mut cluster.objects {
            let references = object.raw.pointer_mut("/metadata/ownerReferences");
            let Some(references) = references.and_then(Value::as_array_mut) else {
                continue;
            };
            let before = references.len();
            references.retain(|reference| reference["uid"] != uid);
            let is_live = |reference: &Value| {
                reference["uid"]
                    .as_str()
                    .is_some_and(|uid| live.contains(uid))
            };
            if references.len() < before && !references.iter().any(is_live) {
                deleted.push(dependent.clone());
            }
        }
    }
}

fn scrub(prod: &ClusterSnapshot, plan: &RemediationPlan) -> ClusterSnapshot {
    let mut live = prod.clone();
    let mut orphans = Vec::new();
    for step in &plan.executable_steps {
        match step {
            RemediationStep::ScrubOrphanedObject { key, .. } => orphans.push(key),
            RemediationStep::ScrubStaleStatus { key, rules, .. } => {
                let object = live.objects.get_mut(key).expect("scrubs a live object");
                for rule in rules {
                    apply_status_strip_rule(&mut object.raw, rule);
                }
            }
            _ => {}
        }
    }
    delete(&mut live, orphans);
    live
}

/// Whether every object left in `live` still has all its owners.
///
/// Unlinking an owner erases evidence of who made the object, so a later
/// snapshot may have to classify it, and whatever it owns, as an input.
fn ownership_is_intact(prod: &ClusterSnapshot, live: &ClusterSnapshot) -> bool {
    live.objects
        .iter()
        .all(|(key, object)| prod.objects[key].owner_references() == object.owner_references())
}

fn surviving_inputs(seed: &SanitizedSeed, live: &ClusterSnapshot) -> ClusterSnapshot {
    let mut inputs = ClusterSnapshot {
        objects: seed.objects.clone(),
    };
    inputs.objects.retain(|key, _| live.get(key).is_some());
    inputs
}

/// Independent rule for what may be deleted, which ignores how the
/// implementation classified anything: the operator can create this kind, and a
/// chain of controller references leads to a watched object that the shadow run
/// also saw, or that is gone. The live operator recreates anything below an
/// input that only it can see.
fn may_delete(
    prod: &ClusterSnapshot,
    seed: &SanitizedSeed,
    object: &StoredObject,
    depth: usize,
) -> bool {
    CREATABLE.contains(&object.kind.as_str())
        && object.owner_references().iter().any(|owner| {
            let watched = ["Gateway", "TCPRoute", "Service"].contains(&owner.kind.as_str());
            let parent = prod.objects.values().find(|o| o.uid() == Some(&owner.uid));
            owner.controller
                && parent.map_or(watched, |parent| {
                    (watched && seed.objects.contains_key(&parent.key))
                        || (depth > 0 && may_delete(prod, seed, parent, depth - 1))
                })
        })
}

proptest! {
    // Rare shapes need more than the default of 256 cases to turn up.
    #![proptest_config(ProptestConfig::with_cases(4096))]

    #[test]
    fn sanitizing_a_clean_cluster_changes_nothing(setup in setup(), prod in cluster()) {
        let seed = setup.sanitize(&prod);
        let mut clean = prod.clone();
        clean.objects.extend(seed.objects.clone());
        delete(&mut clean, &seed.stripped_children);

        if ownership_is_intact(&prod, &clean) {
            let again = setup.sanitize(&clean);
            prop_assert_eq!(surviving_inputs(&seed, &clean).objects, again.objects);
            prop_assert!(again.stripped_children.is_empty(), "{:?}", again.stripped_children);
        }
    }

    /// Otherwise the shadow operator would start from state it made itself.
    #[test]
    fn children_of_stripped_children_are_stripped(setup in setup(), prod in cluster()) {
        let seed = setup.sanitize(&prod);
        let stripped = seed.stripped_children.iter();
        let uids: BTreeSet<_> = stripped.filter_map(|key| prod.objects[key].uid()).collect();
        for key in seed.objects.keys() {
            let object = &prod.objects[key];
            let attributable = CREATABLE.contains(&object.kind.as_str())
                && object.managers().any(|manager| manager == TARGET);
            let owners = object.owner_references();
            let leaked = owners.iter().any(|o| o.controller && uids.contains(o.uid.as_str()));
            prop_assert!(!(attributable && leaked), "{key} leaks into the seed");
        }
    }

    /// Stripping a field that someone else also owns would hide it from the
    /// shadow operator and could look like drift.
    #[test]
    fn fields_owned_by_others_survive_sanitizing(setup in setup(), prod in cluster()) {
        for (key, clean) in &setup.sanitize(&prod).objects {
            let original = prod.get(key).expect("sanitizing adds no objects");
            for (path, owners) in original.managed_field_path_all_owners() {
                if owners.iter().all(|owner| owner == TARGET) {
                    continue;
                }
                if let Some(label) = path.strip_prefix("f:metadata.f:labels.f:") {
                    prop_assert_eq!(original.label(label), clean.label(label));
                }
                if let Some(name) = path.strip_prefix("f:metadata.f:annotations.f:") {
                    prop_assert_eq!(original.annotation(name), clean.annotation(name));
                }
            }
        }
    }

    #[test]
    fn status_written_by_others_survives_sanitizing(
        setup in setup_with(Just(true)),
        prod in cluster(),
    ) {
        let others = |object: &StoredObject| -> Vec<Value> {
            let parents = object.raw.pointer("/status/parents").and_then(Value::as_array);
            let parents = parents.into_iter().flatten();
            parents.filter(|p| p["controllerName"] != TARGET).cloned().collect()
        };
        for (key, clean) in &setup.sanitize(&prod).objects {
            if key.gvr.resource == "tcproutes" {
                let parents = clean.raw.pointer("/status/parents").and_then(Value::as_array);
                prop_assert_eq!(others(&prod.objects[key]), parents.cloned().unwrap_or_default());
            }
        }
    }

    #[test]
    fn a_faithful_operator_never_diverges(setup in setup(), prod in cluster()) {
        let seed = setup.sanitize(&prod);
        let shadow = faithful_shadow(&prod, &seed);
        let divergences = diff_observables(&prod, &shadow, &seed, &setup.footprint, &setup.spec);
        prop_assert!(divergences.is_empty(), "{divergences:#?}");
    }

    #[test]
    fn seed_digest_ignores_only_volatile_metadata(setup in setup(), prod in cluster()) {
        let digest = setup.sanitize(&prod).digest();
        let mut touched = prod.clone();
        for object in touched.objects.values_mut() {
            object.raw["metadata"]["resourceVersion"] = json!("1000");
        }
        prop_assert_eq!(&digest, &setup.sanitize(&touched).digest());

        let input = touched.objects.values_mut().find(|o| o.kind == "Gateway");
        if let Some(gateway) = input {
            gateway.raw["spec"]["size"] = json!("changed");
            prop_assert_ne!(&digest, &setup.sanitize(&touched).digest());
        }
    }

    #[test]
    fn remediation_deletes_only_operator_children(
        setup in setup(),
        prod in cluster(),
        other in cluster(),
    ) {
        let seed = setup.sanitize(&prod);
        let plan = setup.plan(&prod, &arbitrary_shadow(&seed, &other), &seed);
        for step in &plan.executable_steps {
            if let RemediationStep::ScrubOrphanedObject { key, preconditions } = step {
                let object = prod.get(key).expect("deletes a live object");
                let depth = prod.objects.len();
                prop_assert!(!seed.manager_only_stripped.contains(key), "deletes {key}");
                prop_assert!(may_delete(&prod, &seed, object, depth), "deletes {key}");
                prop_assert_eq!(preconditions.uid.as_deref(), object.uid());
            }
        }
    }

    /// Otherwise the restarted operator would inherit dirty state, or the next
    /// assay would compare against different inputs.
    #[test]
    fn scrubbing_finishes_in_one_pass_and_keeps_the_seed(
        setup in setup(),
        prod in cluster(),
        other in cluster(),
    ) {
        let seed = setup.sanitize(&prod);
        let shadow = arbitrary_shadow(&seed, &other);
        let live = scrub(&prod, &setup.plan(&prod, &shadow, &seed));

        let again = setup.plan(&live, &shadow, &seed).executable_steps;
        let leftover: Vec<_> = again
            .iter()
            .filter(|step| matches!(
                step,
                RemediationStep::ScrubOrphanedObject { .. } | RemediationStep::ScrubStaleStatus { .. }
            ))
            .collect();
        prop_assert!(leftover.is_empty(), "{leftover:#?}");
        if ownership_is_intact(&prod, &live) {
            let next = setup.sanitize(&live);
            prop_assert_eq!(surviving_inputs(&seed, &live).objects, next.objects);
        }
    }
}
