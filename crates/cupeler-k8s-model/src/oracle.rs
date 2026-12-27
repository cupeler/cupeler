//! Oracle snapshot sanitization helpers for clean-start verification.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

use crate::types::{ClusterSnapshot, ObjectKey, StatusStripKind, StatusStripRule, StoredObject};

/// Strips a [`StatusStripRule`] from a raw Kubernetes object in place.
///
/// Returns `true` if the object was modified.
pub fn apply_status_strip_rule(raw: &mut Value, rule: &StatusStripRule) -> bool {
    match rule.kind {
        StatusStripKind::WholeStatus => raw
            .as_object_mut()
            .is_some_and(|m| m.remove("status").is_some()),
        StatusStripKind::SharedSliceByField => {
            let (Some(field), Some(value)) = (&rule.field, &rule.value) else {
                return false;
            };
            let Some(last) = rule.slice_path.last() else {
                return false;
            };
            let mut cursor = &mut *raw;
            for seg in &rule.slice_path[..rule.slice_path.len() - 1] {
                let Some(next) = cursor.get_mut(seg.as_str()) else {
                    return false;
                };
                cursor = next;
            }
            let Some(parent_obj) = cursor.as_object_mut() else {
                return false;
            };
            let Some(arr) = parent_obj.get_mut(last).and_then(Value::as_array_mut) else {
                return false;
            };
            let before = arr.len();
            arr.retain(|item| item.get(field.as_str()).and_then(Value::as_str) != Some(value));
            let changed = arr.len() != before;
            if arr.is_empty() {
                parent_obj.remove(last);
            }
            if changed {
                prune_empty_status(raw);
            }
            changed
        }
    }
}

fn prune_empty_status(raw: &mut Value) {
    if raw
        .get("status")
        .and_then(Value::as_object)
        .is_some_and(Map::is_empty)
        && let Some(m) = raw.as_object_mut()
    {
        m.remove("status");
    }
}

/// Metadata-shell evidence retained for objects listed in
/// [`OracleSanitizeConfig::recovery_shells`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryEvidence {
    /// Object address retained as a metadata shell.
    pub key: ObjectKey,
    /// Preserved `metadata.annotations`.
    pub annotations: BTreeMap<String, String>,
    /// Preserved `metadata.labels`.
    pub labels: BTreeMap<String, String>,
    /// Preserved `metadata.finalizers`.
    pub finalizers: Vec<String>,
}

/// Configuration for [`clean_cluster_for_oracle`].
#[derive(Clone, Debug, Default)]
pub struct OracleSanitizeConfig {
    /// Status strip rules applied to surviving non-shell objects matching `rule.gvr`.
    pub strip_rules: Vec<StatusStripRule>,
    /// Object keys removed completely from the oracle snapshot.
    pub drop_keys: BTreeSet<ObjectKey>,
    /// Object keys replaced with metadata-only shells (stripping `.status` and
    /// payload fields while preserving `uid`, `generation`, `labels`,
    /// `annotations`, and `finalizers`).
    pub recovery_shells: Vec<ObjectKey>,
}

fn build_recovery_shell(obj: &StoredObject) -> (StoredObject, RecoveryEvidence) {
    let meta = obj
        .raw
        .get("metadata")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let mut kept_meta = Map::new();
    for field in [
        "name",
        "namespace",
        "uid",
        "generation",
        "creationTimestamp",
        "ownerReferences",
        "labels",
        "annotations",
        "finalizers",
    ] {
        if let Some(val) = meta.get(field) {
            kept_meta.insert(field.to_string(), val.clone());
        }
    }
    let finalizers = meta
        .get("finalizers")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default();
    let evidence = RecoveryEvidence {
        key: obj.key.clone(),
        annotations: obj.annotations(),
        labels: obj.labels(),
        finalizers,
    };
    let shell = json!({
        "apiVersion": obj.api_version,
        "kind": obj.kind,
        "metadata": Value::Object(kept_meta),
    });
    (StoredObject::new(obj.key.clone(), shell), evidence)
}

/// Produces a sanitized [`ClusterSnapshot`] for clean-start oracle evaluation
/// alongside extracted [`RecoveryEvidence`] metadata shells.
///
/// Objects in `cfg.drop_keys` are omitted. Objects in `cfg.recovery_shells`
/// (unless dropped) are replaced with metadata shells preserving `uid`,
/// `generation`, `labels`, `annotations`, `ownerReferences`, and `finalizers`
/// while stripping `.status` and payload fields. Remaining objects have all
/// matching `cfg.strip_rules` applied.
#[must_use]
pub fn clean_cluster_for_oracle(
    snapshot: &ClusterSnapshot,
    cfg: &OracleSanitizeConfig,
) -> (ClusterSnapshot, Vec<RecoveryEvidence>) {
    let shell_keys: BTreeSet<&ObjectKey> = cfg.recovery_shells.iter().collect();
    let mut cleaned = ClusterSnapshot::default();
    let mut evidence = Vec::new();

    for (key, obj) in &snapshot.objects {
        if cfg.drop_keys.contains(key) {
            continue;
        }
        if shell_keys.contains(key) {
            let (shell_obj, ev) = build_recovery_shell(obj);
            cleaned.insert(shell_obj);
            evidence.push(ev);
            continue;
        }
        let mut next = obj.clone();
        for rule in &cfg.strip_rules {
            if rule.gvr == key.gvr {
                apply_status_strip_rule(&mut next.raw, rule);
            }
        }
        cleaned.insert(next);
    }

    (cleaned, evidence)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::GvrSelector;

    #[test]
    fn apply_status_strip_rule_handles_whole_and_shared_slice() {
        let gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
        let mut obj = json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "status": {
                "parents": [
                    {"controllerName": "mine.io/c", "parentRef": {"name": "a"}},
                    {"controllerName": "other.io/c", "parentRef": {"name": "b"}}
                ]
            }
        });
        let rule_mine = StatusStripRule::shared_slice_by_field(
            gvr.clone(),
            vec!["status".into(), "parents".into()],
            "controllerName",
            "mine.io/c",
        );
        assert!(apply_status_strip_rule(&mut obj, &rule_mine));
        assert!(!apply_status_strip_rule(&mut obj, &rule_mine));
        assert_eq!(obj["status"]["parents"].as_array().map(Vec::len), Some(1));
        assert_eq!(
            obj["status"]["parents"][0]["controllerName"],
            json!("other.io/c")
        );

        let rule_other = StatusStripRule::shared_slice_by_field(
            gvr.clone(),
            vec!["status".into(), "parents".into()],
            "controllerName",
            "other.io/c",
        );
        assert!(apply_status_strip_rule(&mut obj, &rule_other));
        assert!(obj.get("status").is_none());

        let mut whole_obj = json!({"status": {"ready": true}});
        let whole_rule = StatusStripRule::whole_status(gvr);
        assert!(apply_status_strip_rule(&mut whole_obj, &whole_rule));
        assert!(!apply_status_strip_rule(&mut whole_obj, &whole_rule));
        assert!(whole_obj.get("status").is_none());
    }

    #[test]
    fn clean_cluster_drops_strips_and_extracts_recovery_shells() {
        let gw_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "gateways");
        let child_gvr = GvrSelector::core("v1", "services");
        let dep_gvr = GvrSelector::new("apps", "v1", "deployments");

        let gw_key = ObjectKey::namespaced(gw_gvr.clone(), "infra", "gw");
        let svc_key = ObjectKey::namespaced(child_gvr, "infra", "gw-svc");
        let dep_key = ObjectKey::namespaced(dep_gvr, "infra", "gw-dp");

        let mut snap = ClusterSnapshot::default();
        snap.insert(StoredObject::new(
            gw_key.clone(),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "Gateway",
                "metadata": {"name": "gw", "namespace": "infra", "uid": "gw-1", "generation": 5},
                "spec": {"gatewayClassName": "demo"},
                "status": {"conditions": [{"type": "Accepted", "status": "True"}]}
            }),
        ));
        snap.insert(StoredObject::new(
            svc_key.clone(),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "gw-svc", "namespace": "infra"},
                "spec": {"type": "ClusterIP"}
            }),
        ));
        snap.insert(StoredObject::new(
            dep_key.clone(),
            json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {
                    "name": "gw-dp",
                    "namespace": "infra",
                    "uid": "dp-1",
                    "generation": 3,
                    "labels": {"recovery": "true"},
                    "annotations": {"note": "keep"},
                    "finalizers": ["demo.io/cleanup"]
                },
                "spec": {"replicas": 2},
                "status": {"readyReplicas": 2}
            }),
        ));

        let cfg = OracleSanitizeConfig {
            strip_rules: vec![StatusStripRule::whole_status(gw_gvr)],
            drop_keys: BTreeSet::from([svc_key.clone()]),
            recovery_shells: vec![dep_key.clone()],
        };

        let (cleaned, evidence) = clean_cluster_for_oracle(&snap, &cfg);
        assert!(cleaned.get(&svc_key).is_none());

        let gw = cleaned.get(&gw_key).expect("gw retained");
        assert!(gw.raw.get("status").is_none());
        assert_eq!(gw.raw["spec"]["gatewayClassName"], json!("demo"));

        let dep_shell = cleaned.get(&dep_key).expect("dep shell retained");
        assert_eq!(dep_shell.uid(), Some("dp-1"));
        assert_eq!(dep_shell.generation(), Some(3));
        assert_eq!(dep_shell.label("recovery"), Some("true"));
        assert_eq!(dep_shell.annotation("note"), Some("keep"));
        assert_eq!(
            dep_shell.raw["metadata"]["finalizers"],
            json!(["demo.io/cleanup"])
        );
        assert!(dep_shell.raw.get("spec").is_none());
        assert!(dep_shell.raw.get("status").is_none());

        assert_eq!(evidence.len(), 1);
        assert_eq!(evidence[0].key, dep_key);
        assert_eq!(
            evidence[0].labels.get("recovery").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            evidence[0].annotations.get("note").map(String::as_str),
            Some("keep")
        );
        assert_eq!(evidence[0].finalizers, vec!["demo.io/cleanup"]);
    }
}
