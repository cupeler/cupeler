//! Live target `Deployment` inspection, label-selector-scoped pod drain
//! counting (including terminating Pods whose `ReplicaSet` was already GC'd),
//! and targeted RFC 7396 `Patch::Merge` `resourceVersion`-CAS fence, bounce,
//! and circuit-breaker mutations for [`KubeClusterPort`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use cupeler_types::TargetRef;
use k8s_openapi::api::apps::v1::{Deployment, ReplicaSet};
use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector;
use kube::api::{Api, ListParams, Patch, PatchParams};
use serde_json::{Map, Value, json};

use super::{KubeClusterPort, list_all_typed, list_all_typed_with_params, map_kube_error};
use crate::port::{
    CIRCUIT_BROKEN_ANNOTATION, CIRCUIT_BROKEN_BY_ANNOTATION, CIRCUIT_BROKEN_GEN_ANNOTATION,
    FENCE_PLAN_ANNOTATION, FENCED_BY_ANNOTATION, PRE_FENCE_REPLICAS_ANNOTATION, PersistedFencePlan,
    PortError, RESTARTED_GEN_ANNOTATION, TargetExpectedRevision, TargetWorkloadStatus,
    ensure_target_control_ownership, validate_target_ref,
};

pub(super) fn effective_spec_replicas(dep: &Deployment) -> i32 {
    dep.spec.replicas.unwrap_or(1)
}

pub(super) fn verify_expected_deployment(
    dep: &Deployment,
    ns: &str,
    target_name: &str,
    expected: &TargetExpectedRevision,
) -> Result<(), PortError> {
    let uid = dep.metadata.uid.as_deref().unwrap_or("");
    let generation = dep.metadata.generation.unwrap_or(1).max(1);
    if uid != expected.uid || generation != expected.generation {
        return Err(PortError::Conflict(format!(
            "target {ns}/{target_name} changed before write: expected uid={} generation={}, actual uid={uid} generation={generation}",
            expected.uid, expected.generation
        )));
    }
    Ok(())
}

fn require_resource_version<'a>(
    dep: &'a Deployment,
    target_ns: &str,
    target_name: &str,
) -> Result<&'a str, PortError> {
    dep.metadata
        .resource_version
        .as_deref()
        .filter(|rv| !rv.is_empty())
        .ok_or_else(|| {
            PortError::Invalid(format!(
                "Deployment {target_ns}/{target_name} missing metadata.resourceVersion"
            ))
        })
}

fn pre_fence_replicas_to_restore(dep: &Deployment) -> Option<i32> {
    let current = effective_spec_replicas(dep);
    let parsed = dep
        .metadata
        .annotations
        .as_ref()
        .and_then(|anns| anns.get(PRE_FENCE_REPLICAS_ANNOTATION))
        .and_then(|raw| raw.parse::<i32>().ok())
        .filter(|&r| r >= 0);
    match parsed {
        Some(replicas) => Some(replicas),
        None if current <= 0 => Some(1),
        None => None,
    }
}

fn selector_is_non_empty(selector: &LabelSelector) -> bool {
    selector
        .match_labels
        .as_ref()
        .is_some_and(|m| !m.is_empty())
        || selector
            .match_expressions
            .as_ref()
            .is_some_and(|e| !e.is_empty())
}

fn label_selector_query(selector: &LabelSelector) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(match_labels) = &selector.match_labels {
        for (k, v) in match_labels {
            parts.push(format!("{k}={v}"));
        }
    }
    if let Some(exprs) = &selector.match_expressions {
        for expr in exprs {
            match expr.operator.as_str() {
                "In" => {
                    if let Some(values) = &expr.values
                        && !values.is_empty()
                    {
                        parts.push(format!("{} in ({})", expr.key, values.join(",")));
                    }
                }
                "NotIn" => {
                    if let Some(values) = &expr.values
                        && !values.is_empty()
                    {
                        parts.push(format!("{} notin ({})", expr.key, values.join(",")));
                    }
                }
                "Exists" => parts.push(expr.key.clone()),
                "DoesNotExist" => parts.push(format!("!{}", expr.key)),
                _ => {}
            }
        }
    }
    (!parts.is_empty()).then(|| parts.join(","))
}

fn matches_label_selector(
    labels: Option<&BTreeMap<String, String>>,
    selector: &LabelSelector,
) -> bool {
    if let Some(match_labels) = &selector.match_labels {
        for (k, expected) in match_labels {
            if labels.and_then(|l| l.get(k)) != Some(expected) {
                return false;
            }
        }
    }
    if let Some(exprs) = &selector.match_expressions {
        for expr in exprs {
            let val = labels.and_then(|l| l.get(&expr.key));
            let ok = match expr.operator.as_str() {
                "In" => val.is_some_and(|v| {
                    expr.values
                        .as_deref()
                        .unwrap_or(&[])
                        .iter()
                        .any(|cand| cand == v)
                }),
                "NotIn" => val.is_none_or(|v| {
                    !expr
                        .values
                        .as_deref()
                        .unwrap_or(&[])
                        .iter()
                        .any(|cand| cand == v)
                }),
                "Exists" => val.is_some(),
                "DoesNotExist" => val.is_none(),
                _ => false,
            };
            if !ok {
                return false;
            }
        }
    }
    true
}

fn build_deployment_merge_patch(
    rv: &str,
    annotations: Map<String, Value>,
    replicas: Option<i32>,
    restart_token: Option<&str>,
) -> Value {
    let mut metadata = Map::new();
    metadata.insert("resourceVersion".into(), Value::String(rv.to_string()));
    if !annotations.is_empty() {
        metadata.insert("annotations".into(), Value::Object(annotations));
    }
    let mut root = Map::new();
    root.insert("metadata".into(), Value::Object(metadata));

    let mut spec = Map::new();
    if let Some(r) = replicas {
        spec.insert("replicas".into(), json!(r));
    }
    if let Some(tok) = restart_token {
        spec.insert(
            "template".into(),
            json!({
                "metadata": {
                    "annotations": {
                        RESTARTED_GEN_ANNOTATION: tok
                    }
                }
            }),
        );
    }
    if !spec.is_empty() {
        root.insert("spec".into(), Value::Object(spec));
    }
    Value::Object(root)
}

impl KubeClusterPort {
    pub(super) async fn target_deployment_async(
        &self,
        ns: &str,
        target_ref: &TargetRef,
    ) -> Result<Option<Arc<Deployment>>, PortError> {
        validate_target_ref(target_ref)?;
        let target_ns = target_ref.namespace.as_deref().unwrap_or(ns);
        let api: Api<Deployment> = Api::namespaced(self.client.clone(), target_ns);
        let dep = api.get(&target_ref.name).await.map_err(map_kube_error)?;
        Ok(Some(Arc::new(dep)))
    }

    async fn count_live_owned_pods(
        &self,
        target_ns: &str,
        dep: &Deployment,
        dep_uid: &str,
    ) -> Result<usize, PortError> {
        let lp = match label_selector_query(&dep.spec.selector) {
            Some(query) => ListParams::default().labels(&query),
            None => ListParams::default(),
        };
        let rs_api: Api<ReplicaSet> = Api::namespaced(self.client.clone(), target_ns);
        let mut owned_rs_uids = BTreeSet::new();
        let mut foreign_rs_uids = BTreeSet::new();
        for rs in list_all_typed(&rs_api).await.map_err(map_kube_error)? {
            let Some(rs_uid) = rs.metadata.uid else {
                continue;
            };
            let owners = rs.metadata.owner_references.as_deref().unwrap_or(&[]);
            if owners.iter().any(|r| r.uid == dep_uid) {
                owned_rs_uids.insert(rs_uid);
            } else {
                foreign_rs_uids.insert(rs_uid);
            }
        }

        let has_selector = selector_is_non_empty(&dep.spec.selector);
        let pod_api: Api<Pod> = Api::namespaced(self.client.clone(), target_ns);
        let count = list_all_typed_with_params(&pod_api, &lp)
            .await
            .map_err(map_kube_error)?
            .into_iter()
            .filter(|pod| {
                let phase = pod.status.as_ref().and_then(|s| s.phase.as_deref());
                if matches!(phase, Some("Succeeded" | "Failed")) {
                    return false;
                }
                let owners = pod.metadata.owner_references.as_deref().unwrap_or(&[]);
                if owners
                    .iter()
                    .any(|r| r.uid == dep_uid || owned_rs_uids.contains(&r.uid))
                {
                    return true;
                }
                // Catch terminating Pods whose 0-replica ReplicaSet was already
                // GC'd (e.g. `revisionHistoryLimit: 0`) without matching Jobs,
                // DaemonSets, or Pods owned by another Deployment's ReplicaSet.
                has_selector
                    && matches_label_selector(pod.metadata.labels.as_ref(), &dep.spec.selector)
                    && !owners.iter().any(|r| foreign_rs_uids.contains(&r.uid))
                    && (owners.is_empty() || owners.iter().any(|r| r.kind == "ReplicaSet"))
            })
            .count();
        Ok(count)
    }

    pub(super) async fn target_workload_status_async(
        &self,
        ns: &str,
        target_ref: &TargetRef,
    ) -> Result<TargetWorkloadStatus, PortError> {
        validate_target_ref(target_ref)?;
        let target_ns = target_ref.namespace.as_deref().unwrap_or(ns);
        let api: Api<Deployment> = Api::namespaced(self.client.clone(), target_ns);
        let dep = api.get(&target_ref.name).await.map_err(map_kube_error)?;
        let uid = dep
            .metadata
            .uid
            .clone()
            .filter(|u| !u.is_empty())
            .ok_or_else(|| {
                PortError::Invalid(format!(
                    "Deployment {target_ns}/{} missing metadata.uid",
                    target_ref.name
                ))
            })?;
        let spec_replicas = effective_spec_replicas(&dep);
        let generation = dep.metadata.generation.unwrap_or(1).max(1);
        let status = dep.status.as_ref();
        let observed_generation = status.and_then(|s| s.observed_generation).unwrap_or(0);
        let status_replicas = status.and_then(|s| s.replicas).unwrap_or(0);
        let updated_replicas = status.and_then(|s| s.updated_replicas).unwrap_or(0);
        let available_replicas = status.and_then(|s| s.available_replicas).unwrap_or(0);
        let terminating_replicas = status.and_then(|s| s.terminating_replicas);

        let live_owned_pods = if terminating_replicas != Some(0) || spec_replicas == 0 {
            Some(self.count_live_owned_pods(target_ns, &dep, &uid).await?)
        } else {
            None
        };

        Ok(TargetWorkloadStatus {
            uid,
            annotations: dep.metadata.annotations.unwrap_or_default(),
            restarted_generation: dep
                .spec
                .template
                .metadata
                .and_then(|m| m.annotations)
                .and_then(|a| a.get(RESTARTED_GEN_ANNOTATION).cloned()),
            spec_replicas,
            status_replicas,
            terminating_replicas,
            live_owned_pods,
            generation,
            observed_generation,
            updated_replicas,
            available_replicas,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn apply_target_fence_async(
        &self,
        ns: &str,
        target_ref: &TargetRef,
        expected: &TargetExpectedRevision,
        pause_annotation: &str,
        fenced_by: Option<&str>,
        fence_plan_json: Option<&str>,
    ) -> Result<(), PortError> {
        validate_target_ref(target_ref)?;
        let target_ns = target_ref.namespace.as_deref().unwrap_or(ns);
        let api: Api<Deployment> = Api::namespaced(self.client.clone(), target_ns);
        let dep = api.get(&target_ref.name).await.map_err(map_kube_error)?;
        verify_expected_deployment(&dep, target_ns, &target_ref.name, expected)?;
        let rv = require_resource_version(&dep, target_ns, &target_ref.name)?;
        let current_anns = dep
            .metadata
            .annotations
            .as_ref()
            .cloned()
            .unwrap_or_default();
        ensure_target_control_ownership(
            &current_anns,
            target_ns,
            &target_ref.name,
            fenced_by,
            false,
        )?;

        let mut anns = Map::new();
        if !current_anns.contains_key(PRE_FENCE_REPLICAS_ANNOTATION) {
            anns.insert(
                PRE_FENCE_REPLICAS_ANNOTATION.into(),
                Value::String(effective_spec_replicas(&dep).to_string()),
            );
        }
        anns.insert(pause_annotation.into(), Value::String("true".into()));
        if let Some(owner) = fenced_by {
            anns.insert(FENCED_BY_ANNOTATION.into(), Value::String(owner.into()));
        }
        if let Some(plan) = fence_plan_json {
            anns.insert(FENCE_PLAN_ANNOTATION.into(), Value::String(plan.into()));
        }
        let replicas_patch = (effective_spec_replicas(&dep) != 0).then_some(0);
        let patch = build_deployment_merge_patch(rv, anns, replicas_patch, None);
        api.patch(
            &target_ref.name,
            &PatchParams::default(),
            &Patch::Merge(&patch),
        )
        .await
        .map_err(map_kube_error)?;
        Ok(())
    }

    pub(super) async fn mark_target_scrub_completed_async(
        &self,
        ns: &str,
        target_ref: &TargetRef,
        fenced_by: Option<&str>,
    ) -> Result<(), PortError> {
        validate_target_ref(target_ref)?;
        let target_ns = target_ref.namespace.as_deref().unwrap_or(ns);
        let api: Api<Deployment> = Api::namespaced(self.client.clone(), target_ns);
        let dep = api.get(&target_ref.name).await.map_err(map_kube_error)?;
        if let Some(expected_owner) = fenced_by
            && dep
                .metadata
                .annotations
                .as_ref()
                .and_then(|a| a.get(FENCED_BY_ANNOTATION))
                .map(String::as_str)
                != Some(expected_owner)
        {
            return Ok(());
        }
        let parsed = dep
            .metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(FENCE_PLAN_ANNOTATION))
            .and_then(|raw| serde_json::from_str::<PersistedFencePlan>(raw).ok());
        if parsed.as_ref().is_some_and(|p| p.scrub_completed) {
            return Ok(());
        }
        let rv = require_resource_version(&dep, target_ns, &target_ref.name)?;
        let mut plan = parsed.unwrap_or(PersistedFencePlan {
            assay_id: None,
            actions: Vec::new(),
            scrub_completed: true,
            generation: None,
            fenced_at_secs: None,
            target_uid: None,
            target_generation: None,
        });
        plan.scrub_completed = true;
        let encoded =
            serde_json::to_string(&plan).map_err(|err| PortError::Invalid(err.to_string()))?;
        let mut anns = Map::new();
        anns.insert(FENCE_PLAN_ANNOTATION.into(), Value::String(encoded));
        let patch = build_deployment_merge_patch(rv, anns, None, None);
        api.patch(
            &target_ref.name,
            &PatchParams::default(),
            &Patch::Merge(&patch),
        )
        .await
        .map_err(map_kube_error)?;
        Ok(())
    }

    pub(super) async fn unfence_and_restart_target_async(
        &self,
        ns: &str,
        target_ref: &TargetRef,
        pause_annotation: &str,
        fenced_by: Option<&str>,
        restart_token: &str,
    ) -> Result<(), PortError> {
        validate_target_ref(target_ref)?;
        let target_ns = target_ref.namespace.as_deref().unwrap_or(ns);
        let api: Api<Deployment> = Api::namespaced(self.client.clone(), target_ns);
        let dep = api.get(&target_ref.name).await.map_err(map_kube_error)?;
        if let Some(expected_owner) = fenced_by {
            let owner = dep
                .metadata
                .annotations
                .as_ref()
                .and_then(|a| a.get(FENCED_BY_ANNOTATION))
                .map(String::as_str);
            if owner != Some(expected_owner) {
                return Ok(());
            }
        }
        let rv = require_resource_version(&dep, target_ns, &target_ref.name)?;
        let mut anns = Map::new();
        if fenced_by.is_some() {
            anns.insert(FENCED_BY_ANNOTATION.into(), Value::Null);
        }
        anns.insert(pause_annotation.into(), Value::Null);
        anns.insert(FENCE_PLAN_ANNOTATION.into(), Value::Null);
        if dep
            .metadata
            .annotations
            .as_ref()
            .is_some_and(|a| a.contains_key(PRE_FENCE_REPLICAS_ANNOTATION))
        {
            anns.insert(PRE_FENCE_REPLICAS_ANNOTATION.into(), Value::Null);
        }
        let restored = pre_fence_replicas_to_restore(&dep);
        let next_replicas = restored.unwrap_or_else(|| effective_spec_replicas(&dep));
        let restart = (next_replicas > 0).then_some(restart_token);
        let patch = build_deployment_merge_patch(rv, anns, restored, restart);
        api.patch(
            &target_ref.name,
            &PatchParams::default(),
            &Patch::Merge(&patch),
        )
        .await
        .map_err(map_kube_error)?;
        Ok(())
    }

    pub(super) async fn bounce_target_pods_async(
        &self,
        ns: &str,
        target_ref: &TargetRef,
        expected: &TargetExpectedRevision,
        restart_token: &str,
    ) -> Result<(), PortError> {
        validate_target_ref(target_ref)?;
        let target_ns = target_ref.namespace.as_deref().unwrap_or(ns);
        let api: Api<Deployment> = Api::namespaced(self.client.clone(), target_ns);
        let dep = api.get(&target_ref.name).await.map_err(map_kube_error)?;
        verify_expected_deployment(&dep, target_ns, &target_ref.name, expected)?;
        if let Some(anns) = dep.metadata.annotations.as_ref() {
            let has_fence =
                anns.contains_key(FENCED_BY_ANNOTATION) || anns.contains_key(FENCE_PLAN_ANNOTATION);
            let has_breaker = anns.get(CIRCUIT_BROKEN_ANNOTATION).map(String::as_str)
                == Some("true")
                || anns.contains_key(CIRCUIT_BROKEN_BY_ANNOTATION);
            if has_fence || has_breaker {
                return Err(PortError::Conflict(format!(
                    "target {target_ns}/{} is fenced or circuit-broken before bounce",
                    target_ref.name
                )));
            }
        }
        let rv = require_resource_version(&dep, target_ns, &target_ref.name)?;
        let patch = build_deployment_merge_patch(rv, Map::new(), None, Some(restart_token));
        api.patch(
            &target_ref.name,
            &PatchParams::default(),
            &Patch::Merge(&patch),
        )
        .await
        .map_err(map_kube_error)?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn circuit_break_target_async(
        &self,
        ns: &str,
        target_ref: &TargetRef,
        expected: &TargetExpectedRevision,
        pause_annotation: &str,
        owner: &str,
        generation: i64,
        allow_scale_zero: bool,
    ) -> Result<(), PortError> {
        validate_target_ref(target_ref)?;
        let target_ns = target_ref.namespace.as_deref().unwrap_or(ns);
        let api: Api<Deployment> = Api::namespaced(self.client.clone(), target_ns);
        let dep = api.get(&target_ref.name).await.map_err(map_kube_error)?;
        verify_expected_deployment(&dep, target_ns, &target_ref.name, expected)?;
        let rv = require_resource_version(&dep, target_ns, &target_ref.name)?;
        let current_anns = dep
            .metadata
            .annotations
            .as_ref()
            .cloned()
            .unwrap_or_default();
        ensure_target_control_ownership(
            &current_anns,
            target_ns,
            &target_ref.name,
            Some(owner),
            true,
        )?;

        let mut anns = Map::new();
        if !current_anns.contains_key(PRE_FENCE_REPLICAS_ANNOTATION) {
            anns.insert(
                PRE_FENCE_REPLICAS_ANNOTATION.into(),
                Value::String(effective_spec_replicas(&dep).to_string()),
            );
        }
        anns.insert(
            CIRCUIT_BROKEN_ANNOTATION.into(),
            Value::String("true".into()),
        );
        anns.insert(
            CIRCUIT_BROKEN_BY_ANNOTATION.into(),
            Value::String(owner.into()),
        );
        anns.insert(
            CIRCUIT_BROKEN_GEN_ANNOTATION.into(),
            Value::String(generation.to_string()),
        );
        anns.insert(pause_annotation.into(), Value::String("true".into()));
        let patch = build_deployment_merge_patch(rv, anns, allow_scale_zero.then_some(0), None);
        api.patch(
            &target_ref.name,
            &PatchParams::default(),
            &Patch::Merge(&patch),
        )
        .await
        .map_err(map_kube_error)?;
        Ok(())
    }

    pub(super) async fn clear_circuit_breaker_async(
        &self,
        ns: &str,
        target_ref: &TargetRef,
        pause_annotation: &str,
        expected_owner: &str,
        restart_token: &str,
    ) -> Result<(), PortError> {
        validate_target_ref(target_ref)?;
        let target_ns = target_ref.namespace.as_deref().unwrap_or(ns);
        let api: Api<Deployment> = Api::namespaced(self.client.clone(), target_ns);
        let dep = api.get(&target_ref.name).await.map_err(map_kube_error)?;
        let owner = dep
            .metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(CIRCUIT_BROKEN_BY_ANNOTATION))
            .map(String::as_str);
        if owner != Some(expected_owner) {
            return Ok(());
        }
        let rv = require_resource_version(&dep, target_ns, &target_ref.name)?;
        let mut anns = Map::new();
        anns.insert(CIRCUIT_BROKEN_ANNOTATION.into(), Value::Null);
        anns.insert(CIRCUIT_BROKEN_BY_ANNOTATION.into(), Value::Null);
        anns.insert(CIRCUIT_BROKEN_GEN_ANNOTATION.into(), Value::Null);
        anns.insert(pause_annotation.into(), Value::Null);
        if dep
            .metadata
            .annotations
            .as_ref()
            .is_some_and(|a| a.contains_key(PRE_FENCE_REPLICAS_ANNOTATION))
        {
            anns.insert(PRE_FENCE_REPLICAS_ANNOTATION.into(), Value::Null);
        }
        let restored = pre_fence_replicas_to_restore(&dep);
        let next_replicas = restored.unwrap_or_else(|| effective_spec_replicas(&dep));
        let restart = (next_replicas > 0).then_some(restart_token);
        let patch = build_deployment_merge_patch(rv, anns, restored, restart);
        api.patch(
            &target_ref.name,
            &PatchParams::default(),
            &Patch::Merge(&patch),
        )
        .await
        .map_err(map_kube_error)?;
        Ok(())
    }
}
