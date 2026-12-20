//! Live target `Deployment` inspection, pod drain counting, and atomic
//! `resourceVersion`-CAS fence, bounce, and circuit-breaker mutations for
//! [`KubeClusterPort`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use cupeler_types::TargetRef;
use k8s_openapi::api::apps::v1::{Deployment, ReplicaSet};
use k8s_openapi::api::core::v1::Pod;
use kube::api::{Api, PostParams};

use super::{KubeClusterPort, list_all_typed, map_kube_error};
use crate::port::{
    CIRCUIT_BROKEN_ANNOTATION, CIRCUIT_BROKEN_BY_ANNOTATION, CIRCUIT_BROKEN_GEN_ANNOTATION,
    FENCE_PLAN_ANNOTATION, FENCED_BY_ANNOTATION, PRE_FENCE_REPLICAS_ANNOTATION, PersistedFencePlan,
    PortError, RESTARTED_GEN_ANNOTATION, TargetExpectedRevision, TargetWorkloadStatus,
    ensure_target_control_ownership, validate_target_ref,
};

fn effective_spec_replicas(dep: &Deployment) -> i32 {
    dep.spec.replicas.unwrap_or(1)
}

fn verify_expected_deployment(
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

fn annotations_mut(dep: &mut Deployment) -> &mut BTreeMap<String, String> {
    dep.metadata.annotations.get_or_insert_with(BTreeMap::new)
}

fn restore_pre_fence_replicas(dep: &mut Deployment) {
    let current = effective_spec_replicas(dep);
    let parsed = dep
        .metadata
        .annotations
        .as_mut()
        .and_then(|anns| anns.remove(PRE_FENCE_REPLICAS_ANNOTATION))
        .and_then(|raw| raw.parse::<i32>().ok())
        .filter(|&r| r >= 0);
    match parsed {
        Some(replicas) => dep.spec.replicas = Some(replicas),
        None if current <= 0 => dep.spec.replicas = Some(1),
        None => {}
    }
}

fn set_restart_annotation(dep: &mut Deployment, restart_token: &str) {
    let meta = dep
        .spec
        .template
        .metadata
        .get_or_insert_with(Default::default);
    let anns = meta.annotations.get_or_insert_with(BTreeMap::new);
    anns.insert(RESTARTED_GEN_ANNOTATION.into(), restart_token.into());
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
        dep_uid: &str,
    ) -> Result<usize, PortError> {
        let rs_api: Api<ReplicaSet> = Api::namespaced(self.client.clone(), target_ns);
        let rs_uids: BTreeSet<String> = list_all_typed(&rs_api)
            .await
            .map_err(map_kube_error)?
            .into_iter()
            .filter(|rs| {
                rs.metadata
                    .owner_references
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .any(|r| r.uid == dep_uid)
            })
            .filter_map(|rs| rs.metadata.uid)
            .collect();

        let pod_api: Api<Pod> = Api::namespaced(self.client.clone(), target_ns);
        let count = list_all_typed(&pod_api)
            .await
            .map_err(map_kube_error)?
            .into_iter()
            .filter(|pod| {
                let phase = pod.status.as_ref().and_then(|s| s.phase.as_deref());
                if matches!(phase, Some("Succeeded" | "Failed")) {
                    return false;
                }
                pod.metadata
                    .owner_references
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .any(|r| r.uid == dep_uid || rs_uids.contains(&r.uid))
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
            Some(self.count_live_owned_pods(target_ns, &uid).await?)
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
        let mut dep = api.get(&target_ref.name).await.map_err(map_kube_error)?;
        verify_expected_deployment(&dep, target_ns, &target_ref.name, expected)?;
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

        let orig_replicas = effective_spec_replicas(&dep);
        let anns = annotations_mut(&mut dep);
        anns.entry(PRE_FENCE_REPLICAS_ANNOTATION.into())
            .or_insert_with(|| orig_replicas.to_string());
        anns.insert(pause_annotation.into(), "true".into());
        if let Some(owner) = fenced_by {
            anns.insert(FENCED_BY_ANNOTATION.into(), owner.into());
        }
        if let Some(plan) = fence_plan_json {
            anns.insert(FENCE_PLAN_ANNOTATION.into(), plan.into());
        }
        dep.spec.replicas = Some(0);
        api.replace(&target_ref.name, &PostParams::default(), &dep)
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
        let mut dep = api.get(&target_ref.name).await.map_err(map_kube_error)?;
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
        let mut plan = parsed.unwrap_or(PersistedFencePlan {
            assay_id: None,
            actions: Vec::new(),
            scrub_completed: true,
            generation: None,
            fenced_at_secs: None,
        });
        plan.scrub_completed = true;
        let encoded =
            serde_json::to_string(&plan).map_err(|err| PortError::Invalid(err.to_string()))?;
        annotations_mut(&mut dep).insert(FENCE_PLAN_ANNOTATION.into(), encoded);
        api.replace(&target_ref.name, &PostParams::default(), &dep)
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
        let mut dep = api.get(&target_ref.name).await.map_err(map_kube_error)?;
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
            if let Some(anns) = dep.metadata.annotations.as_mut() {
                anns.remove(FENCED_BY_ANNOTATION);
            }
        }
        if let Some(anns) = dep.metadata.annotations.as_mut() {
            anns.remove(pause_annotation);
            anns.remove(FENCE_PLAN_ANNOTATION);
        }
        restore_pre_fence_replicas(&mut dep);
        if effective_spec_replicas(&dep) > 0 {
            set_restart_annotation(&mut dep, restart_token);
        }
        api.replace(&target_ref.name, &PostParams::default(), &dep)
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
        let mut dep = api.get(&target_ref.name).await.map_err(map_kube_error)?;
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
        set_restart_annotation(&mut dep, restart_token);
        api.replace(&target_ref.name, &PostParams::default(), &dep)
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
        let mut dep = api.get(&target_ref.name).await.map_err(map_kube_error)?;
        verify_expected_deployment(&dep, target_ns, &target_ref.name, expected)?;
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

        let orig_replicas = effective_spec_replicas(&dep);
        let anns = annotations_mut(&mut dep);
        anns.entry(PRE_FENCE_REPLICAS_ANNOTATION.into())
            .or_insert_with(|| orig_replicas.to_string());
        anns.insert(CIRCUIT_BROKEN_ANNOTATION.into(), "true".into());
        anns.insert(CIRCUIT_BROKEN_BY_ANNOTATION.into(), owner.into());
        anns.insert(CIRCUIT_BROKEN_GEN_ANNOTATION.into(), generation.to_string());
        anns.insert(pause_annotation.into(), "true".into());
        if allow_scale_zero {
            dep.spec.replicas = Some(0);
        }
        api.replace(&target_ref.name, &PostParams::default(), &dep)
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
        let mut dep = api.get(&target_ref.name).await.map_err(map_kube_error)?;
        let owner = dep
            .metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(CIRCUIT_BROKEN_BY_ANNOTATION))
            .map(String::as_str);
        if owner != Some(expected_owner) {
            return Ok(());
        }
        if let Some(anns) = dep.metadata.annotations.as_mut() {
            anns.remove(CIRCUIT_BROKEN_ANNOTATION);
            anns.remove(CIRCUIT_BROKEN_BY_ANNOTATION);
            anns.remove(CIRCUIT_BROKEN_GEN_ANNOTATION);
            anns.remove(pause_annotation);
        }
        restore_pre_fence_replicas(&mut dep);
        if effective_spec_replicas(&dep) > 0 {
            set_restart_annotation(&mut dep, restart_token);
        }
        api.replace(&target_ref.name, &PostParams::default(), &dep)
            .await
            .map_err(map_kube_error)?;
        Ok(())
    }
}
