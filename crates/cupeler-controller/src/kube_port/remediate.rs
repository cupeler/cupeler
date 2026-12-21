//! Target-`ServiceAccount` impersonated remediation actions (`delete_object`
//! and `strip_object_status`) bound to the drained target [`ScrubTargetGuard`]
//! and object UID/`resourceVersion` preconditions for [`KubeClusterPort`].

use cupeler_core::sanitize::apply_status_strip_rule;
use cupeler_types::{GvrSelector, ObjectKey, StatusStripKind, StatusStripRule, TargetRef};
use http::header::{HeaderName, HeaderValue};
use k8s_openapi::api::apps::v1::Deployment;
use kube::api::{Api, DeleteParams, GetParams, Patch, PatchParams, PostParams};
use kube::core::params::Preconditions;
use kube::core::request::Request as KubeRequest;
use kube::core::{DynamicObject, Resource};
use serde_json::{Map, Value, json};

use super::discovery::resolve_target_service_account;
use super::workload::{effective_spec_replicas, verify_expected_deployment};
use super::{KubeClusterPort, api_resource_for_gvr, is_status_code, map_kube_error};
use crate::port::{
    FENCE_PLAN_ANNOTATION, FENCED_BY_ANNOTATION, ObjectPreconditions, PersistedFencePlan,
    PortError, ScrubTargetGuard, validate_target_ref,
};

fn attach_sa_impersonation(
    req: &mut http::Request<Vec<u8>>,
    target_ns: &str,
    sa_name: &str,
) -> Result<(), PortError> {
    let user = format!("system:serviceaccount:{target_ns}:{sa_name}");
    let user_val = HeaderValue::from_str(&user)
        .map_err(|err| PortError::Invalid(format!("invalid impersonate-user header: {err}")))?;
    let headers = req.headers_mut();
    headers.insert(HeaderName::from_static("impersonate-user"), user_val);
    let group_header = HeaderName::from_static("impersonate-group");
    for group in [
        "system:serviceaccounts".to_string(),
        format!("system:serviceaccounts:{target_ns}"),
        "system:authenticated".to_string(),
    ] {
        let group_val = HeaderValue::from_str(&group).map_err(|err| {
            PortError::Invalid(format!("invalid impersonate-group header: {err}"))
        })?;
        headers.append(group_header.clone(), group_val);
    }
    Ok(())
}

fn merge_patch_diff(orig: &Value, next: &Value) -> Value {
    match (orig, next) {
        (Value::Object(a), Value::Object(b)) => {
            let mut out = Map::new();
            for k in a.keys() {
                if !b.contains_key(k) {
                    out.insert(k.clone(), Value::Null);
                }
            }
            for (k, v_next) in b {
                match a.get(k) {
                    Some(v_orig) if v_orig == v_next => {}
                    Some(v_orig) => {
                        out.insert(k.clone(), merge_patch_diff(v_orig, v_next));
                    }
                    None => {
                        out.insert(k.clone(), v_next.clone());
                    }
                }
            }
            Value::Object(out)
        }
        _ => next.clone(),
    }
}

fn build_status_merge_patch(orig: &Value, candidate: &Value, rv: Option<&str>) -> Value {
    let status_patch = match (orig.get("status"), candidate.get("status")) {
        (Some(_), None) => Value::Null,
        (Some(old_s), Some(new_s)) => merge_patch_diff(old_s, new_s),
        (None, Some(new_s)) => new_s.clone(),
        (None, None) => Value::Object(Map::new()),
    };
    match rv.filter(|s| !s.is_empty()) {
        Some(rv) => json!({
            "metadata": { "resourceVersion": rv },
            "status": status_patch,
        }),
        None => json!({ "status": status_patch }),
    }
}

impl KubeClusterPort {
    async fn resolve_impersonation_identity(
        &self,
        ns: &str,
        target_ref: &TargetRef,
        guard: &ScrubTargetGuard,
    ) -> Result<(String, String), PortError> {
        validate_target_ref(target_ref)?;
        let target_ns = target_ref.namespace.as_deref().unwrap_or(ns);
        let deployments: Api<Deployment> = Api::namespaced(self.client.clone(), target_ns);
        let dep = deployments
            .get(&target_ref.name)
            .await
            .map_err(map_kube_error)?;
        verify_expected_deployment(&dep, target_ns, &target_ref.name, &guard.expected)?;
        if effective_spec_replicas(&dep) != 0 {
            return Err(PortError::Conflict(format!(
                "target {target_ns}/{} is not scaled to zero before scrub",
                target_ref.name
            )));
        }
        let owner = dep
            .metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(FENCED_BY_ANNOTATION))
            .map(String::as_str);
        if owner != Some(guard.fenced_by.as_str()) {
            return Err(PortError::Conflict(format!(
                "target {target_ns}/{} is no longer fenced by {}",
                target_ref.name, guard.fenced_by
            )));
        }
        if let Some(expected_assay) = guard.assay_id.as_deref() {
            let actual_assay = dep
                .metadata
                .annotations
                .as_ref()
                .and_then(|a| a.get(FENCE_PLAN_ANNOTATION))
                .and_then(|raw| serde_json::from_str::<PersistedFencePlan>(raw).ok())
                .and_then(|p| p.assay_id);
            if actual_assay.as_deref() != Some(expected_assay) {
                return Err(PortError::Conflict(format!(
                    "target {target_ns}/{} fence plan assayId mismatch: expected {expected_assay}, actual {actual_assay:?}",
                    target_ref.name
                )));
            }
        }
        let sa = resolve_target_service_account(&dep);
        Ok((target_ns.to_string(), sa))
    }

    async fn impersonated_get_opt(
        &self,
        kube_req: &KubeRequest,
        name: &str,
        impersonate_ns: &str,
        sa_name: &str,
    ) -> Result<Option<DynamicObject>, PortError> {
        let mut req = kube_req
            .get(name, &GetParams::default())
            .map_err(|err| PortError::Invalid(err.to_string()))?;
        attach_sa_impersonation(&mut req, impersonate_ns, sa_name)?;
        match self.client.request::<DynamicObject>(req).await {
            Ok(obj) => Ok(Some(obj)),
            Err(ref err) if is_status_code(err, 404) => Ok(None),
            Err(err) => Err(map_kube_error(err)),
        }
    }

    async fn get_opt_unimpersonated(
        &self,
        kube_req: &KubeRequest,
        name: &str,
    ) -> Result<Option<DynamicObject>, PortError> {
        let req = kube_req
            .get(name, &GetParams::default())
            .map_err(|err| PortError::Invalid(err.to_string()))?;
        match self.client.request::<DynamicObject>(req).await {
            Ok(obj) => Ok(Some(obj)),
            Err(ref err) if is_status_code(err, 404) => Ok(None),
            Err(err) => Err(map_kube_error(err)),
        }
    }

    async fn handle_write_404(
        &self,
        kube_req: &KubeRequest,
        gvr: &GvrSelector,
        name: &str,
    ) -> Result<Option<DynamicObject>, PortError> {
        match self.get_opt_unimpersonated(kube_req, name).await? {
            None => Ok(None),
            Some(_) => {
                self.invalidate_resource_meta(gvr);
                Err(PortError::Conflict(format!(
                    "write endpoint vanished while object {name} still exists; invalidated GVR discovery cache for reassessment"
                )))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn try_put_then_patch_endpoint(
        &self,
        kube_req: &KubeRequest,
        gvr: &GvrSelector,
        name: &str,
        subresource: Option<&str>,
        put_body: &[u8],
        patch_val: &Value,
        impersonate_ns: &str,
        sa_name: &str,
    ) -> Result<Option<DynamicObject>, PortError> {
        let mut put_req = match subresource {
            Some(sub) => {
                kube_req.replace_subresource(sub, name, &PostParams::default(), put_body.to_vec())
            }
            None => kube_req.replace(name, &PostParams::default(), put_body.to_vec()),
        }
        .map_err(|err| PortError::Invalid(err.to_string()))?;
        attach_sa_impersonation(&mut put_req, impersonate_ns, sa_name)?;
        match self.client.request::<DynamicObject>(put_req).await {
            Ok(updated) => Ok(Some(updated)),
            Err(ref err) if is_status_code(err, 404) => {
                self.handle_write_404(kube_req, gvr, name).await
            }
            // On 403 (e.g. patch-only RBAC grant), retry with conditional RFC 7396
            // merge PATCH on the *same* endpoint. Never cross from `/status` 403
            // to the main resource.
            Err(ref err) if is_status_code(err, 403) => {
                let patch = Patch::Merge(patch_val);
                let mut patch_req = match subresource {
                    Some(sub) => {
                        kube_req.patch_subresource(sub, name, &PatchParams::default(), &patch)
                    }
                    None => kube_req.patch(name, &PatchParams::default(), &patch),
                }
                .map_err(|err| PortError::Invalid(err.to_string()))?;
                attach_sa_impersonation(&mut patch_req, impersonate_ns, sa_name)?;
                match self.client.request::<DynamicObject>(patch_req).await {
                    Ok(updated) => Ok(Some(updated)),
                    Err(ref inner) if is_status_code(inner, 404) => {
                        self.handle_write_404(kube_req, gvr, name).await
                    }
                    Err(inner) => Err(map_kube_error(inner)),
                }
            }
            Err(err) => Err(map_kube_error(err)),
        }
    }

    pub(super) async fn delete_object_async(
        &self,
        target_ns: &str,
        target_ref: &TargetRef,
        guard: &ScrubTargetGuard,
        key: &ObjectKey,
        preconditions: &ObjectPreconditions,
    ) -> Result<(), PortError> {
        let (eff_ns, sa) = self
            .resolve_impersonation_identity(target_ns, target_ref, guard)
            .await?;
        let ar = api_resource_for_gvr(&key.gvr);
        let ns_opt = key.namespace.as_deref().filter(|n| !n.is_empty());
        let kube_req = KubeRequest::new(DynamicObject::url_path(&ar, ns_opt));
        let mut dp = DeleteParams::default();
        if preconditions.uid.is_some() || preconditions.resource_version.is_some() {
            dp = dp.preconditions(Preconditions {
                uid: preconditions.uid.clone(),
                resource_version: preconditions.resource_version.clone(),
            });
        }
        let mut req = kube_req
            .delete(&key.name, &dp)
            .map_err(|err| PortError::Invalid(err.to_string()))?;
        attach_sa_impersonation(&mut req, &eff_ns, &sa)?;

        match self.client.request_status::<DynamicObject>(req).await {
            Ok(_) => Ok(()),
            Err(ref err) if is_status_code(err, 404) => Ok(()),
            Err(ref err) if is_status_code(err, 409) || is_status_code(err, 412) => {
                // Verify finalizing state using cupeler's own client because
                // `can_delete_object` requires only `delete` and not `get`.
                match self.get_opt_unimpersonated(&kube_req, &key.name).await {
                    Ok(None) => Ok(()),
                    Ok(Some(obj))
                        if obj.metadata.deletion_timestamp.is_some()
                            && preconditions
                                .uid
                                .as_deref()
                                .is_none_or(|u| obj.metadata.uid.as_deref() == Some(u)) =>
                    {
                        Ok(())
                    }
                    Ok(Some(_)) => Err(PortError::Conflict(format!(
                        "precondition conflict deleting {key}"
                    ))),
                    Err(get_err) => Err(get_err),
                }
            }
            Err(err) => Err(map_kube_error(err)),
        }
    }

    pub(super) async fn strip_object_status_async(
        &self,
        target_ns: &str,
        target_ref: &TargetRef,
        guard: &ScrubTargetGuard,
        key: &ObjectKey,
        rules: &[StatusStripRule],
        preconditions: &ObjectPreconditions,
    ) -> Result<(), PortError> {
        let (eff_ns, sa) = self
            .resolve_impersonation_identity(target_ns, target_ref, guard)
            .await?;
        let ar = api_resource_for_gvr(&key.gvr);
        let ns_opt = key.namespace.as_deref().filter(|n| !n.is_empty());
        let kube_req = KubeRequest::new(DynamicObject::url_path(&ar, ns_opt));

        let Some(obj) = self
            .impersonated_get_opt(&kube_req, &key.name, &eff_ns, &sa)
            .await?
        else {
            return Ok(());
        };
        if let Some(expected_uid) = &preconditions.uid
            && obj.metadata.uid.as_deref() != Some(expected_uid.as_str())
        {
            return Err(PortError::Conflict(format!(
                "uid mismatch stripping status on {key}: expected {expected_uid}"
            )));
        }

        let orig_val: Value =
            serde_json::to_value(&obj).map_err(|err| PortError::Invalid(err.to_string()))?;
        let whole_status_default = if rules.iter().any(|r| r.kind == StatusStripKind::WholeStatus) {
            self.crd_whole_status_default(&key.gvr).await?
        } else {
            None
        };
        let mut candidate = orig_val.clone();
        let mut changed = false;
        for rule in rules {
            if rule_needs_strip_with_default(&orig_val, rule, whole_status_default.as_ref()) {
                changed = true;
                apply_status_strip_rule(&mut candidate, rule);
            }
        }
        if !changed {
            return Ok(());
        }
        if let Some(expected_rv) = &preconditions.resource_version
            && obj.metadata.resource_version.as_deref() != Some(expected_rv.as_str())
        {
            return Err(PortError::Conflict(format!(
                "resourceVersion mismatch stripping status on {key}: expected {expected_rv}"
            )));
        }
        let put_body =
            serde_json::to_vec(&candidate).map_err(|err| PortError::Invalid(err.to_string()))?;
        let patch_val = build_status_merge_patch(
            &orig_val,
            &candidate,
            obj.metadata.resource_version.as_deref(),
        );

        let has_status_sub = self.gvr_has_status_subresource(&key.gvr).await?;
        let subresource = has_status_sub.then_some("status");
        if let Some(updated) = self
            .try_put_then_patch_endpoint(
                &kube_req,
                &key.gvr,
                &key.name,
                subresource,
                &put_body,
                &patch_val,
                &eff_ns,
                &sa,
            )
            .await?
        {
            let returned_val: Value = serde_json::to_value(&updated)
                .map_err(|err| PortError::Invalid(err.to_string()))?;
            let mut still_dirty = false;
            for rule in rules {
                still_dirty |= rule_needs_strip_with_default(
                    &returned_val,
                    rule,
                    whole_status_default.as_ref(),
                );
            }
            if still_dirty {
                self.invalidate_resource_meta(&key.gvr);
                return Err(PortError::Conflict(format!(
                    "status strip write succeeded for {key} but returned object still contains stripped fields; invalidated GVR discovery cache for reassessment"
                )));
            }
        }
        Ok(())
    }
}

pub(super) fn is_recursively_empty_value(val: &Value) -> bool {
    match val {
        Value::Null => true,
        Value::Object(m) => m.values().all(is_recursively_empty_value),
        _ => false,
    }
}

fn strip_recursively_empty_fields(val: &Value) -> Value {
    match val {
        Value::Object(m) => {
            let mut out = Map::new();
            for (k, v) in m {
                if !is_recursively_empty_value(v) {
                    out.insert(k.clone(), strip_recursively_empty_fields(v));
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

fn is_clean_whole_status(actual: Option<&Value>, schema_default: Option<&Value>) -> bool {
    if actual.is_none_or(is_recursively_empty_value) {
        return true;
    }
    match (actual, schema_default) {
        (Some(act), Some(def)) if !is_recursively_empty_value(def) => {
            strip_recursively_empty_fields(act) == strip_recursively_empty_fields(def)
        }
        _ => false,
    }
}

fn rule_needs_strip_with_default(
    obj: &Value,
    rule: &StatusStripRule,
    whole_status_default: Option<&Value>,
) -> bool {
    match rule.kind {
        StatusStripKind::WholeStatus => {
            !is_clean_whole_status(obj.get("status"), whole_status_default)
        }
        StatusStripKind::SharedSliceByField => {
            let mut cloned = obj.clone();
            apply_status_strip_rule(&mut cloned, rule)
        }
    }
}
