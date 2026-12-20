//! Target-`ServiceAccount` impersonated remediation actions (`delete_object`
//! and `strip_object_status`) with UID/`resourceVersion` preconditions for
//! [`KubeClusterPort`].

use cupeler_core::sanitize::apply_status_strip_rule;
use cupeler_types::{ObjectKey, StatusStripRule, TargetRef};
use http::header::{HeaderName, HeaderValue};
use k8s_openapi::api::apps::v1::Deployment;
use kube::api::{Api, DeleteParams, GetParams, PostParams};
use kube::core::params::Preconditions;
use kube::core::request::Request as KubeRequest;
use kube::core::{DynamicObject, Resource};
use serde_json::Value;

use super::discovery::resolve_target_service_account;
use super::{KubeClusterPort, api_resource_for_gvr, is_status_code, map_kube_error};
use crate::port::{ObjectPreconditions, PortError, validate_target_ref};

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

impl KubeClusterPort {
    async fn resolve_impersonation_identity(
        &self,
        ns: &str,
        target_ref: &TargetRef,
    ) -> Result<(String, String), PortError> {
        validate_target_ref(target_ref)?;
        let target_ns = target_ref.namespace.as_deref().unwrap_or(ns);
        let deployments: Api<Deployment> = Api::namespaced(self.client.clone(), target_ns);
        let dep = deployments
            .get(&target_ref.name)
            .await
            .map_err(map_kube_error)?;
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

    pub(super) async fn delete_object_async(
        &self,
        target_ns: &str,
        target_ref: &TargetRef,
        key: &ObjectKey,
        preconditions: &ObjectPreconditions,
    ) -> Result<(), PortError> {
        let (eff_ns, sa) = self
            .resolve_impersonation_identity(target_ns, target_ref)
            .await?;
        let ar = api_resource_for_gvr(&key.gvr);
        let kube_req = KubeRequest::new(DynamicObject::url_path(&ar, key.namespace.as_deref()));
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
                match self
                    .impersonated_get_opt(&kube_req, &key.name, &eff_ns, &sa)
                    .await
                {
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
        key: &ObjectKey,
        rules: &[StatusStripRule],
        preconditions: &ObjectPreconditions,
    ) -> Result<(), PortError> {
        let (eff_ns, sa) = self
            .resolve_impersonation_identity(target_ns, target_ref)
            .await?;
        let ar = api_resource_for_gvr(&key.gvr);
        let kube_req = KubeRequest::new(DynamicObject::url_path(&ar, key.namespace.as_deref()));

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

        let mut candidate: Value =
            serde_json::to_value(&obj).map_err(|err| PortError::Invalid(err.to_string()))?;
        let mut changed = false;
        for rule in rules {
            changed |= apply_status_strip_rule(&mut candidate, rule);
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
        let body =
            serde_json::to_vec(&candidate).map_err(|err| PortError::Invalid(err.to_string()))?;

        let mut status_req = kube_req
            .replace_subresource("status", &key.name, &PostParams::default(), body.clone())
            .map_err(|err| PortError::Invalid(err.to_string()))?;
        attach_sa_impersonation(&mut status_req, &eff_ns, &sa)?;

        match self.client.request::<DynamicObject>(status_req).await {
            Ok(_) => Ok(()),
            // Fall back to main-resource PUT only when the `/status` subresource
            // itself is absent (404), never on Forbidden (403) or Conflict (409).
            Err(ref err) if is_status_code(err, 404) => {
                let mut main_req = kube_req
                    .replace(&key.name, &PostParams::default(), body)
                    .map_err(|err| PortError::Invalid(err.to_string()))?;
                attach_sa_impersonation(&mut main_req, &eff_ns, &sa)?;
                match self.client.request::<DynamicObject>(main_req).await {
                    Ok(_) => Ok(()),
                    Err(ref inner) if is_status_code(inner, 404) => Ok(()),
                    Err(inner) => Err(map_kube_error(inner)),
                }
            }
            Err(err) => Err(map_kube_error(err)),
        }
    }
}
