//! Thin adapter over [`kube::runtime::finalizer::finalizer`] plus an optional
//! strict `resourceVersion` CAS finalizer patcher.

use std::fmt::Debug;
use std::future::Future;
use std::sync::Arc;

use kube::api::{Api, Patch, PatchParams};
use kube::core::object::HasStatus;
use kube::{Resource, ResourceExt};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use thiserror::Error;

pub use kube::runtime::finalizer::{Error as FinalizerError, Event as FinalizerEvent};

use crate::outcome::ReconcileOutcome;

/// Error returned by [`RvFinalizerPatcher`] helpers.
#[derive(Debug, Error)]
pub enum FinalizerPatchError {
    /// Target object is missing a non-empty `metadata.resourceVersion`.
    #[error("object is missing metadata.resourceVersion")]
    MissingResourceVersion,
    /// Kubernetes API patch call failed.
    #[error("kubernetes finalizer patch failed: {0}")]
    Kube(#[from] kube::Error),
}

/// Thin adapter around [`kube::runtime::finalizer::finalizer`] (which uses
/// RFC 6902 JSON-Patch `test` preconditions to add/remove the finalizer) that
/// maps the reconciler's [`ReconcileOutcome`] cleanly back to the caller.
pub async fn run_finalizer<K, ReconcileFut, E>(
    api: &Api<K>,
    finalizer_name: &str,
    obj: Arc<K>,
    reconcile: impl FnOnce(FinalizerEvent<K>) -> ReconcileFut,
) -> Result<ReconcileOutcome, FinalizerError<E>>
where
    K: Resource<DynamicType = ()> + Clone + DeserializeOwned + Serialize + Debug + Send + Sync,
    ReconcileFut: Future<Output = Result<ReconcileOutcome, E>>,
    E: std::error::Error + Send + 'static,
{
    let mut captured: Option<ReconcileOutcome> = None;
    let captured_ref = &mut captured;
    let _ = kube::runtime::finalizer::finalizer(api, finalizer_name, obj, |event| async move {
        let outcome = reconcile(event).await?;
        *captured_ref = Some(outcome);
        Ok::<kube::runtime::controller::Action, E>(outcome.into())
    })
    .await?;
    Ok(captured.unwrap_or(ReconcileOutcome::AwaitChange))
}

/// Optional helper for controllers requiring strict `metadata.resourceVersion`
/// optimistic concurrency (CAS) on finalizer additions and removals.
pub struct RvFinalizerPatcher;

impl RvFinalizerPatcher {
    /// Appends `finalizer_name` using a `Merge` patch guarded by
    /// `metadata.resourceVersion`. Returns `Ok(None)` without issuing a write
    /// if the finalizer is already present, and fails closed with
    /// [`FinalizerPatchError::MissingResourceVersion`] before issuing a write
    /// if `obj` has no non-empty `metadata.resourceVersion`.
    pub async fn ensure_present<K>(
        api: &Api<K>,
        obj: &K,
        finalizer_name: &str,
    ) -> Result<Option<K>, FinalizerPatchError>
    where
        K: Resource<DynamicType = ()> + Clone + Debug + DeserializeOwned + Serialize + HasStatus,
    {
        if obj.finalizers().iter().any(|f| f == finalizer_name) {
            return Ok(None);
        }
        let rv = obj
            .resource_version()
            .filter(|v| !v.is_empty())
            .ok_or(FinalizerPatchError::MissingResourceVersion)?;
        let name = obj.name_any();
        let mut next: Vec<String> = obj.finalizers().to_vec();
        next.push(finalizer_name.to_string());
        let patch = json!({
            "metadata": {
                "resourceVersion": rv,
                "finalizers": next,
            }
        });
        api.patch(&name, &PatchParams::default(), &Patch::Merge(&patch))
            .await
            .map(Some)
            .map_err(FinalizerPatchError::Kube)
    }

    /// Removes `finalizer_name` using a `Merge` patch guarded by
    /// `metadata.resourceVersion`. Returns `Ok(None)` without issuing a write
    /// if the finalizer is not present, and fails closed with
    /// [`FinalizerPatchError::MissingResourceVersion`] before issuing a write
    /// if `obj` has no non-empty `metadata.resourceVersion`.
    pub async fn remove<K>(
        api: &Api<K>,
        obj: &K,
        finalizer_name: &str,
    ) -> Result<Option<K>, FinalizerPatchError>
    where
        K: Resource<DynamicType = ()> + Clone + Debug + DeserializeOwned + Serialize + HasStatus,
    {
        if !obj.finalizers().iter().any(|f| f == finalizer_name) {
            return Ok(None);
        }
        let rv = obj
            .resource_version()
            .filter(|v| !v.is_empty())
            .ok_or(FinalizerPatchError::MissingResourceVersion)?;
        let name = obj.name_any();
        let next: Vec<String> = obj
            .finalizers()
            .iter()
            .filter(|f| f.as_str() != finalizer_name)
            .cloned()
            .collect();
        let finalizers_val = if next.is_empty() {
            serde_json::Value::Null
        } else {
            json!(next)
        };
        let patch = json!({
            "metadata": {
                "resourceVersion": rv,
                "finalizers": finalizers_val,
            }
        });
        api.patch(&name, &PatchParams::default(), &Patch::Merge(&patch))
            .await
            .map(Some)
            .map_err(FinalizerPatchError::Kube)
    }
}
