//! Lightweight write-ahead intent and receipt helpers for persisting durable
//! controller plans/tokens on Kubernetes annotations before mutating external
//! objects.

use cupeler_k8s_model::Clock;
use kube::api::{Api, Patch, PatchParams};
use kube::{Resource, ResourceExt};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;

/// Durable write-ahead intent or receipt envelope stored prior to issuing
/// external mutations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntentReceipt<T> {
    /// Idempotency/correlation token identifying this intent attempt.
    pub token: String,
    /// Unix timestamp (seconds) when the receipt was recorded.
    pub recorded_at_secs: u64,
    /// Controller-defined intent payload.
    pub payload: T,
}

/// Errors returned by [`WriteAheadIntent`] helpers.
#[derive(Debug, Error)]
pub enum IntentError {
    /// Target object is missing `metadata.name`.
    #[error("object is missing metadata.name")]
    MissingName,
    /// Target object is missing a non-empty `metadata.resourceVersion`.
    #[error("object is missing metadata.resourceVersion")]
    MissingResourceVersion,
    /// Failed to serialize or deserialize an [`IntentReceipt`].
    #[error("failed to encode/decode intent receipt: {0}")]
    Codec(#[from] serde_json::Error),
    /// Kubernetes API call failed.
    #[error("kubernetes intent patch failed: {0}")]
    Kube(#[from] kube::Error),
}

/// Helpers for storing, reading, matching, and clearing JSON [`IntentReceipt`]
/// annotations with `metadata.resourceVersion` optimistic concurrency.
pub struct WriteAheadIntent;

impl WriteAheadIntent {
    /// Constructs a new [`IntentReceipt`] stamped from `clock`.
    #[must_use]
    pub fn prepare_receipt<T>(
        token: impl Into<String>,
        clock: &dyn Clock,
        payload: T,
    ) -> IntentReceipt<T> {
        IntentReceipt {
            token: token.into(),
            recorded_at_secs: clock.now_unix_secs(),
            payload,
        }
    }

    /// Returns `true` if `existing` carries the expected `token`.
    #[must_use]
    pub fn matches_token<T>(existing: Option<&IntentReceipt<T>>, token: &str) -> bool {
        existing.is_some_and(|r| r.token == token)
    }

    /// Reads and deserializes an [`IntentReceipt`] from `annotation_key`.
    pub fn read_annotation<K: ResourceExt, T: DeserializeOwned>(
        obj: &K,
        annotation_key: &str,
    ) -> Result<Option<IntentReceipt<T>>, IntentError> {
        let Some(raw) = obj.annotations().get(annotation_key) else {
            return Ok(None);
        };
        serde_json::from_str(raw)
            .map(Some)
            .map_err(IntentError::Codec)
    }

    /// Persists `receipt` on `annotation_key` using a `Merge` patch guarded by
    /// `metadata.resourceVersion`. Returns a clone of `obj` without issuing a
    /// write when the identical serialized receipt is already present, and
    /// fails closed with [`IntentError::MissingResourceVersion`] before issuing
    /// a write if `obj` has no non-empty `metadata.resourceVersion`.
    pub async fn persist_annotation<K, T>(
        api: &Api<K>,
        obj: &K,
        annotation_key: &str,
        receipt: &IntentReceipt<T>,
    ) -> Result<K, IntentError>
    where
        K: Resource<DynamicType = ()> + Clone + std::fmt::Debug + DeserializeOwned + Serialize,
        T: Serialize,
    {
        let name = obj.name_any();
        if name.is_empty() {
            return Err(IntentError::MissingName);
        }
        let encoded = serde_json::to_string(receipt)?;
        if obj
            .annotations()
            .get(annotation_key)
            .is_some_and(|cur| cur == &encoded)
        {
            return Ok(obj.clone());
        }
        let rv = obj
            .resource_version()
            .filter(|v| !v.is_empty())
            .ok_or(IntentError::MissingResourceVersion)?;

        let mut annotations = serde_json::Map::new();
        annotations.insert(
            annotation_key.to_string(),
            serde_json::Value::String(encoded),
        );
        let patch = json!({
            "metadata": {
                "resourceVersion": rv,
                "annotations": annotations,
            }
        });
        api.patch(&name, &PatchParams::default(), &Patch::Merge(&patch))
            .await
            .map_err(IntentError::Kube)
    }

    /// Clears `annotation_key` using a `Merge` patch guarded by
    /// `metadata.resourceVersion`. Returns `Ok(None)` without issuing a write
    /// when the annotation is already absent, and fails closed with
    /// [`IntentError::MissingResourceVersion`] before issuing a write if `obj`
    /// has no non-empty `metadata.resourceVersion`.
    pub async fn clear_annotation<K>(
        api: &Api<K>,
        obj: &K,
        annotation_key: &str,
    ) -> Result<Option<K>, IntentError>
    where
        K: Resource<DynamicType = ()> + Clone + std::fmt::Debug + DeserializeOwned + Serialize,
    {
        let name = obj.name_any();
        if name.is_empty() {
            return Err(IntentError::MissingName);
        }
        if !obj.annotations().contains_key(annotation_key) {
            return Ok(None);
        }
        let rv = obj
            .resource_version()
            .filter(|v| !v.is_empty())
            .ok_or(IntentError::MissingResourceVersion)?;

        let mut annotations = serde_json::Map::new();
        annotations.insert(annotation_key.to_string(), serde_json::Value::Null);
        let patch = json!({
            "metadata": {
                "resourceVersion": rv,
                "annotations": annotations,
            }
        });
        api.patch(&name, &PatchParams::default(), &Patch::Merge(&patch))
            .await
            .map(Some)
            .map_err(IntentError::Kube)
    }
}
