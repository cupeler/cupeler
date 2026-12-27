//! ESR-safe `/status` patcher implementing apimachinery `SetStatusCondition`
//! timestamp preservation and no-op write suppression via
//! [`cupeler_k8s_model::eq_without_rv_and_managed`].

use cupeler_k8s_model::{Clock, eq_without_rv_and_managed};
use kube::api::{Api, Patch, PatchParams, PostParams};
use kube::{Resource, ResourceExt};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use thiserror::Error;

/// Errors returned by [`StatusPatcher::replace_if_changed`].
#[derive(Debug, Error)]
pub enum StatusPatchError {
    /// Target object is missing `metadata.name`.
    #[error("object is missing metadata.name")]
    MissingName,
    /// Target object is missing a non-empty `metadata.resourceVersion`.
    #[error("object is missing metadata.resourceVersion")]
    MissingResourceVersion,
    /// Failed to serialize status or object payload.
    #[error("failed to serialize status payload: {0}")]
    Serialize(#[from] serde_json::Error),
    /// Kubernetes API call failed.
    #[error("kubernetes status update failed: {0}")]
    Kube(#[from] kube::Error),
}

fn conditions_array_mut<'a>(root: &'a mut Value, pointer: &str) -> Option<&'a mut Vec<Value>> {
    root.pointer_mut(pointer)?.as_array_mut()
}

fn conditions_array<'a>(root: &'a Value, pointer: &str) -> Option<&'a [Value]> {
    root.pointer(pointer)?.as_array().map(Vec::as_slice)
}

/// Preserves `lastTransitionTime` on desired conditions whose `status` matches
/// the existing condition of the same `type`, lazily invoking `now_rfc3339` at
/// most once for any new or transitioning condition.
pub fn reconcile_status_conditions_with<F>(
    existing_status: Option<&Value>,
    desired_status: &mut Value,
    conditions_pointer: &str,
    mut now_rfc3339: F,
) where
    F: FnMut() -> String,
{
    let existing = existing_status.and_then(|s| conditions_array(s, conditions_pointer));
    let Some(desired_conds) = conditions_array_mut(desired_status, conditions_pointer) else {
        return;
    };

    let mut cached_now: Option<String> = None;
    for cond in desired_conds.iter_mut() {
        let Some(cond_obj) = cond.as_object_mut() else {
            continue;
        };
        let Some(cond_type) = cond_obj.get("type").and_then(Value::as_str) else {
            continue;
        };
        let Some(cond_status) = cond_obj.get("status").and_then(Value::as_str) else {
            continue;
        };

        let preserved_ts = existing.and_then(|arr| {
            arr.iter().find_map(|prev| {
                let prev_obj = prev.as_object()?;
                if prev_obj.get("type").and_then(Value::as_str) == Some(cond_type)
                    && prev_obj.get("status").and_then(Value::as_str) == Some(cond_status)
                {
                    prev_obj
                        .get("lastTransitionTime")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                } else {
                    None
                }
            })
        });

        let ts =
            preserved_ts.unwrap_or_else(|| cached_now.get_or_insert_with(&mut now_rfc3339).clone());
        cond_obj.insert("lastTransitionTime".into(), Value::String(ts));
    }
}

/// Convenience wrapper around [`reconcile_status_conditions_with`] using a
/// pre-formatted timestamp string.
pub fn reconcile_status_conditions(
    existing_status: Option<&Value>,
    desired_status: &mut Value,
    conditions_pointer: &str,
    now_rfc3339: &str,
) {
    reconcile_status_conditions_with(existing_status, desired_status, conditions_pointer, || {
        now_rfc3339.to_string()
    });
}

enum StatusWriteMode {
    Replace,
    Apply { field_manager: String, force: bool },
}

/// Writes `/status` only when the logical status (with `lastTransitionTime`
/// preserved on unchanged condition statuses) actually differs from live state.
pub struct StatusPatcher<'a> {
    clock: &'a dyn Clock,
    conditions_pointer: String,
    mode: StatusWriteMode,
}

impl<'a> StatusPatcher<'a> {
    /// Creates a [`StatusPatcher`] using `replace_status` with `resourceVersion`
    /// CAS and conditions located at `"/conditions"`.
    #[must_use]
    pub fn new(clock: &'a dyn Clock) -> Self {
        Self {
            clock,
            conditions_pointer: "/conditions".into(),
            mode: StatusWriteMode::Replace,
        }
    }

    /// Overrides the JSON pointer to the conditions list inside `.status`
    /// (default `"/conditions"`).
    #[must_use]
    pub fn with_conditions_pointer(mut self, pointer: impl Into<String>) -> Self {
        self.conditions_pointer = pointer.into();
        self
    }

    /// Uses Server-Side Apply (`Patch::Apply`) on `/status` instead of
    /// `replace_status`.
    #[must_use]
    pub fn with_ssa(mut self, field_manager: impl Into<String>, force: bool) -> Self {
        self.mode = StatusWriteMode::Apply {
            field_manager: field_manager.into(),
            force,
        };
        self
    }

    /// Reconciles condition `lastTransitionTime` fields against `obj`'s current
    /// `.status`, suppresses the write if unchanged under
    /// [`eq_without_rv_and_managed`], and otherwise updates `/status`.
    ///
    /// Returns `Ok(None)` when no write was issued.
    pub async fn replace_if_changed<K, S>(
        &self,
        api: &Api<K>,
        obj: &K,
        desired_status: S,
    ) -> Result<Option<K>, StatusPatchError>
    where
        K: Resource<DynamicType = ()> + Clone + std::fmt::Debug + DeserializeOwned + Serialize,
        S: Serialize,
    {
        let name = obj.name_any();
        if name.is_empty() {
            return Err(StatusPatchError::MissingName);
        }

        let live_doc = serde_json::to_value(obj)?;
        let existing_status = live_doc.get("status");
        let mut desired_val = serde_json::to_value(desired_status)?;
        reconcile_status_conditions_with(
            existing_status,
            &mut desired_val,
            &self.conditions_pointer,
            || self.clock.now_rfc3339(),
        );

        let live_cmp = match existing_status {
            Some(s) => json!({ "status": s }),
            None => json!({}),
        };
        let desired_cmp = json!({ "status": desired_val });
        if eq_without_rv_and_managed(&live_cmp, &desired_cmp) {
            return Ok(None);
        }

        match &self.mode {
            StatusWriteMode::Replace => {
                if obj.resource_version().is_none_or(|v| v.is_empty()) {
                    return Err(StatusPatchError::MissingResourceVersion);
                }
                let mut payload = live_doc;
                if let Some(map) = payload.as_object_mut() {
                    map.insert("status".into(), desired_val);
                } else {
                    let mut map = Map::new();
                    map.insert("status".into(), desired_val);
                    payload = Value::Object(map);
                }
                let updated: K = serde_json::from_value(payload)?;
                api.replace_status(&name, &PostParams::default(), &updated)
                    .await
                    .map(Some)
                    .map_err(StatusPatchError::Kube)
            }
            StatusWriteMode::Apply {
                field_manager,
                force,
            } => {
                let mut params = PatchParams::apply(field_manager);
                if *force {
                    params = params.force();
                }
                let mut patch = Map::new();
                if let Some(av) = live_doc.get("apiVersion") {
                    patch.insert("apiVersion".into(), av.clone());
                }
                if let Some(kind) = live_doc.get("kind") {
                    patch.insert("kind".into(), kind.clone());
                }
                patch.insert("status".into(), desired_val);
                api.patch_status(&name, &params, &Patch::Apply(&Value::Object(patch)))
                    .await
                    .map(Some)
                    .map_err(StatusPatchError::Kube)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconcile_conditions_preserves_unchanged_and_stamps_transitions_lazily() {
        let existing = json!({
            "conditions": [
                {
                    "type": "Ready",
                    "status": "True",
                    "lastTransitionTime": "2026-01-01T00:00:00Z"
                },
                {
                    "type": "Degraded",
                    "status": "False",
                    "lastTransitionTime": "2026-01-01T00:00:00Z"
                }
            ]
        });

        let mut unchanged = json!({
            "conditions": [
                { "type": "Ready", "status": "True", "reason": "Ok" },
                { "type": "Degraded", "status": "False", "reason": "Clean" }
            ]
        });
        let mut calls = 0usize;
        reconcile_status_conditions_with(Some(&existing), &mut unchanged, "/conditions", || {
            calls += 1;
            "2026-01-02T00:00:00Z".into()
        });
        assert_eq!(calls, 0, "unchanged conditions must not call clock");
        assert_eq!(
            unchanged["conditions"][0]["lastTransitionTime"],
            json!("2026-01-01T00:00:00Z")
        );

        let mut transitioned = json!({
            "conditions": [
                { "type": "Ready", "status": "True" },
                { "type": "Degraded", "status": "True" },
                { "type": "NewCond", "status": "Unknown" }
            ]
        });
        reconcile_status_conditions_with(Some(&existing), &mut transitioned, "/conditions", || {
            calls += 1;
            "2026-01-02T00:00:00Z".into()
        });
        assert_eq!(calls, 1, "clock must be sampled once per batch");
        assert_eq!(
            transitioned["conditions"][0]["lastTransitionTime"],
            json!("2026-01-01T00:00:00Z")
        );
        assert_eq!(
            transitioned["conditions"][1]["lastTransitionTime"],
            json!("2026-01-02T00:00:00Z")
        );
        assert_eq!(
            transitioned["conditions"][2]["lastTransitionTime"],
            json!("2026-01-02T00:00:00Z")
        );

        let mut single = json!({"conditions": [{"type": "Ready", "status": "False"}]});
        reconcile_status_conditions(None, &mut single, "/conditions", "2026-02-01T00:00:00Z");
        assert_eq!(
            single["conditions"][0]["lastTransitionTime"],
            json!("2026-02-01T00:00:00Z")
        );
    }
}
