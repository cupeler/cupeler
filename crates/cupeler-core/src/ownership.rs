//! Shared resource classification, JSON path traversal, and status-ownership
//! index shared across `discovery`, `sanitize`, `diff`, and `remediate`.

use std::collections::BTreeMap;

use cupeler_types::{CupelSpec, GvrSelector, StatusStripKind, StatusStripRule};
use serde_json::Value;

use crate::canonical::canonicalize_status;
use crate::discovery::DiscoveredFootprint;
use crate::sanitize::apply_status_strip_rule;
use crate::snapshot::StoredObject;

/// Returns the canonical `coordination.k8s.io/v1` `leases` [`GvrSelector`].
#[must_use]
pub fn lease_gvr() -> GvrSelector {
    GvrSelector::new("coordination.k8s.io", "v1", "leases")
}

/// Returns `true` for high-churn coordination/event resources excluded from
/// controller input/output assays (`events` and `leases`).
#[must_use]
pub fn is_noise_resource(group: &str, resource: &str) -> bool {
    (group.is_empty() && resource == "events")
        || (group == "events.k8s.io" && resource == "events")
        || (group == "coordination.k8s.io" && resource == "leases")
}

/// Returns `true` for high-churn [`GvrSelector`]s excluded from diffs.
#[must_use]
pub fn is_noise_gvr(gvr: &GvrSelector) -> bool {
    is_noise_resource(&gvr.group, &gvr.resource)
}

/// Walks `path` inside a JSON [`Value`], returning the target reference if present.
#[must_use]
pub fn get_path<'a>(v: &'a Value, path: &[String]) -> Option<&'a Value> {
    let mut cur = v;
    for seg in path {
        cur = cur.get(seg.as_str())?;
    }
    Some(cur)
}

fn owned_slice_entries(
    obj: Option<&StoredObject>,
    slice_path: &[String],
    field: &str,
    value: &str,
    extra_volatile_keys: &[String],
) -> Vec<Value> {
    let Some(obj) = obj else {
        return Vec::new();
    };
    let Some(arr) = get_path(&obj.raw, slice_path).and_then(Value::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .filter(|item| item.get(field).and_then(Value::as_str) == Some(value))
        .map(|item| canonicalize_status(item, extra_volatile_keys))
        .collect()
}

fn canonical_whole_status(obj: Option<&StoredObject>, extra_volatile_keys: &[String]) -> Value {
    let Some(obj) = obj else {
        return Value::Null;
    };
    let Some(status) = obj.raw.get("status") else {
        return Value::Null;
    };
    let canon = canonicalize_status(status, extra_volatile_keys);
    if canon.as_object().is_some_and(serde_json::Map::is_empty) {
        Value::Null
    } else {
        canon
    }
}

/// Unified status-ownership index built once per assay from `spec` and `footprint`.
///
/// Used identically by sanitization (stripping controller-owned status), diffing
/// (comparing owned status views), and remediation planning (scrubbing only the
/// specific rules that diverged).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StatusOwnership {
    rules_by_gvr: BTreeMap<GvrSelector, Vec<StatusStripRule>>,
}

impl StatusOwnership {
    /// Builds a [`StatusOwnership`] index from explicit `spec.status_strip` rules
    /// plus discovered `/status` output GVRs without a `SharedSliceByField` override.
    #[must_use]
    pub fn new(spec: &CupelSpec, footprint: &DiscoveredFootprint) -> Self {
        let mut rules_by_gvr: BTreeMap<GvrSelector, Vec<StatusStripRule>> = BTreeMap::new();
        for rule in &spec.status_strip {
            rules_by_gvr
                .entry(rule.gvr.clone())
                .or_default()
                .push(rule.clone());
        }
        for gvr in &footprint.status_output_gvrs {
            rules_by_gvr
                .entry(gvr.clone())
                .or_insert_with(|| vec![StatusStripRule::whole_status(gvr.clone())]);
        }
        Self { rules_by_gvr }
    }

    /// Returns all effective [`StatusStripRule`]s for `gvr`.
    #[must_use]
    pub fn rules_for(&self, gvr: &GvrSelector) -> &[StatusStripRule] {
        self.rules_by_gvr.get(gvr).map_or(&[], Vec::as_slice)
    }

    /// Strips controller-owned `.status` fragments from `raw` in place using the
    /// resolved rules for `gvr`.
    pub fn strip_status(&self, raw: &mut Value, gvr: &GvrSelector) {
        for rule in self.rules_for(gvr) {
            apply_status_strip_rule(raw, rule);
        }
    }

    /// Compares controller-owned status between `prod` and `shadow` and returns
    /// the exact subset of [`StatusStripRule`]s whose owned view differed.
    #[must_use]
    pub fn diff_status(
        &self,
        prod: Option<&StoredObject>,
        shadow: Option<&StoredObject>,
        gvr: &GvrSelector,
        extra_volatile_keys: &[String],
    ) -> Vec<StatusStripRule> {
        let mut diverged = Vec::new();
        for rule in self.rules_for(gvr) {
            match rule.kind {
                StatusStripKind::WholeStatus => {
                    if canonical_whole_status(prod, extra_volatile_keys)
                        != canonical_whole_status(shadow, extra_volatile_keys)
                    {
                        diverged.push(rule.clone());
                    }
                }
                StatusStripKind::SharedSliceByField => {
                    let (Some(field), Some(value)) = (&rule.field, &rule.value) else {
                        continue;
                    };
                    let p_entries = owned_slice_entries(
                        prod,
                        &rule.slice_path,
                        field,
                        value,
                        extra_volatile_keys,
                    );
                    let s_entries = owned_slice_entries(
                        shadow,
                        &rule.slice_path,
                        field,
                        value,
                        extra_volatile_keys,
                    );
                    if p_entries != s_entries {
                        diverged.push(rule.clone());
                    }
                }
            }
        }
        diverged
    }
}
