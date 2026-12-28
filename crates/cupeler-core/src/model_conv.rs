//! Named lossless conversion helpers between `cupeler_types` and
//! `cupeler_k8s_model` wire-compatible structs and enums.
//!
//! Named functions are used instead of `From`/`Into` trait implementations to
//! avoid Rust's orphan rule (`E0117`) while keeping `cupeler-types` free of any
//! dependency on `cupeler-k8s-model`.

/// Converts a [`cupeler_types::GvrSelector`] into a [`cupeler_k8s_model::GvrSelector`].
#[must_use]
pub fn to_model_gvr(gvr: &cupeler_types::GvrSelector) -> cupeler_k8s_model::GvrSelector {
    cupeler_k8s_model::GvrSelector {
        group: gvr.group.clone(),
        version: gvr.version.clone(),
        resource: gvr.resource.clone(),
    }
}

/// Converts a [`cupeler_k8s_model::GvrSelector`] into a [`cupeler_types::GvrSelector`].
#[must_use]
pub fn from_model_gvr(gvr: &cupeler_k8s_model::GvrSelector) -> cupeler_types::GvrSelector {
    cupeler_types::GvrSelector {
        group: gvr.group.clone(),
        version: gvr.version.clone(),
        resource: gvr.resource.clone(),
    }
}

/// Converts a [`cupeler_types::ObjectKey`] into a [`cupeler_k8s_model::ObjectKey`].
#[must_use]
pub fn to_model_object_key(key: &cupeler_types::ObjectKey) -> cupeler_k8s_model::ObjectKey {
    cupeler_k8s_model::ObjectKey {
        gvr: to_model_gvr(&key.gvr),
        namespace: key.namespace.clone(),
        name: key.name.clone(),
    }
}

/// Converts a [`cupeler_k8s_model::ObjectKey`] into a [`cupeler_types::ObjectKey`].
#[must_use]
pub fn from_model_object_key(key: &cupeler_k8s_model::ObjectKey) -> cupeler_types::ObjectKey {
    cupeler_types::ObjectKey {
        gvr: from_model_gvr(&key.gvr),
        namespace: key.namespace.clone(),
        name: key.name.clone(),
    }
}

/// Converts a [`cupeler_types::StatusStripKind`] into a [`cupeler_k8s_model::StatusStripKind`].
#[must_use]
pub fn to_model_status_strip_kind(
    kind: cupeler_types::StatusStripKind,
) -> cupeler_k8s_model::StatusStripKind {
    match kind {
        cupeler_types::StatusStripKind::WholeStatus => {
            cupeler_k8s_model::StatusStripKind::WholeStatus
        }
        cupeler_types::StatusStripKind::SharedSliceByField => {
            cupeler_k8s_model::StatusStripKind::SharedSliceByField
        }
    }
}

/// Converts a [`cupeler_k8s_model::StatusStripKind`] into a [`cupeler_types::StatusStripKind`].
#[must_use]
pub fn from_model_status_strip_kind(
    kind: cupeler_k8s_model::StatusStripKind,
) -> cupeler_types::StatusStripKind {
    match kind {
        cupeler_k8s_model::StatusStripKind::WholeStatus => {
            cupeler_types::StatusStripKind::WholeStatus
        }
        cupeler_k8s_model::StatusStripKind::SharedSliceByField => {
            cupeler_types::StatusStripKind::SharedSliceByField
        }
    }
}

/// Converts a [`cupeler_types::StatusStripRule`] into a [`cupeler_k8s_model::StatusStripRule`].
#[must_use]
pub fn to_model_status_strip_rule(
    rule: &cupeler_types::StatusStripRule,
) -> cupeler_k8s_model::StatusStripRule {
    cupeler_k8s_model::StatusStripRule {
        kind: to_model_status_strip_kind(rule.kind),
        gvr: to_model_gvr(&rule.gvr),
        slice_path: rule.slice_path.clone(),
        field: rule.field.clone(),
        value: rule.value.clone(),
    }
}

/// Converts a [`cupeler_k8s_model::StatusStripRule`] into a [`cupeler_types::StatusStripRule`].
#[must_use]
pub fn from_model_status_strip_rule(
    rule: &cupeler_k8s_model::StatusStripRule,
) -> cupeler_types::StatusStripRule {
    cupeler_types::StatusStripRule {
        kind: from_model_status_strip_kind(rule.kind),
        gvr: from_model_gvr(&rule.gvr),
        slice_path: rule.slice_path.clone(),
        field: rule.field.clone(),
        value: rule.value.clone(),
    }
}

/// Converts a [`cupeler_types::IgnorePathRule`] into a [`cupeler_k8s_model::IgnorePathRule`].
#[must_use]
pub fn to_model_ignore_path_rule(
    rule: &cupeler_types::IgnorePathRule,
) -> cupeler_k8s_model::IgnorePathRule {
    cupeler_k8s_model::IgnorePathRule {
        gvr: rule.gvr.as_ref().map(to_model_gvr),
        path: rule.path.clone(),
    }
}

/// Converts a [`cupeler_k8s_model::IgnorePathRule`] into a [`cupeler_types::IgnorePathRule`].
#[must_use]
pub fn from_model_ignore_path_rule(
    rule: &cupeler_k8s_model::IgnorePathRule,
) -> cupeler_types::IgnorePathRule {
    cupeler_types::IgnorePathRule {
        gvr: rule.gvr.as_ref().map(from_model_gvr),
        path: rule.path.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gvr_round_trips_losslessly() {
        for orig in [
            cupeler_types::GvrSelector::core("v1", "services"),
            cupeler_types::GvrSelector::new("gateway.networking.k8s.io", "v1alpha2", "tcproutes"),
        ] {
            let model = to_model_gvr(&orig);
            assert_eq!(model.group, orig.group);
            assert_eq!(model.version, orig.version);
            assert_eq!(model.resource, orig.resource);
            assert_eq!(from_model_gvr(&model), orig);
        }
    }

    #[test]
    fn object_key_round_trips_losslessly() {
        let core_svc = cupeler_types::GvrSelector::core("v1", "services");
        let node = cupeler_types::GvrSelector::core("v1", "nodes");
        for orig in [
            cupeler_types::ObjectKey::namespaced(core_svc, "apps", "web"),
            cupeler_types::ObjectKey::cluster(node, "worker-1"),
        ] {
            let model = to_model_object_key(&orig);
            assert_eq!(model.namespace, orig.namespace);
            assert_eq!(model.name, orig.name);
            assert_eq!(from_model_object_key(&model), orig);
        }
    }

    #[test]
    fn status_strip_kind_and_rule_round_trip_losslessly() {
        for kind in [
            cupeler_types::StatusStripKind::WholeStatus,
            cupeler_types::StatusStripKind::SharedSliceByField,
        ] {
            let model = to_model_status_strip_kind(kind);
            assert_eq!(from_model_status_strip_kind(model), kind);
        }

        let gvr = cupeler_types::GvrSelector::new("gateway.networking.k8s.io", "v1", "httproutes");
        for orig in [
            cupeler_types::StatusStripRule::whole_status(gvr.clone()),
            cupeler_types::StatusStripRule::shared_slice_by_field(
                gvr,
                vec!["status".into(), "parents".into()],
                "controllerName",
                "example.io/controller",
            ),
        ] {
            let model = to_model_status_strip_rule(&orig);
            assert_eq!(model.slice_path, orig.slice_path);
            assert_eq!(model.field, orig.field);
            assert_eq!(model.value, orig.value);
            assert_eq!(from_model_status_strip_rule(&model), orig);
        }
    }

    #[test]
    fn ignore_path_rule_round_trips_losslessly() {
        let gvr = cupeler_types::GvrSelector::core("v1", "pods");
        for orig in [
            cupeler_types::IgnorePathRule {
                gvr: None,
                path: vec![
                    "metadata".into(),
                    "annotations".into(),
                    "sidecar.istio.io/status".into(),
                ],
            },
            cupeler_types::IgnorePathRule {
                gvr: Some(gvr),
                path: vec![
                    "spec".into(),
                    "containers".into(),
                    r#"k:{"name":"sidecar"}"#.into(),
                    "image".into(),
                ],
            },
        ] {
            let model = to_model_ignore_path_rule(&orig);
            assert_eq!(model.gvr.is_some(), orig.gvr.is_some());
            assert_eq!(model.path, orig.path);
            assert_eq!(from_model_ignore_path_rule(&model), orig);
        }
    }

    #[test]
    fn wire_format_matches_cupeler_types() {
        let gvr =
            cupeler_k8s_model::GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
        let gvr_json = serde_json::to_value(&gvr).expect("serialize gvr");
        let ct_gvr: cupeler_types::GvrSelector =
            serde_json::from_value(gvr_json).expect("deserialize cupeler_types gvr");
        assert_eq!(ct_gvr.group, gvr.group);
        assert_eq!(ct_gvr.version, gvr.version);
        assert_eq!(ct_gvr.resource, gvr.resource);

        let key = cupeler_k8s_model::ObjectKey::namespaced(gvr.clone(), "apps", "r1");
        let key_json = serde_json::to_value(&key).expect("serialize key");
        let ct_key: cupeler_types::ObjectKey =
            serde_json::from_value(key_json).expect("deserialize cupeler_types key");
        assert_eq!(ct_key.namespace, key.namespace);
        assert_eq!(ct_key.name, key.name);

        let rule = cupeler_k8s_model::StatusStripRule::shared_slice_by_field(
            gvr.clone(),
            vec!["status".into(), "parents".into()],
            "controllerName",
            "example.io/ctrl",
        );
        let rule_json = serde_json::to_value(&rule).expect("serialize rule");
        let ct_rule: cupeler_types::StatusStripRule =
            serde_json::from_value(rule_json).expect("deserialize cupeler_types rule");
        assert_eq!(ct_rule.slice_path, rule.slice_path);
        assert_eq!(ct_rule.field, rule.field);
        assert_eq!(ct_rule.value, rule.value);

        let ignore = cupeler_k8s_model::IgnorePathRule {
            gvr: Some(gvr),
            path: vec!["metadata".into(), "annotations".into(), "foo".into()],
        };
        let ignore_json = serde_json::to_value(&ignore).expect("serialize ignore");
        let ct_ignore: cupeler_types::IgnorePathRule =
            serde_json::from_value(ignore_json).expect("deserialize cupeler_types ignore");
        assert_eq!(ct_ignore.path, ignore.path);
    }
}
