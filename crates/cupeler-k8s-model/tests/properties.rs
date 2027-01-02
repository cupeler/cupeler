//! Property tests for server-side apply in the in-memory API server.
//!
//! Every ESR result rests on this server behaving like a real one, so these
//! check laws of server-side apply over arbitrary histories of applies.

#![cfg(all(feature = "test-harness", not(coverage)))]

use std::collections::BTreeMap;

use cupeler_k8s_model::{
    CapturedRequest, GvrSelector, InMemoryApiServer, ListTopology, ManualClock, ObjectKey,
    ResourceRegistry,
};
use proptest::prelude::*;
use serde_json::{Map, Value, json};

const MANAGERS: [&str; 3] = ["a", "b", "c"];

fn items() -> GvrSelector {
    GvrSelector::new("example.org", "v1", "items")
}

/// A server for one custom resource with a list of each topology.
fn server() -> InMemoryApiServer {
    let mut registry = ResourceRegistry::with_default_builtins();
    let topologies = BTreeMap::from([
        (
            "/spec/entries".to_owned(),
            ListTopology::MapByKeys(vec!["name".into()]),
        ),
        ("/spec/tags".to_owned(), ListTopology::Set),
    ]);
    registry.register_crd(items(), "Item", true, true, topologies);
    InMemoryApiServer::new(registry)
}

fn apply(server: &mut InMemoryApiServer, manager: &str, spec: &Value, force: bool) -> u16 {
    let body = json!({
        "apiVersion": "example.org/v1",
        "kind": "Item",
        "metadata": { "name": "x", "namespace": "n" },
        "spec": spec,
    });
    let request = CapturedRequest {
        method: "PATCH".into(),
        uri: format!(
            "/apis/example.org/v1/namespaces/n/items/x?fieldManager={manager}&force={force}"
        ),
        headers: vec![("content-type".into(), "application/apply-patch+yaml".into())],
        body: serde_json::to_vec(&body).expect("serializes"),
    };
    server.handle_http(&request, &ManualClock::new(100)).status
}

fn stored(server: &InMemoryApiServer) -> Value {
    let key = ObjectKey::namespaced(items(), "n", "x");
    server.get_object(&key).cloned().unwrap_or(Value::Null)
}

/// A `spec` that sets map keys, associative list entries, and set members drawn
/// from `keys`.
fn spec(keys: std::ops::Range<u8>) -> impl Strategy<Value = Value> {
    let value = || prop::option::of(0..3u8);
    (
        prop::collection::btree_map(keys.clone(), 0..3u8, 0..3),
        prop::collection::btree_map(keys.clone(), (value(), value()), 0..3),
        prop::collection::btree_set(keys, 0..3),
    )
        .prop_map(|(map, entries, tags)| {
            let map: Map<_, _> = map
                .into_iter()
                .map(|(k, v)| (format!("k{k}"), json!(v)))
                .collect();
            let entries: Vec<_> = entries
                .into_iter()
                .map(|(k, (v, w))| {
                    let mut entry = json!({ "name": format!("e{k}") });
                    for (field, value) in [("v", v), ("w", w)] {
                        if let Some(value) = value {
                            entry[field] = json!(value);
                        }
                    }
                    entry
                })
                .collect();
            let tags: Vec<_> = tags.into_iter().map(|k| format!("t{k}")).collect();
            let mut spec = json!({ "map": map, "entries": entries, "tags": tags });
            let fields = spec.as_object_mut().expect("is an object");
            fields.retain(|_, v| *v != json!({}) && *v != json!([]));
            spec
        })
}

/// Drops empty containers and list order, neither of which apply promises.
fn normalize(value: &Value) -> Value {
    match value {
        Value::Object(map) => map
            .iter()
            .map(|(k, v)| (k.clone(), normalize(v)))
            .filter(|(_, v)| !v.is_null() && *v != json!({}) && *v != json!([]))
            .collect(),
        Value::Array(list) => {
            let mut list: Vec<_> = list.iter().map(normalize).collect();
            list.sort_by_key(Value::to_string);
            Value::Array(list)
        }
        scalar => scalar.clone(),
    }
}

fn stored_spec(server: &InMemoryApiServer) -> Value {
    normalize(&stored(server)["spec"])
}

proptest! {
    // Rare shapes need more than the default of 256 cases to turn up.
    #![proptest_config(ProptestConfig::with_cases(4096))]

    #[test]
    fn rejected_applies_change_nothing_and_repeats_are_no_ops(
        history in prop::collection::vec(
            (prop::sample::select(&MANAGERS[..]), spec(0..4), any::<bool>()),
            1..8,
        ),
    ) {
        let mut server = server();
        for (manager, spec, force) in &history {
            let before = stored(&server);
            let status = apply(&mut server, manager, spec, *force);
            prop_assert!(server.take_modeling_gap().is_none());
            let after = stored(&server);
            if status >= 300 {
                // A conflict, or an object that would be invalid once merged.
                prop_assert!(matches!(status, 409 | 422), "status {status}");
                prop_assert!(!(*force && status == 409), "forced applies cannot conflict");
                prop_assert_eq!(before, after);
            } else {
                prop_assert!(apply(&mut server, manager, spec, *force) < 300);
                prop_assert_eq!(after, stored(&server));
            }
        }
    }

    /// Fields a sole manager stops applying are removed, so history is irrelevant.
    #[test]
    fn a_sole_managers_last_apply_wins(history in prop::collection::vec(spec(0..4), 1..6)) {
        let (mut replayed, mut direct) = (server(), server());
        let mut last = None;
        for spec in &history {
            if apply(&mut replayed, "a", spec, false) < 300 {
                last = Some(spec);
            }
        }
        if let Some(spec) = last {
            prop_assert!(apply(&mut direct, "a", spec, false) < 300);
        }
        prop_assert_eq!(stored_spec(&replayed), stored_spec(&direct));
    }

    #[test]
    fn managers_of_different_fields_commute(left in spec(0..3), right in spec(3..6)) {
        let (mut left_first, mut right_first) = (server(), server());
        prop_assert!(apply(&mut left_first, "a", &left, false) < 300);
        prop_assert!(apply(&mut left_first, "b", &right, false) < 300);
        prop_assert!(apply(&mut right_first, "b", &right, false) < 300);
        prop_assert!(apply(&mut right_first, "a", &left, false) < 300);
        prop_assert_eq!(stored_spec(&left_first), stored_spec(&right_first));
    }
}
