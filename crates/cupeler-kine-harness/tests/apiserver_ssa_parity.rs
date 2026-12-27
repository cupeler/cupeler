//! Shared SSA, `StatusPatcher::with_ssa`, `/scale`, and `DeleteOptions` parity
//! suite executed offline against [`InMemoryApiServer`] in CI and opt-in
//! against a live local `kine` + `kube-apiserver` via `-- --ignored`.

use std::collections::BTreeMap;

use cupeler_k8s_model::{
    Clock, ClusterSnapshot, GenerationStrategy, GvrSelector, InMemoryApiServer, KubeHarness,
    ListTopology, ManualClock, ObjectKey, ResourceRegistration, ResourceRegistry, StoredObject,
};
use cupeler_kine_harness::{LocalApiserver, LocalApiserverConfig};
use cupeler_kube_runtime::StatusPatcher;
use kube::CustomResource;
use kube::api::{Api, DeleteParams, Patch, PatchParams, PostParams, Preconditions};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(CustomResource, Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq)]
#[kube(
    group = "parity.cupeler.org",
    version = "v1",
    kind = "ParityItem",
    namespaced,
    status = "ParityItemStatus",
    scale = r#"{"specReplicasPath":".spec.replicas","statusReplicasPath":".status.replicas"}"#
)]
struct ParityItemSpec {
    #[serde(default)]
    replicas: i32,
    #[serde(default)]
    entries: Vec<ParityEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tags: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq)]
struct ParityEntry {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    v: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    w: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    k: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq)]
struct ParityItemStatus {
    #[serde(default)]
    replicas: i32,
    #[serde(default)]
    phase: String,
    #[serde(default)]
    conditions: Vec<ParityCondition>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq)]
#[serde(rename_all = "camelCase")]
struct ParityCondition {
    #[serde(rename = "type")]
    type_: String,
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_transition_time: Option<String>,
}

fn parity_gvr() -> GvrSelector {
    GvrSelector::new("parity.cupeler.org", "v1", "parityitems")
}

fn k8s_group_parity_gvr() -> GvrSelector {
    GvrSelector::new("parity.networking.k8s.io", "v1", "k8sgroupparityitems")
}

fn parity_registry() -> ResourceRegistry {
    let mut reg = ResourceRegistry::with_default_builtins();
    let mut lists = BTreeMap::new();
    lists.insert(
        "/spec/entries".into(),
        ListTopology::MapByKeys(vec!["name".into()]),
    );
    lists.insert("/spec/tags".into(), ListTopology::Set);
    lists.insert(
        "/status/conditions".into(),
        ListTopology::MapByKeys(vec!["type".into()]),
    );
    reg.register_builtin(ResourceRegistration {
        gvr: parity_gvr(),
        kind: "ParityItem".into(),
        namespaced: true,
        has_status_subresource: true,
        has_scale_subresource: true,
        is_crd: true,
        allow_unconditional_update: false,
        generation_strategy: GenerationStrategy::CrdWithStatusSubresource,
        list_topologies: lists,
    });

    let mut k8s_group_lists = BTreeMap::new();
    k8s_group_lists.insert(
        "/spec/entries".into(),
        ListTopology::MapByKeys(vec!["name".into()]),
    );
    k8s_group_lists.insert("/spec/tags".into(), ListTopology::Set);
    reg.register_crd(
        k8s_group_parity_gvr(),
        "K8sGroupParityItem",
        true,
        true,
        k8s_group_lists,
    );
    reg
}

#[allow(dead_code)]
fn crd_json(group: &str, kind: &str, list_kind: &str, plural: &str, singular: &str) -> Value {
    json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {
            "name": format!("{plural}.{group}")
        },
        "spec": {
            "group": group,
            "names": {
                "kind": kind,
                "listKind": list_kind,
                "plural": plural,
                "singular": singular
            },
            "scope": "Namespaced",
            "versions": [{
                "name": "v1",
                "served": true,
                "storage": true,
                "schema": {
                    "openAPIV3Schema": {
                        "type": "object",
                        "properties": {
                            "spec": {
                                "type": "object",
                                "properties": {
                                    "replicas": {"type": "integer", "format": "int32"},
                                    "entries": {
                                        "type": "array",
                                        "x-kubernetes-list-type": "map",
                                        "x-kubernetes-list-map-keys": ["name"],
                                        "items": {
                                            "type": "object",
                                            "required": ["name"],
                                            "properties": {
                                                "name": {"type": "string"},
                                                "v": {"type": "integer"},
                                                "w": {"type": "integer"},
                                                "k": {"type": "string"}
                                            }
                                        }
                                    },
                                    "tags": {
                                        "type": "array",
                                        "x-kubernetes-list-type": "set",
                                        "items": {"type": "string"}
                                    },
                                    "opts": {
                                        "type": "object",
                                        "additionalProperties": {"type": "string"}
                                    }
                                }
                            },
                            "status": {
                                "type": "object",
                                "properties": {
                                    "replicas": {"type": "integer", "format": "int32"},
                                    "phase": {"type": "string"},
                                    "conditions": {
                                        "type": "array",
                                        "x-kubernetes-list-type": "map",
                                        "x-kubernetes-list-map-keys": ["type"],
                                        "items": {
                                            "type": "object",
                                            "required": ["type", "status"],
                                            "properties": {
                                                "type": {"type": "string"},
                                                "status": {"type": "string"},
                                                "reason": {"type": "string"},
                                                "lastTransitionTime": {"type": "string"}
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                },
                "subresources": {
                    "status": {},
                    "scale": {
                        "specReplicasPath": ".spec.replicas",
                        "statusReplicasPath": ".status.replicas"
                    }
                }
            }]
        },
        "status": {
            "storedVersions": ["v1"]
        }
    })
}

#[allow(dead_code)]
fn parity_crd_json() -> Value {
    crd_json(
        "parity.cupeler.org",
        "ParityItem",
        "ParityItemList",
        "parityitems",
        "parityitem",
    )
}

#[allow(dead_code)]
fn k8s_group_parity_crd_json() -> Value {
    crd_json(
        "parity.networking.k8s.io",
        "K8sGroupParityItem",
        "K8sGroupParityItemList",
        "k8sgroupparityitems",
        "k8sgroupparityitem",
    )
}

fn find_apply_fields_v1<'a>(obj: &'a kube::api::DynamicObject, manager: &str) -> Option<&'a Value> {
    obj.metadata
        .managed_fields
        .as_ref()?
        .iter()
        .find(|entry| {
            entry.manager.as_deref() == Some(manager) && entry.operation.as_deref() == Some("Apply")
        })?
        .fields_v1
        .as_ref()
        .map(|f| &f.0)
}

async fn run_ssa_parity_suite(client: kube::Client, clock: &dyn Clock) {
    let api: Api<ParityItem> = Api::namespaced(client.clone(), "default");
    let mgr_a = PatchParams::apply("mgr-a");
    let mgr_b = PatchParams::apply("mgr-b");
    let mgr_a_force = PatchParams::apply("mgr-a").force();

    // 1. MapByKeys omission: mgr-a applies e0 & e2{v:2}; u2 merge-patches non-key w:1;
    //    mgr-a omitting e2 removes e2 completely, and re-adding e2{w:9} succeeds without conflict.
    let created = api
        .patch(
            "p1",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p1"},
                "spec": {
                    "replicas": 1,
                    "entries": [
                        {"name": "e0", "v": 1},
                        {"name": "e2", "v": 2}
                    ]
                }
            })),
        )
        .await
        .expect("mgr-a initial apply");
    assert_eq!(created.spec.entries.len(), 2);

    api.patch(
        "p1",
        &PatchParams {
            field_manager: Some("u2".into()),
            ..PatchParams::default()
        },
        &Patch::Merge(&json!({
            "spec": {
                "entries": [
                    {"name": "e0", "v": 1},
                    {"name": "e2", "v": 2, "w": 1}
                ]
            }
        })),
    )
    .await
    .expect("u2 merge patch");

    let after_omit = api
        .patch(
            "p1",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p1"},
                "spec": {
                    "replicas": 1,
                    "entries": [{"name": "e0", "v": 1}]
                }
            })),
        )
        .await
        .expect("mgr-a omit e2");
    assert_eq!(after_omit.spec.entries.len(), 1);
    assert_eq!(after_omit.spec.entries[0].name, "e0");

    let re_added = api
        .patch(
            "p1",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p1"},
                "spec": {
                    "replicas": 1,
                    "entries": [
                        {"name": "e0", "v": 1},
                        {"name": "e2", "w": 9}
                    ]
                }
            })),
        )
        .await
        .expect("mgr-a re-add e2 without conflict");
    assert_eq!(re_added.spec.entries.len(), 2);

    // 2. Retention when another manager owns the merge key field `name`, plus 409 conflict & force.
    api.patch(
        "p1",
        &mgr_b,
        &Patch::Apply(&json!({
            "apiVersion": "parity.cupeler.org/v1",
            "kind": "ParityItem",
            "metadata": {"name": "p1"},
            "spec": {
                "entries": [{"name": "e2", "k": "keep"}]
            }
        })),
    )
    .await
    .expect("mgr-b apply e2");

    let retained = api
        .patch(
            "p1",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p1"},
                "spec": {
                    "replicas": 1,
                    "entries": [{"name": "e0", "v": 1}]
                }
            })),
        )
        .await
        .expect("mgr-a omit co-owned e2");
    assert_eq!(retained.spec.entries.len(), 2);
    assert!(
        retained
            .spec
            .entries
            .iter()
            .any(|e| e.name == "e2" && e.k.as_deref() == Some("keep"))
    );

    let conflict_err = api
        .patch(
            "p1",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p1"},
                "spec": {
                    "entries": [{"name": "e2", "k": "override"}]
                }
            })),
        )
        .await
        .expect_err("non-force apply overriding mgr-b's field must conflict");
    assert!(
        matches!(conflict_err, kube::Error::Api(ref s) if s.code == 409),
        "expected 409 conflict, got {conflict_err:?}"
    );

    let forced = api
        .patch(
            "p1",
            &mgr_a_force,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p1"},
                "spec": {
                    "entries": [{"name": "e2", "k": "override"}]
                }
            })),
        )
        .await
        .expect("force apply takes ownership");
    assert!(
        forced
            .spec
            .entries
            .iter()
            .any(|e| e.name == "e2" && e.k.as_deref() == Some("override"))
    );

    // 3. StatusPatcher::with_ssa: initial stamp, no-op suppression, and transition update.
    let desired_pending = ParityItemStatus {
        replicas: 1,
        phase: "Pending".into(),
        conditions: vec![ParityCondition {
            type_: "Ready".into(),
            status: "False".into(),
            reason: Some("Starting".into()),
            last_transition_time: None,
        }],
    };
    let s1 = StatusPatcher::new(clock)
        .with_ssa("widget-ctl", true)
        .replace_if_changed(&api, &forced, &desired_pending)
        .await
        .expect("initial SSA status write")
        .expect("should write initial status");
    assert_eq!(s1.status.as_ref().expect("status").phase, "Pending");

    let noop = StatusPatcher::new(clock)
        .with_ssa("widget-ctl", true)
        .replace_if_changed(&api, &s1, &desired_pending)
        .await
        .expect("no-op SSA status check");
    assert!(noop.is_none(), "unchanged status must suppress SSA write");

    let desired_ready = ParityItemStatus {
        replicas: 1,
        phase: "Ready".into(),
        conditions: vec![ParityCondition {
            type_: "Ready".into(),
            status: "True".into(),
            reason: Some("Synced".into()),
            last_transition_time: None,
        }],
    };
    let s2 = StatusPatcher::new(clock)
        .with_ssa("widget-ctl", true)
        .replace_if_changed(&api, &s1, &desired_ready)
        .await
        .expect("transition SSA status write")
        .expect("should write transitioned status");
    assert_eq!(s2.status.as_ref().expect("status").phase, "Ready");
    assert_eq!(
        s2.status.as_ref().expect("status").conditions[0].status,
        "True"
    );

    // 4. Custom-resource /scale PUT without resourceVersion succeeds; stale RV returns 409.
    let scale_req: k8s_openapi::api::autoscaling::v1::Scale = serde_json::from_value(json!({
        "apiVersion": "autoscaling/v1",
        "kind": "Scale",
        "metadata": {"name": "p1", "namespace": "default"},
        "spec": {"replicas": 4}
    }))
    .expect("deserialize scale");
    let scale_no_rv = api
        .replace_scale("p1", &PostParams::default(), &scale_req)
        .await
        .expect("CR /scale PUT without RV must succeed");
    assert_eq!(scale_no_rv.spec.and_then(|s| s.replicas), Some(4));

    let stale_scale_req: k8s_openapi::api::autoscaling::v1::Scale = serde_json::from_value(json!({
        "apiVersion": "autoscaling/v1",
        "kind": "Scale",
        "metadata": {"name": "p1", "namespace": "default", "resourceVersion": "999999"},
        "spec": {"replicas": 2}
    }))
    .expect("deserialize stale scale");
    let stale_scale_err = api
        .replace_scale("p1", &PostParams::default(), &stale_scale_req)
        .await
        .expect_err("stale RV on /scale PUT must return 409");
    assert!(
        matches!(stale_scale_err, kube::Error::Api(ref s) if s.code == 409),
        "expected 409 on stale /scale PUT, got {stale_scale_err:?}"
    );

    // 5. DELETE with mismatched uid precondition returns 409; matching uid succeeds.
    let bad_del = api
        .delete(
            "p1",
            &DeleteParams {
                preconditions: Some(Preconditions {
                    uid: Some("wrong-uid".into()),
                    resource_version: None,
                }),
                ..DeleteParams::default()
            },
        )
        .await
        .expect_err("mismatched uid precondition must return 409");
    assert!(
        matches!(bad_del, kube::Error::Api(ref s) if s.code == 409),
        "expected 409 on mismatched uid delete, got {bad_del:?}"
    );

    let real_uid = s2.metadata.uid.clone().expect("object uid");
    api.delete(
        "p1",
        &DeleteParams {
            preconditions: Some(Preconditions {
                uid: Some(real_uid),
                resource_version: None,
            }),
            ..DeleteParams::default()
        },
    )
    .await
    .expect("matching uid precondition must delete");

    // 6. Omitting a list whose sole remaining item has a non-key field owned by another
    //    manager leaves `null` and fails validation with 422 Invalid (matching kube-apiserver v1.34.3).
    api.patch(
        "p2",
        &mgr_a,
        &Patch::Apply(&json!({
            "apiVersion": "parity.cupeler.org/v1",
            "kind": "ParityItem",
            "metadata": {"name": "p2"},
            "spec": {
                "replicas": 1,
                "entries": [{"name": "e1", "v": 1}]
            }
        })),
    )
    .await
    .expect("mgr-a create p2");

    api.patch(
        "p2",
        &PatchParams {
            field_manager: Some("u2".into()),
            ..PatchParams::default()
        },
        &Patch::Merge(&json!({
            "spec": {
                "entries": [{"name": "e1", "v": 2}]
            }
        })),
    )
    .await
    .expect("u2 merge patch p2");

    let empty_err = api
        .patch(
            "p2",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p2"},
                "spec": {
                    "replicas": 1
                }
            })),
        )
        .await
        .expect_err("omitting co-owned sole-item list must fail with 422");
    assert!(
        matches!(empty_err, kube::Error::Api(ref s) if s.code == 422),
        "expected 422 Invalid on emptied co-owned list, got {empty_err:?}"
    );
    let p2_after = api.get("p2").await.expect("get p2");
    assert_eq!(p2_after.spec.entries.len(), 1);
    assert_eq!(p2_after.spec.entries[0].v, Some(2));

    // 7. CRD inside a *.k8s.io group (parity.networking.k8s.io) must behave as a CRD
    //    and return 422 Invalid when omitting a co-owned sole-item list (not as a built-in).
    let k8s_group_ar = kube::api::ApiResource::from_gvk(&kube::api::GroupVersionKind::gvk(
        "parity.networking.k8s.io",
        "v1",
        "K8sGroupParityItem",
    ));
    let k8s_group_api: Api<kube::api::DynamicObject> =
        Api::namespaced_with(client.clone(), "default", &k8s_group_ar);
    k8s_group_api
        .patch(
            "k1",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.networking.k8s.io/v1",
                "kind": "K8sGroupParityItem",
                "metadata": {"name": "k1"},
                "spec": {
                    "replicas": 1,
                    "entries": [{"name": "e1", "v": 1}]
                }
            })),
        )
        .await
        .expect("mgr-a create k1");
    k8s_group_api
        .patch(
            "k1",
            &PatchParams {
                field_manager: Some("u2".into()),
                ..PatchParams::default()
            },
            &Patch::Merge(&json!({
                "spec": {
                    "entries": [{"name": "e1", "v": 2}]
                }
            })),
        )
        .await
        .expect("u2 merge patch k1");
    let k1_err = k8s_group_api
        .patch(
            "k1",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.networking.k8s.io/v1",
                "kind": "K8sGroupParityItem",
                "metadata": {"name": "k1"},
                "spec": {
                    "replicas": 1
                }
            })),
        )
        .await
        .expect_err("*.k8s.io CRD omitting co-owned sole-item list must return 422");
    assert!(
        matches!(k1_err, kube::Error::Api(ref s) if s.code == 422),
        "expected 422 Invalid on *.k8s.io CRD, got {k1_err:?}"
    );
    let k1_after = k8s_group_api.get("k1").await.expect("get k1");
    assert_eq!(
        k1_after.data.pointer("/spec/entries/0/v"),
        Some(&json!(2)),
        "k1 must remain unchanged after 422"
    );

    // 8. Empty-list co-owner + drop whole `spec`: mgr-a applies entries:[e1],
    //    mgr-c applies spec:{entries:[]}, mgr-a omits spec -> 200 and spec removed.
    let dyn_ar = kube::api::ApiResource::from_gvk(&kube::api::GroupVersionKind::gvk(
        "parity.cupeler.org",
        "v1",
        "ParityItem",
    ));
    let dyn_api: Api<kube::api::DynamicObject> =
        Api::namespaced_with(client.clone(), "default", &dyn_ar);
    let mgr_c = PatchParams::apply("mgr-c");
    dyn_api
        .patch(
            "p3",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p3"},
                "spec": {
                    "entries": [{"name": "e1", "v": 1}]
                }
            })),
        )
        .await
        .expect("mgr-a create p3");
    dyn_api
        .patch(
            "p3",
            &mgr_c,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p3"},
                "spec": {
                    "entries": []
                }
            })),
        )
        .await
        .expect("mgr-c apply empty entries on p3");
    let p3_after = dyn_api
        .patch(
            "p3",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p3"}
            })),
        )
        .await
        .expect("mgr-a drop spec when mgr-c only applied empty entries must succeed");
    assert!(
        p3_after.data.get("spec").is_none(),
        "expected spec removed on p3, got {:?}",
        p3_after.data
    );

    // 9. Empty-object co-owner `spec: {}` + drop whole `spec`: mgr-a applies entries:[e1],
    //    mgr-c applies spec:{}, mgr-a omits spec -> 422 Invalid.
    dyn_api
        .patch(
            "p4",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p4"},
                "spec": {
                    "entries": [{"name": "e1", "v": 1}]
                }
            })),
        )
        .await
        .expect("mgr-a create p4");
    dyn_api
        .patch(
            "p4",
            &mgr_c,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p4"},
                "spec": {}
            })),
        )
        .await
        .expect("mgr-c apply empty spec object on p4");
    let p4_err = dyn_api
        .patch(
            "p4",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p4"}
            })),
        )
        .await
        .expect_err("mgr-a drop spec when mgr-c owns empty spec object must return 422");
    assert!(
        matches!(p4_err, kube::Error::Api(ref s) if s.code == 422),
        "expected 422 Invalid on p4, got {p4_err:?}"
    );

    // 10. Built-in Deployment container `env`: mgr-a applies env, u2 merge-patches value,
    //     mgr-a omits env -> 200 and env is removed.
    let deploy_api: Api<k8s_openapi::api::apps::v1::Deployment> =
        Api::namespaced(client, "default");
    deploy_api
        .patch(
            "web",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {"name": "web"},
                "spec": {
                    "selector": {"matchLabels": {"app": "web"}},
                    "template": {
                        "metadata": {"labels": {"app": "web"}},
                        "spec": {
                            "containers": [{
                                "name": "app",
                                "image": "nginx:1",
                                "env": [{"name": "FOO", "value": "1"}]
                            }]
                        }
                    }
                }
            })),
        )
        .await
        .expect("mgr-a create deployment web");
    deploy_api
        .patch(
            "web",
            &PatchParams {
                field_manager: Some("u2".into()),
                ..PatchParams::default()
            },
            &Patch::Merge(&json!({
                "spec": {
                    "template": {
                        "spec": {
                            "containers": [{
                                "name": "app",
                                "image": "nginx:1",
                                "env": [{"name": "FOO", "value": "2"}]
                            }]
                        }
                    }
                }
            })),
        )
        .await
        .expect("u2 merge patch deployment env");
    let web_after = deploy_api
        .patch(
            "web",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {"name": "web"},
                "spec": {
                    "selector": {"matchLabels": {"app": "web"}},
                    "template": {
                        "metadata": {"labels": {"app": "web"}},
                        "spec": {
                            "containers": [{
                                "name": "app",
                                "image": "nginx:1"
                            }]
                        }
                    }
                }
            })),
        )
        .await
        .expect("mgr-a omit env on built-in Deployment must succeed");
    let env = web_after
        .spec
        .template
        .spec
        .and_then(|ps| ps.containers.into_iter().next())
        .and_then(|c| c.env);
    assert!(env.is_none(), "expected env removed, got {env:?}");

    // 11. Explicit empty list (`entries: []`) and explicit empty object (`spec: {}`)
    //     on a CRD match live kube-apiserver v1.34.3 across sole-owner and co-owned cases.
    let u2_merge = PatchParams {
        field_manager: Some("u2".into()),
        ..PatchParams::default()
    };
    dyn_api
        .patch(
            "p5-sole-list",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p5-sole-list"},
                "spec": {"entries": [{"name": "e1", "v": 1}]}
            })),
        )
        .await
        .expect("create p5-sole-list");
    let p5_after = dyn_api
        .patch(
            "p5-sole-list",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p5-sole-list"},
                "spec": {"entries": []}
            })),
        )
        .await
        .expect("sole owner explicit entries:[] must succeed");
    assert!(
        p5_after.data.get("spec").is_none(),
        "expected spec removed on p5-sole-list, got {:?}",
        p5_after.data
    );

    dyn_api
        .patch(
            "p6-co-list",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p6-co-list"},
                "spec": {"entries": [{"name": "e1", "v": 1}]}
            })),
        )
        .await
        .expect("create p6-co-list");
    dyn_api
        .patch(
            "p6-co-list",
            &u2_merge,
            &Patch::Merge(&json!({"spec": {"entries": [{"name": "e1", "v": 2}]}})),
        )
        .await
        .expect("u2 merge p6-co-list");
    let p6_err = dyn_api
        .patch(
            "p6-co-list",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p6-co-list"},
                "spec": {"entries": []}
            })),
        )
        .await
        .expect_err("co-owned explicit entries:[] must return 422");
    assert!(
        matches!(p6_err, kube::Error::Api(ref s) if s.code == 422),
        "expected 422 on p6-co-list, got {p6_err:?}"
    );

    dyn_api
        .patch(
            "p7-sole-obj",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p7-sole-obj"},
                "spec": {"entries": [{"name": "e1", "v": 1}]}
            })),
        )
        .await
        .expect("create p7-sole-obj");
    let p7_err = dyn_api
        .patch(
            "p7-sole-obj",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p7-sole-obj"},
                "spec": {}
            })),
        )
        .await
        .expect_err("sole owner explicit spec:{} emptying spec must return 422");
    assert!(
        matches!(p7_err, kube::Error::Api(ref s) if s.code == 422),
        "expected 422 on p7-sole-obj, got {p7_err:?}"
    );

    dyn_api
        .patch(
            "p8-co-obj",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p8-co-obj"},
                "spec": {"entries": [{"name": "e1", "v": 1}]}
            })),
        )
        .await
        .expect("create p8-co-obj");
    dyn_api
        .patch(
            "p8-co-obj",
            &u2_merge,
            &Patch::Merge(&json!({"spec": {"entries": [{"name": "e1", "v": 2}]}})),
        )
        .await
        .expect("u2 merge p8-co-obj");
    let p8_err = dyn_api
        .patch(
            "p8-co-obj",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p8-co-obj"},
                "spec": {}
            })),
        )
        .await
        .expect_err("co-owned explicit spec:{} must return 422");
    assert!(
        matches!(p8_err, kube::Error::Api(ref s) if s.code == 422),
        "expected 422 on p8-co-obj, got {p8_err:?}"
    );

    // 12. Empty associative lists (MapByKeys and Set) starting empty alongside sibling
    //     `replicas: 1` must not acquire ownership, so a later manager omitting `spec`
    //     cleans up cleanly with 200 OK leaving `spec: {replicas: 1}`.
    let p9_b = dyn_api
        .patch(
            "p9-empty-start-map",
            &mgr_b,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p9-empty-start-map"},
                "spec": {"replicas": 1, "entries": []}
            })),
        )
        .await
        .expect("mgr-b create p9-empty-start-map");
    let p9_b_fields = find_apply_fields_v1(&p9_b, "mgr-b").expect("mgr-b fieldsV1 on p9");
    assert_eq!(p9_b_fields.pointer("/f:spec/f:replicas"), Some(&json!({})));
    assert_eq!(p9_b_fields.pointer("/f:spec/f:entries"), None);
    dyn_api
        .patch(
            "p9-empty-start-map",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p9-empty-start-map"},
                "spec": {"entries": [{"name": "x", "v": 1}]}
            })),
        )
        .await
        .expect("mgr-a add entry on p9-empty-start-map");
    let p9_after = dyn_api
        .patch(
            "p9-empty-start-map",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p9-empty-start-map"}
            })),
        )
        .await
        .expect("mgr-a drop spec on p9-empty-start-map must return 200");
    assert_eq!(p9_after.data.get("spec"), Some(&json!({"replicas": 1})));

    let p10_b = dyn_api
        .patch(
            "p10-empty-start-set",
            &mgr_b,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p10-empty-start-set"},
                "spec": {"replicas": 1, "tags": []}
            })),
        )
        .await
        .expect("mgr-b create p10-empty-start-set");
    let p10_b_fields = find_apply_fields_v1(&p10_b, "mgr-b").expect("mgr-b fieldsV1 on p10");
    assert_eq!(p10_b_fields.pointer("/f:spec/f:replicas"), Some(&json!({})));
    assert_eq!(p10_b_fields.pointer("/f:spec/f:tags"), None);
    dyn_api
        .patch(
            "p10-empty-start-set",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p10-empty-start-set"},
                "spec": {"tags": ["alpha"]}
            })),
        )
        .await
        .expect("mgr-a add tag on p10-empty-start-set");
    let p10_after = dyn_api
        .patch(
            "p10-empty-start-set",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p10-empty-start-set"}
            })),
        )
        .await
        .expect("mgr-a drop spec on p10-empty-start-set must return 200");
    assert_eq!(p10_after.data.get("spec"), Some(&json!({"replicas": 1})));

    let p10b_step1 = dyn_api
        .patch(
            "p10b-empty-list-then-empty-spec",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p10b-empty-list-then-empty-spec"},
                "spec": {"replicas": 1, "entries": []}
            })),
        )
        .await
        .expect("mgr-a create p10b-empty-list-then-empty-spec");
    assert_eq!(
        p10b_step1.data.get("spec"),
        Some(&json!({"replicas": 1, "entries": []}))
    );
    let p10b_after = dyn_api
        .patch(
            "p10b-empty-list-then-empty-spec",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p10b-empty-list-then-empty-spec"},
                "spec": {}
            })),
        )
        .await
        .expect("mgr-a apply spec:{} on p10b-empty-list-then-empty-spec must return 200");
    assert!(
        p10b_after.data.get("spec").is_none(),
        "expected spec removed on p10b, got {:?}",
        p10b_after.data.get("spec")
    );
    let p10b_fields = find_apply_fields_v1(&p10b_after, "mgr-a").expect("mgr-a fieldsV1 on p10b");
    assert_eq!(p10b_fields.pointer("/f:spec"), Some(&json!({})));

    let p10c_step1 = dyn_api
        .patch(
            "p10c-empty-set-then-empty-spec",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p10c-empty-set-then-empty-spec"},
                "spec": {"replicas": 1, "tags": []}
            })),
        )
        .await
        .expect("mgr-a create p10c-empty-set-then-empty-spec");
    assert_eq!(
        p10c_step1.data.get("spec"),
        Some(&json!({"replicas": 1, "tags": []}))
    );
    let p10c_after = dyn_api
        .patch(
            "p10c-empty-set-then-empty-spec",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p10c-empty-set-then-empty-spec"},
                "spec": {}
            })),
        )
        .await
        .expect("mgr-a apply spec:{} on p10c-empty-set-then-empty-spec must return 200");
    assert!(
        p10c_after.data.get("spec").is_none(),
        "expected spec removed on p10c, got {:?}",
        p10c_after.data.get("spec")
    );
    let p10c_fields = find_apply_fields_v1(&p10c_after, "mgr-a").expect("mgr-a fieldsV1 on p10c");
    assert_eq!(p10c_fields.pointer("/f:spec"), Some(&json!({})));

    dyn_api
        .patch(
            "p10d-scalar-then-empty-spec",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p10d-scalar-then-empty-spec"},
                "spec": {"replicas": 1}
            })),
        )
        .await
        .expect("mgr-a create p10d-scalar-then-empty-spec");
    let p10d_err = dyn_api
        .patch(
            "p10d-scalar-then-empty-spec",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p10d-scalar-then-empty-spec"},
                "spec": {}
            })),
        )
        .await
        .expect_err("scalar-only spec followed by spec:{} must return 422");
    assert!(
        matches!(p10d_err, kube::Error::Api(ref s) if s.code == 422),
        "expected 422 on p10d-scalar-then-empty-spec, got {p10d_err:?}"
    );

    // 13. CRD top-level ObjectMeta empty-map cleanup (labels and annotations) succeeds
    //     with 200, removes the emptied map, and retains explicit empty ownership,
    //     contrasting with Case 11's `spec: {}` 422 controls.
    dyn_api
        .patch(
            "p11-meta-labels-sole",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p11-meta-labels-sole", "labels": {"app": "one"}},
                "spec": {"replicas": 1}
            })),
        )
        .await
        .expect("mgr-a create p11-meta-labels-sole");
    let p11_after = dyn_api
        .patch(
            "p11-meta-labels-sole",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p11-meta-labels-sole", "labels": {}},
                "spec": {"replicas": 1}
            })),
        )
        .await
        .expect("mgr-a clear labels on p11-meta-labels-sole must return 200");
    assert!(p11_after.metadata.labels.is_none());
    assert_eq!(p11_after.data.get("spec"), Some(&json!({"replicas": 1})));
    let p11_fields = find_apply_fields_v1(&p11_after, "mgr-a").expect("mgr-a fieldsV1 on p11");
    assert_eq!(p11_fields.pointer("/f:metadata/f:labels"), Some(&json!({})));
    assert_eq!(p11_fields.pointer("/f:metadata/f:labels/f:app"), None);

    dyn_api
        .patch(
            "p12-meta-ann-sole",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p12-meta-ann-sole", "annotations": {"note": "one"}},
                "spec": {"replicas": 1}
            })),
        )
        .await
        .expect("mgr-a create p12-meta-ann-sole");
    let p12_after = dyn_api
        .patch(
            "p12-meta-ann-sole",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p12-meta-ann-sole", "annotations": {}},
                "spec": {"replicas": 1}
            })),
        )
        .await
        .expect("mgr-a clear annotations on p12-meta-ann-sole must return 200");
    assert!(p12_after.metadata.annotations.is_none());
    assert_eq!(p12_after.data.get("spec"), Some(&json!({"replicas": 1})));
    let p12_fields = find_apply_fields_v1(&p12_after, "mgr-a").expect("mgr-a fieldsV1 on p12");
    assert_eq!(
        p12_fields.pointer("/f:metadata/f:annotations"),
        Some(&json!({}))
    );
    assert_eq!(p12_fields.pointer("/f:metadata/f:annotations/f:note"), None);

    dyn_api
        .patch(
            "p13-meta-labels-co",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p13-meta-labels-co", "labels": {"app": "one"}},
                "spec": {"replicas": 1}
            })),
        )
        .await
        .expect("mgr-a create p13-meta-labels-co");
    let p13_b = dyn_api
        .patch(
            "p13-meta-labels-co",
            &mgr_b,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p13-meta-labels-co", "labels": {}}
            })),
        )
        .await
        .expect("mgr-b co-own empty labels on p13-meta-labels-co");
    assert_eq!(
        p13_b
            .metadata
            .labels
            .as_ref()
            .and_then(|m| m.get("app"))
            .map(String::as_str),
        Some("one")
    );
    let p13_b_fields = find_apply_fields_v1(&p13_b, "mgr-b").expect("mgr-b fieldsV1 on p13");
    assert_eq!(
        p13_b_fields.pointer("/f:metadata/f:labels"),
        Some(&json!({}))
    );
    let p13_after = dyn_api
        .patch(
            "p13-meta-labels-co",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p13-meta-labels-co"},
                "spec": {"replicas": 1}
            })),
        )
        .await
        .expect("mgr-a omit labels on p13-meta-labels-co must return 200");
    assert!(p13_after.metadata.labels.is_none());
    assert_eq!(p13_after.data.get("spec"), Some(&json!({"replicas": 1})));
    let p13_after_b = find_apply_fields_v1(&p13_after, "mgr-b").expect("mgr-b fieldsV1 after p13");
    assert_eq!(
        p13_after_b.pointer("/f:metadata/f:labels"),
        Some(&json!({}))
    );
    let p13_conflict = dyn_api
        .patch(
            "p13-meta-labels-co",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p13-meta-labels-co", "labels": {"app": "two"}},
                "spec": {"replicas": 1}
            })),
        )
        .await
        .expect_err("non-force populating mgr-b's empty labels must conflict with 409");
    assert!(
        matches!(p13_conflict, kube::Error::Api(ref s) if s.code == 409),
        "expected 409 on p13-meta-labels-co, got {p13_conflict:?}"
    );
    let p13_forced = dyn_api
        .patch(
            "p13-meta-labels-co",
            &mgr_a_force,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p13-meta-labels-co", "labels": {"app": "two"}},
                "spec": {"replicas": 1}
            })),
        )
        .await
        .expect("force populating labels takes over from mgr-b");
    assert_eq!(
        p13_forced
            .metadata
            .labels
            .as_ref()
            .and_then(|m| m.get("app"))
            .map(String::as_str),
        Some("two")
    );
    assert!(
        find_apply_fields_v1(&p13_forced, "mgr-b")
            .and_then(|f| f.pointer("/f:metadata/f:labels"))
            .is_none(),
        "mgr-b must lose /f:metadata/f:labels after force takeover"
    );

    dyn_api
        .patch(
            "p14-meta-ann-co",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p14-meta-ann-co", "annotations": {"note": "one"}},
                "spec": {"replicas": 1}
            })),
        )
        .await
        .expect("mgr-a create p14-meta-ann-co");
    let p14_b = dyn_api
        .patch(
            "p14-meta-ann-co",
            &mgr_b,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p14-meta-ann-co", "annotations": {}}
            })),
        )
        .await
        .expect("mgr-b co-own empty annotations on p14-meta-ann-co");
    assert_eq!(
        p14_b
            .metadata
            .annotations
            .as_ref()
            .and_then(|m| m.get("note"))
            .map(String::as_str),
        Some("one")
    );
    let p14_b_fields = find_apply_fields_v1(&p14_b, "mgr-b").expect("mgr-b fieldsV1 on p14");
    assert_eq!(
        p14_b_fields.pointer("/f:metadata/f:annotations"),
        Some(&json!({}))
    );
    let p14_after = dyn_api
        .patch(
            "p14-meta-ann-co",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p14-meta-ann-co"},
                "spec": {"replicas": 1}
            })),
        )
        .await
        .expect("mgr-a omit annotations on p14-meta-ann-co must return 200");
    assert!(p14_after.metadata.annotations.is_none());
    assert_eq!(p14_after.data.get("spec"), Some(&json!({"replicas": 1})));
    let p14_after_b = find_apply_fields_v1(&p14_after, "mgr-b").expect("mgr-b fieldsV1 after p14");
    assert_eq!(
        p14_after_b.pointer("/f:metadata/f:annotations"),
        Some(&json!({}))
    );
    let p14_conflict = dyn_api
        .patch(
            "p14-meta-ann-co",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p14-meta-ann-co", "annotations": {"note": "two"}},
                "spec": {"replicas": 1}
            })),
        )
        .await
        .expect_err("non-force populating mgr-b's empty annotations must conflict with 409");
    assert!(
        matches!(p14_conflict, kube::Error::Api(ref s) if s.code == 409),
        "expected 409 on p14-meta-ann-co, got {p14_conflict:?}"
    );
    let p14_forced = dyn_api
        .patch(
            "p14-meta-ann-co",
            &mgr_a_force,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p14-meta-ann-co", "annotations": {"note": "two"}},
                "spec": {"replicas": 1}
            })),
        )
        .await
        .expect("force populating annotations takes over from mgr-b");
    assert_eq!(
        p14_forced
            .metadata
            .annotations
            .as_ref()
            .and_then(|m| m.get("note"))
            .map(String::as_str),
        Some("two")
    );
    assert!(
        find_apply_fields_v1(&p14_forced, "mgr-b")
            .and_then(|f| f.pointer("/f:metadata/f:annotations"))
            .is_none(),
        "mgr-b must lose /f:metadata/f:annotations after force takeover"
    );

    // 14. Present empty objects on CRDs (`spec.opts: {}` and `spec: {}`) do not conflict
    //     when another manager populates them, and `force` preserves the empty-object
    //     owner so later omission still returns 422 Invalid (matching kube-apiserver v1.34.3).
    let mgr_b_force = PatchParams::apply("mgr-b").force();
    let p15_a = dyn_api
        .patch(
            "p15-crd-empty-opts",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p15-crd-empty-opts"},
                "spec": {"opts": {}}
            })),
        )
        .await
        .expect("mgr-a create p15-crd-empty-opts");
    assert_eq!(p15_a.data.get("spec"), Some(&json!({"opts": {}})));
    assert_eq!(
        find_apply_fields_v1(&p15_a, "mgr-a").and_then(|f| f.pointer("/f:spec/f:opts")),
        Some(&json!({}))
    );
    let p15_b = dyn_api
        .patch(
            "p15-crd-empty-opts",
            &mgr_b,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p15-crd-empty-opts"},
                "spec": {"opts": {"k": "v"}}
            })),
        )
        .await
        .expect("mgr-b non-force populating spec.opts:{} must return 200");
    assert_eq!(p15_b.data.get("spec"), Some(&json!({"opts": {"k": "v"}})));
    assert_eq!(
        find_apply_fields_v1(&p15_b, "mgr-a").and_then(|f| f.pointer("/f:spec/f:opts")),
        Some(&json!({}))
    );
    let p15_b_forced = dyn_api
        .patch(
            "p15-crd-empty-opts",
            &mgr_b_force,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p15-crd-empty-opts"},
                "spec": {"opts": {"k": "v2"}}
            })),
        )
        .await
        .expect("mgr-b force populating spec.opts must return 200");
    assert_eq!(
        find_apply_fields_v1(&p15_b_forced, "mgr-a").and_then(|f| f.pointer("/f:spec/f:opts")),
        Some(&json!({}))
    );
    let p15_omit_err = dyn_api
        .patch(
            "p15-crd-empty-opts",
            &mgr_b,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p15-crd-empty-opts"}
            })),
        )
        .await
        .expect_err("omitting spec when mgr-a still owns spec.opts:{} must return 422");
    assert!(
        matches!(p15_omit_err, kube::Error::Api(ref s) if s.code == 422),
        "expected 422 on p15-crd-empty-opts, got {p15_omit_err:?}"
    );

    let p16_a = dyn_api
        .patch(
            "p16-crd-empty-spec",
            &mgr_a,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p16-crd-empty-spec"},
                "spec": {}
            })),
        )
        .await
        .expect("mgr-a create p16-crd-empty-spec");
    assert_eq!(p16_a.data.get("spec"), Some(&json!({})));
    assert_eq!(
        find_apply_fields_v1(&p16_a, "mgr-a").and_then(|f| f.pointer("/f:spec")),
        Some(&json!({}))
    );
    let p16_b = dyn_api
        .patch(
            "p16-crd-empty-spec",
            &mgr_b,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p16-crd-empty-spec"},
                "spec": {"replicas": 1}
            })),
        )
        .await
        .expect("mgr-b non-force populating spec:{} must return 200");
    assert_eq!(p16_b.data.get("spec"), Some(&json!({"replicas": 1})));
    assert_eq!(
        find_apply_fields_v1(&p16_b, "mgr-a").and_then(|f| f.pointer("/f:spec")),
        Some(&json!({}))
    );
    let p16_omit_err = dyn_api
        .patch(
            "p16-crd-empty-spec",
            &mgr_b,
            &Patch::Apply(&json!({
                "apiVersion": "parity.cupeler.org/v1",
                "kind": "ParityItem",
                "metadata": {"name": "p16-crd-empty-spec"}
            })),
        )
        .await
        .expect_err("omitting spec when mgr-a still owns spec:{} must return 422");
    assert!(
        matches!(p16_omit_err, kube::Error::Api(ref s) if s.code == 422),
        "expected 422 on p16-crd-empty-spec, got {p16_omit_err:?}"
    );
}

#[test]
fn in_memory_ssa_and_status_patcher_parity_suite() {
    let mut server = InMemoryApiServer::new(parity_registry());
    let clock = ManualClock::new(1_700_000_000);
    let mut harness = KubeHarness::new("default");
    harness
        .run_atomic(&mut server, &clock, &(), async |client, clk, ()| {
            run_ssa_parity_suite(client, clk).await;
        })
        .expect("in-memory parity suite completes without modeling gaps");
}

#[test]
#[ignore = "requires kine and kube-apiserver binaries in PATH (or KINE_BIN/KUBE_APISERVER_BIN)"]
fn live_apiserver_ssa_and_status_patcher_parity_suite() {
    let mut seed = ClusterSnapshot::default();
    let ns_key = ObjectKey::cluster(GvrSelector::core("v1", "namespaces"), "default");
    seed.insert(StoredObject::new(
        ns_key,
        json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": "default",
                "uid": "parity-default-ns-uid"
            }
        }),
    ));
    let apiserver = LocalApiserver::start(
        LocalApiserverConfig::default(),
        &seed,
        &[parity_crd_json(), k8s_group_parity_crd_json()],
    )
    .expect("start local kine + kube-apiserver");

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("rt");
    let clock = ManualClock::new(1_700_000_000);
    rt.block_on(async {
        let client = apiserver.client().expect("build mTLS kube::Client");
        run_ssa_parity_suite(client, &clock).await;
    });
}
