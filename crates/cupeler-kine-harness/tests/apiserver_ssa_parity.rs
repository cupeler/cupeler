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

fn parity_registry() -> ResourceRegistry {
    let mut reg = ResourceRegistry::with_default_builtins();
    let mut lists = BTreeMap::new();
    lists.insert(
        "/spec/entries".into(),
        ListTopology::MapByKeys(vec!["name".into()]),
    );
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
        allow_unconditional_update: false,
        generation_strategy: GenerationStrategy::CrdWithStatusSubresource,
        list_topologies: lists,
    });
    reg
}

#[allow(dead_code)]
fn parity_crd_json() -> Value {
    json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {
            "name": "parityitems.parity.cupeler.org"
        },
        "spec": {
            "group": "parity.cupeler.org",
            "names": {
                "kind": "ParityItem",
                "listKind": "ParityItemList",
                "plural": "parityitems",
                "singular": "parityitem"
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

async fn run_ssa_parity_suite(client: kube::Client, clock: &dyn Clock) {
    let api: Api<ParityItem> = Api::namespaced(client, "default");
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
    let apiserver =
        LocalApiserver::start(LocalApiserverConfig::default(), &seed, &[parity_crd_json()])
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
