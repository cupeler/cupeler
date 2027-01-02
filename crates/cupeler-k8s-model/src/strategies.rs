//! [`proptest`](https://docs.rs/proptest) strategies for Kubernetes cluster state.
//!
//! Exhaustive exploration varies the order of events in a world you wrote down.
//! These strategies vary the world: which objects exist, who owns them, and
//! which field manager owns each field. Use them to test a controller's pure
//! functions directly, or to seed an
//! [`InMemoryApiServer`](https://docs.rs/cupeler-k8s-model) for a
//! `cupeler::EsrModel`.
//!
//! Requires the dev-only `proptest` feature.
//!
//! # Examples
//!
//! ```
//! use cupeler_k8s_model::GvrSelector;
//! use cupeler_k8s_model::strategies::{ResourceShape, SnapshotShape, cluster_snapshot, conditions};
//! use proptest::prelude::*;
//! use serde_json::json;
//!
//! let widgets = ResourceShape::new(GvrSelector::new("example.org", "v1", "widgets"), "Widget")
//!     .spec((0..3).prop_map(|size| json!({ "size": size })))
//!     .status(conditions(["Ready"]).prop_map(|c| json!({ "conditions": c })));
//! let services = ResourceShape::new(GvrSelector::core("v1", "services"), "Service");
//! let shape = SnapshotShape::new([widgets, services]).managers(["widget-controller", "user"]);
//!
//! proptest!(|(cluster in cluster_snapshot(&shape))| {
//!     for object in cluster.objects.values() {
//!         prop_assert!(!object.has_malformed_owner_references());
//!     }
//! });
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use proptest::prelude::*;
use proptest::sample::Index;
use proptest::strategy::Union;
use serde_json::{Map, Value, json};

use crate::types::{ClusterSnapshot, GvrSelector, ObjectKey, StoredObject};

const TIMESTAMPS: [&str; 3] = [
    "2026-01-01T00:00:00Z",
    "2026-01-01T00:00:30Z",
    "2026-06-01T12:00:00Z",
];
/// Keys contain `.` and `/` because both are significant in field paths.
const METADATA_KEYS: [&str; 3] = ["app", "app.kubernetes.io/name", "example.org/tier"];
const FINALIZER: &str = "example.org/cleanup";

/// A kind of resource that [`cluster_snapshot`] may generate.
#[derive(Clone)]
pub struct ResourceShape {
    gvr: GvrSelector,
    kind: String,
    namespaced: bool,
    spec: BoxedStrategy<Value>,
    status: BoxedStrategy<Value>,
}

impl fmt::Debug for ResourceShape {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResourceShape")
            .field("gvr", &self.gvr)
            .field("kind", &self.kind)
            .field("namespaced", &self.namespaced)
            .finish_non_exhaustive()
    }
}

impl ResourceShape {
    /// Describes a namespaced resource with no `spec` or `status`.
    #[must_use]
    pub fn new(gvr: GvrSelector, kind: impl Into<String>) -> Self {
        Self {
            gvr,
            kind: kind.into(),
            namespaced: true,
            spec: Just(Value::Null).boxed(),
            status: Just(Value::Null).boxed(),
        }
    }

    /// Makes the resource cluster-scoped.
    #[must_use]
    pub fn cluster_scoped(mut self) -> Self {
        self.namespaced = false;
        self
    }

    /// Generates `spec` with `strategy`. [`Value::Null`] omits it.
    #[must_use]
    pub fn spec(mut self, strategy: impl Strategy<Value = Value> + 'static) -> Self {
        self.spec = strategy.boxed();
        self
    }

    /// Generates `status` with `strategy`. [`Value::Null`] omits it.
    #[must_use]
    pub fn status(mut self, strategy: impl Strategy<Value = Value> + 'static) -> Self {
        self.status = strategy.boxed();
        self
    }
}

/// The range of clusters that [`cluster_snapshot`] may generate.
///
/// Defaults are small on purpose. Bugs in ownership and field management come
/// from objects that refer to each other, and a small pool of names makes that
/// likely.
#[derive(Clone, Debug)]
pub struct SnapshotShape {
    resources: Vec<ResourceShape>,
    namespaces: Vec<String>,
    managers: Vec<String>,
    names_per_resource: usize,
    max_objects: usize,
}

impl SnapshotShape {
    /// Describes clusters made of `resources`, with up to 6 objects in the
    /// `default` namespace and the field managers `controller` and `user`.
    ///
    /// # Panics
    ///
    /// Panics if `resources` is empty.
    #[must_use]
    pub fn new(resources: impl IntoIterator<Item = ResourceShape>) -> Self {
        let resources: Vec<_> = resources.into_iter().collect();
        assert!(!resources.is_empty(), "a cluster needs a resource kind");
        Self {
            resources,
            namespaces: vec!["default".into()],
            managers: vec!["controller".into(), "user".into()],
            names_per_resource: 3,
            max_objects: 6,
        }
    }

    /// Sets the namespaces that namespaced objects are placed in.
    ///
    /// # Panics
    ///
    /// Panics if `namespaces` is empty.
    #[must_use]
    pub fn namespaces<S: Into<String>>(mut self, namespaces: impl IntoIterator<Item = S>) -> Self {
        self.namespaces = namespaces.into_iter().map(Into::into).collect();
        assert!(!self.namespaces.is_empty(), "a cluster needs a namespace");
        self
    }

    /// Sets the field managers that `metadata.managedFields` attributes fields
    /// to. Include the controller under test and at least one other writer.
    ///
    /// # Panics
    ///
    /// Panics if `managers` is empty.
    #[must_use]
    pub fn managers<S: Into<String>>(mut self, managers: impl IntoIterator<Item = S>) -> Self {
        self.managers = managers.into_iter().map(Into::into).collect();
        assert!(!self.managers.is_empty(), "a cluster needs a field manager");
        self
    }

    /// Sets how many distinct names each resource draws from.
    ///
    /// # Panics
    ///
    /// Panics if `count` is zero.
    #[must_use]
    pub fn names_per_resource(mut self, count: usize) -> Self {
        assert!(count > 0, "a resource needs a name");
        self.names_per_resource = count;
        self
    }

    /// Sets the largest number of objects in one cluster.
    #[must_use]
    pub fn max_objects(mut self, count: usize) -> Self {
        self.max_objects = count;
        self
    }
}

/// Generates `status.conditions` with at most one entry per type in `types`.
///
/// Statuses, reasons, and transition times all vary, so normalization that
/// ignores timestamps can be told apart from normalization that ignores too
/// much.
pub fn conditions<S: Into<String>>(
    types: impl IntoIterator<Item = S>,
) -> impl Strategy<Value = Value> {
    let entries: Vec<_> = types
        .into_iter()
        .map(|type_| {
            let type_ = type_.into();
            prop::option::of((
                prop::sample::select(&["True", "False", "Unknown"][..]),
                prop::sample::select(&["Reconciled", "Pending"][..]),
                prop::sample::select(&TIMESTAMPS[..]),
            ))
            .prop_map(move |entry| {
                entry.map(|(status, reason, time)| {
                    json!({
                        "type": type_,
                        "status": status,
                        "reason": reason,
                        "message": "",
                        "lastTransitionTime": time,
                    })
                })
            })
        })
        .collect();
    entries.prop_map(|entries| entries.into_iter().flatten().collect())
}

/// Generates clusters that a real API server could hold.
///
/// Objects have unique UIDs and resource versions, and may have:
///
/// - labels and annotations, each owned by one or two field managers through a
///   matching `metadata.managedFields` entry,
/// - `spec` and `status` fields, each owned by one manager,
/// - up to two `ownerReferences` with at most one controller. Owners are other
///   objects in the cluster, which yields chains and occasionally cycles, or a
///   deleted object whose UID no longer exists,
/// - a finalizer, and then possibly a `deletionTimestamp`.
///
/// Failing clusters shrink towards fewer objects with less metadata.
pub fn cluster_snapshot(shape: &SnapshotShape) -> impl Strategy<Value = ClusterSnapshot> + use<> {
    let shape = shape.clone();
    let object = Union::new(
        shape
            .resources
            .iter()
            .enumerate()
            .map(|(resource, _)| object(&shape, resource)),
    );
    prop::collection::vec(object, 0..=shape.max_objects)
        .prop_map(move |objects| assemble(&shape, objects))
}

/// Independent choices for one object. Rendering them afterwards keeps every
/// shrunk value well formed.
#[derive(Clone, Debug)]
struct Object {
    address: (usize, usize, usize),
    generation: i64,
    spec: (Value, usize),
    status: (Value, usize),
    metadata: Vec<MetadataEntry>,
    owners: Vec<Owner>,
    /// `Some(true)` is an object being deleted.
    finalizing: Option<bool>,
}

#[derive(Clone, Debug)]
struct MetadataEntry {
    field: &'static str,
    key: &'static str,
    value: u8,
    managers: BTreeSet<usize>,
}

#[derive(Clone, Debug)]
struct Owner {
    object: Index,
    controller: bool,
    deleted: bool,
}

fn object(shape: &SnapshotShape, resource: usize) -> BoxedStrategy<Object> {
    let managers = shape.managers.len();
    let ResourceShape {
        namespaced,
        spec,
        status,
        ..
    } = shape.resources[resource].clone();
    let namespaces = if namespaced {
        shape.namespaces.len()
    } else {
        1
    };

    let metadata = (
        prop::sample::select(&["labels", "annotations"][..]),
        prop::sample::select(&METADATA_KEYS[..]),
        0..2u8,
        prop::collection::btree_set(0..managers, 1..=managers.min(2)),
    )
        .prop_map(|(field, key, value, managers)| MetadataEntry {
            field,
            key,
            value,
            managers,
        });
    let owner = (
        any::<Index>(),
        prop::bool::weighted(0.8),
        prop::bool::weighted(0.1),
    )
        .prop_map(|(object, controller, deleted)| Owner {
            object,
            controller,
            deleted,
        });

    (
        (0..namespaces, 0..shape.names_per_resource),
        1..3i64,
        (spec, 0..managers),
        (status, 0..managers),
        prop::collection::vec(metadata, 0..3),
        prop::collection::vec(owner, 0..=2),
        prop::option::weighted(0.2, any::<bool>()),
    )
        .prop_map(
            move |((namespace, name), generation, spec, status, metadata, owners, finalizing)| {
                Object {
                    address: (resource, namespace, name),
                    generation,
                    spec,
                    status,
                    metadata,
                    owners,
                    finalizing,
                }
            },
        )
        .boxed()
}

fn assemble(shape: &SnapshotShape, objects: Vec<Object>) -> ClusterSnapshot {
    // Two objects at one address cannot coexist, so the last one wins.
    let objects: BTreeMap<_, _> = objects.into_iter().map(|o| (o.address, o)).collect();
    let addresses: Vec<_> = objects.keys().copied().collect();
    let mut cluster = ClusterSnapshot::default();
    for (position, object) in objects.values().enumerate() {
        cluster.insert(render(shape, &addresses, position, object));
    }
    cluster
}

fn key(shape: &SnapshotShape, (resource, namespace, name): (usize, usize, usize)) -> ObjectKey {
    let ResourceShape {
        gvr, namespaced, ..
    } = &shape.resources[resource];
    let name = format!("{}-{name}", gvr.resource);
    if *namespaced {
        ObjectKey::namespaced(gvr.clone(), &shape.namespaces[namespace], name)
    } else {
        ObjectKey::cluster(gvr.clone(), name)
    }
}

/// UIDs depend only on the address, so removing one object while shrinking does
/// not renumber the others. The `uid-<N>` form lets `InMemoryApiServer` allocate
/// fresh UIDs above the seeded ones.
fn uid(shape: &SnapshotShape, (resource, namespace, name): (usize, usize, usize)) -> String {
    let slot = (resource * shape.namespaces.len() + namespace) * shape.names_per_resource + name;
    format!("uid-{}", slot + 1)
}

fn render(
    shape: &SnapshotShape,
    addresses: &[(usize, usize, usize)],
    position: usize,
    object: &Object,
) -> StoredObject {
    let key = key(shape, object.address);
    let ResourceShape { gvr, kind, .. } = &shape.resources[object.address.0];
    let api_version = gvr.api_version();
    let mut fields = ManagedFields::default();
    let mut metadata = Map::from_iter([
        ("name".into(), json!(key.name)),
        ("uid".into(), json!(uid(shape, object.address))),
        ("resourceVersion".into(), json!((position + 1).to_string())),
        ("generation".into(), json!(object.generation)),
        ("creationTimestamp".into(), json!(TIMESTAMPS[0])),
    ]);
    if let Some(namespace) = &key.namespace {
        metadata.insert("namespace".into(), json!(namespace));
    }

    // Later entries for the same key replace earlier ones, owners included.
    let entries: BTreeMap<_, _> = object
        .metadata
        .iter()
        .map(|e| ((e.field, e.key), e))
        .collect();
    for ((field, name), entry) in entries {
        let values = metadata.entry(field).or_insert_with(|| json!({}));
        values[name] = json!(format!("v{}", entry.value));
        for &manager in &entry.managers {
            fields.own(manager, "", &["metadata", field, name]);
        }
    }

    let owners = owner_references(shape, addresses, object);
    if !owners.is_empty() {
        metadata.insert("ownerReferences".into(), Value::Array(owners));
    }
    if let Some(deleting) = object.finalizing {
        metadata.insert("finalizers".into(), json!([FINALIZER]));
        if deleting {
            metadata.insert("deletionTimestamp".into(), json!(TIMESTAMPS[2]));
        }
    }

    let mut raw = json!({ "apiVersion": api_version, "kind": kind });
    for (field, subresource, (value, manager)) in [
        ("spec", "", &object.spec),
        ("status", "status", &object.status),
    ] {
        if value.is_null() {
            continue;
        }
        for name in value.as_object().into_iter().flat_map(Map::keys) {
            fields.own(*manager, subresource, &[field, name]);
        }
        raw[field] = value.clone();
    }
    let fields = fields.render(shape, &api_version);
    if !fields.is_empty() {
        metadata.insert("managedFields".into(), Value::Array(fields));
    }
    raw["metadata"] = Value::Object(metadata);
    StoredObject::new(key, raw)
}

fn owner_references(
    shape: &SnapshotShape,
    addresses: &[(usize, usize, usize)],
    object: &Object,
) -> Vec<Value> {
    let child = key(shape, object.address);
    // Owners are cluster-scoped or share the child's namespace.
    let mut candidates: Vec<_> = addresses
        .iter()
        .copied()
        .filter(|&address| {
            let namespace = key(shape, address).namespace;
            address != object.address && (namespace.is_none() || namespace == child.namespace)
        })
        .collect();
    let mut has_controller = false;
    let mut references = Vec::new();
    for owner in &object.owners {
        if candidates.is_empty() {
            break;
        }
        let address = candidates.remove(owner.object.index(candidates.len()));
        let parent = key(shape, address);
        let uid = uid(shape, address);
        let controller = owner.controller && !has_controller;
        has_controller |= controller;
        references.push(json!({
            "apiVersion": parent.gvr.api_version(),
            "kind": shape.resources[address.0].kind,
            "name": parent.name,
            "uid": if owner.deleted { format!("{uid}-deleted") } else { uid },
            "controller": controller,
        }));
    }
    references
}

/// Owned field paths, grouped the way the API server groups them.
#[derive(Default)]
struct ManagedFields(BTreeMap<(usize, &'static str), Value>);

impl ManagedFields {
    fn own(&mut self, manager: usize, subresource: &'static str, path: &[&str]) {
        let mut node = self
            .0
            .entry((manager, subresource))
            .or_insert_with(|| json!({}));
        for segment in path {
            let child = &mut node[format!("f:{segment}")];
            if child.is_null() {
                *child = json!({});
            }
            node = child;
        }
    }

    fn render(self, shape: &SnapshotShape, api_version: &str) -> Vec<Value> {
        let entries = self.0.into_iter();
        entries
            .map(|((manager, subresource), fields)| {
                let mut entry = json!({
                    "manager": shape.managers[manager],
                    "operation": "Apply",
                    "apiVersion": api_version,
                    "time": TIMESTAMPS[0],
                    "fieldsType": "FieldsV1",
                    "fieldsV1": fields,
                });
                if !subresource.is_empty() {
                    entry["subresource"] = json!(subresource);
                }
                entry
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::get_managed_path;
    use proptest::strategy::ValueTree;
    use proptest::test_runner::TestRunner;

    fn shape() -> SnapshotShape {
        let node = ResourceShape::new(GvrSelector::core("v1", "nodes"), "Node").cluster_scoped();
        let widget = ResourceShape::new(GvrSelector::new("example.org", "v1", "widgets"), "Widget")
            .spec((0..3).prop_map(|size| json!({ "size": size })))
            .status(conditions(["Ready", "Synced"]).prop_map(|c| json!({ "conditions": c })));
        SnapshotShape::new([node, widget]).namespaces(["a", "b"])
    }

    proptest! {
        #[test]
        fn generated_clusters_are_well_formed(cluster in cluster_snapshot(&shape())) {
            let uids: BTreeSet<_> = cluster.objects.values().filter_map(StoredObject::uid).collect();
            let versions: BTreeSet<_> = cluster
                .objects
                .values()
                .filter_map(StoredObject::resource_version)
                .collect();
            prop_assert_eq!(uids.len(), cluster.objects.len());
            prop_assert_eq!(versions.len(), cluster.objects.len());

            for (key, object) in &cluster.objects {
                prop_assert_eq!(key, &object.key);
                prop_assert_eq!(key.namespace.is_none(), object.kind == "Node");
                prop_assert!(!object.has_malformed_owner_references());
                let owners = object.owner_references();
                prop_assert!(owners.iter().filter(|o| o.controller).count() <= 1);
                prop_assert!(owners.iter().all(|o| Some(o.uid.as_str()) != object.uid()));
                for (_, path) in object.managed_non_status_field_paths() {
                    prop_assert!(get_managed_path(&object.raw, &path).is_some(), "{path:?}");
                }
                let deleting = object.raw.pointer("/metadata/deletionTimestamp").is_some();
                prop_assert!(!deleting || object.raw.pointer("/metadata/finalizers").is_some());
            }
        }

        #[test]
        fn condition_types_are_unique(list in conditions(["Ready", "Synced", "Stalled"])) {
            let list = list.as_array().expect("conditions are a list");
            let types: BTreeSet<_> = list.iter().map(|c| c["type"].as_str()).collect();
            prop_assert_eq!(types.len(), list.len());
        }
    }

    /// Guards against a generator that is valid but too tame to find anything.
    #[test]
    fn interesting_relations_are_common() {
        let mut runner = TestRunner::deterministic();
        let strategy = cluster_snapshot(&shape());
        let samples = 500;
        let (mut chains, mut co_owned, mut orphans, mut deleting) = (0, 0, 0, 0);
        for _ in 0..samples {
            let cluster = strategy.new_tree(&mut runner).expect("generates").current();
            let objects = || cluster.objects.values();
            let parents: BTreeMap<_, Vec<_>> = objects()
                .filter_map(|o| Some((o.uid()?, o.owner_uids().collect())))
                .collect();
            let live = |uid: &str| parents.contains_key(uid);
            chains += usize::from(parents.values().flatten().any(|p| {
                parents
                    .get(p)
                    .is_some_and(|up| up.iter().any(|uid| live(uid)))
            }));
            co_owned += usize::from(objects().any(|o| {
                let owners = o.managed_field_path_all_owners();
                owners.values().any(|managers| managers.len() > 1)
            }));
            orphans += usize::from(parents.values().flatten().any(|p| !live(p)));
            deleting += usize::from(
                objects().any(|o| o.raw.pointer("/metadata/deletionTimestamp").is_some()),
            );
        }
        for (what, count) in [
            ("owner chains", chains),
            ("co-owned fields", co_owned),
            ("deleted owners", orphans),
            ("objects being deleted", deleting),
        ] {
            assert!(
                count * 10 > samples,
                "only {count} of {samples} clusters have {what}"
            );
        }
    }
}
