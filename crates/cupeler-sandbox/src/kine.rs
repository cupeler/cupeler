//! Direct `k3s-io/kine` SQLite pre-seeding.
//!
//! Pre-seeding `kine`'s backing SQLite database before booting `kube-apiserver`
//! preserves exact `metadata.uid` and `metadata.generation` from the production
//! snapshot, avoiding the UID regeneration and `generation: 1` reset caused by
//! REST `POST` creation.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use cupeler_core::sanitize::SanitizedSeed;
use cupeler_core::snapshot::StoredObject;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;

use crate::backend::SandboxError;

const KINE_SCHEMA_STATEMENTS: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS kine (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT,
        created INTEGER,
        deleted INTEGER,
        create_revision INTEGER,
        prev_revision INTEGER,
        lease INTEGER,
        value BLOB,
        old_value BLOB
    )",
    "CREATE INDEX IF NOT EXISTS kine_name_index ON kine (name)",
    "CREATE INDEX IF NOT EXISTS kine_name_id_index ON kine (name,id)",
    "CREATE INDEX IF NOT EXISTS kine_id_deleted_index ON kine (id,deleted)",
    "CREATE INDEX IF NOT EXISTS kine_prev_revision_index ON kine (prev_revision)",
    "CREATE UNIQUE INDEX IF NOT EXISTS kine_name_prev_revision_uindex ON kine (name, prev_revision)",
    "CREATE INDEX IF NOT EXISTS kine_id_compact_rev_key_with_prev_revision_index ON kine(id, name, prev_revision) WHERE name != 'compact_rev_key' AND prev_revision != 0",
];

/// Built-in Kubernetes API groups stored by `kube-apiserver` under
/// `/registry/<resource>/...` (or `SpecialDefaultResourcePrefixes`) without a
/// group segment. Custom Resources / CRDs keep `/registry/<group>/<resource>/...`.
const BUILTIN_K8S_GROUPS_WITHOUT_PREFIX: &[&str] = &[
    "",
    "admissionregistration.k8s.io",
    "apps",
    "authentication.k8s.io",
    "authorization.k8s.io",
    "autoscaling",
    "batch",
    "certificates.k8s.io",
    "coordination.k8s.io",
    "discovery.k8s.io",
    "events.k8s.io",
    "extensions",
    "flowcontrol.apiserver.k8s.io",
    "internal.apiserver.k8s.io",
    "networking.k8s.io",
    "node.k8s.io",
    "policy",
    "rbac.authorization.k8s.io",
    "resource.k8s.io",
    "scheduling.k8s.io",
    "storage.k8s.io",
];

/// Summary of rows written into a scratch `kine` SQLite database.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KineSeedReport {
    /// Total live object rows inserted or updated (excluding `compact_rev_key`).
    pub seeded_objects: usize,
    /// CRD objects inserted/updated into `/registry/apiextensions.k8s.io/customresourcedefinitions/`.
    pub seeded_crds: usize,
    /// Highest SQLite row `id` (`current_rev`) after seeding.
    pub current_revision: i64,
}

fn special_default_resource_prefix(group: &str, resource: &str) -> Option<&'static str> {
    match (group, resource) {
        ("", "services") => Some("services/specs"),
        ("", "endpoints") => Some("services/endpoints"),
        ("", "nodes") => Some("minions"),
        ("", "replicationcontrollers") => Some("controllers"),
        ("networking.k8s.io" | "extensions", "ingresses") => Some("ingress"),
        ("apiextensions.k8s.io", "customresourcedefinitions") => {
            Some("apiextensions.k8s.io/customresourcedefinitions")
        }
        _ => None,
    }
}

/// Computes the canonical `kube-apiserver` etcd3 storage key for `obj` under `prefix`.
///
/// Built-in Kubernetes groups omit `<group>/` (matching `kube-apiserver`'s
/// `DefaultStorageFactory` + `SpecialDefaultResourcePrefixes`), whereas custom
/// resources (listed in `custom_gvrs` or non-built-in groups) include
/// `<group>/<resource>/...`.
#[must_use]
pub fn storage_key_for_object(
    prefix: &str,
    obj: &StoredObject,
    custom_gvrs: &BTreeSet<(String, String)>,
) -> String {
    let p = prefix.trim_end_matches('/');
    let group = obj.key.gvr.group.as_str();
    let res = obj.key.gvr.resource.as_str();
    let ns = obj.key.namespace.as_deref().filter(|n| !n.is_empty());
    let name = obj.key.name.as_str();

    let is_custom = !group.is_empty()
        && (custom_gvrs.contains(&(group.to_string(), res.to_string()))
            || !BUILTIN_K8S_GROUPS_WITHOUT_PREFIX.contains(&group));

    let resource_prefix = if let Some(special) = special_default_resource_prefix(group, res) {
        special.to_string()
    } else if is_custom {
        format!("{group}/{res}")
    } else {
        res.to_string()
    };

    match ns {
        Some(ns) => format!("{p}/{resource_prefix}/{ns}/{name}"),
        None => format!("{p}/{resource_prefix}/{name}"),
    }
}

fn prepare_blob_for_kine(raw: &Value) -> Result<Vec<u8>, SandboxError> {
    let mut cleaned = raw.clone();
    if let Some(meta) = cleaned.get_mut("metadata").and_then(Value::as_object_mut) {
        meta.remove("resourceVersion");
    }
    serde_json::to_vec(&cleaned).map_err(|e| SandboxError::Serialization(e.to_string()))
}

fn upsert_kine_row(conn: &Connection, key: &str, value: &[u8]) -> Result<i64, SandboxError> {
    let existing_id: Option<i64> = conn
        .query_row(
            "SELECT id FROM kine WHERE name = ?1 AND prev_revision = 0",
            params![key],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(id) = existing_id {
        conn.execute(
            "UPDATE kine
             SET created = 1, deleted = 0, create_revision = ?2, lease = 0, value = ?3, old_value = NULL
             WHERE id = ?1",
            params![id, id, value],
        )?;
        Ok(id)
    } else {
        conn.execute(
            "INSERT INTO kine(name, created, deleted, create_revision, prev_revision, lease, value, old_value)
             VALUES (?1, 1, 0, 0, 0, 0, ?2, NULL)",
            params![key, value],
        )?;
        let id = conn.last_insert_rowid();
        conn.execute(
            "UPDATE kine SET create_revision = ?2 WHERE id = ?1 AND create_revision = 0",
            params![id, id],
        )?;
        Ok(id)
    }
}

fn extract_crd_gvr(crd: &Value) -> Option<(String, String)> {
    let group = crd.pointer("/spec/group")?.as_str()?.to_string();
    let plural = crd.pointer("/spec/names/plural")?.as_str()?.to_string();
    Some((group, plural))
}

/// Verifies every namespace referenced by a namespaced object in `seed` has
/// its real `v1/Namespace` object present in `seed.objects`.
pub fn validate_seed_namespaces(seed: &SanitizedSeed) -> Result<(), SandboxError> {
    let mut existing_namespaces = BTreeSet::new();
    let mut needed_namespaces = BTreeSet::new();
    for (key, obj) in &seed.objects {
        if key.gvr.group.is_empty() && key.gvr.resource == "namespaces" {
            existing_namespaces.insert(key.name.clone());
        }
        if let Some(ns) = &obj.key.namespace
            && !ns.is_empty()
        {
            needed_namespaces.insert(ns.clone());
        }
    }

    for ns in &needed_namespaces {
        if !existing_namespaces.contains(ns) {
            return Err(SandboxError::MissingNamespace(ns.clone()));
        }
    }
    Ok(())
}

/// Creates/opens a `kine` SQLite database at `db_path` and seeds it idempotently
/// with `seed` objects and `crds`, preserving exact `uid` and `generation`.
///
/// Fails with [`SandboxError::MissingNamespace`] if any namespaced object in
/// `seed` references a namespace not present in `seed.objects`.
pub fn seed_kine_sqlite(
    db_path: &Path,
    seed: &SanitizedSeed,
    crds: &[Value],
) -> Result<KineSeedReport, SandboxError> {
    validate_seed_namespaces(seed)?;

    let mut custom_gvrs = BTreeSet::new();
    let mut deduped_crds: BTreeMap<String, &Value> = BTreeMap::new();
    for crd in crds {
        let Some(name) = crd.pointer("/metadata/name").and_then(Value::as_str) else {
            return Err(SandboxError::InvalidManifest(
                "CRD object missing metadata.name".into(),
            ));
        };
        if let Some(gvr) = extract_crd_gvr(crd) {
            custom_gvrs.insert(gvr);
        }
        deduped_crds.entry(name.to_string()).or_insert(crd);
    }

    let mut conn = Connection::open(db_path)?;
    for ddl in KINE_SCHEMA_STATEMENTS {
        conn.execute_batch(ddl)?;
    }

    let tx = conn.transaction()?;

    let has_compact: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM kine WHERE name = 'compact_rev_key')",
        [],
        |row| row.get(0),
    )?;
    if !has_compact {
        tx.execute(
            "INSERT INTO kine(name, created, deleted, create_revision, prev_revision, lease, value, old_value)
             VALUES ('compact_rev_key', 1, 0, 0, 0, 0, ?1, NULL)",
            params![b"".as_slice()],
        )?;
    }

    let mut seeded_objects = 0usize;
    let mut seeded_crds = 0usize;
    let mut last_rev = tx.last_insert_rowid();

    for (name, crd) in &deduped_crds {
        let storage_key =
            format!("/registry/apiextensions.k8s.io/customresourcedefinitions/{name}");
        let bytes = prepare_blob_for_kine(crd)?;
        last_rev = upsert_kine_row(&tx, &storage_key, &bytes)?;
        seeded_objects += 1;
        seeded_crds += 1;
    }

    for obj in seed.objects.values() {
        if obj.key.gvr.group == "apiextensions.k8s.io"
            && obj.key.gvr.resource == "customresourcedefinitions"
            && deduped_crds.contains_key(&obj.key.name)
        {
            continue;
        }
        let storage_key = storage_key_for_object("/registry", obj, &custom_gvrs);
        let bytes = prepare_blob_for_kine(&obj.raw)?;
        last_rev = upsert_kine_row(&tx, &storage_key, &bytes)?;
        seeded_objects += 1;
    }

    tx.commit()?;

    Ok(KineSeedReport {
        seeded_objects,
        seeded_crds,
        current_revision: last_rev,
    })
}

/// Reads all live non-deleted JSON entries stored in a `kine` SQLite database,
/// safely skipping Kubernetes protobuf binary rows (`k8s\0...`) and empty tombstones.
pub fn read_kine_entries(db_path: &Path) -> Result<BTreeMap<String, Value>, SandboxError> {
    let conn = Connection::open(db_path)?;
    let mut stmt = conn.prepare(
        "SELECT k.name, k.value
         FROM kine k
         INNER JOIN (
             SELECT MAX(id) AS max_id
             FROM kine
             WHERE name != 'compact_rev_key'
             GROUP BY name
         ) latest ON k.id = latest.max_id
         WHERE k.deleted = 0",
    )?;
    let mut rows = stmt.query([])?;
    let mut out = BTreeMap::new();
    while let Some(row) = rows.next()? {
        let key: String = row.get(0)?;
        let blob: Vec<u8> = row.get(1)?;
        if blob.is_empty() || blob.starts_with(b"k8s\0") {
            continue;
        }
        let val: Value = serde_json::from_slice(&blob)
            .map_err(|e| SandboxError::Serialization(e.to_string()))?;
        out.insert(key, val);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cupeler_core::snapshot::StoredObject;
    use cupeler_types::{GvrSelector, ObjectKey};
    use serde_json::json;
    use tempfile::tempdir;

    fn dummy(gvr: GvrSelector, ns: Option<&str>, name: &str) -> StoredObject {
        let key = match ns {
            Some(ns) => ObjectKey::namespaced(gvr, ns, name),
            None => ObjectKey::cluster(gvr, name),
        };
        StoredObject::new(key, json!({}))
    }

    #[test]
    fn storage_keys_match_kube_apiserver_etcd_layout() {
        let custom = BTreeSet::new();
        assert_eq!(
            storage_key_for_object(
                "/registry",
                &dummy(GvrSelector::core("v1", "services"), Some("apps"), "web"),
                &custom,
            ),
            "/registry/services/specs/apps/web"
        );
        assert_eq!(
            storage_key_for_object(
                "/registry",
                &dummy(
                    GvrSelector::core("v1", "replicationcontrollers"),
                    Some("apps"),
                    "rc-1",
                ),
                &custom,
            ),
            "/registry/controllers/apps/rc-1"
        );
        assert_eq!(
            storage_key_for_object(
                "/registry",
                &dummy(GvrSelector::core("v1", "nodes"), None, "node-a"),
                &custom,
            ),
            "/registry/minions/node-a"
        );
        assert_eq!(
            storage_key_for_object(
                "/registry",
                &dummy(
                    GvrSelector::new("apps", "v1", "deployments"),
                    Some("infra"),
                    "gw"
                ),
                &custom,
            ),
            "/registry/deployments/infra/gw"
        );
        assert_eq!(
            storage_key_for_object(
                "/registry",
                &dummy(
                    GvrSelector::new("discovery.k8s.io", "v1", "endpointslices"),
                    Some("apps"),
                    "web-abc",
                ),
                &custom,
            ),
            "/registry/endpointslices/apps/web-abc"
        );
        assert_eq!(
            storage_key_for_object(
                "/registry",
                &dummy(
                    GvrSelector::new("policy", "v1", "poddisruptionbudgets"),
                    Some("apps"),
                    "web-pdb",
                ),
                &custom,
            ),
            "/registry/poddisruptionbudgets/apps/web-pdb"
        );
        assert_eq!(
            storage_key_for_object(
                "/registry",
                &dummy(
                    GvrSelector::new("autoscaling", "v2", "horizontalpodautoscalers"),
                    Some("apps"),
                    "web-hpa",
                ),
                &custom,
            ),
            "/registry/horizontalpodautoscalers/apps/web-hpa"
        );
        assert_eq!(
            storage_key_for_object(
                "/registry",
                &dummy(
                    GvrSelector::new("networking.k8s.io", "v1", "ingressclasses"),
                    None,
                    "nginx",
                ),
                &custom,
            ),
            "/registry/ingressclasses/nginx"
        );
        assert_eq!(
            storage_key_for_object(
                "/registry",
                &dummy(
                    GvrSelector::new("networking.k8s.io", "v1", "ingresses"),
                    Some("apps"),
                    "edge",
                ),
                &custom,
            ),
            "/registry/ingress/apps/edge"
        );
        assert_eq!(
            storage_key_for_object(
                "/registry",
                &dummy(
                    GvrSelector::new("storage.k8s.io", "v1", "storageclasses"),
                    None,
                    "fast-ssd",
                ),
                &custom,
            ),
            "/registry/storageclasses/fast-ssd"
        );
        assert_eq!(
            storage_key_for_object(
                "/registry",
                &dummy(
                    GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes"),
                    Some("apps"),
                    "r1",
                ),
                &custom,
            ),
            "/registry/gateway.networking.k8s.io/tcproutes/apps/r1"
        );
    }

    #[test]
    fn seeds_idempotently_skips_protobuf_and_requires_real_namespaces() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("state.db");

        let gw_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "gateways");
        let gw_key = ObjectKey::namespaced(gw_gvr, "infra", "gw");
        let mut seed_missing_ns = SanitizedSeed::default();
        seed_missing_ns.objects.insert(
            gw_key.clone(),
            StoredObject::new(
                gw_key.clone(),
                json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "Gateway",
                    "metadata": {
                        "name": "gw",
                        "namespace": "infra",
                        "uid": "prod-uid-4242",
                        "generation": 9,
                        "resourceVersion": "98765"
                    },
                    "spec": {"gatewayClassName": "minkgw"}
                }),
            ),
        );

        let crds = vec![
            json!({
                "apiVersion": "apiextensions.k8s.io/v1",
                "kind": "CustomResourceDefinition",
                "metadata": {"name": "gateways.gateway.networking.k8s.io", "resourceVersion": "12"},
                "spec": {
                    "group": "gateway.networking.k8s.io",
                    "names": {"plural": "gateways"}
                },
                "status": {"storedVersions": ["v1"]}
            }),
            // Duplicate CRD entry should be deduplicated cleanly.
            json!({
                "apiVersion": "apiextensions.k8s.io/v1",
                "kind": "CustomResourceDefinition",
                "metadata": {"name": "gateways.gateway.networking.k8s.io", "resourceVersion": "12"},
                "spec": {
                    "group": "gateway.networking.k8s.io",
                    "names": {"plural": "gateways"}
                }
            }),
        ];

        let missing_err = seed_kine_sqlite(&db_path, &seed_missing_ns, &crds)
            .expect_err("missing real Namespace must fail");
        assert!(matches!(missing_err, SandboxError::MissingNamespace(ns) if ns == "infra"));

        let mut seed = seed_missing_ns;
        let ns_key = ObjectKey::cluster(GvrSelector::core("v1", "namespaces"), "infra");
        seed.objects.insert(
            ns_key,
            StoredObject::new(
                ObjectKey::cluster(GvrSelector::core("v1", "namespaces"), "infra"),
                json!({
                    "apiVersion": "v1",
                    "kind": "Namespace",
                    "metadata": {
                        "name": "infra",
                        "uid": "real-infra-uid",
                        "labels": {"env": "prod"}
                    }
                }),
            ),
        );

        let report1 = seed_kine_sqlite(&db_path, &seed, &crds).expect("seed kine first");
        assert_eq!(report1.seeded_crds, 1);
        assert_eq!(report1.seeded_objects, 3);

        // Re-seeding the exact same sqlite db is idempotent (upsert instead of UNIQUE violation).
        let report2 = seed_kine_sqlite(&db_path, &seed, &crds).expect("seed kine second");
        assert_eq!(report2.seeded_crds, 1);
        assert_eq!(report2.seeded_objects, 3);

        // Simulate apiserver writing a Kubernetes protobuf entry (`k8s\0...`) alongside JSON rows.
        let conn = Connection::open(&db_path).expect("open db");
        conn.execute(
            "INSERT INTO kine(name, created, deleted, create_revision, prev_revision, lease, value, old_value)
             VALUES ('/registry/events/infra/e1', 1, 0, 99, 0, 0, ?1, NULL)",
            params![b"k8s\0protobuf-payload".as_slice()],
        )
        .expect("insert proto row");

        let entries = read_kine_entries(&db_path).expect("read entries");
        assert!(!entries.contains_key("/registry/events/infra/e1"));
        assert_eq!(
            entries["/registry/namespaces/infra"].pointer("/metadata/uid"),
            Some(&json!("real-infra-uid"))
        );
        assert!(entries.contains_key("/registry/apiextensions.k8s.io/customresourcedefinitions/gateways.gateway.networking.k8s.io"));
        let gw = &entries["/registry/gateway.networking.k8s.io/gateways/infra/gw"];
        assert_eq!(gw.pointer("/metadata/uid"), Some(&json!("prod-uid-4242")));
        assert_eq!(gw.pointer("/metadata/generation"), Some(&json!(9)));
        assert!(gw.pointer("/metadata/resourceVersion").is_none());
    }
}
