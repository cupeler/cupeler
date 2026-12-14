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
use rusqlite::{Connection, params};
use serde_json::{Value, json};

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

/// Summary of rows written into a scratch `kine` SQLite database.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KineSeedReport {
    /// Total live object rows inserted (excluding `compact_rev_key`).
    pub seeded_objects: usize,
    /// Synthetic namespaces synthesized for referenced namespaced objects.
    pub synthesized_namespaces: Vec<String>,
    /// CRD objects inserted into `/registry/apiextensions.k8s.io/customresourcedefinitions/`.
    pub seeded_crds: usize,
    /// Highest SQLite row `id` (`current_rev`) after seeding.
    pub current_revision: i64,
}

/// Computes the canonical `kube-apiserver` etcd3 storage key for `obj` under `prefix`.
#[must_use]
pub fn storage_key_for_object(prefix: &str, obj: &StoredObject) -> String {
    let p = prefix.trim_end_matches('/');
    let group = obj.key.gvr.group.as_str();
    let res = obj.key.gvr.resource.as_str();
    let ns = obj.key.namespace.as_deref();
    let name = obj.key.name.as_str();

    let path_tail = match (group, res, ns) {
        ("", "services", Some(ns)) => format!("services/specs/{ns}/{name}"),
        ("", "services", None) => format!("services/specs/{name}"),
        ("", "endpoints", Some(ns)) => format!("services/endpoints/{ns}/{name}"),
        ("", "endpoints", None) => format!("services/endpoints/{name}"),
        ("", "nodes", _) => format!("minions/{name}"),
        ("", "namespaces", _) => format!("namespaces/{name}"),
        ("", r, Some(ns)) => format!("{r}/{ns}/{name}"),
        ("", r, None) => format!("{r}/{name}"),
        ("apps", r, Some(ns))
        | ("rbac.authorization.k8s.io", r, Some(ns))
        | ("batch", r, Some(ns)) => format!("{r}/{ns}/{name}"),
        ("apps", r, None) | ("rbac.authorization.k8s.io", r, None) | ("batch", r, None) => {
            format!("{r}/{name}")
        }
        ("networking.k8s.io", "ingresses", Some(ns)) => format!("ingress/{ns}/{name}"),
        ("networking.k8s.io", "networkpolicies", Some(ns)) => {
            format!("networkpolicies/{ns}/{name}")
        }
        ("coordination.k8s.io", "leases", Some(ns)) => format!("leases/{ns}/{name}"),
        ("apiextensions.k8s.io", "customresourcedefinitions", _) => {
            format!("apiextensions.k8s.io/customresourcedefinitions/{name}")
        }
        (g, r, Some(ns)) => format!("{g}/{r}/{ns}/{name}"),
        (g, r, None) => format!("{g}/{r}/{name}"),
    };

    format!("{p}/{path_tail}")
}

fn prepare_blob_for_kine(raw: &Value) -> Result<Vec<u8>, SandboxError> {
    let mut cleaned = raw.clone();
    if let Some(meta) = cleaned.get_mut("metadata").and_then(Value::as_object_mut) {
        meta.remove("resourceVersion");
    }
    serde_json::to_vec(&cleaned).map_err(|e| SandboxError::Serialization(e.to_string()))
}

fn insert_kine_row(conn: &Connection, key: &str, value: &[u8]) -> Result<i64, SandboxError> {
    conn.execute(
        "INSERT INTO kine(name, created, deleted, create_revision, prev_revision, lease, value, old_value)
         VALUES (?1, 1, 0, 0, 0, 0, ?2, NULL)",
        params![key, value],
    )?;
    Ok(conn.last_insert_rowid())
}

/// Creates/opens a `kine` SQLite database at `db_path` and seeds it directly
/// with `seed` objects and `crds`, preserving exact `uid` and `generation`.
pub fn seed_kine_sqlite(
    db_path: &Path,
    seed: &SanitizedSeed,
    crds: &[Value],
) -> Result<KineSeedReport, SandboxError> {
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

    let mut seeded_objects = 0usize;
    let mut synthesized_namespaces = Vec::new();
    let mut last_rev = tx.last_insert_rowid();

    for ns in needed_namespaces {
        if existing_namespaces.contains(&ns) {
            continue;
        }
        let ns_obj = json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": ns,
                "uid": format!("cupeler-ns-{ns}")
            },
            "status": { "phase": "Active" }
        });
        let storage_key = format!("/registry/namespaces/{ns}");
        let bytes = prepare_blob_for_kine(&ns_obj)?;
        last_rev = insert_kine_row(&tx, &storage_key, &bytes)?;
        seeded_objects += 1;
        synthesized_namespaces.push(ns);
    }

    let mut seeded_crds = 0usize;
    for crd in crds {
        let Some(name) = crd.pointer("/metadata/name").and_then(Value::as_str) else {
            return Err(SandboxError::InvalidManifest(
                "CRD object missing metadata.name".into(),
            ));
        };
        let storage_key =
            format!("/registry/apiextensions.k8s.io/customresourcedefinitions/{name}");
        let bytes = prepare_blob_for_kine(crd)?;
        last_rev = insert_kine_row(&tx, &storage_key, &bytes)?;
        seeded_objects += 1;
        seeded_crds += 1;
    }

    for obj in seed.objects.values() {
        let storage_key = storage_key_for_object("/registry", obj);
        let bytes = prepare_blob_for_kine(&obj.raw)?;
        last_rev = insert_kine_row(&tx, &storage_key, &bytes)?;
        seeded_objects += 1;
    }

    tx.commit()?;

    Ok(KineSeedReport {
        seeded_objects,
        synthesized_namespaces,
        seeded_crds,
        current_revision: last_rev,
    })
}

/// Reads all live non-deleted JSON entries stored in a `kine` SQLite database.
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
        let val: Value = serde_json::from_slice(&blob)
            .map_err(|e| SandboxError::Serialization(e.to_string()))?;
        out.insert(key, val);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cupeler_types::{GvrSelector, ObjectKey};
    use tempfile::tempdir;

    #[test]
    fn storage_keys_match_kube_apiserver_etcd_layout() {
        let svc = StoredObject::new(
            ObjectKey::namespaced(GvrSelector::core("v1", "services"), "apps", "web"),
            json!({}),
        );
        assert_eq!(
            storage_key_for_object("/registry", &svc),
            "/registry/services/specs/apps/web"
        );

        let dep = StoredObject::new(
            ObjectKey::namespaced(GvrSelector::new("apps", "v1", "deployments"), "infra", "gw"),
            json!({}),
        );
        assert_eq!(
            storage_key_for_object("/registry", &dep),
            "/registry/deployments/infra/gw"
        );

        let route = StoredObject::new(
            ObjectKey::namespaced(
                GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes"),
                "apps",
                "r1",
            ),
            json!({}),
        );
        assert_eq!(
            storage_key_for_object("/registry", &route),
            "/registry/gateway.networking.k8s.io/tcproutes/apps/r1"
        );
    }

    #[test]
    fn seeds_and_roundtrips_kine_sqlite_preserving_uid_and_generation() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("state.db");

        let gw_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "gateways");
        let gw_key = ObjectKey::namespaced(gw_gvr, "infra", "gw");
        let mut seed = SanitizedSeed::default();
        seed.objects.insert(
            gw_key,
            StoredObject::new(
                ObjectKey::namespaced(
                    GvrSelector::new("gateway.networking.k8s.io", "v1", "gateways"),
                    "infra",
                    "gw",
                ),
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

        let crds = vec![json!({
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": {"name": "gateways.gateway.networking.k8s.io", "resourceVersion": "12"},
            "status": {"storedVersions": ["v1"]}
        })];

        let report = seed_kine_sqlite(&db_path, &seed, &crds).expect("seed kine");
        assert_eq!(report.seeded_crds, 1);
        assert_eq!(report.synthesized_namespaces, vec!["infra"]);
        assert_eq!(report.seeded_objects, 3);
        assert!(report.current_revision >= 4);

        let entries = read_kine_entries(&db_path).expect("read entries");
        assert!(entries.contains_key("/registry/namespaces/infra"));
        assert!(entries.contains_key("/registry/apiextensions.k8s.io/customresourcedefinitions/gateways.gateway.networking.k8s.io"));
        let gw = &entries["/registry/gateway.networking.k8s.io/gateways/infra/gw"];
        assert_eq!(gw.pointer("/metadata/uid"), Some(&json!("prod-uid-4242")));
        assert_eq!(gw.pointer("/metadata/generation"), Some(&json!(9)));
        assert!(gw.pointer("/metadata/resourceVersion").is_none());
    }
}
