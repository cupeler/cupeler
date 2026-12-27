//! Direct `k3s-io/kine` SQLite pre-seeding.
//!
//! Pre-seeding `kine`'s backing SQLite database before booting `kube-apiserver`
//! preserves exact `metadata.uid` and `metadata.generation`, avoiding the UID
//! regeneration and `generation: 1` reset caused by REST `POST` creation.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use cupeler_esr::hash::DeterministicHasher;
use cupeler_k8s_model::{ClusterSnapshot, StoredObject};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

use crate::error::HarnessError;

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
/// `<group>/` segment (`true`) vs. with `<group>/` (`false`).
const BUILTIN_STORAGE_GROUPS: &[(&str, bool)] = &[
    ("", true),
    ("admissionregistration.k8s.io", true),
    ("apiextensions.k8s.io", false),
    ("apiregistration.k8s.io", false),
    ("apps", true),
    ("authentication.k8s.io", true),
    ("authorization.k8s.io", true),
    ("autoscaling", true),
    ("batch", true),
    ("certificates.k8s.io", true),
    ("coordination.k8s.io", true),
    ("discovery.k8s.io", true),
    ("events.k8s.io", true),
    ("extensions", true),
    ("flowcontrol.apiserver.k8s.io", true),
    ("internal.apiserver.k8s.io", true),
    ("networking.k8s.io", true),
    ("node.k8s.io", true),
    ("policy", true),
    ("rbac.authorization.k8s.io", true),
    ("resource.k8s.io", true),
    ("scheduling.k8s.io", true),
    ("storage.k8s.io", true),
    ("storagemigration.k8s.io", true),
];

/// Returns `true` for built-in Kubernetes API groups stored by `kube-apiserver`
/// under `/registry/<resource>/...` (or `SpecialDefaultResourcePrefixes`)
/// without a `<group>/` segment.
#[must_use]
pub fn is_builtin_storage_group_without_prefix(group: &str) -> bool {
    BUILTIN_STORAGE_GROUPS
        .iter()
        .any(|(g, omit)| *g == group && *omit)
}

fn is_standard_reserved_manager(manager: &str) -> bool {
    let lower = manager.trim().to_ascii_lowercase();
    lower.is_empty()
        || matches!(
            lower.as_str(),
            "kube-apiserver"
                | "apiserver"
                | "apiextensions-apiserver"
                | "kube-aggregator"
                | "rbac-bootstrap-controller"
                | "storage-version-gc"
                | "storage-version-migrator"
                | "crd-establishing-controller"
                | "kube-controller-manager"
                | "kube-scheduler"
                | "kubelet"
                | "cloud-controller-manager"
                | "before-first-apply"
        )
        || lower.starts_with("kube-apiserver-")
}

/// Returns `true` when `raw` is a `v1` `ServiceAccount` synthesized solely for
/// scratch `kube-apiserver` Pod admission (marked `<annotation_key>: "true"`)
/// that has not been touched by any non-reserved field manager.
#[must_use]
pub fn is_untouched_synthesized_sa(
    raw: &Value,
    annotation_key: &str,
    extra_reserved_managers: &[String],
) -> bool {
    let is_sa = raw.get("kind").and_then(Value::as_str) == Some("ServiceAccount")
        && raw
            .get("apiVersion")
            .and_then(Value::as_str)
            .is_none_or(|v| v == "v1");
    if !is_sa {
        return false;
    }
    let is_synthesized = raw
        .get("metadata")
        .and_then(|m| m.get("annotations"))
        .and_then(|a| a.get(annotation_key))
        .and_then(Value::as_str)
        == Some("true");
    if !is_synthesized {
        return false;
    }
    let has_non_reserved_writer = raw
        .get("metadata")
        .and_then(|m| m.get("managedFields"))
        .and_then(Value::as_array)
        .is_some_and(|entries| {
            entries.iter().any(|entry| {
                entry
                    .get("manager")
                    .and_then(Value::as_str)
                    .is_some_and(|mgr| {
                        let lower = mgr.trim().to_ascii_lowercase();
                        !is_standard_reserved_manager(&lower)
                            && !extra_reserved_managers
                                .iter()
                                .any(|r| r.eq_ignore_ascii_case(&lower))
                    })
            })
        });
    !has_non_reserved_writer
}

/// Configurable storage prefix, UID hash domains, and synthesized-SA markers
/// for [`seed_kine_sqlite_with_options`] and [`read_kine_entries_with_options`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KineSeedOptions {
    /// etcd/kine key prefix (default `"/registry"`).
    pub storage_prefix: String,
    /// Optional annotation key placed on synthesized credential-free
    /// `<namespace>/default` `ServiceAccount` objects so untouched rows can be
    /// filtered by [`read_kine_entries_with_options`]. Set to `None` to skip
    /// synthesizing default `ServiceAccount`s.
    pub synthesized_sa_annotation: Option<String>,
    /// Hash domain for deterministic CRD UIDs when `metadata.uid` is omitted.
    pub crd_uid_domain: String,
    /// Hash domain for deterministic synthesized `ServiceAccount` UIDs.
    pub synthesized_sa_uid_domain: String,
    /// Additional case-insensitive `managedFields[].manager` names treated as
    /// reserved (ignored when detecting mutations on synthesized `ServiceAccount`s).
    pub extra_reserved_managers: Vec<String>,
}

impl Default for KineSeedOptions {
    fn default() -> Self {
        Self {
            storage_prefix: "/registry".into(),
            synthesized_sa_annotation: Some("kine-harness.cupeler.org/scratch-synthesized".into()),
            crd_uid_domain: "kine-harness-crd-uid".into(),
            synthesized_sa_uid_domain: "kine-harness-scratch-default-sa".into(),
            extra_reserved_managers: Vec::new(),
        }
    }
}

/// Summary of rows written into a scratch `kine` SQLite database.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KineSeedReport {
    /// Total live object rows inserted or updated from `seed` and `crds`
    /// (excluding `compact_rev_key` and synthesized scratch-only default ServiceAccounts).
    pub seeded_objects: usize,
    /// CRD objects inserted/updated into `/registry/apiextensions.k8s.io/customresourcedefinitions/`.
    pub seeded_crds: usize,
    /// Credential-free `<namespace>/default` ServiceAccount rows synthesized in
    /// scratch `kine` only so v1.33+ Pod admission succeeds without `kube-controller-manager`.
    pub synthesized_service_accounts: usize,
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
        && (!is_builtin_storage_group_without_prefix(group)
            || custom_gvrs.iter().any(|(g, r)| g == group && r == res));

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

fn deterministic_uuid(domain: &str, key: &str) -> String {
    let mut h = DeterministicHasher::new();
    h.write_str(domain);
    h.write_str(key);
    let hex = h.finish_hex();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

fn prepare_blob_for_kine(raw: &Value) -> Result<Vec<u8>, HarnessError> {
    if raw.pointer("/metadata/resourceVersion").is_none() {
        return serde_json::to_vec(raw).map_err(|e| HarnessError::Serialization(e.to_string()));
    }
    let mut cleaned = raw.clone();
    if let Some(meta) = cleaned.get_mut("metadata").and_then(Value::as_object_mut) {
        meta.remove("resourceVersion");
    }
    serde_json::to_vec(&cleaned).map_err(|e| HarnessError::Serialization(e.to_string()))
}

fn prepare_crd_for_kine(
    name: &str,
    crd: &Value,
    crd_uid_domain: &str,
) -> Result<Vec<u8>, HarnessError> {
    let mut cleaned = crd.clone();
    let meta = cleaned
        .as_object_mut()
        .and_then(|o| o.get_mut("metadata"))
        .and_then(Value::as_object_mut)
        .ok_or_else(|| HarnessError::InvalidManifest(format!("CRD `{name}` missing metadata")))?;
    meta.remove("resourceVersion");
    let has_uid = meta
        .get("uid")
        .and_then(Value::as_str)
        .is_some_and(|u| !u.trim().is_empty());
    if !has_uid {
        meta.insert(
            "uid".into(),
            Value::String(deterministic_uuid(crd_uid_domain, name)),
        );
    }

    let has_stored_versions = cleaned
        .pointer("/status/storedVersions")
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty());
    if !has_stored_versions {
        let mut derived: Vec<Value> = cleaned
            .pointer("/spec/versions")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|v| v.get("storage").and_then(Value::as_bool).unwrap_or(false))
            .filter_map(|v| v.get("name").and_then(Value::as_str))
            .map(|v| Value::String(v.to_string()))
            .collect();
        if derived.is_empty() {
            derived = cleaned
                .pointer("/spec/versions")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|v| v.get("name").and_then(Value::as_str))
                .map(|v| Value::String(v.to_string()))
                .collect();
        }
        if derived.is_empty() {
            return Err(HarnessError::InvalidManifest(format!(
                "CRD `{name}` missing non-empty status.storedVersions and spec.versions"
            )));
        }
        let status_obj = cleaned
            .as_object_mut()
            .expect("crd object")
            .entry("status".to_string())
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
        if let Some(st) = status_obj.as_object_mut() {
            st.insert("storedVersions".into(), Value::Array(derived));
        }
    }

    serde_json::to_vec(&cleaned).map_err(|e| HarnessError::Serialization(e.to_string()))
}

fn synthesize_default_service_account(
    namespace: &str,
    annotation_key: &str,
    uid_domain: &str,
) -> Value {
    let mut annotations = serde_json::Map::new();
    annotations.insert(
        annotation_key.to_string(),
        Value::String("true".to_string()),
    );
    json!({
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "metadata": {
            "name": "default",
            "namespace": namespace,
            "uid": deterministic_uuid(uid_domain, namespace),
            "annotations": Value::Object(annotations)
        },
        "automountServiceAccountToken": false
    })
}

struct KineUpserter<'conn> {
    select_head: rusqlite::Statement<'conn>,
    update_head: rusqlite::Statement<'conn>,
    insert_rev: rusqlite::Statement<'conn>,
    set_create_rev: rusqlite::Statement<'conn>,
}

impl<'conn> KineUpserter<'conn> {
    fn new(conn: &'conn Connection) -> Result<Self, HarnessError> {
        Ok(Self {
            select_head: conn.prepare(
                "SELECT id, deleted, create_revision, prev_revision
                 FROM kine
                 WHERE name = ?1
                 ORDER BY id DESC
                 LIMIT 1",
            )?,
            update_head: conn.prepare(
                "UPDATE kine
                 SET created = 1, deleted = 0, create_revision = ?2, lease = 0, value = ?3, old_value = NULL
                 WHERE id = ?1",
            )?,
            insert_rev: conn.prepare(
                "INSERT INTO kine(name, created, deleted, create_revision, prev_revision, lease, value, old_value)
                 VALUES (?1, ?2, 0, ?3, ?4, 0, ?5, NULL)",
            )?,
            set_create_rev: conn.prepare(
                "UPDATE kine SET create_revision = ?2 WHERE id = ?1 AND create_revision = 0",
            )?,
        })
    }

    fn upsert(&mut self, conn: &Connection, key: &str, value: &[u8]) -> Result<i64, HarnessError> {
        let head: Option<(i64, i64, i64, i64)> = self
            .select_head
            .query_row(params![key], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .optional()?;

        match head {
            Some((head_id, 0, _, 0)) => {
                self.update_head.execute(params![head_id, head_id, value])?;
                Ok(head_id)
            }
            Some((head_id, head_deleted, head_create_rev, _)) => {
                let created_flag = i64::from(head_deleted != 0);
                let initial_create_rev = if head_deleted != 0 {
                    0
                } else {
                    head_create_rev
                };
                self.insert_rev.execute(params![
                    key,
                    created_flag,
                    initial_create_rev,
                    head_id,
                    value
                ])?;
                let id = conn.last_insert_rowid();
                if initial_create_rev == 0 {
                    self.set_create_rev.execute(params![id, id])?;
                }
                Ok(id)
            }
            None => {
                self.insert_rev
                    .execute(params![key, 1i64, 0i64, 0i64, value])?;
                let id = conn.last_insert_rowid();
                self.set_create_rev.execute(params![id, id])?;
                Ok(id)
            }
        }
    }
}

fn extract_crd_gvr(crd: &Value) -> Option<(String, String)> {
    let group = crd.pointer("/spec/group")?.as_str()?.to_string();
    let plural = crd.pointer("/spec/names/plural")?.as_str()?.to_string();
    Some((group, plural))
}

/// Verifies every namespace referenced by a namespaced object in `seed` has
/// its real `v1/Namespace` object present in `seed.objects`.
pub fn validate_seed_namespaces(seed: &ClusterSnapshot) -> Result<(), HarnessError> {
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
            return Err(HarnessError::MissingNamespace(ns.clone()));
        }
    }
    Ok(())
}

/// Creates/opens a `kine` SQLite database at `db_path` and seeds it idempotently
/// with `seed` objects and `crds` using explicit [`KineSeedOptions`].
pub fn seed_kine_sqlite_with_options(
    db_path: &Path,
    seed: &ClusterSnapshot,
    crds: &[Value],
    options: &KineSeedOptions,
) -> Result<KineSeedReport, HarnessError> {
    validate_seed_namespaces(seed)?;

    let prefix = options.storage_prefix.trim_end_matches('/');
    let mut custom_gvrs = BTreeSet::new();
    let mut deduped_crds: BTreeMap<String, &Value> = BTreeMap::new();
    for crd in crds {
        let Some(name) = crd.pointer("/metadata/name").and_then(Value::as_str) else {
            return Err(HarnessError::InvalidManifest(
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
    let mut synthesized_service_accounts = 0usize;
    let mut seeded_namespaces = BTreeSet::new();
    let mut seeded_default_sas = BTreeSet::new();

    {
        let mut upserter = KineUpserter::new(&tx)?;

        for (name, crd) in &deduped_crds {
            let storage_key =
                format!("{prefix}/apiextensions.k8s.io/customresourcedefinitions/{name}");
            let bytes = prepare_crd_for_kine(name, crd, &options.crd_uid_domain)?;
            upserter.upsert(&tx, &storage_key, &bytes)?;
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
            if obj.key.gvr.group.is_empty() && obj.key.gvr.resource == "namespaces" {
                seeded_namespaces.insert(obj.key.name.clone());
            } else if obj.key.gvr.group.is_empty()
                && obj.key.gvr.resource == "serviceaccounts"
                && obj.key.name == "default"
                && let Some(ns) = &obj.key.namespace
            {
                seeded_default_sas.insert(ns.clone());
            }
            let storage_key = storage_key_for_object(prefix, obj, &custom_gvrs);
            let bytes = if obj.key.gvr.group == "apiextensions.k8s.io"
                && obj.key.gvr.resource == "customresourcedefinitions"
            {
                prepare_crd_for_kine(&obj.key.name, &obj.raw, &options.crd_uid_domain)?
            } else {
                prepare_blob_for_kine(&obj.raw)?
            };
            upserter.upsert(&tx, &storage_key, &bytes)?;
            seeded_objects += 1;
        }

        if let Some(annotation_key) = options.synthesized_sa_annotation.as_deref() {
            for ns in &seeded_namespaces {
                if seeded_default_sas.contains(ns) {
                    continue;
                }
                let storage_key = format!("{prefix}/serviceaccounts/{ns}/default");
                let sa = synthesize_default_service_account(
                    ns,
                    annotation_key,
                    &options.synthesized_sa_uid_domain,
                );
                let bytes = serde_json::to_vec(&sa)
                    .map_err(|e| HarnessError::Serialization(e.to_string()))?;
                upserter.upsert(&tx, &storage_key, &bytes)?;
                synthesized_service_accounts += 1;
            }
        }
    }

    let current_revision: i64 =
        tx.query_row("SELECT COALESCE(MAX(id), 0) FROM kine", [], |row| {
            row.get(0)
        })?;

    tx.commit()?;

    Ok(KineSeedReport {
        seeded_objects,
        seeded_crds,
        synthesized_service_accounts,
        current_revision,
    })
}

/// Seeds `db_path` using default [`KineSeedOptions`].
pub fn seed_kine_sqlite(
    db_path: &Path,
    seed: &ClusterSnapshot,
    crds: &[Value],
) -> Result<KineSeedReport, HarnessError> {
    seed_kine_sqlite_with_options(db_path, seed, crds, &KineSeedOptions::default())
}

/// Reads all live non-deleted JSON entries stored in a `kine` SQLite database,
/// safely skipping Kubernetes protobuf binary rows (`k8s\0...`), empty
/// tombstones, and untouched scratch-only synthesized `default`
/// `ServiceAccount` rows identified by `options`.
pub fn read_kine_entries_with_options(
    db_path: &Path,
    options: &KineSeedOptions,
) -> Result<BTreeMap<String, Value>, HarnessError> {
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
            .map_err(|e| HarnessError::Serialization(e.to_string()))?;
        if options
            .synthesized_sa_annotation
            .as_deref()
            .is_some_and(|ann| {
                is_untouched_synthesized_sa(&val, ann, &options.extra_reserved_managers)
            })
        {
            continue;
        }
        out.insert(key, val);
    }
    Ok(out)
}

/// Reads all live non-deleted JSON entries using default [`KineSeedOptions`].
pub fn read_kine_entries(db_path: &Path) -> Result<BTreeMap<String, Value>, HarnessError> {
    read_kine_entries_with_options(db_path, &KineSeedOptions::default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cupeler_k8s_model::{GvrSelector, ObjectKey};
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
        assert!(is_builtin_storage_group_without_prefix(
            "storagemigration.k8s.io"
        ));
        assert!(!is_builtin_storage_group_without_prefix(
            "apiextensions.k8s.io"
        ));
    }

    #[test]
    fn seeds_idempotently_skips_protobuf_and_requires_real_namespaces() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("state.db");
        let opts = KineSeedOptions::default();

        let gw_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "gateways");
        let gw_key = ObjectKey::namespaced(gw_gvr, "infra", "gw");
        let mut seed_missing_ns = ClusterSnapshot::default();
        seed_missing_ns.objects.insert(
            gw_key.clone(),
            StoredObject::new(
                gw_key,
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
        assert!(matches!(missing_err, HarnessError::MissingNamespace(ns) if ns == "infra"));

        let mut seed = seed_missing_ns;
        let ns_key = ObjectKey::cluster(GvrSelector::core("v1", "namespaces"), "infra");
        seed.objects.insert(
            ns_key.clone(),
            StoredObject::new(
                ns_key,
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

        let report2 = seed_kine_sqlite(&db_path, &seed, &crds).expect("seed kine second");
        assert_eq!(report2.seeded_crds, 1);
        assert_eq!(report2.seeded_objects, 3);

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
        assert_eq!(report1.synthesized_service_accounts, 1);
        assert!(!entries.contains_key("/registry/serviceaccounts/infra/default"));

        let raw_sa_blob: Vec<u8> = conn
            .query_row(
                "SELECT value FROM kine WHERE name = '/registry/serviceaccounts/infra/default' ORDER BY id DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .expect("synthesized SA row in sqlite");
        let default_sa: Value = serde_json::from_slice(&raw_sa_blob).expect("parse synthesized SA");
        assert_eq!(
            default_sa.pointer("/automountServiceAccountToken"),
            Some(&json!(false))
        );
        assert!(default_sa.get("secrets").is_none());
        let ann_key = opts.synthesized_sa_annotation.as_deref().expect("ann key");
        assert_eq!(
            default_sa
                .get("metadata")
                .and_then(|m| m.get("annotations"))
                .and_then(|a| a.get(ann_key)),
            Some(&json!("true"))
        );

        let mut mutated_sa = default_sa;
        mutated_sa["metadata"]["managedFields"] = json!([
            {"manager": "tenant-op", "operation": "Apply"}
        ]);
        let mutated_bytes = serde_json::to_vec(&mutated_sa).expect("serialize mutated SA");
        conn.execute(
            "INSERT INTO kine(name, created, deleted, create_revision, prev_revision, lease, value, old_value)
             VALUES ('/registry/serviceaccounts/infra/default', 0, 0, 1, 1, 0, ?1, NULL)",
            params![mutated_bytes],
        )
        .expect("insert mutated SA");
        let entries_after_mutation = read_kine_entries(&db_path).expect("read after mutation");
        assert!(entries_after_mutation.contains_key("/registry/serviceaccounts/infra/default"));

        // Extra reserved manager suppresses filtering bypass when explicitly listed.
        let custom_opts = KineSeedOptions {
            extra_reserved_managers: vec!["tenant-op".into()],
            ..KineSeedOptions::default()
        };
        let filtered =
            read_kine_entries_with_options(&db_path, &custom_opts).expect("read with extra");
        assert!(!filtered.contains_key("/registry/serviceaccounts/infra/default"));
    }

    #[test]
    fn kine_handles_storagemigration_mvcc_tombstones_multi_crd_uids_and_pod_default_sa() {
        let custom = BTreeSet::new();
        assert_eq!(
            storage_key_for_object(
                "/registry",
                &dummy(
                    GvrSelector::new(
                        "storagemigration.k8s.io",
                        "v1alpha1",
                        "storageversionmigrations"
                    ),
                    None,
                    "mig-1",
                ),
                &custom,
            ),
            "/registry/storageversionmigrations/mig-1"
        );

        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("mvcc.db");

        let ns_key = ObjectKey::cluster(GvrSelector::core("v1", "namespaces"), "work");
        let pod_key = ObjectKey::namespaced(GvrSelector::core("v1", "pods"), "work", "job-pod");
        let mut seed = ClusterSnapshot::default();
        seed.objects.insert(
            ns_key.clone(),
            StoredObject::new(
                ns_key,
                json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "work", "uid": "ns-work"}}),
            ),
        );
        seed.objects.insert(
            pod_key.clone(),
            StoredObject::new(
                pod_key,
                json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "job-pod", "namespace": "work", "uid": "pod-1"}, "spec": {"containers": [{"name": "c", "image": "busybox"}]}}),
            ),
        );

        let crds = vec![
            json!({
                "apiVersion": "apiextensions.k8s.io/v1",
                "kind": "CustomResourceDefinition",
                "metadata": {"name": "widgets.example.io"},
                "spec": {"group": "example.io", "names": {"plural": "widgets"}, "versions": [{"name": "v1", "storage": true}]}
            }),
            json!({
                "apiVersion": "apiextensions.k8s.io/v1",
                "kind": "CustomResourceDefinition",
                "metadata": {"name": "gadgets.example.io"},
                "spec": {"group": "example.io", "names": {"plural": "gadgets"}, "versions": [{"name": "v1beta1", "storage": true}]}
            }),
        ];

        let r1 = seed_kine_sqlite(&db_path, &seed, &crds).expect("initial seed");
        assert_eq!(r1.synthesized_service_accounts, 1);
        assert_eq!(r1.seeded_crds, 2);
        let entries1 = read_kine_entries(&db_path).expect("read1");
        assert!(!entries1.contains_key("/registry/serviceaccounts/work/default"));
        let uid_w =
            entries1["/registry/apiextensions.k8s.io/customresourcedefinitions/widgets.example.io"]
                .pointer("/metadata/uid")
                .and_then(Value::as_str)
                .expect("widget crd uid");
        let uid_g =
            entries1["/registry/apiextensions.k8s.io/customresourcedefinitions/gadgets.example.io"]
                .pointer("/metadata/uid")
                .and_then(Value::as_str)
                .expect("gadget crd uid");
        assert!(!uid_w.is_empty());
        assert_ne!(uid_w, uid_g);
        assert_eq!(
            entries1["/registry/apiextensions.k8s.io/customresourcedefinitions/widgets.example.io"]
                .pointer("/status/storedVersions"),
            Some(&json!(["v1"]))
        );

        let conn = Connection::open(&db_path).expect("open db");
        let prev_pod_id: i64 = conn
            .query_row(
                "SELECT id FROM kine WHERE name = '/registry/pods/work/job-pod' ORDER BY id DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .expect("pod id");
        conn.execute(
            "INSERT INTO kine(name, created, deleted, create_revision, prev_revision, lease, value, old_value)
             VALUES ('/registry/pods/work/job-pod', 0, 1, ?1, ?1, 0, ?2, NULL)",
            params![prev_pod_id, b"".as_slice()],
        )
        .expect("insert tombstone");
        let tombstone_id = conn.last_insert_rowid();
        drop(conn);

        let r2 = seed_kine_sqlite(&db_path, &seed, &crds).expect("reseed above tombstone");
        assert!(r2.current_revision > tombstone_id);
        let entries2 = read_kine_entries(&db_path).expect("read2");
        assert!(entries2.contains_key("/registry/pods/work/job-pod"));
    }
}
