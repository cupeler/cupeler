//! Direct `k3s-io/kine` SQLite pre-seeding adapter for `cupeler`, delegating
//! to [`cupeler_kine_harness::kine`].

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use cupeler_core::model_conv::to_model_object_key;
use cupeler_core::sanitize::SanitizedSeed;
use cupeler_core::snapshot::StoredObject;
use cupeler_kine_harness::kine::KineSeedOptions;
use serde_json::Value;

pub use cupeler_kine_harness::kine::KineSeedReport;

use crate::backend::SandboxError;

fn cupeler_seed_options() -> KineSeedOptions {
    KineSeedOptions {
        storage_prefix: "/registry".into(),
        synthesized_sa_annotation: Some(cupeler_types::SCRATCH_SYNTHESIZED_ANNOTATION.into()),
        crd_uid_domain: "cupeler-crd-uid".into(),
        synthesized_sa_uid_domain: "cupeler-scratch-default-sa".into(),
        extra_reserved_managers: vec!["cupeler".into(), "cupeler-replay".into()],
    }
}

fn to_model_object(obj: &StoredObject) -> cupeler_k8s_model::StoredObject {
    cupeler_k8s_model::StoredObject {
        key: to_model_object_key(&obj.key),
        api_version: obj.api_version.clone(),
        kind: obj.kind.clone(),
        raw: obj.raw.clone(),
    }
}

fn to_model_snapshot(seed: &SanitizedSeed) -> cupeler_k8s_model::ClusterSnapshot {
    let mut snapshot = cupeler_k8s_model::ClusterSnapshot::default();
    for obj in seed.objects.values() {
        snapshot.insert(to_model_object(obj));
    }
    snapshot
}

/// Computes the canonical `kube-apiserver` etcd3 storage key for `obj` under `prefix`.
#[must_use]
pub fn storage_key_for_object(
    prefix: &str,
    obj: &StoredObject,
    custom_gvrs: &BTreeSet<(String, String)>,
) -> String {
    let model_obj = to_model_object(obj);
    cupeler_kine_harness::kine::storage_key_for_object(prefix, &model_obj, custom_gvrs)
}

/// Verifies every namespace referenced by a namespaced object in `seed` has
/// its real `v1/Namespace` object present in `seed.objects`.
pub fn validate_seed_namespaces(seed: &SanitizedSeed) -> Result<(), SandboxError> {
    let model_seed = to_model_snapshot(seed);
    cupeler_kine_harness::kine::validate_seed_namespaces(&model_seed).map_err(SandboxError::from)
}

/// Creates/opens a `kine` SQLite database at `db_path` and seeds it idempotently
/// with `seed` objects and `crds`, preserving exact `uid` and `generation` and
/// stamping `cupeler.org/scratch-synthesized: "true"` on synthesized default
/// `ServiceAccount` rows.
pub fn seed_kine_sqlite(
    db_path: &Path,
    seed: &SanitizedSeed,
    crds: &[Value],
) -> Result<KineSeedReport, SandboxError> {
    let model_seed = to_model_snapshot(seed);
    cupeler_kine_harness::kine::seed_kine_sqlite_with_options(
        db_path,
        &model_seed,
        crds,
        &cupeler_seed_options(),
    )
    .map_err(SandboxError::from)
}

/// Reads all live non-deleted JSON entries stored in a `kine` SQLite database,
/// filtering untouched `cupeler.org/scratch-synthesized` default
/// `ServiceAccount` rows and reserved `cupeler`/`cupeler-replay` writers.
pub fn read_kine_entries(db_path: &Path) -> Result<BTreeMap<String, Value>, SandboxError> {
    cupeler_kine_harness::kine::read_kine_entries_with_options(db_path, &cupeler_seed_options())
        .map_err(SandboxError::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cupeler_types::{GvrSelector, ObjectKey};
    use rusqlite::{Connection, params};
    use serde_json::json;
    use tempfile::tempdir;

    #[test]
    fn cupeler_kine_adapter_preserves_annotation_and_reserved_manager_semantics() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("cupeler.db");

        let ns_key = ObjectKey::cluster(GvrSelector::core("v1", "namespaces"), "infra");
        let mut seed = SanitizedSeed::default();
        seed.objects.insert(
            ns_key.clone(),
            StoredObject::new(
                ns_key,
                json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "infra", "uid": "ns-uid"}}),
            ),
        );

        let report = seed_kine_sqlite(&db_path, &seed, &[]).expect("seed");
        assert_eq!(report.synthesized_service_accounts, 1);
        assert!(
            !read_kine_entries(&db_path)
                .expect("read")
                .contains_key("/registry/serviceaccounts/infra/default")
        );

        let conn = Connection::open(&db_path).expect("open");
        let raw_sa: Vec<u8> = conn
            .query_row(
                "SELECT value FROM kine WHERE name = '/registry/serviceaccounts/infra/default' ORDER BY id DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .expect("sa blob");
        let mut sa: Value = serde_json::from_slice(&raw_sa).expect("json");
        assert_eq!(
            sa.get("metadata")
                .and_then(|m| m.get("annotations"))
                .and_then(|a| a.get(cupeler_types::SCRATCH_SYNTHESIZED_ANNOTATION)),
            Some(&json!("true"))
        );

        // Touched by reserved `cupeler-replay` -> still filtered out.
        sa["metadata"]["managedFields"] =
            json!([{"manager": "cupeler-replay", "operation": "Apply"}]);
        conn.execute(
            "INSERT INTO kine(name, created, deleted, create_revision, prev_revision, lease, value, old_value)
             VALUES ('/registry/serviceaccounts/infra/default', 0, 0, 1, 1, 0, ?1, NULL)",
            params![serde_json::to_vec(&sa).expect("ser")],
        )
        .expect("insert reserved");
        assert!(
            !read_kine_entries(&db_path)
                .expect("read")
                .contains_key("/registry/serviceaccounts/infra/default")
        );

        // Touched by external manager -> surfaced.
        sa["metadata"]["managedFields"] = json!([{"manager": "tenant-op", "operation": "Apply"}]);
        conn.execute(
            "INSERT INTO kine(name, created, deleted, create_revision, prev_revision, lease, value, old_value)
             VALUES ('/registry/serviceaccounts/infra/default', 0, 0, 1, 2, 0, ?1, NULL)",
            params![serde_json::to_vec(&sa).expect("ser")],
        )
        .expect("insert external");
        assert!(
            read_kine_entries(&db_path)
                .expect("read")
                .contains_key("/registry/serviceaccounts/infra/default")
        );

        let custom = BTreeSet::new();
        let svc = StoredObject::new(
            ObjectKey::namespaced(GvrSelector::core("v1", "services"), "infra", "web"),
            json!({}),
        );
        assert_eq!(
            storage_key_for_object("/registry", &svc, &custom),
            "/registry/services/specs/infra/web"
        );
    }

    #[test]
    fn cupeler_kine_adapter_rejects_missing_namespace() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("missing.db");
        let key = ObjectKey::namespaced(GvrSelector::core("v1", "configmaps"), "ghost", "cm");
        let mut seed = SanitizedSeed::default();
        seed.objects
            .insert(key.clone(), StoredObject::new(key, json!({})));
        let err = seed_kine_sqlite(&db_path, &seed, &[]).expect_err("missing ns");
        assert!(matches!(err, SandboxError::MissingNamespace(ns) if ns == "ghost"));
    }
}
