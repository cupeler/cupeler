//! Abstract scratch sandbox backend and deterministic in-memory test driver.

use std::collections::BTreeMap;
use std::sync::Arc;

use cupeler_core::sanitize::SanitizedSeed;
use cupeler_core::snapshot::ClusterSnapshot;
use thiserror::Error;

/// Errors returned while preparing, polling, or tearing down a scratch sandbox.
#[derive(Debug, Error)]
pub enum SandboxError {
    /// SQLite / `kine` storage error.
    #[error("kine storage error: {0}")]
    Storage(#[from] rusqlite::Error),
    /// JSON serialization/deserialization error.
    #[error("serialization error: {0}")]
    Serialization(String),
    /// Invalid workload template or Kubernetes manifest.
    #[error("invalid manifest: {0}")]
    InvalidManifest(String),
    /// Required real Namespace was missing from the sanitized seed snapshot.
    #[error("missing required namespace in seed: {0}")]
    MissingNamespace(String),
    /// Sandbox identifier not found.
    #[error("sandbox not found: {0}")]
    NotFound(String),
}

/// Request to provision a disposable scratch control plane for an assay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxRequest {
    /// Deterministic identifier for this assay.
    pub assay_id: String,
    /// Monotonic `assayRunCounter` allocated for this assay.
    pub run_seq: u64,
    /// Isolated namespace name (`cupeler-assay-<assay_id>`).
    pub sandbox_namespace: String,
    /// Owning `Cupel` namespace.
    pub cupel_ns: String,
    /// Owning `Cupel` name.
    pub cupel_name: String,
    /// `Cupel.metadata.generation` at assay start.
    pub started_generation: i64,
    /// Target controller Deployment UID captured at assay start.
    pub target_uid: String,
    /// Target controller Deployment generation captured at assay start.
    pub target_generation: i64,
    /// Deterministic digest of the sanitized oracle seed used to start this assay.
    pub snapshot_digest: String,
    /// Clean sanitized seed snapshot.
    pub seed: Arc<SanitizedSeed>,
    /// Shadow quiet window required before declaring convergence.
    pub oracle_quiet_period_secs: u64,
    /// Maximum shadow wait before flagging `TimedOut`.
    pub max_settle_timeout_secs: u64,
}

/// Live metadata for an active scratch sandbox.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ActiveSandboxInfo {
    /// Assay identifier.
    pub assay_id: String,
    /// Monotonic `assayRunCounter` allocated for this assay.
    pub run_seq: u64,
    /// Isolated namespace hosting the sandbox.
    pub sandbox_namespace: String,
    /// Owning `Cupel` namespace.
    pub cupel_ns: String,
    /// Owning `Cupel` name.
    pub cupel_name: String,
    /// `Cupel.metadata.generation` when started.
    pub started_generation: i64,
    /// Target controller Deployment UID captured at assay start.
    pub target_uid: String,
    /// Target controller Deployment generation captured at assay start.
    pub target_generation: i64,
    /// Deterministic digest of the sanitized oracle seed bound to this sandbox.
    pub snapshot_digest: String,
}

/// Observed state of a running shadow operator inside a scratch sandbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShadowPollStatus {
    /// Shadow operator is still mutating or waiting out `oracleQuietPeriod`.
    Settling {
        /// Elapsed wait duration in seconds.
        elapsed_secs: u64,
    },
    /// Shadow operator reached quiescence; carries resulting cluster snapshot.
    Quiescent(ClusterSnapshot),
    /// Shadow operator exceeded `maxSettleTimeoutSeconds` without settling.
    TimedOut {
        /// Elapsed wait duration in seconds.
        elapsed_secs: u64,
    },
    /// Scratch sandbox control plane or shadow pod failed abnormally.
    Failed {
        /// Human-readable reason for failure.
        reason: String,
    },
}

/// Pluggable scratch control plane backend (live Kubernetes namespace runner
/// in production, deterministic in-memory simulator in tests and ESR checks).
pub trait SandboxBackend {
    /// Idempotently creates or returns the active sandbox for `req`.
    fn ensure_sandbox(&mut self, req: SandboxRequest) -> Result<ActiveSandboxInfo, SandboxError>;

    /// Polls shadow quiescence for `assay_id`.
    fn poll_sandbox(&self, assay_id: &str) -> Result<ShadowPollStatus, SandboxError>;

    /// Tears down all resources associated with `assay_id`.
    fn teardown_sandbox(&mut self, assay_id: &str) -> Result<(), SandboxError>;

    /// Lists active sandboxes owned by `cupel_ns/cupel_name`.
    fn active_sandboxes(&self, cupel_ns: &str, cupel_name: &str) -> Vec<ActiveSandboxInfo>;

    /// Returns the boot-time [`SanitizedSeed`] used when `assay_id` was
    /// provisioned, if retained by the backend.
    fn boot_seed(&self, _assay_id: &str) -> Option<Arc<SanitizedSeed>> {
        None
    }
}

/// Single entry inside [`InMemorySandboxBackend`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InMemorySandboxEntry {
    /// Sandbox identity metadata.
    pub info: ActiveSandboxInfo,
    /// Boot-time sanitized seed snapshot used to provision this sandbox.
    pub boot_seed: Arc<SanitizedSeed>,
    /// Scripted outcome once the sandbox finishes settling.
    pub target_status: ShadowPollStatus,
    /// True while still settling; becomes false when advanced.
    pub settling: bool,
}

/// Deterministic in-memory [`SandboxBackend`] used for unit tests and bounded
/// ESR schedule exploration.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InMemorySandboxBackend {
    /// Active sandboxes indexed by `assay_id`.
    pub entries: BTreeMap<String, InMemorySandboxEntry>,
    /// Next final outcome computed by a deterministic shadow simulator hook.
    pub default_outcome: Option<ShadowPollStatus>,
    /// Whether newly created sandboxes start in `Settling` state.
    pub start_settling: bool,
    /// Total count of new sandboxes provisioned across the lifetime of this backend.
    pub total_provisioned: usize,
}

impl InMemorySandboxBackend {
    /// Marks every settling sandbox as settled into its `target_status`.
    pub fn advance_all(&mut self) {
        for entry in self.entries.values_mut() {
            entry.settling = false;
        }
    }
}

impl SandboxBackend for InMemorySandboxBackend {
    fn ensure_sandbox(&mut self, req: SandboxRequest) -> Result<ActiveSandboxInfo, SandboxError> {
        if let Some(existing) = self.entries.get(&req.assay_id) {
            return Ok(existing.info.clone());
        }
        crate::kine::validate_seed_namespaces(&req.seed)?;
        let info = ActiveSandboxInfo {
            assay_id: req.assay_id.clone(),
            run_seq: req.run_seq,
            sandbox_namespace: req.sandbox_namespace,
            cupel_ns: req.cupel_ns,
            cupel_name: req.cupel_name,
            started_generation: req.started_generation,
            target_uid: req.target_uid,
            target_generation: req.target_generation,
            snapshot_digest: req.snapshot_digest,
        };
        let boot_seed = Arc::clone(&req.seed);
        let target_status = self.default_outcome.clone().unwrap_or_else(|| {
            ShadowPollStatus::Quiescent(ClusterSnapshot {
                objects: req.seed.objects.clone(),
            })
        });
        self.total_provisioned = self.total_provisioned.saturating_add(1);
        self.entries.insert(
            req.assay_id,
            InMemorySandboxEntry {
                info: info.clone(),
                boot_seed,
                target_status,
                settling: self.start_settling,
            },
        );
        Ok(info)
    }

    fn poll_sandbox(&self, assay_id: &str) -> Result<ShadowPollStatus, SandboxError> {
        let entry = self
            .entries
            .get(assay_id)
            .ok_or_else(|| SandboxError::NotFound(assay_id.to_string()))?;
        if entry.settling {
            Ok(ShadowPollStatus::Settling { elapsed_secs: 1 })
        } else {
            Ok(entry.target_status.clone())
        }
    }

    fn teardown_sandbox(&mut self, assay_id: &str) -> Result<(), SandboxError> {
        self.entries.remove(assay_id);
        Ok(())
    }

    fn active_sandboxes(&self, cupel_ns: &str, cupel_name: &str) -> Vec<ActiveSandboxInfo> {
        self.entries
            .values()
            .filter(|e| e.info.cupel_ns == cupel_ns && e.info.cupel_name == cupel_name)
            .map(|e| e.info.clone())
            .collect()
    }

    fn boot_seed(&self, assay_id: &str) -> Option<Arc<SanitizedSeed>> {
        self.entries.get(assay_id).map(|e| Arc::clone(&e.boot_seed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cupeler_core::snapshot::StoredObject;
    use cupeler_types::{GvrSelector, ObjectKey};
    use serde_json::json;

    #[test]
    fn in_memory_backend_lifecycle_and_namespace_validation_work() {
        let mut backend = InMemorySandboxBackend {
            start_settling: true,
            ..Default::default()
        };
        let req = SandboxRequest {
            assay_id: "assay-1".into(),
            run_seq: 1,
            sandbox_namespace: "cupeler-assay-1".into(),
            cupel_ns: "ns".into(),
            cupel_name: "cpl".into(),
            started_generation: 1,
            target_uid: "deploy-uid-1".into(),
            target_generation: 1,
            snapshot_digest: "0123456789abcdef".into(),
            seed: Arc::new(SanitizedSeed::default()),
            oracle_quiet_period_secs: 15,
            max_settle_timeout_secs: 180,
        };

        let info = backend.ensure_sandbox(req.clone()).expect("ensure");
        assert_eq!(info.assay_id, "assay-1");
        assert_eq!(info.run_seq, 1);
        assert_eq!(info.snapshot_digest, "0123456789abcdef");
        assert_eq!(backend.total_provisioned, 1);
        assert_eq!(backend.active_sandboxes("ns", "cpl").len(), 1);
        assert_eq!(
            backend.poll_sandbox("assay-1").expect("poll"),
            ShadowPollStatus::Settling { elapsed_secs: 1 }
        );

        assert!(backend.boot_seed("assay-1").is_some());

        // Idempotent ensure with matching assay_id does not increment total_provisioned.
        let _ = backend.ensure_sandbox(req).expect("idempotent ensure");
        assert_eq!(backend.total_provisioned, 1);

        backend.advance_all();
        assert!(matches!(
            backend.poll_sandbox("assay-1").expect("poll"),
            ShadowPollStatus::Quiescent(_)
        ));

        backend.teardown_sandbox("assay-1").expect("teardown");
        assert!(backend.boot_seed("assay-1").is_none());
        assert!(backend.active_sandboxes("ns", "cpl").is_empty());
        assert!(backend.poll_sandbox("assay-1").is_err());

        // Seed containing a namespaced object without its Namespace fails MissingNamespace.
        let mut missing_ns_seed = SanitizedSeed::default();
        let cm_key =
            ObjectKey::namespaced(GvrSelector::core("v1", "configmaps"), "missing-ns", "c");
        missing_ns_seed.objects.insert(
            cm_key.clone(),
            StoredObject::new(
                cm_key,
                json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "c", "namespace": "missing-ns"}}),
            ),
        );
        let bad_req = SandboxRequest {
            assay_id: "assay-2".into(),
            run_seq: 2,
            sandbox_namespace: "cupeler-assay-2".into(),
            cupel_ns: "ns".into(),
            cupel_name: "cpl".into(),
            started_generation: 1,
            target_uid: "deploy-uid-1".into(),
            target_generation: 1,
            snapshot_digest: "deadbeef".into(),
            seed: Arc::new(missing_ns_seed),
            oracle_quiet_period_secs: 15,
            max_settle_timeout_secs: 180,
        };
        assert!(matches!(
            backend.ensure_sandbox(bad_req),
            Err(SandboxError::MissingNamespace(ns)) if ns == "missing-ns"
        ));
    }
}
