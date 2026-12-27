//! Abstract scratch sandbox backend and deterministic in-memory test driver.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use cupeler_core::sanitize::SanitizedSeed;
use cupeler_core::snapshot::ClusterSnapshot;
use cupeler_types::{GvrSelector, PodOverrides, SandboxImages};
use k8s_openapi::api::apps::v1::Deployment;
use serde_json::Value;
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
    /// Kubernetes API error communicating with host or scratch apiserver.
    #[error("kubernetes api error: {0}")]
    Api(String),
    /// Local filesystem or transport I/O error preparing the sandbox.
    #[error("sandbox I/O error: {0}")]
    Io(String),
    /// Ephemeral PKI generation or parsing error.
    #[error("ephemeral PKI error: {0}")]
    Crypto(String),
    /// Live managed sandbox namespace owned by a `Cupel` is incomplete or has malformed metadata.
    #[error("malformed or incomplete sandbox namespace `{namespace}`: {reason}")]
    MalformedNamespace {
        /// Actual Kubernetes namespace name requiring cleanup.
        namespace: String,
        /// Human-readable description of the missing or unparseable metadata.
        reason: String,
        /// Highest readable `cupeler.org/run-seq` seen across unusable owned namespaces.
        max_run_seq: Option<u64>,
    },
}

impl From<cupeler_kine_harness::HarnessError> for SandboxError {
    fn from(err: cupeler_kine_harness::HarnessError) -> Self {
        match err {
            cupeler_kine_harness::HarnessError::Storage(e) => Self::Storage(e),
            cupeler_kine_harness::HarnessError::Serialization(e) => Self::Serialization(e),
            cupeler_kine_harness::HarnessError::InvalidManifest(e) => Self::InvalidManifest(e),
            cupeler_kine_harness::HarnessError::MissingNamespace(ns) => Self::MissingNamespace(ns),
            cupeler_kine_harness::HarnessError::Crypto(e) => Self::Crypto(e),
            cupeler_kine_harness::HarnessError::Io(e) => Self::Io(e.to_string()),
            other => Self::Api(other.to_string()),
        }
    }
}

/// Request to provision a disposable scratch control plane for an assay.
#[derive(Clone, Debug, PartialEq)]
pub struct SandboxRequest {
    /// Deterministic identifier for this assay.
    pub assay_id: String,
    /// Monotonic `assayRunCounter` allocated for this assay.
    pub run_seq: u64,
    /// Isolated namespace name (`cupeler-assay-<assay_id>`, DNS-clamped <= 63 chars).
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
    /// Additional GVRs to list/observe on the scratch `kube-apiserver` during
    /// polling (beyond GVRs already present in `seed`).
    pub observable_gvrs: BTreeSet<GvrSelector>,
    /// Container images used for the disposable `kube-apiserver` and `kine` control plane.
    pub images: SandboxImages,
    /// Overrides applied when cloning the target operator Pod into the sandbox.
    pub pod_overrides: PodOverrides,
    /// Optional target `Deployment` manifest used by live backends to construct the shadow Pod.
    pub target_deployment: Option<Arc<Deployment>>,
    /// Optional CRD manifests pre-seeded into `kine` alongside `seed`.
    pub crds: Vec<Value>,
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

/// Summary of incomplete or malformed sandbox namespaces deleted for a `Cupel`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnusableCleanupReport {
    /// Number of unusable managed namespaces deleted.
    pub deleted: usize,
    /// Highest readable `cupeler.org/run-seq` annotation seen among deleted namespaces.
    pub max_run_seq: Option<u64>,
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
    fn active_sandboxes(
        &self,
        cupel_ns: &str,
        cupel_name: &str,
    ) -> Result<Vec<ActiveSandboxInfo>, SandboxError>;

    /// Deletes live managed sandbox namespaces owned by `cupel_ns/cupel_name`
    /// that are incomplete or have malformed metadata annotations.
    fn cleanup_unusable_sandboxes(
        &mut self,
        _cupel_ns: &str,
        _cupel_name: &str,
    ) -> Result<UnusableCleanupReport, SandboxError> {
        Ok(UnusableCleanupReport::default())
    }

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

/// Shared simulator callback invoked by [`InMemorySandboxBackend`] when
/// provisioning a sandbox.
pub type ShadowSimulatorFn = Arc<dyn Fn(&SandboxRequest) -> ShadowPollStatus + Send + Sync>;

/// Deterministic in-memory [`SandboxBackend`] used for unit tests and bounded
/// ESR schedule exploration.
#[derive(Clone, Default)]
pub struct InMemorySandboxBackend {
    /// Active sandboxes indexed by `assay_id`.
    pub entries: BTreeMap<String, InMemorySandboxEntry>,
    /// Next final outcome returned when `simulator` is `None`.
    pub default_outcome: Option<ShadowPollStatus>,
    /// Optional dynamic simulator invoked per `SandboxRequest` to compute the
    /// settled [`ShadowPollStatus`] (allowing seed-dependent test simulations
    /// without bespoke [`SandboxBackend`] wrapper structs).
    pub simulator: Option<ShadowSimulatorFn>,
    /// Whether newly created sandboxes start in `Settling` state.
    pub start_settling: bool,
    /// Whether `replay::compute_status_replays` automatically replays
    /// `req.seed.external_status_replay_map` onto simulated `Quiescent` snapshots.
    pub replay_external_status: bool,
    /// Total count of new sandboxes provisioned across the lifetime of this backend.
    pub total_provisioned: usize,
}

impl fmt::Debug for InMemorySandboxBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemorySandboxBackend")
            .field("entries", &self.entries)
            .field("default_outcome", &self.default_outcome)
            .field("has_simulator", &self.simulator.is_some())
            .field("start_settling", &self.start_settling)
            .field("replay_external_status", &self.replay_external_status)
            .field("total_provisioned", &self.total_provisioned)
            .finish()
    }
}

impl PartialEq for InMemorySandboxBackend {
    fn eq(&self, other: &Self) -> bool {
        self.entries == other.entries
            && self.default_outcome == other.default_outcome
            && self.start_settling == other.start_settling
            && self.replay_external_status == other.replay_external_status
            && self.total_provisioned == other.total_provisioned
    }
}

impl Eq for InMemorySandboxBackend {}

impl InMemorySandboxBackend {
    /// Constructs an [`InMemorySandboxBackend`] driven by a custom simulator closure.
    #[must_use]
    pub fn with_simulator<F>(sim: F) -> Self
    where
        F: Fn(&SandboxRequest) -> ShadowPollStatus + Send + Sync + 'static,
    {
        Self {
            simulator: Some(Arc::new(sim)),
            ..Self::default()
        }
    }

    /// Marks every settling sandbox as settled into its `target_status`.
    pub fn advance_all(&mut self) {
        for entry in self.entries.values_mut() {
            entry.settling = false;
        }
    }
}

fn apply_external_replays(
    snapshot: &mut ClusterSnapshot,
    replay_map: &BTreeMap<cupeler_types::ObjectKey, Value>,
    slice_keys_map: &BTreeMap<
        cupeler_types::GvrSelector,
        BTreeMap<Vec<String>, std::collections::BTreeSet<String>>,
    >,
) {
    if replay_map.is_empty() {
        return;
    }
    let patches = crate::replay::compute_status_replays(snapshot, replay_map);
    let empty_keys = BTreeMap::new();
    for patch in patches {
        if let Some(obj) = snapshot.objects.get_mut(&patch.key) {
            let slice_keys = slice_keys_map.get(&patch.key.gvr).unwrap_or(&empty_keys);
            crate::replay::apply_status_replay_with_slice_keys(
                &mut obj.raw,
                &patch.status_fragment,
                slice_keys,
            );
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
            sandbox_namespace: req.sandbox_namespace.clone(),
            cupel_ns: req.cupel_ns.clone(),
            cupel_name: req.cupel_name.clone(),
            started_generation: req.started_generation,
            target_uid: req.target_uid.clone(),
            target_generation: req.target_generation,
            snapshot_digest: req.snapshot_digest.clone(),
        };
        let boot_seed = Arc::clone(&req.seed);
        let mut target_status = if let Some(sim) = &self.simulator {
            sim(&req)
        } else {
            self.default_outcome.clone().unwrap_or_else(|| {
                ShadowPollStatus::Quiescent(ClusterSnapshot {
                    objects: req.seed.objects.clone(),
                })
            })
        };
        if self.replay_external_status
            && let ShadowPollStatus::Quiescent(ref mut snap) = target_status
        {
            apply_external_replays(
                snap,
                &boot_seed.external_status_replay_map,
                &boot_seed.external_status_slice_keys,
            );
        }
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

    fn active_sandboxes(
        &self,
        cupel_ns: &str,
        cupel_name: &str,
    ) -> Result<Vec<ActiveSandboxInfo>, SandboxError> {
        Ok(self
            .entries
            .values()
            .filter(|e| e.info.cupel_ns == cupel_ns && e.info.cupel_name == cupel_name)
            .map(|e| e.info.clone())
            .collect())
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
            sandbox_namespace: crate::manifests::sandbox_namespace_name("assay-1"),
            cupel_ns: "ns".into(),
            cupel_name: "cpl".into(),
            started_generation: 1,
            target_uid: "deploy-uid-1".into(),
            target_generation: 1,
            snapshot_digest: "0123456789abcdef".into(),
            seed: Arc::new(SanitizedSeed::default()),
            observable_gvrs: BTreeSet::new(),
            images: SandboxImages::default(),
            pod_overrides: PodOverrides::default(),
            target_deployment: None,
            crds: Vec::new(),
            oracle_quiet_period_secs: 15,
            max_settle_timeout_secs: 180,
        };

        let info = backend.ensure_sandbox(req.clone()).expect("ensure");
        assert_eq!(info.assay_id, "assay-1");
        assert_eq!(info.run_seq, 1);
        assert_eq!(info.snapshot_digest, "0123456789abcdef");
        assert_eq!(backend.total_provisioned, 1);
        assert_eq!(
            backend.active_sandboxes("ns", "cpl").expect("active").len(),
            1
        );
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
        assert!(
            backend
                .active_sandboxes("ns", "cpl")
                .expect("active")
                .is_empty()
        );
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
            sandbox_namespace: crate::manifests::sandbox_namespace_name("assay-2"),
            cupel_ns: "ns".into(),
            cupel_name: "cpl".into(),
            started_generation: 1,
            target_uid: "deploy-uid-1".into(),
            target_generation: 1,
            snapshot_digest: "deadbeef".into(),
            seed: Arc::new(missing_ns_seed),
            observable_gvrs: BTreeSet::new(),
            images: SandboxImages::default(),
            pod_overrides: PodOverrides::default(),
            target_deployment: None,
            crds: Vec::new(),
            oracle_quiet_period_secs: 15,
            max_settle_timeout_secs: 180,
        };
        assert!(matches!(
            backend.ensure_sandbox(bad_req),
            Err(SandboxError::MissingNamespace(ns)) if ns == "missing-ns"
        ));

        // Simulator hook + external status replay wiring.
        let mut sim_backend = InMemorySandboxBackend::with_simulator(|r| {
            ShadowPollStatus::Quiescent(ClusterSnapshot {
                objects: r.seed.objects.clone(),
            })
        });
        sim_backend.replay_external_status = true;
        let ns_key = ObjectKey::cluster(GvrSelector::core("v1", "namespaces"), "apps");
        let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "apps", "web");
        let mut replay_seed = SanitizedSeed::default();
        replay_seed.objects.insert(
            ns_key.clone(),
            StoredObject::new(
                ns_key,
                json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "apps"}}),
            ),
        );
        replay_seed.objects.insert(
            svc_key.clone(),
            StoredObject::new(
                svc_key.clone(),
                json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "web", "namespace": "apps"}}),
            ),
        );
        replay_seed.external_status_replay_map.insert(
            svc_key.clone(),
            json!({"loadBalancer": {"ingress": [{"ip": "203.0.113.5"}]}}),
        );
        let sim_req = SandboxRequest {
            assay_id: "assay-3".into(),
            run_seq: 3,
            sandbox_namespace: crate::manifests::sandbox_namespace_name("assay-3"),
            cupel_ns: "ns".into(),
            cupel_name: "cpl".into(),
            started_generation: 1,
            target_uid: "deploy-uid-1".into(),
            target_generation: 1,
            snapshot_digest: "feedface".into(),
            seed: Arc::new(replay_seed),
            observable_gvrs: BTreeSet::new(),
            images: SandboxImages::default(),
            pod_overrides: PodOverrides::default(),
            target_deployment: None,
            crds: Vec::new(),
            oracle_quiet_period_secs: 15,
            max_settle_timeout_secs: 180,
        };
        sim_backend.ensure_sandbox(sim_req).expect("sim ensure");
        let ShadowPollStatus::Quiescent(snap) = sim_backend.poll_sandbox("assay-3").expect("poll")
        else {
            panic!("expected quiescent");
        };
        assert_eq!(
            snap.get(&svc_key)
                .expect("svc")
                .raw
                .pointer("/status/loadBalancer/ingress/0/ip"),
            Some(&json!("203.0.113.5"))
        );
    }
}
