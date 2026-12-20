//! Live Kubernetes [`SandboxBackend`] executing isolated `cupeler-assay-*`
//! namespaces backed by disposable `kine` + `kube-apiserver` control planes,
//! default-deny `NetworkPolicy` lockdown, optional paired egress canary Pods,
//! and durable restart recovery via `Secret/cupeler-sandbox-meta`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use cupeler_core::diff::is_untouched_scratch_synthesized_sa;
use cupeler_core::ownership::is_noise_gvr;
use cupeler_core::quiescence::{
    BoundedQuiescenceTracker, ObjectVersionSample, ObservationFrame, QuiescenceVerdict,
};
use cupeler_core::sanitize::SanitizedSeed;
use cupeler_core::snapshot::{ClusterSnapshot, StoredObject};
use cupeler_types::{GvrSelector, ObjectKey, SandboxImages};
use k8s_openapi::api::core::v1::{Namespace, Pod, Secret, Service};
use k8s_openapi::api::networking::v1::NetworkPolicy;
use kube::api::{Api, DeleteParams, ListParams, Patch, PatchParams, PostParams};
use kube::core::{ApiResource, DynamicObject};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::runtime::{Handle, RuntimeFlavor};

use crate::backend::{
    ActiveSandboxInfo, SandboxBackend, SandboxError, SandboxRequest, ShadowPollStatus,
    UnusableCleanupReport,
};
use crate::kine::{seed_kine_sqlite, validate_seed_namespaces};
use crate::manifests::{
    ANN_PROVISIONED, ParsedSandboxNamespace, SANDBOX_META_CHUNK_PREFIX, SANDBOX_META_CHUNKS_KEY,
    SANDBOX_META_DATA_KEY, SANDBOX_META_SECRET_NAME, SANDBOX_NAMESPACE_LABEL_SELECTOR,
    SCRATCH_APISERVER_POD_NAME, SCRATCH_APISERVER_SERVICE_NAME, SCRATCH_KUBECONFIG_SECRET_NAME,
    SCRATCH_TLS_SECRET_NAME, build_network_policy_canary_pods, build_sandbox_meta_secrets,
    build_sandbox_namespace_for_request, build_sandbox_network_policies,
    build_scratch_apiserver_pod, build_scratch_apiserver_service, build_seed_chunk_secrets,
    build_shadow_pod, parse_sandbox_namespace, sandbox_namespace_name,
};
use crate::pki::{ScratchPki, kube_config_from_kubeconfig_yaml};
use crate::replay::{apply_status_replay_with_slice_keys, compute_status_replays};

const FATAL_WAITING_REASONS: &[&str] = &[
    "CrashLoopBackOff",
    "ErrImagePull",
    "ImagePullBackOff",
    "CreateContainerConfigError",
    "InvalidImageName",
];

/// Configuration for optional paired `NetworkPolicy` egress canary verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EgressCanaryConfig {
    /// External probe host (IP or hostname, must not start with `-`).
    pub probe_host: String,
    /// External probe TCP port (must be non-zero).
    pub probe_port: u16,
}

/// Runtime configuration for [`KubeSandboxBackend`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KubeSandboxConfig {
    /// Namespace hosting the `cupeler` controller (permitted ingress to scratch apiserver).
    pub controller_namespace: String,
    /// Optional egress canary probe verified before launching the shadow operator Pod.
    pub egress_canary: Option<EgressCanaryConfig>,
}

/// Factory creating a `kube::Client` targeting a scratch `kube-apiserver`.
pub type ScratchClientFactory =
    Arc<dyn Fn(&str, &kube::Config) -> Result<kube::Client, SandboxError> + Send + Sync>;

/// Wall-clock source returning UNIX epoch seconds.
pub type ClockFn = Arc<dyn Fn() -> u64 + Send + Sync>;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedReplayEntry {
    key: ObjectKey,
    status_fragment: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedSliceKeyRule {
    path: Vec<String>,
    fields: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedSliceKeyEntry {
    gvr: GvrSelector,
    slices: Vec<PersistedSliceKeyRule>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedSandboxMeta {
    observable_gvrs: Vec<GvrSelector>,
    replay_entries: Vec<PersistedReplayEntry>,
    slice_key_entries: Vec<PersistedSliceKeyEntry>,
    shadow_pod: Pod,
    images: SandboxImages,
    oracle_quiet_period_secs: u64,
    max_settle_timeout_secs: u64,
    started_at_secs: u64,
}

struct RecoveredMeta {
    observable_gvrs: BTreeSet<GvrSelector>,
    external_status_replay_map: BTreeMap<ObjectKey, Value>,
    external_status_slice_keys: BTreeMap<GvrSelector, BTreeMap<Vec<String>, BTreeSet<String>>>,
    shadow_pod: Pod,
    images: SandboxImages,
    oracle_quiet_period_secs: u64,
    max_settle_timeout_secs: u64,
    started_at_secs: u64,
}

impl PersistedSandboxMeta {
    fn into_recovered(self) -> RecoveredMeta {
        let observable_gvrs = self.observable_gvrs.into_iter().collect();
        let external_status_replay_map = self
            .replay_entries
            .into_iter()
            .map(|e| (e.key, e.status_fragment))
            .collect();
        let external_status_slice_keys = self
            .slice_key_entries
            .into_iter()
            .map(|e| {
                let inner = e
                    .slices
                    .into_iter()
                    .map(|rule| (rule.path, rule.fields.into_iter().collect()))
                    .collect();
                (e.gvr, inner)
            })
            .collect();
        RecoveredMeta {
            observable_gvrs,
            external_status_replay_map,
            external_status_slice_keys,
            shadow_pod: self.shadow_pod,
            images: self.images,
            oracle_quiet_period_secs: self.oracle_quiet_period_secs,
            max_settle_timeout_secs: self.max_settle_timeout_secs,
            started_at_secs: self.started_at_secs,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PodInstanceIdentity {
    uid: Option<String>,
    creation_timestamp: Option<String>,
    containers: Vec<(String, Option<String>, i32)>,
}

impl PodInstanceIdentity {
    fn from_pod(pod: &Pod) -> Self {
        let mut containers: Vec<(String, Option<String>, i32)> = pod
            .status
            .as_ref()
            .and_then(|s| s.container_statuses.as_ref())
            .into_iter()
            .flatten()
            .map(|cs| (cs.name.clone(), cs.container_id.clone(), cs.restart_count))
            .collect();
        containers.sort();
        Self {
            uid: pod.metadata.uid.clone(),
            creation_timestamp: pod
                .metadata
                .creation_timestamp
                .as_ref()
                .map(|t| t.0.to_string()),
            containers,
        }
    }
}

enum ScratchSnapshotResult {
    Ready(ClusterSnapshot),
    ApisUnavailable(Vec<GvrSelector>),
}

struct LocalAssayState {
    sandbox_ns: String,
    boot_seed: Option<Arc<SanitizedSeed>>,
    meta: Arc<RecoveredMeta>,
    scratch_client: kube::Client,
    canary_verified: bool,
    quiet_tracker: BoundedQuiescenceTracker,
    apiserver_instance: Option<PodInstanceIdentity>,
    shadow_instance: Option<PodInstanceIdentity>,
    unresolved_replay_errors: BTreeMap<ObjectKey, String>,
}

/// Live Kubernetes implementation of [`SandboxBackend`].
///
/// Creates an isolated `cupeler-assay-<assay_id>` namespace enforcing the
/// `restricted` Pod Security Standard, installs default-deny `NetworkPolicy`
/// rules before creating any Pod, pre-seeds `kine` SQLite via chunked Secrets,
/// boots `kine` + `kube-apiserver` with ephemeral pure-Rust ECDSA P-256 mTLS
/// credentials, optionally verifies egress lockdown via paired canary Pods,
/// launches the cloned shadow operator Pod, replays external `.status` with
/// optimistic concurrency, and detects quiescence in bounded O(N) memory.
///
/// All state required to poll, enforce `maxSettleTimeoutSeconds`, or tear down
/// an active sandbox is persisted in `Namespace` annotations (committed by the
/// final `cupeler.org/provisioned=true` marker) and chunked
/// `Secret/cupeler-sandbox-meta` + `Secret/cupeler-scratch-kubeconfig`, so a
/// fresh controller instance recovers seamlessly after a restart.
///
/// **Runtime note:** `handle` should belong to a multi-threaded Tokio runtime
/// (or a dedicated runtime separate from any `current_thread` caller).
/// [`SandboxBackend`] calls bridge safely via `block_in_place` on
/// multi-threaded runtimes and a scoped thread on `current_thread` runtimes.
pub struct KubeSandboxBackend {
    host_client: kube::Client,
    handle: Handle,
    config: KubeSandboxConfig,
    scratch_client_factory: ScratchClientFactory,
    clock: ClockFn,
    local: Mutex<BTreeMap<String, LocalAssayState>>,
}

impl KubeSandboxBackend {
    /// Constructs a live [`KubeSandboxBackend`] using standard `kube::Client`
    /// connections and the system wall clock.
    #[must_use]
    pub fn new(host_client: kube::Client, handle: Handle, config: KubeSandboxConfig) -> Self {
        let factory: ScratchClientFactory = Arc::new(|_sandbox_ns, cfg| {
            kube::Client::try_from(cfg.clone()).map_err(|err| {
                SandboxError::Crypto(format!("invalid scratch client configuration: {err}"))
            })
        });
        let clock: ClockFn = Arc::new(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
        });
        Self::with_hooks(host_client, handle, config, factory, clock)
    }

    /// Constructs a [`KubeSandboxBackend`] with injectable scratch client
    /// factory and clock (used by unit tests with mock HTTP services).
    #[must_use]
    pub fn with_hooks(
        host_client: kube::Client,
        handle: Handle,
        config: KubeSandboxConfig,
        scratch_client_factory: ScratchClientFactory,
        clock: ClockFn,
    ) -> Self {
        Self {
            host_client,
            handle,
            config,
            scratch_client_factory,
            clock,
            local: Mutex::new(BTreeMap::new()),
        }
    }

    fn run_sync<F>(&self, fut: F) -> F::Output
    where
        F: std::future::Future + Send,
        F::Output: Send,
    {
        run_sync_on_handle(&self.handle, "KubeSandboxBackend", fut)
    }

    fn is_not_found(err: &kube::Error) -> bool {
        matches!(err, kube::Error::Api(status) if status.code == 404)
    }

    fn is_already_exists(err: &kube::Error) -> bool {
        matches!(
            err,
            kube::Error::Api(status)
                if status.code == 409
                    && (status.reason.is_empty() || status.reason == "AlreadyExists")
        )
    }

    fn is_conflict(err: &kube::Error) -> bool {
        matches!(
            err,
            kube::Error::Api(status)
                if status.code == 409
                    && (status.reason.is_empty() || status.reason == "Conflict")
        )
    }

    async fn create_secret_idempotent(
        secrets: &Api<Secret>,
        secret: &Secret,
    ) -> Result<(), SandboxError> {
        match secrets.create(&PostParams::default(), secret).await {
            Ok(_) => Ok(()),
            Err(ref err) if Self::is_already_exists(err) => Ok(()),
            Err(err) => Err(SandboxError::Api(format!(
                "create Secret {:?} failed: {err}",
                secret.metadata.name
            ))),
        }
    }

    async fn ensure_sandbox_async(
        &self,
        req: SandboxRequest,
    ) -> Result<ActiveSandboxInfo, SandboxError> {
        validate_seed_namespaces(&req.seed)?;
        let target_deployment = req.target_deployment.as_deref().ok_or_else(|| {
            SandboxError::InvalidManifest(
                "SandboxRequest.target_deployment is required for KubeSandboxBackend".into(),
            )
        })?;

        let ns_name = req.sandbox_namespace.clone();
        let namespaces: Api<Namespace> = Api::all(self.host_client.clone());

        if let Some(existing_ns) = namespaces
            .get_opt(&ns_name)
            .await
            .map_err(|err| SandboxError::Api(format!("get Namespace `{ns_name}` failed: {err}")))?
        {
            if existing_ns.metadata.deletion_timestamp.is_some() {
                return Err(SandboxError::Api(format!(
                    "sandbox Namespace `{ns_name}` is terminating; retry provisioning"
                )));
            }
            match parse_sandbox_namespace(&existing_ns) {
                ParsedSandboxNamespace::Active(info)
                    if info.assay_id == req.assay_id
                        && info.cupel_ns == req.cupel_ns
                        && info.cupel_name == req.cupel_name =>
                {
                    if let Ok(mut guard) = self.local.lock()
                        && let Some(state) = guard.get_mut(&req.assay_id)
                        && state.boot_seed.is_none()
                    {
                        state.boot_seed = Some(Arc::clone(&req.seed));
                    }
                    return Ok(info);
                }
                ParsedSandboxNamespace::Incomplete {
                    cupel_ns,
                    cupel_name,
                    ..
                }
                | ParsedSandboxNamespace::Malformed {
                    cupel_ns,
                    cupel_name,
                    ..
                } if cupel_ns == req.cupel_ns && cupel_name == req.cupel_name => {
                    match namespaces.delete(&ns_name, &DeleteParams::default()).await {
                        Ok(_) => {}
                        Err(ref err) if Self::is_not_found(err) => {}
                        Err(err) => {
                            return Err(SandboxError::Api(format!(
                                "delete incomplete sandbox Namespace `{ns_name}` failed: {err}"
                            )));
                        }
                    }
                    if let Ok(mut guard) = self.local.lock() {
                        guard.retain(|_, s| s.sandbox_ns != ns_name);
                    }
                    if namespaces
                        .get_opt(&ns_name)
                        .await
                        .map_err(|err| {
                            SandboxError::Api(format!("get Namespace `{ns_name}` failed: {err}"))
                        })?
                        .is_some()
                    {
                        return Err(SandboxError::Api(format!(
                            "cleaning up incomplete sandbox Namespace `{ns_name}`; retry provisioning"
                        )));
                    }
                }
                _ => {
                    return Err(SandboxError::Api(format!(
                        "sandbox Namespace `{ns_name}` already exists and cannot be reused"
                    )));
                }
            }
        }

        let now = (self.clock)();
        let ns_obj = build_sandbox_namespace_for_request(&req, now);
        namespaces
            .create(&PostParams::default(), &ns_obj)
            .await
            .map_err(|err| {
                SandboxError::Api(format!("create Namespace `{ns_name}` failed: {err}"))
            })?;

        match self
            .provision_namespace_contents(&namespaces, &req, target_deployment, now)
            .await
        {
            Ok((info, state)) => {
                if let Ok(mut guard) = self.local.lock() {
                    guard.insert(req.assay_id.clone(), state);
                }
                Ok(info)
            }
            Err(err) => {
                // Best-effort cleanup so failed provisioning does not leak namespaces.
                let _ = namespaces.delete(&ns_name, &DeleteParams::default()).await;
                Err(err)
            }
        }
    }

    async fn provision_namespace_contents(
        &self,
        namespaces: &Api<Namespace>,
        req: &SandboxRequest,
        target_deployment: &k8s_openapi::api::apps::v1::Deployment,
        started_at_secs: u64,
    ) -> Result<(ActiveSandboxInfo, LocalAssayState), SandboxError> {
        let ns_name = req.sandbox_namespace.as_str();

        // 1. Install strict default-deny NetworkPolicies BEFORE creating any Pod.
        let netpols: Api<NetworkPolicy> = Api::namespaced(self.host_client.clone(), ns_name);
        for np in build_sandbox_network_policies(ns_name, &self.config.controller_namespace) {
            netpols
                .create(&PostParams::default(), &np)
                .await
                .map_err(|err| {
                    SandboxError::Api(format!(
                        "create NetworkPolicy {:?} in `{ns_name}` failed: {err}",
                        np.metadata.name
                    ))
                })?;
        }

        // 2. Create ClusterIP Service and read back its assigned IP.
        let services: Api<Service> = Api::namespaced(self.host_client.clone(), ns_name);
        let svc_manifest = build_scratch_apiserver_service(ns_name);
        let created_svc = services
            .create(&PostParams::default(), &svc_manifest)
            .await
            .map_err(|err| {
                SandboxError::Api(format!(
                    "create Service `{SCRATCH_APISERVER_SERVICE_NAME}` in `{ns_name}` failed: {err}"
                ))
            })?;
        let cluster_ip = created_svc
            .spec
            .as_ref()
            .and_then(|s| s.cluster_ip.as_deref())
            .filter(|ip| !ip.trim().is_empty() && *ip != "None")
            .ok_or_else(|| {
                SandboxError::Api(format!(
                    "Service `{SCRATCH_APISERVER_SERVICE_NAME}` in `{ns_name}` did not receive a ClusterIP"
                ))
            })?
            .to_string();

        // 3. Validate and build shadow operator Pod before generating Secrets/seeding kine.
        let shadow_pod = build_shadow_pod(
            target_deployment,
            ns_name,
            SCRATCH_KUBECONFIG_SECRET_NAME,
            &cluster_ip,
            &req.pod_overrides,
        )?;

        // 4. Generate ephemeral pure-Rust ECDSA P-256 PKI and persist Secrets.
        let pki = ScratchPki::generate(ns_name, Some(&cluster_ip), started_at_secs)?;
        let server_url = format_apiserver_url(&cluster_ip);
        let scratch_cfg = pki.scratch_kube_config(&server_url)?;
        let scratch_client = (self.scratch_client_factory)(ns_name, &scratch_cfg)?;

        let secrets: Api<Secret> = Api::namespaced(self.host_client.clone(), ns_name);
        let tls_secret = pki.build_tls_secret(ns_name, SCRATCH_TLS_SECRET_NAME);
        Self::create_secret_idempotent(&secrets, &tls_secret).await?;
        let kc_secret =
            pki.build_kubeconfig_secret(ns_name, SCRATCH_KUBECONFIG_SECRET_NAME, &server_url);
        Self::create_secret_idempotent(&secrets, &kc_secret).await?;

        // 5. Pre-seed kine SQLite DB in a temp directory and upload as chunked Secrets.
        let tmp_dir = tempfile::tempdir().map_err(|err| {
            SandboxError::Io(format!("create temp dir for kine seed failed: {err}"))
        })?;
        let db_path = tmp_dir.path().join("state.db");
        seed_kine_sqlite(&db_path, &req.seed, &req.crds)?;
        let seed_bytes = std::fs::read(&db_path)
            .map_err(|err| SandboxError::Io(format!("read seeded kine DB failed: {err}")))?;
        let seed_secrets = build_seed_chunk_secrets(ns_name, &seed_bytes);
        let mut seed_secret_names = Vec::with_capacity(seed_secrets.len());
        for secret in &seed_secrets {
            if let Some(name) = secret.metadata.name.as_deref() {
                seed_secret_names.push(name.to_string());
            }
            Self::create_secret_idempotent(&secrets, secret).await?;
        }

        // 6. Persist durable sandbox metadata so controller restarts recover seamlessly.
        let observable_gvrs = compute_effective_gvrs(&req.observable_gvrs, &req.seed);
        let persisted = PersistedSandboxMeta {
            observable_gvrs: observable_gvrs.iter().cloned().collect(),
            replay_entries: req
                .seed
                .external_status_replay_map
                .iter()
                .map(|(k, v)| PersistedReplayEntry {
                    key: k.clone(),
                    status_fragment: v.clone(),
                })
                .collect(),
            slice_key_entries: req
                .seed
                .external_status_slice_keys
                .iter()
                .map(|(gvr, slices)| PersistedSliceKeyEntry {
                    gvr: gvr.clone(),
                    slices: slices
                        .iter()
                        .map(|(path, fields)| PersistedSliceKeyRule {
                            path: path.clone(),
                            fields: fields.iter().cloned().collect(),
                        })
                        .collect(),
                })
                .collect(),
            shadow_pod: shadow_pod.clone(),
            images: req.images.clone(),
            oracle_quiet_period_secs: req.oracle_quiet_period_secs,
            max_settle_timeout_secs: req.max_settle_timeout_secs,
            started_at_secs,
        };
        let meta_bytes = serde_json::to_vec(&persisted)
            .map_err(|err| SandboxError::Serialization(format!("serialize sandbox meta: {err}")))?;
        for secret in &build_sandbox_meta_secrets(ns_name, &meta_bytes) {
            Self::create_secret_idempotent(&secrets, secret).await?;
        }

        // 7. Boot scratch kine + kube-apiserver Pod.
        let pods: Api<Pod> = Api::namespaced(self.host_client.clone(), ns_name);
        let apiserver_pod = build_scratch_apiserver_pod(
            ns_name,
            &seed_secret_names,
            SCRATCH_TLS_SECRET_NAME,
            &req.images,
        );
        pods.create(&PostParams::default(), &apiserver_pod)
            .await
            .map_err(|err| {
                SandboxError::Api(format!(
                    "create Pod `{SCRATCH_APISERVER_POD_NAME}` in `{ns_name}` failed: {err}"
                ))
            })?;

        // 8. Commit provisioning marker strictly AFTER scratch-apiserver creation.
        let commit_patch = json!({
            "metadata": {
                "annotations": {
                    ANN_PROVISIONED: "true"
                }
            }
        });
        namespaces
            .patch(
                ns_name,
                &PatchParams::default(),
                &Patch::Merge(&commit_patch),
            )
            .await
            .map_err(|err| {
                SandboxError::Api(format!(
                    "patch `{ANN_PROVISIONED}` commit marker on Namespace `{ns_name}` failed: {err}"
                ))
            })?;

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
        let state = LocalAssayState {
            sandbox_ns: req.sandbox_namespace.clone(),
            boot_seed: Some(Arc::clone(&req.seed)),
            meta: Arc::new(persisted.into_recovered()),
            scratch_client,
            canary_verified: false,
            quiet_tracker: BoundedQuiescenceTracker::new(),
            apiserver_instance: None,
            shadow_instance: None,
            unresolved_replay_errors: BTreeMap::new(),
        };
        Ok((info, state))
    }

    async fn read_sandbox_meta_bytes(
        secrets: &Api<Secret>,
        assay_id: &str,
    ) -> Result<Vec<u8>, SandboxError> {
        let meta_secret = secrets
            .get_opt(SANDBOX_META_SECRET_NAME)
            .await
            .map_err(|err| {
                SandboxError::Api(format!(
                    "get Secret `{SANDBOX_META_SECRET_NAME}` failed: {err}"
                ))
            })?
            .ok_or_else(|| {
                SandboxError::NotFound(format!("sandbox `{assay_id}` missing metadata secret"))
            })?;
        let data = meta_secret.data.as_ref().ok_or_else(|| {
            SandboxError::Serialization("sandbox metadata secret missing data".into())
        })?;
        if let Some(inline) = data.get(SANDBOX_META_DATA_KEY) {
            return Ok(inline.0.clone());
        }
        let chunks_bytes = data.get(SANDBOX_META_CHUNKS_KEY).ok_or_else(|| {
            SandboxError::Serialization(format!(
                "sandbox metadata secret missing `{SANDBOX_META_DATA_KEY}` and `{SANDBOX_META_CHUNKS_KEY}`"
            ))
        })?;
        let count_str = std::str::from_utf8(&chunks_bytes.0).map_err(|err| {
            SandboxError::Serialization(format!("metadata chunk count not UTF-8: {err}"))
        })?;
        let count: usize = count_str.trim().parse().map_err(|err| {
            SandboxError::Serialization(format!(
                "invalid metadata chunk count `{count_str}`: {err}"
            ))
        })?;
        if count == 0 {
            return Err(SandboxError::Serialization(
                "metadata chunk count must be positive".into(),
            ));
        }
        let mut combined = Vec::new();
        for idx in 0..count {
            let chunk_name = format!("{SANDBOX_META_CHUNK_PREFIX}{idx:04}");
            let chunk_secret = secrets
                .get_opt(&chunk_name)
                .await
                .map_err(|err| {
                    SandboxError::Api(format!("get Secret `{chunk_name}` failed: {err}"))
                })?
                .ok_or_else(|| {
                    SandboxError::NotFound(format!(
                        "sandbox `{assay_id}` missing metadata chunk `{chunk_name}`"
                    ))
                })?;
            let part = chunk_secret
                .data
                .as_ref()
                .and_then(|d| d.get("part"))
                .ok_or_else(|| {
                    SandboxError::Serialization(format!(
                        "metadata chunk `{chunk_name}` missing `part` key"
                    ))
                })?;
            combined.extend_from_slice(&part.0);
        }
        Ok(combined)
    }

    async fn recover_state(
        &self,
        assay_id: &str,
        sandbox_ns: &str,
    ) -> Result<LocalAssayState, SandboxError> {
        let secrets: Api<Secret> = Api::namespaced(self.host_client.clone(), sandbox_ns);
        let meta_bytes = Self::read_sandbox_meta_bytes(&secrets, assay_id).await?;
        let persisted: PersistedSandboxMeta = serde_json::from_slice(&meta_bytes)
            .map_err(|err| SandboxError::Serialization(format!("decode sandbox meta: {err}")))?;

        let kc_secret = secrets
            .get_opt(SCRATCH_KUBECONFIG_SECRET_NAME)
            .await
            .map_err(|err| {
                SandboxError::Api(format!(
                    "get Secret `{SCRATCH_KUBECONFIG_SECRET_NAME}` failed: {err}"
                ))
            })?
            .ok_or_else(|| {
                SandboxError::NotFound(format!("sandbox `{assay_id}` missing kubeconfig secret"))
            })?;
        let kc_bytes = kc_secret
            .data
            .as_ref()
            .and_then(|d| d.get("kubeconfig"))
            .map(|b| b.0.as_slice())
            .ok_or_else(|| {
                SandboxError::Crypto("kubeconfig secret missing `kubeconfig` key".into())
            })?;
        let kc_yaml = std::str::from_utf8(kc_bytes)
            .map_err(|err| SandboxError::Crypto(format!("kubeconfig secret not UTF-8: {err}")))?;
        let scratch_cfg = kube_config_from_kubeconfig_yaml(kc_yaml)?;
        let scratch_client = (self.scratch_client_factory)(sandbox_ns, &scratch_cfg)?;

        Ok(LocalAssayState {
            sandbox_ns: sandbox_ns.to_string(),
            boot_seed: None,
            meta: Arc::new(persisted.into_recovered()),
            scratch_client,
            canary_verified: false,
            quiet_tracker: BoundedQuiescenceTracker::new(),
            apiserver_instance: None,
            shadow_instance: None,
            unresolved_replay_errors: BTreeMap::new(),
        })
    }

    async fn ensure_pod_created(pods: &Api<Pod>, pod: &Pod) -> Result<(Pod, bool), SandboxError> {
        let name = pod.metadata.name.as_deref().unwrap_or("");
        if let Some(existing) = pods
            .get_opt(name)
            .await
            .map_err(|err| SandboxError::Api(format!("get Pod `{name}` failed: {err}")))?
        {
            return Ok((existing, false));
        }
        match pods.create(&PostParams::default(), pod).await {
            Ok(created) => Ok((created, true)),
            Err(ref err) if Self::is_already_exists(err) => {
                pods.get(name).await.map(|p| (p, false)).map_err(|e| {
                    SandboxError::Api(format!("get Pod `{name}` after 409 failed: {e}"))
                })
            }
            Err(err) => Err(SandboxError::Api(format!(
                "create Pod `{name}` failed: {err}"
            ))),
        }
    }

    async fn scratch_readyz(client: &kube::Client) -> bool {
        let Ok(req) = http::Request::builder()
            .method("GET")
            .uri("/readyz")
            .body(Vec::new())
        else {
            return false;
        };
        client.request_text(req).await.is_ok()
    }

    async fn list_scratch_snapshot(
        scratch_client: &kube::Client,
        observable_gvrs: &BTreeSet<GvrSelector>,
    ) -> Result<ScratchSnapshotResult, SandboxError> {
        let mut snap = ClusterSnapshot::default();
        let mut missing_gvrs = Vec::new();
        for gvr in observable_gvrs {
            if is_noise_gvr(gvr) {
                continue;
            }
            let ar = api_resource_for_gvr(gvr);
            let api: Api<DynamicObject> = Api::all_with(scratch_client.clone(), &ar);
            let list = match api.list(&ListParams::default()).await {
                Ok(list) => list,
                Err(ref err) if Self::is_not_found(err) => {
                    missing_gvrs.push(gvr.clone());
                    continue;
                }
                Err(err) => {
                    return Err(SandboxError::Api(format!(
                        "list scratch GVR {}/{}/{} failed: {err}",
                        gvr.group, gvr.version, gvr.resource
                    )));
                }
            };
            let list_item_kind = list
                .types
                .kind
                .strip_suffix("List")
                .filter(|k| !k.is_empty())
                .or_else(|| {
                    (gvr.group.is_empty()
                        && gvr.version == "v1"
                        && gvr.resource == "serviceaccounts")
                        .then_some("ServiceAccount")
                });
            for item in list.items {
                let Some(name) = item.metadata.name.clone() else {
                    continue;
                };
                let key = match item.metadata.namespace.clone().filter(|n| !n.is_empty()) {
                    Some(ns) => ObjectKey::namespaced(gvr.clone(), ns, name),
                    None => ObjectKey::cluster(gvr.clone(), name),
                };
                let mut raw = serde_json::to_value(&item).map_err(|err| {
                    SandboxError::Serialization(format!("serialize DynamicObject `{key}`: {err}"))
                })?;
                if let Some(map) = raw.as_object_mut() {
                    if !map.get("apiVersion").is_some_and(Value::is_string) {
                        map.insert("apiVersion".into(), Value::String(ar.api_version.clone()));
                    }
                    if !map.get("kind").is_some_and(Value::is_string)
                        && let Some(kind) = list_item_kind
                    {
                        map.insert("kind".into(), Value::String(kind.to_string()));
                    }
                }
                if is_untouched_scratch_synthesized_sa(&raw) {
                    continue;
                }
                snap.insert(StoredObject::new(key, raw));
            }
        }
        if !missing_gvrs.is_empty() {
            Ok(ScratchSnapshotResult::ApisUnavailable(missing_gvrs))
        } else {
            Ok(ScratchSnapshotResult::Ready(snap))
        }
    }

    /// Patches external `.status` onto scratch using a `resourceVersion`
    /// precondition. Returns `Ok(true)` on `409 Conflict` so the caller resets
    /// its quiet window and retries cleanly without clobbering concurrent
    /// shadow operator writes.
    async fn patch_scratch_status(
        scratch_client: &kube::Client,
        obj: &StoredObject,
        status_fragment: &Value,
        slice_keys: &BTreeMap<Vec<String>, BTreeSet<String>>,
    ) -> Result<bool, SandboxError> {
        let mut merged = obj.raw.clone();
        apply_status_replay_with_slice_keys(&mut merged, status_fragment, slice_keys);
        let status_val = merged.get("status").cloned().unwrap_or(Value::Null);
        let patch_body = match obj.resource_version().filter(|rv| !rv.is_empty()) {
            Some(rv) => json!({
                "metadata": { "resourceVersion": rv },
                "status": status_val,
            }),
            None => json!({ "status": status_val }),
        };
        let ar = api_resource_for_gvr(&obj.key.gvr);
        let api: Api<DynamicObject> = match obj.key.namespace.as_deref().filter(|n| !n.is_empty()) {
            Some(ns) => Api::namespaced_with(scratch_client.clone(), ns, &ar),
            None => Api::all_with(scratch_client.clone(), &ar),
        };
        match api
            .patch_status(
                &obj.key.name,
                &PatchParams::default(),
                &Patch::Merge(&patch_body),
            )
            .await
        {
            Ok(_) => Ok(false),
            Err(ref err) if Self::is_conflict(err) => Ok(true),
            Err(err) => Err(SandboxError::Api(format!(
                "patch scratch status for `{}` failed: {err}",
                obj.key
            ))),
        }
    }

    fn reset_quiet_baseline(&self, assay_id: &str) {
        if let Ok(mut guard) = self.local.lock()
            && let Some(state) = guard.get_mut(assay_id)
        {
            state.quiet_tracker.reset();
            state.shadow_instance = None;
        }
    }

    fn first_unresolved_replay_error(&self, assay_id: &str) -> Option<(ObjectKey, String)> {
        self.local.lock().ok().and_then(|guard| {
            guard.get(assay_id).and_then(|state| {
                state
                    .unresolved_replay_errors
                    .iter()
                    .next()
                    .map(|(k, msg)| (k.clone(), msg.clone()))
            })
        })
    }

    fn prune_local_against_namespaces(&self, namespaces: &[Namespace]) {
        let live_ns: BTreeSet<&str> = namespaces
            .iter()
            .filter(|ns| ns.metadata.deletion_timestamp.is_none())
            .filter_map(|ns| ns.metadata.name.as_deref())
            .collect();
        if let Ok(mut guard) = self.local.lock() {
            guard.retain(|_, s| live_ns.contains(s.sandbox_ns.as_str()));
        }
    }

    async fn poll_sandbox_async(&self, assay_id: &str) -> Result<ShadowPollStatus, SandboxError> {
        let sandbox_ns = {
            let guard = self.local.lock().ok();
            guard
                .and_then(|g| g.get(assay_id).map(|s| s.sandbox_ns.clone()))
                .unwrap_or_else(|| sandbox_namespace_name(assay_id))
        };

        let namespaces: Api<Namespace> = Api::all(self.host_client.clone());
        let Some(ns_obj) = namespaces.get_opt(&sandbox_ns).await.map_err(|err| {
            SandboxError::Api(format!("get Namespace `{sandbox_ns}` failed: {err}"))
        })?
        else {
            if let Ok(mut guard) = self.local.lock() {
                guard.remove(assay_id);
            }
            return Err(SandboxError::NotFound(assay_id.to_string()));
        };
        match parse_sandbox_namespace(&ns_obj) {
            ParsedSandboxNamespace::Active(info) if info.assay_id == assay_id => {}
            ParsedSandboxNamespace::Ignored | ParsedSandboxNamespace::Active(_) => {
                if let Ok(mut guard) = self.local.lock() {
                    guard.remove(assay_id);
                }
                return Err(SandboxError::NotFound(assay_id.to_string()));
            }
            ParsedSandboxNamespace::Incomplete {
                sandbox_namespace,
                run_seq,
                ..
            } => {
                return Err(SandboxError::MalformedNamespace {
                    namespace: sandbox_namespace,
                    reason: format!("missing `{ANN_PROVISIONED}=true` commit marker"),
                    max_run_seq: run_seq,
                });
            }
            ParsedSandboxNamespace::Malformed {
                sandbox_namespace,
                run_seq,
                reason,
                ..
            } => {
                return Err(SandboxError::MalformedNamespace {
                    namespace: sandbox_namespace,
                    reason,
                    max_run_seq: run_seq,
                });
            }
        }

        let has_local = self.local.lock().is_ok_and(|g| g.contains_key(assay_id));
        if !has_local {
            match self.recover_state(assay_id, &sandbox_ns).await {
                Ok(recovered) => {
                    if let Ok(mut guard) = self.local.lock() {
                        guard.insert(assay_id.to_string(), recovered);
                    }
                }
                Err(
                    err @ (SandboxError::NotFound(_)
                    | SandboxError::Serialization(_)
                    | SandboxError::Crypto(_)),
                ) => {
                    return Ok(ShadowPollStatus::Failed {
                        reason: format!("committed sandbox recovery data unrecoverable: {err}"),
                    });
                }
                Err(err) => return Err(err),
            }
        }

        // Clone only Arc<RecoveredMeta> and lightweight client handle under the lock.
        let (meta, scratch_client, canary_verified) = {
            let guard = self
                .local
                .lock()
                .map_err(|_| SandboxError::Io("sandbox state lock poisoned".into()))?;
            let state = guard
                .get(assay_id)
                .ok_or_else(|| SandboxError::NotFound(assay_id.to_string()))?;
            (
                Arc::clone(&state.meta),
                state.scratch_client.clone(),
                state.canary_verified,
            )
        };

        let mut latest_at = (self.clock)();
        let mut sample_now = || {
            let now = (self.clock)();
            latest_at = latest_at.max(now);
            latest_at
        };
        let elapsed_at = |ts: u64| ts.saturating_sub(meta.started_at_secs);
        let is_timed_out = |ts: u64| elapsed_at(ts) >= meta.max_settle_timeout_secs;
        let pods: Api<Pod> = Api::namespaced(self.host_client.clone(), &sandbox_ns);

        // 1. Wait for scratch kine + kube-apiserver Pod readiness and /readyz.
        let apiserver_pod = pods
            .get_opt(SCRATCH_APISERVER_POD_NAME)
            .await
            .map_err(|err| {
                SandboxError::Api(format!(
                    "get Pod `{SCRATCH_APISERVER_POD_NAME}` failed: {err}"
                ))
            })?;
        let Some(apiserver_pod) = apiserver_pod else {
            self.reset_quiet_baseline(assay_id);
            return Ok(ShadowPollStatus::Failed {
                reason: "scratch-apiserver Pod missing".into(),
            });
        };
        if let Some(reason) = fatal_pod_failure(&apiserver_pod) {
            self.reset_quiet_baseline(assay_id);
            return Ok(ShadowPollStatus::Failed {
                reason: format!("scratch-apiserver failed: {reason}"),
            });
        }
        let current_apiserver_instance = PodInstanceIdentity::from_pod(&apiserver_pod);
        let ready = is_pod_ready(&apiserver_pod) && Self::scratch_readyz(&scratch_client).await;
        let after_readyz_at = sample_now();
        if !ready {
            self.reset_quiet_baseline(assay_id);
            let elapsed_secs = elapsed_at(after_readyz_at);
            if is_timed_out(after_readyz_at) {
                return Ok(ShadowPollStatus::Failed {
                    reason: format!("scratch-apiserver was not ready within {elapsed_secs}s"),
                });
            }
            return Ok(ShadowPollStatus::Settling { elapsed_secs });
        }
        if let Ok(mut guard) = self.local.lock()
            && let Some(state) = guard.get_mut(assay_id)
        {
            if state
                .apiserver_instance
                .as_ref()
                .is_some_and(|prev| prev != &current_apiserver_instance)
            {
                state.quiet_tracker.reset();
                state.shadow_instance = None;
            }
            state.apiserver_instance = Some(current_apiserver_instance);
        }

        // 2. Optionally verify paired egress canary Pods (fail closed if blocked exits 0).
        if let Some(canary) = &self.config.egress_canary
            && !canary_verified
        {
            let (control_manifest, blocked_manifest) = build_network_policy_canary_pods(
                &sandbox_ns,
                &canary.probe_host,
                canary.probe_port,
                &meta.images,
            )?;
            let canary_timed_out = is_timed_out(sample_now());
            let (control_pod, blocked_pod) = if canary_timed_out {
                let ctrl_name = control_manifest.metadata.name.as_deref().unwrap_or("");
                let blk_name = blocked_manifest.metadata.name.as_deref().unwrap_or("");
                let ctrl = pods.get_opt(ctrl_name).await.map_err(|err| {
                    SandboxError::Api(format!("get Pod `{ctrl_name}` failed: {err}"))
                })?;
                let blk = pods.get_opt(blk_name).await.map_err(|err| {
                    SandboxError::Api(format!("get Pod `{blk_name}` failed: {err}"))
                })?;
                match (ctrl, blk) {
                    (Some(c), Some(b)) => (c, b),
                    _ => {
                        let elapsed_secs = elapsed_at(sample_now());
                        return Ok(ShadowPollStatus::Failed {
                            reason: format!(
                                "egress canary verification did not complete within {elapsed_secs}s"
                            ),
                        });
                    }
                }
            } else {
                (
                    Self::ensure_pod_created(&pods, &control_manifest).await?.0,
                    Self::ensure_pod_created(&pods, &blocked_manifest).await?.0,
                )
            };
            let after_canary_at = sample_now();
            let canary_elapsed = elapsed_at(after_canary_at);
            let canary_deadline_hit = is_timed_out(after_canary_at);
            let Some(ctrl_code) = terminated_exit_code(&control_pod) else {
                if let Some(reason) = fatal_waiting_failure(&control_pod) {
                    return Ok(ShadowPollStatus::Failed {
                        reason: format!("egress canary control failed: {reason}"),
                    });
                }
                if canary_deadline_hit {
                    return Ok(ShadowPollStatus::Failed {
                        reason: format!(
                            "egress canary positive control did not finish within {canary_elapsed}s"
                        ),
                    });
                }
                return Ok(ShadowPollStatus::Settling {
                    elapsed_secs: canary_elapsed,
                });
            };
            let Some(blk_code) = terminated_exit_code(&blocked_pod) else {
                if let Some(reason) = fatal_waiting_failure(&blocked_pod) {
                    return Ok(ShadowPollStatus::Failed {
                        reason: format!("egress canary blocked pod failed: {reason}"),
                    });
                }
                if canary_deadline_hit {
                    return Ok(ShadowPollStatus::Failed {
                        reason: format!(
                            "egress canary blocked pod did not finish within {canary_elapsed}s"
                        ),
                    });
                }
                return Ok(ShadowPollStatus::Settling {
                    elapsed_secs: canary_elapsed,
                });
            };
            if ctrl_code != 0 {
                return Ok(ShadowPollStatus::Failed {
                    reason: format!(
                        "egress canary positive control exited {ctrl_code}; cannot confirm CNI reachability"
                    ),
                });
            }
            if blk_code == 0 {
                return Ok(ShadowPollStatus::Failed {
                    reason: "egress canary lockdown pod reached probe host (exit 0); refusing to launch shadow operator".into(),
                });
            }
            if let Ok(mut guard) = self.local.lock()
                && let Some(state) = guard.get_mut(assay_id)
            {
                state.canary_verified = true;
            }
        }

        // 3. Ensure shadow operator Pod exists and has actually started before sampling frames.
        let (live_shadow, shadow_created) = if is_timed_out(sample_now()) {
            let shadow_name = meta.shadow_pod.metadata.name.as_deref().unwrap_or("");
            let Some(existing) = pods.get_opt(shadow_name).await.map_err(|err| {
                SandboxError::Api(format!("get Pod `{shadow_name}` failed: {err}"))
            })?
            else {
                self.reset_quiet_baseline(assay_id);
                let elapsed_secs = elapsed_at(sample_now());
                return Ok(ShadowPollStatus::Failed {
                    reason: format!("shadow-operator Pod was not created within {elapsed_secs}s"),
                });
            };
            (existing, false)
        } else {
            Self::ensure_pod_created(&pods, &meta.shadow_pod).await?
        };
        if shadow_created {
            self.reset_quiet_baseline(assay_id);
        }
        if let Some(reason) = fatal_pod_failure(&live_shadow) {
            self.reset_quiet_baseline(assay_id);
            return Ok(ShadowPollStatus::Failed {
                reason: format!("shadow-operator failed: {reason}"),
            });
        }
        if !has_shadow_pod_started(&live_shadow) {
            self.reset_quiet_baseline(assay_id);
            let after_shadow_at = sample_now();
            let elapsed_secs = elapsed_at(after_shadow_at);
            if is_timed_out(after_shadow_at) {
                return Ok(ShadowPollStatus::Failed {
                    reason: format!("shadow-operator Pod did not start within {elapsed_secs}s"),
                });
            }
            return Ok(ShadowPollStatus::Settling { elapsed_secs });
        }
        let current_shadow_instance = PodInstanceIdentity::from_pod(&live_shadow);

        // 4. List scratch snapshot across observable GVRs; 404 is treated as unavailable, not empty.
        let scan_started_at = sample_now();
        let scratch_snap = match Self::list_scratch_snapshot(&scratch_client, &meta.observable_gvrs)
            .await
        {
            Ok(ScratchSnapshotResult::Ready(snap)) => snap,
            Ok(ScratchSnapshotResult::ApisUnavailable(missing)) => {
                self.reset_quiet_baseline(assay_id);
                let after_scan_at = sample_now();
                let elapsed_secs = elapsed_at(after_scan_at);
                if is_timed_out(after_scan_at) {
                    return Ok(ShadowPollStatus::Failed {
                        reason: format_unavailable_gvrs_reason(&missing, elapsed_secs),
                    });
                }
                return Ok(ShadowPollStatus::Settling { elapsed_secs });
            }
            Err(err) => {
                self.reset_quiet_baseline(assay_id);
                let after_scan_at = sample_now();
                let elapsed_secs = elapsed_at(after_scan_at);
                if is_timed_out(after_scan_at) {
                    return Ok(ShadowPollStatus::Failed {
                        reason: format!("scratch snapshot unreadable after {elapsed_secs}s: {err}"),
                    });
                }
                return Err(err);
            }
        };
        let scan_finished_at = sample_now();
        let scan_elapsed = elapsed_at(scan_finished_at);

        let replay_patches =
            compute_status_replays(&scratch_snap, &meta.external_status_replay_map);
        let pending_replay_keys: BTreeSet<ObjectKey> =
            replay_patches.iter().map(|p| p.key.clone()).collect();
        let outstanding_replay_error = {
            let mut guard = self
                .local
                .lock()
                .map_err(|_| SandboxError::Io("sandbox state lock poisoned".into()))?;
            let state = guard
                .get_mut(assay_id)
                .ok_or_else(|| SandboxError::NotFound(assay_id.to_string()))?;
            state
                .unresolved_replay_errors
                .retain(|k, _| pending_replay_keys.contains(k));
            state
                .unresolved_replay_errors
                .iter()
                .next()
                .map(|(k, msg)| (k.clone(), msg.clone()))
        };

        // Reserve TimedOut strictly for started shadow operators that failed to
        // settle against a healthy scratch control plane serving all required GVRs
        // and without an unresolved external status replay failure.
        if is_timed_out(scan_finished_at) {
            if let Some((key, err_msg)) = outstanding_replay_error {
                return Ok(ShadowPollStatus::Failed {
                    reason: format!(
                        "scratch external status replay for `{key}` remained unresolved after {scan_elapsed}s: {err_msg}"
                    ),
                });
            }
            return Ok(ShadowPollStatus::TimedOut {
                elapsed_secs: scan_elapsed,
            });
        }

        // 5. Replay any missing environment-owned external `.status` fragments with RV precondition.
        let empty_keys = BTreeMap::new();
        let mut applied_replay = false;
        for patch in &replay_patches {
            let before_patch_at = sample_now();
            if is_timed_out(before_patch_at) {
                if applied_replay {
                    self.reset_quiet_baseline(assay_id);
                }
                let elapsed_secs = elapsed_at(before_patch_at);
                if let Some((key, err_msg)) = self.first_unresolved_replay_error(assay_id) {
                    return Ok(ShadowPollStatus::Failed {
                        reason: format!(
                            "scratch external status replay for `{key}` remained unresolved after {elapsed_secs}s: {err_msg}"
                        ),
                    });
                }
                return Ok(ShadowPollStatus::TimedOut { elapsed_secs });
            }
            if let Some(obj) = scratch_snap.get(&patch.key) {
                let slice_keys = meta
                    .external_status_slice_keys
                    .get(&patch.key.gvr)
                    .unwrap_or(&empty_keys);
                match Self::patch_scratch_status(
                    &scratch_client,
                    obj,
                    &patch.status_fragment,
                    slice_keys,
                )
                .await
                {
                    Ok(conflicted) => {
                        applied_replay = true;
                        if !conflicted
                            && let Ok(mut guard) = self.local.lock()
                            && let Some(state) = guard.get_mut(assay_id)
                        {
                            state.unresolved_replay_errors.remove(&patch.key);
                        }
                    }
                    Err(err) => {
                        {
                            let mut guard = self.local.lock().map_err(|_| {
                                SandboxError::Io("sandbox state lock poisoned".into())
                            })?;
                            if let Some(state) = guard.get_mut(assay_id) {
                                state.quiet_tracker.reset();
                                state.shadow_instance = None;
                                state
                                    .unresolved_replay_errors
                                    .insert(patch.key.clone(), err.to_string());
                            }
                        }
                        let after_patch_at = sample_now();
                        let elapsed_secs = elapsed_at(after_patch_at);
                        if is_timed_out(after_patch_at) {
                            return Ok(ShadowPollStatus::Failed {
                                reason: format!(
                                    "scratch external status replay failed after {elapsed_secs}s: {err}"
                                ),
                            });
                        }
                        return Err(err);
                    }
                }
            }
        }

        if applied_replay {
            let remaining_replay_error = {
                let mut guard = self
                    .local
                    .lock()
                    .map_err(|_| SandboxError::Io("sandbox state lock poisoned".into()))?;
                let state = guard
                    .get_mut(assay_id)
                    .ok_or_else(|| SandboxError::NotFound(assay_id.to_string()))?;
                state.quiet_tracker.reset();
                state.shadow_instance = Some(current_shadow_instance);
                state
                    .unresolved_replay_errors
                    .iter()
                    .next()
                    .map(|(k, msg)| (k.clone(), msg.clone()))
            };
            let after_replay_at = sample_now();
            let elapsed_secs = elapsed_at(after_replay_at);
            if is_timed_out(after_replay_at) {
                if let Some((key, err_msg)) = remaining_replay_error {
                    return Ok(ShadowPollStatus::Failed {
                        reason: format!(
                            "scratch external status replay for `{key}` remained unresolved after {elapsed_secs}s: {err_msg}"
                        ),
                    });
                }
                return Ok(ShadowPollStatus::TimedOut { elapsed_secs });
            }
            return Ok(ShadowPollStatus::Settling { elapsed_secs });
        }

        let frame = observation_frame_from_snapshot(scan_finished_at, &scratch_snap);
        let verdict = {
            let mut guard = self
                .local
                .lock()
                .map_err(|_| SandboxError::Io("sandbox state lock poisoned".into()))?;
            let state = guard
                .get_mut(assay_id)
                .ok_or_else(|| SandboxError::NotFound(assay_id.to_string()))?;
            // Reset quiet window whenever shadow Pod UID/creationTimestamp or
            // container ID/restart count changes (even if replaced while Running
            // between consecutive polls).
            if state
                .shadow_instance
                .as_ref()
                .is_some_and(|prev| prev != &current_shadow_instance)
            {
                state.quiet_tracker.reset();
            }
            state.shadow_instance = Some(current_shadow_instance);
            state.quiet_tracker.observe_interval(
                frame,
                scan_started_at,
                scan_finished_at,
                meta.oracle_quiet_period_secs,
            )
        };

        if matches!(verdict, QuiescenceVerdict::Quiescent { .. }) {
            Ok(ShadowPollStatus::Quiescent(scratch_snap))
        } else {
            Ok(ShadowPollStatus::Settling {
                elapsed_secs: scan_elapsed,
            })
        }
    }

    async fn teardown_sandbox_async(&self, assay_id: &str) -> Result<(), SandboxError> {
        let sandbox_ns = {
            let guard = self.local.lock().ok();
            guard
                .and_then(|g| g.get(assay_id).map(|s| s.sandbox_ns.clone()))
                .unwrap_or_else(|| sandbox_namespace_name(assay_id))
        };
        let namespaces: Api<Namespace> = Api::all(self.host_client.clone());
        match namespaces
            .delete(&sandbox_ns, &DeleteParams::default())
            .await
        {
            Ok(_) => {}
            Err(ref err) if Self::is_not_found(err) => {}
            Err(err) => {
                return Err(SandboxError::Api(format!(
                    "delete Namespace `{sandbox_ns}` failed: {err}"
                )));
            }
        }
        if let Ok(mut guard) = self.local.lock() {
            guard.remove(assay_id);
        }
        Ok(())
    }

    async fn active_sandboxes_async(
        &self,
        cupel_ns: &str,
        cupel_name: &str,
    ) -> Result<Vec<ActiveSandboxInfo>, SandboxError> {
        let namespaces: Api<Namespace> = Api::all(self.host_client.clone());
        let lp = ListParams::default().labels(SANDBOX_NAMESPACE_LABEL_SELECTOR);
        let list = namespaces
            .list(&lp)
            .await
            .map_err(|err| SandboxError::Api(format!("list sandbox Namespaces failed: {err}")))?;
        self.prune_local_against_namespaces(&list.items);
        let mut out = Vec::new();
        let mut first_malformed: Option<(String, String)> = None;
        let mut max_unusable_run_seq: Option<u64> = None;
        for ns in &list.items {
            match parse_sandbox_namespace(ns) {
                ParsedSandboxNamespace::Active(info)
                    if info.cupel_ns == cupel_ns && info.cupel_name == cupel_name =>
                {
                    out.push(info);
                }
                ParsedSandboxNamespace::Incomplete {
                    sandbox_namespace,
                    cupel_ns: ns_cupel_ns,
                    cupel_name: ns_cupel_name,
                    run_seq,
                } if ns_cupel_ns == cupel_ns && ns_cupel_name == cupel_name => {
                    if let Some(seq) = run_seq {
                        max_unusable_run_seq =
                            Some(max_unusable_run_seq.map_or(seq, |prev| prev.max(seq)));
                    }
                    if first_malformed.is_none() {
                        first_malformed = Some((
                            sandbox_namespace,
                            format!("missing `{ANN_PROVISIONED}=true` commit marker"),
                        ));
                    }
                }
                ParsedSandboxNamespace::Malformed {
                    sandbox_namespace,
                    cupel_ns: ns_cupel_ns,
                    cupel_name: ns_cupel_name,
                    run_seq,
                    reason,
                } if ns_cupel_ns == cupel_ns && ns_cupel_name == cupel_name => {
                    if let Some(seq) = run_seq {
                        max_unusable_run_seq =
                            Some(max_unusable_run_seq.map_or(seq, |prev| prev.max(seq)));
                    }
                    if first_malformed.is_none() {
                        first_malformed = Some((sandbox_namespace, reason));
                    }
                }
                _ => {}
            }
        }
        if let Some((namespace, reason)) = first_malformed {
            return Err(SandboxError::MalformedNamespace {
                namespace,
                reason,
                max_run_seq: max_unusable_run_seq,
            });
        }
        Ok(out)
    }

    async fn cleanup_unusable_sandboxes_async(
        &self,
        cupel_ns: &str,
        cupel_name: &str,
    ) -> Result<UnusableCleanupReport, SandboxError> {
        let namespaces: Api<Namespace> = Api::all(self.host_client.clone());
        let lp = ListParams::default().labels(SANDBOX_NAMESPACE_LABEL_SELECTOR);
        let list = namespaces
            .list(&lp)
            .await
            .map_err(|err| SandboxError::Api(format!("list sandbox Namespaces failed: {err}")))?;
        self.prune_local_against_namespaces(&list.items);

        let mut report = UnusableCleanupReport::default();
        for ns in &list.items {
            let (sandbox_namespace, run_seq) = match parse_sandbox_namespace(ns) {
                ParsedSandboxNamespace::Incomplete {
                    sandbox_namespace,
                    cupel_ns: ns_cupel_ns,
                    cupel_name: ns_cupel_name,
                    run_seq,
                }
                | ParsedSandboxNamespace::Malformed {
                    sandbox_namespace,
                    cupel_ns: ns_cupel_ns,
                    cupel_name: ns_cupel_name,
                    run_seq,
                    ..
                } if ns_cupel_ns == cupel_ns && ns_cupel_name == cupel_name => {
                    (sandbox_namespace, run_seq)
                }
                _ => continue,
            };

            match namespaces
                .delete(&sandbox_namespace, &DeleteParams::default())
                .await
            {
                Ok(_) => {}
                Err(ref err) if Self::is_not_found(err) => {}
                Err(err) => {
                    return Err(SandboxError::Api(format!(
                        "delete unusable sandbox Namespace `{sandbox_namespace}` failed: {err}"
                    )));
                }
            }
            if let Ok(mut guard) = self.local.lock() {
                guard.retain(|_, s| s.sandbox_ns != sandbox_namespace);
            }
            report.deleted += 1;
            if let Some(seq) = run_seq {
                report.max_run_seq = Some(report.max_run_seq.map_or(seq, |prev| prev.max(seq)));
            }
        }
        Ok(report)
    }
}

impl SandboxBackend for KubeSandboxBackend {
    fn ensure_sandbox(&mut self, req: SandboxRequest) -> Result<ActiveSandboxInfo, SandboxError> {
        self.run_sync(self.ensure_sandbox_async(req))
    }

    fn poll_sandbox(&self, assay_id: &str) -> Result<ShadowPollStatus, SandboxError> {
        self.run_sync(self.poll_sandbox_async(assay_id))
    }

    fn teardown_sandbox(&mut self, assay_id: &str) -> Result<(), SandboxError> {
        self.run_sync(self.teardown_sandbox_async(assay_id))
    }

    fn active_sandboxes(
        &self,
        cupel_ns: &str,
        cupel_name: &str,
    ) -> Result<Vec<ActiveSandboxInfo>, SandboxError> {
        self.run_sync(self.active_sandboxes_async(cupel_ns, cupel_name))
    }

    fn cleanup_unusable_sandboxes(
        &mut self,
        cupel_ns: &str,
        cupel_name: &str,
    ) -> Result<UnusableCleanupReport, SandboxError> {
        self.run_sync(self.cleanup_unusable_sandboxes_async(cupel_ns, cupel_name))
    }

    fn boot_seed(&self, assay_id: &str) -> Option<Arc<SanitizedSeed>> {
        self.local
            .lock()
            .ok()
            .and_then(|g| g.get(assay_id).and_then(|s| s.boot_seed.clone()))
    }
}

fn format_unavailable_gvrs_reason(gvrs: &[GvrSelector], elapsed_secs: u64) -> String {
    let names: Vec<String> = gvrs
        .iter()
        .map(|g| {
            if g.group.is_empty() {
                format!("{}/{}", g.version, g.resource)
            } else {
                format!("{}/{}/{}", g.group, g.version, g.resource)
            }
        })
        .collect();
    format!(
        "required scratch API resource(s) unavailable (HTTP 404) after {elapsed_secs}s: {}",
        names.join(", ")
    )
}

/// Synchronously executes `fut` on `handle` safely from both Tokio and
/// non-Tokio callers.
///
/// Uses `tokio::task::block_in_place` when called inside a multi-threaded
/// Tokio runtime, a scoped thread when called from a separate `current_thread`
/// runtime (panicking with `caller` if called on the same `current_thread`
/// runtime), and direct `handle.block_on` outside any Tokio runtime.
pub fn run_sync_on_handle<F>(handle: &Handle, caller: &str, fut: F) -> F::Output
where
    F: std::future::Future + Send,
    F::Output: Send,
{
    match Handle::try_current() {
        Ok(current) if current.runtime_flavor() == RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(|| handle.block_on(fut))
        }
        Ok(current) => {
            assert_ne!(
                current.id(),
                handle.id(),
                "{caller} cannot synchronously bridge onto the same CurrentThread Tokio runtime; pass a MultiThread or separate runtime Handle"
            );
            std::thread::scope(|s| match s.spawn(|| handle.block_on(fut)).join() {
                Ok(out) => out,
                Err(payload) => std::panic::resume_unwind(payload),
            })
        }
        Err(_) => handle.block_on(fut),
    }
}

/// Computes the union of non-noise GVRs referenced by `requested` and `seed`
/// (live objects, stripped children, and external status replay targets).
#[must_use]
pub fn compute_effective_gvrs(
    requested: &BTreeSet<GvrSelector>,
    seed: &SanitizedSeed,
) -> BTreeSet<GvrSelector> {
    let mut gvrs = requested.clone();
    for key in seed.objects.keys() {
        gvrs.insert(key.gvr.clone());
    }
    for key in &seed.stripped_children {
        gvrs.insert(key.gvr.clone());
    }
    for key in seed.external_status_replay_map.keys() {
        gvrs.insert(key.gvr.clone());
    }
    gvrs.retain(|g| !is_noise_gvr(g));
    gvrs
}

/// Builds a [`kube::core::ApiResource`] descriptor for `gvr`.
#[must_use]
pub fn api_resource_for_gvr(gvr: &GvrSelector) -> ApiResource {
    let api_version = if gvr.group.is_empty() {
        gvr.version.clone()
    } else {
        format!("{}/{}", gvr.group, gvr.version)
    };
    ApiResource {
        group: gvr.group.clone(),
        version: gvr.version.clone(),
        api_version,
        kind: gvr.resource.clone(),
        plural: gvr.resource.clone(),
    }
}

fn format_apiserver_url(cluster_ip: &str) -> String {
    if cluster_ip.contains(':') {
        format!("https://[{cluster_ip}]:6443")
    } else {
        format!("https://{cluster_ip}:6443")
    }
}

fn fatal_waiting_failure(pod: &Pod) -> Option<String> {
    let status = pod.status.as_ref()?;
    let iter = status
        .init_container_statuses
        .iter()
        .flatten()
        .chain(status.container_statuses.iter().flatten());
    for cs in iter {
        if let Some(waiting) = cs.state.as_ref().and_then(|s| s.waiting.as_ref())
            && let Some(reason) = waiting.reason.as_deref()
            && FATAL_WAITING_REASONS.contains(&reason)
        {
            return Some(format!("container `{}` in {reason}", cs.name));
        }
    }
    None
}

fn fatal_pod_failure(pod: &Pod) -> Option<String> {
    let status = pod.status.as_ref()?;
    if status.phase.as_deref() == Some("Failed") {
        let msg = status
            .reason
            .as_deref()
            .or(status.message.as_deref())
            .unwrap_or("Pod entered Failed phase");
        return Some(msg.to_string());
    }
    fatal_waiting_failure(pod)
}

fn is_pod_ready(pod: &Pod) -> bool {
    let Some(status) = pod.status.as_ref() else {
        return false;
    };
    status.conditions.as_ref().is_some_and(|conds| {
        conds
            .iter()
            .any(|c| c.type_ == "Ready" && c.status == "True")
    })
}

fn terminated_exit_code(pod: &Pod) -> Option<i32> {
    let status = pod.status.as_ref()?;
    status.container_statuses.as_ref()?.iter().find_map(|cs| {
        cs.state
            .as_ref()
            .and_then(|s| s.terminated.as_ref())
            .map(|t| t.exit_code)
    })
}

fn has_shadow_pod_started(pod: &Pod) -> bool {
    let Some(status) = pod.status.as_ref() else {
        return false;
    };
    match status.phase.as_deref() {
        Some("Succeeded") => true,
        Some("Running") => status.container_statuses.as_ref().is_some_and(|cs| {
            cs.iter().any(|c| {
                c.state
                    .as_ref()
                    .is_some_and(|s| s.running.is_some() || s.terminated.is_some())
                    || c.started == Some(true)
            })
        }),
        _ => false,
    }
}

fn observation_frame_from_snapshot(
    timestamp_secs: u64,
    snap: &ClusterSnapshot,
) -> ObservationFrame {
    let mut versions = BTreeMap::new();
    for (key, obj) in &snap.objects {
        let last_manager = obj
            .raw
            .pointer("/metadata/managedFields")
            .and_then(Value::as_array)
            .and_then(|arr| arr.last())
            .and_then(|entry| entry.get("manager"))
            .and_then(Value::as_str)
            .map(str::to_string);
        versions.insert(
            key.clone(),
            ObjectVersionSample {
                generation: obj.generation(),
                resource_version: obj.resource_version().unwrap_or("").to_string(),
                last_manager,
                field_owners: BTreeMap::new(),
            },
        );
    }
    ObservationFrame {
        timestamp_secs,
        versions,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use bytes::Bytes;
    use http::{Request, Response, StatusCode};
    use http_body_util::BodyExt;
    use k8s_openapi::api::apps::v1::{Deployment, DeploymentSpec};
    use k8s_openapi::api::core::v1::{Container, PodSpec, PodTemplateSpec};
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::{LabelSelector, ObjectMeta};
    use kube::client::Body;
    use tower::service_fn;

    use super::*;

    type JsonResult = (StatusCode, Value);

    struct MockHostState {
        namespaces: BTreeMap<String, Value>,
        network_policies: BTreeMap<(String, String), Value>,
        services: BTreeMap<(String, String), Value>,
        secrets: BTreeMap<(String, String), Value>,
        pods: BTreeMap<(String, String), Value>,
        creation_log: Vec<String>,
        fail_ns_list: bool,
        fail_ns_delete: bool,
        fail_secret_get: bool,
        next_pod_uid: u64,
    }

    impl MockHostState {
        fn new() -> Self {
            Self {
                namespaces: BTreeMap::new(),
                network_policies: BTreeMap::new(),
                services: BTreeMap::new(),
                secrets: BTreeMap::new(),
                pods: BTreeMap::new(),
                creation_log: Vec::new(),
                fail_ns_list: false,
                fail_ns_delete: false,
                fail_secret_get: false,
                next_pod_uid: 1,
            }
        }
    }

    #[derive(Default)]
    struct MockScratchState {
        ready: bool,
        objects: BTreeMap<String, Vec<Value>>,
        status_patches: Vec<(String, Value)>,
        not_found_paths: BTreeSet<String>,
        internal_error_paths: BTreeSet<String>,
    }

    fn json_response(status: StatusCode, body: &Value) -> Response<Body> {
        let bytes = serde_json::to_vec(body).expect("json");
        Response::builder()
            .status(status)
            .header("content-type", "application/json")
            .body(Body::from(bytes))
            .expect("response")
    }

    fn status_err(code: u16, reason: &str, msg: &str) -> JsonResult {
        (
            StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            json!({
                "kind": "Status",
                "apiVersion": "v1",
                "status": "Failure",
                "reason": reason,
                "message": msg,
                "code": code
            }),
        )
    }

    fn make_host_client(state: Arc<Mutex<MockHostState>>, handle: &Handle) -> kube::Client {
        let _guard = handle.enter();
        let svc = service_fn(move |req: Request<Body>| {
            let state = Arc::clone(&state);
            async move {
                let method = req.method().clone();
                let path = req.uri().path().to_string();
                let body_bytes: Bytes =
                    req.into_body().collect().await.expect("collect").to_bytes();
                let mut st = state.lock().expect("lock");
                let (code, val) = route_host(&mut st, method.as_str(), &path, &body_bytes);
                Ok::<_, std::convert::Infallible>(json_response(code, &val))
            }
        });
        kube::Client::new(svc, "cupeler-system")
    }

    fn route_host(st: &mut MockHostState, method: &str, path: &str, body: &[u8]) -> JsonResult {
        let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        match (method, parts.as_slice()) {
            // Namespaces
            ("GET", ["api", "v1", "namespaces"]) => {
                if st.fail_ns_list {
                    return status_err(500, "InternalError", "injected list failure");
                }
                let items: Vec<Value> = st.namespaces.values().cloned().collect();
                (
                    StatusCode::OK,
                    json!({"apiVersion": "v1", "kind": "NamespaceList", "items": items}),
                )
            }
            ("POST", ["api", "v1", "namespaces"]) => {
                let v: Value = serde_json::from_slice(body).expect("ns json");
                let name = v["metadata"]["name"].as_str().expect("ns name").to_string();
                st.creation_log.push(format!("Namespace/{name}"));
                st.namespaces.insert(name, v.clone());
                (StatusCode::CREATED, v)
            }
            ("GET", ["api", "v1", "namespaces", name]) => match st.namespaces.get(*name) {
                Some(v) => (StatusCode::OK, v.clone()),
                None => status_err(404, "NotFound", "ns not found"),
            },
            ("PATCH", ["api", "v1", "namespaces", name]) => {
                let patch: Value = serde_json::from_slice(body).expect("ns patch json");
                let Some(ns) = st.namespaces.get_mut(*name) else {
                    return status_err(404, "NotFound", "ns not found");
                };
                if let Some(patch_anns) = patch
                    .pointer("/metadata/annotations")
                    .and_then(Value::as_object)
                {
                    let meta = ns
                        .as_object_mut()
                        .expect("ns obj")
                        .entry("metadata")
                        .or_insert_with(|| json!({}));
                    let anns = meta
                        .as_object_mut()
                        .expect("meta obj")
                        .entry("annotations")
                        .or_insert_with(|| json!({}))
                        .as_object_mut()
                        .expect("anns obj");
                    for (k, v) in patch_anns {
                        anns.insert(k.clone(), v.clone());
                    }
                }
                st.creation_log.push(format!("PatchNamespace/{name}"));
                (StatusCode::OK, ns.clone())
            }
            ("DELETE", ["api", "v1", "namespaces", name]) => {
                if st.fail_ns_delete {
                    return status_err(500, "InternalError", "injected delete failure");
                }
                if st.namespaces.remove(*name).is_some() {
                    st.network_policies.retain(|(ns, _), _| ns != *name);
                    st.services.retain(|(ns, _), _| ns != *name);
                    st.secrets.retain(|(ns, _), _| ns != *name);
                    st.pods.retain(|(ns, _), _| ns != *name);
                    (
                        StatusCode::OK,
                        json!({"kind": "Status", "status": "Success"}),
                    )
                } else {
                    status_err(404, "NotFound", "ns not found")
                }
            }
            // NetworkPolicies
            (
                "POST",
                [
                    "apis",
                    "networking.k8s.io",
                    "v1",
                    "namespaces",
                    ns,
                    "networkpolicies",
                ],
            ) => {
                let v: Value = serde_json::from_slice(body).expect("np json");
                let name = v["metadata"]["name"].as_str().expect("np name").to_string();
                st.creation_log.push(format!("NetworkPolicy/{ns}/{name}"));
                st.network_policies.insert(((*ns).into(), name), v.clone());
                (StatusCode::CREATED, v)
            }
            // Services
            ("POST", ["api", "v1", "namespaces", ns, "services"]) => {
                let mut v: Value = serde_json::from_slice(body).expect("svc json");
                let name = v["metadata"]["name"]
                    .as_str()
                    .expect("svc name")
                    .to_string();
                v["spec"]["clusterIP"] = json!("10.96.42.17");
                st.creation_log.push(format!("Service/{ns}/{name}"));
                st.services.insert(((*ns).into(), name), v.clone());
                (StatusCode::CREATED, v)
            }
            // Secrets
            ("POST", ["api", "v1", "namespaces", ns, "secrets"]) => {
                let v: Value = serde_json::from_slice(body).expect("sec json");
                let name = v["metadata"]["name"]
                    .as_str()
                    .expect("sec name")
                    .to_string();
                st.creation_log.push(format!("Secret/{ns}/{name}"));
                st.secrets.insert(((*ns).into(), name), v.clone());
                (StatusCode::CREATED, v)
            }
            ("GET", ["api", "v1", "namespaces", ns, "secrets", name]) => {
                if st.fail_secret_get {
                    return status_err(500, "InternalError", "injected secret get failure");
                }
                match st.secrets.get(&((*ns).into(), (*name).into())) {
                    Some(v) => (StatusCode::OK, v.clone()),
                    None => status_err(404, "NotFound", "secret not found"),
                }
            }
            // Pods
            ("POST", ["api", "v1", "namespaces", ns, "pods"]) => {
                let mut v: Value = serde_json::from_slice(body).expect("pod json");
                let name = v["metadata"]["name"]
                    .as_str()
                    .expect("pod name")
                    .to_string();
                if v.pointer("/metadata/uid").is_none() {
                    let uid = format!("pod-uid-{}", st.next_pod_uid);
                    st.next_pod_uid += 1;
                    v["metadata"]["uid"] = json!(uid);
                }
                if v.get("status").is_none() {
                    v["status"] = json!({"phase": "Pending"});
                }
                st.creation_log.push(format!("Pod/{ns}/{name}"));
                st.pods.insert(((*ns).into(), name), v.clone());
                (StatusCode::CREATED, v)
            }
            ("GET", ["api", "v1", "namespaces", ns, "pods", name]) => {
                match st.pods.get(&((*ns).into(), (*name).into())) {
                    Some(v) => (StatusCode::OK, v.clone()),
                    None => status_err(404, "NotFound", "pod not found"),
                }
            }
            _ => status_err(
                404,
                "NotFound",
                &format!("unmocked host route {method} {path}"),
            ),
        }
    }

    fn make_scratch_factory(scratch: Arc<Mutex<MockScratchState>>) -> ScratchClientFactory {
        Arc::new(move |_ns, _cfg| {
            let scratch = Arc::clone(&scratch);
            let svc = service_fn(move |req: Request<Body>| {
                let scratch = Arc::clone(&scratch);
                async move {
                    let method = req.method().clone();
                    let path = req.uri().path().to_string();
                    let body_bytes: Bytes =
                        req.into_body().collect().await.expect("collect").to_bytes();
                    let st_opt = {
                        let mut st = scratch.lock().expect("lock");
                        if path == "/readyz" {
                            return Ok::<_, std::convert::Infallible>(if st.ready {
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Body::from(Bytes::from_static(b"ok")))
                                    .expect("ok")
                            } else {
                                json_response(
                                    StatusCode::SERVICE_UNAVAILABLE,
                                    &json!({"kind": "Status", "code": 503}),
                                )
                            });
                        }
                        if method == "GET" {
                            if st.internal_error_paths.contains(&path) {
                                Some(status_err(500, "InternalError", &path))
                            } else if st.not_found_paths.contains(&path) {
                                Some(status_err(404, "NotFound", &path))
                            } else {
                                let items = st.objects.get(&path).cloned().unwrap_or_default();
                                Some((
                                    StatusCode::OK,
                                    json!({"apiVersion": "v1", "kind": "List", "items": items}),
                                ))
                            }
                        } else if method == "PATCH" && path.ends_with("/status") {
                            if st.internal_error_paths.contains(&path) {
                                Some(status_err(500, "InternalError", &path))
                            } else {
                                let patch_val: Value =
                                    serde_json::from_slice(&body_bytes).expect("patch json");
                                st.status_patches.push((path.clone(), patch_val.clone()));
                                let expected_rv = patch_val
                                    .pointer("/metadata/resourceVersion")
                                    .and_then(Value::as_str);
                                let base_path = path.trim_end_matches("/status");
                                let segs: Vec<&str> = base_path.rsplitn(2, '/').collect();
                                let obj_name = segs[0];
                                let mut conflict = false;
                                let mut updated = json!({});
                                for list in st.objects.values_mut() {
                                    for item in list.iter_mut() {
                                        if item["metadata"]["name"].as_str() == Some(obj_name) {
                                            let current_rv = item
                                                .pointer("/metadata/resourceVersion")
                                                .and_then(Value::as_str);
                                            if let Some(exp) = expected_rv
                                                && current_rv != Some(exp)
                                            {
                                                conflict = true;
                                                break;
                                            }
                                            item["status"] = patch_val["status"].clone();
                                            item["metadata"]["resourceVersion"] = json!("2");
                                            updated = item.clone();
                                        }
                                    }
                                }
                                if conflict {
                                    Some(status_err(
                                        409,
                                        "Conflict",
                                        "resourceVersion precondition failed",
                                    ))
                                } else {
                                    Some((StatusCode::OK, updated))
                                }
                            }
                        } else {
                            None
                        }
                    };
                    let (code, val) = st_opt.unwrap_or_else(|| status_err(404, "NotFound", &path));
                    Ok::<_, std::convert::Infallible>(json_response(code, &val))
                }
            });
            Ok(kube::Client::new(svc, "default"))
        })
    }

    fn sample_deployment() -> Arc<Deployment> {
        Arc::new(Deployment {
            metadata: ObjectMeta {
                name: Some("demo-op".into()),
                namespace: Some("apps".into()),
                uid: Some("uid-dep-1".into()),
                generation: Some(2),
                ..Default::default()
            },
            spec: DeploymentSpec {
                selector: LabelSelector::default(),
                template: PodTemplateSpec {
                    spec: Some(PodSpec {
                        containers: vec![Container {
                            name: "manager".into(),
                            image: Some("ghcr.io/example/demo-op:v1".into()),
                            args: Some(vec!["--leader-elect=true".into()]),
                            ..Default::default()
                        }],
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        })
    }

    fn sample_seed() -> Arc<SanitizedSeed> {
        let ns_key = ObjectKey::cluster(GvrSelector::core("v1", "namespaces"), "apps");
        let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "apps", "web");
        let mut seed = SanitizedSeed::default();
        seed.objects.insert(
            ns_key.clone(),
            StoredObject::new(
                ns_key,
                json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "apps"}}),
            ),
        );
        seed.external_status_replay_map.insert(
            svc_key,
            json!({"loadBalancer": {"ingress": [{"ip": "203.0.113.9"}]}}),
        );
        Arc::new(seed)
    }

    fn sample_request(assay_id: &str, seed: Arc<SanitizedSeed>) -> SandboxRequest {
        SandboxRequest {
            assay_id: assay_id.into(),
            run_seq: 1,
            sandbox_namespace: sandbox_namespace_name(assay_id),
            cupel_ns: "apps".into(),
            cupel_name: "demo".into(),
            started_generation: 1,
            target_uid: "uid-dep-1".into(),
            target_generation: 2,
            snapshot_digest: seed.digest(),
            seed,
            observable_gvrs: BTreeSet::from([GvrSelector::core("v1", "services")]),
            images: SandboxImages::default(),
            pod_overrides: cupeler_types::PodOverrides::default(),
            target_deployment: Some(sample_deployment()),
            crds: Vec::new(),
            oracle_quiet_period_secs: 15,
            max_settle_timeout_secs: 180,
        }
    }

    #[test]
    fn full_lifecycle_enforces_network_policy_ordering_replay_and_quiescence() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("rt");
        let now = Arc::new(AtomicU64::new(1_000));
        let host = Arc::new(Mutex::new(MockHostState::new()));
        let scratch = Arc::new(Mutex::new(MockScratchState {
            ready: false,
            objects: BTreeMap::new(),
            status_patches: Vec::new(),
            not_found_paths: BTreeSet::new(),
            internal_error_paths: BTreeSet::new(),
        }));
        let clock: ClockFn = {
            let now = Arc::clone(&now);
            Arc::new(move || now.load(Ordering::SeqCst))
        };
        let mut backend = KubeSandboxBackend::with_hooks(
            make_host_client(Arc::clone(&host), rt.handle()),
            rt.handle().clone(),
            KubeSandboxConfig {
                controller_namespace: "cupeler-system".into(),
                egress_canary: None,
            },
            make_scratch_factory(Arc::clone(&scratch)),
            clock,
        );

        let req = sample_request("assay-life-1", sample_seed());
        let ns_name = req.sandbox_namespace.clone();
        let info = backend.ensure_sandbox(req.clone()).expect("ensure");
        assert_eq!(info.assay_id, "assay-life-1");
        assert!(backend.boot_seed("assay-life-1").is_some());

        // Idempotent ensure does not duplicate objects.
        assert_eq!(
            backend.ensure_sandbox(req).expect("idempotent").assay_id,
            "assay-life-1"
        );

        // NetworkPolicies MUST be created strictly before any Pod!
        {
            let h = host.lock().expect("lock");
            let first_pod = h
                .creation_log
                .iter()
                .position(|e| e.starts_with("Pod/"))
                .expect("pod created");
            let netpols: Vec<usize> = h
                .creation_log
                .iter()
                .enumerate()
                .filter_map(|(i, e)| e.starts_with("NetworkPolicy/").then_some(i))
                .collect();
            assert_eq!(netpols.len(), 2);
            assert!(
                netpols.iter().all(|&i| i < first_pod),
                "NetworkPolicies must precede all Pods: {:?}",
                h.creation_log
            );
        }

        // Poll 1: scratch-apiserver Pending -> Settling (shadow Pod not created yet).
        assert!(matches!(
            backend.poll_sandbox("assay-life-1").expect("poll1"),
            ShadowPollStatus::Settling { .. }
        ));
        assert!(
            !host
                .lock()
                .expect("lock")
                .pods
                .contains_key(&(ns_name.clone(), "shadow-demo-op".into()))
        );

        // Mark scratch-apiserver Ready and /readyz OK; shadow-operator created in Pending -> Settling.
        host.lock()
            .expect("lock")
            .pods
            .get_mut(&(ns_name.clone(), SCRATCH_APISERVER_POD_NAME.into()))
            .expect("api")["status"] = json!({
            "phase": "Running",
            "conditions": [{"type": "Ready", "status": "True"}]
        });
        scratch.lock().expect("lock").ready = true;
        now.store(1_005, Ordering::SeqCst);
        assert!(matches!(
            backend.poll_sandbox("assay-life-1").expect("poll2"),
            ShadowPollStatus::Settling { elapsed_secs: 5 }
        ));
        assert!(
            host.lock()
                .expect("lock")
                .pods
                .contains_key(&(ns_name.clone(), "shadow-demo-op".into()))
        );

        // Shadow operator is Running and has created Service apps/web without LB status.
        // Next poll MUST replay Service.status.loadBalancer.ingress and stay Settling.
        host.lock()
            .expect("lock")
            .pods
            .get_mut(&(ns_name.clone(), "shadow-demo-op".into()))
            .expect("shadow")["status"] = json!({
            "phase": "Running",
            "containerStatuses": [{"name": "manager", "started": true, "state": {"running": {}}}]
        });
        scratch.lock().expect("lock").objects.insert(
            "/api/v1/services".into(),
            vec![json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "web", "namespace": "apps", "resourceVersion": "1", "generation": 1}
            })],
        );
        scratch.lock().expect("lock").objects.insert(
            "/api/v1/namespaces".into(),
            vec![json!({
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {"name": "apps", "resourceVersion": "1"}
            })],
        );
        now.store(1_010, Ordering::SeqCst);
        assert!(matches!(
            backend.poll_sandbox("assay-life-1").expect("poll3"),
            ShadowPollStatus::Settling { .. }
        ));
        assert_eq!(scratch.lock().expect("lock").status_patches.len(), 1);
        assert_eq!(
            scratch.lock().expect("lock").status_patches[0]
                .1
                .pointer("/status/loadBalancer/ingress/0/ip"),
            Some(&json!("203.0.113.9"))
        );

        // Baseline stable frame at 1012, then after oracle_quiet_period_secs (15s) at 1030 -> Quiescent!
        now.store(1_012, Ordering::SeqCst);
        assert!(matches!(
            backend.poll_sandbox("assay-life-1").expect("poll4"),
            ShadowPollStatus::Settling { .. }
        ));
        now.store(1_030, Ordering::SeqCst);
        let ShadowPollStatus::Quiescent(snap) =
            backend.poll_sandbox("assay-life-1").expect("poll5")
        else {
            panic!("expected Quiescent after oracle quiet window");
        };
        let svc_key = ObjectKey::namespaced(GvrSelector::core("v1", "services"), "apps", "web");
        assert_eq!(
            snap.get(&svc_key)
                .expect("svc")
                .raw
                .pointer("/status/loadBalancer/ingress/0/ip"),
            Some(&json!("203.0.113.9"))
        );

        // Active sandboxes lists our live sandbox; teardown removes namespace and clears state.
        assert_eq!(
            backend
                .active_sandboxes("apps", "demo")
                .expect("active")
                .len(),
            1
        );
        backend.teardown_sandbox("assay-life-1").expect("teardown");
        assert!(
            backend
                .active_sandboxes("apps", "demo")
                .expect("active")
                .is_empty()
        );
        assert!(backend.boot_seed("assay-life-1").is_none());
        // Idempotent teardown on deleted namespace succeeds.
        backend.teardown_sandbox("assay-life-1").expect("teardown2");
    }

    #[test]
    fn egress_canary_fails_closed_when_blocked_exits_zero_and_passes_when_blocked_fails() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("rt");
        let run_canary_case = |blocked_exit: i32| {
            let now = Arc::new(AtomicU64::new(1_000));
            let host = Arc::new(Mutex::new(MockHostState::new()));
            let scratch = Arc::new(Mutex::new(MockScratchState {
                ready: true,
                objects: BTreeMap::new(),
                status_patches: Vec::new(),
                not_found_paths: BTreeSet::new(),
                internal_error_paths: BTreeSet::new(),
            }));
            let clock: ClockFn = {
                let now = Arc::clone(&now);
                Arc::new(move || now.load(Ordering::SeqCst))
            };
            let mut backend = KubeSandboxBackend::with_hooks(
                make_host_client(Arc::clone(&host), rt.handle()),
                rt.handle().clone(),
                KubeSandboxConfig {
                    controller_namespace: "cupeler-system".into(),
                    egress_canary: Some(EgressCanaryConfig {
                        probe_host: "1.1.1.1".into(),
                        probe_port: 443,
                    }),
                },
                make_scratch_factory(scratch),
                clock,
            );
            let req = sample_request("assay-canary", sample_seed());
            let ns_name = req.sandbox_namespace.clone();
            backend.ensure_sandbox(req).expect("ensure");
            host.lock()
                .expect("lock")
                .pods
                .get_mut(&(ns_name.clone(), SCRATCH_APISERVER_POD_NAME.into()))
                .expect("api")["status"] = json!({
                "phase": "Running",
                "conditions": [{"type": "Ready", "status": "True"}]
            });
            // First poll creates both canary Pods and settles.
            assert!(matches!(
                backend.poll_sandbox("assay-canary").expect("poll1"),
                ShadowPollStatus::Settling { .. }
            ));
            {
                let mut h = host.lock().expect("lock");
                h.pods
                    .get_mut(&(ns_name.clone(), "egress-canary-control".into()))
                    .expect("ctrl")["status"] = json!({
                    "phase": "Succeeded",
                    "containerStatuses": [{"name": "canary", "state": {"terminated": {"exitCode": 0}}}]
                });
                h.pods
                    .get_mut(&(ns_name.clone(), "egress-canary-blocked".into()))
                    .expect("blk")["status"] = json!({
                    "phase": "Failed",
                    "containerStatuses": [{"name": "canary", "state": {"terminated": {"exitCode": blocked_exit}}}]
                });
            }
            let status = backend.poll_sandbox("assay-canary").expect("poll2");
            let shadow_created = host
                .lock()
                .expect("lock")
                .pods
                .contains_key(&(ns_name, "shadow-demo-op".into()));
            (status, shadow_created)
        };

        let (fail_status, fail_shadow) = run_canary_case(0);
        assert!(matches!(fail_status, ShadowPollStatus::Failed { .. }));
        assert!(
            !fail_shadow,
            "shadow operator Pod must NEVER be created when blocked canary exits 0"
        );

        let (ok_status, ok_shadow) = run_canary_case(1);
        assert!(matches!(ok_status, ShadowPollStatus::Settling { .. }));
        assert!(
            ok_shadow,
            "shadow operator Pod launches once canary lockdown succeeds"
        );
    }

    #[test]
    fn restart_recovery_and_error_paths_work_fail_closed() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("rt");
        let now = Arc::new(AtomicU64::new(1_000));
        let host = Arc::new(Mutex::new(MockHostState::new()));
        let scratch = Arc::new(Mutex::new(MockScratchState {
            ready: false,
            objects: BTreeMap::new(),
            status_patches: Vec::new(),
            not_found_paths: BTreeSet::new(),
            internal_error_paths: BTreeSet::new(),
        }));
        let clock: ClockFn = {
            let now = Arc::clone(&now);
            Arc::new(move || now.load(Ordering::SeqCst))
        };
        let cfg = KubeSandboxConfig {
            controller_namespace: "cupeler-system".into(),
            egress_canary: None,
        };

        // Backend 1 provisions sandbox at t=1000.
        let mut b1 = KubeSandboxBackend::with_hooks(
            make_host_client(Arc::clone(&host), rt.handle()),
            rt.handle().clone(),
            cfg.clone(),
            make_scratch_factory(Arc::clone(&scratch)),
            Arc::clone(&clock),
        );
        let req = sample_request("assay-recover", sample_seed());
        let ns_name = req.sandbox_namespace.clone();
        b1.ensure_sandbox(req).expect("ensure");

        // Fresh Backend 2 simulates controller restart: recovers active_sandboxes and meta.
        let b2 = KubeSandboxBackend::with_hooks(
            make_host_client(Arc::clone(&host), rt.handle()),
            rt.handle().clone(),
            cfg.clone(),
            make_scratch_factory(Arc::clone(&scratch)),
            Arc::clone(&clock),
        );
        assert_eq!(
            b2.active_sandboxes("apps", "demo")
                .expect("recovered")
                .len(),
            1
        );
        // Deadline with unready scratch-apiserver MUST return Failed (Inconclusive), not TimedOut.
        now.store(1_200, Ordering::SeqCst);
        assert!(matches!(
            b2.poll_sandbox("assay-recover").expect("unready deadline poll"),
            ShadowPollStatus::Failed { reason } if reason.contains("scratch-apiserver was not ready")
        ));

        // Once scratch-apiserver is ready and shadow Pod has started against healthy 200 APIs,
        // exceeding maxSettleTimeoutSeconds returns TimedOut.
        scratch.lock().expect("lock").ready = true;
        host.lock()
            .expect("lock")
            .pods
            .get_mut(&(ns_name.clone(), SCRATCH_APISERVER_POD_NAME.into()))
            .expect("api")["status"] = json!({
            "phase": "Running",
            "conditions": [{"type": "Ready", "status": "True"}]
        });
        now.store(1_040, Ordering::SeqCst);
        let _ = b2.poll_sandbox("assay-recover").expect("spawn shadow");
        host.lock()
            .expect("lock")
            .pods
            .get_mut(&(ns_name.clone(), "shadow-demo-op".into()))
            .expect("shadow")["status"] = json!({
            "phase": "Running",
            "containerStatuses": [{"name": "manager", "started": true, "containerID": "cid-1", "restartCount": 0, "state": {"running": {}}}]
        });
        now.store(1_200, Ordering::SeqCst);
        assert_eq!(
            b2.poll_sandbox("assay-recover").expect("timeout poll"),
            ShadowPollStatus::TimedOut { elapsed_secs: 200 }
        );

        // CrashLoopBackOff on scratch-apiserver returns Failed.
        now.store(1_050, Ordering::SeqCst);
        host.lock()
            .expect("lock")
            .pods
            .get_mut(&(ns_name, SCRATCH_APISERVER_POD_NAME.into()))
            .expect("api")["status"] = json!({
            "phase": "Pending",
            "containerStatuses": [{"name": "kube-apiserver", "state": {"waiting": {"reason": "CrashLoopBackOff"}}}]
        });
        assert!(matches!(
            b2.poll_sandbox("assay-recover").expect("crash poll"),
            ShadowPollStatus::Failed { reason } if reason.contains("CrashLoopBackOff")
        ));

        // Host list error returns Err(SandboxError::Api(_)) fail-closed.
        host.lock().expect("lock").fail_ns_list = true;
        assert!(matches!(
            b2.active_sandboxes("apps", "demo"),
            Err(SandboxError::Api(_))
        ));

        // Missing target_deployment -> InvalidManifest; missing seed namespace -> MissingNamespace.
        host.lock().expect("lock").fail_ns_list = false;
        let mut b3 = KubeSandboxBackend::with_hooks(
            make_host_client(host, rt.handle()),
            rt.handle().clone(),
            cfg,
            make_scratch_factory(scratch),
            clock,
        );
        let mut no_dep = sample_request("assay-nodep", sample_seed());
        no_dep.target_deployment = None;
        assert!(matches!(
            b3.ensure_sandbox(no_dep),
            Err(SandboxError::InvalidManifest(_))
        ));

        let mut bad_seed = SanitizedSeed::default();
        let cm_key = ObjectKey::namespaced(GvrSelector::core("v1", "configmaps"), "ghost", "c");
        bad_seed.objects.insert(
            cm_key.clone(),
            StoredObject::new(
                cm_key,
                json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "c", "namespace": "ghost"}}),
            ),
        );
        let bad_ns_req = sample_request("assay-ghost", Arc::new(bad_seed));
        assert!(matches!(
            b3.ensure_sandbox(bad_ns_req),
            Err(SandboxError::MissingNamespace(ns)) if ns == "ghost"
        ));
    }

    #[test]
    fn format_apiserver_url_handles_ipv4_and_ipv6() {
        assert_eq!(
            format_apiserver_url("10.96.42.17"),
            "https://10.96.42.17:6443"
        );
        assert_eq!(format_apiserver_url("fd00::1"), "https://[fd00::1]:6443");
    }

    #[test]
    fn list_scratch_snapshot_filters_synthesized_sa_without_item_kind() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("rt");
        let scratch = Arc::new(Mutex::new(MockScratchState {
            ready: true,
            objects: BTreeMap::from([(
                "/api/v1/serviceaccounts".into(),
                vec![
                    json!({
                        "metadata": {
                            "name": "shadow-sa",
                            "namespace": "apps",
                            "annotations": {
                                cupeler_types::SCRATCH_SYNTHESIZED_ANNOTATION: "true"
                            }
                        }
                    }),
                    json!({
                        "metadata": {
                            "name": "real-sa",
                            "namespace": "apps"
                        }
                    }),
                ],
            )]),
            status_patches: Vec::new(),
            not_found_paths: BTreeSet::new(),
            internal_error_paths: BTreeSet::new(),
        }));
        let factory = make_scratch_factory(scratch);
        let dummy_cfg = kube::Config::new("https://10.96.42.17:6443".parse().expect("uri"));
        let client = {
            let _guard = rt.enter();
            factory("cupeler-assay-sa", &dummy_cfg).expect("client")
        };
        let gvrs = BTreeSet::from([GvrSelector::core("v1", "serviceaccounts")]);
        let ScratchSnapshotResult::Ready(snap) = rt
            .block_on(KubeSandboxBackend::list_scratch_snapshot(&client, &gvrs))
            .expect("snap")
        else {
            panic!("expected Ready snapshot");
        };
        assert_eq!(snap.objects.len(), 1);
        assert!(snap.objects.contains_key(&ObjectKey::namespaced(
            GvrSelector::core("v1", "serviceaccounts"),
            "apps",
            "real-sa",
        )));
    }

    #[test]
    fn canary_image_pull_backoff_fails_fast_and_new_constructs() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("rt");
        let host = Arc::new(Mutex::new(MockHostState::new()));
        let scratch = Arc::new(Mutex::new(MockScratchState {
            ready: true,
            objects: BTreeMap::new(),
            status_patches: Vec::new(),
            not_found_paths: BTreeSet::new(),
            internal_error_paths: BTreeSet::new(),
        }));
        let clock: ClockFn = Arc::new(|| 1_000);
        let cfg = KubeSandboxConfig {
            controller_namespace: "cupeler-system".into(),
            egress_canary: Some(EgressCanaryConfig {
                probe_host: "example.com".into(),
                probe_port: 443,
            }),
        };

        // Smoke-test public constructor.
        let _public_backend = KubeSandboxBackend::new(
            make_host_client(Arc::clone(&host), rt.handle()),
            rt.handle().clone(),
            cfg.clone(),
        );

        let mut backend = KubeSandboxBackend::with_hooks(
            make_host_client(Arc::clone(&host), rt.handle()),
            rt.handle().clone(),
            cfg,
            make_scratch_factory(scratch),
            clock,
        );
        let req = sample_request("assay-canary-pull", sample_seed());
        let ns_name = req.sandbox_namespace.clone();
        backend.ensure_sandbox(req).expect("ensure");
        host.lock()
            .expect("lock")
            .pods
            .get_mut(&(ns_name.clone(), SCRATCH_APISERVER_POD_NAME.into()))
            .expect("api")["status"] = json!({
            "phase": "Running",
            "conditions": [{"type": "Ready", "status": "True"}]
        });
        assert_eq!(
            backend
                .poll_sandbox("assay-canary-pull")
                .expect("spawn canaries"),
            ShadowPollStatus::Settling { elapsed_secs: 0 }
        );
        host.lock()
            .expect("lock")
            .pods
            .get_mut(&(ns_name.clone(), "egress-canary-control".into()))
            .expect("ctrl")["status"] = json!({
            "phase": "Pending",
            "containerStatuses": [{"name": "canary", "state": {"waiting": {"reason": "ImagePullBackOff"}}}]
        });
        assert!(matches!(
            backend.poll_sandbox("assay-canary-pull").expect("ctrl fail"),
            ShadowPollStatus::Failed { reason } if reason.contains("egress canary control failed") && reason.contains("ImagePullBackOff")
        ));

        // Now mark control exited 0 and blocked pod in ImagePullBackOff -> fails fast.
        host.lock()
            .expect("lock")
            .pods
            .get_mut(&(ns_name.clone(), "egress-canary-control".into()))
            .expect("ctrl")["status"] = json!({
            "phase": "Succeeded",
            "containerStatuses": [{"name": "canary", "state": {"terminated": {"exitCode": 0}}}]
        });
        host.lock()
            .expect("lock")
            .pods
            .get_mut(&(ns_name, "egress-canary-blocked".into()))
            .expect("blk")["status"] = json!({
            "phase": "Pending",
            "containerStatuses": [{"name": "canary", "state": {"waiting": {"reason": "ImagePullBackOff"}}}]
        });
        assert!(matches!(
            backend.poll_sandbox("assay-canary-pull").expect("blk fail"),
            ShadowPollStatus::Failed { reason } if reason.contains("egress canary blocked pod failed") && reason.contains("ImagePullBackOff")
        ));
    }

    #[test]
    fn run_sync_works_inside_multithread_and_current_thread_runtimes() {
        let rt_mt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("rt_mt");
        let host = Arc::new(Mutex::new(MockHostState::new()));
        let scratch = Arc::new(Mutex::new(MockScratchState {
            ready: true,
            objects: BTreeMap::new(),
            status_patches: Vec::new(),
            not_found_paths: BTreeSet::new(),
            internal_error_paths: BTreeSet::new(),
        }));
        let clock: ClockFn = Arc::new(|| 1_000);
        let backend = KubeSandboxBackend::with_hooks(
            make_host_client(Arc::clone(&host), rt_mt.handle()),
            rt_mt.handle().clone(),
            KubeSandboxConfig {
                controller_namespace: "cupeler-system".into(),
                egress_canary: None,
            },
            make_scratch_factory(scratch),
            clock,
        );

        // Call from inside MultiThread Tokio runtime (block_in_place path).
        rt_mt.block_on(async {
            assert!(
                backend
                    .active_sandboxes("apps", "demo")
                    .expect("mt")
                    .is_empty()
            );
        });

        // Call from inside CurrentThread Tokio runtime (scoped thread bridge path).
        let rt_ct = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt_ct");
        rt_ct.block_on(async {
            assert!(
                backend
                    .active_sandboxes("apps", "demo")
                    .expect("ct")
                    .is_empty()
            );
        });
    }

    #[test]
    fn shared_status_slices_and_chunked_meta_roundtrip_across_restart() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("rt");
        let host = Arc::new(Mutex::new(MockHostState::new()));
        let scratch = Arc::new(Mutex::new(MockScratchState {
            ready: true,
            objects: BTreeMap::new(),
            status_patches: Vec::new(),
            not_found_paths: BTreeSet::new(),
            internal_error_paths: BTreeSet::new(),
        }));
        let clock: ClockFn = Arc::new(|| 1_000);
        let cfg = KubeSandboxConfig {
            controller_namespace: "cupeler-system".into(),
            egress_canary: None,
        };

        let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "httproutes");
        let route_key = ObjectKey::namespaced(route_gvr.clone(), "apps", "r1");
        let mut seed = (*sample_seed()).clone();
        // Force metadata Secret > MAX_SEED_SECRET_CHUNK_BYTES (700 KiB) so chunking triggers,
        // and include a nonempty shared status slice rule (`["parents"] -> {"controllerName"}`).
        let large_pad = "x".repeat(crate::manifests::MAX_SEED_SECRET_CHUNK_BYTES + 1024);
        seed.external_status_replay_map.insert(
            route_key.clone(),
            json!({"parents": [{"controllerName": "ext", "conditions": [{"type": "Accepted", "status": "True", "message": large_pad}]}]}),
        );
        seed.external_status_slice_keys.insert(
            route_gvr.clone(),
            BTreeMap::from([(
                vec!["parents".into()],
                BTreeSet::from(["controllerName".into()]),
            )]),
        );

        let mut b1 = KubeSandboxBackend::with_hooks(
            make_host_client(Arc::clone(&host), rt.handle()),
            rt.handle().clone(),
            cfg.clone(),
            make_scratch_factory(Arc::clone(&scratch)),
            Arc::clone(&clock),
        );
        let req = sample_request("assay-chunked-meta", Arc::new(seed));
        let ns_name = req.sandbox_namespace.clone();
        b1.ensure_sandbox(req)
            .expect("ensure chunked meta with slice keys");

        {
            let h = host.lock().expect("lock");
            assert!(
                h.secrets
                    .contains_key(&(ns_name.clone(), "cupeler-sandbox-meta-0000".into()))
            );
            assert!(
                h.secrets
                    .contains_key(&(ns_name.clone(), "cupeler-sandbox-meta-0001".into()))
            );
            assert!(
                h.secrets
                    .contains_key(&(ns_name, SANDBOX_META_SECRET_NAME.into()))
            );
        }

        // Recover on a fresh backend simulating controller restart.
        let b2 = KubeSandboxBackend::with_hooks(
            make_host_client(host, rt.handle()),
            rt.handle().clone(),
            cfg,
            make_scratch_factory(scratch),
            clock,
        );
        assert_eq!(
            b2.poll_sandbox("assay-chunked-meta").expect("recover poll"),
            ShadowPollStatus::Settling { elapsed_secs: 0 }
        );
        let recovered_slices = b2
            .local
            .lock()
            .expect("lock")
            .get("assay-chunked-meta")
            .expect("state")
            .meta
            .external_status_slice_keys
            .clone();
        assert_eq!(
            recovered_slices
                .get(&route_gvr)
                .and_then(|m| m.get(&vec!["parents".to_string()])),
            Some(&BTreeSet::from(["controllerName".to_string()]))
        );
    }

    #[test]
    fn half_provisioned_malformed_and_stale_local_namespaces_handled_fail_closed() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("rt");
        let host = Arc::new(Mutex::new(MockHostState::new()));
        let scratch = Arc::new(Mutex::new(MockScratchState {
            ready: true,
            objects: BTreeMap::new(),
            status_patches: Vec::new(),
            not_found_paths: BTreeSet::new(),
            internal_error_paths: BTreeSet::new(),
        }));
        let clock: ClockFn = Arc::new(|| 1_000);
        let cfg = KubeSandboxConfig {
            controller_namespace: "cupeler-system".into(),
            egress_canary: None,
        };
        let mut backend = KubeSandboxBackend::with_hooks(
            make_host_client(Arc::clone(&host), rt.handle()),
            rt.handle().clone(),
            cfg,
            make_scratch_factory(scratch),
            clock,
        );

        // 1. Seed a half-provisioned owned namespace (missing ANN_PROVISIONED=true).
        let req = sample_request("assay-half", sample_seed());
        let ns_name = req.sandbox_namespace.clone();
        let half_ns = crate::manifests::build_sandbox_namespace_for_request(&req, 1_000);
        host.lock().expect("lock").namespaces.insert(
            ns_name.clone(),
            serde_json::to_value(&half_ns).expect("json"),
        );

        // active_sandboxes must fail closed with MalformedNamespace.
        assert!(matches!(
            backend.active_sandboxes("apps", "demo"),
            Err(SandboxError::MalformedNamespace { ref namespace, .. }) if namespace == &ns_name
        ));

        // ensure_sandbox cleans up the half-provisioned namespace and provisions cleanly.
        let info = backend.ensure_sandbox(req.clone()).expect("recover ensure");
        assert_eq!(info.assay_id, "assay-half");
        assert!(backend.boot_seed("assay-half").is_some());
        assert_eq!(
            backend.active_sandboxes("apps", "demo").expect("ok").len(),
            1
        );

        // 2. Corrupt run-seq while leaving Cupel ownership annotations intact.
        host.lock()
            .expect("lock")
            .namespaces
            .get_mut(&ns_name)
            .expect("ns")["metadata"]["annotations"][crate::manifests::ANN_RUN_SEQ] =
            json!("invalid");
        assert!(matches!(
            backend.active_sandboxes("apps", "demo"),
            Err(SandboxError::MalformedNamespace { ref namespace, .. }) if namespace == &ns_name
        ));
        // Unrelated Cupel is unaffected.
        assert!(
            backend
                .active_sandboxes("other-ns", "other-cupel")
                .expect("unrelated ok")
                .is_empty()
        );

        // cleanup_unusable_sandboxes fails closed when DELETE fails, then deletes actual ns on success.
        host.lock().expect("lock").fail_ns_delete = true;
        assert!(matches!(
            backend.cleanup_unusable_sandboxes("apps", "demo"),
            Err(SandboxError::Api(_))
        ));
        host.lock().expect("lock").fail_ns_delete = false;
        let report = backend
            .cleanup_unusable_sandboxes("apps", "demo")
            .expect("cleanup ok");
        assert_eq!(report.deleted, 1);
        assert!(host.lock().expect("lock").namespaces.is_empty());
        assert!(backend.boot_seed("assay-half").is_none());

        // 3. Re-provision then delete externally; active_sandboxes prunes stale self.local.
        let req2 = sample_request("assay-prune", sample_seed());
        let ns2 = req2.sandbox_namespace.clone();
        backend.ensure_sandbox(req2).expect("ensure 2");
        assert!(backend.boot_seed("assay-prune").is_some());
        host.lock().expect("lock").namespaces.remove(&ns2);
        assert!(
            backend
                .active_sandboxes("apps", "demo")
                .expect("empty")
                .is_empty()
        );
        assert!(backend.boot_seed("assay-prune").is_none());
    }

    #[test]
    fn missing_api_404_waits_then_recovers_or_fails_inconclusive_at_deadline() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("rt");
        let host = Arc::new(Mutex::new(MockHostState::new()));
        let widget_gvr = GvrSelector::new("example.org", "v1", "widgets");
        let scratch = Arc::new(Mutex::new(MockScratchState {
            ready: true,
            objects: BTreeMap::new(),
            status_patches: Vec::new(),
            not_found_paths: BTreeSet::from(["/apis/example.org/v1/widgets".into()]),
            internal_error_paths: BTreeSet::new(),
        }));
        let now = Arc::new(AtomicU64::new(1_000));
        let clock: ClockFn = {
            let now = Arc::clone(&now);
            Arc::new(move || now.load(Ordering::SeqCst))
        };
        let mut backend = KubeSandboxBackend::with_hooks(
            make_host_client(Arc::clone(&host), rt.handle()),
            rt.handle().clone(),
            KubeSandboxConfig {
                controller_namespace: "cupeler-system".into(),
                egress_canary: None,
            },
            make_scratch_factory(Arc::clone(&scratch)),
            clock,
        );

        let mut seed = (*sample_seed()).clone();
        seed.stripped_children
            .insert(ObjectKey::namespaced(widget_gvr, "apps", "w1"));
        let req = sample_request("assay-404", Arc::new(seed));
        let ns_name = req.sandbox_namespace.clone();
        backend.ensure_sandbox(req).expect("ensure");

        host.lock()
            .expect("lock")
            .pods
            .get_mut(&(ns_name.clone(), SCRATCH_APISERVER_POD_NAME.into()))
            .expect("api")["status"] = json!({
            "phase": "Running",
            "conditions": [{"type": "Ready", "status": "True"}]
        });
        // Spawn shadow pod and mark it Running.
        let _ = backend.poll_sandbox("assay-404").expect("spawn shadow");
        host.lock()
            .expect("lock")
            .pods
            .get_mut(&(ns_name, "shadow-demo-op".into()))
            .expect("shadow")["status"] = json!({
            "phase": "Running",
            "containerStatuses": [{"name": "manager", "started": true, "containerID": "cid-1", "restartCount": 0, "state": {"running": {}}}]
        });

        // Two polls across >15s while widgets API returns 404 MUST remain Settling (never Quiescent!).
        now.store(1_005, Ordering::SeqCst);
        assert_eq!(
            backend.poll_sandbox("assay-404").expect("404 poll 1"),
            ShadowPollStatus::Settling { elapsed_secs: 5 }
        );
        now.store(1_030, Ordering::SeqCst);
        assert_eq!(
            backend.poll_sandbox("assay-404").expect("404 poll 2"),
            ShadowPollStatus::Settling { elapsed_secs: 30 }
        );

        // At deadline with 404 still active -> Failed (Inconclusive), NOT TimedOut.
        now.store(1_200, Ordering::SeqCst);
        assert!(matches!(
            backend.poll_sandbox("assay-404").expect("deadline 404"),
            ShadowPollStatus::Failed { reason } if reason.contains("example.org/v1/widgets") && reason.contains("404")
        ));

        // Once the endpoint returns 200 OK with empty items before deadline, a fresh quiet window settles Quiescent.
        scratch
            .lock()
            .expect("lock")
            .not_found_paths
            .remove("/apis/example.org/v1/widgets");
        now.store(1_040, Ordering::SeqCst);
        assert_eq!(
            backend.poll_sandbox("assay-404").expect("200 baseline"),
            ShadowPollStatus::Settling { elapsed_secs: 40 }
        );
        now.store(1_055, Ordering::SeqCst);
        assert!(matches!(
            backend.poll_sandbox("assay-404").expect("200 quiescent"),
            ShadowPollStatus::Quiescent(_)
        ));

        // Transient HTTP 500 before deadline returns Err(Api) and resets the quiet baseline.
        scratch
            .lock()
            .expect("lock")
            .internal_error_paths
            .insert("/apis/example.org/v1/widgets".into());
        now.store(1_060, Ordering::SeqCst);
        assert!(matches!(
            backend.poll_sandbox("assay-404"),
            Err(SandboxError::Api(_))
        ));
        scratch
            .lock()
            .expect("lock")
            .internal_error_paths
            .remove("/apis/example.org/v1/widgets");
        now.store(1_065, Ordering::SeqCst);
        assert_eq!(
            backend
                .poll_sandbox("assay-404")
                .expect("fresh baseline after 500"),
            ShadowPollStatus::Settling { elapsed_secs: 65 }
        );

        // Persistent HTTP 500 at deadline returns Failed (Inconclusive), not an unbounded retry error.
        scratch
            .lock()
            .expect("lock")
            .internal_error_paths
            .insert("/apis/example.org/v1/widgets".into());
        now.store(1_200, Ordering::SeqCst);
        assert!(matches!(
            backend.poll_sandbox("assay-404").expect("deadline 500"),
            ShadowPollStatus::Failed { reason }
                if reason.contains("example.org/v1/widgets") && reason.contains("unreadable")
        ));

        // Terminal cleanup deletes the sandbox namespace cleanly.
        backend.teardown_sandbox("assay-404").expect("teardown");
        assert!(
            backend
                .active_sandboxes("apps", "demo")
                .expect("active")
                .is_empty()
        );
        assert!(host.lock().expect("lock").namespaces.is_empty());
    }

    #[test]
    fn shadow_pod_replacement_restart_and_status_conflict_reset_quiet_window() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("rt");
        let host = Arc::new(Mutex::new(MockHostState::new()));
        let scratch = Arc::new(Mutex::new(MockScratchState {
            ready: true,
            objects: BTreeMap::from([(
                "/api/v1/services".into(),
                vec![json!({
                    "apiVersion": "v1",
                    "kind": "Service",
                    "metadata": {"name": "web", "namespace": "apps", "resourceVersion": "1"}
                })],
            )]),
            status_patches: Vec::new(),
            not_found_paths: BTreeSet::new(),
            internal_error_paths: BTreeSet::new(),
        }));
        let now = Arc::new(AtomicU64::new(1_000));
        let clock: ClockFn = {
            let now = Arc::clone(&now);
            Arc::new(move || now.load(Ordering::SeqCst))
        };
        let mut backend = KubeSandboxBackend::with_hooks(
            make_host_client(Arc::clone(&host), rt.handle()),
            rt.handle().clone(),
            KubeSandboxConfig {
                controller_namespace: "cupeler-system".into(),
                egress_canary: None,
            },
            make_scratch_factory(Arc::clone(&scratch)),
            clock,
        );
        let req = sample_request("assay-replace", sample_seed());
        let ns_name = req.sandbox_namespace.clone();
        backend.ensure_sandbox(req).expect("ensure");
        host.lock()
            .expect("lock")
            .pods
            .get_mut(&(ns_name.clone(), SCRATCH_APISERVER_POD_NAME.into()))
            .expect("api")["status"] = json!({
            "phase": "Running",
            "conditions": [{"type": "Ready", "status": "True"}]
        });
        let _ = backend.poll_sandbox("assay-replace").expect("spawn");
        host.lock()
            .expect("lock")
            .pods
            .get_mut(&(ns_name.clone(), "shadow-demo-op".into()))
            .expect("shadow")["status"] = json!({
            "phase": "Running",
            "containerStatuses": [{"name": "manager", "started": true, "containerID": "cid-1", "restartCount": 0, "state": {"running": {}}}]
        });

        // First poll replays external status with RV precondition "1".
        now.store(1_005, Ordering::SeqCst);
        assert_eq!(
            backend.poll_sandbox("assay-replace").expect("replay"),
            ShadowPollStatus::Settling { elapsed_secs: 5 }
        );
        assert_eq!(
            scratch.lock().expect("lock").status_patches[0]
                .1
                .pointer("/metadata/resourceVersion")
                .and_then(Value::as_str),
            Some("1")
        );

        // Baseline established at t=1010.
        now.store(1_010, Ordering::SeqCst);
        assert_eq!(
            backend.poll_sandbox("assay-replace").expect("baseline"),
            ShadowPollStatus::Settling { elapsed_secs: 10 }
        );

        // Simulate shadow Pod replaced AND already Running between polls (new UID).
        {
            let mut h = host.lock().expect("lock");
            let p = h
                .pods
                .get_mut(&(ns_name.clone(), "shadow-demo-op".into()))
                .expect("shadow");
            p["metadata"]["uid"] = json!("replacement-uid-2");
        }
        now.store(1_030, Ordering::SeqCst);
        assert_eq!(
            backend
                .poll_sandbox("assay-replace")
                .expect("after replace"),
            ShadowPollStatus::Settling { elapsed_secs: 30 },
            "replacement Pod UID must reset quiet window"
        );

        // Simulate container restartCount bump after 14s.
        {
            let mut h = host.lock().expect("lock");
            let p = h
                .pods
                .get_mut(&(ns_name, "shadow-demo-op".into()))
                .expect("shadow");
            p["status"]["containerStatuses"][0]["restartCount"] = json!(1);
            p["status"]["containerStatuses"][0]["containerID"] = json!("cid-2");
        }
        now.store(1_045, Ordering::SeqCst);
        assert_eq!(
            backend
                .poll_sandbox("assay-replace")
                .expect("after restart"),
            ShadowPollStatus::Settling { elapsed_secs: 45 },
            "container restartCount change must reset quiet window"
        );

        // Full fresh quiet window (15s) settles Quiescent.
        now.store(1_060, Ordering::SeqCst);
        assert!(matches!(
            backend.poll_sandbox("assay-replace").expect("quiescent"),
            ShadowPollStatus::Quiescent(_)
        ));

        // Direct test of optimistic-concurrency 409 Conflict returning Ok(true).
        let stale_obj = StoredObject::new(
            ObjectKey::namespaced(GvrSelector::core("v1", "services"), "apps", "web"),
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "web", "namespace": "apps", "resourceVersion": "999"}
            }),
        );
        let client = {
            let _g = rt.enter();
            make_scratch_factory(scratch)(
                "cupeler-assay-replace",
                &kube::Config::new("https://10.96.42.17:6443".parse().expect("uri")),
            )
            .expect("client")
        };
        let conflicted = rt
            .block_on(KubeSandboxBackend::patch_scratch_status(
                &client,
                &stale_obj,
                &json!({"loadBalancer": {"ingress": [{"ip": "203.0.113.9"}]}}),
                &BTreeMap::new(),
            ))
            .expect("conflict handled");
        assert!(conflicted, "409 Conflict must return Ok(true)");
    }

    #[test]
    #[should_panic(expected = "same CurrentThread Tokio runtime")]
    fn run_sync_panics_fast_on_same_current_thread_runtime() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        let host = Arc::new(Mutex::new(MockHostState::new()));
        let scratch = Arc::new(Mutex::new(MockScratchState {
            ready: true,
            objects: BTreeMap::new(),
            status_patches: Vec::new(),
            not_found_paths: BTreeSet::new(),
            internal_error_paths: BTreeSet::new(),
        }));
        let backend = KubeSandboxBackend::with_hooks(
            make_host_client(host, rt.handle()),
            rt.handle().clone(),
            KubeSandboxConfig {
                controller_namespace: "cupeler-system".into(),
                egress_canary: None,
            },
            make_scratch_factory(scratch),
            Arc::new(|| 1_000),
        );
        rt.block_on(async {
            let _ = backend.active_sandboxes("apps", "demo");
        });
    }

    #[test]
    fn mismatched_assay_id_classified_malformed_and_only_owned_ns_deleted_on_restart() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("rt");
        let host = Arc::new(Mutex::new(MockHostState::new()));
        let scratch = Arc::new(Mutex::new(MockScratchState {
            ready: true,
            objects: BTreeMap::new(),
            status_patches: Vec::new(),
            not_found_paths: BTreeSet::new(),
            internal_error_paths: BTreeSet::new(),
        }));
        let req_a = sample_request("a", sample_seed());
        let mut req_b = sample_request("b", sample_seed());
        req_b.cupel_ns = "other".into();
        req_b.cupel_name = "other-cpl".into();

        // Provision valid namespace cupeler-assay-b owned by other/other-cpl.
        let mut b_ns = crate::manifests::build_sandbox_namespace_for_request(&req_b, 1_000);
        b_ns.metadata
            .annotations
            .as_mut()
            .expect("anns")
            .insert(ANN_PROVISIONED.into(), "true".into());
        // Seed cupeler-assay-a owned by apps/demo with stale/mismatched ANN_ASSAY_ID="b".
        let mut a_ns = crate::manifests::build_sandbox_namespace_for_request(&req_a, 1_000);
        let a_anns = a_ns.metadata.annotations.as_mut().expect("anns");
        a_anns.insert(ANN_PROVISIONED.into(), "true".into());
        a_anns.insert(crate::manifests::ANN_ASSAY_ID.into(), "b".into());

        {
            let mut h = host.lock().expect("lock");
            h.namespaces.insert(
                "cupeler-assay-a".into(),
                serde_json::to_value(&a_ns).expect("json"),
            );
            h.namespaces.insert(
                "cupeler-assay-b".into(),
                serde_json::to_value(&b_ns).expect("json"),
            );
        }

        // Fresh backend (empty self.local) MUST classify cupeler-assay-a as Malformed
        // and cleanup MUST delete ONLY cupeler-assay-a, never cupeler-assay-b.
        let mut backend = KubeSandboxBackend::with_hooks(
            make_host_client(Arc::clone(&host), rt.handle()),
            rt.handle().clone(),
            KubeSandboxConfig {
                controller_namespace: "cupeler-system".into(),
                egress_canary: None,
            },
            make_scratch_factory(scratch),
            Arc::new(|| 1_000),
        );
        assert!(matches!(
            backend.active_sandboxes("apps", "demo"),
            Err(SandboxError::MalformedNamespace { ref namespace, max_run_seq: Some(1), .. })
                if namespace == "cupeler-assay-a"
        ));
        let report = backend
            .cleanup_unusable_sandboxes("apps", "demo")
            .expect("cleanup");
        assert_eq!(report.deleted, 1);
        let h = host.lock().expect("lock");
        assert!(!h.namespaces.contains_key("cupeler-assay-a"));
        assert!(h.namespaces.contains_key("cupeler-assay-b"));
    }

    #[test]
    fn committed_sandbox_missing_recovery_chunk_returns_failed_while_api_error_retries() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("rt");
        let host = Arc::new(Mutex::new(MockHostState::new()));
        let scratch = Arc::new(Mutex::new(MockScratchState {
            ready: true,
            objects: BTreeMap::new(),
            status_patches: Vec::new(),
            not_found_paths: BTreeSet::new(),
            internal_error_paths: BTreeSet::new(),
        }));
        let cfg = KubeSandboxConfig {
            controller_namespace: "cupeler-system".into(),
            egress_canary: None,
        };
        let route_gvr = GvrSelector::new("gateway.networking.k8s.io", "v1", "httproutes");
        let mut seed = (*sample_seed()).clone();
        let large_pad = "y".repeat(crate::manifests::MAX_SEED_SECRET_CHUNK_BYTES + 1024);
        seed.external_status_replay_map.insert(
            ObjectKey::namespaced(route_gvr, "apps", "r1"),
            json!({"pad": large_pad}),
        );
        let mut b1 = KubeSandboxBackend::with_hooks(
            make_host_client(Arc::clone(&host), rt.handle()),
            rt.handle().clone(),
            cfg.clone(),
            make_scratch_factory(Arc::clone(&scratch)),
            Arc::new(|| 1_000),
        );
        let req = sample_request("assay-missing-chunk", Arc::new(seed));
        let ns_name = req.sandbox_namespace.clone();
        b1.ensure_sandbox(req).expect("ensure");

        // Fresh backend: transient HTTP 500 on Secret GET remains retryable Err(Api).
        let b2 = KubeSandboxBackend::with_hooks(
            make_host_client(Arc::clone(&host), rt.handle()),
            rt.handle().clone(),
            cfg.clone(),
            make_scratch_factory(Arc::clone(&scratch)),
            Arc::new(|| 1_300),
        );
        host.lock().expect("lock").fail_secret_get = true;
        assert!(matches!(
            b2.poll_sandbox("assay-missing-chunk"),
            Err(SandboxError::Api(_))
        ));

        // Remove chunk 0001: unrecoverable recovery data MUST return terminal Failed (Inconclusive).
        {
            let mut h = host.lock().expect("lock");
            h.fail_secret_get = false;
            h.secrets
                .remove(&(ns_name.clone(), "cupeler-sandbox-meta-0001".into()));
        }
        assert!(matches!(
            b2.poll_sandbox("assay-missing-chunk").expect("terminal failed"),
            ShadowPollStatus::Failed { reason } if reason.contains("unrecoverable")
        ));

        // Direct poll_sandbox on an Incomplete namespace returns Err(MalformedNamespace).
        host.lock()
            .expect("lock")
            .namespaces
            .get_mut(&ns_name)
            .expect("ns")["metadata"]["annotations"]
            .as_object_mut()
            .expect("anns")
            .remove(ANN_PROVISIONED);
        assert!(matches!(
            b2.poll_sandbox("assay-missing-chunk"),
            Err(SandboxError::MalformedNamespace { ref namespace, .. }) if namespace == &ns_name
        ));
    }

    #[test]
    fn collection_latency_excluded_from_quiet_window() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("rt");
        let host = Arc::new(Mutex::new(MockHostState::new()));
        let now = Arc::new(AtomicU64::new(1_000));
        let advance_on_list = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let scratch_factory: ScratchClientFactory = {
            let now = Arc::clone(&now);
            let advance_on_list = Arc::clone(&advance_on_list);
            Arc::new(move |_ns, _cfg| {
                let now = Arc::clone(&now);
                let advance_on_list = Arc::clone(&advance_on_list);
                let svc = service_fn(move |req: Request<Body>| {
                    let now = Arc::clone(&now);
                    let advance_on_list = Arc::clone(&advance_on_list);
                    async move {
                        let path = req.uri().path().to_string();
                        if path == "/readyz" {
                            return Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Body::from(Bytes::from_static(b"ok")))
                                    .expect("ok"),
                            );
                        }
                        if path == "/api/v1/services"
                            && advance_on_list.swap(false, Ordering::SeqCst)
                        {
                            now.store(1_012, Ordering::SeqCst);
                        }
                        Ok::<_, std::convert::Infallible>(json_response(
                            StatusCode::OK,
                            &json!({"apiVersion": "v1", "kind": "List", "items": []}),
                        ))
                    }
                });
                Ok(kube::Client::new(svc, "default"))
            })
        };
        let clock: ClockFn = {
            let now = Arc::clone(&now);
            Arc::new(move || now.load(Ordering::SeqCst))
        };
        let mut backend = KubeSandboxBackend::with_hooks(
            make_host_client(Arc::clone(&host), rt.handle()),
            rt.handle().clone(),
            KubeSandboxConfig {
                controller_namespace: "cupeler-system".into(),
                egress_canary: None,
            },
            scratch_factory,
            clock,
        );
        let req = sample_request("assay-latency", sample_seed());
        let ns_name = req.sandbox_namespace.clone();
        backend.ensure_sandbox(req).expect("ensure");
        host.lock()
            .expect("lock")
            .pods
            .get_mut(&(ns_name.clone(), SCRATCH_APISERVER_POD_NAME.into()))
            .expect("api")["status"] = json!({
            "phase": "Running",
            "conditions": [{"type": "Ready", "status": "True"}]
        });
        let _ = backend.poll_sandbox("assay-latency").expect("spawn");
        host.lock()
            .expect("lock")
            .pods
            .get_mut(&(ns_name, "shadow-demo-op".into()))
            .expect("shadow")["status"] = json!({
            "phase": "Running",
            "containerStatuses": [{"name": "manager", "started": true, "containerID": "cid-1", "restartCount": 0, "state": {"running": {}}}]
        });

        // Baseline scan starts at t=1000 and finishes at t=1012 (slow LIST).
        now.store(1_000, Ordering::SeqCst);
        advance_on_list.store(true, Ordering::SeqCst);
        assert_eq!(
            backend
                .poll_sandbox("assay-latency")
                .expect("slow baseline"),
            ShadowPollStatus::Settling { elapsed_secs: 12 }
        );
        // Unchanged scan starting at t=1019 has only 7s elapsed since t=1012 (< 15s) -> Settling!
        now.store(1_019, Ordering::SeqCst);
        assert_eq!(
            backend
                .poll_sandbox("assay-latency")
                .expect("still settling"),
            ShadowPollStatus::Settling { elapsed_secs: 19 }
        );
        // Unchanged scan starting at t=1027 has 15s elapsed since t=1012 -> Quiescent!
        now.store(1_027, Ordering::SeqCst);
        assert!(matches!(
            backend.poll_sandbox("assay-latency").expect("quiescent"),
            ShadowPollStatus::Quiescent(_)
        ));
    }

    #[test]
    fn production_client_builder_classifies_malformed_client_cert_as_failed_and_retries_secret_500()
    {
        use base64::Engine;
        use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("rt");
        let host = Arc::new(Mutex::new(MockHostState::new()));
        let scratch = Arc::new(Mutex::new(MockScratchState::default()));
        let cfg = KubeSandboxConfig {
            controller_namespace: "cupeler-system".into(),
            egress_canary: None,
        };
        let mut b1 = KubeSandboxBackend::with_hooks(
            make_host_client(Arc::clone(&host), rt.handle()),
            rt.handle().clone(),
            cfg.clone(),
            make_scratch_factory(scratch),
            Arc::new(|| 1_000),
        );
        let req = sample_request("assay-bad-cert", sample_seed());
        let ns_name = req.sandbox_namespace.clone();
        b1.ensure_sandbox(req).expect("ensure");

        // Fresh backend using the production KubeSandboxBackend::new client builder.
        let b_prod = KubeSandboxBackend::new(
            make_host_client(Arc::clone(&host), rt.handle()),
            rt.handle().clone(),
            cfg,
        );

        // Transient HTTP 500 on host Secret GET remains retryable Err(SandboxError::Api).
        host.lock().expect("lock").fail_secret_get = true;
        assert!(matches!(
            b_prod.poll_sandbox("assay-bad-cert"),
            Err(SandboxError::Api(_))
        ));

        // Mutate client-certificate-data to valid PEM wrapping malformed DER bytes so
        // pki.rs passes structural PEM checks and kube::Client::try_from rejects it.
        let malformed_cert_b64 = BASE64_STANDARD
            .encode(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
        let mutated_yaml = {
            let mut h = host.lock().expect("lock");
            h.fail_secret_get = false;
            let secret = h
                .secrets
                .get_mut(&(ns_name, SCRATCH_KUBECONFIG_SECRET_NAME.into()))
                .expect("kc secret");
            let orig_b64 = secret["data"]["kubeconfig"].as_str().expect("kc b64");
            let orig_bytes = BASE64_STANDARD.decode(orig_b64).expect("decode kc");
            let orig_yaml = String::from_utf8(orig_bytes).expect("utf8 kc");
            let mut replaced = false;
            let updated: String = orig_yaml
                .lines()
                .map(|line| {
                    if let Some(prefix) = line.strip_suffix(line.trim_start())
                        && line.trim_start().starts_with("client-certificate-data:")
                    {
                        replaced = true;
                        format!("{prefix}client-certificate-data: {malformed_cert_b64}")
                    } else {
                        line.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join("\n");
            assert!(
                replaced,
                "expected client-certificate-data line in kubeconfig"
            );
            secret["data"]["kubeconfig"] = json!(BASE64_STANDARD.encode(updated.as_bytes()));
            updated
        };
        assert!(
            kube_config_from_kubeconfig_yaml(&mutated_yaml).is_ok(),
            "test fixture should pass PEM structure check and exercise production Client::try_from"
        );
        assert!(matches!(
            b_prod.poll_sandbox("assay-bad-cert").expect("terminal failed"),
            ShadowPollStatus::Failed { reason }
                if reason.contains("unrecoverable")
                    && reason.contains("invalid scratch client configuration")
        ));
    }

    #[test]
    fn deadline_rechecked_after_slow_readyz_and_snapshot_collection() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("rt");
        let host = Arc::new(Mutex::new(MockHostState::new()));
        let now = Arc::new(AtomicU64::new(1_000));
        let advance_on_readyz = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let advance_on_services_list = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let advance_on_status_patch = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let services_list = Arc::new(Mutex::new(Vec::<Value>::new()));
        let status_patches = Arc::new(Mutex::new(Vec::<(String, Value)>::new()));
        let scratch_factory: ScratchClientFactory = {
            let now = Arc::clone(&now);
            let advance_on_readyz = Arc::clone(&advance_on_readyz);
            let advance_on_services_list = Arc::clone(&advance_on_services_list);
            let advance_on_status_patch = Arc::clone(&advance_on_status_patch);
            let services_list = Arc::clone(&services_list);
            let status_patches = Arc::clone(&status_patches);
            Arc::new(move |_ns, _cfg| {
                let now = Arc::clone(&now);
                let advance_on_readyz = Arc::clone(&advance_on_readyz);
                let advance_on_services_list = Arc::clone(&advance_on_services_list);
                let advance_on_status_patch = Arc::clone(&advance_on_status_patch);
                let services_list = Arc::clone(&services_list);
                let status_patches = Arc::clone(&status_patches);
                let svc = service_fn(move |req: Request<Body>| {
                    let now = Arc::clone(&now);
                    let advance_on_readyz = Arc::clone(&advance_on_readyz);
                    let advance_on_services_list = Arc::clone(&advance_on_services_list);
                    let advance_on_status_patch = Arc::clone(&advance_on_status_patch);
                    let services_list = Arc::clone(&services_list);
                    let status_patches = Arc::clone(&status_patches);
                    async move {
                        let method = req.method().clone();
                        let path = req.uri().path().to_string();
                        if path == "/readyz" {
                            if advance_on_readyz.swap(false, Ordering::SeqCst) {
                                now.store(1_183, Ordering::SeqCst);
                            }
                            return Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Body::from(Bytes::from_static(b"ok")))
                                    .expect("ok"),
                            );
                        }
                        if method == "PATCH" && path.ends_with("/status") {
                            let body_bytes =
                                req.into_body().collect().await.expect("collect").to_bytes();
                            let patch_val: Value =
                                serde_json::from_slice(&body_bytes).expect("patch json");
                            status_patches.lock().expect("lock").push((path, patch_val));
                            if advance_on_status_patch.swap(false, Ordering::SeqCst) {
                                now.store(1_183, Ordering::SeqCst);
                            }
                            return Ok::<_, std::convert::Infallible>(json_response(
                                StatusCode::OK,
                                &json!({}),
                            ));
                        }
                        if path == "/api/v1/services" {
                            if advance_on_services_list.swap(false, Ordering::SeqCst) {
                                now.store(1_183, Ordering::SeqCst);
                            }
                            let items = services_list.lock().expect("lock").clone();
                            return Ok::<_, std::convert::Infallible>(json_response(
                                StatusCode::OK,
                                &json!({"apiVersion": "v1", "kind": "List", "items": items}),
                            ));
                        }
                        Ok::<_, std::convert::Infallible>(json_response(
                            StatusCode::OK,
                            &json!({"apiVersion": "v1", "kind": "List", "items": []}),
                        ))
                    }
                });
                Ok(kube::Client::new(svc, "default"))
            })
        };
        let clock: ClockFn = {
            let now = Arc::clone(&now);
            Arc::new(move || now.load(Ordering::SeqCst))
        };
        let mut backend = KubeSandboxBackend::with_hooks(
            make_host_client(Arc::clone(&host), rt.handle()),
            rt.handle().clone(),
            KubeSandboxConfig {
                controller_namespace: "cupeler-system".into(),
                egress_canary: None,
            },
            scratch_factory,
            clock,
        );

        let mark_ready_and_started = |ns: &str, assay_id: &str, backend: &KubeSandboxBackend| {
            host.lock()
                .expect("lock")
                .pods
                .get_mut(&(ns.to_string(), SCRATCH_APISERVER_POD_NAME.into()))
                .expect("api")["status"] = json!({
                "phase": "Running",
                "conditions": [{"type": "Ready", "status": "True"}]
            });
            let _ = backend.poll_sandbox(assay_id).expect("spawn shadow");
        };

        // Sub-case A: slow /readyz crossing maxSettleTimeoutSeconds (180s) must return TimedOut, not Quiescent.
        let req_a = sample_request("assay-slow-readyz", sample_seed());
        let ns_a = req_a.sandbox_namespace.clone();
        backend.ensure_sandbox(req_a).expect("ensure a");
        mark_ready_and_started(&ns_a, "assay-slow-readyz", &backend);
        host.lock()
            .expect("lock")
            .pods
            .get_mut(&(ns_a.clone(), "shadow-demo-op".into()))
            .expect("shadow a")["status"] = json!({
            "phase": "Running",
            "containerStatuses": [{"name": "manager", "started": true, "containerID": "cid-a", "restartCount": 0, "state": {"running": {}}}]
        });
        now.store(1_167, Ordering::SeqCst);
        assert_eq!(
            backend
                .poll_sandbox("assay-slow-readyz")
                .expect("baseline at 1167"),
            ShadowPollStatus::Settling { elapsed_secs: 167 }
        );
        now.store(1_179, Ordering::SeqCst);
        advance_on_readyz.store(true, Ordering::SeqCst);
        assert_eq!(
            backend
                .poll_sandbox("assay-slow-readyz")
                .expect("slow readyz past deadline"),
            ShadowPollStatus::TimedOut { elapsed_secs: 183 }
        );

        // Sub-case B: slow LIST crossing deadline must return TimedOut and skip status replay PATCHes.
        now.store(1_000, Ordering::SeqCst);
        let req_b = sample_request("assay-slow-list", sample_seed());
        let ns_b = req_b.sandbox_namespace.clone();
        backend.ensure_sandbox(req_b).expect("ensure b");
        host.lock()
            .expect("lock")
            .pods
            .get_mut(&(ns_b.clone(), SCRATCH_APISERVER_POD_NAME.into()))
            .expect("api b")["status"] = json!({
            "phase": "Running",
            "conditions": [{"type": "Ready", "status": "True"}]
        });
        let _ = backend.poll_sandbox("assay-slow-list").expect("spawn b");
        host.lock()
            .expect("lock")
            .pods
            .get_mut(&(ns_b, "shadow-demo-op".into()))
            .expect("shadow b")["status"] = json!({
            "phase": "Running",
            "containerStatuses": [{"name": "manager", "started": true, "containerID": "cid-b", "restartCount": 0, "state": {"running": {}}}]
        });
        services_list.lock().expect("lock").push(json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "web", "namespace": "apps", "resourceVersion": "1"}
        }));
        now.store(1_179, Ordering::SeqCst);
        advance_on_services_list.store(true, Ordering::SeqCst);
        assert_eq!(
            backend
                .poll_sandbox("assay-slow-list")
                .expect("slow list past deadline"),
            ShadowPollStatus::TimedOut { elapsed_secs: 183 }
        );
        assert!(
            status_patches.lock().expect("lock").is_empty(),
            "status replay PATCH must not run after snapshot scan crosses deadline"
        );

        // Sub-case C: slow first PATCH crossing deadline stops the batch before the second PATCH starts.
        now.store(1_000, Ordering::SeqCst);
        let mut seed_c = (*sample_seed()).clone();
        seed_c.external_status_replay_map.clear();
        for svc_name in ["web-1", "web-2"] {
            let svc_key =
                ObjectKey::namespaced(GvrSelector::core("v1", "services"), "apps", svc_name);
            seed_c.external_status_replay_map.insert(
                svc_key,
                json!({"loadBalancer": {"ingress": [{"ip": "203.0.113.9"}]}}),
            );
        }
        let req_c = sample_request("assay-slow-patch", Arc::new(seed_c));
        let ns_c = req_c.sandbox_namespace.clone();
        backend.ensure_sandbox(req_c).expect("ensure c");
        mark_ready_and_started(&ns_c, "assay-slow-patch", &backend);
        host.lock()
            .expect("lock")
            .pods
            .get_mut(&(ns_c, "shadow-demo-op".into()))
            .expect("shadow c")["status"] = json!({
            "phase": "Running",
            "containerStatuses": [{"name": "manager", "started": true, "containerID": "cid-c", "restartCount": 0, "state": {"running": {}}}]
        });
        {
            let mut list = services_list.lock().expect("lock");
            list.clear();
            for svc_name in ["web-1", "web-2"] {
                list.push(json!({
                    "apiVersion": "v1",
                    "kind": "Service",
                    "metadata": {"name": svc_name, "namespace": "apps", "resourceVersion": "1"}
                }));
            }
        }
        status_patches.lock().expect("lock").clear();
        now.store(1_179, Ordering::SeqCst);
        advance_on_status_patch.store(true, Ordering::SeqCst);
        assert_eq!(
            backend
                .poll_sandbox("assay-slow-patch")
                .expect("slow patch past deadline"),
            ShadowPollStatus::TimedOut { elapsed_secs: 183 }
        );
        assert_eq!(
            status_patches.lock().expect("lock").len(),
            1,
            "second PATCH must not start after first PATCH crossed deadline"
        );
    }

    #[test]
    fn unresolved_status_replay_error_returns_failed_at_expiry_for_both_timings() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("rt");
        let host = Arc::new(Mutex::new(MockHostState::new()));
        let now = Arc::new(AtomicU64::new(1_000));
        let patch_status_path = "/api/v1/namespaces/apps/services/web/status".to_string();
        let scratch = Arc::new(Mutex::new(MockScratchState {
            ready: true,
            objects: BTreeMap::from([(
                "/api/v1/services".into(),
                vec![json!({
                    "apiVersion": "v1",
                    "kind": "Service",
                    "metadata": {"name": "web", "namespace": "apps", "resourceVersion": "1"}
                })],
            )]),
            status_patches: Vec::new(),
            not_found_paths: BTreeSet::new(),
            internal_error_paths: BTreeSet::from([patch_status_path.clone()]),
        }));
        let clock: ClockFn = {
            let now = Arc::clone(&now);
            Arc::new(move || now.load(Ordering::SeqCst))
        };
        let mut backend = KubeSandboxBackend::with_hooks(
            make_host_client(Arc::clone(&host), rt.handle()),
            rt.handle().clone(),
            KubeSandboxConfig {
                controller_namespace: "cupeler-system".into(),
                egress_canary: None,
            },
            make_scratch_factory(Arc::clone(&scratch)),
            clock,
        );

        let setup_started = |backend: &mut KubeSandboxBackend, assay_id: &str| {
            let req = sample_request(assay_id, sample_seed());
            let ns = req.sandbox_namespace.clone();
            backend.ensure_sandbox(req).expect("ensure");
            host.lock()
                .expect("lock")
                .pods
                .get_mut(&(ns.clone(), SCRATCH_APISERVER_POD_NAME.into()))
                .expect("api")["status"] = json!({
                "phase": "Running",
                "conditions": [{"type": "Ready", "status": "True"}]
            });
            let _ = backend.poll_sandbox(assay_id).expect("spawn shadow");
            host.lock()
                .expect("lock")
                .pods
                .get_mut(&(ns, "shadow-demo-op".into()))
                .expect("shadow")["status"] = json!({
                "phase": "Running",
                "containerStatuses": [{"name": "manager", "started": true, "containerID": "cid-1", "restartCount": 0, "state": {"running": {}}}]
            });
        };

        // Timing A: PATCH 500 at 179s returns retryable error; healthy LIST at 181s MUST return Failed, not TimedOut.
        setup_started(&mut backend, "assay-replay-a");
        now.store(1_179, Ordering::SeqCst);
        assert!(matches!(
            backend.poll_sandbox("assay-replay-a"),
            Err(SandboxError::Api(_))
        ));
        now.store(1_181, Ordering::SeqCst);
        assert!(matches!(
            backend.poll_sandbox("assay-replay-a").expect("failed at expiry"),
            ShadowPollStatus::Failed { reason }
                if reason.contains("apps/web") && reason.contains("unresolved")
        ));

        // Successful replay clears the tracked error so a subsequent deadline reports TimedOut.
        scratch
            .lock()
            .expect("lock")
            .internal_error_paths
            .remove(&patch_status_path);
        now.store(1_100, Ordering::SeqCst);
        assert_eq!(
            backend
                .poll_sandbox("assay-replay-a")
                .expect("replay succeeds"),
            ShadowPollStatus::Settling { elapsed_secs: 100 }
        );
        now.store(1_181, Ordering::SeqCst);
        assert_eq!(
            backend
                .poll_sandbox("assay-replay-a")
                .expect("timed out after cleared error"),
            ShadowPollStatus::TimedOut { elapsed_secs: 181 }
        );

        // Observed recovery (status already populated without another PATCH) also clears the error.
        {
            let mut st = scratch.lock().expect("lock");
            st.internal_error_paths.insert(patch_status_path.clone());
            st.objects.get_mut("/api/v1/services").expect("svcs")[0] = json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "web", "namespace": "apps", "resourceVersion": "1"}
            });
        }
        now.store(1_000, Ordering::SeqCst);
        setup_started(&mut backend, "assay-replay-recover");
        now.store(1_100, Ordering::SeqCst);
        assert!(matches!(
            backend.poll_sandbox("assay-replay-recover"),
            Err(SandboxError::Api(_))
        ));
        scratch
            .lock()
            .expect("lock")
            .objects
            .get_mut("/api/v1/services")
            .expect("svcs")[0] = json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "web", "namespace": "apps", "resourceVersion": "2"},
            "status": {"loadBalancer": {"ingress": [{"ip": "203.0.113.9"}]}}
        });
        now.store(1_181, Ordering::SeqCst);
        assert_eq!(
            backend
                .poll_sandbox("assay-replay-recover")
                .expect("timed out after observed recovery"),
            ShadowPollStatus::TimedOut { elapsed_secs: 181 }
        );

        // Timing B: same failed PATCH arriving at 181s on the first poll returns Failed directly.
        let now_b = Arc::new(AtomicU64::new(1_000));
        let host_b = Arc::new(Mutex::new(MockHostState::new()));
        let scratch_factory_b: ScratchClientFactory = {
            let now_b = Arc::clone(&now_b);
            let patch_status_path = patch_status_path.clone();
            Arc::new(move |_ns, _cfg| {
                let now_b = Arc::clone(&now_b);
                let patch_status_path = patch_status_path.clone();
                let svc = service_fn(move |req: Request<Body>| {
                    let now_b = Arc::clone(&now_b);
                    let patch_status_path = patch_status_path.clone();
                    async move {
                        let method = req.method().clone();
                        let path = req.uri().path().to_string();
                        if path == "/readyz" {
                            return Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Body::from(Bytes::from_static(b"ok")))
                                    .expect("ok"),
                            );
                        }
                        if method == "PATCH" && path == patch_status_path {
                            now_b.store(1_181, Ordering::SeqCst);
                            let (code, body) = status_err(500, "InternalError", &path);
                            return Ok::<_, std::convert::Infallible>(json_response(code, &body));
                        }
                        if path == "/api/v1/services" {
                            return Ok::<_, std::convert::Infallible>(json_response(
                                StatusCode::OK,
                                &json!({
                                    "apiVersion": "v1",
                                    "kind": "List",
                                    "items": [{
                                        "apiVersion": "v1",
                                        "kind": "Service",
                                        "metadata": {"name": "web", "namespace": "apps", "resourceVersion": "1"}
                                    }]
                                }),
                            ));
                        }
                        Ok::<_, std::convert::Infallible>(json_response(
                            StatusCode::OK,
                            &json!({"apiVersion": "v1", "kind": "List", "items": []}),
                        ))
                    }
                });
                Ok(kube::Client::new(svc, "default"))
            })
        };
        let clock_b: ClockFn = {
            let now_b = Arc::clone(&now_b);
            Arc::new(move || now_b.load(Ordering::SeqCst))
        };
        let mut backend_b = KubeSandboxBackend::with_hooks(
            make_host_client(Arc::clone(&host_b), rt.handle()),
            rt.handle().clone(),
            KubeSandboxConfig {
                controller_namespace: "cupeler-system".into(),
                egress_canary: None,
            },
            scratch_factory_b,
            clock_b,
        );
        let req_b = sample_request("assay-replay-b", sample_seed());
        let ns_b = req_b.sandbox_namespace.clone();
        backend_b.ensure_sandbox(req_b).expect("ensure b");
        host_b
            .lock()
            .expect("lock")
            .pods
            .get_mut(&(ns_b.clone(), SCRATCH_APISERVER_POD_NAME.into()))
            .expect("api b")["status"] = json!({
            "phase": "Running",
            "conditions": [{"type": "Ready", "status": "True"}]
        });
        let _ = backend_b.poll_sandbox("assay-replay-b").expect("spawn b");
        host_b
            .lock()
            .expect("lock")
            .pods
            .get_mut(&(ns_b, "shadow-demo-op".into()))
            .expect("shadow b")["status"] = json!({
            "phase": "Running",
            "containerStatuses": [{"name": "manager", "started": true, "containerID": "cid-b", "restartCount": 0, "state": {"running": {}}}]
        });
        now_b.store(1_179, Ordering::SeqCst);
        assert!(matches!(
            backend_b
                .poll_sandbox("assay-replay-b")
                .expect("failed directly at 181s"),
            ShadowPollStatus::Failed { reason }
                if reason.contains("scratch external status replay failed after 181s")
        ));
    }
}
