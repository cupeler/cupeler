//! Kubernetes CRD definitions (`cupeler.org/v1alpha1`) and shared assay
//! domain types for `cupeler`.

use std::collections::BTreeMap;
use std::fmt;

use kube::CustomResource;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

fn default_true() -> bool {
    true
}

fn default_target_api_version() -> String {
    "apps/v1".to_string()
}

fn default_target_kind() -> String {
    "Deployment".to_string()
}

fn default_schedule_interval_seconds() -> u64 {
    300
}

fn default_prod_quiet_period_seconds() -> u64 {
    30
}

fn default_oracle_quiet_period_seconds() -> u64 {
    15
}

fn default_max_settle_timeout_seconds() -> u64 {
    180
}

fn default_apiserver_image() -> String {
    "registry.k8s.io/kube-apiserver:v1.33.0".to_string()
}

fn default_kine_image() -> String {
    "rancher/kine:v0.13.6".to_string()
}

fn default_pause_annotation() -> String {
    "cupeler.org/paused".to_string()
}

/// Identifies a Kubernetes Group-Version-Resource tuple.
#[derive(
    Deserialize, Serialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, JsonSchema,
)]
#[serde(rename_all = "camelCase")]
pub struct GvrSelector {
    /// API group (empty string `""` for the core `v1` group).
    #[serde(default)]
    pub group: String,
    /// API version (for example `"v1"` or `"v1alpha1"`).
    pub version: String,
    /// Plural resource name (for example `"services"` or `"tcproutes"`).
    pub resource: String,
}

impl GvrSelector {
    /// Constructs a core-group (`""`) [`GvrSelector`].
    #[must_use]
    pub fn core(version: impl Into<String>, resource: impl Into<String>) -> Self {
        Self {
            group: String::new(),
            version: version.into(),
            resource: resource.into(),
        }
    }

    /// Constructs a named-group [`GvrSelector`].
    #[must_use]
    pub fn new(
        group: impl Into<String>,
        version: impl Into<String>,
        resource: impl Into<String>,
    ) -> Self {
        Self {
            group: group.into(),
            version: version.into(),
            resource: resource.into(),
        }
    }

    /// Returns the Kubernetes `apiVersion` string (`"v1"` or `"<group>/<version>"`).
    #[must_use]
    pub fn api_version(&self) -> String {
        if self.group.is_empty() {
            self.version.clone()
        } else {
            format!("{}/{}", self.group, self.version)
        }
    }
}

impl fmt::Display for GvrSelector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.group.is_empty() {
            write!(f, "core/{}/{}", self.version, self.resource)
        } else {
            write!(f, "{}/{}/{}", self.group, self.version, self.resource)
        }
    }
}

/// Unique Kubernetes object address in a cluster snapshot.
#[derive(
    Deserialize, Serialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, JsonSchema,
)]
#[serde(rename_all = "camelCase")]
pub struct ObjectKey {
    /// Group-Version-Resource of the object.
    pub gvr: GvrSelector,
    /// Object namespace, or `None` for cluster-scoped objects.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// Object `metadata.name`.
    pub name: String,
}

impl ObjectKey {
    /// Constructs a namespaced [`ObjectKey`].
    #[must_use]
    pub fn namespaced(
        gvr: GvrSelector,
        namespace: impl Into<String>,
        name: impl Into<String>,
    ) -> Self {
        Self {
            gvr,
            namespace: Some(namespace.into()),
            name: name.into(),
        }
    }

    /// Constructs a cluster-scoped [`ObjectKey`].
    #[must_use]
    pub fn cluster(gvr: GvrSelector, name: impl Into<String>) -> Self {
        Self {
            gvr,
            namespace: None,
            name: name.into(),
        }
    }
}

impl fmt::Display for ObjectKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.namespace {
            Some(ns) => write!(f, "{}:{}/{}", self.gvr, ns, self.name),
            None => write!(f, "{}:{}", self.gvr, self.name),
        }
    }
}

/// Reference to the target controller workload being assayed.
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct TargetRef {
    /// Target `apiVersion` (defaults to `"apps/v1"`).
    #[serde(default = "default_target_api_version")]
    pub api_version: String,
    /// Target `kind` (defaults to `"Deployment"`).
    #[serde(default = "default_target_kind")]
    pub kind: String,
    /// Target workload `metadata.name`.
    pub name: String,
    /// Target workload namespace; defaults to the `Cupel` object's namespace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
}

/// Operating mode of a [`Cupel`].
#[derive(Deserialize, Serialize, Clone, Copy, Debug, Default, PartialEq, Eq, JsonSchema)]
pub enum AssayMode {
    /// Report divergences and recommended remediation without mutating prod.
    #[default]
    Audit,
    /// Automatically bounce, fence-scrub-restart, or circuit-break on drift.
    Remediate,
}

/// Selector for unowned children or durable recovery-evidence objects.
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChildSelector {
    /// Resource type to match.
    pub gvr: GvrSelector,
    /// Optional label equality filters; empty matches all objects of `gvr`.
    #[serde(default)]
    pub match_labels: BTreeMap<String, String>,
    /// Optional namespace filter (`None` matches any namespace).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
}

/// Strip strategy used by a [`StatusStripRule`].
#[derive(Deserialize, Serialize, Clone, Copy, Debug, Default, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum StatusStripKind {
    /// Strip the entire `.status` object on matching resources.
    #[default]
    WholeStatus,
    /// Strip only elements where `field == value` inside `slice_path`.
    SharedSliceByField,
}

/// Rule defining how controller-owned `.status` is stripped from oracle seeds.
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct StatusStripRule {
    /// Strip strategy (`wholeStatus` or `sharedSliceByField`).
    #[serde(default)]
    pub kind: StatusStripKind,
    /// Target Group-Version-Resource whose `.status` is stripped.
    pub gvr: GvrSelector,
    /// Path segments from object root to the slice (e.g. `["status", "parents"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slice_path: Vec<String>,
    /// Field name inside each array element (e.g. `"controllerName"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// Expected field string value owned by the target controller.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

impl StatusStripRule {
    /// Constructs a [`StatusStripRule`] stripping all of `.status` on `gvr`.
    #[must_use]
    pub fn whole_status(gvr: GvrSelector) -> Self {
        Self {
            kind: StatusStripKind::WholeStatus,
            gvr,
            slice_path: Vec::new(),
            field: None,
            value: None,
        }
    }

    /// Constructs a [`StatusStripRule`] stripping elements matching `field == value`
    /// inside `slice_path` on `gvr`.
    #[must_use]
    pub fn shared_slice_by_field(
        gvr: GvrSelector,
        slice_path: Vec<String>,
        field: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        Self {
            kind: StatusStripKind::SharedSliceByField,
            gvr,
            slice_path,
            field: Some(field.into()),
            value: Some(value.into()),
        }
    }
}

/// Auto-discovery and explicit input/output/child policy.
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveryPolicy {
    /// Derive candidate inputs and outputs from the target `ServiceAccount` RBAC.
    #[serde(default = "default_true")]
    pub auto_rbac: bool,
    /// Additional `metadata.managedFields[].manager` names owned by this target.
    #[serde(default)]
    pub field_managers: Vec<String>,
    /// Controller names (e.g. GatewayClass `controllerName`) owned by this target.
    #[serde(default)]
    pub controller_names: Vec<String>,
    /// Extra watched input GVRs to snapshot and seed.
    #[serde(default)]
    pub extra_input_gvrs: Vec<GvrSelector>,
    /// Extra output GVRs managed by the target controller.
    #[serde(default)]
    pub extra_output_gvrs: Vec<GvrSelector>,
    /// Selectors for unowned child objects (e.g. cross-namespace Secrets/PVCs).
    #[serde(default)]
    pub extra_child_selectors: Vec<ChildSelector>,
    /// Provisioned objects kept as existence/ownership shells (`uid` +
    /// `ownerReferences`) with `.spec`/`.status` stripped (MIP-0003 §2.3).
    #[serde(default)]
    pub recovery_evidence: Vec<ChildSelector>,
}

impl Default for DiscoveryPolicy {
    fn default() -> Self {
        Self {
            auto_rbac: true,
            field_managers: Vec::new(),
            controller_names: Vec::new(),
            extra_input_gvrs: Vec::new(),
            extra_output_gvrs: Vec::new(),
            extra_child_selectors: Vec::new(),
            recovery_evidence: Vec::new(),
        }
    }
}

/// Describes an environment-owned `.status` subtree to replay onto scratch objects.
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ExternalStatusRule {
    /// Target child/input resource (e.g. core `v1/services`).
    pub gvr: GvrSelector,
    /// Paths under `.status` to copy from the prod snapshot (e.g. `[["loadBalancer"]]`).
    #[serde(default)]
    pub status_paths: Vec<Vec<String>>,
}

/// Policy for replaying external controller `.status` in the scratch sandbox.
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReplayExternalStatusPolicy {
    /// Enable external `.status` replay from prod snapshots into the sandbox.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Explicit rules mapping resource GVRs to environment-owned `.status` subtrees.
    #[serde(default)]
    pub rules: Vec<ExternalStatusRule>,
}

impl Default for ReplayExternalStatusPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            rules: Vec::new(),
        }
    }
}

/// Overrides applied when cloning the target operator Pod into the sandbox.
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct PodOverrides {
    /// Strip `--leader-elect` / `--enable-leader-election` flags so the
    /// shadow pod reconciles immediately without waiting on Lease TTLs.
    #[serde(default = "default_true")]
    pub strip_leader_elect_flags: bool,
    /// Additional container arguments appended to the shadow operator container.
    #[serde(default)]
    pub extra_args: Vec<String>,
    /// Argument prefixes removed before appending `extra_args`.
    #[serde(default)]
    pub remove_args_prefixes: Vec<String>,
    /// Extra or overridden environment variables for the shadow pod.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

impl Default for PodOverrides {
    fn default() -> Self {
        Self {
            strip_leader_elect_flags: true,
            extra_args: Vec::new(),
            remove_args_prefixes: Vec::new(),
            env: BTreeMap::new(),
        }
    }
}

/// Container images used when booting an ephemeral scratch control plane.
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SandboxImages {
    /// Disposable `kube-apiserver` image.
    #[serde(default = "default_apiserver_image")]
    pub apiserver_image: String,
    /// Lightweight `kine` SQLite-backed etcd shim image.
    #[serde(default = "default_kine_image")]
    pub kine_image: String,
}

impl Default for SandboxImages {
    fn default() -> Self {
        Self {
            apiserver_image: default_apiserver_image(),
            kine_image: default_kine_image(),
        }
    }
}

/// Guarded auto-remediation configuration when `mode == AssayMode::Remediate`.
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct RemediationPolicy {
    /// Annotation placed on the target workload while fencing or circuit-breaking.
    #[serde(default = "default_pause_annotation")]
    pub pause_annotation: String,
    /// Allow scaling target replicas to `0` on multi-controller SSA write wars.
    #[serde(default = "default_true")]
    pub allow_scale_to_zero_circuit_break: bool,
}

impl Default for RemediationPolicy {
    fn default() -> Self {
        Self {
            pause_annotation: default_pause_annotation(),
            allow_scale_to_zero_circuit_break: true,
        }
    }
}

/// Desired specification of a [`Cupel`] clean-start assay.
#[derive(CustomResource, Deserialize, Serialize, Clone, Debug, PartialEq, Eq, JsonSchema)]
#[kube(
    group = "cupeler.org",
    version = "v1alpha1",
    kind = "Cupel",
    plural = "cupels",
    shortname = "cpl",
    derive = "PartialEq",
    namespaced,
    status = "CupelStatus"
)]
#[serde(rename_all = "camelCase")]
pub struct CupelSpec {
    /// Controller workload to assay.
    pub target_ref: TargetRef,
    /// Audit-only or guarded auto-remediation mode.
    #[serde(default)]
    pub mode: AssayMode,
    /// Interval between periodic assays once converged.
    #[serde(default = "default_schedule_interval_seconds")]
    pub schedule_interval_seconds: u64,
    /// Required quiet window in prod before snapshotting inputs.
    #[serde(default = "default_prod_quiet_period_seconds")]
    pub prod_quiet_period_seconds: u64,
    /// Required quiet window in the scratch apiserver before diffing.
    #[serde(default = "default_oracle_quiet_period_seconds")]
    pub oracle_quiet_period_seconds: u64,
    /// Upper bound for shadow convergence before flagging a liveness bug.
    #[serde(default = "default_max_settle_timeout_seconds")]
    pub max_settle_timeout_seconds: u64,
    /// Auto-discovery and child/evidence selection policy.
    #[serde(default)]
    pub discovery: DiscoveryPolicy,
    /// Rules for stripping controller-owned `.status` from oracle seeds.
    #[serde(default)]
    pub status_strip: Vec<StatusStripRule>,
    /// Policy for replaying environment-owned `.status` inside the sandbox.
    #[serde(default)]
    pub replay_external_status: ReplayExternalStatusPolicy,
    /// Overrides applied when running the cloned shadow operator Pod.
    #[serde(default)]
    pub pod_overrides: PodOverrides,
    /// Container images used for the disposable scratch control plane.
    #[serde(default)]
    pub sandbox: SandboxImages,
    /// Guarded remediation parameters when `mode == Remediate`.
    #[serde(default)]
    pub remediation: RemediationPolicy,
}

/// High-level lifecycle phase of a [`Cupel`].
#[derive(
    Deserialize, Serialize, Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, JsonSchema,
)]
pub enum CupelPhase {
    /// Newly created or awaiting initial discovery.
    #[default]
    Pending,
    /// Waiting for production objects to settle for `prodQuietPeriodSeconds`.
    WaitingProdQuiescent,
    /// Scratch control plane and shadow operator Pod are settling.
    RunningShadow,
    /// Prod and clean-start shadow observables agree.
    Converged,
    /// Prod and clean-start shadow observables differ.
    Diverged,
    /// Prod exhibits write churn without `metadata.generation` advance.
    Oscillating,
    /// Actively fencing, scrubbing stale state, and restarting target pods.
    Remediating,
    /// Target workload was circuit-broken due to an unresolved write war.
    CircuitBroken,
}

/// Outcome verdict of a completed clean-start assay.
#[derive(
    Deserialize, Serialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, JsonSchema,
)]
pub enum AssayVerdict {
    /// Clean-start shadow converged to the exact canonical prod observable.
    Pass,
    /// Clean-start shadow diverged from prod.
    Diverged,
    /// Prod did not settle due to hot-loop or multi-controller write war.
    Oscillating,
    /// Shadow operator failed to settle within `maxSettleTimeoutSeconds`.
    ShadowTimedOut,
}

/// Classification of detected reconciliation drift.
#[derive(
    Deserialize, Serialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, JsonSchema,
)]
pub enum DriftClass {
    /// Prod is missing objects/status that a cold start produces; safe to bounce.
    InMemoryOrMissedEventDrift,
    /// Prod retains leaked children or stale `.status`; requires fence -> scrub -> restart.
    StaleStateOrOrphanedChildren,
    /// Persistent write churn without spec change; requires circuit-breaking.
    WriteWarOrHotLoop,
}

/// Kind of per-object divergence between prod and shadow observables.
#[derive(
    Deserialize, Serialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, JsonSchema,
)]
pub enum DivergenceKind {
    /// Object exists in prod outputs but was not recreated by clean shadow.
    MissingInShadow,
    /// Object was created by clean shadow but is missing in prod.
    UnexpectedInShadow,
    /// Provisioned object `.spec` differs between prod and shadow.
    SpecMismatch,
    /// Controller-owned `.status` differs between prod and shadow.
    StatusMismatch,
}

/// Concrete divergence entry reported in [`AssaySummary`].
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ResourceDivergence {
    /// Divergent object key.
    pub key: ObjectKey,
    /// Classification of the mismatch.
    pub kind: DivergenceKind,
    /// Human-readable diagnostic summary.
    pub detail: String,
}

/// Remediation strategy recommended or executed for a [`Cupel`].
#[derive(
    Deserialize, Serialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, JsonSchema,
)]
pub enum RemediationActionKind {
    /// No action needed.
    None,
    /// Restart target controller pods to rebuild in-memory state.
    BounceController,
    /// Fence controller -> scrub stale `.status`/orphans -> unfence and restart.
    FenceScrubRestart,
    /// Apply pause annotation and scale target to 0 on write wars.
    CircuitBreak,
}

/// Durable metadata describing an in-flight scratch assay.
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ActiveAssayStatus {
    /// Deterministic identifier for the running assay.
    pub assay_id: String,
    /// Isolated namespace hosting the scratch `kube-apiserver` and shadow Pod.
    pub sandbox_namespace: String,
    /// `Cupel.metadata.generation` when this assay started.
    pub started_generation: i64,
    /// True once remediation fencing/scrubbing has begun for this assay.
    #[serde(default)]
    pub remediating: bool,
}

/// Summary of the most recently completed assay.
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AssaySummary {
    /// Identifier of the completed assay.
    pub assay_id: String,
    /// `Cupel.metadata.generation` evaluated.
    pub generation: i64,
    /// Overall assay verdict.
    pub verdict: AssayVerdict,
    /// Drift classification when `verdict != Pass`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drift_class: Option<DriftClass>,
    /// Recommended or executed remediation action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_action: Option<RemediationActionKind>,
    /// Per-resource mismatches discovered during diffing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub divergences: Vec<ResourceDivergence>,
    /// Optional human-readable summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Kubernetes-style status condition on a [`Cupel`].
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CupelCondition {
    /// Condition type (for example `"Converged"` or `"Ready"`).
    pub r#type: String,
    /// `"True"`, `"False"`, or `"Unknown"`.
    pub status: String,
    /// CamelCase programmatic reason.
    pub reason: String,
    /// Human-readable message.
    pub message: String,
    /// `metadata.generation` observed when setting the condition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_generation: Option<i64>,
}

/// Observed status of a [`Cupel`].
#[derive(Deserialize, Serialize, Clone, Debug, Default, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CupelStatus {
    /// Most recent `metadata.generation` processed by `cupeler`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_generation: Option<i64>,
    /// Current controller lifecycle phase.
    #[serde(default)]
    pub phase: CupelPhase,
    /// Durable state for an active scratch sandbox assay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_assay: Option<ActiveAssayStatus>,
    /// Result of the most recently finished assay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_assay: Option<AssaySummary>,
    /// Standard condition entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditions: Vec<CupelCondition>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use kube::CustomResourceExt;

    #[test]
    fn crd_metadata_and_schema_are_valid() {
        let crd = Cupel::crd();
        assert_eq!(crd.metadata.name.as_deref(), Some("cupels.cupeler.org"));
        assert_eq!(crd.spec.group, "cupeler.org");
        assert_eq!(crd.spec.names.kind, "Cupel");
        assert_eq!(crd.spec.names.plural, "cupels");
        assert_eq!(
            crd.spec.names.short_names.as_deref(),
            Some(&["cpl".to_string()][..])
        );
        assert_eq!(crd.spec.scope, "Namespaced");
        assert_eq!(crd.spec.versions.len(), 1);
        assert_eq!(crd.spec.versions[0].name, "v1alpha1");
        assert!(
            crd.spec.versions[0]
                .subresources
                .as_ref()
                .and_then(|s| s.status.as_ref())
                .is_some()
        );
        let schema_json = serde_json::to_string(&crd).expect("CRD JSON serializes cleanly");
        assert!(schema_json.contains("sharedSliceByField"));
    }

    #[test]
    fn minimal_yaml_applies_sensible_defaults() {
        let yaml = r#"
apiVersion: cupeler.org/v1alpha1
kind: Cupel
metadata:
  name: minkgw
  namespace: minkgw-system
spec:
  targetRef:
    name: minkgw-controller
"#;
        let cupel: Cupel = serde_yaml_ng::from_str(yaml).expect("valid Cupel YAML");
        assert_eq!(cupel.spec.target_ref.api_version, "apps/v1");
        assert_eq!(cupel.spec.target_ref.kind, "Deployment");
        assert_eq!(cupel.spec.target_ref.name, "minkgw-controller");
        assert_eq!(cupel.spec.mode, AssayMode::Audit);
        assert_eq!(cupel.spec.schedule_interval_seconds, 300);
        assert_eq!(cupel.spec.prod_quiet_period_seconds, 30);
        assert_eq!(cupel.spec.oracle_quiet_period_seconds, 15);
        assert_eq!(cupel.spec.max_settle_timeout_seconds, 180);
        assert!(cupel.spec.discovery.auto_rbac);
        assert!(cupel.spec.replay_external_status.enabled);
        assert!(cupel.spec.pod_overrides.strip_leader_elect_flags);
        assert!(cupel.spec.remediation.allow_scale_to_zero_circuit_break);
        assert_eq!(
            cupel.spec.remediation.pause_annotation,
            "cupeler.org/paused"
        );

        let json_roundtrip: Cupel =
            serde_json::from_value(serde_json::to_value(&cupel).expect("serialize"))
                .expect("deserialize");
        assert_eq!(cupel, json_roundtrip);
    }

    #[test]
    fn gvr_and_object_key_formatting() {
        let core_svc = GvrSelector::core("v1", "services");
        assert_eq!(core_svc.api_version(), "v1");
        assert_eq!(core_svc.to_string(), "core/v1/services");

        let tcp_route = GvrSelector::new("gateway.networking.k8s.io", "v1", "tcproutes");
        assert_eq!(tcp_route.api_version(), "gateway.networking.k8s.io/v1");
        assert_eq!(
            tcp_route.to_string(),
            "gateway.networking.k8s.io/v1/tcproutes"
        );

        let namespaced_key = ObjectKey::namespaced(core_svc, "apps", "backend");
        assert_eq!(namespaced_key.to_string(), "core/v1/services:apps/backend");

        let cluster_key = ObjectKey::cluster(GvrSelector::core("v1", "namespaces"), "apps");
        assert_eq!(cluster_key.to_string(), "core/v1/namespaces:apps");
    }

    #[test]
    fn status_strip_and_default_structs_roundtrip() {
        let yaml = r#"
targetRef:
  name: op
mode: Remediate
statusStrip:
  - kind: wholeStatus
    gvr:
      group: example.io
      version: v1alpha1
      resource: widgets
  - kind: sharedSliceByField
    gvr:
      group: gateway.networking.k8s.io
      version: v1
      resource: tcproutes
    slicePath: ["status", "parents"]
    field: controllerName
    value: example.io/gw
"#;
        let spec: CupelSpec = serde_yaml_ng::from_str(yaml).expect("valid spec");
        assert_eq!(spec.mode, AssayMode::Remediate);
        assert_eq!(spec.status_strip.len(), 2);
        assert_eq!(CupelStatus::default().phase, CupelPhase::Pending);
        assert_eq!(SandboxImages::default().kine_image, "rancher/kine:v0.13.6");
        assert_eq!(DiscoveryPolicy::default(), spec.discovery);
        assert_eq!(
            ReplayExternalStatusPolicy::default(),
            spec.replay_external_status
        );
        assert_eq!(PodOverrides::default(), spec.pod_overrides);
        assert_eq!(RemediationPolicy::default(), spec.remediation);
    }
}
