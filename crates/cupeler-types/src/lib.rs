//! Kubernetes CRD definitions (`cupeler.org/v1alpha1`) and shared assay
//! domain types for `cupeler`.

use std::collections::BTreeMap;
use std::fmt;

use k8s_openapi::apimachinery::pkg::apis::meta::v1::Condition;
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

/// Maximum supported `spec.prodQuietPeriodSeconds` (1 hour), bounding active
/// observation-cache residency while supporting long production quiet windows.
pub const MAX_PROD_QUIET_PERIOD_SECONDS: u64 = 3_600;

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

fn default_max_remediation_attempts() -> u32 {
    1
}

fn default_max_scrub_ops() -> usize {
    10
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

    /// Validates that `version` and `resource` are non-empty, appending any
    /// diagnostic scoped to `field_path` into `errors`.
    pub fn validate(&self, field_path: &str, errors: &mut Vec<String>) {
        if self.version.trim().is_empty() || self.resource.trim().is_empty() {
            errors.push(format!(
                "{field_path} requires non-empty version and resource"
            ));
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

/// Annotation stamped onto scratch-only synthesized prerequisite resources
/// (such as `<namespace>/default` `ServiceAccount`s seeded into `kine` so Pod
/// admission works without copying production credentials).
pub const SCRATCH_SYNTHESIZED_ANNOTATION: &str = "cupeler.org/scratch-synthesized";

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

impl TargetRef {
    /// Returns `true` when this reference targets a supported non-empty
    /// `apps/v1` `Deployment`.
    #[must_use]
    pub fn is_supported_deployment(&self) -> bool {
        self.api_version == "apps/v1" && self.kind == "Deployment" && !self.name.trim().is_empty()
    }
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
#[derive(
    Deserialize, Serialize, Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, JsonSchema,
)]
pub enum StatusStripKind {
    /// Strip the entire `.status` object on matching resources.
    #[default]
    WholeStatus,
    /// Strip only elements where `field == value` inside `slice_path`.
    SharedSliceByField,
}

/// Rule defining how controller-owned `.status` is stripped from oracle seeds.
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct StatusStripRule {
    /// Strip strategy (`WholeStatus` or `SharedSliceByField`).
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
    /// Explicit container name to clone from `spec.template.spec.containers`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_name: Option<String>,
    /// Allowlisted environment variable names (plain values only) copied from
    /// the production container; all other env vars are stripped by default.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_env_names: Vec<String>,
    /// Allowlisted volume names copied from the production Pod template; all
    /// other volumes and mounts are stripped by default.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_volume_names: Vec<String>,
    /// Explicit `imagePullSecrets` names copied onto the shadow Pod; none are
    /// inherited from the production Deployment by default.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub image_pull_secrets: Vec<String>,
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
            container_name: None,
            allowed_env_names: Vec::new(),
            allowed_volume_names: Vec::new(),
            image_pull_secrets: Vec::new(),
            strip_leader_elect_flags: true,
            extra_args: Vec::new(),
            remove_args_prefixes: Vec::new(),
            env: BTreeMap::new(),
        }
    }
}

/// JSON path ignored during canonical observable comparisons (e.g. webhook-injected fields).
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct IgnorePathRule {
    /// Optional resource filter (`None` applies to all resources).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gvr: Option<GvrSelector>,
    /// Path segments from the object root (e.g. `["metadata", "annotations", "sidecar.istio.io/status"]`).
    pub path: Vec<String>,
}

/// Observable diffing customization rules.
#[derive(Deserialize, Serialize, Clone, Debug, Default, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct DiffPolicy {
    /// Additional object field paths ignored when comparing child observables.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignore_paths: Vec<IgnorePathRule>,
    /// Additional volatile condition timestamp keys ignored under `.status`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_volatile_status_keys: Vec<String>,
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
    /// Maximum consecutive divergence remediation attempts for a single spec
    /// generation before backing off in `Diverged`.
    #[serde(default = "default_max_remediation_attempts")]
    #[schemars(range(min = 1))]
    pub max_remediation_attempts: u32,
    /// Blast-radius cap on the maximum number of scrub operations per assay.
    #[serde(default = "default_max_scrub_ops")]
    #[schemars(range(min = 1))]
    pub max_scrub_ops: usize,
}

impl Default for RemediationPolicy {
    fn default() -> Self {
        Self {
            pause_annotation: default_pause_annotation(),
            allow_scale_to_zero_circuit_break: true,
            max_remediation_attempts: default_max_remediation_attempts(),
            max_scrub_ops: default_max_scrub_ops(),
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
    status = "CupelStatus",
    printcolumn = r#"{"name":"Mode","type":"string","jsonPath":".spec.mode"}"#,
    printcolumn = r#"{"name":"Phase","type":"string","jsonPath":".status.phase"}"#,
    printcolumn = r#"{"name":"Verdict","type":"string","jsonPath":".status.lastAssay.verdict"}"#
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
    /// Required quiet window in prod before snapshotting inputs (`1..=3600`).
    #[serde(default = "default_prod_quiet_period_seconds")]
    #[schemars(range(min = 1, max = 3600))]
    pub prod_quiet_period_seconds: u64,
    /// Required quiet window in the scratch apiserver before diffing.
    #[serde(default = "default_oracle_quiet_period_seconds")]
    #[schemars(range(min = 1))]
    pub oracle_quiet_period_seconds: u64,
    /// Upper bound for shadow convergence before flagging a liveness bug, and
    /// for target `Deployment` rollout waits before transitioning to
    /// `Inconclusive` (`TargetUnavailable`).
    #[serde(default = "default_max_settle_timeout_seconds")]
    #[schemars(range(min = 1))]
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
    /// Observable diff customization rules (ignore paths & extra volatile status keys).
    #[serde(default)]
    pub diff: DiffPolicy,
    /// Container images used for the disposable scratch control plane.
    #[serde(default)]
    pub sandbox: SandboxImages,
    /// Guarded remediation parameters when `mode == Remediate`.
    #[serde(default)]
    pub remediation: RemediationPolicy,
}

impl CupelSpec {
    /// Validates semantic constraints not expressible in pure JSON types.
    pub fn validate(&self, cupel_namespace: Option<&str>) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();

        if self.target_ref.api_version != "apps/v1" {
            errors.push(format!(
                "spec.targetRef.apiVersion must be `apps/v1`, got `{}`",
                self.target_ref.api_version
            ));
        }
        if self.target_ref.kind != "Deployment" {
            errors.push(format!(
                "spec.targetRef.kind must be `Deployment`, got `{}`",
                self.target_ref.kind
            ));
        }
        if self.target_ref.name.trim().is_empty() {
            errors.push("spec.targetRef.name must not be empty".into());
        }
        if let Some(target_ns) = &self.target_ref.namespace {
            if target_ns.trim().is_empty() {
                errors.push("spec.targetRef.namespace must not be empty when specified".into());
            } else if let Some(cns) = cupel_namespace
                && target_ns != cns
            {
                errors.push(format!(
                    "spec.targetRef.namespace `{target_ns}` must match Cupel namespace `{cns}`"
                ));
            }
        }

        if self.prod_quiet_period_seconds == 0 {
            errors.push("spec.prodQuietPeriodSeconds must be >= 1".into());
        } else if self.prod_quiet_period_seconds > MAX_PROD_QUIET_PERIOD_SECONDS {
            errors.push(format!(
                "spec.prodQuietPeriodSeconds must be <= {MAX_PROD_QUIET_PERIOD_SECONDS}"
            ));
        }
        if self.oracle_quiet_period_seconds == 0 {
            errors.push("spec.oracleQuietPeriodSeconds must be >= 1".into());
        }
        if self.max_settle_timeout_seconds == 0 {
            errors.push("spec.maxSettleTimeoutSeconds must be >= 1".into());
        }
        if self.max_settle_timeout_seconds < self.oracle_quiet_period_seconds {
            errors.push(
                "spec.maxSettleTimeoutSeconds must be >= spec.oracleQuietPeriodSeconds".into(),
            );
        }

        if self.remediation.pause_annotation.trim().is_empty() {
            errors.push("spec.remediation.pauseAnnotation must not be empty".into());
        }
        if self.remediation.max_remediation_attempts == 0 {
            errors.push("spec.remediation.maxRemediationAttempts must be >= 1".into());
        }
        if self.remediation.max_scrub_ops == 0 {
            errors.push("spec.remediation.maxScrubOps must be >= 1".into());
        }

        if self.sandbox.apiserver_image.trim().is_empty() {
            errors.push("spec.sandbox.apiserverImage must not be empty".into());
        }
        if self.sandbox.kine_image.trim().is_empty() {
            errors.push("spec.sandbox.kineImage must not be empty".into());
        }

        for (i, gvr) in self.discovery.extra_input_gvrs.iter().enumerate() {
            gvr.validate(&format!("spec.discovery.extraInputGvrs[{i}]"), &mut errors);
        }
        for (i, gvr) in self.discovery.extra_output_gvrs.iter().enumerate() {
            gvr.validate(&format!("spec.discovery.extraOutputGvrs[{i}]"), &mut errors);
        }
        for (i, sel) in self.discovery.extra_child_selectors.iter().enumerate() {
            sel.gvr.validate(
                &format!("spec.discovery.extraChildSelectors[{i}].gvr"),
                &mut errors,
            );
        }
        for (i, sel) in self.discovery.recovery_evidence.iter().enumerate() {
            sel.gvr.validate(
                &format!("spec.discovery.recoveryEvidence[{i}].gvr"),
                &mut errors,
            );
        }

        for (i, rule) in self.status_strip.iter().enumerate() {
            rule.gvr
                .validate(&format!("spec.statusStrip[{i}].gvr"), &mut errors);
            match rule.kind {
                StatusStripKind::WholeStatus => {
                    if !rule.slice_path.is_empty() || rule.field.is_some() || rule.value.is_some() {
                        errors.push(format!(
                            "spec.statusStrip[{i}] with WholeStatus must omit slicePath, field, and value"
                        ));
                    }
                }
                StatusStripKind::SharedSliceByField => {
                    if rule.slice_path.len() < 2
                        || rule.slice_path[0] != "status"
                        || rule.slice_path.iter().any(|seg| seg.trim().is_empty())
                    {
                        errors.push(format!(
                            "spec.statusStrip[{i}].slicePath must start with `status` and have >= 2 non-empty segments"
                        ));
                    }
                    if rule.field.as_deref().is_none_or(|f| f.trim().is_empty()) {
                        errors.push(format!(
                            "spec.statusStrip[{i}].field must be non-empty for SharedSliceByField"
                        ));
                    }
                    if rule.value.as_deref().is_none_or(|v| v.trim().is_empty()) {
                        errors.push(format!(
                            "spec.statusStrip[{i}].value must be non-empty for SharedSliceByField"
                        ));
                    }
                }
            }
        }

        for (i, rule) in self.diff.ignore_paths.iter().enumerate() {
            if rule.path.is_empty() || rule.path.iter().any(|s| s.trim().is_empty()) {
                errors.push(format!(
                    "spec.diff.ignorePaths[{i}].path must contain non-empty path segments"
                ));
            }
            if let Some(gvr) = &rule.gvr {
                gvr.validate(&format!("spec.diff.ignorePaths[{i}].gvr"), &mut errors);
            }
        }

        for (i, rule) in self.replay_external_status.rules.iter().enumerate() {
            rule.gvr.validate(
                &format!("spec.replayExternalStatus.rules[{i}].gvr"),
                &mut errors,
            );
            for (j, path) in rule.status_paths.iter().enumerate() {
                if path.is_empty() || path.iter().any(|s| s.trim().is_empty()) {
                    errors.push(format!(
                        "spec.replayExternalStatus.rules[{i}].statusPaths[{j}] entries must be non-empty"
                    ));
                } else if path[0] == "status" {
                    errors.push(format!(
                        "spec.replayExternalStatus.rules[{i}].statusPaths[{j}] must be relative to `.status` and not start with `status`"
                    ));
                }
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }
}

impl Cupel {
    /// Validates semantic rules for this [`Cupel`] relative to its `metadata.namespace`.
    pub fn validate(&self) -> Result<(), Vec<String>> {
        self.spec.validate(self.metadata.namespace.as_deref())
    }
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
    /// Assay could not produce a comparison result (for example due to invalid
    /// spec, missing target, incomplete/unauthorized discovery, sandbox failure,
    /// or repeated input snapshot churn).
    Inconclusive,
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
    /// Scratch sandbox failed to provision, enforce egress lockdown, or start cleanly.
    SandboxFailed,
    /// Assay aborted without a comparison result because cluster inputs or
    /// target rollout kept changing across consecutive attempts.
    Inconclusive,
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
    /// Specific [`StatusStripRule`]s whose slices diverged (for `StatusMismatch`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mismatched_status_rules: Vec<StatusStripRule>,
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
    /// Monotonic `assayRunCounter` value allocated when starting this assay.
    #[serde(default)]
    pub run_seq: u64,
    /// Isolated namespace hosting the scratch `kube-apiserver` and shadow Pod.
    pub sandbox_namespace: String,
    /// `Cupel.metadata.generation` when this assay started.
    pub started_generation: i64,
    /// Target controller Deployment UID captured when this assay started.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target_uid: String,
    /// Target controller Deployment `metadata.generation` when this assay started.
    #[serde(default)]
    pub target_generation: i64,
    /// Deterministic digest of the sanitized oracle seed used to start this assay.
    #[serde(default)]
    pub snapshot_digest: String,
    /// Confirmed field manager names active when computing `snapshot_digest`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub confirmed_field_managers: Vec<String>,
}

/// Durable identity of the production workload currently holding a `cupeler` fence
/// or circuit-breaker latch, enabling cleanup even after `spec.targetRef` edits.
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ActiveTargetLock {
    /// Namespace of the fenced or circuit-broken target workload.
    pub target_namespace: String,
    /// Workload reference recorded when acquiring the lock.
    pub target_ref: TargetRef,
    /// Pause annotation key applied to the locked workload.
    pub pause_annotation: String,
}

/// Maximum number of per-resource divergence entries persisted in [`AssaySummary`]
/// so status updates stay safely below etcd's object size limit.
pub const MAX_REPORTED_DIVERGENCES: usize = 50;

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
    /// Sample of per-resource mismatches discovered during diffing (capped at [`MAX_REPORTED_DIVERGENCES`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub divergences: Vec<ResourceDivergence>,
    /// Total count of detected divergences before status truncation.
    #[serde(default)]
    pub total_divergences: usize,
    /// Number of divergences omitted from `divergences` due to status size capping.
    #[serde(default)]
    pub truncated_divergences: usize,
    /// Breakdown of detected divergences grouped by [`DivergenceKind`].
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub divergence_counts_by_kind: BTreeMap<DivergenceKind, usize>,
    /// Optional human-readable summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl AssaySummary {
    /// Constructs a size-bounded [`AssaySummary`], capping `divergences` at
    /// [`MAX_REPORTED_DIVERGENCES`] while recording total and per-kind counts.
    #[must_use]
    pub fn new(
        assay_id: impl Into<String>,
        generation: i64,
        verdict: AssayVerdict,
        drift_class: Option<DriftClass>,
        recommended_action: Option<RemediationActionKind>,
        all_divergences: Vec<ResourceDivergence>,
        message: Option<String>,
    ) -> Self {
        let total_divergences = all_divergences.len();
        let mut counts: BTreeMap<DivergenceKind, usize> = BTreeMap::new();
        for div in &all_divergences {
            *counts.entry(div.kind).or_default() += 1;
        }
        let mut divergences = all_divergences;
        if divergences.len() > MAX_REPORTED_DIVERGENCES {
            divergences.truncate(MAX_REPORTED_DIVERGENCES);
        }
        let truncated_divergences = total_divergences.saturating_sub(divergences.len());
        Self {
            assay_id: assay_id.into(),
            generation,
            verdict,
            drift_class,
            recommended_action,
            divergences,
            total_divergences,
            truncated_divergences,
            divergence_counts_by_kind: counts,
            message,
        }
    }
}

/// Standard Kubernetes `meta/v1` status condition used on [`CupelStatus`].
pub type CupelCondition = Condition;

fn is_false(v: &bool) -> bool {
    !*v
}

/// Durable write-ahead intent for a `BounceTargetPods` remediation, persisted
/// before patching the target `Deployment` pod template so a crash or status
/// write conflict after the bounce reconciles against the target's
/// `cupeler.org/restarted-generation` annotation and counts the attempt once.
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct PendingBounceStatus {
    /// Assay identifier stamped onto `cupeler.org/restarted-generation`.
    pub assay_id: String,
    /// `Cupel` `metadata.generation` that authorized this bounce.
    pub generation: i64,
    /// Expected target `Deployment` `metadata.uid` prior to the bounce write.
    pub target_uid: String,
    /// Expected target `Deployment` `metadata.generation` prior to the bounce write.
    pub target_generation: i64,
    /// Attempt count to record once the bounce token is applied (`attempts_for_gen + 1`).
    pub attempt_number: u32,
}

/// Durable outcome recorded alongside [`CupelStatus::last_remediation_assay_id`]
/// before releasing a target fence so interrupted aborts never resume abandoned
/// scrub actions on retry.
#[derive(Deserialize, Serialize, Clone, Copy, Debug, PartialEq, Eq, JsonSchema)]
pub enum RemediationReceiptOutcome {
    /// Remediation completed (or bounce applied) and proceeded to settle.
    Completed,
    /// Scrub plan was abandoned (drain timeout, corrupt/partial plan, or
    /// terminal scrub failure) and retries must proceed straight to target
    /// release and cleanup without executing scrub actions.
    Aborted,
}

/// Observed status of a [`Cupel`].
#[derive(Deserialize, Serialize, Clone, Debug, Default, PartialEq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CupelStatus {
    /// Most recent `metadata.generation` processed by `cupeler`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_generation: Option<i64>,
    /// Current controller lifecycle phase.
    #[serde(default)]
    pub phase: CupelPhase,
    /// Monotonically incremented run counter ensuring unique scratch sandbox
    /// namespaces across periodic re-assays.
    #[serde(default)]
    pub assay_run_counter: u64,
    /// Durable state for an active scratch sandbox assay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_assay: Option<ActiveAssayStatus>,
    /// Durable reference to the workload holding an active fence or circuit-breaker latch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_target_lock: Option<ActiveTargetLock>,
    /// Durable write-ahead intent for an in-flight `BounceTargetPods` remediation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_bounce: Option<PendingBounceStatus>,
    /// Consecutive times an active sandbox was invalidated due to seed input changes.
    #[serde(default)]
    pub snapshot_invalidation_count: u32,
    /// Confirmed `metadata.managedFields[].manager` names observed from the
    /// shadow operator inside the scratch sandbox for the current assay state.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observed_field_managers: Vec<String>,
    /// Target workload `metadata.uid` associated with `observed_field_managers`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_managers_target_uid: Option<String>,
    /// Target workload `metadata.generation` associated with `observed_field_managers`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_managers_target_generation: Option<i64>,
    /// True when the latest discovery pass skipped wildcard (`*`) RBAC rules.
    #[serde(default, skip_serializing_if = "is_false")]
    pub discovery_has_wildcard_rbac: bool,
    /// True when the latest discovery pass encountered custom resource RBAC rules
    /// without `served_versions` or explicit GVR versions.
    #[serde(default, skip_serializing_if = "is_false")]
    pub discovery_has_unversioned_crd: bool,
    /// Result of the most recently finished assay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_assay: Option<AssaySummary>,
    /// Epoch timestamp (seconds) when the next periodic re-assay is due.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_assay_at_secs: Option<u64>,
    /// Epoch timestamp (seconds) when the most recent bounce/unfence landed
    /// (refreshed on first observed complete rollout before starting quiet wait).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_remediation_at_secs: Option<u64>,
    /// Epoch timestamp (seconds) when the current `WaitingTargetRollout` wait
    /// began, used to bound unavailable/stalled target rollouts by
    /// `spec.maxSettleTimeoutSeconds`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollout_wait_started_at_secs: Option<u64>,
    /// `metadata.generation` associated with `remediation_attempts`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation_generation: Option<i64>,
    /// Consecutive divergence remediation attempts for `remediation_generation`.
    #[serde(default)]
    pub remediation_attempts: u32,
    /// Durable receipt identifying the remediation assay ID whose attempt count
    /// and quiet-window start were checkpointed prior to unfencing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_remediation_assay_id: Option<String>,
    /// Durable outcome associated with `last_remediation_assay_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_remediation_outcome: Option<RemediationReceiptOutcome>,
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
        assert!(schema_json.contains("SharedSliceByField"));
        assert!(schema_json.contains("additionalPrinterColumns"));
        let crd_value = serde_json::to_value(&crd).expect("CRD JSON value serializes cleanly");
        assert_eq!(
            crd_value["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]
                ["prodQuietPeriodSeconds"]["maximum"]
                .as_f64(),
            Some(MAX_PROD_QUIET_PERIOD_SECONDS as f64)
        );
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
        assert!(cupel.validate().is_ok());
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
        assert_eq!(cupel.spec.remediation.max_scrub_ops, 10);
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
  - kind: WholeStatus
    gvr:
      group: example.io
      version: v1alpha1
      resource: widgets
  - kind: SharedSliceByField
    gvr:
      group: gateway.networking.k8s.io
      version: v1
      resource: tcproutes
    slicePath: ["status", "parents"]
    field: controllerName
    value: example.io/gw
"#;
        let spec: CupelSpec = serde_yaml_ng::from_str(yaml).expect("valid spec");
        assert!(spec.validate(Some("default")).is_ok());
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
        assert_eq!(DiffPolicy::default(), spec.diff);
    }

    #[test]
    fn assay_summary_caps_divergences_and_counts_by_kind() {
        let gvr = GvrSelector::core("v1", "services");
        let divs: Vec<ResourceDivergence> = (0..75)
            .map(|i| ResourceDivergence {
                key: ObjectKey::namespaced(gvr.clone(), "apps", format!("svc-{i}")),
                kind: if i % 2 == 0 {
                    DivergenceKind::MissingInShadow
                } else {
                    DivergenceKind::StatusMismatch
                },
                detail: "drift".into(),
                mismatched_status_rules: Vec::new(),
            })
            .collect();

        let summary = AssaySummary::new(
            "run-1",
            1,
            AssayVerdict::Diverged,
            Some(DriftClass::StaleStateOrOrphanedChildren),
            Some(RemediationActionKind::FenceScrubRestart),
            divs,
            Some("capped".into()),
        );
        assert_eq!(summary.divergences.len(), MAX_REPORTED_DIVERGENCES);
        assert_eq!(summary.total_divergences, 75);
        assert_eq!(summary.truncated_divergences, 25);
        assert_eq!(
            summary
                .divergence_counts_by_kind
                .get(&DivergenceKind::MissingInShadow),
            Some(&38)
        );
        assert_eq!(
            summary
                .divergence_counts_by_kind
                .get(&DivergenceKind::StatusMismatch),
            Some(&37)
        );
        let encoded = serde_json::to_value(&summary).expect("serialize summary");
        assert_eq!(
            encoded["divergenceCountsByKind"]["MissingInShadow"],
            serde_json::json!(38)
        );
        assert_eq!(
            encoded["divergenceCountsByKind"]["StatusMismatch"],
            serde_json::json!(37)
        );
        let roundtrip: AssaySummary = serde_json::from_value(encoded).expect("deserialize summary");
        assert_eq!(roundtrip, summary);
    }

    #[test]
    fn runtime_deserialization_tolerates_unknown_future_fields() {
        let yaml = r#"
apiVersion: cupeler.org/v1alpha1
kind: Cupel
metadata:
  name: skew-safe
  namespace: apps
spec:
  futureTopLevelFlag: true
  targetRef:
    name: op
    futureTargetField: ignored
  remediation:
    cooldownSeconds: 5
status:
  phase: Converged
  futureStatusField: 42
"#;
        let cupel: Cupel = serde_yaml_ng::from_str(yaml).expect("runtime types tolerate skew");
        assert!(cupel.validate().is_ok());
        assert_eq!(cupel.spec.target_ref.name, "op");
    }

    #[test]
    fn inconclusive_and_status_discovery_fields_serialize_and_appear_in_crd_schema() {
        let crd = Cupel::crd();
        let schema_json = serde_json::to_string(&crd).expect("CRD JSON serializes cleanly");
        assert!(schema_json.contains("Inconclusive"));
        assert!(schema_json.contains("observedFieldManagers"));
        assert!(schema_json.contains("observedManagersTargetUid"));
        assert!(schema_json.contains("observedManagersTargetGeneration"));
        assert!(schema_json.contains("discoveryHasWildcardRbac"));
        assert!(schema_json.contains("discoveryHasUnversionedCrd"));
        assert!(schema_json.contains("confirmedFieldManagers"));
        assert!(schema_json.contains("lastRemediationAssayId"));
        assert!(schema_json.contains("lastRemediationOutcome"));
        assert!(schema_json.contains("pendingBounce"));
        assert!(
            !schema_json.contains("\"remediating\""),
            "dead ActiveAssayStatus.remediating must not be published in v1alpha1 CRD schema"
        );

        let default_status = CupelStatus::default();
        let default_val = serde_json::to_value(&default_status).expect("serialize default");
        let default_obj = default_val.as_object().expect("object");
        assert!(!default_obj.contains_key("observedFieldManagers"));
        assert!(!default_obj.contains_key("observedManagersTargetUid"));
        assert!(!default_obj.contains_key("observedManagersTargetGeneration"));
        assert!(!default_obj.contains_key("discoveryHasWildcardRbac"));
        assert!(!default_obj.contains_key("discoveryHasUnversionedCrd"));
        assert!(!default_obj.contains_key("lastRemediationAssayId"));
        assert!(!default_obj.contains_key("lastRemediationOutcome"));
        assert!(!default_obj.contains_key("pendingBounce"));

        let populated = CupelStatus {
            phase: CupelPhase::Inconclusive,
            observed_field_managers: vec!["manager".into()],
            observed_managers_target_uid: Some("u1".into()),
            observed_managers_target_generation: Some(1),
            discovery_has_wildcard_rbac: true,
            discovery_has_unversioned_crd: true,
            last_remediation_assay_id: Some("id-1".into()),
            last_remediation_outcome: Some(RemediationReceiptOutcome::Aborted),
            pending_bounce: Some(PendingBounceStatus {
                assay_id: "id-2".into(),
                generation: 1,
                target_uid: "u1".into(),
                target_generation: 1,
                attempt_number: 1,
            }),
            active_assay: Some(ActiveAssayStatus {
                assay_id: "id-1".into(),
                run_seq: 1,
                sandbox_namespace: "cupeler-assay-id-1".into(),
                started_generation: 1,
                target_uid: "u1".into(),
                target_generation: 1,
                snapshot_digest: "digest".into(),
                confirmed_field_managers: vec!["manager".into()],
            }),
            last_assay: Some(AssaySummary::new(
                "id-1",
                1,
                AssayVerdict::Inconclusive,
                None,
                Some(RemediationActionKind::None),
                Vec::new(),
                None,
            )),
            ..CupelStatus::default()
        };
        let encoded = serde_json::to_value(&populated).expect("serialize populated");
        assert_eq!(
            encoded["observedFieldManagers"],
            serde_json::json!(["manager"])
        );
        assert_eq!(
            encoded["observedManagersTargetUid"],
            serde_json::json!("u1")
        );
        assert_eq!(
            encoded["observedManagersTargetGeneration"],
            serde_json::json!(1)
        );
        assert_eq!(encoded["discoveryHasWildcardRbac"], serde_json::json!(true));
        assert_eq!(
            encoded["discoveryHasUnversionedCrd"],
            serde_json::json!(true)
        );
        assert_eq!(encoded["lastRemediationAssayId"], serde_json::json!("id-1"));
        assert_eq!(
            encoded["lastRemediationOutcome"],
            serde_json::json!("Aborted")
        );
        assert_eq!(
            encoded["pendingBounce"]["assayId"],
            serde_json::json!("id-2")
        );
        let roundtrip: CupelStatus =
            serde_json::from_value(encoded).expect("deserialize populated");
        assert_eq!(roundtrip, populated);
    }

    #[test]
    fn spec_validate_checks_all_gvrs_sandbox_images_and_relative_replay_paths() {
        let mut spec: CupelSpec = serde_yaml_ng::from_str(
            r#"
targetRef:
  name: op
sandbox:
  apiserverImage: "   "
  kineImage: ""
discovery:
  extraInputGvrs:
    - group: ""
      version: ""
      resource: services
  extraOutputGvrs:
    - group: ""
      version: v1
      resource: ""
  extraChildSelectors:
    - gvr:
        group: ""
        version: ""
        resource: configmaps
  recoveryEvidence:
    - gvr:
        group: ""
        version: v1
        resource: "  "
replayExternalStatus:
  rules:
    - gvr:
        group: ""
        version: v1
        resource: services
      statusPaths:
        - ["status", "loadBalancer"]
"#,
        )
        .expect("deserialize invalid spec");
        let errs = spec
            .validate(Some("default"))
            .expect_err("expected validation errors");
        let joined = errs.join("\n");
        assert!(joined.contains("spec.sandbox.apiserverImage"));
        assert!(joined.contains("spec.sandbox.kineImage"));
        assert!(joined.contains("spec.discovery.extraInputGvrs[0]"));
        assert!(joined.contains("spec.discovery.extraOutputGvrs[0]"));
        assert!(joined.contains("spec.discovery.extraChildSelectors[0].gvr"));
        assert!(joined.contains("spec.discovery.recoveryEvidence[0].gvr"));
        assert!(joined.contains("must be relative to `.status`"));

        // Fix all fields and verify validation passes.
        spec.sandbox = SandboxImages::default();
        spec.discovery.extra_input_gvrs[0].version = "v1".into();
        spec.discovery.extra_output_gvrs[0].resource = "services".into();
        spec.discovery.extra_child_selectors[0].gvr.version = "v1".into();
        spec.discovery.recovery_evidence[0].gvr.resource = "configmaps".into();
        spec.replay_external_status.rules[0].status_paths = vec![vec!["loadBalancer".into()]];
        spec.prod_quiet_period_seconds = MAX_PROD_QUIET_PERIOD_SECONDS;
        assert!(spec.validate(Some("default")).is_ok());

        spec.prod_quiet_period_seconds = MAX_PROD_QUIET_PERIOD_SECONDS + 1;
        let max_errs = spec
            .validate(Some("default"))
            .expect_err("expected prodQuietPeriodSeconds upper-bound error");
        assert!(
            max_errs
                .iter()
                .any(|e| e == "spec.prodQuietPeriodSeconds must be <= 3600"),
            "unexpected errors: {max_errs:?}"
        );
    }
}
