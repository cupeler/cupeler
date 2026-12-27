//! Value-owned in-memory Kubernetes API server for bounded ESR verification.
//!
//! Models monotonic `resourceVersion`s, deterministic UIDs/incarnations,
//! per-resource `generation` strategies (plus Kubernetes' universal
//! first-`deletionTimestamp` bump), `/status` and `/scale` subresource
//! isolation, label/field selectors and `continue`-token pagination,
//! merge-patch, RFC 6902 JSON-patch (including `test` preconditions),
//! fail-closed Server-Side Apply with explicit list topology enforcement,
//! graceful finalizer deletion and ownerReference GC, watch queues,
//! impersonation/RBAC hooks, fault injection, write-diff ledgers, and
//! revision/counter/time-relation `StateKey` projection.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::{Arc, OnceLock};

use cupeler_esr::checker::Inconclusive;
use cupeler_esr::projection::{DeadlineRelation, RankTable, TimestampRelation};
use serde_json::{Map, Value, json};

use crate::canonical::eq_without_rv_and_managed;
use crate::clock::Clock;
use crate::harness::{CapturedRequest, RecordedResponse};
use crate::types::{GvrSelector, ObjectKey};

const STATUS_TIMESTAMP_KEYS: &[&str] = &[
    "lastTransitionTime",
    "lastUpdateTime",
    "lastHeartbeatTime",
    "lastProbeTime",
];

const BUILTIN_GROUPS: &[&str] = &[
    "",
    "apps",
    "batch",
    "policy",
    "autoscaling",
    "coordination.k8s.io",
    "rbac.authorization.k8s.io",
    "discovery.k8s.io",
    "networking.k8s.io",
    "admissionregistration.k8s.io",
    "apiextensions.k8s.io",
    "apiregistration.k8s.io",
    "authentication.k8s.io",
    "authorization.k8s.io",
    "certificates.k8s.io",
    "events.k8s.io",
    "flowcontrol.apiserver.k8s.io",
    "node.k8s.io",
    "scheduling.k8s.io",
    "storage.k8s.io",
];

/// Controls how `metadata.generation` increments on non-deletion updates.
///
/// Regardless of strategy, the universal Kubernetes graceful-deletion rule
/// applies to all resources: the **first** `DELETE` that sets
/// `metadata.deletionTimestamp` increments `metadata.generation` by 1 if
/// `generation > 0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GenerationStrategy {
    /// Custom resource with a `/status` subresource: bumps generation only on
    /// changes outside `.metadata` and `.status`.
    CrdWithStatusSubresource,
    /// Custom resource without a `/status` subresource: bumps generation on any
    /// change outside `.metadata`.
    CrdWithoutStatusSubresource,
    /// Built-in resource that bumps generation strictly when `.spec` changes
    /// (e.g., `policy/v1` `PodDisruptionBudget`).
    SpecOnly,
    /// Built-in `apps/v1` `Deployment`: bumps generation when `.spec` or
    /// `.metadata.annotations` change (and not on identical no-op repeats).
    AppsV1Deployment,
    /// Resource that does not bump generation on updates (only the universal
    /// first-`deletionTimestamp` bump applies if `generation > 0`).
    NoGeneration,
}

/// Explicit Server-Side Apply list merge/prune semantics for a normalized JSON
/// pointer path.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ListTopology {
    /// Replace and own the entire list atomically.
    Atomic,
    /// Associative list of objects keyed by the listed field names.
    MapByKeys(Vec<String>),
    /// Set of unique scalar values.
    Set,
}

/// Schema metadata required for accurate API server emulation of a GVR.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceRegistration {
    /// Group-Version-Resource tuple.
    pub gvr: GvrSelector,
    /// Singular Kubernetes Kind (e.g., `"Deployment"`).
    pub kind: String,
    /// Whether objects live in namespaces (`true`) or are cluster-scoped.
    pub namespaced: bool,
    /// Whether `/status` subresource isolation is enabled.
    pub has_status_subresource: bool,
    /// Whether `/scale` subresource is served.
    pub has_scale_subresource: bool,
    /// Whether this resource is a CustomResourceDefinition (CRD) rather than a
    /// Kubernetes built-in type.
    pub is_crd: bool,
    /// Whether `PUT` (including `/status` and `/scale`) may omit
    /// `metadata.resourceVersion`.
    ///
    /// Matches Kubernetes `AllowUnconditionalUpdate()`: `false` for CRDs,
    /// `Lease`, and `PodDisruptionBudget`; `true` for `Deployment`, `Service`,
    /// `ConfigMap`, `Secret`, `Event`, and `HorizontalPodAutoscaler`.
    pub allow_unconditional_update: bool,
    /// Non-deletion `metadata.generation` update rule.
    pub generation_strategy: GenerationStrategy,
    /// Known SSA list topologies keyed by normalized RFC 6901 pointer (array
    /// indices collapsed, e.g., `"/spec/template/spec/containers/ports"`).
    pub list_topologies: BTreeMap<String, ListTopology>,
}

/// Registry of supported GVRs, generation rules, and SSA list topologies.
///
/// Any unregistered GVR (built-in or custom) or unknown SSA list topology
/// latches a fail-closed [`Inconclusive`] modeling gap instead of silently
/// guessing semantics.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResourceRegistry {
    entries: BTreeMap<GvrSelector, ResourceRegistration>,
}

fn default_builtins_arc() -> Arc<ResourceRegistry> {
    static DEFAULT_REG: OnceLock<Arc<ResourceRegistry>> = OnceLock::new();
    Arc::clone(DEFAULT_REG.get_or_init(|| Arc::new(ResourceRegistry::with_default_builtins())))
}

impl ResourceRegistry {
    /// Creates an empty [`ResourceRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`ResourceRegistry`] populated with common Kubernetes
    /// built-in resources and their SSA list topologies.
    #[must_use]
    pub fn with_default_builtins() -> Self {
        let mut reg = Self::new();

        // apps/v1/deployments
        let mut deploy_lists = common_metadata_lists();
        deploy_lists.insert(
            "/status/conditions".into(),
            ListTopology::MapByKeys(vec!["type".into()]),
        );
        for prefix in [
            "/spec/template/spec/containers",
            "/spec/template/spec/initContainers",
            "/spec/template/spec/ephemeralContainers",
        ] {
            deploy_lists.insert(prefix.into(), ListTopology::MapByKeys(vec!["name".into()]));
            deploy_lists.insert(
                format!("{prefix}/env"),
                ListTopology::MapByKeys(vec!["name".into()]),
            );
            deploy_lists.insert(format!("{prefix}/envFrom"), ListTopology::Atomic);
            deploy_lists.insert(
                format!("{prefix}/ports"),
                ListTopology::MapByKeys(vec!["containerPort".into(), "protocol".into()]),
            );
            deploy_lists.insert(
                format!("{prefix}/volumeMounts"),
                ListTopology::MapByKeys(vec!["mountPath".into()]),
            );
            deploy_lists.insert(format!("{prefix}/args"), ListTopology::Atomic);
            deploy_lists.insert(format!("{prefix}/command"), ListTopology::Atomic);
        }
        deploy_lists.insert(
            "/spec/template/spec/volumes".into(),
            ListTopology::MapByKeys(vec!["name".into()]),
        );
        deploy_lists.insert(
            "/spec/template/spec/imagePullSecrets".into(),
            ListTopology::MapByKeys(vec!["name".into()]),
        );
        deploy_lists.insert(
            "/spec/template/spec/tolerations".into(),
            ListTopology::Atomic,
        );
        deploy_lists.insert(
            "/spec/template/spec/topologySpreadConstraints".into(),
            ListTopology::MapByKeys(vec!["topologyKey".into(), "whenUnsatisfiable".into()]),
        );
        deploy_lists.insert(
            "/spec/template/metadata/finalizers".into(),
            ListTopology::Set,
        );
        deploy_lists.insert(
            "/spec/template/metadata/ownerReferences".into(),
            ListTopology::MapByKeys(vec!["uid".into()]),
        );
        reg.register_builtin(ResourceRegistration {
            gvr: GvrSelector::new("apps", "v1", "deployments"),
            kind: "Deployment".into(),
            namespaced: true,
            has_status_subresource: true,
            has_scale_subresource: true,
            is_crd: false,
            allow_unconditional_update: true,
            generation_strategy: GenerationStrategy::AppsV1Deployment,
            list_topologies: deploy_lists,
        });

        // v1/services
        let mut svc_lists = common_metadata_lists();
        svc_lists.insert(
            "/spec/ports".into(),
            ListTopology::MapByKeys(vec!["port".into(), "protocol".into()]),
        );
        svc_lists.insert("/spec/externalIPs".into(), ListTopology::Atomic);
        svc_lists.insert("/spec/clusterIPs".into(), ListTopology::Atomic);
        svc_lists.insert(
            "/spec/loadBalancerSourceRanges".into(),
            ListTopology::Atomic,
        );
        svc_lists.insert("/spec/ipFamilies".into(), ListTopology::Atomic);
        svc_lists.insert(
            "/status/conditions".into(),
            ListTopology::MapByKeys(vec!["type".into()]),
        );
        svc_lists.insert("/status/loadBalancer/ingress".into(), ListTopology::Atomic);
        reg.register_builtin(ResourceRegistration {
            gvr: GvrSelector::core("v1", "services"),
            kind: "Service".into(),
            namespaced: true,
            has_status_subresource: true,
            has_scale_subresource: false,
            is_crd: false,
            allow_unconditional_update: true,
            generation_strategy: GenerationStrategy::NoGeneration,
            list_topologies: svc_lists,
        });

        // v1/secrets
        reg.register_builtin(ResourceRegistration {
            gvr: GvrSelector::core("v1", "secrets"),
            kind: "Secret".into(),
            namespaced: true,
            has_status_subresource: false,
            has_scale_subresource: false,
            is_crd: false,
            allow_unconditional_update: true,
            generation_strategy: GenerationStrategy::NoGeneration,
            list_topologies: common_metadata_lists(),
        });

        // v1/configmaps
        reg.register_builtin(ResourceRegistration {
            gvr: GvrSelector::core("v1", "configmaps"),
            kind: "ConfigMap".into(),
            namespaced: true,
            has_status_subresource: false,
            has_scale_subresource: false,
            is_crd: false,
            allow_unconditional_update: true,
            generation_strategy: GenerationStrategy::NoGeneration,
            list_topologies: common_metadata_lists(),
        });

        // v1/events
        reg.register_builtin(ResourceRegistration {
            gvr: GvrSelector::core("v1", "events"),
            kind: "Event".into(),
            namespaced: true,
            has_status_subresource: false,
            has_scale_subresource: false,
            is_crd: false,
            allow_unconditional_update: true,
            generation_strategy: GenerationStrategy::NoGeneration,
            list_topologies: common_metadata_lists(),
        });

        // coordination.k8s.io/v1/leases
        reg.register_builtin(ResourceRegistration {
            gvr: GvrSelector::new("coordination.k8s.io", "v1", "leases"),
            kind: "Lease".into(),
            namespaced: true,
            has_status_subresource: false,
            has_scale_subresource: false,
            is_crd: false,
            allow_unconditional_update: false,
            generation_strategy: GenerationStrategy::NoGeneration,
            list_topologies: common_metadata_lists(),
        });

        // policy/v1/poddisruptionbudgets
        let mut pdb_lists = common_metadata_lists();
        pdb_lists.insert(
            "/status/conditions".into(),
            ListTopology::MapByKeys(vec!["type".into()]),
        );
        reg.register_builtin(ResourceRegistration {
            gvr: GvrSelector::new("policy", "v1", "poddisruptionbudgets"),
            kind: "PodDisruptionBudget".into(),
            namespaced: true,
            has_status_subresource: true,
            has_scale_subresource: false,
            is_crd: false,
            allow_unconditional_update: false,
            generation_strategy: GenerationStrategy::SpecOnly,
            list_topologies: pdb_lists,
        });

        // autoscaling/v2/horizontalpodautoscalers
        let mut hpa_lists = common_metadata_lists();
        hpa_lists.insert("/spec/metrics".into(), ListTopology::Atomic);
        hpa_lists.insert(
            "/status/conditions".into(),
            ListTopology::MapByKeys(vec!["type".into()]),
        );
        hpa_lists.insert("/status/currentMetrics".into(), ListTopology::Atomic);
        reg.register_builtin(ResourceRegistration {
            gvr: GvrSelector::new("autoscaling", "v2", "horizontalpodautoscalers"),
            kind: "HorizontalPodAutoscaler".into(),
            namespaced: true,
            has_status_subresource: true,
            has_scale_subresource: false,
            is_crd: false,
            allow_unconditional_update: true,
            generation_strategy: GenerationStrategy::NoGeneration,
            list_topologies: hpa_lists,
        });

        reg
    }

    /// Registers a custom resource definition (CRD) with standard metadata and
    /// optional `/status/conditions` list topologies populated by default.
    pub fn register_crd(
        &mut self,
        gvr: GvrSelector,
        kind: impl Into<String>,
        namespaced: bool,
        has_status: bool,
        mut list_topologies: BTreeMap<String, ListTopology>,
    ) {
        list_topologies
            .entry("/metadata/finalizers".to_string())
            .or_insert(ListTopology::Set);
        list_topologies
            .entry("/metadata/ownerReferences".to_string())
            .or_insert_with(|| ListTopology::MapByKeys(vec!["uid".into()]));
        if has_status {
            list_topologies
                .entry("/status/conditions".to_string())
                .or_insert_with(|| ListTopology::MapByKeys(vec!["type".into()]));
        }
        let generation_strategy = if has_status {
            GenerationStrategy::CrdWithStatusSubresource
        } else {
            GenerationStrategy::CrdWithoutStatusSubresource
        };
        self.entries.insert(
            gvr.clone(),
            ResourceRegistration {
                gvr,
                kind: kind.into(),
                namespaced,
                has_status_subresource: has_status,
                has_scale_subresource: false,
                is_crd: true,
                allow_unconditional_update: false,
                generation_strategy,
                list_topologies,
            },
        );
    }

    /// Registers a built-in (or custom) [`ResourceRegistration`] explicitly.
    pub fn register_builtin(&mut self, reg: ResourceRegistration) {
        self.entries.insert(reg.gvr.clone(), reg);
    }

    /// Adds or overrides an SSA list topology entry for an already-registered
    /// GVR.
    pub fn register_list_topology(
        &mut self,
        gvr: &GvrSelector,
        pointer: impl Into<String>,
        topology: ListTopology,
    ) {
        if let Some(entry) = self.entries.get_mut(gvr) {
            entry.list_topologies.insert(pointer.into(), topology);
        }
    }

    /// Looks up registration metadata for `gvr`.
    #[must_use]
    pub fn get(&self, gvr: &GvrSelector) -> Option<&ResourceRegistration> {
        self.entries.get(gvr)
    }

    /// Returns whether `gvr` is registered as a CRD rather than a built-in.
    #[must_use]
    pub fn is_crd(&self, gvr: &GvrSelector) -> bool {
        self.entries.get(gvr).is_some_and(|reg| reg.is_crd)
    }

    /// Looks up the SSA list topology for a normalized JSON pointer on `gvr`.
    #[must_use]
    pub fn list_topology(&self, gvr: &GvrSelector, pointer: &str) -> Option<&ListTopology> {
        self.entries
            .get(gvr)
            .and_then(|reg| reg.list_topologies.get(pointer))
    }
}

fn common_metadata_lists() -> BTreeMap<String, ListTopology> {
    let mut map = BTreeMap::new();
    map.insert("/metadata/finalizers".into(), ListTopology::Set);
    map.insert(
        "/metadata/ownerReferences".into(),
        ListTopology::MapByKeys(vec!["uid".into()]),
    );
    map
}

fn is_builtin_group(group: &str) -> bool {
    BUILTIN_GROUPS.contains(&group) || group.ends_with(".k8s.io")
}

/// Fault classes injectable into [`InMemoryApiServer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ApiFault {
    /// HTTP `500 Internal Server Error`.
    ServerError500,
    /// HTTP `429 Too Many Requests`.
    TooManyRequests429,
    /// HTTP `409 Conflict`.
    Conflict409,
    /// HTTP `403 Forbidden`.
    Forbidden403,
}

impl ApiFault {
    fn status_and_reason(self) -> (u16, &'static str) {
        match self {
            Self::ServerError500 => (500, "InternalError"),
            Self::TooManyRequests429 => (429, "TooManyRequests"),
            Self::Conflict409 => (409, "Conflict"),
            Self::Forbidden403 => (403, "Forbidden"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct InjectedFault {
    fault: ApiFault,
    skip_writes: bool,
    mutating_only: bool,
    remaining: Option<usize>,
}

/// RBAC authorization query passed to [`RbacPolicyFn`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RbacRequest {
    /// Authenticated or `Impersonate-User` identity.
    pub user: String,
    /// Kubernetes verb (`get`, `list`, `create`, `update`, `patch`, `delete`).
    pub verb: String,
    /// Target resource GVR.
    pub gvr: GvrSelector,
    /// Target namespace, if namespaced.
    pub namespace: Option<String>,
    /// Target object name, if single-object request.
    pub name: Option<String>,
    /// Target subresource (`"status"`, `"scale"`), if any.
    pub subresource: Option<String>,
}

/// Callback returning `true` if `req` is authorized, `false` to respond with
/// `403 Forbidden`.
pub type RbacPolicyFn = Arc<dyn Fn(&RbacRequest) -> bool + Send + Sync>;

#[derive(Clone, Default)]
struct RbacPolicySlot(Option<RbacPolicyFn>);

impl fmt::Debug for RbacPolicySlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Some(_) => f.write_str("Some(<rbac_policy>)"),
            None => f.write_str("None"),
        }
    }
}

/// Queued watch event simulating an apiserver watch stream item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchDelta {
    /// Kubernetes watch event type (`"ADDED"`, `"MODIFIED"`, `"DELETED"`).
    pub event_type: String,
    /// Object address.
    pub key: ObjectKey,
    /// Event `resourceVersion`.
    pub resource_version: String,
    /// Object snapshot (optional for synthetic deletions).
    pub object: Option<Value>,
}

/// Parsed Kubernetes `resourceVersion` preserving numeric order while still
/// supporting opaque string versions.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RvValue {
    /// Decimal integer `resourceVersion`.
    Numeric(u64),
    /// Non-numeric opaque `resourceVersion`.
    Other(String),
}

impl RvValue {
    /// Parses a Kubernetes `resourceVersion` string.
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        raw.parse::<u64>()
            .map_or_else(|_| Self::Other(raw.to_string()), Self::Numeric)
    }
}

/// Per-GVR order-preserving relative rank tables for `resourceVersion` values.
///
/// Absent values map to rank `0`; present values (including `"0"`) map to
/// 1-based ranks (`>= 1`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RvDomainTable {
    /// Independent rank table per resource GVR.
    pub domains: BTreeMap<GvrSelector, RankTable<RvValue>>,
}

impl RvDomainTable {
    /// Creates an empty [`RvDomainTable`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a string `resourceVersion` into `gvr`'s rank domain.
    pub fn record(&mut self, gvr: &GvrSelector, rv: &str) {
        self.record_value(gvr, RvValue::parse(rv));
    }

    /// Inserts a parsed [`RvValue`] into `gvr`'s rank domain.
    pub fn record_value(&mut self, gvr: &GvrSelector, rv: RvValue) {
        self.domains.entry(gvr.clone()).or_default().insert(rv);
    }

    /// Records every object and watch-delta `resourceVersion` currently stored
    /// in `server`.
    pub fn record_from_server(&mut self, server: &InMemoryApiServer) {
        for (key, obj) in &server.objects {
            if let Some(rv) = obj
                .pointer("/metadata/resourceVersion")
                .and_then(Value::as_str)
            {
                self.record(&key.gvr, rv);
            }
        }
        for (gvr, queue) in &server.watch_queues {
            for delta in queue {
                self.record(gvr, &delta.resource_version);
                if let Some(rv) = delta
                    .object
                    .as_ref()
                    .and_then(|o| o.pointer("/metadata/resourceVersion"))
                    .and_then(Value::as_str)
                {
                    self.record(&delta.key.gvr, rv);
                }
            }
        }
    }

    /// Returns `0` for `None` and the 1-based rank for `Some(rv)`.
    ///
    /// # Errors
    ///
    /// Returns [`Inconclusive`] if `rv` is `Some(v)` and `gvr` has a domain
    /// table that does not contain `v`.
    pub fn rank(&self, gvr: &GvrSelector, rv: Option<&str>) -> Result<u32, Inconclusive> {
        let Some(raw) = rv else {
            return Ok(0);
        };
        let parsed = RvValue::parse(raw);
        let Some(table) = self.domains.get(gvr) else {
            return Err(Inconclusive(format!(
                "missing RV rank domain for {gvr} (value {raw:?})"
            )));
        };
        table.rank(&parsed).ok_or_else(|| {
            Inconclusive(format!("unregistered RV value {raw:?} in domain for {gvr}"))
        })
    }
}

/// Named order-preserving rank tables for monotonic integer counters (such as
/// `metadata.generation` / `status.observedGeneration`).
///
/// Absent values map to rank `0`; present values (including `0`) map to
/// 1-based ranks (`>= 1`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CounterDomainTable {
    /// Independent rank table per named counter domain.
    pub counters: BTreeMap<String, RankTable<i64>>,
}

impl CounterDomainTable {
    /// Creates an empty [`CounterDomainTable`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts `value` into `domain`.
    pub fn record(&mut self, domain: &str, value: i64) {
        self.counters
            .entry(domain.to_string())
            .or_default()
            .insert(value);
    }

    /// Records every object's `metadata.generation` and
    /// `status.observedGeneration` under `generation_domain(&key.gvr)`.
    pub fn record_from_server(&mut self, server: &InMemoryApiServer) {
        for (key, obj) in &server.objects {
            let domain = generation_domain(&key.gvr);
            if let Some(generation) = obj.pointer("/metadata/generation").and_then(Value::as_i64) {
                self.record(&domain, generation);
            }
            if let Some(obs) = obj
                .pointer("/status/observedGeneration")
                .and_then(Value::as_i64)
            {
                self.record(&domain, obs);
            }
        }
        for queue in server.watch_queues.values() {
            for delta in queue {
                let Some(obj) = delta.object.as_ref() else {
                    continue;
                };
                let domain = generation_domain(&delta.key.gvr);
                if let Some(generation) =
                    obj.pointer("/metadata/generation").and_then(Value::as_i64)
                {
                    self.record(&domain, generation);
                }
                if let Some(obs) = obj
                    .pointer("/status/observedGeneration")
                    .and_then(Value::as_i64)
                {
                    self.record(&domain, obs);
                }
            }
        }
    }

    /// Returns `0` for `None` and the 1-based rank for `Some(value)`.
    ///
    /// # Errors
    ///
    /// Returns [`Inconclusive`] if `domain` is registered and `value` is
    /// absent from it.
    pub fn rank(&self, domain: &str, value: Option<i64>) -> Result<u32, Inconclusive> {
        let Some(v) = value else {
            return Ok(0);
        };
        let Some(table) = self.counters.get(domain) else {
            return Err(Inconclusive(format!(
                "missing counter rank domain {domain:?} (value {v})"
            )));
        };
        table.rank(&v).ok_or_else(|| {
            Inconclusive(format!(
                "unregistered counter value {v} in domain {domain:?}"
            ))
        })
    }
}

fn generation_domain(gvr: &GvrSelector) -> String {
    if gvr.group.is_empty() {
        format!("core/{}/{}:generation", gvr.version, gvr.resource)
    } else {
        format!("{}/{}/{}:generation", gvr.group, gvr.version, gvr.resource)
    }
}

/// Declares a JSON pointer whose timestamp or deadline value should be
/// projected into a bounded [`TimestampRelation`] or [`DeadlineRelation`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TimeRelationSpec {
    /// RFC 6901 JSON pointer (segments may use `*` to match all array items).
    pub pointer: String,
    /// `true` to compare as a deadline (`DeadlineRelation`), `false` to compare
    /// as a stored timestamp (`TimestampRelation`).
    pub is_deadline: bool,
    /// When `Some(secs)`, compares `now` against `stamp + secs` as a
    /// [`DeadlineRelation`] (for TTL or finalizer-timeout expiration checks).
    pub age_threshold_secs: Option<u64>,
}

/// Current model tick plus declared bounded timestamp/deadline projections.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct TimeRelations {
    /// Current model clock in Unix seconds.
    pub now_secs: u64,
    /// Declared pointer projections.
    pub specs: Vec<TimeRelationSpec>,
}

impl TimeRelations {
    /// Creates a [`TimeRelations`] anchored at `now_secs`.
    #[must_use]
    pub fn new(now_secs: u64) -> Self {
        Self {
            now_secs,
            specs: Vec::new(),
        }
    }

    /// Adds a deadline projection (`now >= deadline` vs `now < deadline`).
    #[must_use]
    pub fn with_deadline(mut self, pointer: impl Into<String>) -> Self {
        self.specs.push(TimeRelationSpec {
            pointer: pointer.into(),
            is_deadline: true,
            age_threshold_secs: None,
        });
        self
    }

    /// Adds a timestamp ordering projection (`stamp < / == / > now`).
    #[must_use]
    pub fn with_timestamp(mut self, pointer: impl Into<String>) -> Self {
        self.specs.push(TimeRelationSpec {
            pointer: pointer.into(),
            is_deadline: false,
            age_threshold_secs: None,
        });
        self
    }

    /// Adds an age-threshold projection comparing `now` against
    /// `stamp.saturating_add(threshold_secs)` as a [`DeadlineRelation`]
    /// (e.g., for TTL or force-finalizer-removal controllers checking
    /// `creationTimestamp` / `deletionTimestamp` age).
    #[must_use]
    pub fn with_age_threshold(mut self, pointer: impl Into<String>, threshold_secs: u64) -> Self {
        self.specs.push(TimeRelationSpec {
            pointer: pointer.into(),
            is_deadline: true,
            age_threshold_secs: Some(threshold_secs),
        });
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum ProjectedRv {
    Absent,
    Ranked(u32),
    Unranked(RvValue),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum ProjectedCounter {
    Absent,
    Ranked(u32),
    Unranked(i64),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum ProjectedTime {
    Deadline(DeadlineRelation),
    Timestamp(TimestampRelation),
    Unparseable(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ObjectStateKey {
    key: ObjectKey,
    rv: ProjectedRv,
    generation: ProjectedCounter,
    observed_generation: ProjectedCounter,
    deletion_timestamp_present: bool,
    finalizers: Vec<String>,
    time_relations: Vec<(String, ProjectedTime)>,
    body: Value,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct WatchDeltaKey {
    event_type: String,
    key: ObjectKey,
    rv: ProjectedRv,
    object: Option<ObjectStateKey>,
}

/// Comparable, finite `StateKey` projection of [`InMemoryApiServer`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ServerStateKey {
    objects: Vec<ObjectStateKey>,
    watch_queues: Vec<(GvrSelector, Vec<WatchDeltaKey>)>,
    faults: Vec<InjectedFault>,
}

/// Value-owned in-memory Kubernetes API server.
///
/// Always owned directly by cloned ESR model states (never wrapped in
/// `Arc<Mutex<_>>` inside state), and moved temporarily into
/// [`crate::harness::KubeHarness`] during execution via `std::mem::take`.
#[derive(Clone, Debug)]
pub struct InMemoryApiServer {
    objects: BTreeMap<ObjectKey, Value>,
    rv: u64,
    next_uid: u64,
    incarnations: BTreeMap<ObjectKey, u64>,
    registry: Arc<ResourceRegistry>,
    watch_queues: BTreeMap<GvrSelector, VecDeque<WatchDelta>>,
    rbac_policy: RbacPolicySlot,
    faults: VecDeque<InjectedFault>,
    last_writes: Vec<(ObjectKey, Option<String>)>,
    last_changed_paths: Vec<(ObjectKey, Vec<String>)>,
    created_or_deleted_objects: bool,
    mutated_server: bool,
    modeling_gap: Option<Inconclusive>,
}

impl Default for InMemoryApiServer {
    fn default() -> Self {
        Self::with_registry_arc(default_builtins_arc())
    }
}

impl InMemoryApiServer {
    /// Creates an empty server backed by `registry`.
    #[must_use]
    pub fn new(registry: ResourceRegistry) -> Self {
        Self::with_registry_arc(Arc::new(registry))
    }

    fn with_registry_arc(registry: Arc<ResourceRegistry>) -> Self {
        Self {
            objects: BTreeMap::new(),
            rv: 0,
            next_uid: 1,
            incarnations: BTreeMap::new(),
            registry,
            watch_queues: BTreeMap::new(),
            rbac_policy: RbacPolicySlot::default(),
            faults: VecDeque::new(),
            last_writes: Vec::new(),
            last_changed_paths: Vec::new(),
            created_or_deleted_objects: false,
            mutated_server: false,
            modeling_gap: None,
        }
    }

    /// Returns a reference to the active [`ResourceRegistry`].
    #[must_use]
    pub fn registry(&self) -> &ResourceRegistry {
        &self.registry
    }

    /// Returns a mutable reference to the active [`ResourceRegistry`], cloning
    /// on write if shared via `Arc`.
    pub fn registry_mut(&mut self) -> &mut ResourceRegistry {
        Arc::make_mut(&mut self.registry)
    }

    /// Sets (or clears) the optional impersonation/RBAC policy callback.
    pub fn set_rbac_policy(&mut self, policy: Option<RbacPolicyFn>) {
        self.rbac_policy = RbacPolicySlot(policy);
    }

    /// Queues an injectable [`ApiFault`] matching any request (reads or writes).
    ///
    /// - `skip_writes`: when `true`, the fault returns immediately without
    ///   applying the write; when `false`, mutating requests are still
    ///   committed before returning the fault (modeling lost responses).
    /// - `count`: `Some(n)` fires `n` times and expires; `None` is sticky until
    ///   [`Self::clear_faults`].
    pub fn inject_fault(&mut self, fault: ApiFault, skip_writes: bool, count: Option<usize>) {
        if count == Some(0) {
            return;
        }
        self.faults.push_back(InjectedFault {
            fault,
            skip_writes,
            mutating_only: false,
            remaining: count,
        });
    }

    /// Queues an injectable [`ApiFault`] matching **mutating** HTTP requests
    /// (`POST`, `PUT`, `PATCH`, `DELETE`) only, so preceding `GET`/`LIST`
    /// calls do not consume a lost-write-response fault.
    pub fn inject_write_fault(&mut self, fault: ApiFault, skip_writes: bool, count: Option<usize>) {
        if count == Some(0) {
            return;
        }
        self.faults.push_back(InjectedFault {
            fault,
            skip_writes,
            mutating_only: true,
            remaining: count,
        });
    }

    /// Removes all queued and sticky faults.
    pub fn clear_faults(&mut self) {
        self.faults.clear();
    }

    /// Seeds `obj` directly under `key`, populating missing `metadata.name`,
    /// `metadata.namespace`, `metadata.uid`, `metadata.resourceVersion`, and
    /// `metadata.generation` defaults. Does not set `mutated_server`.
    ///
    /// When `obj` already carries a numeric `metadata.resourceVersion` or a
    /// `uid-<N>` `metadata.uid`, the server's internal monotonic counters are
    /// raised to prevent subsequent writes from reusing seeded values.
    pub fn seed_object(&mut self, key: ObjectKey, mut obj: Value) {
        let inc = self.incarnations.entry(key.clone()).or_insert(0);
        *inc += 1;

        let map = ensure_object(&mut obj);
        if let Some(reg) = self.registry.get(&key.gvr) {
            map.entry("apiVersion")
                .or_insert_with(|| Value::String(key.gvr.api_version()));
            map.entry("kind")
                .or_insert_with(|| Value::String(reg.kind.clone()));
        }
        let existing_rv = map
            .get("metadata")
            .and_then(|m| m.get("resourceVersion"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let existing_uid = map
            .get("metadata")
            .and_then(|m| m.get("uid"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        let rv_str = match existing_rv {
            Some(s) => {
                if let Ok(parsed) = s.parse::<u64>() {
                    self.rv = self.rv.max(parsed);
                }
                s
            }
            None => self.alloc_rv().to_string(),
        };
        let uid_str = match existing_uid {
            Some(s) => {
                if let Some(num_str) = s.strip_prefix("uid-")
                    && let Ok(parsed) = num_str.parse::<u64>()
                {
                    self.next_uid = self.next_uid.max(parsed.saturating_add(1));
                }
                s
            }
            None => self.alloc_uid(),
        };

        let meta = ensure_metadata(map);
        meta.insert("name".into(), Value::String(key.name.clone()));
        match &key.namespace {
            Some(ns) => {
                meta.insert("namespace".into(), Value::String(ns.clone()));
            }
            None => {
                meta.remove("namespace");
            }
        }
        meta.insert("uid".into(), Value::String(uid_str));
        meta.insert("resourceVersion".into(), Value::String(rv_str));
        meta.entry("generation")
            .or_insert_with(|| Value::Number(1.into()));

        self.objects.insert(key, obj);
    }

    /// Returns the stored JSON object for `key`, if present.
    #[must_use]
    pub fn get_object(&self, key: &ObjectKey) -> Option<&Value> {
        self.objects.get(key)
    }

    /// Lists all stored objects matching `gvr` in deterministic [`ObjectKey`]
    /// order.
    #[must_use]
    pub fn list_objects(&self, gvr: &GvrSelector) -> Vec<(&ObjectKey, &Value)> {
        self.objects.iter().filter(|(k, _)| &k.gvr == gvr).collect()
    }

    /// Returns the next monotonic `resourceVersion` number that will be
    /// assigned.
    #[must_use]
    pub fn next_rv(&self) -> u64 {
        self.rv + 1
    }

    /// Returns the current highest assigned `resourceVersion`.
    #[must_use]
    pub fn current_rv(&self) -> u64 {
        self.rv
    }

    /// Clears per-step write/diff ledgers, `created_or_deleted_objects`, and
    /// `mutated_server`.
    ///
    /// Does NOT clear `modeling_gap` — modeling gaps stay latched until
    /// consumed by [`Self::take_modeling_gap`].
    pub fn reset_step_ledger(&mut self) {
        self.last_writes.clear();
        self.last_changed_paths.clear();
        self.created_or_deleted_objects = false;
        self.mutated_server = false;
    }

    /// Returns `true` if any object was created or deleted since the last
    /// [`Self::reset_step_ledger`] (even if a create and delete canceled out in
    /// the final snapshot).
    #[must_use]
    pub fn created_or_deleted_objects(&self) -> bool {
        self.created_or_deleted_objects
    }

    /// Returns `true` if any authoritative server mutation occurred since the
    /// last [`Self::reset_step_ledger`].
    #[must_use]
    pub fn mutated_server(&self) -> bool {
        self.mutated_server
    }

    /// Returns `(key, subresource)` pairs for writes issued since the last
    /// [`Self::reset_step_ledger`].
    #[must_use]
    pub fn last_writes(&self) -> &[(ObjectKey, Option<String>)] {
        &self.last_writes
    }

    /// Returns per-object changed RFC 6901 JSON pointers (excluding
    /// `/metadata/resourceVersion` and `/metadata/managedFields`, preserving
    /// `lastTransitionTime`) since the last [`Self::reset_step_ledger`].
    #[must_use]
    pub fn last_changed_paths(&self) -> &[(ObjectKey, Vec<String>)] {
        &self.last_changed_paths
    }

    /// Records the first fail-closed modeling gap encountered. Subsequent
    /// calls do not overwrite the original gap.
    pub fn latch_modeling_gap(&mut self, err: Inconclusive) {
        if self.modeling_gap.is_none() {
            self.modeling_gap = Some(err);
        }
    }

    /// Takes and clears any latched modeling gap.
    pub fn take_modeling_gap(&mut self) -> Option<Inconclusive> {
        self.modeling_gap.take()
    }

    /// Clears any queued pre-restart watch deltas for `gvr` and enqueues
    /// synthetic `"ADDED"` watch events for every currently live object of
    /// `gvr`, modeling a fresh controller-restart initial `LIST`/watch stream.
    ///
    /// When no live objects exist for `gvr`, the queue entry is removed so
    /// stale `MODIFIED`/`DELETED` deltas are discarded without leaving an empty
    /// queue behind.
    pub fn enqueue_initial_list(&mut self, gvr: &GvrSelector) {
        self.watch_queues.remove(gvr);
        let mut queue = VecDeque::new();
        for (key, obj) in &self.objects {
            if &key.gvr != gvr {
                continue;
            }
            let rv = obj
                .pointer("/metadata/resourceVersion")
                .and_then(Value::as_str)
                .unwrap_or("0")
                .to_string();
            queue.push_back(WatchDelta {
                event_type: "ADDED".into(),
                key: key.clone(),
                resource_version: rv,
                object: Some(obj.clone()),
            });
        }
        if !queue.is_empty() {
            self.watch_queues.insert(gvr.clone(), queue);
        }
    }

    /// Pops the oldest watch event queued for `gvr`.
    pub fn pop_watch(&mut self, gvr: &GvrSelector) -> Option<WatchDelta> {
        let delta = self.watch_queues.get_mut(gvr)?.pop_front();
        if self.watch_queues.get(gvr).is_some_and(VecDeque::is_empty) {
            self.watch_queues.remove(gvr);
        }
        delta
    }

    /// Returns `true` if any watch event is queued for `gvr`.
    #[must_use]
    pub fn has_pending_watches(&self) -> bool {
        self.watch_queues.values().any(|q| !q.is_empty())
    }

    /// Runs asynchronous ownerReference garbage collection for objects whose
    /// `metadata.ownerReferences` reference a UID that no longer exists (or
    /// whose owner object has been deleted). Honors finalizers via the
    /// universal graceful-deletion rule.
    pub fn gc_orphaned_objects(&mut self, clock: &dyn Clock) {
        let live_uids: BTreeSet<String> = self
            .objects
            .values()
            .filter_map(|obj| obj.pointer("/metadata/uid").and_then(Value::as_str))
            .map(ToOwned::to_owned)
            .collect();

        let orphaned: Vec<ObjectKey> = self
            .objects
            .iter()
            .filter_map(|(key, obj)| {
                let owners = obj
                    .pointer("/metadata/ownerReferences")
                    .and_then(Value::as_array)?;
                if owners.is_empty() {
                    return None;
                }
                let has_live_owner = owners.iter().any(|owner| {
                    owner
                        .get("uid")
                        .and_then(Value::as_str)
                        .is_some_and(|uid| live_uids.contains(uid))
                });
                if has_live_owner {
                    None
                } else {
                    Some(key.clone())
                }
            })
            .collect();

        for key in orphaned {
            let _ = self.delete_object_internal(&key, clock, None, None);
        }
    }

    /// Dispatches a detached captured HTTP request (e.g., an in-flight request
    /// from a restarted controller incarnation), discarding the HTTP response
    /// while propagating any latched modeling gap.
    ///
    /// # Errors
    ///
    /// Returns [`Inconclusive`] if the request triggered (or the server
    /// already latched) a modeling gap.
    pub fn dispatch_captured(
        &mut self,
        req: &CapturedRequest,
        clock: &dyn Clock,
    ) -> Result<(), Inconclusive> {
        let _resp = self.handle_http(req, clock);
        if let Some(gap) = self.take_modeling_gap() {
            return Err(gap);
        }
        Ok(())
    }

    /// Projects this server into a comparable, finite [`ServerStateKey`].
    ///
    /// Note: `metadata.creationTimestamp` and `metadata.deletionTimestamp`
    /// exact age is omitted from the key by default (`deletionTimestamp` keeps
    /// only a present/absent bit). Controllers whose behavior depends on
    /// object age or deletion timeout MUST declare those paths via
    /// [`TimeRelations::with_timestamp`] or
    /// [`TimeRelations::with_age_threshold`].
    ///
    /// # Errors
    ///
    /// Returns [`Inconclusive`] if a modeling gap is latched or if a declared
    /// RV or counter domain is missing a present value.
    pub fn project_state_key(
        &self,
        domains: &RvDomainTable,
        counters: &CounterDomainTable,
        time_relations: &TimeRelations,
    ) -> Result<ServerStateKey, Inconclusive> {
        if let Some(gap) = &self.modeling_gap {
            return Err(gap.clone());
        }

        let mut uid_map = BTreeMap::new();
        for obj in self.objects.values() {
            if let Some(uid) = obj.pointer("/metadata/uid").and_then(Value::as_str) {
                let next_id = uid_map.len() + 1;
                uid_map.entry(uid.to_string()).or_insert(next_id);
            }
        }
        let mut objects = Vec::with_capacity(self.objects.len());
        for (key, obj) in &self.objects {
            objects.push(project_object_key(
                key,
                obj,
                domains,
                counters,
                time_relations,
                &mut uid_map,
            )?);
        }

        let mut watch_queues = Vec::new();
        for (gvr, queue) in &self.watch_queues {
            if queue.is_empty() {
                continue;
            }
            let mut items = Vec::with_capacity(queue.len());
            for delta in queue {
                let rv = project_rv(gvr, Some(delta.resource_version.as_str()), domains)?;
                let object = match &delta.object {
                    Some(obj) => Some(project_object_key(
                        &delta.key,
                        obj,
                        domains,
                        counters,
                        time_relations,
                        &mut uid_map,
                    )?),
                    None => None,
                };
                items.push(WatchDeltaKey {
                    event_type: delta.event_type.clone(),
                    key: delta.key.clone(),
                    rv,
                    object,
                });
            }
            watch_queues.push((gvr.clone(), items));
        }

        Ok(ServerStateKey {
            objects,
            watch_queues,
            faults: self.faults.iter().cloned().collect(),
        })
    }

    /// Executes a single captured Kubernetes REST request against this server.
    pub fn handle_http(&mut self, req: &CapturedRequest, clock: &dyn Clock) -> RecordedResponse {
        let parsed = match parse_k8s_uri(&req.uri) {
            Ok(p) => p,
            Err(msg) => return status_response(400, "BadRequest", &msg),
        };

        if parsed
            .query
            .get("watch")
            .is_some_and(|v| v == "true" || v == "1")
        {
            let err = Inconclusive(format!(
                "streaming watch endpoint is not modeled ({} {})",
                req.method, req.uri
            ));
            let msg = err.0.clone();
            self.latch_modeling_gap(err);
            return status_response(500, "InternalError", &msg);
        }

        if parsed.query.get("dryRun").is_some_and(|v| !v.is_empty()) {
            let err = Inconclusive(format!(
                "dryRun is not modeled ({} {})",
                req.method, req.uri
            ));
            let msg = err.0.clone();
            self.latch_modeling_gap(err);
            return status_response(500, "InternalError", &msg);
        }
        if parsed
            .query
            .get("resourceVersionMatch")
            .is_some_and(|v| !v.is_empty())
        {
            let err = Inconclusive(format!(
                "resourceVersionMatch is not modeled ({} {})",
                req.method, req.uri
            ));
            let msg = err.0.clone();
            self.latch_modeling_gap(err);
            return status_response(500, "InternalError", &msg);
        }
        if parsed
            .query
            .get("fieldValidation")
            .is_some_and(|v| !v.is_empty() && v != "Ignore")
        {
            let err = Inconclusive(format!(
                "fieldValidation is not modeled ({} {})",
                req.method, req.uri
            ));
            let msg = err.0.clone();
            self.latch_modeling_gap(err);
            return status_response(500, "InternalError", &msg);
        }

        let Some(reg) = self.registry.get(&parsed.gvr).cloned() else {
            let kind = if is_builtin_group(&parsed.gvr.group) {
                "unregistered built-in resource"
            } else {
                "unregistered resource"
            };
            let err = Inconclusive(format!("{kind} {}", parsed.gvr));
            let msg = err.0.clone();
            self.latch_modeling_gap(err);
            return status_response(500, "InternalError", &msg);
        };

        let verb = http_verb(&req.method, parsed.name.is_some());
        if let Some(policy) = &self.rbac_policy.0 {
            let user = header_value(&req.headers, "impersonate-user")
                .unwrap_or("system:serviceaccount:default:controller")
                .to_string();
            let rbac_req = RbacRequest {
                user: user.clone(),
                verb: verb.to_string(),
                gvr: parsed.gvr.clone(),
                namespace: parsed.namespace.clone(),
                name: parsed.name.clone(),
                subresource: parsed.subresource.clone(),
            };
            if !policy(&rbac_req) {
                return status_response(
                    403,
                    "Forbidden",
                    &format!("user {:?} cannot {verb} {}", rbac_req.user, parsed.gvr),
                );
            }
            // Server-Side Apply creating a non-existent object requires BOTH
            // `patch` and `create` verbs in Kubernetes.
            let is_ssa = req.method == "PATCH"
                && header_value(&req.headers, "content-type")
                    .unwrap_or("")
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .eq_ignore_ascii_case("application/apply-patch+yaml");
            if is_ssa
                && parsed.subresource.is_none()
                && let Some(name) = parsed.name.as_deref()
            {
                let key = self.make_key(&reg, &parsed, name);
                if !self.objects.contains_key(&key) {
                    let create_req = RbacRequest {
                        user,
                        verb: "create".to_string(),
                        gvr: parsed.gvr.clone(),
                        namespace: parsed.namespace.clone(),
                        name: parsed.name.clone(),
                        subresource: None,
                    };
                    if !policy(&create_req) {
                        return status_response(
                            403,
                            "Forbidden",
                            &format!("user {:?} cannot create {}", create_req.user, parsed.gvr),
                        );
                    }
                }
            }
        }

        let is_mutating = matches!(req.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
        let active_fault = self.pop_fault(is_mutating);
        if let Some(ref f) = active_fault
            && (f.skip_writes || !is_mutating)
        {
            let (code, reason) = f.fault.status_and_reason();
            return status_response(code, reason, "injected fault");
        }

        let response = match (
            req.method.as_str(),
            parsed.name.as_deref(),
            parsed.subresource.as_deref(),
        ) {
            ("GET", None, None) => self.handle_list(&reg, &parsed),
            ("GET", Some(name), None) => self.handle_get(&reg, &parsed, name),
            ("GET", Some(name), Some("status")) if reg.has_status_subresource => {
                self.handle_get(&reg, &parsed, name)
            }
            ("GET", Some(name), Some("scale")) if reg.has_scale_subresource => {
                self.handle_get_scale(&reg, &parsed, name)
            }
            ("POST", None, None) => self.handle_create(&reg, &parsed, &req.body, clock),
            ("PUT", Some(name), None) => {
                self.handle_replace(&reg, &parsed, name, None, &req.body, clock)
            }
            ("PUT", Some(name), Some("status")) if reg.has_status_subresource => {
                self.handle_replace(&reg, &parsed, name, Some("status"), &req.body, clock)
            }
            ("PUT", Some(name), Some("scale")) if reg.has_scale_subresource => {
                self.handle_replace_scale(&reg, &parsed, name, &req.body, clock)
            }
            ("PATCH", Some(name), sub)
                if sub.is_none() || (sub == Some("status") && reg.has_status_subresource) =>
            {
                self.handle_patch(&reg, &parsed, name, sub, req, clock)
            }
            ("PATCH", Some(name), Some("scale")) if reg.has_scale_subresource => {
                self.handle_patch_scale(&reg, &parsed, name, req, clock)
            }
            ("DELETE", None, None) => {
                let err = Inconclusive(format!("delete_collection is not modeled for {}", reg.gvr));
                let msg = err.0.clone();
                self.latch_modeling_gap(err);
                status_response(500, "InternalError", &msg)
            }
            ("DELETE", Some(name), None) => {
                self.handle_delete(&reg, &parsed, name, &req.body, clock)
            }
            (_, _, Some(sub)) => status_response(
                404,
                "NotFound",
                &format!("subresource {sub:?} not found on {}", parsed.gvr),
            ),
            _ => status_response(
                405,
                "MethodNotAllowed",
                &format!("unsupported method {} for {}", req.method, req.uri),
            ),
        };

        if let Some(f) = active_fault {
            let (code, reason) = f.fault.status_and_reason();
            return status_response(code, reason, "injected post-write fault");
        }
        response
    }

    fn pop_fault(&mut self, is_mutating: bool) -> Option<InjectedFault> {
        let idx = self
            .faults
            .iter()
            .position(|f| !f.mutating_only || is_mutating)?;
        let fired = self.faults[idx].clone();
        let expired = if let Some(rem) = self.faults[idx].remaining.as_mut() {
            *rem = rem.saturating_sub(1);
            *rem == 0
        } else {
            false
        };
        if expired {
            self.faults.remove(idx);
        }
        Some(fired)
    }

    fn make_key(&self, reg: &ResourceRegistration, parsed: &ParsedUri, name: &str) -> ObjectKey {
        if reg.namespaced {
            ObjectKey::namespaced(
                reg.gvr.clone(),
                parsed.namespace.as_deref().unwrap_or("default"),
                name,
            )
        } else {
            ObjectKey::cluster(reg.gvr.clone(), name)
        }
    }

    fn handle_get(
        &self,
        reg: &ResourceRegistration,
        parsed: &ParsedUri,
        name: &str,
    ) -> RecordedResponse {
        let key = self.make_key(reg, parsed, name);
        match self.objects.get(&key) {
            Some(obj) => json_response(200, obj),
            None => status_response(404, "NotFound", &format!("{name} not found")),
        }
    }

    fn handle_list(&mut self, reg: &ResourceRegistration, parsed: &ParsedUri) -> RecordedResponse {
        let label_sel = parsed.query.get("labelSelector").map(String::as_str);
        let field_sel = parsed.query.get("fieldSelector").map(String::as_str);

        let label_terms = match label_sel.map(parse_label_selector).transpose() {
            Ok(t) => t.unwrap_or_default(),
            Err(msg) => return status_response(400, "BadRequest", &msg),
        };
        let field_terms = match field_sel.map(parse_field_selector).transpose() {
            Ok(t) => t.unwrap_or_default(),
            Err(FieldSelectorError::InvalidSyntax(msg)) => {
                return status_response(400, "BadRequest", &msg);
            }
            Err(FieldSelectorError::UnsupportedKey(msg)) => {
                let err = Inconclusive(msg.clone());
                self.latch_modeling_gap(err);
                return status_response(500, "InternalError", &msg);
            }
        };

        let matching: Vec<Value> = self
            .objects
            .iter()
            .filter(|(key, obj)| {
                if key.gvr != reg.gvr {
                    return false;
                }
                if let Some(ns) = &parsed.namespace
                    && key.namespace.as_deref() != Some(ns.as_str())
                {
                    return false;
                }
                matches_label_selector(obj, &label_terms)
                    && matches_field_selector(key, &field_terms)
            })
            .map(|(_, obj)| obj.clone())
            .collect();

        let offset = match parsed.query.get("continue").map(String::as_str) {
            None | Some("") => 0,
            Some(tok) => match tok.parse::<usize>() {
                Ok(n) if n <= matching.len() => n,
                _ => return status_response(410, "Expired", "invalid continue token"),
            },
        };

        let limit = match parsed.query.get("limit") {
            None => matching.len().saturating_sub(offset),
            Some(raw) => match raw.parse::<usize>() {
                Ok(n) if n > 0 => n,
                _ => return status_response(400, "BadRequest", "invalid limit parameter"),
            },
        };

        let end = offset.saturating_add(limit).min(matching.len());
        let page = matching[offset..end].to_vec();
        let mut metadata = Map::new();
        metadata.insert("resourceVersion".into(), Value::String(self.rv.to_string()));
        if end < matching.len() {
            metadata.insert("continue".into(), Value::String(end.to_string()));
        }

        let list_obj = json!({
            "apiVersion": reg.gvr.api_version(),
            "kind": format!("{}List", reg.kind),
            "metadata": Value::Object(metadata),
            "items": page,
        });
        json_response(200, &list_obj)
    }

    fn handle_create(
        &mut self,
        reg: &ResourceRegistration,
        parsed: &ParsedUri,
        body: &[u8],
        clock: &dyn Clock,
    ) -> RecordedResponse {
        let mut obj: Value = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                return status_response(400, "BadRequest", &format!("invalid JSON body: {e}"));
            }
        };
        let has_generate_name = obj
            .pointer("/metadata/generateName")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty());
        let Some(name) = obj
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
        else {
            if has_generate_name {
                let err = Inconclusive(format!(
                    "metadata.generateName is not modeled for {}",
                    reg.gvr
                ));
                let msg = err.0.clone();
                self.latch_modeling_gap(err);
                return status_response(500, "InternalError", &msg);
            }
            return status_response(422, "Invalid", "metadata.name is required");
        };

        if obj
            .pointer("/metadata/resourceVersion")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty())
        {
            return status_response(
                400,
                "BadRequest",
                "resourceVersion should not be set on objects to be created",
            );
        }

        let key = self.make_key(reg, parsed, &name);
        if self.objects.contains_key(&key) {
            return status_response(409, "AlreadyExists", &format!("{name} already exists"));
        }

        let rv = self.alloc_rv();
        let uid = self.alloc_uid();
        let inc = self.incarnations.entry(key.clone()).or_insert(0);
        *inc += 1;

        let map = ensure_object(&mut obj);
        map.insert("apiVersion".into(), Value::String(reg.gvr.api_version()));
        map.insert("kind".into(), Value::String(reg.kind.clone()));
        if reg.has_status_subresource {
            map.remove("status");
        }
        let meta = ensure_metadata(map);
        meta.insert("name".into(), Value::String(key.name.clone()));
        match &key.namespace {
            Some(ns) => {
                meta.insert("namespace".into(), Value::String(ns.clone()));
            }
            None => {
                meta.remove("namespace");
            }
        }
        meta.insert("uid".into(), Value::String(uid));
        meta.insert("resourceVersion".into(), Value::String(rv.to_string()));
        meta.insert("generation".into(), Value::Number(1.into()));
        meta.remove("deletionTimestamp");
        meta.entry("creationTimestamp")
            .or_insert_with(|| Value::String(clock.now_rfc3339()));
        normalize_object_meta(meta);

        apply_builtin_port_protocol_defaults(&reg.gvr, &mut obj);

        let manager = update_field_manager(parsed);
        record_update_ownership(
            &self.registry,
            reg,
            &Value::Null,
            &mut obj,
            None,
            &manager,
            clock,
        );

        let changed = diff_json_pointers(&Value::Null, &obj);
        self.objects.insert(key.clone(), obj.clone());
        self.created_or_deleted_objects = true;
        self.record_write(key.clone(), None, changed, true);
        self.push_watch("ADDED", key, &obj);
        json_response(201, &obj)
    }

    fn handle_replace(
        &mut self,
        reg: &ResourceRegistration,
        parsed: &ParsedUri,
        name: &str,
        subresource: Option<&str>,
        body: &[u8],
        clock: &dyn Clock,
    ) -> RecordedResponse {
        let key = self.make_key(reg, parsed, name);
        let Some(before) = self.objects.get(&key).cloned() else {
            return status_response(404, "NotFound", &format!("{name} not found"));
        };
        let mut incoming: Value = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                return status_response(400, "BadRequest", &format!("invalid JSON body: {e}"));
            }
        };
        if let Err(resp) = validate_update_preconditions(reg, &before, &incoming, true) {
            return resp;
        }
        let requested_mf = incoming.pointer("/metadata/managedFields").cloned();

        let mut after = if subresource == Some("status") {
            let mut next = before.clone();
            match incoming.get("status").cloned() {
                Some(status) => {
                    ensure_object(&mut next).insert("status".into(), status);
                }
                None => {
                    ensure_object(&mut next).remove("status");
                }
            }
            next
        } else {
            let incoming_map = ensure_object(&mut incoming);
            incoming_map.insert("apiVersion".into(), Value::String(reg.gvr.api_version()));
            incoming_map.insert("kind".into(), Value::String(reg.kind.clone()));
            if reg.has_status_subresource {
                match before.get("status").cloned() {
                    Some(existing_status) => {
                        incoming_map.insert("status".into(), existing_status);
                    }
                    None => {
                        incoming_map.remove("status");
                    }
                }
            }
            preserve_immutable_metadata(&before, &mut incoming, &key);
            apply_starting_managed_fields(&before, &mut incoming, requested_mf.as_ref());
            apply_builtin_port_protocol_defaults(&reg.gvr, &mut incoming);
            incoming
        };

        let manager = update_field_manager(parsed);
        record_update_ownership(
            &self.registry,
            reg,
            &before,
            &mut after,
            subresource,
            &manager,
            clock,
        );
        self.finalize_update(reg, key, before, &mut after, subresource)
    }

    fn handle_patch(
        &mut self,
        reg: &ResourceRegistration,
        parsed: &ParsedUri,
        name: &str,
        subresource: Option<&str>,
        req: &CapturedRequest,
        clock: &dyn Clock,
    ) -> RecordedResponse {
        let content_type = header_value(&req.headers, "content-type")
            .unwrap_or("application/merge-patch+json")
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();

        match content_type.as_str() {
            "application/merge-patch+json" => {
                self.handle_merge_patch(reg, parsed, name, subresource, &req.body, clock)
            }
            "application/json-patch+json" => {
                self.handle_json_patch(reg, parsed, name, subresource, &req.body, clock)
            }
            "application/apply-patch+yaml" => {
                self.handle_ssa_patch(reg, parsed, name, subresource, &req.body, clock)
            }
            "application/strategic-merge-patch+json" => {
                let err = Inconclusive(format!(
                    "strategic-merge-patch is not modeled for {}",
                    reg.gvr
                ));
                let msg = err.0.clone();
                self.latch_modeling_gap(err);
                status_response(500, "InternalError", &msg)
            }
            other => status_response(
                415,
                "UnsupportedMediaType",
                &format!("unsupported patch content-type {other:?}"),
            ),
        }
    }

    fn handle_merge_patch(
        &mut self,
        reg: &ResourceRegistration,
        parsed: &ParsedUri,
        name: &str,
        subresource: Option<&str>,
        body: &[u8],
        clock: &dyn Clock,
    ) -> RecordedResponse {
        let key = self.make_key(reg, parsed, name);
        let Some(before) = self.objects.get(&key).cloned() else {
            return status_response(404, "NotFound", &format!("{name} not found"));
        };
        let patch: Value = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                return status_response(400, "BadRequest", &format!("invalid JSON body: {e}"));
            }
        };
        let mut meta_candidate = before.clone();
        if let Some(meta_patch) = patch.get("metadata") {
            let mut meta_val = meta_candidate
                .get("metadata")
                .cloned()
                .unwrap_or(Value::Object(Map::new()));
            apply_merge_patch(&mut meta_val, meta_patch);
            ensure_object(&mut meta_candidate).insert("metadata".into(), meta_val);
        }
        if let Err(resp) = validate_update_preconditions(reg, &before, &meta_candidate, true) {
            return resp;
        }
        let requested_mf = patch.pointer("/metadata/managedFields").cloned();

        let mut after = before.clone();
        if subresource == Some("status") {
            if let Some(status_patch) = patch.get("status") {
                let mut status_val = after
                    .get("status")
                    .cloned()
                    .unwrap_or(Value::Object(Map::new()));
                apply_merge_patch(&mut status_val, status_patch);
                if status_val.is_null() {
                    ensure_object(&mut after).remove("status");
                } else {
                    ensure_object(&mut after).insert("status".into(), status_val);
                }
            }
        } else {
            let mut filtered_patch = patch;
            if reg.has_status_subresource
                && let Some(obj) = filtered_patch.as_object_mut()
            {
                obj.remove("status");
            }
            apply_merge_patch(&mut after, &filtered_patch);
            preserve_immutable_metadata(&before, &mut after, &key);
            if requested_mf.is_some() {
                apply_starting_managed_fields(&before, &mut after, requested_mf.as_ref());
            }
            apply_builtin_port_protocol_defaults(&reg.gvr, &mut after);
        }

        let manager = update_field_manager(parsed);
        record_update_ownership(
            &self.registry,
            reg,
            &before,
            &mut after,
            subresource,
            &manager,
            clock,
        );
        self.finalize_update(reg, key, before, &mut after, subresource)
    }

    fn handle_json_patch(
        &mut self,
        reg: &ResourceRegistration,
        parsed: &ParsedUri,
        name: &str,
        subresource: Option<&str>,
        body: &[u8],
        clock: &dyn Clock,
    ) -> RecordedResponse {
        let key = self.make_key(reg, parsed, name);
        let Some(before) = self.objects.get(&key).cloned() else {
            return status_response(404, "NotFound", &format!("{name} not found"));
        };
        let ops: Vec<Value> = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                return status_response(400, "BadRequest", &format!("invalid JSON patch: {e}"));
            }
        };

        let touched_managed_fields = subresource != Some("status")
            && ops.iter().any(|op| {
                op.get("path").and_then(Value::as_str).is_some_and(|p| {
                    p == "/metadata/managedFields" || p.starts_with("/metadata/managedFields/")
                })
            });

        let mut candidate = before.clone();
        for op in &ops {
            if let Err(msg) = apply_json_patch_op(&mut candidate, op) {
                return status_response(422, "Invalid", &msg);
            }
        }
        if let Err(resp) = validate_update_preconditions(reg, &before, &candidate, true) {
            return resp;
        }

        let mut after = before.clone();
        if subresource == Some("status") {
            match candidate.get("status").cloned() {
                Some(status) => {
                    ensure_object(&mut after).insert("status".into(), status);
                }
                None => {
                    ensure_object(&mut after).remove("status");
                }
            }
        } else {
            after = candidate;
            if reg.has_status_subresource {
                match before.get("status").cloned() {
                    Some(status) => {
                        ensure_object(&mut after).insert("status".into(), status);
                    }
                    None => {
                        ensure_object(&mut after).remove("status");
                    }
                }
            }
            preserve_immutable_metadata(&before, &mut after, &key);
            if touched_managed_fields {
                let requested_mf = after.pointer("/metadata/managedFields").cloned();
                apply_starting_managed_fields(&before, &mut after, requested_mf.as_ref());
            }
            apply_builtin_port_protocol_defaults(&reg.gvr, &mut after);
        }

        let manager = update_field_manager(parsed);
        record_update_ownership(
            &self.registry,
            reg,
            &before,
            &mut after,
            subresource,
            &manager,
            clock,
        );
        self.finalize_update(reg, key, before, &mut after, subresource)
    }

    fn handle_ssa_patch(
        &mut self,
        reg: &ResourceRegistration,
        parsed: &ParsedUri,
        name: &str,
        subresource: Option<&str>,
        body: &[u8],
        clock: &dyn Clock,
    ) -> RecordedResponse {
        let Some(field_manager) = parsed
            .query
            .get("fieldManager")
            .filter(|s| !s.is_empty())
            .cloned()
        else {
            return status_response(
                400,
                "BadRequest",
                "fieldManager is required for Server-Side Apply",
            );
        };
        let force = parsed
            .query
            .get("force")
            .is_some_and(|v| v == "true" || v == "1");

        let patch_val: Value = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                let err = Inconclusive(format!(
                    "non-JSON Server-Side Apply body is not modeled for {}: {e}",
                    reg.gvr
                ));
                let msg = err.0.clone();
                self.latch_modeling_gap(err);
                return status_response(500, "InternalError", &msg);
            }
        };
        let Some(patch_obj) = patch_val.as_object() else {
            let err = Inconclusive(format!(
                "non-object Server-Side Apply payload is not modeled for {}",
                reg.gvr
            ));
            let msg = err.0.clone();
            self.latch_modeling_gap(err);
            return status_response(500, "InternalError", &msg);
        };

        let key = self.make_key(reg, parsed, name);
        let existed = self.objects.contains_key(&key);
        if !existed && subresource.is_some() {
            return status_response(404, "NotFound", &format!("{name} not found"));
        }
        let live_for_cas = self.objects.get(&key).unwrap_or(&Value::Null);
        if let Err(resp) = validate_update_preconditions(reg, live_for_cas, &patch_val, false) {
            return resp;
        }

        // Apply endpoint isolation to the SSA patch payload.
        let mut scoped_patch =
            isolate_ssa_patch(patch_obj, reg.has_status_subresource, subresource);

        if subresource != Some("status") {
            apply_builtin_port_protocol_defaults_map(&reg.gvr, &mut scoped_patch);
        }

        // Validate EVERY list topology encountered in the patch before mutating.
        if let Err(err) = validate_ssa_value_topologies(&self.registry, &reg.gvr, &scoped_patch, "")
        {
            let msg = err.0.clone();
            self.latch_modeling_gap(err);
            return status_response(500, "InternalError", &msg);
        }

        let before = self.objects.get(&key).cloned().unwrap_or_else(|| {
            let mut base = Map::new();
            base.insert("apiVersion".into(), Value::String(reg.gvr.api_version()));
            base.insert("kind".into(), Value::String(reg.kind.clone()));
            let mut meta = Map::new();
            meta.insert("name".into(), Value::String(key.name.clone()));
            if let Some(ns) = &key.namespace {
                meta.insert("namespace".into(), Value::String(ns.clone()));
            }
            base.insert("metadata".into(), Value::Object(meta));
            Value::Object(base)
        });

        // Fail closed before mutation if any live MapByKeys element touched by
        // this patch is missing a required merge key.
        if existed
            && let Err(err) =
                validate_ssa_live_map_keys(&self.registry, &reg.gvr, &scoped_patch, &before, "")
        {
            let msg = err.0.clone();
            self.latch_modeling_gap(err);
            return status_response(500, "InternalError", &msg);
        }

        let sub_key = subresource.unwrap_or("");
        let mut managed = parse_managed_fields(&before);
        let managed_before = serialize_managed_fields_without_time(&managed);

        let is_self_apply = |e: &ManagedFieldEntry| {
            e.manager == field_manager && e.operation == "Apply" && e.subresource == sub_key
        };
        let old_fields = managed
            .iter()
            .find(|e| is_self_apply(e))
            .map(|e| e.fields_v1.clone())
            .unwrap_or_default();

        // Matches Kubernetes v1.34 skipNonAppliedManager.Apply: synthesize
        // `before-first-apply` (operation = "Update") ONLY when the object has
        // zero managers at all (`managed.is_empty()`).
        if existed
            && managed.is_empty()
            && let Some(before_obj) = before.as_object()
        {
            let before_scoped =
                isolate_ssa_patch(before_obj, reg.has_status_subresource, subresource);
            if !before_scoped.is_empty() {
                let bfa_fields =
                    extract_fields_v1_best_effort(&self.registry, &reg.gvr, &before_scoped, "");
                if !bfa_fields.is_empty() {
                    managed.push(ManagedFieldEntry {
                        manager: "before-first-apply".into(),
                        operation: "Update".into(),
                        api_version: reg.gvr.api_version(),
                        subresource: sub_key.to_string(),
                        fields_type: "FieldsV1".into(),
                        fields_v1: bfa_fields,
                        time: None,
                    });
                }
            }
        }

        // Validate list topologies across previously owned fields being pruned.
        if let Err(err) = validate_fields_v1_topologies(&self.registry, &reg.gvr, &old_fields, "") {
            let msg = err.0.clone();
            self.latch_modeling_gap(err);
            return status_response(500, "InternalError", &msg);
        }
        if existed
            && let Err(err) = validate_live_map_keys_for_fields_v1(
                &self.registry,
                &reg.gvr,
                &old_fields,
                &before,
                "",
            )
        {
            let msg = err.0.clone();
            self.latch_modeling_gap(err);
            return status_response(500, "InternalError", &msg);
        }

        // Check conflicts against all other Apply and Update managers across
        // overlapping subresources (main and /scale share spec.replicas).
        let mut conflicts = Vec::new();
        let mut takeovers: Vec<(usize, Vec<String>)> = Vec::new();
        for (idx, entry) in managed.iter().enumerate() {
            if is_self_apply(entry) || !subresources_overlap(&entry.subresource, sub_key) {
                continue;
            }
            let mut entry_takeovers = Vec::new();
            if let Err(err) = collect_ssa_conflicts(
                &self.registry,
                &reg.gvr,
                &scoped_patch,
                &before,
                &entry.fields_v1,
                "",
                &entry.manager,
                &mut conflicts,
                &mut entry_takeovers,
            ) {
                let msg = err.0.clone();
                self.latch_modeling_gap(err);
                return status_response(500, "InternalError", &msg);
            }
            if !entry_takeovers.is_empty() {
                takeovers.push((idx, entry_takeovers));
            }
        }

        if !conflicts.is_empty() && !force {
            return status_response(
                409,
                "Conflict",
                &format!("Apply failed with conflicts: {}", conflicts.join("; ")),
            );
        }

        // Remove conflicting ownership from other managers when force=true.
        if force {
            for (idx, paths) in takeovers {
                for p in paths {
                    remove_fields_v1_leaf(&mut managed[idx].fields_v1, &p);
                }
            }
        }

        // Merge scoped patch into live object.
        let mut after = before.clone();
        if let Err(err) = merge_ssa_object(
            &self.registry,
            &reg.gvr,
            ensure_object(&mut after),
            &scoped_patch,
            "",
        ) {
            let msg = err.0.clone();
            self.latch_modeling_gap(err);
            return status_response(500, "InternalError", &msg);
        }

        let new_fields = match extract_fields_v1(&self.registry, &reg.gvr, &scoped_patch, "") {
            Ok(f) => f,
            Err(err) => {
                let msg = err.0.clone();
                self.latch_modeling_gap(err);
                return status_response(500, "InternalError", &msg);
            }
        };

        // Collect all paths still owned by other managers (overlapping
        // subresources) so omitted-field pruning drops only our ownership on
        // co-owned fields.
        let other_owned: Vec<Map<String, Value>> = managed
            .iter()
            .filter(|e| !is_self_apply(e) && subresources_overlap(&e.subresource, sub_key))
            .map(|e| e.fields_v1.clone())
            .collect();

        let mut removed_paths = Vec::new();
        match prune_ssa_omitted(
            &self.registry,
            &reg.gvr,
            ensure_object(&mut after),
            &old_fields,
            &new_fields,
            &other_owned,
            "",
            "",
            &mut removed_paths,
        ) {
            Ok(()) => {}
            Err(PruneError::Inconclusive(err)) => {
                let msg = err.0.clone();
                self.latch_modeling_gap(err);
                return status_response(500, "InternalError", &msg);
            }
            Err(PruneError::Invalid(msg)) => {
                return status_response(422, "Invalid", &msg);
            }
        }

        if !removed_paths.is_empty() {
            for entry in &mut managed {
                if is_self_apply(entry) || !subresources_overlap(&entry.subresource, sub_key) {
                    continue;
                }
                for path in &removed_paths {
                    remove_fields_v1_leaf(&mut entry.fields_v1, path);
                }
            }
        }

        // Update managedFields entries.
        managed.retain(|e| !is_self_apply(e) && !e.fields_v1.is_empty());
        if !new_fields.is_empty() {
            managed.push(ManagedFieldEntry {
                manager: field_manager,
                operation: "Apply".into(),
                api_version: reg.gvr.api_version(),
                subresource: sub_key.to_string(),
                fields_type: "FieldsV1".into(),
                fields_v1: new_fields,
                time: Some(clock.now_rfc3339()),
            });
        }
        let managed_after = serialize_managed_fields_without_time(&managed);
        let managed_changed = managed_before != managed_after;

        let meta = ensure_metadata(ensure_object(&mut after));
        if managed.is_empty() {
            meta.remove("managedFields");
        } else {
            meta.insert("managedFields".into(), serialize_managed_fields(&managed));
        }

        if !existed {
            let rv = self.alloc_rv();
            let uid = self.alloc_uid();
            let inc = self.incarnations.entry(key.clone()).or_insert(0);
            *inc += 1;
            let meta = ensure_metadata(ensure_object(&mut after));
            meta.insert("name".into(), Value::String(key.name.clone()));
            match &key.namespace {
                Some(ns) => {
                    meta.insert("namespace".into(), Value::String(ns.clone()));
                }
                None => {
                    meta.remove("namespace");
                }
            }
            meta.insert("uid".into(), Value::String(uid));
            meta.insert("resourceVersion".into(), Value::String(rv.to_string()));
            meta.insert("generation".into(), Value::Number(1.into()));
            meta.remove("deletionTimestamp");
            meta.entry("creationTimestamp")
                .or_insert_with(|| Value::String(clock.now_rfc3339()));
            normalize_object_meta(meta);

            let changed = diff_json_pointers(&Value::Null, &after);
            self.objects.insert(key.clone(), after.clone());
            self.created_or_deleted_objects = true;
            self.record_write(
                key.clone(),
                subresource.map(ToOwned::to_owned),
                changed,
                true,
            );
            self.push_watch("ADDED", key, &after);
            return json_response(201, &after);
        }

        preserve_immutable_metadata(&before, &mut after, &key);
        if eq_without_rv_and_managed(&before, &after) && !managed_changed {
            return json_response(200, &before);
        }
        self.finalize_update(reg, key, before, &mut after, subresource)
    }

    fn handle_get_scale(
        &self,
        reg: &ResourceRegistration,
        parsed: &ParsedUri,
        name: &str,
    ) -> RecordedResponse {
        let key = self.make_key(reg, parsed, name);
        let Some(obj) = self.objects.get(&key) else {
            return status_response(404, "NotFound", &format!("{name} not found"));
        };
        json_response(200, &build_scale_object(obj))
    }

    fn handle_replace_scale(
        &mut self,
        reg: &ResourceRegistration,
        parsed: &ParsedUri,
        name: &str,
        body: &[u8],
        clock: &dyn Clock,
    ) -> RecordedResponse {
        let key = self.make_key(reg, parsed, name);
        let Some(before) = self.objects.get(&key).cloned() else {
            return status_response(404, "NotFound", &format!("{name} not found"));
        };
        let scale: Value = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                return status_response(400, "BadRequest", &format!("invalid JSON body: {e}"));
            }
        };
        if let Err(resp) = validate_update_preconditions(reg, &before, &scale, false) {
            return resp;
        }
        let mut after = before.clone();
        if let Some(replicas) = scale.pointer("/spec/replicas").cloned() {
            ensure_object(
                ensure_object(&mut after)
                    .entry("spec")
                    .or_insert_with(|| Value::Object(Map::new())),
            )
            .insert("replicas".into(), replicas);
        }
        let manager = update_field_manager(parsed);
        record_update_ownership(
            &self.registry,
            reg,
            &before,
            &mut after,
            Some("scale"),
            &manager,
            clock,
        );
        let resp = self.finalize_update(reg, key.clone(), before, &mut after, Some("scale"));
        if resp.status == 200 {
            return json_response(200, &build_scale_object(&after));
        }
        resp
    }

    fn handle_patch_scale(
        &mut self,
        reg: &ResourceRegistration,
        parsed: &ParsedUri,
        name: &str,
        req: &CapturedRequest,
        clock: &dyn Clock,
    ) -> RecordedResponse {
        let key = self.make_key(reg, parsed, name);
        let Some(before) = self.objects.get(&key).cloned() else {
            return status_response(404, "NotFound", &format!("{name} not found"));
        };
        let mut scale = build_scale_object(&before);
        let content_type = header_value(&req.headers, "content-type")
            .unwrap_or("application/merge-patch+json")
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        match content_type.as_str() {
            "application/merge-patch+json" => {
                let patch: Value = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(e) => {
                        return status_response(
                            400,
                            "BadRequest",
                            &format!("invalid JSON body: {e}"),
                        );
                    }
                };
                apply_merge_patch(&mut scale, &patch);
            }
            "application/json-patch+json" => {
                let ops: Vec<Value> = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(e) => {
                        return status_response(
                            400,
                            "BadRequest",
                            &format!("invalid JSON patch: {e}"),
                        );
                    }
                };
                for op in &ops {
                    if let Err(msg) = apply_json_patch_op(&mut scale, op) {
                        return status_response(422, "Invalid", &msg);
                    }
                }
            }
            other => {
                return status_response(
                    415,
                    "UnsupportedMediaType",
                    &format!("unsupported scale patch content-type {other:?}"),
                );
            }
        }
        if let Err(resp) = validate_update_preconditions(reg, &before, &scale, false) {
            return resp;
        }
        let mut after = before.clone();
        if let Some(replicas) = scale.pointer("/spec/replicas").cloned() {
            ensure_object(
                ensure_object(&mut after)
                    .entry("spec")
                    .or_insert_with(|| Value::Object(Map::new())),
            )
            .insert("replicas".into(), replicas);
        }
        let manager = update_field_manager(parsed);
        record_update_ownership(
            &self.registry,
            reg,
            &before,
            &mut after,
            Some("scale"),
            &manager,
            clock,
        );
        let resp = self.finalize_update(reg, key, before, &mut after, Some("scale"));
        if resp.status == 200 {
            return json_response(200, &build_scale_object(&after));
        }
        resp
    }

    fn handle_delete(
        &mut self,
        reg: &ResourceRegistration,
        parsed: &ParsedUri,
        name: &str,
        body: &[u8],
        clock: &dyn Clock,
    ) -> RecordedResponse {
        let key = self.make_key(reg, parsed, name);
        let mut expected_uid = parsed.query.get("uid").cloned();
        let mut expected_rv = parsed.query.get("resourceVersion").cloned();
        let mut propagation_policy = parsed.query.get("propagationPolicy").cloned();
        let mut has_orphan_dependents = parsed
            .query
            .get("orphanDependents")
            .is_some_and(|v| !v.is_empty());
        let mut has_grace_period = parsed
            .query
            .get("gracePeriodSeconds")
            .is_some_and(|v| !v.is_empty());
        let mut has_dry_run = parsed.query.get("dryRun").is_some_and(|v| !v.is_empty());

        if !body.is_empty() {
            let val: Value = match serde_json::from_slice(body) {
                Ok(v) => v,
                Err(e) => {
                    return status_response(
                        400,
                        "BadRequest",
                        &format!("invalid DeleteOptions JSON body: {e}"),
                    );
                }
            };
            if !val.is_object() {
                return status_response(
                    400,
                    "BadRequest",
                    "DeleteOptions body must be a JSON object",
                );
            }
            if let Some(pre) = val.get("preconditions")
                && !pre.is_null()
            {
                let Some(pre_obj) = pre.as_object() else {
                    return status_response(
                        400,
                        "BadRequest",
                        "DeleteOptions.preconditions must be a JSON object",
                    );
                };
                if let Some(uid_val) = pre_obj.get("uid")
                    && !uid_val.is_null()
                {
                    let Some(uid_str) = uid_val.as_str() else {
                        return status_response(
                            400,
                            "BadRequest",
                            "DeleteOptions.preconditions.uid must be a string",
                        );
                    };
                    if expected_uid.is_none() {
                        expected_uid = Some(uid_str.to_owned());
                    }
                }
                if let Some(rv_val) = pre_obj.get("resourceVersion")
                    && !rv_val.is_null()
                {
                    let Some(rv_str) = rv_val.as_str() else {
                        return status_response(
                            400,
                            "BadRequest",
                            "DeleteOptions.preconditions.resourceVersion must be a string",
                        );
                    };
                    if expected_rv.is_none() {
                        expected_rv = Some(rv_str.to_owned());
                    }
                }
            }
            if propagation_policy.is_none() {
                propagation_policy = val
                    .get("propagationPolicy")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
            }
            if val
                .get("orphanDependents")
                .and_then(Value::as_bool)
                .is_some()
            {
                has_orphan_dependents = true;
            }
            if val
                .get("gracePeriodSeconds")
                .and_then(Value::as_u64)
                .is_some()
            {
                has_grace_period = true;
            }
            if val
                .get("dryRun")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
            {
                has_dry_run = true;
            }
        }

        if has_dry_run {
            let err = Inconclusive(format!("dryRun is not modeled on DELETE {}", reg.gvr));
            let msg = err.0.clone();
            self.latch_modeling_gap(err);
            return status_response(500, "InternalError", &msg);
        }
        if let Some(policy) = propagation_policy.as_deref()
            && policy != "Background"
        {
            let err = Inconclusive(format!(
                "propagationPolicy {policy:?} is not modeled on DELETE {}",
                reg.gvr
            ));
            let msg = err.0.clone();
            self.latch_modeling_gap(err);
            return status_response(500, "InternalError", &msg);
        }
        if has_orphan_dependents {
            let err = Inconclusive(format!(
                "orphanDependents is not modeled on DELETE {}",
                reg.gvr
            ));
            let msg = err.0.clone();
            self.latch_modeling_gap(err);
            return status_response(500, "InternalError", &msg);
        }
        if has_grace_period {
            let err = Inconclusive(format!(
                "gracePeriodSeconds is not modeled on DELETE {}",
                reg.gvr
            ));
            let msg = err.0.clone();
            self.latch_modeling_gap(err);
            return status_response(500, "InternalError", &msg);
        }

        match self.delete_object_internal(
            &key,
            clock,
            expected_uid.as_deref(),
            expected_rv.as_deref(),
        ) {
            Ok(obj) => json_response(200, &obj),
            Err(resp) => resp,
        }
    }

    fn delete_object_internal(
        &mut self,
        key: &ObjectKey,
        clock: &dyn Clock,
        expected_uid: Option<&str>,
        expected_rv: Option<&str>,
    ) -> Result<Value, RecordedResponse> {
        let Some(before) = self.objects.get(key).cloned() else {
            return Err(status_response(
                404,
                "NotFound",
                &format!("{} not found", key.name),
            ));
        };
        if let Some(uid) = expected_uid
            && before.pointer("/metadata/uid").and_then(Value::as_str) != Some(uid)
        {
            return Err(status_response(409, "Conflict", "uid precondition failed"));
        }
        if let Some(rv) = expected_rv
            && before
                .pointer("/metadata/resourceVersion")
                .and_then(Value::as_str)
                != Some(rv)
        {
            return Err(status_response(
                409,
                "Conflict",
                "resourceVersion precondition failed",
            ));
        }

        let finalizers = object_finalizers(&before);
        if finalizers.is_empty() {
            let rv = self.alloc_rv();
            let mut deleted = before.clone();
            ensure_metadata(ensure_object(&mut deleted))
                .insert("resourceVersion".into(), Value::String(rv.to_string()));
            self.objects.remove(key);
            self.created_or_deleted_objects = true;
            let changed = diff_json_pointers(&before, &Value::Null);
            self.record_write(key.clone(), None, changed, true);
            self.push_watch("DELETED", key.clone(), &deleted);
            return Ok(deleted);
        }

        // Universal graceful-deletion rule: first DELETE setting
        // deletionTimestamp bumps metadata.generation by 1 if generation > 0.
        // Repeated DELETE calls while deletionTimestamp is already set are
        // no-ops.
        if before
            .pointer("/metadata/deletionTimestamp")
            .and_then(Value::as_str)
            .is_some()
        {
            return Ok(before);
        }

        let rv = self.alloc_rv();
        let mut after = before.clone();
        let meta = ensure_metadata(ensure_object(&mut after));
        meta.insert(
            "deletionTimestamp".into(),
            Value::String(clock.now_rfc3339()),
        );
        meta.insert("resourceVersion".into(), Value::String(rv.to_string()));
        if let Some(generation) = meta.get("generation").and_then(Value::as_i64)
            && generation > 0
        {
            meta.insert("generation".into(), Value::Number((generation + 1).into()));
        }

        let changed = diff_json_pointers(&before, &after);
        self.objects.insert(key.clone(), after.clone());
        self.record_write(key.clone(), None, changed, true);
        self.push_watch("MODIFIED", key.clone(), &after);
        Ok(after)
    }

    fn finalize_update(
        &mut self,
        reg: &ResourceRegistration,
        key: ObjectKey,
        before: Value,
        after: &mut Value,
        subresource: Option<&str>,
    ) -> RecordedResponse {
        // Immediate finalizer-cleared removal if deletionTimestamp was already
        // set and finalizers just became empty.
        let deleting = after
            .pointer("/metadata/deletionTimestamp")
            .and_then(Value::as_str)
            .is_some();
        let was_finalized = !object_finalizers(&before).is_empty();
        let now_finalized = !object_finalizers(after).is_empty();

        if eq_without_rv_and_managed(&before, after)
            && !(deleting && was_finalized && !now_finalized)
        {
            let before_mf = serialize_managed_fields_without_time(&parse_managed_fields(&before));
            let after_mf = serialize_managed_fields_without_time(&parse_managed_fields(after));
            if before_mf != after_mf {
                let rv = self.alloc_rv();
                ensure_metadata(ensure_object(after))
                    .insert("resourceVersion".into(), Value::String(rv.to_string()));
                self.objects.insert(key.clone(), after.clone());
                self.record_write(
                    key.clone(),
                    subresource.map(ToOwned::to_owned),
                    vec!["/metadata/managedFields".into()],
                    true,
                );
                self.push_watch("MODIFIED", key, after);
                return json_response(200, after);
            }
            return json_response(200, &before);
        }

        let rv = self.alloc_rv();
        let meta = ensure_metadata(ensure_object(after));
        meta.insert("resourceVersion".into(), Value::String(rv.to_string()));

        // Apply generation strategy on spec/body changes even while deleting
        // (finalizer-only cleanup touches metadata.finalizers and never bumps).
        if subresource != Some("status")
            && should_bump_generation(reg.generation_strategy, &before, after)
        {
            let generation = before
                .pointer("/metadata/generation")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            ensure_metadata(ensure_object(after))
                .insert("generation".into(), Value::Number((generation + 1).into()));
        }

        if deleting && !now_finalized {
            self.objects.remove(&key);
            self.created_or_deleted_objects = true;
            let changed = diff_json_pointers(&before, &Value::Null);
            self.record_write(
                key.clone(),
                subresource.map(ToOwned::to_owned),
                changed,
                true,
            );
            self.push_watch("DELETED", key, after);
            return json_response(200, after);
        }

        let changed = diff_json_pointers(&before, after);
        self.objects.insert(key.clone(), after.clone());
        self.record_write(
            key.clone(),
            subresource.map(ToOwned::to_owned),
            changed,
            true,
        );
        self.push_watch("MODIFIED", key, after);
        json_response(200, after)
    }

    fn record_write(
        &mut self,
        key: ObjectKey,
        subresource: Option<String>,
        changed_paths: Vec<String>,
        mutated: bool,
    ) {
        self.last_writes.push((key.clone(), subresource));
        if !changed_paths.is_empty() {
            self.last_changed_paths.push((key, changed_paths));
        }
        if mutated {
            self.mutated_server = true;
        }
    }

    fn push_watch(&mut self, event_type: &str, key: ObjectKey, obj: &Value) {
        let rv = obj
            .pointer("/metadata/resourceVersion")
            .and_then(Value::as_str)
            .unwrap_or("0")
            .to_string();
        self.watch_queues
            .entry(key.gvr.clone())
            .or_default()
            .push_back(WatchDelta {
                event_type: event_type.to_string(),
                key,
                resource_version: rv,
                object: Some(obj.clone()),
            });
    }

    fn alloc_rv(&mut self) -> u64 {
        self.rv += 1;
        self.rv
    }

    fn alloc_uid(&mut self) -> String {
        let id = self.next_uid;
        self.next_uid += 1;
        format!("uid-{id}")
    }
}

fn should_bump_generation(strategy: GenerationStrategy, before: &Value, after: &Value) -> bool {
    match strategy {
        GenerationStrategy::NoGeneration => false,
        GenerationStrategy::CrdWithStatusSubresource => {
            strip_meta_and_status(before) != strip_meta_and_status(after)
        }
        GenerationStrategy::CrdWithoutStatusSubresource => {
            strip_meta_only(before) != strip_meta_only(after)
        }
        GenerationStrategy::SpecOnly => before.get("spec") != after.get("spec"),
        GenerationStrategy::AppsV1Deployment => {
            before.get("spec") != after.get("spec")
                || before.pointer("/metadata/annotations") != after.pointer("/metadata/annotations")
        }
    }
}

fn strip_meta_only(v: &Value) -> Map<String, Value> {
    v.as_object()
        .map(|m| {
            m.iter()
                .filter(|(k, _)| k.as_str() != "metadata")
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        })
        .unwrap_or_default()
}

fn strip_meta_and_status(v: &Value) -> Map<String, Value> {
    v.as_object()
        .map(|m| {
            m.iter()
                .filter(|(k, _)| k.as_str() != "metadata" && k.as_str() != "status")
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        })
        .unwrap_or_default()
}

fn build_scale_object(obj: &Value) -> Value {
    let spec_replicas = obj
        .pointer("/spec/replicas")
        .cloned()
        .unwrap_or(Value::Number(1.into()));
    let status_replicas = obj
        .pointer("/status/replicas")
        .cloned()
        .unwrap_or(Value::Number(0.into()));
    json!({
        "apiVersion": "autoscaling/v1",
        "kind": "Scale",
        "metadata": obj.get("metadata").cloned().unwrap_or(Value::Object(Map::new())),
        "spec": { "replicas": spec_replicas },
        "status": { "replicas": status_replicas },
    })
}

fn preserve_immutable_metadata(before: &Value, after: &mut Value, key: &ObjectKey) {
    let meta = ensure_metadata(ensure_object(after));
    meta.insert("name".into(), Value::String(key.name.clone()));
    match &key.namespace {
        Some(ns) => {
            meta.insert("namespace".into(), Value::String(ns.clone()));
        }
        None => {
            meta.remove("namespace");
        }
    }
    if let Some(uid) = before.pointer("/metadata/uid").cloned() {
        meta.insert("uid".into(), uid);
    }
    if let Some(ts) = before.pointer("/metadata/creationTimestamp").cloned() {
        meta.insert("creationTimestamp".into(), ts);
    }
    if let Some(generation) = before.pointer("/metadata/generation").cloned() {
        meta.insert("generation".into(), generation);
    }
    if let Some(del) = before.pointer("/metadata/deletionTimestamp").cloned() {
        meta.insert("deletionTimestamp".into(), del);
    } else {
        // Clients may never set metadata.deletionTimestamp directly.
        meta.remove("deletionTimestamp");
    }
    normalize_object_meta(meta);
}

fn normalize_object_meta(meta: &mut Map<String, Value>) {
    for map_key in ["labels", "annotations"] {
        if matches!(meta.get(map_key), Some(Value::Null))
            || meta
                .get(map_key)
                .and_then(Value::as_object)
                .is_some_and(Map::is_empty)
        {
            meta.remove(map_key);
        }
    }
    for list_key in ["finalizers", "ownerReferences"] {
        if matches!(meta.get(list_key), Some(Value::Null))
            || meta
                .get(list_key)
                .and_then(Value::as_array)
                .is_some_and(Vec::is_empty)
        {
            meta.remove(list_key);
        }
    }
}

fn validate_update_preconditions(
    reg: &ResourceRegistration,
    before: &Value,
    candidate: &Value,
    require_rv_if_disallowed: bool,
) -> Result<(), RecordedResponse> {
    let raw_rv = candidate.pointer("/metadata/resourceVersion");
    if let Some(rv_val) = raw_rv
        && !rv_val.is_null()
        && !rv_val.is_string()
    {
        return Err(status_response(
            422,
            "Invalid",
            "metadata.resourceVersion must be a string",
        ));
    }
    let req_rv = raw_rv.and_then(Value::as_str).filter(|s| !s.is_empty());
    if require_rv_if_disallowed && !reg.allow_unconditional_update && req_rv.is_none() {
        return Err(status_response(
            422,
            "Invalid",
            "metadata.resourceVersion: must be specified for an update",
        ));
    }
    if let Some(rv) = req_rv {
        let live_rv = before
            .pointer("/metadata/resourceVersion")
            .and_then(Value::as_str)
            .unwrap_or("");
        if rv != live_rv {
            return Err(status_response(
                409,
                "Conflict",
                &format!("resourceVersion mismatch: expected {rv}, live {live_rv}"),
            ));
        }
    }

    let raw_uid = candidate.pointer("/metadata/uid");
    if let Some(uid_val) = raw_uid
        && !uid_val.is_null()
        && !uid_val.is_string()
    {
        return Err(status_response(
            422,
            "Invalid",
            "metadata.uid must be a string",
        ));
    }
    if let Some(req_uid) = raw_uid.and_then(Value::as_str).filter(|s| !s.is_empty())
        && let Some(live_uid) = before.pointer("/metadata/uid").and_then(Value::as_str)
        && req_uid != live_uid
    {
        return Err(status_response(
            409,
            "Conflict",
            &format!("uid mismatch: expected {req_uid}, live {live_uid}"),
        ));
    }
    Ok(())
}

fn ensure_object(v: &mut Value) -> &mut Map<String, Value> {
    if !v.is_object() {
        *v = Value::Object(Map::new());
    }
    v.as_object_mut().expect("object ensured")
}

fn ensure_metadata(obj: &mut Map<String, Value>) -> &mut Map<String, Value> {
    let entry = obj
        .entry("metadata")
        .or_insert_with(|| Value::Object(Map::new()));
    ensure_object(entry)
}

fn object_finalizers(obj: &Value) -> Vec<String> {
    obj.pointer("/metadata/finalizers")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn json_response(status: u16, body: &Value) -> RecordedResponse {
    RecordedResponse {
        status,
        headers: vec![("content-type".into(), "application/json".into())],
        body: serde_json::to_vec(body).expect("serialize JSON response"),
    }
}

fn status_response(code: u16, reason: &str, message: &str) -> RecordedResponse {
    let body = json!({
        "kind": "Status",
        "apiVersion": "v1",
        "metadata": {},
        "status": "Failure",
        "reason": reason,
        "message": message,
        "code": code,
    });
    json_response(code, &body)
}

fn http_verb(method: &str, has_name: bool) -> &'static str {
    match (method, has_name) {
        ("GET", false) => "list",
        ("GET", true) => "get",
        ("POST", _) => "create",
        ("PUT", _) => "update",
        ("PATCH", _) => "patch",
        ("DELETE", _) => "delete",
        _ => "unknown",
    }
}

// ---------------------------------------------------------------------------
// URI, query, labelSelector, and fieldSelector parsing
// ---------------------------------------------------------------------------

struct ParsedUri {
    gvr: GvrSelector,
    namespace: Option<String>,
    name: Option<String>,
    subresource: Option<String>,
    query: BTreeMap<String, String>,
}

fn parse_k8s_uri(uri: &str) -> Result<ParsedUri, String> {
    let without_scheme = if let Some(rest) = uri.split_once("://").map(|(_, r)| r) {
        rest.find('/').map_or("/", |idx| &rest[idx..])
    } else {
        uri
    };
    let (path, raw_query) = without_scheme
        .split_once('?')
        .map_or((without_scheme, ""), |(p, q)| (p, q));
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();

    let (group, version, rest) = match segs.as_slice() {
        ["api", v, rest @ ..] => ("", *v, rest),
        ["apis", g, v, rest @ ..] => (*g, *v, rest),
        _ => return Err(format!("unrecognized Kubernetes API path {path:?}")),
    };

    let (namespace, resource, name, subresource) = match rest {
        ["namespaces", ns, res] => (Some((*ns).to_string()), *res, None, None),
        ["namespaces", ns, res, name] => (
            Some((*ns).to_string()),
            *res,
            Some(percent_decode(name)),
            None,
        ),
        ["namespaces", ns, res, name, sub] => (
            Some((*ns).to_string()),
            *res,
            Some(percent_decode(name)),
            Some((*sub).to_string()),
        ),
        [res] => (None, *res, None, None),
        [res, name] => (None, *res, Some(percent_decode(name)), None),
        [res, name, sub] => (
            None,
            *res,
            Some(percent_decode(name)),
            Some((*sub).to_string()),
        ),
        _ => return Err(format!("unsupported Kubernetes API path {path:?}")),
    };

    let mut query = BTreeMap::new();
    for pair in raw_query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        query.insert(percent_decode(k), percent_decode(v));
    }

    Ok(ParsedUri {
        gvr: GvrSelector::new(group, version, resource),
        namespace,
        name,
        subresource,
        query,
    })
}

pub(crate) fn parse_gvr_from_uri(uri: &str) -> Option<GvrSelector> {
    parse_k8s_uri(uri).ok().map(|p| p.gvr)
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

enum LabelTerm {
    Eq(String, String),
    NotEq(String, String),
    Exists(String),
    NotExists(String),
    In(String, Vec<String>),
    NotIn(String, Vec<String>),
}

fn parse_label_selector(raw: &str) -> Result<Vec<LabelTerm>, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let mut terms = Vec::new();
    let mut idx = 0;
    while idx < raw.len() {
        let rest = raw[idx..].trim_start();
        if rest.is_empty() {
            break;
        }
        // Scan until comma outside parentheses.
        let mut depth = 0usize;
        let mut end = rest.len();
        for (i, ch) in rest.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => {
                    end = i;
                    break;
                }
                _ => {}
            }
        }
        let part = rest[..end].trim();
        let consumed = raw.len() - rest.len() + end;
        idx = (consumed + 1).min(raw.len());
        if part.is_empty() {
            continue;
        }

        if let Some((k, v)) = part.split_once("!=") {
            terms.push(LabelTerm::NotEq(k.trim().into(), v.trim().into()));
        } else if let Some((k, v)) = part.split_once("==") {
            terms.push(LabelTerm::Eq(k.trim().into(), v.trim().into()));
        } else if let Some((k, v)) = part.split_once('=') {
            terms.push(LabelTerm::Eq(k.trim().into(), v.trim().into()));
        } else if let Some((k, v)) = part.split_once(" notin ") {
            terms.push(LabelTerm::NotIn(k.trim().into(), parse_set_values(v)?));
        } else if let Some((k, v)) = part.split_once(" in ") {
            terms.push(LabelTerm::In(k.trim().into(), parse_set_values(v)?));
        } else if let Some(k) = part.strip_prefix('!') {
            terms.push(LabelTerm::NotExists(k.trim().into()));
        } else {
            terms.push(LabelTerm::Exists(part.into()));
        }
    }
    Ok(terms)
}

fn parse_set_values(raw: &str) -> Result<Vec<String>, String> {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .ok_or_else(|| format!("invalid label selector set {trimmed:?}"))?;
    Ok(inner
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect())
}

fn matches_label_selector(obj: &Value, terms: &[LabelTerm]) -> bool {
    let labels = obj.pointer("/metadata/labels").and_then(Value::as_object);
    terms.iter().all(|term| match term {
        LabelTerm::Eq(k, v) => {
            labels.and_then(|m| m.get(k)).and_then(Value::as_str) == Some(v.as_str())
        }
        LabelTerm::NotEq(k, v) => {
            labels.and_then(|m| m.get(k)).and_then(Value::as_str) != Some(v.as_str())
        }
        LabelTerm::Exists(k) => labels.is_some_and(|m| m.contains_key(k)),
        LabelTerm::NotExists(k) => !labels.is_some_and(|m| m.contains_key(k)),
        LabelTerm::In(k, vs) => labels
            .and_then(|m| m.get(k))
            .and_then(Value::as_str)
            .is_some_and(|val| vs.iter().any(|candidate| candidate == val)),
        LabelTerm::NotIn(k, vs) => !labels
            .and_then(|m| m.get(k))
            .and_then(Value::as_str)
            .is_some_and(|val| vs.iter().any(|candidate| candidate == val)),
    })
}

enum FieldTerm {
    Name(String),
    NotName(String),
    Namespace(String),
    NotNamespace(String),
}

enum FieldSelectorError {
    InvalidSyntax(String),
    UnsupportedKey(String),
}

fn parse_field_selector(raw: &str) -> Result<Vec<FieldTerm>, FieldSelectorError> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let mut terms = Vec::new();
    for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Some((k, v)) = part.split_once("!=") {
            match k.trim() {
                "metadata.name" => terms.push(FieldTerm::NotName(v.trim().into())),
                "metadata.namespace" => terms.push(FieldTerm::NotNamespace(v.trim().into())),
                other => {
                    return Err(FieldSelectorError::UnsupportedKey(format!(
                        "unsupported fieldSelector key {other:?}"
                    )));
                }
            }
        } else if let Some((k, v)) = part.split_once("==").or_else(|| part.split_once('=')) {
            match k.trim() {
                "metadata.name" => terms.push(FieldTerm::Name(v.trim().into())),
                "metadata.namespace" => terms.push(FieldTerm::Namespace(v.trim().into())),
                other => {
                    return Err(FieldSelectorError::UnsupportedKey(format!(
                        "unsupported fieldSelector key {other:?}"
                    )));
                }
            }
        } else {
            return Err(FieldSelectorError::InvalidSyntax(format!(
                "invalid fieldSelector term {part:?}"
            )));
        }
    }
    Ok(terms)
}

fn matches_field_selector(key: &ObjectKey, terms: &[FieldTerm]) -> bool {
    terms.iter().all(|term| match term {
        FieldTerm::Name(v) => key.name == *v,
        FieldTerm::NotName(v) => key.name != *v,
        FieldTerm::Namespace(v) => key.namespace.as_deref() == Some(v.as_str()),
        FieldTerm::NotNamespace(v) => key.namespace.as_deref() != Some(v.as_str()),
    })
}

// ---------------------------------------------------------------------------
// Merge Patch (RFC 7396) and JSON Patch (RFC 6902)
// ---------------------------------------------------------------------------

fn apply_merge_patch(target: &mut Value, patch: &Value) {
    match patch {
        Value::Object(patch_map) => {
            let target_map = ensure_object(target);
            for (k, v) in patch_map {
                if v.is_null() {
                    target_map.remove(k);
                } else {
                    let entry = target_map.entry(k.clone()).or_insert(Value::Null);
                    apply_merge_patch(entry, v);
                }
            }
        }
        other => {
            *target = other.clone();
        }
    }
}

fn apply_json_patch_op(doc: &mut Value, op: &Value) -> Result<(), String> {
    let op_name = op
        .get("op")
        .and_then(Value::as_str)
        .ok_or_else(|| "json patch op missing 'op' field".to_string())?;
    let path = op
        .get("path")
        .and_then(Value::as_str)
        .ok_or_else(|| "json patch op missing 'path' field".to_string())?;
    let tokens = parse_json_pointer(path)?;

    match op_name {
        "test" => {
            let expected = op
                .get("value")
                .ok_or_else(|| "json patch 'test' missing 'value'".to_string())?;
            match resolve_json_pointer(doc, &tokens) {
                Some(actual) => {
                    if actual != expected {
                        return Err(format!("test failed at {path:?}"));
                    }
                    Ok(())
                }
                None => {
                    if expected.is_null()
                        && let Some((_, parent_tokens)) = tokens.split_last()
                        && matches!(
                            resolve_json_pointer(doc, parent_tokens),
                            Some(Value::Object(_))
                        )
                    {
                        return Ok(());
                    }
                    Err(format!("test failed: path {path:?} does not exist"))
                }
            }
        }
        "add" => {
            let value = op
                .get("value")
                .cloned()
                .ok_or_else(|| "json patch 'add' missing 'value'".to_string())?;
            json_patch_add(doc, &tokens, value)
        }
        "remove" => json_patch_remove(doc, &tokens).map(|_| ()),
        "replace" => {
            let value = op
                .get("value")
                .cloned()
                .ok_or_else(|| "json patch 'replace' missing 'value'".to_string())?;
            if resolve_json_pointer(doc, &tokens).is_none() {
                return Err(format!("replace failed: path {path:?} does not exist"));
            }
            json_patch_replace(doc, &tokens, value)
        }
        "move" => {
            let from = op
                .get("from")
                .and_then(Value::as_str)
                .ok_or_else(|| "json patch 'move' missing 'from'".to_string())?;
            let from_tokens = parse_json_pointer(from)?;
            let val = json_patch_remove(doc, &from_tokens)?;
            json_patch_add(doc, &tokens, val)
        }
        "copy" => {
            let from = op
                .get("from")
                .and_then(Value::as_str)
                .ok_or_else(|| "json patch 'copy' missing 'from'".to_string())?;
            let from_tokens = parse_json_pointer(from)?;
            let val = resolve_json_pointer(doc, &from_tokens)
                .cloned()
                .ok_or_else(|| format!("copy failed: source {from:?} does not exist"))?;
            json_patch_add(doc, &tokens, val)
        }
        other => Err(format!("unsupported json patch op {other:?}")),
    }
}

fn parse_json_pointer(pointer: &str) -> Result<Vec<String>, String> {
    if pointer.is_empty() {
        return Ok(Vec::new());
    }
    let rest = pointer
        .strip_prefix('/')
        .ok_or_else(|| format!("invalid JSON pointer {pointer:?}"))?;
    Ok(rest
        .split('/')
        .map(|s| s.replace("~1", "/").replace("~0", "~"))
        .collect())
}

fn escape_json_pointer_token(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

fn resolve_json_pointer<'a>(doc: &'a Value, tokens: &[String]) -> Option<&'a Value> {
    let mut cur = doc;
    for tok in tokens {
        match cur {
            Value::Object(map) => cur = map.get(tok)?,
            Value::Array(arr) => {
                let idx = tok.parse::<usize>().ok()?;
                cur = arr.get(idx)?;
            }
            _ => return None,
        }
    }
    Some(cur)
}

fn resolve_parent_mut<'a>(doc: &'a mut Value, tokens: &[String]) -> Result<&'a mut Value, String> {
    let mut cur = doc;
    for tok in tokens {
        cur = match cur {
            Value::Object(map) => map
                .get_mut(tok)
                .ok_or_else(|| format!("missing parent key {tok:?}"))?,
            Value::Array(arr) => {
                let idx = tok
                    .parse::<usize>()
                    .map_err(|_| format!("invalid array index {tok:?}"))?;
                arr.get_mut(idx)
                    .ok_or_else(|| format!("array index {idx} out of bounds"))?
            }
            _ => return Err(format!("cannot traverse scalar at {tok:?}")),
        };
    }
    Ok(cur)
}

fn json_patch_add(doc: &mut Value, tokens: &[String], value: Value) -> Result<(), String> {
    if tokens.is_empty() {
        *doc = value;
        return Ok(());
    }
    let (last, parent_tokens) = tokens.split_last().expect("non-empty");
    let parent = resolve_parent_mut(doc, parent_tokens)?;
    match parent {
        Value::Object(map) => {
            map.insert(last.clone(), value);
            Ok(())
        }
        Value::Array(arr) => {
            if last == "-" {
                arr.push(value);
                Ok(())
            } else {
                let idx = last
                    .parse::<usize>()
                    .map_err(|_| format!("invalid array index {last:?}"))?;
                if idx > arr.len() {
                    return Err(format!("array index {idx} out of bounds"));
                }
                arr.insert(idx, value);
                Ok(())
            }
        }
        _ => Err("cannot add into non-container".into()),
    }
}

fn json_patch_replace(doc: &mut Value, tokens: &[String], value: Value) -> Result<(), String> {
    if tokens.is_empty() {
        *doc = value;
        return Ok(());
    }
    let (last, parent_tokens) = tokens.split_last().expect("non-empty");
    let parent = resolve_parent_mut(doc, parent_tokens)?;
    match parent {
        Value::Object(map) => {
            if !map.contains_key(last) {
                return Err(format!("missing key {last:?}"));
            }
            map.insert(last.clone(), value);
            Ok(())
        }
        Value::Array(arr) => {
            let idx = last
                .parse::<usize>()
                .map_err(|_| format!("invalid array index {last:?}"))?;
            let slot = arr
                .get_mut(idx)
                .ok_or_else(|| format!("array index {idx} out of bounds"))?;
            *slot = value;
            Ok(())
        }
        _ => Err("cannot replace in non-container".into()),
    }
}

fn json_patch_remove(doc: &mut Value, tokens: &[String]) -> Result<Value, String> {
    if tokens.is_empty() {
        return Err("cannot remove document root".into());
    }
    let (last, parent_tokens) = tokens.split_last().expect("non-empty");
    let parent = resolve_parent_mut(doc, parent_tokens)?;
    match parent {
        Value::Object(map) => map
            .remove(last)
            .ok_or_else(|| format!("missing key {last:?}")),
        Value::Array(arr) => {
            let idx = last
                .parse::<usize>()
                .map_err(|_| format!("invalid array index {last:?}"))?;
            if idx >= arr.len() {
                return Err(format!("array index {idx} out of bounds"));
            }
            Ok(arr.remove(idx))
        }
        _ => Err("cannot remove from non-container".into()),
    }
}

// ---------------------------------------------------------------------------
// JSON pointer diff (ignoring /metadata/resourceVersion and managedFields)
// ---------------------------------------------------------------------------

fn diff_json_pointers(before: &Value, after: &Value) -> Vec<String> {
    let mut out = Vec::new();
    diff_recursive(before, after, "", &mut out);
    out.sort();
    out.dedup();
    out
}

fn diff_recursive(before: &Value, after: &Value, prefix: &str, out: &mut Vec<String>) {
    if prefix == "/metadata/resourceVersion" || prefix == "/metadata/managedFields" {
        return;
    }
    if before == after {
        return;
    }
    match (before, after) {
        (Value::Object(bm), Value::Object(am)) => {
            let mut keys: BTreeSet<&str> = BTreeSet::new();
            for k in bm.keys() {
                keys.insert(k.as_str());
            }
            for k in am.keys() {
                keys.insert(k.as_str());
            }
            for k in keys {
                let child_ptr = format!("{prefix}/{}", escape_json_pointer_token(k));
                let bv = bm.get(k).unwrap_or(&Value::Null);
                let av = am.get(k).unwrap_or(&Value::Null);
                diff_recursive(bv, av, &child_ptr, out);
            }
        }
        (Value::Array(ba), Value::Array(aa)) if ba.len() == aa.len() => {
            for (idx, (bv, av)) in ba.iter().zip(aa.iter()).enumerate() {
                let child_ptr = format!("{prefix}/{idx}");
                diff_recursive(bv, av, &child_ptr, out);
            }
        }
        _ => {
            if !prefix.is_empty() {
                out.push(prefix.to_string());
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Fail-closed Server-Side Apply (FieldsV1 + list topology enforcement)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct ManagedFieldEntry {
    manager: String,
    operation: String,
    api_version: String,
    subresource: String,
    fields_type: String,
    fields_v1: Map<String, Value>,
    time: Option<String>,
}

fn parse_managed_fields(obj: &Value) -> Vec<ManagedFieldEntry> {
    obj.pointer("/metadata/managedFields")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| {
                    let m = v.as_object()?;
                    Some(ManagedFieldEntry {
                        manager: m.get("manager")?.as_str()?.to_string(),
                        operation: m
                            .get("operation")
                            .and_then(Value::as_str)
                            .unwrap_or("Apply")
                            .to_string(),
                        api_version: m
                            .get("apiVersion")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                        subresource: m
                            .get("subresource")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                        fields_type: m
                            .get("fieldsType")
                            .and_then(Value::as_str)
                            .unwrap_or("FieldsV1")
                            .to_string(),
                        fields_v1: m
                            .get("fieldsV1")
                            .and_then(Value::as_object)
                            .cloned()
                            .unwrap_or_default(),
                        time: m.get("time").and_then(Value::as_str).map(ToOwned::to_owned),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn serialize_managed_fields(entries: &[ManagedFieldEntry]) -> Value {
    Value::Array(
        entries
            .iter()
            .map(|e| {
                let mut m = Map::new();
                m.insert("manager".into(), Value::String(e.manager.clone()));
                m.insert("operation".into(), Value::String(e.operation.clone()));
                m.insert("apiVersion".into(), Value::String(e.api_version.clone()));
                if !e.subresource.is_empty() {
                    m.insert("subresource".into(), Value::String(e.subresource.clone()));
                }
                m.insert("fieldsType".into(), Value::String(e.fields_type.clone()));
                m.insert("fieldsV1".into(), Value::Object(e.fields_v1.clone()));
                if let Some(t) = &e.time {
                    m.insert("time".into(), Value::String(t.clone()));
                }
                Value::Object(m)
            })
            .collect(),
    )
}

fn serialize_managed_fields_without_time(entries: &[ManagedFieldEntry]) -> Vec<Value> {
    let mut vals: Vec<Value> = entries
        .iter()
        .map(|e| {
            let mut m = Map::new();
            m.insert("manager".into(), Value::String(e.manager.clone()));
            m.insert("operation".into(), Value::String(e.operation.clone()));
            m.insert("apiVersion".into(), Value::String(e.api_version.clone()));
            m.insert("subresource".into(), Value::String(e.subresource.clone()));
            m.insert("fieldsType".into(), Value::String(e.fields_type.clone()));
            m.insert("fieldsV1".into(), Value::Object(e.fields_v1.clone()));
            Value::Object(m)
        })
        .collect();
    vals.sort_by_key(|v| v.to_string());
    vals
}

fn try_parse_managed_fields(arr: &[Value]) -> Option<Vec<ManagedFieldEntry>> {
    let mut out = Vec::with_capacity(arr.len());
    for v in arr {
        let m = v.as_object()?;
        let manager = m.get("manager")?.as_str()?.trim();
        if manager.is_empty() {
            return None;
        }
        let operation = match m.get("operation") {
            Some(op) => op.as_str()?.to_string(),
            None => "Apply".to_string(),
        };
        let api_version = match m.get("apiVersion") {
            Some(av) => av.as_str()?.to_string(),
            None => String::new(),
        };
        let subresource = match m.get("subresource") {
            Some(sr) => sr.as_str()?.to_string(),
            None => String::new(),
        };
        let fields_type = match m.get("fieldsType") {
            Some(ft) => ft.as_str()?.to_string(),
            None => "FieldsV1".to_string(),
        };
        let fields_v1 = match m.get("fieldsV1") {
            Some(fv) => fv.as_object()?.clone(),
            None => Map::new(),
        };
        let time = match m.get("time") {
            Some(t) => Some(t.as_str()?.to_string()),
            None => None,
        };
        out.push(ManagedFieldEntry {
            manager: manager.to_string(),
            operation,
            api_version,
            subresource,
            fields_type,
            fields_v1,
            time,
        });
    }
    Some(out)
}

fn restore_live_managed_fields(before: &Value, after: &mut Value) {
    let meta = ensure_metadata(ensure_object(after));
    match before.pointer("/metadata/managedFields").cloned() {
        Some(mf) => {
            meta.insert("managedFields".into(), mf);
        }
        None => {
            meta.remove("managedFields");
        }
    }
}

/// Resolves the starting `managedFields` for an `Update`-style write following
/// Kubernetes v1.34 `decodeLiveOrNew` semantics:
/// - `[]` or `[{}]` explicitly resets managers to empty.
/// - omitted/`null`/undecodable falls back to live `before` managers.
/// - a valid non-empty array matching live (ignoring timestamps) restores live
///   verbatim so read-modify-write never triggers timestamp-only churn.
/// - a valid non-empty array differing from live is used as the starting set.
fn apply_starting_managed_fields(before: &Value, after: &mut Value, requested: Option<&Value>) {
    match requested {
        None | Some(Value::Null) => restore_live_managed_fields(before, after),
        Some(Value::Array(arr))
            if arr.is_empty()
                || (arr.len() == 1 && arr[0].as_object().is_some_and(Map::is_empty)) =>
        {
            ensure_metadata(ensure_object(after)).remove("managedFields");
        }
        Some(Value::Array(arr)) => match try_parse_managed_fields(arr) {
            Some(entries) => {
                let req_norm = serialize_managed_fields_without_time(&entries);
                let live_norm =
                    serialize_managed_fields_without_time(&parse_managed_fields(before));
                if req_norm == live_norm {
                    restore_live_managed_fields(before, after);
                } else {
                    ensure_metadata(ensure_object(after))
                        .insert("managedFields".into(), serialize_managed_fields(&entries));
                }
            }
            None => restore_live_managed_fields(before, after),
        },
        Some(_) => restore_live_managed_fields(before, after),
    }
}

fn default_ports_protocol_tcp(ports: &mut [Value]) {
    for port in ports {
        if let Some(pm) = port.as_object_mut()
            && pm.get("protocol").is_none_or(Value::is_null)
        {
            pm.insert("protocol".into(), Value::String("TCP".into()));
        }
    }
}

fn apply_builtin_port_protocol_defaults(gvr: &GvrSelector, obj: &mut Value) {
    if let Some(map) = obj.as_object_mut() {
        apply_builtin_port_protocol_defaults_map(gvr, map);
    }
}

fn apply_builtin_port_protocol_defaults_map(gvr: &GvrSelector, map: &mut Map<String, Value>) {
    if gvr.group.is_empty() && gvr.version == "v1" && gvr.resource == "services" {
        if let Some(ports) = map
            .get_mut("spec")
            .and_then(Value::as_object_mut)
            .and_then(|spec| spec.get_mut("ports"))
            .and_then(Value::as_array_mut)
        {
            default_ports_protocol_tcp(ports);
        }
    } else if gvr.group == "apps"
        && gvr.version == "v1"
        && gvr.resource == "deployments"
        && let Some(pod_spec) = map
            .get_mut("spec")
            .and_then(Value::as_object_mut)
            .and_then(|spec| spec.get_mut("template"))
            .and_then(Value::as_object_mut)
            .and_then(|tmpl| tmpl.get_mut("spec"))
            .and_then(Value::as_object_mut)
    {
        for field in ["containers", "initContainers", "ephemeralContainers"] {
            if let Some(containers) = pod_spec.get_mut(field).and_then(Value::as_array_mut) {
                for container in containers {
                    if let Some(ports) = container
                        .as_object_mut()
                        .and_then(|c| c.get_mut("ports"))
                        .and_then(Value::as_array_mut)
                    {
                        default_ports_protocol_tcp(ports);
                    }
                }
            }
        }
    }
}

fn isolate_ssa_patch(
    patch_obj: &Map<String, Value>,
    has_status_subresource: bool,
    subresource: Option<&str>,
) -> Map<String, Value> {
    let mut out = Map::new();
    if subresource == Some("status") {
        if let Some(status) = patch_obj.get("status") {
            out.insert("status".into(), status.clone());
        }
        return out;
    }
    for (k, v) in patch_obj {
        if k == "apiVersion" || k == "kind" {
            continue;
        }
        if has_status_subresource && k == "status" {
            continue;
        }
        if k == "metadata" {
            if let Some(meta) = v.as_object() {
                let mut filtered_meta = Map::new();
                for (mk, mv) in meta {
                    if matches!(
                        mk.as_str(),
                        "name"
                            | "namespace"
                            | "uid"
                            | "resourceVersion"
                            | "generation"
                            | "creationTimestamp"
                            | "deletionTimestamp"
                            | "selfLink"
                            | "managedFields"
                    ) {
                        continue;
                    }
                    filtered_meta.insert(mk.clone(), mv.clone());
                }
                if !filtered_meta.is_empty() {
                    out.insert("metadata".into(), Value::Object(filtered_meta));
                }
            }
            continue;
        }
        out.insert(k.clone(), v.clone());
    }
    out
}

fn validate_ssa_value_topologies(
    registry: &ResourceRegistry,
    gvr: &GvrSelector,
    obj: &Map<String, Value>,
    norm_ptr: &str,
) -> Result<(), Inconclusive> {
    for (k, v) in obj {
        let child_ptr = format!("{norm_ptr}/{}", escape_json_pointer_token(k));
        match v {
            Value::Object(m) => validate_ssa_value_topologies(registry, gvr, m, &child_ptr)?,
            Value::Array(arr) => {
                let topo = registry.list_topology(gvr, &child_ptr).ok_or_else(|| {
                    Inconclusive(format!(
                        "unknown SSA list topology at {child_ptr} for {gvr}"
                    ))
                })?;
                match topo {
                    ListTopology::Atomic => {}
                    ListTopology::Set => {
                        for elem in arr {
                            if elem.is_object() || elem.is_array() {
                                return Err(Inconclusive(format!(
                                    "non-scalar element in Set SSA list at {child_ptr} for {gvr}"
                                )));
                            }
                        }
                    }
                    ListTopology::MapByKeys(keys) => {
                        for elem in arr {
                            let em = elem.as_object().ok_or_else(|| {
                                Inconclusive(format!(
                                    "non-object element in MapByKeys SSA list at {child_ptr} for {gvr}"
                                ))
                            })?;
                            for key_name in keys {
                                if !em.get(key_name).is_some_and(|v| !v.is_null()) {
                                    return Err(Inconclusive(format!(
                                        "missing map key {key_name:?} in SSA list at {child_ptr} for {gvr}"
                                    )));
                                }
                            }
                            validate_ssa_value_topologies(registry, gvr, em, &child_ptr)?;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn validate_live_map_keys_in_array(
    gvr: &GvrSelector,
    child_ptr: &str,
    keys: &[String],
    live_arr: &[Value],
) -> Result<(), Inconclusive> {
    for live_elem in live_arr {
        let lm = live_elem.as_object().ok_or_else(|| {
            Inconclusive(format!(
                "non-object live element in MapByKeys list at {child_ptr} for {gvr}"
            ))
        })?;
        for key_name in keys {
            if !lm.get(key_name).is_some_and(|v| !v.is_null()) {
                return Err(Inconclusive(format!(
                    "missing map key {key_name:?} in live MapByKeys list at {child_ptr} for {gvr}"
                )));
            }
        }
    }
    Ok(())
}

fn validate_ssa_live_map_keys(
    registry: &ResourceRegistry,
    gvr: &GvrSelector,
    patch: &Map<String, Value>,
    live: &Value,
    norm_ptr: &str,
) -> Result<(), Inconclusive> {
    let Some(live_obj) = live.as_object() else {
        return Ok(());
    };
    for (k, pv) in patch {
        let Some(lv) = live_obj.get(k) else {
            continue;
        };
        let child_ptr = format!("{norm_ptr}/{}", escape_json_pointer_token(k));
        match pv {
            Value::Object(pm) => {
                validate_ssa_live_map_keys(registry, gvr, pm, lv, &child_ptr)?;
            }
            Value::Array(patch_arr) => {
                if let Some(ListTopology::MapByKeys(keys)) = registry.list_topology(gvr, &child_ptr)
                    && let Some(live_arr) = lv.as_array()
                {
                    validate_live_map_keys_in_array(gvr, &child_ptr, keys, live_arr)?;
                    for patch_elem in patch_arr {
                        let Some(pm) = patch_elem.as_object() else {
                            continue;
                        };
                        let kkey = format_map_key(pm, keys);
                        if let Some(live_elem) = live_arr.iter().find(|le| {
                            le.as_object()
                                .is_some_and(|lm| element_matches_map_key(lm, keys, &kkey))
                        }) {
                            validate_ssa_live_map_keys(registry, gvr, pm, live_elem, &child_ptr)?;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn validate_live_map_keys_for_fields_v1(
    registry: &ResourceRegistry,
    gvr: &GvrSelector,
    fields: &Map<String, Value>,
    live: &Value,
    norm_ptr: &str,
) -> Result<(), Inconclusive> {
    let Some(live_obj) = live.as_object() else {
        return Ok(());
    };
    for (fkey, fv) in fields {
        let Some(field_name) = fkey.strip_prefix("f:") else {
            continue;
        };
        let Some(sub) = fv.as_object() else {
            continue;
        };
        if sub.is_empty() {
            continue;
        }
        let Some(lv) = live_obj.get(field_name) else {
            continue;
        };
        let child_ptr = format!("{norm_ptr}/{}", escape_json_pointer_token(field_name));
        if lv.is_object() {
            validate_live_map_keys_for_fields_v1(registry, gvr, sub, lv, &child_ptr)?;
        } else if let Some(live_arr) = lv.as_array()
            && let Some(ListTopology::MapByKeys(keys)) = registry.list_topology(gvr, &child_ptr)
        {
            validate_live_map_keys_in_array(gvr, &child_ptr, keys, live_arr)?;
            for (kkey, elem_fv) in sub {
                if !kkey.starts_with("k:") {
                    continue;
                }
                let Some(elem_sub) = elem_fv.as_object() else {
                    continue;
                };
                if elem_sub.is_empty() {
                    continue;
                }
                if let Some(live_elem) = live_arr.iter().find(|le| {
                    le.as_object()
                        .is_some_and(|lm| element_matches_map_key(lm, keys, kkey))
                }) {
                    validate_live_map_keys_for_fields_v1(
                        registry, gvr, elem_sub, live_elem, &child_ptr,
                    )?;
                }
            }
        }
    }
    Ok(())
}

fn validate_fields_v1_topologies(
    registry: &ResourceRegistry,
    gvr: &GvrSelector,
    fields: &Map<String, Value>,
    norm_ptr: &str,
) -> Result<(), Inconclusive> {
    for (k, v) in fields {
        if let Some(field_name) = k.strip_prefix("f:") {
            let child_ptr = format!("{norm_ptr}/{}", escape_json_pointer_token(field_name));
            if let Some(sub) = v.as_object() {
                if sub
                    .keys()
                    .any(|sk| sk.starts_with("k:") || sk.starts_with("v:"))
                    && registry.list_topology(gvr, &child_ptr).is_none()
                {
                    return Err(Inconclusive(format!(
                        "unknown SSA list topology at {child_ptr} for {gvr}"
                    )));
                }
                validate_fields_v1_topologies(registry, gvr, sub, &child_ptr)?;
            }
        } else if (k.starts_with("k:") || k.starts_with("v:"))
            && let Some(sub) = v.as_object()
        {
            validate_fields_v1_topologies(registry, gvr, sub, norm_ptr)?;
        }
    }
    Ok(())
}

fn extract_fields_v1(
    registry: &ResourceRegistry,
    gvr: &GvrSelector,
    obj: &Map<String, Value>,
    norm_ptr: &str,
) -> Result<Map<String, Value>, Inconclusive> {
    let mut out = Map::new();
    for (k, v) in obj {
        let child_ptr = format!("{norm_ptr}/{}", escape_json_pointer_token(k));
        let fkey = format!("f:{k}");
        match v {
            Value::Object(m) => {
                if m.is_empty() {
                    out.insert(fkey, Value::Object(Map::new()));
                } else {
                    let child = extract_fields_v1(registry, gvr, m, &child_ptr)?;
                    if !child.is_empty() {
                        out.insert(fkey, Value::Object(child));
                    }
                }
            }
            Value::Array(arr) => {
                let topo = registry.list_topology(gvr, &child_ptr).ok_or_else(|| {
                    Inconclusive(format!(
                        "unknown SSA list topology at {child_ptr} for {gvr}"
                    ))
                })?;
                match topo {
                    ListTopology::Atomic => {
                        out.insert(fkey, Value::Object(Map::new()));
                    }
                    ListTopology::Set => {
                        if arr.is_empty() {
                            continue;
                        }
                        let mut set_map = Map::new();
                        for elem in arr {
                            let vkey =
                                format!("v:{}", serde_json::to_string(elem).unwrap_or_default());
                            set_map.insert(vkey, Value::Object(Map::new()));
                        }
                        out.insert(fkey, Value::Object(set_map));
                    }
                    ListTopology::MapByKeys(keys) => {
                        if arr.is_empty() {
                            continue;
                        }
                        let mut list_map = Map::new();
                        for elem in arr {
                            let em = elem.as_object().ok_or_else(|| {
                                Inconclusive(format!(
                                    "non-object element in MapByKeys list at {child_ptr}"
                                ))
                            })?;
                            let kkey = format_map_key(em, keys);
                            let inner = extract_fields_v1(registry, gvr, em, &child_ptr)?;
                            list_map.insert(kkey, Value::Object(inner));
                        }
                        out.insert(fkey, Value::Object(list_map));
                    }
                }
            }
            _ => {
                out.insert(fkey, Value::Object(Map::new()));
            }
        }
    }
    Ok(out)
}

fn format_map_key(obj: &Map<String, Value>, keys: &[String]) -> String {
    let mut km = Map::new();
    for k in keys {
        km.insert(k.clone(), obj.get(k).cloned().unwrap_or(Value::Null));
    }
    format!("k:{}", serde_json::to_string(&km).unwrap_or_default())
}

fn element_matches_map_key(elem: &Map<String, Value>, keys: &[String], kkey: &str) -> bool {
    format_map_key(elem, keys) == kkey
}

#[allow(clippy::too_many_arguments)]
fn collect_ssa_conflicts(
    registry: &ResourceRegistry,
    gvr: &GvrSelector,
    patch: &Map<String, Value>,
    live: &Value,
    other_fields: &Map<String, Value>,
    norm_ptr: &str,
    other_manager: &str,
    conflicts: &mut Vec<String>,
    takeovers: &mut Vec<String>,
) -> Result<(), Inconclusive> {
    let live_obj = live.as_object();
    for (k, pv) in patch {
        let fkey = format!("f:{k}");
        let Some(other_sub) = other_fields.get(&fkey).and_then(Value::as_object) else {
            continue;
        };
        let child_ptr = format!("{norm_ptr}/{}", escape_json_pointer_token(k));
        let lv = live_obj.and_then(|m| m.get(k));

        match pv {
            Value::Object(pm) => {
                if let Some(live_child) = lv {
                    if !live_child.is_object() {
                        if other_sub.is_empty() {
                            conflicts.push(format!("{other_manager} owns {child_ptr}"));
                            takeovers.push(format!("/{fkey}"));
                        }
                    } else if !registry.is_crd(gvr)
                        && other_sub.is_empty()
                        && !pm.is_empty()
                        && live_child.as_object().is_some_and(Map::is_empty)
                    {
                        conflicts.push(format!("{other_manager} owns {child_ptr}"));
                        takeovers.push(format!("/{fkey}"));
                    } else {
                        let mut child_takeovers = Vec::new();
                        collect_ssa_conflicts(
                            registry,
                            gvr,
                            pm,
                            live_child,
                            other_sub,
                            &child_ptr,
                            other_manager,
                            conflicts,
                            &mut child_takeovers,
                        )?;
                        for t in child_takeovers {
                            takeovers.push(format!("/{fkey}{t}"));
                        }
                    }
                } else if other_sub.is_empty() && !pm.is_empty() {
                    conflicts.push(format!("{other_manager} owns {child_ptr}"));
                    takeovers.push(format!("/{fkey}"));
                }
            }
            Value::Array(arr) => {
                let topo = registry.list_topology(gvr, &child_ptr).ok_or_else(|| {
                    Inconclusive(format!(
                        "unknown SSA list topology at {child_ptr} for {gvr}"
                    ))
                })?;
                match topo {
                    ListTopology::Atomic => {
                        if lv != Some(pv) {
                            conflicts.push(format!("{other_manager} owns {child_ptr}"));
                            takeovers.push(format!("/{fkey}"));
                        }
                    }
                    ListTopology::Set => {
                        // Set elements are matched by value, so co-owning the same
                        // scalar never produces a value conflict.
                    }
                    ListTopology::MapByKeys(keys) => {
                        let live_arr = lv.and_then(Value::as_array);
                        for elem in arr {
                            let em = elem.as_object().ok_or_else(|| {
                                Inconclusive(format!(
                                    "non-object element in MapByKeys list at {child_ptr}"
                                ))
                            })?;
                            let kkey = format_map_key(em, keys);
                            let Some(other_elem_fields) =
                                other_sub.get(&kkey).and_then(Value::as_object)
                            else {
                                continue;
                            };
                            let live_elem = live_arr.and_then(|la| {
                                la.iter().find(|le| {
                                    le.as_object()
                                        .is_some_and(|lm| element_matches_map_key(lm, keys, &kkey))
                                })
                            });
                            if let Some(live_elem) = live_elem {
                                let mut elem_takeovers = Vec::new();
                                collect_ssa_conflicts(
                                    registry,
                                    gvr,
                                    em,
                                    live_elem,
                                    other_elem_fields,
                                    &child_ptr,
                                    other_manager,
                                    conflicts,
                                    &mut elem_takeovers,
                                )?;
                                for t in elem_takeovers {
                                    takeovers.push(format!(
                                        "/{fkey}/{}{t}",
                                        escape_json_pointer_token(&kkey)
                                    ));
                                }
                            }
                        }
                    }
                }
            }
            _ => {
                // Leaf scalar: conflict only if another manager owns this leaf
                // and live value differs from patch value.
                if other_sub.is_empty() && lv != Some(pv) {
                    conflicts.push(format!("{other_manager} owns {child_ptr}"));
                    takeovers.push(format!("/{fkey}"));
                }
            }
        }
    }
    Ok(())
}

fn remove_fields_v1_leaf(fields: &mut Map<String, Value>, path: &str) {
    let Ok(tokens) = parse_json_pointer(path) else {
        return;
    };
    remove_fields_v1_tokens(fields, &tokens);
}

fn remove_fields_v1_tokens(fields: &mut Map<String, Value>, tokens: &[String]) {
    if tokens.is_empty() {
        return;
    }
    if tokens.len() == 1 {
        fields.remove(&tokens[0]);
        return;
    }
    let head = &tokens[0];
    let remove_empty = if let Some(Value::Object(sub)) = fields.get_mut(head) {
        remove_fields_v1_tokens(sub, &tokens[1..]);
        sub.is_empty()
    } else {
        false
    };
    if remove_empty {
        fields.remove(head);
    }
}

fn merge_ssa_object(
    registry: &ResourceRegistry,
    gvr: &GvrSelector,
    live: &mut Map<String, Value>,
    patch: &Map<String, Value>,
    norm_ptr: &str,
) -> Result<(), Inconclusive> {
    for (k, pv) in patch {
        let child_ptr = format!("{norm_ptr}/{}", escape_json_pointer_token(k));
        match pv {
            Value::Object(pm) => {
                let entry = live
                    .entry(k.clone())
                    .or_insert_with(|| Value::Object(Map::new()));
                merge_ssa_object(registry, gvr, ensure_object(entry), pm, &child_ptr)?;
            }
            Value::Array(arr) => {
                let topo = registry.list_topology(gvr, &child_ptr).ok_or_else(|| {
                    Inconclusive(format!(
                        "unknown SSA list topology at {child_ptr} for {gvr}"
                    ))
                })?;
                match topo {
                    ListTopology::Atomic => {
                        live.insert(k.clone(), pv.clone());
                    }
                    ListTopology::Set => {
                        let entry = live
                            .entry(k.clone())
                            .or_insert_with(|| Value::Array(Vec::new()));
                        if !entry.is_array() {
                            *entry = Value::Array(Vec::new());
                        }
                        let live_arr = entry.as_array_mut().expect("array ensured");
                        for elem in arr {
                            if !live_arr.contains(elem) {
                                live_arr.push(elem.clone());
                            }
                        }
                    }
                    ListTopology::MapByKeys(keys) => {
                        let entry = live
                            .entry(k.clone())
                            .or_insert_with(|| Value::Array(Vec::new()));
                        if !entry.is_array() {
                            *entry = Value::Array(Vec::new());
                        }
                        let live_arr = entry.as_array_mut().expect("array ensured");
                        for elem in arr {
                            let em = elem.as_object().ok_or_else(|| {
                                Inconclusive(format!(
                                    "non-object element in MapByKeys list at {child_ptr}"
                                ))
                            })?;
                            let kkey = format_map_key(em, keys);
                            if let Some(existing) = live_arr.iter_mut().find(|le| {
                                le.as_object()
                                    .is_some_and(|lm| element_matches_map_key(lm, keys, &kkey))
                            }) {
                                merge_ssa_object(
                                    registry,
                                    gvr,
                                    ensure_object(existing),
                                    em,
                                    &child_ptr,
                                )?;
                            } else {
                                live_arr.push(elem.clone());
                            }
                        }
                    }
                }
            }
            other => {
                live.insert(k.clone(), other.clone());
            }
        }
    }
    Ok(())
}

fn subresources_overlap(a: &str, b: &str) -> bool {
    a == b || matches!((a, b), ("", "scale") | ("scale", ""))
}

fn update_field_manager(parsed: &ParsedUri) -> String {
    parsed
        .query
        .get("fieldManager")
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| "kube-client-update".into())
}

fn extract_fields_v1_best_effort(
    registry: &ResourceRegistry,
    gvr: &GvrSelector,
    obj: &Map<String, Value>,
    norm_ptr: &str,
) -> Map<String, Value> {
    let mut out = Map::new();
    for (k, v) in obj {
        let child_ptr = format!("{norm_ptr}/{}", escape_json_pointer_token(k));
        let fkey = format!("f:{k}");
        match v {
            Value::Object(m) => {
                if m.is_empty() {
                    out.insert(fkey, Value::Object(Map::new()));
                } else {
                    out.insert(
                        fkey,
                        Value::Object(extract_fields_v1_best_effort(registry, gvr, m, &child_ptr)),
                    );
                }
            }
            Value::Array(arr) => match registry.list_topology(gvr, &child_ptr) {
                Some(ListTopology::Atomic) | None => {
                    out.insert(fkey, Value::Object(Map::new()));
                }
                Some(ListTopology::Set) => {
                    let mut set_map = Map::new();
                    for elem in arr {
                        let vkey = format!("v:{}", serde_json::to_string(elem).unwrap_or_default());
                        set_map.insert(vkey, Value::Object(Map::new()));
                    }
                    out.insert(fkey, Value::Object(set_map));
                }
                Some(ListTopology::MapByKeys(keys)) => {
                    let mut list_map = Map::new();
                    let mut ok = true;
                    for elem in arr {
                        let Some(em) = elem.as_object() else {
                            ok = false;
                            break;
                        };
                        if !keys
                            .iter()
                            .all(|key_name| em.get(key_name).is_some_and(|v| !v.is_null()))
                        {
                            ok = false;
                            break;
                        }
                        let kkey = format_map_key(em, keys);
                        let inner = extract_fields_v1_best_effort(registry, gvr, em, &child_ptr);
                        list_map.insert(kkey, Value::Object(inner));
                    }
                    if ok {
                        out.insert(fkey, Value::Object(list_map));
                    } else {
                        out.insert(fkey, Value::Object(Map::new()));
                    }
                }
            },
            _ => {
                out.insert(fkey, Value::Object(Map::new()));
            }
        }
    }
    out
}

fn scope_object_for_ownership(
    obj: &Value,
    has_status_subresource: bool,
    subresource: Option<&str>,
) -> Map<String, Value> {
    if subresource == Some("scale") {
        let mut out = Map::new();
        if let Some(replicas) = obj.pointer("/spec/replicas").cloned() {
            let mut spec = Map::new();
            spec.insert("replicas".into(), replicas);
            out.insert("spec".into(), Value::Object(spec));
        }
        return out;
    }
    obj.as_object()
        .map(|m| isolate_ssa_patch(m, has_status_subresource, subresource))
        .unwrap_or_default()
}

fn index_map_by_keys<'a>(
    arr: &'a [Value],
    keys: &[String],
) -> Option<BTreeMap<String, &'a Map<String, Value>>> {
    let mut map = BTreeMap::new();
    for elem in arr {
        let em = elem.as_object()?;
        if !keys
            .iter()
            .all(|key_name| em.get(key_name).is_some_and(|v| !v.is_null()))
        {
            return None;
        }
        let kkey = format_map_key(em, keys);
        if map.insert(kkey, em).is_some() {
            return None;
        }
    }
    Some(map)
}

fn compute_update_field_deltas(
    registry: &ResourceRegistry,
    gvr: &GvrSelector,
    before: &Map<String, Value>,
    after: &Map<String, Value>,
    norm_ptr: &str,
    added_or_modified: &mut Map<String, Value>,
    removed: &mut Map<String, Value>,
) {
    let mut keys: BTreeSet<&str> = BTreeSet::new();
    for k in before.keys() {
        keys.insert(k.as_str());
    }
    for k in after.keys() {
        keys.insert(k.as_str());
    }
    for k in keys {
        let child_ptr = format!("{norm_ptr}/{}", escape_json_pointer_token(k));
        let fkey = format!("f:{k}");
        match (before.get(k), after.get(k)) {
            (None, Some(av)) => {
                let single = Map::from_iter([(k.to_string(), av.clone())]);
                let extracted = extract_fields_v1_best_effort(registry, gvr, &single, norm_ptr);
                union_fields_v1(added_or_modified, &extracted);
            }
            (Some(_), None) => {
                // Empty object instructs subtract_fields_v1 to drop the entire
                // field (and any nested ownership) from prior owners.
                removed.insert(fkey, Value::Object(Map::new()));
            }
            (Some(bv), Some(av)) if bv == av => {}
            (Some(Value::Object(bm)), Some(Value::Object(am))) => {
                let mut child_add = Map::new();
                let mut child_rem = Map::new();
                compute_update_field_deltas(
                    registry,
                    gvr,
                    bm,
                    am,
                    &child_ptr,
                    &mut child_add,
                    &mut child_rem,
                );
                if !child_add.is_empty() {
                    added_or_modified.insert(fkey.clone(), Value::Object(child_add));
                }
                if !child_rem.is_empty() {
                    removed.insert(fkey, Value::Object(child_rem));
                }
            }
            (Some(Value::Array(ba)), Some(Value::Array(aa))) => {
                match registry.list_topology(gvr, &child_ptr) {
                    Some(ListTopology::Set) => {
                        let mut child_add = Map::new();
                        let mut child_rem = Map::new();
                        for elem in aa {
                            if !ba.contains(elem) {
                                let vkey = format!(
                                    "v:{}",
                                    serde_json::to_string(elem).unwrap_or_default()
                                );
                                child_add.insert(vkey, Value::Object(Map::new()));
                            }
                        }
                        for elem in ba {
                            if !aa.contains(elem) {
                                let vkey = format!(
                                    "v:{}",
                                    serde_json::to_string(elem).unwrap_or_default()
                                );
                                child_rem.insert(vkey, Value::Object(Map::new()));
                            }
                        }
                        if !child_add.is_empty() {
                            added_or_modified.insert(fkey.clone(), Value::Object(child_add));
                        }
                        if !child_rem.is_empty() {
                            removed.insert(fkey, Value::Object(child_rem));
                        }
                    }
                    Some(ListTopology::MapByKeys(list_keys)) => {
                        if let (Some(bmap), Some(amap)) = (
                            index_map_by_keys(ba, list_keys),
                            index_map_by_keys(aa, list_keys),
                        ) {
                            let mut all_kkeys: BTreeSet<&str> = BTreeSet::new();
                            for kk in bmap.keys() {
                                all_kkeys.insert(kk.as_str());
                            }
                            for kk in amap.keys() {
                                all_kkeys.insert(kk.as_str());
                            }
                            let mut child_add = Map::new();
                            let mut child_rem = Map::new();
                            for kk in all_kkeys {
                                match (bmap.get(kk), amap.get(kk)) {
                                    (None, Some(am)) => {
                                        let inner = extract_fields_v1_best_effort(
                                            registry, gvr, am, &child_ptr,
                                        );
                                        child_add.insert(kk.to_string(), Value::Object(inner));
                                    }
                                    (Some(_), None) => {
                                        // Empty map deletes the entire `k:...` entry
                                        // from prior owners so stale ownership cannot
                                        // linger after an item is removed.
                                        child_rem.insert(kk.to_string(), Value::Object(Map::new()));
                                    }
                                    (Some(bm), Some(am)) if bm == am => {}
                                    (Some(bm), Some(am)) => {
                                        let mut elem_add = Map::new();
                                        let mut elem_rem = Map::new();
                                        compute_update_field_deltas(
                                            registry,
                                            gvr,
                                            bm,
                                            am,
                                            &child_ptr,
                                            &mut elem_add,
                                            &mut elem_rem,
                                        );
                                        if !elem_add.is_empty() {
                                            child_add
                                                .insert(kk.to_string(), Value::Object(elem_add));
                                        }
                                        if !elem_rem.is_empty() {
                                            child_rem
                                                .insert(kk.to_string(), Value::Object(elem_rem));
                                        }
                                    }
                                    (None, None) => {}
                                }
                            }
                            if !child_add.is_empty() {
                                added_or_modified.insert(fkey.clone(), Value::Object(child_add));
                            }
                            if !child_rem.is_empty() {
                                removed.insert(fkey, Value::Object(child_rem));
                            }
                        } else {
                            removed.insert(fkey.clone(), Value::Object(Map::new()));
                            added_or_modified.insert(fkey, Value::Object(Map::new()));
                        }
                    }
                    Some(ListTopology::Atomic) | None => {
                        removed.insert(fkey.clone(), Value::Object(Map::new()));
                        added_or_modified.insert(fkey, Value::Object(Map::new()));
                    }
                }
            }
            (Some(_), Some(av)) => {
                // Scalar change or shape change (e.g., object <-> scalar/array):
                // clear prior owners at fkey before recording the new shape.
                removed.insert(fkey.clone(), Value::Object(Map::new()));
                let single = Map::from_iter([(k.to_string(), av.clone())]);
                let extracted = extract_fields_v1_best_effort(registry, gvr, &single, norm_ptr);
                union_fields_v1(added_or_modified, &extracted);
            }
            (None, None) => {}
        }
    }
}

fn union_fields_v1(target: &mut Map<String, Value>, delta: &Map<String, Value>) {
    for (k, dv) in delta {
        match (target.get_mut(k), dv) {
            (Some(Value::Object(tm)), Value::Object(dm)) => {
                if dm.is_empty() {
                    tm.clear();
                } else {
                    union_fields_v1(tm, dm);
                }
            }
            _ => {
                target.insert(k.clone(), dv.clone());
            }
        }
    }
}

fn subtract_fields_v1(target: &mut Map<String, Value>, delta: &Map<String, Value>) {
    let keys: Vec<String> = delta.keys().cloned().collect();
    for k in keys {
        let Some(Value::Object(dm)) = delta.get(&k) else {
            target.remove(&k);
            continue;
        };
        if dm.is_empty() {
            target.remove(&k);
            continue;
        }
        let remove_parent = if let Some(Value::Object(tm)) = target.get_mut(&k) {
            if tm.is_empty() {
                false
            } else {
                subtract_fields_v1(tm, dm);
                tm.is_empty()
            }
        } else {
            false
        };
        if remove_parent {
            target.remove(&k);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn record_update_ownership(
    registry: &ResourceRegistry,
    reg: &ResourceRegistration,
    before: &Value,
    after: &mut Value,
    subresource: Option<&str>,
    manager: &str,
    clock: &dyn Clock,
) {
    let sub_key = subresource.unwrap_or("");
    let before_scoped = scope_object_for_ownership(before, reg.has_status_subresource, subresource);
    let after_scoped = scope_object_for_ownership(after, reg.has_status_subresource, subresource);

    let mut added_or_modified = Map::new();
    let mut removed = Map::new();
    compute_update_field_deltas(
        registry,
        &reg.gvr,
        &before_scoped,
        &after_scoped,
        "",
        &mut added_or_modified,
        &mut removed,
    );
    if added_or_modified.is_empty() && removed.is_empty() {
        return;
    }

    let mut managed = parse_managed_fields(after);
    if !before.is_null() && managed.is_empty() {
        // Matches Kubernetes v1.34 skipNonAppliedManager.Update: do not start
        // tracking updates on an existing object with no managedFields until its
        // first Apply (which will synthesize `before-first-apply` over live fields).
        return;
    }
    for entry in &mut managed {
        if !subresources_overlap(&entry.subresource, sub_key) {
            continue;
        }
        if entry.manager == manager && entry.operation == "Update" && entry.subresource == sub_key {
            continue;
        }
        if !added_or_modified.is_empty() {
            subtract_fields_v1(&mut entry.fields_v1, &added_or_modified);
        }
        if !removed.is_empty() {
            subtract_fields_v1(&mut entry.fields_v1, &removed);
        }
    }

    if let Some(existing) = managed
        .iter_mut()
        .find(|e| e.manager == manager && e.operation == "Update" && e.subresource == sub_key)
    {
        if !removed.is_empty() {
            subtract_fields_v1(&mut existing.fields_v1, &removed);
        }
        if !added_or_modified.is_empty() {
            union_fields_v1(&mut existing.fields_v1, &added_or_modified);
        }
        existing.time = Some(clock.now_rfc3339());
    } else if !added_or_modified.is_empty() {
        managed.push(ManagedFieldEntry {
            manager: manager.to_string(),
            operation: "Update".into(),
            api_version: reg.gvr.api_version(),
            subresource: sub_key.to_string(),
            fields_type: "FieldsV1".into(),
            fields_v1: added_or_modified,
            time: Some(clock.now_rfc3339()),
        });
    }

    managed.retain(|e| !e.fields_v1.is_empty());
    let meta = ensure_metadata(ensure_object(after));
    if managed.is_empty() {
        meta.remove("managedFields");
    } else {
        meta.insert("managedFields".into(), serialize_managed_fields(&managed));
    }
}

enum PruneError {
    Inconclusive(Inconclusive),
    Invalid(String),
}

impl From<Inconclusive> for PruneError {
    fn from(err: Inconclusive) -> Self {
        Self::Inconclusive(err)
    }
}

fn is_top_level_object_meta(ptr: &str) -> bool {
    ptr == "/metadata" || ptr.starts_with("/metadata/")
}

fn has_only_empty_associative_lists(
    registry: &ResourceRegistry,
    gvr: &GvrSelector,
    obj: &Map<String, Value>,
    norm_ptr: &str,
) -> bool {
    !obj.is_empty()
        && obj.iter().all(|(k, v)| {
            let item_ptr = format!("{norm_ptr}/{}", escape_json_pointer_token(k));
            v.as_array().is_some_and(Vec::is_empty)
                && matches!(
                    registry.list_topology(gvr, &item_ptr),
                    Some(ListTopology::Set | ListTopology::MapByKeys(_))
                )
        })
}

#[allow(clippy::too_many_arguments)]
fn prune_ssa_omitted(
    registry: &ResourceRegistry,
    gvr: &GvrSelector,
    live: &mut Map<String, Value>,
    old_fields: &Map<String, Value>,
    new_fields: &Map<String, Value>,
    other_owned: &[Map<String, Value>],
    norm_ptr: &str,
    fields_path: &str,
    removed_paths: &mut Vec<String>,
) -> Result<(), PruneError> {
    for (fkey, old_val) in old_fields {
        let Some(field_name) = fkey.strip_prefix("f:") else {
            continue;
        };
        let child_ptr = format!("{norm_ptr}/{}", escape_json_pointer_token(field_name));
        let child_fields_path = format!("{fields_path}/{}", escape_json_pointer_token(fkey));
        let old_sub = old_val.as_object();
        let new_sub = new_fields.get(fkey).and_then(Value::as_object);
        let child_others: Vec<Map<String, Value>> = other_owned
            .iter()
            .filter_map(|m| m.get(fkey).and_then(Value::as_object).cloned())
            .collect();

        if new_sub.is_none() {
            // Entire field omitted by this manager.
            if !child_others.is_empty() {
                // Co-owned: drop only this manager's ownership; keep live value
                // intact (for nested objects/maps, prune only unshared leaves).
                if let (Some(os), Some(live_val)) = (old_sub, live.get_mut(field_name))
                    && !os.is_empty()
                {
                    if let Some(live_obj) = live_val.as_object_mut() {
                        let was_non_empty = !live_obj.is_empty();
                        prune_ssa_omitted(
                            registry,
                            gvr,
                            live_obj,
                            os,
                            &Map::new(),
                            &child_others,
                            &child_ptr,
                            &child_fields_path,
                            removed_paths,
                        )?;
                        if was_non_empty && live_obj.is_empty() {
                            if registry.is_crd(gvr) && !is_top_level_object_meta(&child_ptr) {
                                return Err(PruneError::Invalid(format!(
                                    "{child_ptr}: Invalid value: \"null\": {child_ptr} in body must be of type object"
                                )));
                            }
                            live.remove(field_name);
                        }
                    } else if let Some(live_arr) = live_val.as_array_mut() {
                        let was_non_empty = !live_arr.is_empty();
                        prune_ssa_array(
                            registry,
                            gvr,
                            live_arr,
                            os,
                            &Map::new(),
                            &child_others,
                            &child_ptr,
                            &child_fields_path,
                            removed_paths,
                        )?;
                        if was_non_empty && live_arr.is_empty() {
                            if registry.is_crd(gvr) && !is_top_level_object_meta(&child_ptr) {
                                return Err(PruneError::Invalid(format!(
                                    "{child_ptr}: Invalid value: \"null\": {child_ptr} in body must be of type array"
                                )));
                            }
                            live.remove(field_name);
                        }
                    }
                }
            } else if let (Some(os), Some(Value::Object(live_obj))) =
                (old_sub, live.get_mut(field_name))
                && !os.is_empty()
            {
                prune_ssa_omitted(
                    registry,
                    gvr,
                    live_obj,
                    os,
                    &Map::new(),
                    &[],
                    &child_ptr,
                    &child_fields_path,
                    removed_paths,
                )?;
                if live_obj.is_empty()
                    || has_only_empty_associative_lists(registry, gvr, live_obj, &child_ptr)
                {
                    live.remove(field_name);
                }
            } else {
                live.remove(field_name);
            }
            continue;
        }

        let (Some(os), Some(ns)) = (old_sub, new_sub) else {
            continue;
        };
        if os.is_empty() {
            continue;
        }
        if let Some(live_val) = live.get_mut(field_name) {
            if let Some(live_obj) = live_val.as_object_mut() {
                let was_non_empty = !live_obj.is_empty();
                prune_ssa_omitted(
                    registry,
                    gvr,
                    live_obj,
                    os,
                    ns,
                    &child_others,
                    &child_ptr,
                    &child_fields_path,
                    removed_paths,
                )?;
                if was_non_empty && live_obj.is_empty() && ns.is_empty() {
                    if registry.is_crd(gvr) && !is_top_level_object_meta(&child_ptr) {
                        return Err(PruneError::Invalid(format!(
                            "{child_ptr}: Invalid value: \"null\": {child_ptr} in body must be of type object"
                        )));
                    }
                    if is_top_level_object_meta(&child_ptr) {
                        live.remove(field_name);
                    }
                } else if ns.is_empty()
                    && has_only_empty_associative_lists(registry, gvr, live_obj, &child_ptr)
                {
                    live.remove(field_name);
                }
            } else if let Some(live_arr) = live_val.as_array_mut() {
                prune_ssa_array(
                    registry,
                    gvr,
                    live_arr,
                    os,
                    ns,
                    &child_others,
                    &child_ptr,
                    &child_fields_path,
                    removed_paths,
                )?;
            }
        }
    }
    Ok(())
}

fn manager_owns_map_key_fields(other_map: &Map<String, Value>, keys: &[String]) -> bool {
    other_map.contains_key(".")
        || (!keys.is_empty()
            && keys
                .iter()
                .all(|k| other_map.contains_key(&format!("f:{k}"))))
}

#[allow(clippy::too_many_arguments)]
fn prune_ssa_array(
    registry: &ResourceRegistry,
    gvr: &GvrSelector,
    live_arr: &mut Vec<Value>,
    old_fields: &Map<String, Value>,
    new_fields: &Map<String, Value>,
    other_owned: &[Map<String, Value>],
    norm_ptr: &str,
    fields_path: &str,
    removed_paths: &mut Vec<String>,
) -> Result<(), PruneError> {
    let topo = registry.list_topology(gvr, norm_ptr).ok_or_else(|| {
        Inconclusive(format!("unknown SSA list topology at {norm_ptr} for {gvr}"))
    })?;
    match topo {
        ListTopology::Atomic => Ok(()),
        ListTopology::Set => {
            for vkey in old_fields.keys() {
                if !vkey.starts_with("v:") || new_fields.contains_key(vkey) {
                    continue;
                }
                if other_owned.iter().any(|m| m.contains_key(vkey)) {
                    continue;
                }
                if let Some(raw) = vkey.strip_prefix("v:")
                    && let Ok(target_val) = serde_json::from_str::<Value>(raw)
                {
                    live_arr.retain(|item| item != &target_val);
                }
            }
            Ok(())
        }
        ListTopology::MapByKeys(keys) => {
            let mut idx = 0;
            while idx < live_arr.len() {
                let Some(elem_obj) = live_arr[idx].as_object() else {
                    idx += 1;
                    continue;
                };
                let kkey = format_map_key(elem_obj, keys);
                let Some(old_elem) = old_fields.get(&kkey).and_then(Value::as_object) else {
                    idx += 1;
                    continue;
                };
                let elem_fields_path =
                    format!("{fields_path}/{}", escape_json_pointer_token(&kkey));
                let elem_others: Vec<Map<String, Value>> = other_owned
                    .iter()
                    .filter_map(|m| m.get(&kkey).and_then(Value::as_object).cloned())
                    .collect();
                match new_fields.get(&kkey).and_then(Value::as_object) {
                    None => {
                        let another_owns_item = elem_others
                            .iter()
                            .any(|other| manager_owns_map_key_fields(other, keys));
                        if !another_owns_item {
                            live_arr.remove(idx);
                            if !elem_others.is_empty() {
                                removed_paths.push(elem_fields_path);
                            }
                            continue;
                        }
                        if let Some(elem_mut) = live_arr[idx].as_object_mut() {
                            let mut prunable_old = old_elem.clone();
                            for key_name in keys {
                                prunable_old.remove(&format!("f:{key_name}"));
                            }
                            prune_ssa_omitted(
                                registry,
                                gvr,
                                elem_mut,
                                &prunable_old,
                                &Map::new(),
                                &elem_others,
                                norm_ptr,
                                &elem_fields_path,
                                removed_paths,
                            )?;
                        }
                    }
                    Some(new_elem) => {
                        if let Some(elem_mut) = live_arr[idx].as_object_mut() {
                            prune_ssa_omitted(
                                registry,
                                gvr,
                                elem_mut,
                                old_elem,
                                new_elem,
                                &elem_others,
                                norm_ptr,
                                &elem_fields_path,
                                removed_paths,
                            )?;
                        }
                    }
                }
                idx += 1;
            }
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// Projection helpers (shared with harness.rs JsonBodyProjector)
// ---------------------------------------------------------------------------

fn project_rv(
    gvr: &GvrSelector,
    rv: Option<&str>,
    domains: &RvDomainTable,
) -> Result<ProjectedRv, Inconclusive> {
    let Some(raw) = rv else {
        return Ok(ProjectedRv::Absent);
    };
    if domains.domains.contains_key(gvr) {
        Ok(ProjectedRv::Ranked(domains.rank(gvr, Some(raw))?))
    } else {
        Ok(ProjectedRv::Unranked(RvValue::parse(raw)))
    }
}

fn project_counter(
    domain: &str,
    val: Option<i64>,
    counters: &CounterDomainTable,
) -> Result<ProjectedCounter, Inconclusive> {
    let Some(v) = val else {
        return Ok(ProjectedCounter::Absent);
    };
    if counters.counters.contains_key(domain) {
        Ok(ProjectedCounter::Ranked(counters.rank(domain, Some(v))?))
    } else {
        Ok(ProjectedCounter::Unranked(v))
    }
}

fn project_object_key(
    key: &ObjectKey,
    obj: &Value,
    domains: &RvDomainTable,
    counters: &CounterDomainTable,
    time_relations: &TimeRelations,
    uid_map: &mut BTreeMap<String, usize>,
) -> Result<ObjectStateKey, Inconclusive> {
    let rv = project_rv(
        &key.gvr,
        obj.pointer("/metadata/resourceVersion")
            .and_then(Value::as_str),
        domains,
    )?;
    let domain = generation_domain(&key.gvr);
    let generation = project_counter(
        &domain,
        obj.pointer("/metadata/generation").and_then(Value::as_i64),
        counters,
    )?;
    let observed_generation = project_counter(
        &domain,
        obj.pointer("/status/observedGeneration")
            .and_then(Value::as_i64),
        counters,
    )?;
    let deletion_timestamp_present = obj
        .pointer("/metadata/deletionTimestamp")
        .and_then(Value::as_str)
        .is_some();
    let finalizers = object_finalizers(obj);

    let mut rels = Vec::new();
    for spec in &time_relations.specs {
        collect_time_relations(
            obj,
            &spec.pointer,
            spec.is_deadline,
            spec.age_threshold_secs,
            time_relations.now_secs,
            &mut rels,
        );
    }
    // Always preserve bounded TimestampRelation for condition timestamps so
    // lastTransitionTime write loops cannot be hidden by merging T and T-1.
    if let Some(conds) = obj.pointer("/status/conditions").and_then(Value::as_array) {
        for (i, cond) in conds.iter().enumerate() {
            for ts_key in STATUS_TIMESTAMP_KEYS {
                let ptr = format!("/status/conditions/{i}/{ts_key}");
                if rels.iter().any(|(p, _)| p == &ptr) {
                    continue;
                }
                if let Some(raw_val) = cond.get(*ts_key) {
                    rels.push((
                        ptr,
                        project_time_value(raw_val, false, None, time_relations.now_secs),
                    ));
                }
            }
        }
    }
    rels.sort_by(|a, b| a.0.cmp(&b.0));

    let body = sanitize_projected_body(obj, &time_relations.specs, uid_map);

    Ok(ObjectStateKey {
        key: key.clone(),
        rv,
        generation,
        observed_generation,
        deletion_timestamp_present,
        finalizers,
        time_relations: rels,
        body,
    })
}

fn sanitize_projected_body(
    obj: &Value,
    time_specs: &[TimeRelationSpec],
    uid_map: &mut BTreeMap<String, usize>,
) -> Value {
    let mut cloned = obj.clone();
    if let Some(map) = cloned.as_object_mut() {
        if let Some(meta) = map.get_mut("metadata").and_then(Value::as_object_mut) {
            meta.remove("resourceVersion");
            meta.remove("generation");
            meta.remove("creationTimestamp");
            meta.remove("deletionTimestamp");
            meta.remove("selfLink");
            if let Some(Value::String(uid)) = meta.get("uid").cloned() {
                let next_id = uid_map.len() + 1;
                let norm = *uid_map.entry(uid).or_insert(next_id);
                meta.insert("uid".into(), Value::String(format!("u{norm}")));
            }
            if let Some(Value::Array(owners)) = meta.get_mut("ownerReferences") {
                for owner in owners {
                    if let Some(om) = owner.as_object_mut()
                        && let Some(Value::String(uid)) = om.get("uid").cloned()
                    {
                        let next_id = uid_map.len() + 1;
                        let norm = *uid_map.entry(uid).or_insert(next_id);
                        om.insert("uid".into(), Value::String(format!("u{norm}")));
                    }
                }
            }
            if let Some(Value::Array(mfs)) = meta.get_mut("managedFields") {
                for mf in mfs {
                    if let Some(mm) = mf.as_object_mut() {
                        mm.remove("time");
                    }
                }
            }
        }
        if let Some(status) = map.get_mut("status").and_then(Value::as_object_mut) {
            status.remove("observedGeneration");
            if let Some(Value::Array(conds)) = status.get_mut("conditions") {
                for cond in conds {
                    if let Some(cm) = cond.as_object_mut() {
                        for ts_key in STATUS_TIMESTAMP_KEYS {
                            cm.remove(*ts_key);
                        }
                    }
                }
            }
        }
    }
    // Remove raw values for pointers explicitly projected via TimeRelations.
    for spec in time_specs {
        remove_pointer_with_wildcard(&mut cloned, &spec.pointer);
    }
    cloned
}

/// Projects an arbitrary JSON HTTP payload (request or response) using the
/// shared RV, counter, and time-relation tables.
pub(crate) fn project_json_payload(
    val: &Value,
    gvr_hint: Option<&GvrSelector>,
    domains: &RvDomainTable,
    counters: &CounterDomainTable,
    time_relations: &TimeRelations,
) -> Result<Value, Inconclusive> {
    if let Some(items) = val.get("items").and_then(Value::as_array) {
        let mut out = val.clone();
        if let Some(rv) = out
            .pointer("/metadata/resourceVersion")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
        {
            let tag = project_rv_tag(gvr_hint, &rv, domains)?;
            ensure_metadata(ensure_object(&mut out)).insert("resourceVersion".into(), tag);
        }
        let mut projected_items = Vec::with_capacity(items.len());
        for item in items {
            projected_items.push(project_single_json_payload(
                item,
                gvr_hint,
                domains,
                counters,
                time_relations,
            )?);
        }
        ensure_object(&mut out).insert("items".into(), Value::Array(projected_items));
        return Ok(out);
    }
    project_single_json_payload(val, gvr_hint, domains, counters, time_relations)
}

fn project_single_json_payload(
    val: &Value,
    gvr_hint: Option<&GvrSelector>,
    domains: &RvDomainTable,
    counters: &CounterDomainTable,
    time_relations: &TimeRelations,
) -> Result<Value, Inconclusive> {
    let mut out = val.clone();
    if let Some(map) = out.as_object_mut() {
        if let Some(meta) = map.get_mut("metadata").and_then(Value::as_object_mut) {
            if let Some(rv) = meta
                .get("resourceVersion")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
            {
                meta.insert(
                    "resourceVersion".into(),
                    project_rv_tag(gvr_hint, &rv, domains)?,
                );
            }
            if let Some(generation) = meta.get("generation").and_then(Value::as_i64) {
                meta.insert(
                    "generation".into(),
                    project_counter_tag(gvr_hint, generation, counters)?,
                );
            }
            meta.remove("creationTimestamp");
            if let Some(ts) = meta.get("deletionTimestamp").and_then(Value::as_str) {
                let rel = parse_timestamp_secs_str(ts)
                    .map(|s| {
                        format!(
                            "{:?}",
                            TimestampRelation::from_stamp_and_now(s, time_relations.now_secs)
                        )
                    })
                    .unwrap_or_else(|| "present".into());
                meta.insert("deletionTimestamp".into(), json!({"__esr_del": rel}));
            }
            if let Some(Value::Array(mfs)) = meta.get_mut("managedFields") {
                for mf in mfs {
                    if let Some(mm) = mf.as_object_mut() {
                        mm.remove("time");
                    }
                }
            }
        }
        if let Some(status) = map.get_mut("status").and_then(Value::as_object_mut) {
            if let Some(obs) = status.get("observedGeneration").and_then(Value::as_i64) {
                status.insert(
                    "observedGeneration".into(),
                    project_counter_tag(gvr_hint, obs, counters)?,
                );
            }
            if let Some(Value::Array(conds)) = status.get_mut("conditions") {
                for cond in conds {
                    if let Some(cm) = cond.as_object_mut() {
                        for ts_key in STATUS_TIMESTAMP_KEYS {
                            if let Some(raw) = cm.get(*ts_key).and_then(Value::as_str) {
                                let rel = parse_timestamp_secs_str(raw)
                                    .map(|s| {
                                        format!(
                                            "{:?}",
                                            TimestampRelation::from_stamp_and_now(
                                                s,
                                                time_relations.now_secs
                                            )
                                        )
                                    })
                                    .unwrap_or_else(|| raw.to_string());
                                cm.insert((*ts_key).into(), json!({"__esr_ts": rel}));
                            }
                        }
                    }
                }
            }
        }
    }
    for spec in &time_relations.specs {
        replace_time_pointer_with_wildcard(
            &mut out,
            &spec.pointer,
            spec.is_deadline,
            spec.age_threshold_secs,
            time_relations.now_secs,
        );
    }
    Ok(out)
}

fn project_rv_tag(
    gvr_hint: Option<&GvrSelector>,
    rv: &str,
    domains: &RvDomainTable,
) -> Result<Value, Inconclusive> {
    if let Some(gvr) = gvr_hint
        && domains.domains.contains_key(gvr)
    {
        return Ok(json!({"__esr_rv_rank": domains.rank(gvr, Some(rv))?}));
    }
    Ok(json!({"__esr_rv_raw": rv}))
}

fn project_counter_tag(
    gvr_hint: Option<&GvrSelector>,
    val: i64,
    counters: &CounterDomainTable,
) -> Result<Value, Inconclusive> {
    if let Some(gvr) = gvr_hint {
        let domain = generation_domain(gvr);
        if counters.counters.contains_key(&domain) {
            return Ok(json!({"__esr_ctr_rank": counters.rank(&domain, Some(val))?}));
        }
    }
    Ok(json!({"__esr_ctr_raw": val}))
}

fn collect_time_relations(
    val: &Value,
    pointer: &str,
    is_deadline: bool,
    age_threshold_secs: Option<u64>,
    now_secs: u64,
    out: &mut Vec<(String, ProjectedTime)>,
) {
    let Ok(tokens) = parse_json_pointer(pointer) else {
        return;
    };
    collect_time_tokens(
        val,
        &tokens,
        "",
        is_deadline,
        age_threshold_secs,
        now_secs,
        out,
    );
}

fn collect_time_tokens(
    val: &Value,
    tokens: &[String],
    concrete_ptr: &str,
    is_deadline: bool,
    age_threshold_secs: Option<u64>,
    now_secs: u64,
    out: &mut Vec<(String, ProjectedTime)>,
) {
    if tokens.is_empty() {
        let proj = project_time_value(val, is_deadline, age_threshold_secs, now_secs);
        out.push((concrete_ptr.to_string(), proj));
        return;
    }
    let head = &tokens[0];
    let rest = &tokens[1..];
    match val {
        Value::Object(map) => {
            if let Some(child) = map.get(head) {
                let next_ptr = format!("{concrete_ptr}/{}", escape_json_pointer_token(head));
                collect_time_tokens(
                    child,
                    rest,
                    &next_ptr,
                    is_deadline,
                    age_threshold_secs,
                    now_secs,
                    out,
                );
            }
        }
        Value::Array(arr) => {
            if head == "*" {
                for (i, item) in arr.iter().enumerate() {
                    let next_ptr = format!("{concrete_ptr}/{i}");
                    collect_time_tokens(
                        item,
                        rest,
                        &next_ptr,
                        is_deadline,
                        age_threshold_secs,
                        now_secs,
                        out,
                    );
                }
            } else if let Ok(i) = head.parse::<usize>()
                && let Some(item) = arr.get(i)
            {
                let next_ptr = format!("{concrete_ptr}/{i}");
                collect_time_tokens(
                    item,
                    rest,
                    &next_ptr,
                    is_deadline,
                    age_threshold_secs,
                    now_secs,
                    out,
                );
            }
        }
        _ => {}
    }
}

fn project_time_value(
    val: &Value,
    is_deadline: bool,
    age_threshold_secs: Option<u64>,
    now_secs: u64,
) -> ProjectedTime {
    let parsed = match val {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => parse_timestamp_secs_str(s),
        _ => None,
    };
    match parsed {
        Some(secs) if age_threshold_secs.is_some() => {
            let threshold = age_threshold_secs.unwrap_or(0);
            ProjectedTime::Deadline(DeadlineRelation::from_now_and_deadline(
                now_secs,
                secs.saturating_add(threshold),
            ))
        }
        Some(secs) if is_deadline => {
            ProjectedTime::Deadline(DeadlineRelation::from_now_and_deadline(now_secs, secs))
        }
        Some(secs) => {
            ProjectedTime::Timestamp(TimestampRelation::from_stamp_and_now(secs, now_secs))
        }
        None => ProjectedTime::Unparseable(val.to_string()),
    }
}

fn remove_pointer_with_wildcard(val: &mut Value, pointer: &str) {
    let Ok(tokens) = parse_json_pointer(pointer) else {
        return;
    };
    remove_tokens_with_wildcard(val, &tokens);
}

fn remove_tokens_with_wildcard(val: &mut Value, tokens: &[String]) {
    if tokens.is_empty() {
        return;
    }
    let head = &tokens[0];
    let rest = &tokens[1..];
    match val {
        Value::Object(map) => {
            if rest.is_empty() {
                map.remove(head);
            } else if let Some(child) = map.get_mut(head) {
                remove_tokens_with_wildcard(child, rest);
            }
        }
        Value::Array(arr) => {
            if head == "*" {
                for item in arr {
                    remove_tokens_with_wildcard(item, rest);
                }
            } else if let Ok(i) = head.parse::<usize>()
                && let Some(item) = arr.get_mut(i)
            {
                remove_tokens_with_wildcard(item, rest);
            }
        }
        _ => {}
    }
}

fn replace_time_pointer_with_wildcard(
    val: &mut Value,
    pointer: &str,
    is_deadline: bool,
    age_threshold_secs: Option<u64>,
    now_secs: u64,
) {
    let Ok(tokens) = parse_json_pointer(pointer) else {
        return;
    };
    replace_time_tokens_with_wildcard(val, &tokens, is_deadline, age_threshold_secs, now_secs);
}

fn replace_time_tokens_with_wildcard(
    val: &mut Value,
    tokens: &[String],
    is_deadline: bool,
    age_threshold_secs: Option<u64>,
    now_secs: u64,
) {
    if tokens.is_empty() {
        let proj = project_time_value(val, is_deadline, age_threshold_secs, now_secs);
        *val = json!({"__esr_time": format!("{proj:?}")});
        return;
    }
    let head = &tokens[0];
    let rest = &tokens[1..];
    match val {
        Value::Object(map) => {
            if let Some(child) = map.get_mut(head) {
                replace_time_tokens_with_wildcard(
                    child,
                    rest,
                    is_deadline,
                    age_threshold_secs,
                    now_secs,
                );
            }
        }
        Value::Array(arr) => {
            if head == "*" {
                for item in arr {
                    replace_time_tokens_with_wildcard(
                        item,
                        rest,
                        is_deadline,
                        age_threshold_secs,
                        now_secs,
                    );
                }
            } else if let Ok(i) = head.parse::<usize>()
                && let Some(item) = arr.get_mut(i)
            {
                replace_time_tokens_with_wildcard(
                    item,
                    rest,
                    is_deadline,
                    age_threshold_secs,
                    now_secs,
                );
            }
        }
        _ => {}
    }
}

fn parse_timestamp_secs_str(raw: &str) -> Option<u64> {
    if let Ok(n) = raw.parse::<u64>() {
        return Some(n);
    }
    parse_rfc3339_unix_secs(raw)
}

fn parse_rfc3339_unix_secs(s: &str) -> Option<u64> {
    // Expect YYYY-MM-DDTHH:MM:SS(.frac)?(Z|[+-]HH:MM)
    let bytes = s.as_bytes();
    if bytes.len() < 20 || bytes[4] != b'-' || bytes[7] != b'-' || bytes[10] != b'T' {
        return None;
    }
    let year: i64 = s.get(0..4)?.parse().ok()?;
    let month: u32 = s.get(5..7)?.parse().ok()?;
    let day: u32 = s.get(8..10)?.parse().ok()?;
    let hour: u32 = s.get(11..13)?.parse().ok()?;
    let min: u32 = s.get(14..16)?.parse().ok()?;
    let sec: u32 = s.get(17..19)?.parse().ok()?;
    if bytes[13] != b':'
        || bytes[16] != b':'
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
    {
        return None;
    }
    if hour > 23 || min > 59 || sec > 60 {
        return None;
    }

    let mut rest = &s[19..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return None;
        }
        rest = &after_dot[digits..];
    }

    let offset_secs: i64 = if rest == "Z" || rest == "z" {
        0
    } else if let Some(sign) = rest.bytes().next()
        && (sign == b'+' || sign == b'-')
        && rest.len() == 6
        && rest.as_bytes()[3] == b':'
    {
        let oh: i64 = rest.get(1..3)?.parse().ok()?;
        let om: i64 = rest.get(4..6)?.parse().ok()?;
        let mag = oh * 3600 + om * 60;
        if sign == b'+' { mag } else { -mag }
    } else {
        return None;
    };

    let days = days_from_civil(year, month, day);
    let total =
        days * 86_400 + i64::from(hour) * 3600 + i64::from(min) * 60 + i64::from(sec) - offset_secs;
    u64::try_from(total).ok()
}

/// Howard Hinnant's civil-from-days inverse (days since 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400; // [0, 399]
    let m = i64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}
