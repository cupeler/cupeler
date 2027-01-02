//! Reusable Kubernetes model types, JSON/`FieldsV1` path helpers, observable
//! canonicalization, injectable clock, oracle sanitization, and (behind the
//! dev-only `test-harness` feature) a value-owned in-memory Kubernetes API
//! server behind [`kube::Client`].
//!
//! Default features pull only `cupeler`, `serde`, and `serde_json` (zero
//! async, TLS, or HTTP dependencies). Enable `test-harness`, `paused-time`, and
//! `proptest` (generated cluster state in `strategies`) strictly in
//! `[dev-dependencies]`.

#![forbid(unsafe_code)]

pub mod canonical;
pub mod clock;
pub mod hash_ext;
pub mod oracle;
pub mod paths;
pub mod types;

#[cfg(feature = "test-harness")]
pub mod api_server;
#[cfg(feature = "test-harness")]
pub mod harness;
#[cfg(feature = "proptest")]
pub mod strategies;

pub use canonical::{
    CanonicalizeOptions, canonicalize_status, canonicalize_status_in_conditions,
    canonicalize_value, canonicalize_value_for_gvr, eq_without_rv_and_managed,
};
pub use clock::{Clock, ManualClock, SystemClock, format_unix_secs_rfc3339};
pub use cupeler::hash::{DeterministicBuildHasher, DeterministicHasher};
pub use hash_ext::DeterministicHasherExt;
pub use oracle::{
    OracleSanitizeConfig, RecoveryEvidence, apply_status_strip_rule, clean_cluster_for_oracle,
};
pub use paths::{
    ParsedIgnorePathRule, get_managed_path, get_path, match_ignore_path, parse_ignore_path,
    parse_ignore_rules, remove_ignored_path,
};
pub use types::{
    ClusterSnapshot, FieldPathSegment, GvrSelector, IgnorePathRule, ListKeyScalar, ObjectKey,
    OwnerRefSummary, StatusStripKind, StatusStripRule, StoredObject,
};

#[cfg(feature = "test-harness")]
pub use api_server::{
    ApiFault, CounterDomainTable, GenerationStrategy, InMemoryApiServer, ListTopology,
    RbacPolicyFn, RbacRequest, ResourceRegistration, ResourceRegistry, RvDomainTable, RvValue,
    ServerStateKey, TimeRelationSpec, TimeRelations, WatchDelta,
};
#[cfg(feature = "test-harness")]
pub use harness::{
    CapturedRequest, CapturedRequestKey, ClockSample, ClockSampleKey, JsonBodyProjector,
    KubeHarness, RecordedExchange, RecordedExchangeKey, RecordedResponse, ReplayBodyProjector,
    StepReplay, StepReplayKey, StepRun, TransportMode,
};
