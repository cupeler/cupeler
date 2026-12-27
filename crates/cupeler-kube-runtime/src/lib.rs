//! Reusable production HA runtime, client-side epoch write-gating, probes and
//! metrics server, structured logging, strict YAML validation, and ESR-safe
//! reconciler combinators for idiomatic `kube-rs` controllers.

pub mod epoch;
pub mod finalizer;
pub mod http_server;
pub mod intent;
pub mod leader;
pub mod logging;
pub mod outcome;
pub mod runner;
pub mod status;
pub mod yaml;

pub use epoch::{
    ActiveEpochSlot, EpochGuard, LeadershipEpoch, LeadershipLostError, epoch_guarded_kube_client,
    is_leadership_lost,
};
pub use finalizer::{
    FinalizerError, FinalizerEvent, FinalizerPatchError, RvFinalizerPatcher, run_finalizer,
};
pub use http_server::{
    ExtraMetricsRenderer, HttpServerHandle, MAX_HEADER_BYTES, READ_TIMEOUT, RuntimeMetrics,
    spawn_http_server,
};
pub use intent::{IntentError, IntentReceipt, WriteAheadIntent};
pub use leader::{
    LeaderConfig, LeaseElector, LeaseElectorState, MonotonicClockFn, ObservedLeaseRecord,
    TimestampClockFn, default_lease_identity, default_lease_identity_from_env,
    default_lease_identity_from_env_with_fallback, default_lease_identity_with_fallback,
};
pub use logging::{
    LogFilter, LogFormat, LogLevel, StructuredSubscriber, init_logging, init_logging_with_filter,
    write_json_escaped,
};
pub use outcome::ReconcileOutcome;
pub use runner::{
    BlockingReconcileError, BlockingReconcileReport, ControllerRunner, ControllerRunnerConfig,
    ReconcileContext, RunnerError, run_blocking_with_context, run_blocking_with_epoch,
    run_leader_supervisor, shutdown_signal, wait_and_mark_ready,
};
pub use status::{
    StatusPatchError, StatusPatcher, reconcile_status_conditions, reconcile_status_conditions_with,
};
pub use yaml::{StrictYamlValidator, YamlValidationError, deserialize_tracking_unknown_fields};
