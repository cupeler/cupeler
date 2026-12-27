# `cupeler-kube-runtime`

Reusable production HA runtime plumbing, client-side leadership epoch
write-gating, `/healthz` + `/readyz` + `/metrics` HTTP server, structured
JSON/text logging, strict YAML validation, and ESR-safe reconciler combinators
for `kube-rs` controllers.

## Feature & Dependency Discipline

- `#![forbid(unsafe_code)]`, Edition 2024.
- Depends on `cupeler-k8s-model` **with default features only** (never
  `test-harness` or `paused-time`) and on `tokio` **without `test-util` or
  `macros`**.
- `cupeler-esr` and `cupeler-k8s-model/paused-time` (which implies
  `test-harness` and `tokio/test-util`) are used strictly in
  `[dev-dependencies]` (including formal bounded ESR verification of
  `LeaseElector`).
- Enforced by CI via `cargo tree` dev-only feature isolation checks.

## Modules

- `outcome`: `ReconcileOutcome` (`AwaitChange | RequeueImmediate | RequeueAfter(Duration)`)
  with `From<ReconcileOutcome> for kube::runtime::controller::Action`.
- `epoch`: Public `LeadershipEpoch`, `ActiveEpochSlot`, RAII `EpochGuard`,
  `LeadershipLostError`, `is_leadership_lost`, and
  `epoch_guarded_kube_client`.
  > **Scope & limits:** `epoch_guarded_kube_client` checks
  > `ActiveEpochSlot::is_active()` before sending mutating HTTP requests
  > (`POST`/`PUT`/`PATCH`/`DELETE`). It narrows the stale-leader window on the
  > client side and is **not** server-side fencing; combine it with optimistic
  > concurrency preconditions (`resourceVersion`, `uid`, `generation`).
- `leader`: `LeaseElector`, `LeaderConfig`, value-owned `LeaseElectorState`,
  injectable wall (`TimestampClockFn` / `cupeler_k8s_model::Clock`) and
  monotonic (`MonotonicClockFn`) clocks, and `default_lease_identity*` helpers.
  Verified via `cupeler-esr` in `tests/lease_esr.rs` (closing MIP-0003 Gap 5).
- `http_server`: Zero-extra-dependency HTTP/1.1 `/healthz`, `/readyz`, and
  Prometheus `/metrics` server (`spawn_http_server`, `RuntimeMetrics` with
  configurable prefix and `ExtraMetricsRenderer` hook).
- `logging`: Structured JSON and text `tracing::Subscriber` with
  `LogFilter::from_rust_log` and `LogFilter::from_rust_log_for_prefix`.
- `yaml`: `StrictYamlValidator` and `deserialize_tracking_unknown_fields`
  catching unknown fields and reporting exact dotted paths.
- `finalizer`: Thin `run_finalizer` adapter over
  `kube::runtime::finalizer::finalizer` plus optional `RvFinalizerPatcher` for
  strict `resourceVersion` CAS on finalizer updates.
- `status`: `StatusPatcher` implementing apimachinery `SetStatusCondition`
  `lastTransitionTime` preservation on unchanged condition statuses and no-op
  `/status` write suppression via `cupeler_k8s_model::eq_without_rv_and_managed`.
- `intent`: `WriteAheadIntent` and `IntentReceipt<T>` helpers for persisting
  idempotent write-ahead plans/tokens on annotations with `resourceVersion` CAS.
- `runner`: Generic `ControllerRunner`, `ControllerRunnerConfig`,
  `run_leader_supervisor`, `wait_and_mark_ready`, `shutdown_signal`,
  `run_blocking_with_context` (`BlockingReconcileReport`,
  `BlockingReconcileError`), and `run_blocking_with_epoch` (`spawn_blocking`
  adapter for synchronous reconcilers).

### Tracing Targets

After extraction from `cupeler-controller`, `LeaseElector` and
`ControllerRunner` emit logs under the `cupeler_kube_runtime::leader` and
`cupeler_kube_runtime::runner` targets (update any `RUST_LOG` filters targeting
the old `cupeler_controller::leader` or `cupeler_controller::runtime` names).

## Versioning & MSRV

- Pre-1.0 SemVer (`0.1.0`): minor bumps (`0.x.0`) may introduce breaking API
  changes; patch bumps (`0.1.x`) are backwards-compatible.
- Minimum Supported Rust Version (MSRV): **1.100.1** (Edition 2024).
- `#![forbid(unsafe_code)]`.

## Tests

```bash
cargo test -p cupeler-kube-runtime
```
