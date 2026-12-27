# CIP-0001 Phase 3 Notes: `cupeler-kube-runtime` Extraction & Migration

- **Branch:** `antigravity/cip-0001-phase3-cupeler-kube-runtime`
- **Design Doc:** [`docs/cip-0001-lib.md`](cip-0001-lib.md)
- **Status:** Merged on `main` (`03538f8`, PR #13).

## Architecture: `crates/cupeler-kube-runtime`

- `#![forbid(unsafe_code)]`, Edition 2024.
- Production `[dependencies]` depend on `cupeler-k8s-model` with **default features only** (never `test-harness` or `paused-time`) and on `tokio` **without `test-util` or `macros`**.
- `[dev-dependencies]` use `cupeler-esr` and `cupeler-k8s-model/paused-time` (which enables `KubeHarness::new_paused` for `LeaseElector` timeout tests in `tests/lease_esr.rs`).
- Modules:
  - `outcome`: `ReconcileOutcome`, `requeue_after_secs`, `From<ReconcileOutcome> for Action`.
  - `epoch`: public `LeadershipLostError`, `is_leadership_lost`, `LeadershipEpoch`, `ActiveEpochSlot` (`activate_new`, `enter`, `revoke_and_clear`, `current`, `is_active`, `guard_client`), RAII `EpochGuard`, and `epoch_guarded_kube_client` (explicitly documented as client-side write-gating, not server-side fencing).
  - `leader`: `LeaseElector`, `LeaderConfig`, `ObservedLeaseRecord`, value-owned `LeaseElectorState`, injectable wall (`TimestampClockFn` / `with_k8s_clock`) and monotonic (`MonotonicClockFn`) clocks, `with_initial_state`, `with_epoch_slot`, and `default_lease_identity*` helpers.
  - `http_server`: zero-extra-dependency HTTP/1.1 `/healthz`, `/readyz`, and Prometheus `/metrics` server with configurable prefix (`"controller"` default) and `ExtraMetricsRenderer` hook.
  - `logging`: structured JSON/text `tracing::Subscriber` with `LogFilter::from_rust_log` and `LogFilter::from_rust_log_for_prefix`.
  - `yaml`: `StrictYamlValidator` and `deserialize_tracking_unknown_fields` tracking unknown fields and dotted error paths.
  - `finalizer`: `run_finalizer` adapter over `kube::runtime::finalizer::finalizer` plus `RvFinalizerPatcher` for strict `resourceVersion` CAS.
  - `status`: `StatusPatcher` with `lastTransitionTime` preservation on unchanged statuses and no-op suppression via `cupeler_k8s_model::eq_without_rv_and_managed`.
  - `intent`: `WriteAheadIntent` and `IntentReceipt<T>` annotation persistence helpers with `resourceVersion` CAS.
  - `runner`: generic `ControllerRunner`, `ControllerRunnerConfig`, `ReconcileContext<C>`, `run_leader_supervisor`, `wait_and_mark_ready`, `shutdown_signal`, and `run_blocking_with_epoch`. Skips inactive-epoch reconciles cleanly without incrementing `reconcile_errors_total`.

## Bounded ESR Verification of `LeaseElector` (MIP-0003 Gap 5)

`crates/cupeler-kube-runtime/tests/lease_esr.rs` drives two real `LeaseElector` instances (`node-a`, `node-b`) against `InMemoryApiServer` via `KubeHarness::new_paused`:

- Enforces mutual exclusion, epoch activation alignment, resting single-leader invariants, and clean-start convergence with `check_bisimulation: true`.
- Applies a narrow 4-condition `PeriodicWriteExemption` for healthy `spec.renewTime` renewals (leader stayed leader, step due before write, only `/spec/renewTime` mutated, minimum cadence preserved).
- Includes two negative mutation tests verifying `EsrViolation::WriteLoop`:
  - `lease_elector_premature_renew_mutant_triggers_write_loop` (renews 1s early, mutating `/spec/renewTime` and failing condition 2).
  - `lease_elector_unallowlisted_acquire_time_mutation_triggers_write_loop` (issues a real `Api::<Lease>::replace` bumping `spec.acquireTime`, failing condition 3).

## Migrations

- `crates/cupeler-controller`:
  - `Cargo.toml`: added `cupeler-kube-runtime.workspace = true`, removed unused `hostname.workspace = true`.
  - `src/leader.rs`: re-exports from `cupeler_kube_runtime::leader`; keeps `default_lease_identity*` delegating with `"cupeler"` fallback.
  - `src/http_server.rs`: re-exports from `cupeler_kube_runtime::http_server`; provides `cupeler_metrics()` (`prefix = "cupeler"`).
  - `src/logging.rs`: re-exports from `cupeler_kube_runtime::logging`; provides `cupeler_log_filter(spec)` (`prefix = "cupeler"`).
  - `src/runtime.rs`: re-exports epoch types from `cupeler_kube_runtime::epoch`; explicitly keeps `"cupeler-controller-leader"` / `"cupeler-system"` defaults in `RuntimeConfig::default()`; delegates `run_controller_inner` to `ControllerRunner` + `run_blocking_with_epoch` while preserving `EpochGuardedClusterPort`, `EpochGuardedSandboxBackend`, and all runtime APIs/tests.
- `crates/cupeler`:
  - `Cargo.toml`: added `cupeler-kube-runtime.workspace = true`, moved `futures.workspace = true` to `[dev-dependencies]`.
  - `src/cli.rs`: removed local `TrackingDeserializer` boilerplate; delegates `validate_cupel_document` to `StrictYamlValidator::for_gvk("cupeler.org/v1alpha1", "Cupel")` (preserving `"Cupel manifest must be a YAML mapping"`); switched `RUST_LOG` parsing to `cupeler_log_filter`.
  - `src/main.rs`: delegates `shutdown_signal` to `cupeler_kube_runtime::runner::shutdown_signal`.
- `.github/workflows/ci.yml`: added `cupeler-kube-runtime` to the `Check dev-only feature isolation` loop.
- **Tracing target rename:** `LeaseElector` and `ControllerRunner` now emit logs under `cupeler_kube_runtime::leader` and `cupeler_kube_runtime::runner` rather than `cupeler_controller::leader` / `cupeler_controller::runtime` (update `RUST_LOG` filters accordingly).

## Deferred Phase 2 Parity Items (Carried Forward to Phase 4)

The following 3 non-blocking `cupeler-k8s-model` items from PR #12 remain explicitly deferred to Phase 4 (alongside live apiserver SSA parity testing in `cupeler-kine-harness`):

1. `PRRT_kwDOWTgljc7JP3N6`: `MapByKeys` item retention — require another manager to own merge key fields before keeping an omitted item alive, matching `structured-merge-diff v6.3.0`.
2. `PRRT_kwDOWTgljc7JP9a0`: Strict type validation of `DeleteOptions.preconditions.{uid,resourceVersion}` (`400` on non-null, non-string values).
3. `PRRT_kwDOWTgljc7JP9a2`: `require_rv_if_disallowed = false` for custom-resource `/scale` `PUT`/`PATCH` (`ScaleREST` semantics).
4. PR #13 optional follow-up (Astra): add a live-apiserver parity test for `StatusPatcher::with_ssa` alongside `cupeler-kine-harness` SSA parity tests.

## Review Fixes

- **Round 1 (Astra review on `0920a3b` — 2 blocking findings):**
  - `finalizer.rs` (`PRRT_kwDOWTgljc7JQcjT`) & `intent.rs`: added `FinalizerPatchError::MissingResourceVersion` and `IntentError::MissingResourceVersion`; `RvFinalizerPatcher::{ensure_present, remove}` and `WriteAheadIntent::{persist_annotation, clear_annotation}` now require a non-empty `obj.resource_version()` before calling `api.patch(...)` (fail closed instead of issuing unconditional merge patches). Added `missing_rv_fails_closed_without_sending_requests` asserting 0 HTTP requests sent for both `None` and `Some("")`.
  - `runner.rs` (`PRRT_kwDOWTgljc7JQcjZ`): `ControllerRunner::run` now snapshots `shutdown_requested` before stopping the elector and passes `elector_task` through `finish_elector_task`, propagating unexpected clean exits (`Ok(())` when `!shutdown_requested`) and panics/aborts (`Err(JoinError)`) as `RunnerError::Controller`. Added unit test `finish_elector_task_distinguishes_shutdown_early_exit_and_panic`.

## Verification Results

- `cargo fmt --all -- --check`: PASS
- `cargo clippy --workspace --all-targets --all-features --offline --locked -- -D warnings`: PASS
- Dev-only feature isolation check (`cargo tree` for `cupeler`, `cupeler-core`, `cupeler-controller`, `cupeler-kube-runtime`, and `cupeler-k8s-model --no-default-features`): PASS
- `cargo check --offline --locked --bin cupeler`: PASS
- `cargo test --workspace --all-targets --all-features --offline --locked`: PASS (**406 passed, 0 failed**: `cupeler` 9 + `live_e2e` 8, `cupeler-controller` 136, `cupeler-core` 78, `cupeler-esr` 24 + `esr_mutations` 41, `cupeler-k8s-model` 18 + `k8s_model_tests` 25, `cupeler-kube-runtime` 15 + `lease_esr` 3 + `runtime_combinators` 5, `cupeler-sandbox` 36, `cupeler-types` 8)
- `cargo test --workspace --doc --all-features --offline --locked`: PASS
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --offline --locked`: PASS
- `cargo coverage --offline --locked --summary-only`: PASS (**92.34% lines** [32,991/35,727], **92.21% regions**; `finalizer.rs` 98.81%, `intent.rs` 97.85%, `runner.rs` 78.85%)
- `cargo llvm-cov clean --workspace --offline --locked && cargo coverage-verified --offline --locked --summary-only -- esr_model:: reconciler::tests::`: PASS (**92.05% lines** [2,871/3,119], **90.23% regions**, 75 passed in 58.65s)
