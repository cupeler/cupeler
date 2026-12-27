# CIP-0001 Phase 4 Notes: `cupeler-kine-harness`, Deferred Parity Fixes & `0.1.0` Audit

- **Branch:** `antigravity/cip-0001-phase4-kine-harness-and-audit`
- **Design Doc:** [`docs/cip-0001-lib.md`](cip-0001-lib.md)
- **Downstream Guide:** [`docs/minkgw-adoption-guide.md`](minkgw-adoption-guide.md)
- **Status:** Implemented and verified locally; opening PR.

## Deliverables

### 1. Deferred Phase 2 `cupeler-k8s-model` Parity Fixes
- **`MapByKeys` item retention (`PRRT_kwDOWTgljc7JP3N6`):** `prune_ssa_array` now requires another manager to own either `.` or all `f:{k}` merge key fields (`manager_owns_map_key_fields`) before keeping an omitted item alive, matching `structured-merge-diff v6.3.0`. Removed item field paths are stripped from other managers' `managedFields` entries so subsequent re-adds do not false-conflict. Updated step 6 of `round3_per_element_list_update_ownership_diffing` and added `ssa_map_by_keys_drops_omitted_item_unless_other_manager_owns_key_fields`.
- **`DeleteOptions.preconditions` typing (`PRRT_kwDOWTgljc7JP9a0`):** `handle_delete` returns `400 BadRequest` for non-null non-object `preconditions` or non-null non-string `uid`/`resourceVersion` without mutating state.
- **Custom-resource `/scale` RV-less updates (`PRRT_kwDOWTgljc7JP9a2`):** `handle_replace_scale` and `handle_patch_scale` pass `require_rv_if_disallowed = false` (`ScaleREST` parity), while stale supplied RVs continue returning `409 Conflict`.

### 2. Deferred Phase 3 `cupeler-kube-runtime` & `cupeler-controller` Fixes
- Removed unused `HasStatus` bounds from `RvFinalizerPatcher::{ensure_present, remove}` (`PRRT_kwDOWTgljc7JQ5t1`) and added `ConfigMap` coverage.
- Added `StatusPatchError::MissingResourceVersion` and fail-closed check in `StatusWriteMode::Replace` (`PRRT_kwDOWTgljc7JQ5tn`), tested on both `Widget` (CRD) and `Deployment` (built-in) with `None`/`Some("")` RV and 0 HTTP requests.
- `LeaseElector`: `with_initial_state` now updates watch channels via `send_replace`, restored `elapsed < Duration::from_secs(3)` on release timeout, added `LeaseElector::run` shutdown `lease_healthy == false` check (`PRRT_kwDOWTgljc7JQ5tt`, `PRRT_kwDOWTgljc7JQ5tv`).
- `http_server`: restored `Content-Type`, `Allow: GET, HEAD\r\n`, extra-token `400`, and `HTTP/2.0` `400` assertions (`PRRT_kwDOWTgljc7JQ5tv`).
- `runner`: added `ReconcileContext::new`, `exec_duration` slot, `BlockingReconcileReport`, `BlockingReconcileError::LeadershipLost`, `is_leadership_lost_err`, and `run_blocking_with_context` (`PRRT_kwDOWTgljc7JQ5tk`). `run_controller_epoch` skips `LeadershipLost` without incrementing `reconcile_errors_total` and logs `lock_wait_ms` and `duration_ms` separately. Migrated `cupeler-controller/src/runtime.rs` to `reconcile_cupel_with_ctx`. Added `concurrency = 2` test in `runtime_combinators.rs`.
- `lease_esr.rs`: preserved real `slot_active` in `node.epoch_active`, removed empty deadline branch, introduced `PendingFault { None, Get500, WriteConflict409, LostWrite500 }` with `server.clear_faults()`, bumped `faults_left` to `2` (`max_states: 25_000`), and added `lease_elector_write_conflicts_and_lost_responses_converge` using `inject_write_fault`.
- Documented the `cupeler_kube_runtime::leader` / `cupeler_kube_runtime::runner` tracing target rename in `README.md`, `crates/cupeler-kube-runtime/README.md`, and `docs/cip-0001-phase3-notes.md`.

### 3. `cupeler-kine-harness` Extraction & `cupeler-sandbox` Migration
- Created `crates/cupeler-kine-harness` (`#![forbid(unsafe_code)]`, Edition 2024, MSRV `1.100.1`, `readme = "README.md"`, zero dependency on `cupeler-core` or `cupeler-types`):
  - `error.rs`: `HarnessError`.
  - `pki.rs`: `ScratchPki`, `PkiOptions`, `kube_config_from_kubeconfig_yaml` (pure-Rust ECDSA P-256 via `ring`).
  - `kine.rs`: `KineSeedOptions`, `KineSeedReport`, `is_builtin_storage_group_without_prefix`, `is_untouched_synthesized_sa`, `storage_key_for_object`, `validate_seed_namespaces`, `seed_kine_sqlite*`, `read_kine_entries*`.
  - `replay.rs`: `StatusReplayPatch`, `apply_status_replay`, `apply_status_replay_with_slice_keys`, `compute_status_replays`.
  - `runner.rs`: `LocalApiserver`, `LocalApiserverConfig`, `PkiPaths`, process lifecycle & readiness helpers with offline stub-script unit tests.
  - `tests/apiserver_ssa_parity.rs`: shared parity suite covering `MapByKeys` omission/retention, SSA conflict/`force`, `StatusPatcher::with_ssa` (Astra PR #13 follow-up), CR `/scale` RV-less `PUT`, and `DELETE` `uid` preconditions. Runs offline against `InMemoryApiServer` in CI; live `kine` + `kube-apiserver` test is `#[ignore]` (not run in default CI runners without those binaries).
- Migrated `crates/cupeler-sandbox` (`Cargo.toml`, `src/{backend,pki,kine,replay}.rs`) to delegate to `cupeler-kine-harness` while preserving all public APIs, `"cupeler"` labels/names, `cupeler.org/scratch-synthesized` annotation, and reserved `cupeler`/`cupeler-replay` managers. Removed direct `pem`, `ring`, `secrecy`, `rustls`, `rustls-pki-types`, and `tokio-rustls` deps from `cupeler-sandbox`.

### 4. CI, `0.1.0` Public API Audit & Documentation
- Expanded CI `Check dev-only feature isolation` loop to 6 packages (`cupeler`, `cupeler-core`, `cupeler-sandbox`, `cupeler-controller`, `cupeler-kube-runtime`, `cupeler-kine-harness`) plus `cupeler-k8s-model --no-default-features`.
- Added CI `Check external consumer smoke build` (`x86_64`) verifying standalone path-dependency consumption, normal-dep feature isolation, `run_finalizer` + `StatusPatcher` + `KubeHarness::new_paused` + `ScratchPki::generate_for_localhost`.
- Added `readme = "README.md"` and `## Versioning & MSRV` (`0.1.0`, Rust `1.100.1`, Edition 2024, `#![forbid(unsafe_code)]`) to all 4 library crates (`cupeler-esr`, `cupeler-k8s-model`, `cupeler-kube-runtime`, `cupeler-kine-harness`).
- Updated root `README.md` (`## Workspace Crates` table with all 9 crates), `crates/cupeler-k8s-model/README.md` (accurate SSA parity status), `docs/cip-0001-lib.md` (status: Implemented), and added `docs/minkgw-adoption-guide.md`.

## Additional Fixes Discovered During Verification

- **`BlockingReconcileError` / `ReconcileTaskError` `Error::source()` forwarding:** `#[error(transparent)]` bypassed `Error::source()` lookup in `is_leadership_lost_err`, causing `reconcile_errors_total` to bump on `LeadershipLost` (caught by the new `concurrency_two_separates_lock_wait_from_exec_duration_and_skips_leadership_lost_errors` test). Switched both enums to `#[error("{0}")]` with `#[source]` on `BlockingReconcileError::Reconcile` and updated `run_blocking_inner` / `run_blocking_with_context` to record exact `exec_duration` (excluding mutex lock wait) on `Reconcile` and `Join` error paths too.
- **`reserve_two_loopback_ports`:** holds the first loopback `TcpListener` open while binding the second in `LocalApiserver::start` so `kine_port` and `apiserver_port` cannot collide.

## Verification Results

- `cargo fmt --all -- --check`: PASS
- `cargo clippy --workspace --all-targets --all-features --offline --locked -- -D warnings`: PASS (0 warnings)
- Dev-only feature isolation (`cargo tree` for `cupeler`, `cupeler-core`, `cupeler-sandbox`, `cupeler-controller`, `cupeler-kube-runtime`, `cupeler-kine-harness`, and `cupeler-k8s-model --no-default-features`): PASS
- External consumer smoke build (offline standalone crate with `cupeler-k8s-model` default features + `cupeler-kube-runtime` in `[dependencies]`, `cupeler-esr` + `cupeler-k8s-model/paused-time` + `cupeler-kine-harness` in `[dev-dependencies]`): PASS
- Dockerfile builder stage inputs check (`cargo check --offline --locked --bin cupeler --manifest-path "$ctx/Cargo.toml"`): PASS
- `cargo test --workspace --all-targets --all-features --offline --locked`: PASS (**418 passed, 0 failed, 1 ignored**: `cupeler` 9 + `live_e2e` 8, `cupeler-controller` 136, `cupeler-core` 78, `cupeler-esr` 24 + `esr_mutations` 41, `cupeler-k8s-model` 18 + `k8s_model_tests` 27, `cupeler-kine-harness` 12 + `apiserver_ssa_parity` 1 passed / 1 ignored live, `cupeler-kube-runtime` 15 + `lease_esr` 4 + `runtime_combinators` 7, `cupeler-sandbox` 30, `cupeler-types` 8)
- `cargo test --workspace --doc --all-features --offline --locked`: PASS
- `cargo run -p cupeler-esr --example job_lease --offline --locked`: PASS
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --offline --locked`: PASS
- `cargo check --offline --locked --bin cupeler`: PASS
- `cargo coverage --offline --locked --summary-only`: PASS (**92.13% lines** [33,898/36,794], **92.07% regions**)
- `cargo llvm-cov clean --workspace --offline --locked && cargo coverage-verified --offline --locked --summary-only -- esr_model:: reconciler::tests::`: PASS (**92.05% lines** [2,871/3,119], **90.23% regions**, 75 passed)
