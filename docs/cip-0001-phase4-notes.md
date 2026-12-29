# CIP-0001 Phase 4 Notes: `cupeler-kine-harness`, Deferred Parity Fixes & `0.1.0` Audit

- **Branch:** `antigravity/cip-0001-phase4-kine-harness-and-audit`
- **Design Doc:** [`docs/cip-0001-lib.md`](cip-0001-lib.md)
- **Downstream Guide:** [`docs/minkgw-adoption-guide.md`](minkgw-adoption-guide.md)
- **Status:** Phase 4 in progress — all in-repository work (PR #14 merged at `62410dc`, follow-ups on `antigravity/cip-0001-phase4-followups`) and `0.1.0` crates.io publication (`v0.1.0` released via PR #20 at `6a4a69a`) are complete; only external `minkgw/minkgw` prototype adoption remains.

## Remaining Work to Complete CIP-0001 Phase 4

1. **`minkgw/minkgw` prototype adoption (external repo):** validate the extracted crates end-to-end against `minkgw-controller` / `minkgw-model-check` following [`docs/minkgw-adoption-guide.md`](minkgw-adoption-guide.md).
2. ~~**`0.1.0` crates.io publication (external registry):**~~ completed — `cupeler-esr`, `cupeler-k8s-model`, `cupeler-kube-runtime`, and `cupeler-kine-harness` `0.1.0` published in dependency order (`v0.1.0` release, PR #20 at `6a4a69a`).

## Phase 4 Follow-Ups

- **SSA parity refinements (`PRRT_kwDOWTgljc7JTM89`, `PRRT_kwDOWTgljc7JTM9A`, plus explicit empty `[]`/`{}`):**
  - Added `ResourceRegistration::is_crd` (and `ResourceRegistry::is_crd`), replacing `is_builtin_group` in `prune_ssa_omitted` so CRDs inside `*.k8s.io` groups (e.g., `gateway.networking.k8s.io`) enforce CRD `422 Invalid` semantics.
  - Moved `extract_fields_v1` after `merge_ssa_object` and passed `after.as_object()`: empty `Set`/`MapByKeys` lists applied against a non-empty live list record no ownership entry, and non-empty objects whose recursive child map is empty are omitted (while explicit `{}` still records `{}`).
  - Handled explicit empty object `spec: {}` emptying a previously non-empty CRD object with `422 Invalid`, matching live `kube-apiserver v1.34.3` across sole-owner and co-owned cases (`entries: []` sole -> `200`, `entries: []` co-owned -> `422`, `spec: {}` sole/co-owned -> `422`).
  - Expanded `crates/cupeler-kine-harness/tests/apiserver_ssa_parity.rs` with Cases 7–11 (`*.k8s.io` CRD, empty-list co-owner drop `/spec`, empty-object `spec: {}` co-owner drop `/spec`, built-in `Deployment` container `env`, and explicit `[]`/`{}` sole/co-owned parity).
  - Added `ssa_k8s_io_crd_and_drop_spec_empty_list_vs_empty_object` in `crates/cupeler-k8s-model/tests/k8s_model_tests.rs`.
- **Standalone packaging hygiene:**
  - Removed the last `cupeler-types` dev-dependency from `crates/cupeler-k8s-model/Cargo.toml` (replacing with a local `Cupel` test CRD in `k8s_model_tests.rs` and moving `wire_format_matches_cupeler_types` into `crates/cupeler-core/src/model_conv.rs`).
  - Switched `crates/cupeler-kine-harness/Cargo.toml` to `homepage.workspace = true`.
  - Upgraded CI `Check external consumer smoke build` to `cargo package` all four `0.1.0` crates, verify no `cupeler-types` / `workspace = true` leakage, test `cupeler-esr` with full `cargo package` verification, test an external consumer declaring literal `version = "0.1.0"` deps via `[patch.crates-io]`, and run `cupeler-k8s-model-0.1.0`'s standalone test suite.
- **Live apiserver CI job:**
  - Added `live-apiserver-parity` (`Live apiserver SSA parity`) in `.github/workflows/ci.yml` downloading checksum-pinned `kine v0.14.5` (`linux/amd64`) and `kube-apiserver v1.34.3` (`linux/amd64`) to run `cargo test -p cupeler-kine-harness --test apiserver_ssa_parity --locked -- --ignored --nocapture`, wired into `ci-passed`.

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
- Updated root `README.md` (`## Workspace Crates` table with all 9 crates), `crates/cupeler-k8s-model/README.md` (accurate SSA parity status), `docs/cip-0001-lib.md` (status: Phase 4 in progress), and added `docs/minkgw-adoption-guide.md`.

## Additional Fixes Discovered During Verification

- **`BlockingReconcileError` / `ReconcileTaskError` `Error::source()` forwarding:** `#[error(transparent)]` bypassed `Error::source()` lookup in `is_leadership_lost_err`, causing `reconcile_errors_total` to bump on `LeadershipLost` (caught by the new `concurrency_two_separates_lock_wait_from_exec_duration_and_skips_leadership_lost_errors` test). Switched both enums to `#[error("{0}")]` with `#[source]` on `BlockingReconcileError::Reconcile` and updated `run_blocking_inner` / `run_blocking_with_context` to record exact `exec_duration` (excluding mutex lock wait) on `Reconcile` and `Join` error paths too.
- **`reserve_two_loopback_ports`:** holds the first loopback `TcpListener` open while binding the second in `LocalApiserver::start` so `kine_port` and `apiserver_port` cannot collide.

## Review Fixes (Round 1)

- **`PRRT_kwDOWTgljc7JSCXK` (Astra blocking + Claude nit):** added per-invocation `lock_wait` slot on `ReconcileContext` (avoiding cross-task overwrite of shared `metrics.last_lock_wait_ms`), converted `Err` inside `spawn_blocking` to `BlockingReconcileError::LeadershipLost` when `!epoch_for_blocking.is_active()` (preserving `Ok` results), and matched `!rctx.epoch.is_active()` in `run_controller_epoch`. Added `mid_closure_leadership_loss_converts_err_only_and_skips_error_metric`.
- **`PRRT_kwDOWTgljc7JSbDx` (Claude blocking):** passed `--metrics-bind-address=0` to `kine` to avoid `:8080` collisions in parallel live runs, and captured `kine.stderr.log` / `apiserver.stderr.log` tails (up to 2048 bytes) in `HarnessError::Process` and `HarnessError::Timeout`.
- **`PRRT_kwDOWTgljc7JSbD2` (Claude blocking):** changed `docs/cip-0001-lib.md` status from `Implemented` to `Phase 4 in progress` with explicit remaining work, and changed `cupeler-k8s-model`'s `cupeler-types` dev-dependency from `workspace = true` to `{ path = "../cupeler-types" }`.
- **`PRRT_kwDOWTgljc7JSbD7` (Claude P3):** updated `docs/minkgw-adoption-guide.md` to show `git = "https://github.com/cupeler/cupeler"` dependencies until `0.1.0` is published on crates.io.
- **`PRRT_kwDOWTgljc7JSbD_` (Claude P2):** added `PruneError::{Inconclusive, Invalid}` in `cupeler-k8s-model/src/api_server.rs` so omitting a co-owned field that would empty a previously non-empty list/object returns `422 Invalid` matching `kube-apiserver v1.34.3`; updated `round3_per_element_list_update_ownership_diffing` step 6 and added parity case 6 in `apiserver_ssa_parity.rs`.
- **`PRRT_kwDOWTgljc7JSbEB` (Claude P3):** documented `/scale` `managedFields` tracking nuance and `DeleteOptions.preconditions` `400` vs `500` difference in `crates/cupeler-k8s-model/README.md`.
- **`PRRT_kwDOWTgljc7JSbEE` (Claude P3):** tightened `concurrency_two_separates_lock_wait_from_exec_duration_and_skips_leadership_lost_errors` to sleep `300ms` and assert `lock_wait_ms >= 250` and `(250..500).contains(&exec_ms)`.
- **`PRRT_kwDOWTgljc7JSbEF` (Claude P3):** moved `wait_for_readyz`'s internal Tokio runtime onto a dedicated `std::thread::spawn` communicating via `std::sync::mpsc` so `LocalApiserver::start` does not panic when called inside an active Tokio runtime; added `wait_for_readyz_works_inside_active_tokio_runtime`.
- **`PRRT_kwDOWTgljc7JSbEG` (Claude P3):** wrote `tls.key`, `sa.key`, and `kubeconfig` with mode `0o600` on Unix via `write_secret_file` and asserted permissions in unit tests.

## Review Fixes (Round 2)

- **`PRRT_kwDOWTgljc7JS8ly` (Astra blocking):** made epoch invalidation dominate both `Ok` and `Err` outcomes. `run_blocking_inner` now checks `!epoch_for_blocking.is_active()` unconditionally after `f(...)` and returns `BlockingReconcileError::LeadershipLost`, and `run_controller_epoch` checks `!rctx.epoch.is_active()` before matching `Ok(outcome)` so neither blocking nor async reconcilers record `reconcile_success` or publish `Action::from(outcome)` after leadership loss. Renamed `mid_closure_leadership_loss_converts_err_only_and_skips_error_metric` to `mid_closure_leadership_loss_dominates_both_outcomes_and_skips_publish` and expanded it to verify `LeadershipLost` for both `Err` and `Ok`, zero published metrics on blocking `Err`, and zero published metrics/requeue on direct async `Ok(RequeueImmediate)`.
- **`PRRT_kwDOWTgljc7JS_9I` (Claude blocking):** restricted the co-owned empty-container `422 Invalid` check in `prune_ssa_omitted` (both object and array branches) to custom resources (`!is_builtin_group(&gvr.group)`) with at least one non-empty other-manager entry (`child_others.iter().any(|m| !m.is_empty())`), removing the emptied field otherwise. Added `ssa_omitting_co_owned_list_builtin_and_empty_other_manager` covering Deployment container `env` and CR empty-list co-owner omission, and updated `crates/cupeler-k8s-model/README.md`.
- **`PRRT_kwDOWTgljc7JS_9M` (Claude nit):** logged `error = %err` at `debug` level in `run_controller_epoch` when aborting an `Err` reconcile after leadership loss (leaving `run_blocking_inner`'s `E: Send + 'static` bound unchanged).

### PR #15 Review Fixes (Round 1)

- **`PRRT_kwDOWTgljc7JYUQ3` (Astra P2):** skipped empty `Set` and `MapByKeys` lists unconditionally in `extract_fields_v1` during Apply ownership extraction (removing the `live_obj` parameter and live-element scan, while keeping `Atomic` lists and the `before-first-apply` Update path intact) so empty associative lists applied when a list starts empty do not record spurious ownership and block later cleanup with `422`. Added Case 12 (`p9-empty-start-map`, `p10-empty-start-set`) in `apiserver_ssa_parity.rs` and unit coverage (including `Atomic` empty-list conflict) in `ssa_empty_associative_list_start_and_crd_object_meta_empty_maps`.
- **`PRRT_kwDOWTgljc7JYUQ7` (Astra P2):** excluded top-level `ObjectMeta` (`/metadata` and `/metadata/*`) from CRD `422 Invalid` null-validation checks in `prune_ssa_omitted` and added `normalize_object_meta` (called from `preserve_immutable_metadata`, `handle_create`, and `handle_ssa_patch`'s create branch) to drop empty/null `labels`, `annotations`, `finalizers`, and `ownerReferences` while preserving explicit `f:labels: {}` / `f:annotations: {}` Apply ownership. Also fixed `collect_ssa_conflicts` to report `409 Conflict` when populating an empty-object leaf (`other_sub.is_empty() && !pm.is_empty()`) whose live container is absent (e.g., normalized `ObjectMeta`) or empty (e.g., `spec: {}`), matching live `kube-apiserver v1.34.3`. Added Case 13 (`p11-meta-labels-sole`, `p12-meta-ann-sole`, `p13-meta-labels-co`, `p14-meta-ann-co`) in `apiserver_ssa_parity.rs` and unit coverage (including `spec: {}` `422` control, fresh empty-object `409` checks, no-op RV check, and co-owned `ownerReferences`) in `ssa_empty_associative_list_start_and_crd_object_meta_empty_maps`.
- **`PRRT_kwDOWTgljc7JZWjN` (Claude P2, non-blocking):** documented atomic maps on built-in types (Service `spec.selector`, Pod/Deployment template `nodeSelector`, Deployment `spec.selector`) and `before-first-apply` empty associative list markers as known nuances in `crates/cupeler-k8s-model/README.md` (keeping `before-first-apply` intact per Astra's review). Also added `has_only_empty_associative_lists` in `prune_ssa_omitted` so objects left with only unowned empty associative lists are removed (`200` + `spec: None`, `/f:spec: {}`), matching live `kube-apiserver v1.34.3`, covered by `p10b-empty-list-then-empty-spec`, `p10c-empty-set-then-empty-spec`, and the `p10d-scalar-then-empty-spec` `422` control (plus matching unit coverage in `ssa_empty_associative_list_start_and_crd_object_meta_empty_maps`).
- **`PRRT_kwDOWTgljc7JZWjP` (Claude nit, non-blocking):** tightened `.github/workflows/ci.yml` `live-apiserver-parity` to run `live_apiserver_ssa_and_status_patcher_parity_suite --exact` and assert `^test result: ok\. 1 passed; 0 failed;`.
- **`PRRT_kwDOWTgljc7JZdoH` (Claude P2, blocking):** gated the empty-live-object conflict branch in `collect_ssa_conflicts` on `!registry.is_crd(gvr)` so populating present `{}` objects on CRDs (`spec: {}`, `spec.opts: {}`) returns `200` and preserves co-owner empty-object ownership even under `force` (while keeping `409 Conflict` for absent/normalized `ObjectMeta` containers and built-in types). Added Case 14 (`p15-crd-empty-opts`, `p16-crd-empty-spec`) in `apiserver_ssa_parity.rs`, updated `ssa_empty_associative_list_start_and_crd_object_meta_empty_maps`, and documented built-in empty-map `Update` ownership as nuance (4) in `crates/cupeler-k8s-model/README.md`.

## Verification Results

- `cargo fmt --all -- --check`: PASS
- `cargo clippy --workspace --all-targets --all-features --offline --locked -- -D warnings`: PASS (0 warnings)
- Dev-only feature isolation (`cargo tree` for `cupeler`, `cupeler-core`, `cupeler-sandbox`, `cupeler-controller`, `cupeler-kube-runtime`, `cupeler-kine-harness`, and `cupeler-k8s-model --no-default-features`): PASS
- External consumer smoke build (offline packaged `0.1.0` `.crate` tarballs with zero `cupeler-types` / `workspace = true` refs, full `cargo package` verify on `cupeler-esr`, external consumer declaring literal `version = "0.1.0"` deps via `[patch.crates-io]`, and standalone `cupeler-k8s-model-0.1.0` test suite): PASS
- Dockerfile builder stage inputs check (`cargo check --offline --locked --bin cupeler --manifest-path "$ctx/Cargo.toml"`): PASS
- `cargo test --workspace --all-targets --all-features --offline --locked`: PASS (**424 passed, 0 failed, 1 ignored**: `cupeler` 9 + `live_e2e` 8, `cupeler-controller` 136, `cupeler-core` 79, `cupeler-esr` 24 + `esr_mutations` 41, `cupeler-k8s-model` 18 + `k8s_model_tests` 30, `cupeler-kine-harness` 13 + `apiserver_ssa_parity` 1 passed / 1 ignored live, `cupeler-kube-runtime` 15 + `lease_esr` 4 + `runtime_combinators` 8, `cupeler-sandbox` 30, `cupeler-types` 8)
- `KINE_BIN=... KUBE_APISERVER_BIN=... cargo test -p cupeler-kine-harness --test apiserver_ssa_parity --offline --locked -- --ignored --nocapture`: PASS (**1 passed, 0 failed**, Cases 1–14 against `kine v0.14.5` + `kube-apiserver v1.34.3`)
- `cargo test --workspace --doc --all-features --offline --locked`: PASS
- `cargo run -p cupeler-esr --example job_lease --offline --locked`: PASS
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --offline --locked`: PASS
- `cargo check --offline --locked --bin cupeler`: PASS
- `cargo coverage --offline --locked --summary-only`: PASS (**92.13% lines** [34,161/37,078], **92.02% regions**)
- `cargo llvm-cov clean --workspace --offline --locked && cargo coverage-verified --offline --locked --summary-only -- esr_model:: reconciler::tests::`: PASS (**92.05% lines** [2,871/3,119], **90.23% regions**, 75 passed)
