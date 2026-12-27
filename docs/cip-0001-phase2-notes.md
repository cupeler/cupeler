# CIP-0001 Phase 2 Notes: `cupeler-k8s-model` Extraction & `cupeler-core` Migration

- **Branch:** `antigravity/cip-0001-phase2-cupeler-k8s-model`
- **Design Doc:** [`docs/cip-0001-lib.md`](cip-0001-lib.md)
- **Status:** PR #12 open; Round 1 (Astra P1) and Round 2 (Claude 7 blocking + non-blocking improvements) fixed and verified.

## Architecture: `crates/cupeler-k8s-model`

- `#![forbid(unsafe_code)]`, default features pull only `cupeler-esr`, `serde`, and `serde_json` (zero `tokio`, `kube`, `http`, `tower`, or TLS dependencies).
- Core modules (always enabled):
  - `types`: wire-compatible `GvrSelector`, `ObjectKey`, `StatusStripKind`, `StatusStripRule`, `IgnorePathRule`, `ListKeyScalar`, `FieldPathSegment`, `OwnerRefSummary`, `StoredObject`, and `ClusterSnapshot`.
  - `hash_ext`: re-exports `DeterministicBuildHasher` and `DeterministicHasher` from `cupeler-esr`, adding `DeterministicHasherExt` (`write_object_key`, `write_json`).
  - `paths`: `get_path`, `get_managed_path`, `parse_ignore_path`, `remove_ignored_path`, `match_ignore_path`, `ParsedIgnorePathRule`, and `parse_ignore_rules`.
  - `canonical`: `CanonicalizeOptions`, `canonicalize_value`, `canonicalize_value_for_gvr`, `canonicalize_status`, `canonicalize_status_in_conditions`, and `eq_without_rv_and_managed`.
  - `clock`: `Clock`, `ManualClock`, `SystemClock`, and `format_unix_secs_rfc3339`.
  - `oracle`: `OracleSanitizeConfig`, `RecoveryEvidence`, `apply_status_strip_rule`, and `clean_cluster_for_oracle`.
- Dev-only feature-gated modules (`test-harness`, plus optional `paused-time` enabling `tokio/test-util`; strictly for `[dev-dependencies]`):
  - `api_server`: value-owned in-memory Kubernetes API server (`InMemoryApiServer`, `ResourceRegistry` via `Arc`, `RvDomainTable`, `CounterDomainTable`, `ApiFault`, `WatchDelta`, `TimeRelations`, RBAC hook).
  - `harness`: `KubeHarness`, `TransportMode`, request/exchange recording and replay utilities with run-ID isolation and leaked-task detection.

## `cupeler-core` Migration

- `crates/cupeler-core/Cargo.toml`: added `cupeler-k8s-model.workspace = true` (default features only; zero async/TLS deps).
- `crates/cupeler-types`: kept untouched with zero dependency on `cupeler-k8s-model`.
- `crates/cupeler-core/src/model_conv.rs` (new): named lossless conversion helpers (`to_model_*` / `from_model_*`) for `GvrSelector`, `ObjectKey`, `StatusStripKind`, `StatusStripRule`, and `IgnorePathRule` with round-trip unit tests. Named functions avoid Rust's orphan rule (`E0117`) without coupling `cupeler-types` to `cupeler-k8s-model`.
- 100% backward-compatible `cupeler-core` public API (zero edits required in `cupeler-sandbox`, `cupeler-controller`, or `cupeler`):
  - `hash.rs`: re-exports `DeterministicBuildHasher` and `DeterministicHasher` from `cupeler_k8s_model`; delegates `DeterministicHasherExt` methods to `cupeler_k8s_model::DeterministicHasherExt` via `to_model_object_key`.
  - `snapshot.rs`: re-exports `ListKeyScalar`, `FieldPathSegment`, and `OwnerRefSummary` from `cupeler_k8s_model`; keeps `StoredObject` and `ClusterSnapshot` on `cupeler_types::ObjectKey`.
  - `ownership.rs`: re-exports `get_path`, `get_managed_path`, `parse_ignore_path`, `remove_ignored_path`, and `match_ignore_path` from `cupeler_k8s_model::paths`; keeps `ParsedIgnorePathRule` on `cupeler_types::GvrSelector`, `parse_ignore_rules(&[cupeler_types::IgnorePathRule])`, and `StatusOwnership` intact.
  - `canonical.rs`: delegates `canonicalize_value`, `canonicalize_status`, and `canonicalize_status_in_conditions` to `cupeler_k8s_model::canonical` (mapping `is_provisioned_child` to `CanonicalizeOptions { strip_generated_identity: is_provisioned_child, .. }`); keeps `canonicalize_child_object*` intact.

## CI Feature-Isolation Check

- Added `Check dev-only feature isolation` in `.github/workflows/ci.yml` (`rust` job, `x86_64` only, after `Run examples`, using bash here-strings `<<<` to avoid `SIGPIPE` inversion under `pipefail`):
  - Asserts `cargo tree -p <pkg> -e normal,features --locked` for `cupeler`, `cupeler-core`, and `cupeler-controller` does not enable `cupeler-k8s-model` `test-harness`/`paused-time` or `tokio` `test-util`.
  - Asserts `cargo tree -p cupeler-k8s-model --no-default-features -e normal,features --locked` does not pull `tokio`, `kube`, `http`, or `tower`.

## Review Fixes

- **Round 1 (Astra P1 on `61026bd` -> `bcaa2dd`):** `InMemoryApiServer::enqueue_initial_list` now clears any stale pre-restart watch queue for `gvr` before building the fresh snapshot `ADDED` queue (and omits empty queue entries when no live objects exist for `gvr`), leaving other GVRs' watch queues untouched. Added regression test `enqueue_initial_list_clears_stale_watch_backlog_and_preserves_other_gvrs`.
- **Round 2 (Claude review on `bcaa2dd` — 7 blocking + non-blocking improvements):**
  - Unconditional `PUT` & `POST` RV: added `allow_unconditional_update` (`false` for CRDs, `Lease`, `PodDisruptionBudget`; `true` for `Deployment`, `Service`, `ConfigMap`, `Secret`, `Event`, `HorizontalPodAutoscaler`) rejecting RV-less `PUT` (including `/status` and `/scale`) with `422`; rejected `POST` with non-empty `metadata.resourceVersion` (`400`).
  - Unmodeled request gap latches: latched `Inconclusive` (HTTP `500`, zero mutation) for `dryRun`, `resourceVersionMatch`, non-`Ignore` `fieldValidation`, `POST` with `metadata.generateName`, `DELETE` collection, unsupported `fieldSelector` keys (while malformed syntax stays `400`), non-`Background` `propagationPolicy`, `orphanDependents`, and `gracePeriodSeconds`.
  - `Update` ownership tracking for SSA: tracked `(manager, operation, subresource)` across `POST`, `PUT`, merge-patch, JSON-patch, and `/scale` (cross-subresource overlap with main `spec.replicas`), plus lazy `before-first-apply` synthesis in both `handle_ssa_patch` and `record_update_ownership` before stealing deltas on seeded objects.
  - Leaked `tokio::spawn` isolation: `KubeHarness` now tags each run with `active_run_id`, rejects orphaned requests outside their originating run, checks `rt.metrics().num_alive_tasks()` against `baseline_alive_tasks` after `run_atomic`/`run_step`, rebuilds the runtime on leaks, and returns `Err(Inconclusive)`.
  - `managedFields`-only SSA applies fall through to `finalize_update` (bumping RV, emitting `MODIFIED` watch, recording ledger write); identical repeats remain no-ops.
  - `seed_object` raises `self.rv` and `self.next_uid` from seeded numeric RVs and `uid-<N>` UIDs to prevent duplicates.
  - `project_state_key` returns `Err(gap.clone())` when `modeling_gap` is latched (removed `modeling_gap` from `ServerStateKey`).
  - Non-blocking & body notes: `loadBalancerSourceRanges` switched to `ListTopology::Atomic`; added `CrdWithoutStatusSubresource` and `SpecOnly` (`PodDisruptionBudget`) generation strategies and kept generation bumping on spec edits while deleting; stripped client-supplied `metadata.deletionTimestamp`; enforced JSON-Patch RV/UID CAS (`409`); required both `patch` + `create` RBAC verbs for SSA create; added `created_or_deleted_objects()`, `inject_write_fault()`, `TimeRelations::with_age_threshold()`, and `Arc<ResourceRegistry>` with `OnceLock` cached default builtins.
  - Deferred by design: live apiserver SSA parity comparison stays tracked for Phase 4 (`cupeler-kine-harness`); staggered `join!` fan-out stays deferred per CIP-0001 §9 Q4; `cupeler-core` keeps `cupeler_types::ObjectKey`-keyed `StoredObject`/`ClusterSnapshot` so `cupeler-types` has zero dependency on `cupeler-k8s-model`.

## Verification Results

- `cargo fmt --all -- --check`: PASS
- `cargo clippy --workspace --all-targets --all-features --offline --locked -- -D warnings`: PASS
- `cargo test --workspace --all-targets --all-features --offline --locked`: PASS (**392 passed, 0 failed**: `cupeler` 9 + `live_e2e` 8, `cupeler-controller` 150, `cupeler-core` 78, `cupeler-esr` 24 + `esr_mutations` 41, `cupeler-k8s-model` 18 + `k8s_model_tests` 20, `cupeler-sandbox` 36, `cupeler-types` 8)
- `cargo test --workspace --doc --all-features --offline --locked`: PASS
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --offline --locked`: PASS
- `cargo coverage --offline --locked --summary-only`: PASS (**92.41% lines** [32,044/34,675], **92.35% regions**; `cupeler-k8s-model`: **88.70% lines** [5,171/5,830], `api_server.rs`: **87.57% lines**; `cupeler-core/src/model_conv.rs`: **100.00% lines**)
- `cargo llvm-cov clean --workspace --offline --locked && cargo coverage-verified --offline --locked --summary-only -- esr_model:: reconciler::tests::`: PASS (**92.05% lines** [2,871/3,119], 75 passed in 58.93s)
- Dev-only feature isolation check (`cargo tree`): PASS
- Also includes the 3 acknowledged Phase 1 follow-up polish items on `cupeler-esr` (`graph.rs` docstrings, `explore.rs` plain `assert!` + cap-state safety violation preservation, `esr_mutations.rs` tests, `docs/cip-0001-phase1-notes.md`).
