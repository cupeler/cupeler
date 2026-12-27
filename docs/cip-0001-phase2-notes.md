# CIP-0001 Phase 2 Notes: `cupeler-k8s-model` Extraction & `cupeler-core` Migration

- **Branch:** `antigravity/cip-0001-phase2-cupeler-k8s-model`
- **Design Doc:** [`docs/cip-0001-lib.md`](cip-0001-lib.md)
- **Status:** PR #12 open; Round 1 (Astra P1), Round 2 (Claude 7 blocking + non-blocking improvements), and Round 3 (Claude 3 blocking + 1 non-blocking `managedFields`/SSA fixes) fixed locally.

## Live Apiserver Parity Caveat

Server-Side Apply and `Update` `managedFields` tracking are modeled from Kubernetes v1.34 and `structured-merge-diff` source rules, and have **not yet been compared against a live `kube-apiserver`**. Live apiserver SSA parity testing is tracked for CIP-0001 Phase 4 (`cupeler-kine-harness`).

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
- **Round 2 (Claude review on `bcaa2dd` -> `faa79a6` — 7 blocking + non-blocking improvements):**
  - Unconditional `PUT` & `POST` RV: added `allow_unconditional_update` (`false` for CRDs, `Lease`, `PodDisruptionBudget`; `true` for `Deployment`, `Service`, `ConfigMap`, `Secret`, `Event`, `HorizontalPodAutoscaler`) rejecting RV-less `PUT` (including `/status` and `/scale`) with `422`; rejected `POST` with non-empty `metadata.resourceVersion` (`400`).
  - Unmodeled request gap latches: latched `Inconclusive` (HTTP `500`, zero mutation) for `dryRun`, `resourceVersionMatch`, non-`Ignore` `fieldValidation`, `POST` with `metadata.generateName`, `DELETE` collection, unsupported `fieldSelector` keys (while malformed syntax stays `400`), non-`Background` `propagationPolicy`, `orphanDependents`, and `gracePeriodSeconds`.
  - `Update` ownership tracking for SSA: tracked `(manager, operation, subresource)` across `POST`, `PUT`, merge-patch, JSON-patch, and `/scale` (cross-subresource overlap with main `spec.replicas`), plus lazy `before-first-apply` synthesis before stealing deltas on seeded objects.
  - Leaked `tokio::spawn` isolation: `KubeHarness` now tags each run with `active_run_id`, rejects orphaned requests outside their originating run, checks `rt.metrics().num_alive_tasks()` against `baseline_alive_tasks` after `run_atomic`/`run_step`, rebuilds the runtime on leaks, and returns `Err(Inconclusive)`.
  - `managedFields`-only SSA applies fall through to `finalize_update` (bumping RV, emitting `MODIFIED` watch, recording ledger write); identical repeats remain no-ops.
  - `seed_object` raises `self.rv` and `self.next_uid` from seeded numeric RVs and `uid-<N>` UIDs to prevent duplicates.
  - `project_state_key` returns `Err(gap.clone())` when `modeling_gap` is latched (removed `modeling_gap` from `ServerStateKey`).
  - Non-blocking & body notes: `loadBalancerSourceRanges` switched to `ListTopology::Atomic`; added `CrdWithoutStatusSubresource` and `SpecOnly` (`PodDisruptionBudget`) generation strategies and kept generation bumping on spec edits while deleting; stripped client-supplied `metadata.deletionTimestamp`; enforced JSON-Patch RV/UID CAS (`409`); required both `patch` + `create` RBAC verbs for SSA create; added `created_or_deleted_objects()`, `inject_write_fault()`, `TimeRelations::with_age_threshold()`, and `Arc<ResourceRegistry>` with `OnceLock` cached default builtins.
  - Deferred by design: live apiserver SSA parity comparison stays tracked for Phase 4 (`cupeler-kine-harness`); staggered `join!` fan-out stays deferred per CIP-0001 §9 Q4; `cupeler-core` keeps `cupeler_types::ObjectKey`-keyed `StoredObject`/`ClusterSnapshot` so `cupeler-types` has zero dependency on `cupeler-k8s-model`.
- **Round 3 (Claude review on `faa79a6` -> `0fad0d6` — 3 blocking + 1 non-blocking `managedFields`/SSA fixes):**
  - `PUT`/merge-patch/JSON-patch starting `managedFields` (`decodeLiveOrNew`): added strict `try_parse_managed_fields` and `apply_starting_managed_fields` (`[]`/`[{}]` resets; omitted/`null`/undecodable falls back to live; valid non-empty matching live restores live verbatim) and removed the skip guards so `record_update_ownership` always diffs and tracks updates (fixing `get -> modify -> replace`). `finalize_update` now compares normalized `managedFields` without timestamps.
  - Per-element list delta diffing in `compute_update_field_deltas`: diffs `MapByKeys` by merge key (recursing into modified items and emitting empty-map removals for deleted items to clear stale owners), diffs `Set` by scalar value, treats `Atomic`/unregistered/malformed lists as whole replacements, removes the `!tm.is_empty()` guard in `union_fields_v1`, clears prior ownership on field removal or shape/scalar replacement, and preserves merge identity keys in `prune_ssa_array` when another owner keeps an omitted item alive.
  - Whole-object `managed.is_empty()` check: aligned `handle_ssa_patch` (`before-first-apply` synthesized only when `managed.is_empty()`, matching v1.34 `skipNonAppliedManager.Apply`) and `record_update_ownership` (returns early when `!before.is_null() && managed.is_empty()`, matching v1.34 `skipNonAppliedManager.Update`).
  - Built-in port `protocol: "TCP"` defaulting & fail-closed live `MapByKeys` validation: defaults missing/`null` `protocol` to `"TCP"` for `v1/services` `spec.ports` and `apps/v1/deployments` container `ports` on writes; treats missing/`null` merge keys as invalid in `validate_ssa_value_topologies`; adds pre-mutation `validate_ssa_live_map_keys` and `validate_live_map_keys_for_fields_v1` to latch `Inconclusive` (HTTP `500`, zero mutation) if any live `MapByKeys` element touched or pruned lacks a merge key.
- **Round 4 (Astra review on `faa79a6` — 3 P1 blocking API-parity fixes + unified precondition helper):**
  - Unified `validate_update_preconditions` across `handle_replace`, `handle_replace_scale`, `handle_merge_patch` (against merged metadata candidate), `handle_json_patch`, `handle_patch_scale` (after applying either merge-patch or JSON-patch ops), and `handle_ssa_patch`.
  - Fixed stale JSON-Patch `/scale` RV/UID CAS (`409` without mutating replicas).
  - Fixed JSON-Patch/merge-patch RV removal/emptying on resources with `allow_unconditional_update == false` (`422` without mutation); rejected non-string RV/UID with `422`.
  - Rejected malformed or non-object non-empty `DeleteOptions` JSON bodies in `handle_delete` with `400 BadRequest` before any gap latch or deletion.

## Verification Results

- `cargo fmt --all -- --check`: PASS
- `cargo clippy --workspace --all-targets --all-features --offline --locked -- -D warnings`: PASS
- `cargo test --workspace --all-targets --all-features --offline --locked`: PASS (**397 passed, 0 failed**: `cupeler` 9 + `live_e2e` 8, `cupeler-controller` 150, `cupeler-core` 78, `cupeler-esr` 24 + `esr_mutations` 41, `cupeler-k8s-model` 18 + `k8s_model_tests` 25, `cupeler-sandbox` 36, `cupeler-types` 8)
- `cargo test --workspace --doc --all-features --offline --locked`: PASS
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --offline --locked`: PASS
- `cargo coverage --offline --locked --summary-only`: PASS (**92.40% lines** [32,343/35,002], **92.30% regions**; `api_server.rs`: **87.88% lines** [3,546/4,035]; `cupeler-core/src/model_conv.rs`: **100.00% lines**)
- `cargo llvm-cov clean --workspace --offline --locked && cargo coverage-verified --offline --locked --summary-only -- esr_model:: reconciler::tests::`: PASS (**92.05% lines** [2,871/3,119], 75 passed in 59.86s)
- Dev-only feature isolation check (`cargo tree`): PASS
- Also includes the 3 acknowledged Phase 1 follow-up polish items on `cupeler-esr` (`graph.rs` docstrings, `explore.rs` plain `assert!` + cap-state safety violation preservation, `esr_mutations.rs` tests, `docs/cip-0001-phase1-notes.md`).
