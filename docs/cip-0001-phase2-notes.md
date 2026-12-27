# CIP-0001 Phase 2 Notes: `cupeler-k8s-model` Extraction & `cupeler-core` Migration

- **Branch:** `antigravity/cip-0001-phase2-cupeler-k8s-model`
- **Design Doc:** [`docs/cip-0001-lib.md`](cip-0001-lib.md)
- **Status:** PR #12 open; Round 1 Astra P1 finding fixed and verified.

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
  - `api_server`: value-owned in-memory Kubernetes API server (`InMemoryApiServer`, `ResourceRegistry`, `RvDomainTable`, `CounterDomainTable`, `ApiFault`, `WatchDelta`, `TimeRelations`, RBAC hook).
  - `harness`: `KubeHarness`, `TransportMode`, request/exchange recording and replay utilities.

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

- **Round 1 (Astra P1 on `61026bd`):** `InMemoryApiServer::enqueue_initial_list` now clears any stale pre-restart watch queue for `gvr` before building the fresh snapshot `ADDED` queue (and omits empty queue entries when no live objects exist for `gvr`), leaving other GVRs' watch queues untouched. Added regression test `enqueue_initial_list_clears_stale_watch_backlog_and_preserves_other_gvrs`.

## Verification Results

- `cargo fmt --all -- --check`: PASS
- `cargo clippy --workspace --all-targets --all-features --offline --locked -- -D warnings`: PASS
- `cargo test --workspace --all-targets --all-features --offline --locked`: PASS (**386 passed, 0 failed**: `cupeler` 9 + `live_e2e` 8, `cupeler-controller` 150, `cupeler-core` 78, `cupeler-esr` 24 + `esr_mutations` 41, `cupeler-k8s-model` 18 + `k8s_model_tests` 14, `cupeler-sandbox` 36, `cupeler-types` 8)
- `cargo test --workspace --doc --all-features --offline --locked`: PASS
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --offline --locked`: PASS
- `cargo coverage --offline --locked --summary-only`: PASS (**92.47% lines** [31,344/33,895], **92.32% regions**; `cupeler-k8s-model`: **88.55% lines** [4,472/5,050]; `cupeler-core/src/model_conv.rs`: **100.00% lines**)
- `cargo llvm-cov clean --workspace --offline --locked && cargo coverage-verified --offline --locked --summary-only -- esr_model:: reconciler::tests::`: PASS (**92.05% lines** [2,871/3,119], 75 passed in 59.81s)
- Dev-only feature isolation check (`cargo tree`): PASS (negative regex verified non-vacuous against `--features test-harness`)
- Also includes the 3 acknowledged Phase 1 follow-up polish items on `cupeler-esr` (`graph.rs` docstrings, `explore.rs` plain `assert!` + cap-state safety violation preservation, `esr_mutations.rs` tests, `docs/cip-0001-phase1-notes.md`).
