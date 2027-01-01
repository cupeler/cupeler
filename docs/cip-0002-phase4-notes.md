# CIP-0002 Phase 4 Notes: `v0.2.0` Release Prep & `cupeler-esr` Deprecation Pointer

- **Branch:** `antigravity/cip-0002-phase4-release-v0.2.0`
- **Base Commit:** `main` (`8d812e0e93b89b85217d7bfa862f280c8bc2f801`)
- **Phase 0 Rename Commit:** `9f0b6614c2a0c9447e534bc386d304c00bfb9809`
- **Design Doc:** [`docs/cip-0002-trace-replay.md`](cip-0002-trace-replay.md) (§2.4, §3.3, §4, §6, §7 Phase 4)
- **Previous Phase Notes:** [`docs/cip-0002-phase3-notes.md`](cip-0002-phase3-notes.md)

## 1. Phase 0 Bootstrap & Phase 4a Prototype Summary

- **`cupeler 0.1.0` bootstrap:** Live on crates.io with Trusted Publishing configured (`cupeler/cupeler`, `release.yml`, blank environment), ready for pure OIDC publication of all four `0.2.0` crates on the `v0.2.0` tag.
- **Phase 4a `minkgw/minkgw` prototype (`5e9233d7`):**
  - Retired `crates/minkgw-model-check` completely across **41 files (+614 / −1,830)**.
  - **108 / 108 tests passed** (0 failed, 27 ignored).
  - Additional consumer files discovered and added to CIP-0002 §4 and [`docs/minkgw-adoption-guide.md`](minkgw-adoption-guide.md): `minkgw-controller/src/esr_model/checker.rs`, `minkgw-dataplane-core/src/dp_model/ejection.rs`, `minkgw-dataplane/src/rama/client.rs`, additional `dp_model/*.rs` world files, and `*_scenarios.rs`.
  - Migration friction notes captured in `docs/minkgw-adoption-guide.md` and `Gate::install` rustdoc:
    - Do not discard `Gate::install()` guards with `let _ = gate.install();` or `.for_each(|gate| { gate.install(); })` (drops `!Send` `GateGuard` immediately and deregisters the gate).
    - Import `TraceWorld` alongside `ReplayWorld` for concrete-type callers (`E0599`).
    - `Key`/`Step` `Display` bounds remain local to scenario formatters.
    - Construct `EqualFuturesConfig::new(max_depth, max_transitions)` explicitly.
    - `worker_init` returns `Box<dyn Fn() + Send + Sync + 'static>` (owned captures, idempotent).
    - Add wildcard arms for `#[non_exhaustive]` result/error/config types.

## 2. PR #27 & PR #28 Review Follow-Ups Closed

All 5 non-blocking review findings from Claude's PR #27 review, the PR #28 follow-ups, the CIP-0002 §3.3 & §4 updates, and the `Gate::install` / `lib.rs` rustdoc updates are included in `v0.2.0`:

- **`PRRT_kwDOWTgljc7K-fxj` / `PRRT_kwDOWTgljc7LBB54` (`crates/cupeler/tests/replay_progress.rs`):** Updated `task_zero_panic_stops_other_workers_from_claiming_slow_tasks` to use `TOTAL = 1_000`, `max_states: 2_000`, and `(1..TOTAL).contains(&calls)` so `RUST_BACKTRACE=1` cannot flake while removing `next_ref.store(...)` still fails (`calls == TOTAL`). Restored `task_panic_stops_claiming_further_tasks_in_level` to its original `(1..=8)` setup. Verified with `RUST_BACKTRACE=1`.
- **`PRRT_kwDOWTgljc7K-fxm` (`crates/cupeler/src/race.rs`):** Switched `STOPS` and `GATES` lookups in `checkpoint` and `GATES` cleanup in `GateGuard::drop` to `try_with`, treating `AccessError` as nothing installed so TLS teardown cannot abort. Added regression tests `checkpoint_during_tls_teardown_is_noop` and `gate_guard_dropped_during_tls_teardown_does_not_abort`.
- **`PRRT_kwDOWTgljc7K-fxr` / `PRRT_kwDOWTgljc7LBB5x` / `PRRT_kwDOWTgljc7LDpp4` (`crates/cupeler/src/race.rs`):** Switched both `ReaperCmd::Return` and `ReaperCmd::Discard.done` reply channels from buffered `channel()` to zero-capacity rendezvous `sync_channel(0)` (`SyncSender`) so no return value `T` or `PanicPayload` can buffer between `recv_timeout` returning `Timeout` and dropping the receiver. On both `step()` `Disconnected` timeout (which also sets `self.step_timed_out = true` so a subsequent `step()` reports `"after a previous step timed out"`) and `Drop` timeout, the receiver and command sender are dropped before panicking/detaching, and the reaper drops any `SendError` payload (and unused `outcome`/`err_payload`) inside `catch_unwind`. Verified deterministically with zero-cost `#[cfg(test)]` barrier hooks in `stepped_step_timeout_rendezvous_drops_return_value_on_reaper` and `stepped_drop_timeout_rendezvous_drops_panic_payload_on_reaper`.
- **`PRRT_kwDOWTgljc7K-fxs` (`crates/cupeler/src/race.rs`):** Panicked explicitly at the start of `Stepped::step()` when `self.step_timed_out` is set instead of silently sending another release, updated `Stepped` docs to document immediate return on post-timeout `Drop`, and added `stepped_step_after_timeout_panics_and_drop_returns_immediately`.
- **`PRRT_kwDOWTgljc7K-fxw` (`crates/cupeler/src/race.rs`):** Refactored `ReaperCmd<T>` so each variant carries its own reply sender (`Return(Sender<std::thread::Result<T>>)` and `Discard { suppress_panic: bool, done: Sender<Option<PanicPayload>> }`), collapsing `ReaperHandle<T>` to `Sender<ReaperCmd<T>>` with no unused channels.
- **`Gate::install` & `lib.rs` rustdoc (`crates/cupeler/src/{race,lib}.rs`):** Added `# Pitfall: do not discard the returned guard` on `Gate::install` and expanded `lib.rs` crate-level docs (the `0.2.0` docs.rs front page) to introduce `replay`, `progress`, and `race` alongside ESR.
- **CIP-0002 §3.3 & §4 (`docs/cip-0002-trace-replay.md`):** Updated §3.3 to describe the dedicated reaper thread, `ReaperCmd::{Return, Discard}`, off-thread `T::drop` disposal, and post-timeout `step()`/`Drop` behavior; updated §4 with the Phase 4a `minkgw` files.

## 3. Release Metadata & Documentation Updates (`0.2.0`)

- `Cargo.toml`: bumped `[workspace.package].version` and all 8 internal `[workspace.dependencies]` entries from `0.1.0` to `0.2.0`.
- `crates/cupeler/Cargo.toml`: updated `description` and `keywords` (`["verification", "model-checking", "esr", "trace-replay", "concurrency"]`).
- `deploy/deployment.yaml` and `Dockerfile` header comment: updated container image tag to `ghcr.io/cupeler/cupeler:v0.2.0`.
- `CHANGELOG.md`: converted `## [Unreleased]` to `## [0.2.0] - 2026-12-31` documenting the `cupeler-esr` → `cupeler` rename, `ReplayWorld: TraceWorld` split (`E0599` note), key-visible divergent-replay `Inconclusive` check, `shortest_cycle` fix (the sole `0.1.0`-visible entry under `### Fixed`), new `graph`/`replay`/`progress`/`race` APIs, and terminal `cupeler-esr 0.2.0` deprecation pointer.
- `README.md`, `crates/cupeler/README.md`, `crates/cupeler-{k8s-model,kube-runtime,kine-harness}/README.md`, and `docs/minkgw-adoption-guide.md`: updated to `0.2.0` / `cupeler`, removed the temporary `0.1.0` companion-crate incompatibility caveat, and added Phase 4a migration tips.

## 4. `packaging/cupeler-esr-deprecated/` Verification

- Standalone package outside `crates/*` with its own `[workspace]` table, byte-identical `LICENSE` (verified via `cmp -s`), no committed `Cargo.lock`, `description = "Deprecated: renamed to `cupeler`. Please depend on `cupeler` instead."` (no backslash-escaped backticks), `README.md` pointing prominently to `https://crates.io/crates/cupeler` and noting `cupeler-esr 0.1.0` remains un-yanked, and `#![deprecated(since = "0.2.0", ...)]` + `pub use cupeler::*;`.
- Root `cargo metadata --no-deps --format-version 1 --offline --locked`: **9 packages total** (4 published: `cupeler`, `cupeler-k8s-model`, `cupeler-kine-harness`, `cupeler-kube-runtime`; 5 unpublished: `cupeler-cli`, `cupeler-controller`, `cupeler-core`, `cupeler-sandbox`, `cupeler-types`), all at `0.2.0`.
- `cargo package --list --allow-dirty --manifest-path packaging/cupeler-esr-deprecated/Cargo.toml`: `.cargo_vcs_info.json`, `Cargo.lock`, `Cargo.toml`, `Cargo.toml.orig`, `LICENSE`, `README.md`, `src/lib.rs`.
- External consumer fixture tests (with `[patch.crates-io] cupeler = { path = ".../crates/cupeler" }`):
  - `use cupeler_esr::replay::TraceWorld;` compiles cleanly with **0 warnings** (matching CIP-0002 §2.4's Edition 2024 note).
  - `extern crate cupeler_esr;` compiles and emits `warning: use of deprecated crate 'cupeler_esr': cupeler-esr has been renamed to 'cupeler'; depend on 'cupeler = "0.2.0"' instead` (`#[warn(deprecated)]` on by default).
- Note: `cargo package --no-verify` and `cargo publish --dry-run --manifest-path packaging/cupeler-esr-deprecated/Cargo.toml` require `cupeler 0.2.0` to be live on crates.io because Cargo strips `[patch.crates-io]` when resolving packaged library dependencies (`failed to select a version for the requirement 'cupeler = "^0.2.0"'`, candidate `0.1.0`). Run both immediately after `v0.2.0` publishes `cupeler 0.2.0`.

## 5. Verification Results

- `cargo fmt --all -- --check`: PASS
- `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`: PASS
- `RUST_BACKTRACE=1 cargo test -p cupeler --test replay_progress task_zero_panic_stops_other_workers_from_claiming_slow_tasks --locked`: PASS (1 passed in 0.14s)
- `cargo test --workspace --all-targets --all-features --locked`: PASS (**483 passed, 0 failed, 1 ignored**; `cupeler` lib: 61 passed, `esr_mutations`: 47 passed, `replay_progress`: 14 passed)
- `cargo test --workspace --doc --all-features --locked`: PASS (**2 passed, 0 failed, 1 ignored**)
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked`: PASS (zero warnings, zero `output filename collision`)
- `cargo coverage --locked`: PASS (**92.02%** lines, `35,772 / 38,873`; `race.rs`: 96.69% lines / 100.00% functions, `progress.rs`: 87.82% lines, `explore.rs`: 87.94% lines / 100.00% functions, `replay.rs`: 69.34% lines, `graph.rs`: 97.93% lines)
- `cargo llvm-cov clean --workspace && cargo coverage-verified --locked -- esr_model:: reconciler::tests::`: PASS (**92.05%** lines, `2,871 / 3,119`, `98.22%` functions, 75 passed in 63.09s)
- Rendezvous mutation sanity check (`sync_channel(0)` → `sync_channel(1)`): both `Return` and `Discard` tests FAILED deterministically; restored `sync_channel(0)`: 50/50 passed
- `cargo publish --dry-run --locked -p cupeler -p cupeler-k8s-model -p cupeler-kube-runtime -p cupeler-kine-harness`: PASS (all 4 crates packaged and dry-run verified)
- `sh scripts/ci/extract-changelog.sh 0.2.0 CHANGELOG.md >/dev/null`: PASS (and `0.1.0` PASS)

## 6. Post-Merge `v0.2.0` Release & Deprecation-Pointer Checklist

1. Merge this PR to `main` and wait for green `main` CI.
2. **Pre-tag checks (`PRRT_kwDOWTgljc7LBB5_`):**
   - Confirm the **`CARGO_REGISTRY_TOKEN`** repository secret is deleted (`release.yml` prefers it over OIDC whenever set, so a stale/revoked token would fail `publish-crates` after the image is already public).
   - Confirm **Trusted Publishing** (`cupeler/cupeler`, `release.yml`, blank environment) is configured on **all four** crates: `cupeler`, `cupeler-k8s-model`, `cupeler-kube-runtime`, and `cupeler-kine-harness`.
3. Push tag `v0.2.0` on the merged `main` commit (tag promptly after merge since `deploy/deployment.yaml` names `v0.2.0`). Verify `release.yml` succeeds across `verify`, `build-binaries`, `build-image`, `merge-image`, `github-release`, and OIDC `publish-crates` for all 4 crates in topological order (`cupeler` → `cupeler-k8s-model` → `cupeler-kube-runtime` → `cupeler-kine-harness`).
4. Verify `cupeler 0.2.0` is live on crates.io and `ghcr.io/cupeler/cupeler:v0.2.0` is live on GHCR.
5. From the clean `v0.2.0` commit, run:
   - `cargo publish --dry-run --manifest-path packaging/cupeler-esr-deprecated/Cargo.toml`
   - External consumer fixture check against `packaging/cupeler-esr-deprecated/`.
6. Publish terminal un-yanked `cupeler-esr 0.2.0` using a separate short-lived `publish-update` token scoped strictly to `cupeler-esr` (temporarily allowing token publishing if Trusted-Publishing-only is enabled, then re-locking afterward).
7. **Do NOT yank `cupeler-esr 0.1.0`** (published `cupeler-k8s-model 0.1.0` and `cupeler-kine-harness 0.1.0` depend on `cupeler-esr ^0.1.0`).
8. Revoke the `publish-update` token and **remove the `release.yml` Trusted Publisher entry from `cupeler-esr`** on crates.io so `release.yml` cannot publish it again.
9. Run a fresh consumer resolution check for `cupeler-k8s-model = "=0.1.0"` in a clean temporary crate with no workspace `Cargo.lock` and no `[patch.crates-io]`, confirming it resolves `cupeler-esr 0.1.0` cleanly.
