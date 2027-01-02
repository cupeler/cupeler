# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
(pre-1.0: minor `0.x.0` releases may introduce breaking API changes).

## [Unreleased]

### Added

- Mobile-friendly Release PR workflow: merging a version-bump PR to `main`
  automatically runs `release.yml` (verify, build, OIDC crate publish,
  annotated tag creation, and GitHub Release), plus `prepare-release.yml`,
  tag-from-main `workflow_dispatch`, one-time opt-in `cupeler-esr 0.2.0`
  pointer publishing, PR-time version-bump verification in `ci.yml`, and
  `docs/releasing.md`.

## [0.2.0] - 2026-12-31

### Changed

- **Breaking:** Renamed the `cupeler-esr` library crate to `cupeler` (the
  unpublished binary package moved to `crates/cupeler-cli`, still building
  `[[bin]] name = "cupeler"` with `doc = false`). A terminal un-yanked
  `cupeler-esr 0.2.0` deprecation-pointer crate (re-exporting `cupeler`) is
  published separately from `packaging/cupeler-esr-deprecated/`; `cupeler-esr
  0.1.0` remains un-yanked so published `0.1.0` companion crates continue to
  resolve cleanly.
- **Breaking:** Split `ReplayWorld` into `pub trait ReplayWorld: TraceWorld`.
  Existing `impl ReplayWorld` blocks move core replay items into
  `impl TraceWorld`; callers invoking `W::key(..)`, `W::apply(..)`,
  `world.start()`, or `world.enabled()` on a concrete type `W` must also import
  `TraceWorld` to avoid `E0599` (generic `W: ReplayWorld` bounds still compile).
- **Breaking (stricter soundness):** Key-visible prefix-replay verification now
  checks `W::key(&harness) == expected` across step replay, terminal-node
  re-validation, and clean-start oracle replay, failing closed with
  `Inconclusive("divergent replay ...")`. This may turn some `0.1.0`
  `Converged` results with hidden nondeterminism into `Inconclusive`.
- Parallel BFS now uses `AtomicUsize` work-stealing with index-ordered merging,
  lowest-index panic/`Err` precedence, and early-stop claiming after a task
  panic.
- Updated `cupeler` crate metadata (`description`, `keywords`), crate-level
  docs, and bumped all workspace packages, companion crates, `Dockerfile`
  header example, and `deploy/deployment.yaml`
  (`ghcr.io/cupeler/cupeler:v0.2.0`) to `0.2.0`.

### Added

- `cupeler::replay`: `TraceWorld` (including `worker_init`, run on the calling
  thread at exploration start and on every worker), `Transition`,
  `Exploration`, `ExploreError` (with `overflow_step` and `first_unsafe_step`),
  `EqualFuturesConfig`, `EqualFuturesReport`, `EqualFuturesError`,
  `replay_trace`, `trace_successors`, `explore_trace`,
  `explore_trace_with_threads`, `check_equal_futures`, and
  `assert_equal_futures`.
- `cupeler::progress`: `ProgressFailure`, `ProgressCounterexample`,
  `ProgressError`, and `check_progress` returning flat `Result<(), ProgressError>`
  for progress-after-inputs-stop verdicts.
- `cupeler::graph`: `any_sleep_blocked`, `shortest_path_within`, and
  `forbidden_edge_at_rest`, plus `PartialEq`/`Eq` on `CheckNode`/`CheckGraph`.
- `cupeler::race`: `DEFAULT_PATIENCE`, `checkpoint`, `gate`, `Gate`,
  `GateGuard` (thread-bound `!Send + !Sync` RAII guard via `Rc<()>`), `Held`,
  `Progress`, and `Stepped` (dedicated reaper thread with per-variant
  `ReaperCmd::{Return, Discard}` over zero-capacity `sync_channel(0)`
  rendezvous replies for guaranteed off-thread `T::drop` and panic-payload
  disposal on both `step()` and `Drop` timeouts, bounded `Drop` wait,
  immediate return on post-timeout `Drop`, explicit panic on post-timeout
  `step()`, and TLS-teardown-safe `try_with` in `checkpoint` and
  `GateGuard::drop`).
- `cupeler::walk`: `walk_model`, `walk_model_with_context`, `walk_trace`,
  `Walk`, `WalkError`, and `ProgressViolation`. A walk checks the ESR or
  progress properties on one long schedule chosen by any generator of integers,
  for worlds too large to explore exhaustively.
- `EsrReport::into_result` and `EsrError`, so that `?` works on exploration
  results inside `proptest!` bodies and other tests returning `Result`.
- `cupeler-k8s-model`: dev-only `proptest` feature with `strategies` that
  generate clusters with realistic ownership, field management, and conditions.
- Standalone `packaging/cupeler-esr-deprecated/` deprecation-pointer crate for
  the terminal un-yanked `cupeler-esr 0.2.0` upload.

### Fixed

- `CheckGraph::shortest_cycle` now checks that `entry` is in `members` before
  its self-loop fast path, returning `None` when `entry` is excluded.
- Objects below one that is recognized only through
  `spec.discovery.fieldManagers` are now stripped from the clean-start seed too,
  if only those managers wrote them and the target does not watch them. They used
  to stay behind without their fields, so a leftover one was reported as
  `SpecMismatch`, and `Remediate` mode fenced and restarted the target without
  being able to fix it. Such leftovers are now reported and never deleted.
- `Remediate` mode no longer deletes the children of a leftover that it leaves in
  place because only `spec.discovery.fieldManagers` recognizes it. The live target
  could still react to the leftover and recreate them, so every assay planned the
  same outage again. They are now reported too. If the target watches the
  leftover, so are all leftovers whose owners do not say which input they were
  made for, such as ownerless matches of `spec.discovery.extraChildSelectors`.
  Once the reported input is gone, the next assay cleans up the rest.

## [0.1.0]

Initial release of `cupeler` and its four reusable verified-controller library crates
(Rust Edition 2024, MSRV `1.100.1`, `#![forbid(unsafe_code)]`, Apache-2.0).

### Reusable Library Crates (crates.io)

- **`cupeler-esr`** — Generic, zero-dependency (`std`-only) MIP-0003 bounded
  Eventually Stable Reconciliation (ESR) verifier, state-space explorer, and
  projection helpers (`Termination`, `Quietness` with narrow periodic-write
  exemption, `Stability`, and clean-start oracle equivalence).
- **`cupeler-k8s-model`** — Reusable Kubernetes model types, JSON/`FieldsV1`
  path helpers, observable canonicalization, injectable `Clock`, clean-start
  oracle sanitization, and dev-only `InMemoryApiServer` / `KubeHarness` behind
  feature flags (`test-harness`, `paused-time`) isolated strictly to
  `[dev-dependencies]`.
- **`cupeler-kube-runtime`** — Production HA runtime (`ControllerRunner`),
  ESR-verified `LeaseElector`, client-side leadership epoch write-gating,
  `/healthz` + `/readyz` + `/metrics` HTTP server, structured JSON/text logging,
  strict YAML validation, and ESR-safe reconciler combinators (`run_finalizer`,
  `RvFinalizerPatcher`, `StatusPatcher`, `WriteAheadIntent`).
- **`cupeler-kine-harness`** — Tier-3 local `kine` + `kube-apiserver` test
  harness with pure-Rust ephemeral ECDSA P-256 PKI (`ring`), direct `kine`
  SQLite pre-seeding preserving `metadata.uid` and `metadata.generation`,
  environment `.status` replay stub, local process lifecycle runner, and
  offline/opt-in live SSA parity suite.

### Cupeler Controller & CLI (`ghcr.io/cupeler/cupeler:v0.1.0`)

- `cupeler.org/v1alpha1` `Cupel` CRD and CLI (`cupeler run`, `cupeler crd`,
  `cupeler validate`, `cupeler version`).
- Six-stage zero-recompile clean-start oracle pipeline: auto-discovery, prod
  quiescence and oscillation/write-war detection, input sanitization, isolated
  scratch `kine` + `kube-apiserver` sandbox with default-deny `NetworkPolicy`,
  observable diffing, and guarded remediation or circuit breaking.
- Hardened least-privilege `deploy/` manifests (Pod Security Admission
  `restricted`, non-root `65532:65532`, read-only root filesystem, no wildcard
  RBAC) and multi-arch `Dockerfile` (`linux/amd64`, `linux/arm64`).
- Bounded MIP-0003 ESR self-verification of `cupeler-controller`'s reconciler
  (`esr_model.rs`) with split `>= 85%` line coverage gates (`cargo coverage`
  for unverified code and `cargo coverage-verified` for `reconciler/`).

### Release & CI Infrastructure

- Multi-arch CI (`x86_64`, `aarch64`), MSRV (`1.100.1`), split coverage job
  summaries, packaged external-consumer smoke tests, root `README.md` operator
  example compilation and sync test (`readme_widget_example`), and
  checksum-pinned live `kine v0.14.5` + `kube-apiserver v1.34.3` SSA parity
  verification.
- Tag-triggered release workflow (`.github/workflows/release.yml`) publishing
  multi-arch `linux/amd64` + `linux/arm64` binaries and GHCR container images,
  a GitHub Release with `SHA256SUMS.txt` and `deploy/` manifests, and
  topologically ordered crates.io publication of the four library crates.
