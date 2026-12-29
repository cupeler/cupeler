# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
(pre-1.0: minor `0.x.0` releases may introduce breaking API changes).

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
