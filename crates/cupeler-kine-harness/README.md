# `cupeler-kine-harness`

Reusable Tier-3 local `kine` + `kube-apiserver` test harness for verified Rust
Kubernetes controllers. Decoupled from `cupeler-core` and `cupeler-types` so
downstream operators can run live-apiserver clean-start oracle and SSA parity
checks directly from `cargo test -- --ignored`.

## Modules

- `error`: `HarnessError` covering SQLite storage, serialization, manifest
  validation, missing namespaces, PKI errors, I/O, missing binaries, early
  process exits, and readiness timeouts.
- `pki`: Pure-Rust ephemeral ECDSA P-256 CA/server/client/SA PKI generator
  (`ScratchPki`, `PkiOptions`, `kube_config_from_kubeconfig_yaml`).
- `kine`: Direct `k3s-io/kine` SQLite pre-seeder preserving parent
  `metadata.uid` and `metadata.generation` (`KineSeedOptions`,
  `KineSeedReport`, `seed_kine_sqlite*`, `read_kine_entries*`,
  `storage_key_for_object`, `validate_seed_namespaces`,
  `is_builtin_storage_group_without_prefix`, `is_untouched_synthesized_sa`).
- `replay`: Environment-owned `.status` replay stub (`StatusReplayPatch`,
  `compute_status_replays`, `apply_status_replay`,
  `apply_status_replay_with_slice_keys`).
- `runner`: Local `kine` + `kube-apiserver` process lifecycle manager
  (`LocalApiserver`, `LocalApiserverConfig`).

## Feature & Dependency Discipline

- `#![forbid(unsafe_code)]`, Edition 2024.
- Depends on `cupeler-esr` and `cupeler-k8s-model` with **default features
  only** (never `test-harness` or `paused-time`) and on `tokio` **without
  `test-util` or `macros`**.
- Intended as a `[dev-dependencies]` crate for downstream controllers (or a
  normal dependency of `cupeler-sandbox`).

## Offline vs. Live SSA Parity Testing

`tests/apiserver_ssa_parity.rs` runs the same parity suite against two backends:

1. **Offline (runs in CI by default):** executes against
   `cupeler_k8s_model::InMemoryApiServer` + `KubeHarness`.
   ```bash
   cargo test -p cupeler-kine-harness --test apiserver_ssa_parity
   ```
2. **Live local `kine` + `kube-apiserver` (`#[ignore]` locally, runs in CI):**
   boots `LocalApiserver` using `kine` and `kube-apiserver` from `PATH` (or
   `KINE_BIN` / `KUBE_APISERVER_BIN`). CI runs this test on every code PR and
   push to `main` in the checksum-pinned `Live apiserver SSA parity` job
   (`kine v0.14.5` + `kube-apiserver v1.34.3`).
   ```bash
   cargo test -p cupeler-kine-harness --test apiserver_ssa_parity -- --ignored
   ```

The suite covers `MapByKeys` item omission/retention, SSA conflict and `force`
takeover, `cupeler_kube_runtime::StatusPatcher::with_ssa`, custom-resource
`/scale` RV-less `PUT`, `DELETE` `uid` precondition checks, `*.k8s.io` CRDs,
empty-list vs. empty-object ownership when dropping `spec`, built-in
`Deployment` container `env` omission, and explicit `[]` / `{}` applies.

## Versioning & MSRV

- Pre-1.0 SemVer (`0.1.0`): minor bumps (`0.x.0`) may introduce breaking API
  changes; patch bumps (`0.1.x`) are backwards-compatible.
- Minimum Supported Rust Version (MSRV): **1.100.1** (Edition 2024).
- `#![forbid(unsafe_code)]`.
