# Adopting `cupeler` Reusable Crates in `minkgw/minkgw`

This guide maps `minkgw/minkgw`'s workspace crates (`minkgw-controller`,
`minkgw-model-check`, `minkgw-types`, `minkgw-dataplane`,
`minkgw-dataplane-core`) onto the four `0.2.0` reusable libraries specified by
[CIP-0001](cip-0001-lib.md) and [CIP-0002](cip-0002-trace-replay.md).

## Crate Mapping

| `minkgw/minkgw` Crate | Reusable `cupeler` Crate(s) | What It Replaces / Simplifies |
| --- | --- | --- |
| `minkgw-model-check` | *(retired)* | Entire crate removed; replaced by `cupeler` (`graph`, `replay`, `progress`, `race`) and `cupeler-k8s-model` (`paused-time`). |
| `minkgw-controller` | `cupeler-kube-runtime` (normal dep), `cupeler-k8s-model` (default features), `cupeler` (dev-dep) | Reuses ESR-verified `LeaseElector`, `ActiveEpochSlot` / `epoch_guarded_kube_client`, `/healthz`+`/readyz`+`/metrics`, structured JSON/text logging, `StrictYamlValidator`, `run_finalizer`, `StatusPatcher`, `WriteAheadIntent`, and `ControllerRunner`; `esr_model/{identity,checker}.rs` run on `cupeler::replay` + `cupeler::progress::check_progress` (`forbidden_at_rest = \|_\| false`). |
| `minkgw-types` | *(unchanged)* | Keep domain CRD types independent of `cupeler-k8s-model` and `cupeler`. |
| `minkgw-dataplane`, `minkgw-dataplane-core` | `cupeler` (`[dev-dependencies]` only) | Production crates stay free of Kubernetes runtime and verification dependencies; `dp_model/*` and `rama/dp_model/*` run on `cupeler::replay` + `cupeler::progress::check_progress` (`Effects::touches_sockets` in core; `\|_\| true` in Rama), and `pool.rs` / `outlier.rs` / `rama/client.rs` gate `cupeler::race::checkpoint` behind `#[cfg(all(test, not(coverage)))]`. |
| Integration / CI parity tests | `cupeler-kine-harness` (dev-dependency) | Pure-Rust ephemeral ECDSA P-256 PKI, direct `kine` SQLite pre-seeder preserving `uid`/`generation`, environment `.status` replay stub, and `LocalApiserver` runner for opt-in `-- --ignored` live-apiserver parity checks. |

## Feature & Dependency Isolation

Keep `cupeler`, `cupeler-k8s-model/test-harness`,
`cupeler-k8s-model/paused-time`, and `cupeler-kine-harness` strictly in
`[dev-dependencies]` so production binaries never pull `tokio/test-util` or
in-memory test servers:

```toml
# crates/minkgw-controller/Cargo.toml
[dependencies]
cupeler-k8s-model = "0.2.0" # default features only: zero async/TLS/HTTP
cupeler-kube-runtime = "0.2.0"
k8s-openapi = { version = "0.29", features = ["latest", "schemars"] }
kube = { version = "5", default-features = false, features = ["derive", "client", "runtime"] }

[dev-dependencies]
cupeler = "0.2.0"
cupeler-k8s-model = { version = "0.2.0", features = ["paused-time"] }
cupeler-kine-harness = "0.2.0"
tokio = { version = "1", features = ["rt-multi-thread"] }
```

Verify isolation in CI:

```bash
tree="$(cargo tree -p minkgw-controller -e normal,features --locked)"
! grep -qE 'cupeler-k8s-model.*(test-harness|paused-time)' <<< "$tree"
! grep -qE 'tokio feature "test-util"' <<< "$tree"
```

## Migration Notes (from Phase 4a Prototype)

- **Do not discard `Gate::install()` guards:** avoid `let _ = gate.install();`
  and `.for_each(|gate| { gate.install(); })`, which immediately drop the
  `!Send` `GateGuard` and deregister the gate before any `checkpoint` hits it.
  Bind `let _guard = gate.install();` or collect
  `let _guards: Vec<_> = gates.into_iter().map(Gate::install).collect();`.
- **Import `TraceWorld` for concrete callers (`E0599`):** `ReplayWorld` is a
  subtrait of `TraceWorld`. When calling `W::key(..)`, `W::apply(..)`,
  `world.start()`, or `world.enabled()` on a concrete type `W`, import
  `TraceWorld` explicitly (generic `W: ReplayWorld` bounds still compile).
- **`Key` / `Step` `Display` bounds:** `cupeler::replay` keeps `Debug` bounds
  on `TraceWorld::{Key, Step, Effect}` and `step_label` defaulting to
  `format!("{step:?}")`; implement `Display` locally only where scenario
  formatters need it.
- **Explicit transition cap in `EqualFuturesConfig`:** construct configs with
  `EqualFuturesConfig::new(max_depth, max_transitions)` (sets
  `min_revisits = 1` so revisit-free trees cannot vacuously pass).
- **`worker_init` ownership bound:** `TraceWorld::worker_init` returns
  `Box<dyn Fn() + Send + Sync + 'static>`, so capture owned values rather than
  borrowing `self`, and keep the initializer idempotent.
- **`#[non_exhaustive]` matching:** `ProgressFailure`, `ProgressError`,
  `ProgressCounterexample`, `ExploreError`, `EqualFuturesConfig`,
  `EqualFuturesReport`, and `EqualFuturesError` are `#[non_exhaustive]`; add
  wildcard (`_ => ...`) arms in downstream `match` blocks.

## Split Coverage Gate (MIP-0003 §6.1)

Gate ESR and dataplane model-checking modules behind
`#[cfg(all(test, not(coverage)))]` so `cargo coverage` measures strictly
unverified production code while `cargo coverage-verified` measures the
verified reconciler state machine:

```rust
#[cfg(all(test, not(coverage)))]
mod esr_model;
```

## Live-Apiserver SSA Parity

`cupeler-kine-harness` ships `tests/apiserver_ssa_parity.rs` validating
`MapByKeys` item omission/retention, SSA conflict/`force`,
`StatusPatcher::with_ssa`, custom-resource `/scale` RV-less `PUT`, and
`DELETE` `uid` preconditions:

- Run offline in CI against `InMemoryApiServer`:
  ```bash
  cargo test -p cupeler-kine-harness --test apiserver_ssa_parity
  ```
- Run opt-in locally against a `kine` + `kube-apiserver` pair (via `PATH` or
  `KINE_BIN` / `KUBE_APISERVER_BIN`; CI runs this automatically in the
  checksum-pinned `Live apiserver SSA parity` job using `kine v0.14.5` and
  `kube-apiserver v1.34.3`):
  ```bash
  cargo test -p cupeler-kine-harness --test apiserver_ssa_parity -- --ignored
  ```

## Tracing Targets & MSRV

- All four crates require **Rust `1.100.1`** (Edition 2024), forbid `unsafe`
  code (`#![forbid(unsafe_code)]`), and follow pre-1.0 SemVer (`0.2.0`).
- `LeaseElector` and `ControllerRunner` emit logs under
  `cupeler_kube_runtime::leader` and `cupeler_kube_runtime::runner`.
