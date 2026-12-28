# Adopting `cupeler-*` Reusable Crates in `minkgw/minkgw`

This guide maps `minkgw/minkgw`'s workspace crates (`minkgw-controller`,
`minkgw-model-check`, `minkgw-types`, `minkgw-dataplane`,
`minkgw-dataplane-core`) onto the four `0.1.0` reusable libraries extracted by
[CIP-0001](cip-0001-lib.md).

## Crate Mapping

| `minkgw/minkgw` Crate | Reusable `cupeler-*` Crate(s) | What It Replaces / Simplifies |
| --- | --- | --- |
| `minkgw-model-check` | `cupeler-esr` + `cupeler-k8s-model` (`paused-time`) | Retires the forked Tarjan-SCC ESR checker, `DeterministicHasher`, and hand-maintained in-memory Kubernetes API server. |
| `minkgw-controller` | `cupeler-kube-runtime` (normal dep), `cupeler-k8s-model` (default features) | Reuses ESR-verified `LeaseElector`, `ActiveEpochSlot` / `epoch_guarded_kube_client`, `/healthz`+`/readyz`+`/metrics`, structured JSON/text logging, `StrictYamlValidator`, `run_finalizer`, `StatusPatcher`, `WriteAheadIntent`, and `ControllerRunner`. |
| `minkgw-types` | *(unchanged)* | Keep domain CRD types independent of `cupeler-k8s-model` and `cupeler-esr`. |
| `minkgw-dataplane`, `minkgw-dataplane-core` | *(unchanged)* | Data-plane crates stay free of Kubernetes runtime and verification dependencies. |
| Integration / CI parity tests | `cupeler-kine-harness` (dev-dependency) | Pure-Rust ephemeral ECDSA P-256 PKI, direct `kine` SQLite pre-seeder preserving `uid`/`generation`, environment `.status` replay stub, and `LocalApiserver` runner for opt-in `-- --ignored` live-apiserver parity checks. |

## Feature & Dependency Isolation

Keep `cupeler-esr`, `cupeler-k8s-model/test-harness`,
`cupeler-k8s-model/paused-time`, and `cupeler-kine-harness` strictly in
`[dev-dependencies]` so production binaries never pull `tokio/test-util` or
in-memory test servers:

Note: the `0.1.0` crates are not yet published on crates.io. Until publication,
depend on them via `git = "https://github.com/cupeler/cupeler"` (optionally
pinned to a `rev`); switch to `version = "0.1.0"` once published:

```toml
# crates/minkgw-controller/Cargo.toml
[dependencies]
cupeler-k8s-model = { git = "https://github.com/cupeler/cupeler" } # default features only: zero async/TLS/HTTP
cupeler-kube-runtime = { git = "https://github.com/cupeler/cupeler" }
k8s-openapi = { version = "0.29", features = ["latest", "schemars"] }
kube = { version = "5", default-features = false, features = ["derive", "client", "runtime"] }

[dev-dependencies]
cupeler-esr = { git = "https://github.com/cupeler/cupeler" }
cupeler-k8s-model = { git = "https://github.com/cupeler/cupeler", features = ["paused-time"] }
cupeler-kine-harness = { git = "https://github.com/cupeler/cupeler" }
tokio = { version = "1", features = ["rt-multi-thread"] }
```

Verify isolation in CI:

```bash
tree="$(cargo tree -p minkgw-controller -e normal,features --locked)"
! grep -qE 'cupeler-k8s-model.*(test-harness|paused-time)' <<< "$tree"
! grep -qE 'tokio feature "test-util"' <<< "$tree"
```

## Split Coverage Gate (MIP-0003 §6.1)

Gate ESR model-checking modules behind `#[cfg(all(test, not(coverage)))]` so
`cargo coverage` measures strictly unverified production code while
`cargo coverage-verified` measures the verified reconciler state machine:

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
  code (`#![forbid(unsafe_code)]`), and follow pre-1.0 SemVer (`0.1.0`).
- `LeaseElector` and `ControllerRunner` emit logs under
  `cupeler_kube_runtime::leader` and `cupeler_kube_runtime::runner`.
