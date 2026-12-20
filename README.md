# cupeler

[![CI](https://github.com/cupeler/cupeler/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/cupeler/cupeler/actions/workflows/ci.yml?query=branch%3Amain)
[![Tests](https://github.com/cupeler/cupeler/raw/badges/main/tests.svg)](https://github.com/cupeler/cupeler/actions/workflows/ci.yml?query=branch%3Amain)
[![Coverage](https://github.com/cupeler/cupeler/raw/badges/main/coverage.svg)](https://github.com/cupeler/cupeler/actions/workflows/ci.yml?query=branch%3Amain)

A language-agnostic, zero-recompile runtime clean-start oracle and guarded
auto-remediator for Kubernetes controllers and operators, written in Rust.

Inspired by Anvil's *Eventually Stable Reconciliation (ESR)* property and
**MIP-0003** ([`minkgw/minkgw#50`](https://github.com/minkgw/minkgw/pull/50)),
`cupeler` tests whether a live Kubernetes operator's settled cluster state
matches what a freshly started copy of the same operator computes from clean,
sanitized inputs—catching history dependence, missed watch/bus events, split
finalizer delete bugs, leftover `.status` fields, orphaned child objects, and
multi-controller SSA write wars without recompiling or modifying the target
operator.

See [the architecture specification](https://github.com/cupeler/cupeler/blob/main/docs/architecture.md)
for the full six-stage pipeline, `kine` pre-seeding design, network lockdown,
and self-verification details.

## Workspace Crates

| Crate | Purpose |
| --- | --- |
| `cupeler-types` | `cupeler.org/v1alpha1` [`Cupel`](https://cupeler.org) CRD schema, discovery/status-strip policies, and assay status types. |
| `cupeler-core` | Auto-discovery, prod quiescence and oscillation/write-war detection, input sanitization, volatile-field canonicalization, observable diffing, and ordered remediation planner. |
| `cupeler-sandbox` | Direct `k3s-io/kine` SQLite pre-seeder preserving parent `uid` and `generation`, pure-Rust ephemeral ECDSA P-256 PKI, default-deny `NetworkPolicy` and Service/Secret manifests, shadow `Pod` builder with `--leader-elect` overrides, external `.status` replay stub, and `SandboxBackend` + live `KubeSandboxBackend`. |
| `cupeler-controller` | `Cupel` reconciliation state machine (`ClusterPort` + live `KubeClusterPort` + `SandboxBackend`), Tarjan-SCC ESR transition-graph checker, and bounded MIP-0003 model verifier with mutation checks. |
| `cupeler` | CLI and controller binary (`cupeler crd`, `cupeler validate`, `cupeler version`). |

## Example `Cupel` Resource

```yaml
apiVersion: cupeler.org/v1alpha1
kind: Cupel
metadata:
  name: minkgw-controller
  namespace: minkgw-system
spec:
  targetRef:
    name: minkgw-controller
  mode: Audit
  prodQuietPeriodSeconds: 30
  oracleQuietPeriodSeconds: 15
  maxSettleTimeoutSeconds: 180
  statusStrip:
    - kind: SharedSliceByField
      gvr:
        group: gateway.networking.k8s.io
        version: v1
        resource: tcproutes
      slicePath: ["status", "parents"]
      field: controllerName
      value: minkgw.io/gateway-controller
```

## Development

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets --all-features
cargo test --workspace --doc --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features
cargo coverage
```

`cargo coverage` is an alias in `.cargo/config.toml` that fails if workspace
line coverage drops below 85%. Exhaustive ESR schedule exploration in
`crates/cupeler-controller/src/esr_model.rs` is gated with
`#[cfg(all(test, not(coverage)))]` so coverage measures direct unit tests
without instrumenting state-space searches.

## License

Licensed under the Apache License, Version 2.0. See
[LICENSE](https://github.com/cupeler/cupeler/blob/main/LICENSE) for details.