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
| [`cupeler`](https://github.com/cupeler/cupeler/blob/main/crates/cupeler/README.md) | Generic `std`-only verification library: bounded state-space, MIP-0003 ESR, and trace-replay model checking, random walks for property tests, progress verdicts, and deterministic checkpoint thread-interleaving (`race`). |
| [`cupeler-k8s-model`](https://github.com/cupeler/cupeler/blob/main/crates/cupeler-k8s-model/README.md) | Reusable Kubernetes model types, JSON/`FieldsV1` paths, observable canonicalization, injectable clock, oracle sanitization, and dev-only `InMemoryApiServer` / `KubeHarness` and `proptest` cluster strategies. |
| [`cupeler-kube-runtime`](https://github.com/cupeler/cupeler/blob/main/crates/cupeler-kube-runtime/README.md) | Reusable production HA runtime, `LeaseElector` (ESR-verified), client-side epoch write-gating, `/healthz`+`/readyz`+`/metrics` server, structured logging, strict YAML validation, and ESR-safe combinators (`run_finalizer`, `StatusPatcher`, `WriteAheadIntent`, `ControllerRunner`). |
| [`cupeler-kine-harness`](https://github.com/cupeler/cupeler/blob/main/crates/cupeler-kine-harness/README.md) | Reusable Tier-3 local `kine` + `kube-apiserver` test harness: ephemeral ECDSA P-256 PKI, direct `kine` SQLite pre-seeder, environment `.status` replay stub, local process runner, and offline/opt-in live SSA parity suite. |
| `cupeler-types` | `cupeler.org/v1alpha1` [`Cupel`](https://cupeler.org) CRD schema, discovery/status-strip policies, and assay status types. |
| `cupeler-core` | Auto-discovery, prod quiescence and oscillation/write-war detection, input sanitization, volatile-field canonicalization, observable diffing, and ordered remediation planner. |
| `cupeler-sandbox` | Isolation manifests (default-deny `NetworkPolicy`, Service/Secret, shadow `Pod` overrides), `SandboxBackend` + live `KubeSandboxBackend`, and `cupeler`-scoped adapters over `cupeler-kine-harness`. |
| `cupeler-controller` | `Cupel` reconciliation state machine (`ClusterPort` + live `KubeClusterPort` + `SandboxBackend`) and bounded MIP-0003 model verifier (`esr_model.rs`). |
| `cupeler-cli` | CLI and controller binary (`cupeler run`, `cupeler crd`, `cupeler validate`, `cupeler version`; unpublished workspace package building `[[bin]] name = "cupeler"`). |

## Writing a `kube-rs` Operator

The four reusable library crates (`cupeler-kube-runtime`, `cupeler-k8s-model`,
`cupeler`, and `cupeler-kine-harness`) are published on crates.io and can be
used directly to build, operate, and verify `kube-rs` operators. Keep test and
verification crates strictly in `[dev-dependencies]`:

```toml
[dependencies]
cupeler-k8s-model = "0.2.0" # default features only
cupeler-kube-runtime = "0.2.0"
k8s-openapi = { version = "0.29", features = ["latest", "schemars"] }
kube = { version = "5", default-features = false, features = ["derive", "client", "runtime", "rustls-tls", "ring"] }
schemars = "1"
serde = { version = "1", features = ["derive"] }
serde_json = "1"

[dev-dependencies]
cupeler = "0.2.0"
cupeler-k8s-model = { version = "0.2.0", features = ["paused-time"] }
cupeler-kine-harness = "0.2.0"
```

```rust,ignore
use std::sync::Arc;

use cupeler_k8s_model::{Clock, SystemClock};
use cupeler_kube_runtime::{
    ControllerRunner, ControllerRunnerConfig, FinalizerEvent, LeaderConfig, ReconcileContext,
    ReconcileOutcome, RunnerError, StatusPatcher, run_finalizer, shutdown_signal,
};
use kube::api::Api;
use kube::{CustomResource, ResourceExt};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(CustomResource, Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq)]
#[kube(
    group = "example.org",
    version = "v1",
    kind = "Widget",
    namespaced,
    status = "WidgetStatus"
)]
pub struct WidgetSpec {
    #[serde(default)]
    pub ready: bool,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, JsonSchema, PartialEq)]
pub struct WidgetStatus {
    #[serde(default)]
    pub phase: String,
}

pub async fn reconcile_widget(
    obj: Arc<Widget>,
    client: kube::Client,
    clock: &dyn Clock,
) -> Result<ReconcileOutcome, std::io::Error> {
    let ns = obj.namespace().filter(|ns| !ns.is_empty()).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Widget {} is missing metadata.namespace", obj.name_any()),
        )
    })?;
    let api: Api<Widget> = Api::namespaced(client, &ns);
    let status_api = api.clone();
    run_finalizer(
        &api,
        "example.org/widget-finalizer",
        obj,
        |event| async move {
            match event {
                FinalizerEvent::Apply(w) => {
                    let desired = WidgetStatus {
                        phase: if w.spec.ready {
                            "Ready".into()
                        } else {
                            "Pending".into()
                        },
                    };
                    StatusPatcher::new(clock)
                        .replace_if_changed(&status_api, &w, &desired)
                        .await
                        .map_err(std::io::Error::other)?;
                    Ok::<_, std::io::Error>(ReconcileOutcome::AwaitChange)
                }
                FinalizerEvent::Cleanup(_) => Ok(ReconcileOutcome::AwaitChange),
            }
        },
    )
    .await
    .map_err(std::io::Error::other)
}

pub async fn run_operator(client: kube::Client) -> Result<(), RunnerError> {
    let config = ControllerRunnerConfig {
        leader: LeaderConfig::new("widget-controller-leader", "default"),
        metrics_prefix: "widget".into(),
        ..ControllerRunnerConfig::default()
    };
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    ControllerRunner::new(config)
        .run(
            client,
            clock,
            |obj: Arc<Widget>, ctx: ReconcileContext<Arc<dyn Clock>>| async move {
                reconcile_widget(obj, ctx.client, ctx.state.as_ref()).await
            },
            shutdown_signal(),
        )
        .await
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use cupeler_k8s_model::{
        GvrSelector, InMemoryApiServer, KubeHarness, ManualClock, ObjectKey, ResourceRegistry,
    };
    use serde_json::json;

    use super::*;

    #[test]
    fn reconciles_widget_offline() {
        let gvr = GvrSelector::new("example.org", "v1", "widgets");
        let mut registry = ResourceRegistry::with_default_builtins();
        registry.register_crd(gvr.clone(), "Widget", true, true, BTreeMap::new());

        let mut server = InMemoryApiServer::new(registry);
        let default_key = ObjectKey::namespaced(gvr.clone(), "default", "w1");
        let team_key = ObjectKey::namespaced(gvr, "team-a", "w1");
        server.seed_object(default_key.clone(), json!({ "spec": { "ready": false } }));
        server.seed_object(team_key.clone(), json!({ "spec": { "ready": true } }));

        let clock = ManualClock::new(1_700_000_000);
        let mut harness = KubeHarness::new("default");

        // First pass adds the finalizer; second pass applies status in each object's namespace.
        for ns in ["default", "team-a"] {
            for _ in 0..2 {
                harness
                    .run_atomic(&mut server, &clock, &(), async |client, clk, ()| {
                        let obj = Api::<Widget>::namespaced(client.clone(), ns)
                            .get("w1")
                            .await
                            .expect("get widget");
                        reconcile_widget(Arc::new(obj), client, clk)
                            .await
                            .expect("reconcile widget");
                    })
                    .expect("offline reconcile");
            }
        }

        assert_eq!(
            server.get_object(&default_key).expect("default widget")["status"]["phase"],
            json!("Pending")
        );
        assert_eq!(
            server.get_object(&team_key).expect("team-a widget")["status"]["phase"],
            json!("Ready")
        );
    }
}
```

For exhaustive bounded ESR exploration, wrap `reconcile_widget` in a
`cupeler::EsrModel` and pass it to `explore_model_with_context`. To cover
generated clusters and schedules too long to explore exhaustively, see
[Combining with Property Testing](https://github.com/cupeler/cupeler/blob/main/crates/cupeler/README.md#combining-with-property-testing). For
opt-in live `kine` + `kube-apiserver` parity tests, see
[`cupeler-kine-harness`](https://github.com/cupeler/cupeler/blob/main/crates/cupeler-kine-harness/README.md).
See [the adoption guide](https://github.com/cupeler/cupeler/blob/main/docs/minkgw-adoption-guide.md)
for the full dependency-isolation and split-coverage checklist.

## Deployment Quickstart

Install the CRD, namespace, least-privilege RBAC, and hardened controller
`Deployment` from [`deploy/`](https://github.com/cupeler/cupeler/tree/main/deploy):

```bash
kubectl apply -f deploy/crd.yaml
kubectl apply -f deploy/namespace.yaml
kubectl apply -f deploy/rbac.yaml
kubectl apply -f deploy/deployment.yaml
```

If an assayed operator watches custom CRDs or namespaced `Secret` inputs, also
apply customized copies of the opt-in read-only templates (not part of the
default install):

- [`deploy/rbac-custom-crds-example.yaml`](https://github.com/cupeler/cupeler/blob/main/deploy/rbac-custom-crds-example.yaml) — scoped `get`/`list` `ClusterRole` for additional CRDs
- [`deploy/rbac-secret-snapshots-example.yaml`](https://github.com/cupeler/cupeler/blob/main/deploy/rbac-secret-snapshots-example.yaml) — namespaced `get`/`list` `Role`/`RoleBinding` per approved `Secret` input namespace

Then apply a `Cupel` resource from [`deploy/examples/`](https://github.com/cupeler/cupeler/tree/main/deploy/examples):

```bash
cupeler validate deploy/examples/minkgw-audit.yaml
kubectl apply -f deploy/examples/minkgw-audit.yaml
```

### Runtime, Leader Election & Endpoints

`cupeler run` runs the `kube::runtime::Controller` loop with
`coordination.k8s.io/v1` `Lease` leader election (enabled by default, lease
`cupeler-controller-leader` in `POD_NAMESPACE` / `cupeler-system`), structured
JSON/text logging (`--log-format`, `--log-level` / `RUST_LOG`; note that
`LeaseElector` and `ControllerRunner` log under the `cupeler_kube_runtime::leader`
and `cupeler_kube_runtime::runner` targets), and an HTTP/1.1
server on `--metrics-bind-addr` (default `0.0.0.0:8080`):

- `/healthz` — liveness probe (`200 ok` while alive, `503` during shutdown)
- `/readyz` — readiness probe (`200 ready` on the leader after initial `Cupel` store sync `InitDone` and on healthy standbys monitoring the `Lease`)
- `/metrics` — Prometheus exposition format counters and gauges

### Least-Privilege RBAC & Pod Security

- `deploy/namespace.yaml` enforces Pod Security Admission `restricted` and
  deliberately omits `cupeler.org/managed-by: cupeler` (reserved for ephemeral
  `cupeler-assay-*` sandbox namespaces).
- `deploy/rbac.yaml` avoids `*/*` wildcards completely: it grants explicit
  read-only (`get`, `list`) snapshot rules across built-in Kubernetes and
  Gateway API resources (omitting cluster-wide `secrets` `list`), with opt-in
  read-only templates in
  [`deploy/rbac-custom-crds-example.yaml`](https://github.com/cupeler/cupeler/blob/main/deploy/rbac-custom-crds-example.yaml)
  (for additional custom CRDs) and
  [`deploy/rbac-secret-snapshots-example.yaml`](https://github.com/cupeler/cupeler/blob/main/deploy/rbac-secret-snapshots-example.yaml)
  (for namespaced `Secret` input snapshots). It also grants `cupels/status`
  `update` for status replacement, `impersonate` on `serviceaccounts` only
  (never `users` or `groups` — Kubernetes apiserver derives SA groups
  automatically when no `Impersonate-Group` headers are sent; because
  `resourceNames` on a `ClusterRole` matches that SA name in every namespace,
  multi-tenant clusters should move this rule into a namespaced
  `Role`/`RoleBinding` with `resourceNames` in each approved target namespace),
  and a namespaced `Role` scoped to `create` plus named `get`/`update` on
  `cupeler-controller-leader`. No `pods/exec`, `pods/log`, `pods/attach`,
  `pods/portforward`, `services/proxy`, or `nodes/proxy` permissions are
  requested.
- `deploy/deployment.yaml` runs `replicas: 2` with soft `podAntiAffinity`
  across `kubernetes.io/hostname`, a headless `cupeler-metrics` `Service`
  (`clusterIP: None`) so Prometheus scrapes each pod IP independently, non-root
  `65532:65532` with `readOnlyRootFilesystem: true`,
  `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`,
  `seccompProfile.type: RuntimeDefault`, pod label
  `app.kubernetes.io/name: cupeler` (required by the
  `scratch-apiserver-lockdown` `NetworkPolicy`), and a bounded `256Mi`
  `emptyDir` mounted at `/tmp` for `kine` SQLite seeding.

### Container Image

Build a multi-arch (`linux/amd64`, `linux/arm64`) stripped distroless image
using the root
[`Dockerfile`](https://github.com/cupeler/cupeler/blob/main/Dockerfile) and
`.dockerignore`:

```bash
docker buildx build --platform linux/amd64,linux/arm64 \
  -t ghcr.io/cupeler/cupeler:v0.2.0 --push .
```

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
cargo llvm-cov clean --workspace
cargo coverage-verified -- esr_model:: reconciler::tests::
```

The `cargo coverage` and `cargo coverage-verified` aliases are defined in
[`.cargo/config.toml`](https://github.com/cupeler/cupeler/blob/main/.cargo/config.toml);
see [`AGENTS.md`](https://github.com/cupeler/cupeler/blob/main/AGENTS.md) for
formal verification and coverage gate details.

## Releasing

Releases are cut via a mobile-friendly Release PR workflow (merge to `main` to
build, publish crates via OIDC, tag, and create the GitHub Release). See
[`docs/releasing.md`](https://github.com/cupeler/cupeler/blob/main/docs/releasing.md).

## License

Licensed under the Apache License, Version 2.0. See
[LICENSE](https://github.com/cupeler/cupeler/blob/main/LICENSE) for details.