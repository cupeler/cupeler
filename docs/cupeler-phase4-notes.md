# Cupeler Phase 4 Notes (Production `deploy/`, `Dockerfile` & E2E Suite)

## Status & Branch

- **Phase:** 4 — Production Kubernetes manifests, least-privilege RBAC, hardened `Deployment`, example `Cupel` resources, multi-arch `Dockerfile`, and manifest/E2E verification suite
- **Branch:** `antigravity/add-deploy-and-e2e`
- **Stacked base:** `antigravity/add-controller-runtime` (`fd9b780`, PR #6 with Gemini standby `/readyz == 200` and round-2 Astra epoch-guard/identity/takeover fixes)
- **Prior PR references:**
  - Phase 2b (`KubeClusterPort`): [`cupeler/cupeler#5`](https://github.com/cupeler/cupeler/pull/5) (`2939186`)
  - Phase 3 (`cupeler run` runtime): PR #6 (`antigravity/add-controller-runtime`, `fd9b780`)
  - Phase 4 (this branch): `antigravity/add-deploy-and-e2e` (rebased onto `fd9b780`, initial commit `722baa4`)

## Deliverables & Key Invariants

1. **`deploy/crd.yaml`**
   - Generated directly from `cargo run --offline --locked --bin cupeler -- crd` (901 lines).
   - Byte-for-byte parity enforced by `deploy_crd_matches_generated_cupel_crd_exactly`.

2. **`deploy/namespace.yaml`**
   - Creates `cupeler-system` with Pod Security Admission labels:
     - `pod-security.kubernetes.io/enforce: restricted`
     - `pod-security.kubernetes.io/audit: restricted`
     - `pod-security.kubernetes.io/warn: restricted`
     - `app.kubernetes.io/name: cupeler`
   - Deliberately omits `cupeler.org/managed-by: cupeler`, which is reserved for ephemeral `cupeler-assay-*` sandbox namespaces.

3. **`deploy/rbac.yaml` & `deploy/rbac-custom-crds-example.yaml`**
   - `ServiceAccount` `cupeler-controller` in `cupeler-system`.
   - `ClusterRole` + `ClusterRoleBinding` `cupeler-controller` — **zero `*` wildcards** in `apiGroups`, `resources`, or `verbs`:
     - `cupeler.org`: `cupels` (`get`, `list`, `watch`, `patch`), `cupels/status` (`get`, `update` — required for `replace_status` HTTP `PUT`), `cupels/finalizers` (`update`).
     - `""`: `namespaces` (`get`, `list`, `create`, `patch`, `delete`), `pods` (`get`, `list`, `create`), `services` (`get`, `list`, `create`), `secrets` (`get`, `create`), `configmaps`, `endpoints`, `persistentvolumeclaims`, `persistentvolumes`, `serviceaccounts` (`get`, `list`).
     - `""` impersonation rule (isolated so operators may further narrow via `resourceNames`): `serviceaccounts` (`impersonate` only — no `users` or `groups`). `KubeClusterPort::attach_sa_impersonation` sends only `Impersonate-User: system:serviceaccount:<ns>:<sa>` so Kubernetes apiserver derives SA groups and `system:authenticated` automatically.
     - `apps`: `deployments` (`get`, `list`, `patch`), `daemonsets`, `replicasets`, `statefulsets` (`get`, `list`).
     - `batch`: `cronjobs`, `jobs` (`get`, `list`).
     - `discovery.k8s.io`: `endpointslices` (`get`, `list`).
     - `networking.k8s.io`: `networkpolicies` (`get`, `list`, `create`), `ingressclasses`, `ingresses` (`get`, `list`).
     - `policy`: `poddisruptionbudgets` (`get`, `list`).
     - `autoscaling`: `horizontalpodautoscalers` (`get`, `list`).
     - `coordination.k8s.io`: `leases` (`get`, `list`).
     - `apiextensions.k8s.io`: `customresourcedefinitions` (`get`).
     - `rbac.authorization.k8s.io`: `clusterroles`, `roles`, `clusterrolebindings`, `rolebindings` (`get`, `list`).
     - `gateway.networking.k8s.io`: `gatewayclasses`, `gateways`, `httproutes`, `tcproutes`, `tlsroutes`, `udproutes`, `grpcroutes`, `referencegrants` (`get`, `list`).
     - `nonResourceURLs`: `["/api", "/api/*", "/apis", "/apis/*"]` (`get`).
     - Denied (verified with wildcard- and subresource-aware matcher): `pods/log` (`get`), `services/proxy` (`get`), `pods/exec` (`create`, `get`), `pods/attach` (`create`, `get`), `pods/portforward` (`create`, `get`), `nodes/proxy` (`get`), `users` (`impersonate`), `groups` (`impersonate`).
   - Separately documented opt-in `deploy/rbac-custom-crds-example.yaml` (not part of the default install) showing scoped read-only `get`/`list` grants for operator-specific custom CRDs without `*/*`.
   - Namespaced `Role` + `RoleBinding` `cupeler-leader-election` in `cupeler-system` (narrowed to exact `LeaseElector` verbs):
     - `coordination.k8s.io`: `leases` (`create`, no `resourceNames`).
     - `coordination.k8s.io`: `leases` (`resourceNames: ["cupeler-controller-leader"]`, `get`, `update` — no `patch`/`delete`).

4. **`deploy/deployment.yaml`**
   - Hardened `Deployment` `cupeler-controller` (`replicas: 2`) in `cupeler-system`:
     - Soft `podAntiAffinity` (`preferredDuringSchedulingIgnoredDuringExecution`, weight `100`) spreading `app.kubernetes.io/name: cupeler` across `kubernetes.io/hostname`.
     - Pod label `app.kubernetes.io/name: cupeler` (required by `scratch-apiserver-lockdown` `NetworkPolicy` alongside `kubernetes.io/metadata.name: cupeler-system` to allow TCP `6443`).
     - `serviceAccountName: cupeler-controller`, `automountServiceAccountToken: true`.
     - Pod `securityContext`: `runAsNonRoot: true`, `runAsUser: 65532`, `runAsGroup: 65532`, `fsGroup: 65532`, `seccompProfile.type: RuntimeDefault`.
     - Container `cupeler` (`ghcr.io/cupeler/cupeler:v0.1.0`): `args: ["run", "--leader-elect=true", "--metrics-bind-addr=0.0.0.0:8080"]`, downward-API `POD_NAMESPACE` and `POD_NAME`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, port `8080` (`http`), HTTP GET `/healthz` liveness and `/readyz` readiness probes, bounded `emptyDir` (`sizeLimit: 256Mi`) mounted at `/tmp` (required by `tempfile::tempdir()` for `kine` SQLite seeding).
   - Headless `Service` `cupeler-metrics` (`clusterIP: None`) exposing TCP `8080` selecting `app.kubernetes.io/name: cupeler` so Prometheus scrapes each replica IP independently.

5. **`deploy/examples/`**
   - `deploy/examples/minkgw-audit.yaml`
   - `deploy/examples/minkgw-remediate.yaml`
   - `deploy/examples/generic-operator-audit.yaml`
   - All validated via `cupeler validate` (strict schema, PascalCase enums, matching `targetRef.namespace`, relative `replayExternalStatus` paths, valid `statusStrip` rules).

6. **`Dockerfile` & `.dockerignore`**
   - Multi-stage build using `rust:1.100.1-bookworm` (`ENV CARGO_PROFILE_RELEASE_STRIP=symbols`, `cargo build --release --locked --bin cupeler`) and `gcr.io/distroless/cc-debian12:nonroot` (`USER 65532:65532`, `EXPOSE 8080`, `ENTRYPOINT ["/cupeler"]`, `CMD ["run"]`), linking bundled SQLite (`rusqlite`) and `ring` cleanly for `linux/amd64` and `linux/arm64`.
   - Root `.dockerignore` excludes `target/`, `.git/`, `deploy/`, `docs/`, `scripts/`, and `*.md` while keeping `README.md` (`!README.md`) for `#![doc = include_str!("../../../README.md")]` in `crates/cupeler/src/lib.rs`.

7. **Docs**
   - Updated `README.md` (preserving existing badge URLs) and Section 5 of `docs/architecture.md`.

## PR #7 Review Fixes Addressed

1. **Astra P1 (`4990990652`) + Gemini P2 (`4991028012`) — Explicit non-wildcard RBAC & wildcard-aware negative matcher:** Removed `*/*` wildcard from `deploy/rbac.yaml`, merged verbs cleanly per `(apiGroup, resource)`, added opt-in `deploy/rbac-custom-crds-example.yaml`, added `assert_no_rbac_wildcards` + `rbac_allows` wildcard/subresource matcher (plus `rbac_matcher_evaluates_wildcards_and_subresources` self-test) denying `pods/log`, `services/proxy`, `pods/exec`, `pods/attach`, `pods/portforward`, `nodes/proxy`, `users` `impersonate`, and `groups` `impersonate`.
2. **Astra P1 (`4990990654`) — Remove `groups` impersonation & `Impersonate-Group` headers:** Removed `groups` from `deploy/rbac.yaml` impersonate rule (isolated `serviceaccounts`-only rule with `resourceNames` guidance), removed explicit `Impersonate-Group` appends from `attach_sa_impersonation` in `crates/cupeler-controller/src/kube_port/remediate.rs`, updated `kube_port/tests.rs` assertions, and added `group_granted_sa_passes_discovery_and_remediates_without_impersonate_group_headers`.
3. **Astra optional cleanup (`deploy/rbac.yaml:105`) — Narrow leader-election `Role`:** Scoped `cupeler-leader-election` to `create` (unnamed) + `get`/`update` (`resourceNames: ["cupeler-controller-leader"]`), dropping `patch`/`delete`.
4. **Gemini P2 (`4991028011`) — Headless `cupeler-metrics` Service:** Set `clusterIP: None` on `Service/cupeler-metrics` and asserted it in `live_e2e.rs`.
5. **Gemini P3 (`4991028014`) — Soft `podAntiAffinity`:** Added `preferredDuringSchedulingIgnoredDuringExecution` (weight `100`, `kubernetes.io/hostname`) on `Deployment/cupeler-controller` and asserted it in `live_e2e.rs`.
6. **Gemini P3 (`4991028017`) — `.dockerignore` & stripped release binary:** Added `.dockerignore` (keeping `!README.md`) and `ENV CARGO_PROFILE_RELEASE_STRIP=symbols` in `Dockerfile`.
7. **Astra P1 (`4990990656`) + Astra P2 (`4990990660`) — Runtime-driven HTTP metrics & 2-replica HA failover E2E:** Replaced manual-metric test with `runtime_drives_watch_reconcile_http_metrics_and_leadership_loss` and `ha_two_replica_readiness_and_rolling_restart_failover` driving real `run_controller_with_ports` instances over a zero-extra-dep loopback HTTP/1.1 mock Kubernetes API server (`Lease` CAS + chunked `Cupel` watch).
8. **Docs:** Synced `README.md`, `docs/architecture.md`, and `docs/cupeler-phase4-notes.md`.

## E2E & Manifest Verification Suite (`crates/cupeler/tests/live_e2e.rs`)

Zero new dependencies or `Cargo.toml`/`Cargo.lock` changes were needed (reuses `cupeler::cli::run_cli`, `cupeler_controller` public APIs including `run_controller_with_ports`, `InMemoryCluster`, `InMemorySandboxBackend`, `futures`, `serde_yaml_ng`, `serde_json`, and `tokio::net::{TcpListener, TcpStream}`).

- **Manifest & RBAC matcher tests (4):**
  - `deploy_crd_matches_generated_cupel_crd_exactly`
  - `deploy_examples_pass_cupeler_validate`
  - `deploy_manifests_satisfy_security_rbac_and_network_policy_invariants`
  - `rbac_matcher_evaluates_wildcards_and_subresources`
- **Deterministic state-machine E2E tests (5):**
  - `e2e_audit_clean_converges`
  - `e2e_remediate_missing_child_bounces_and_reassays_to_converged`
  - `e2e_remediate_orphan_and_stale_status_fence_scrub_unfence_converges`
  - `e2e_write_war_circuit_breaks_and_clears_on_cupel_deletion`
  - `e2e_cupel_deletion_finalizes_orphan_sandbox_cleanup`
- **Runtime-driven live-loop & HA E2E tests (2):**
  - `runtime_drives_watch_reconcile_http_metrics_and_leadership_loss`
  - `ha_two_replica_readiness_and_rolling_restart_failover`

## Verification Results

All 6 `AGENTS.md` checks passed offline with `--offline --locked` and zero warnings:

- `cargo fmt --all -- --check`: passed
- `cargo clippy --offline --workspace --all-targets --all-features --locked -- -D warnings`: passed
- `cargo test --offline --workspace --all-targets --all-features --locked`: **280 passed, 0 failed**
  - `cupeler` (lib): 9 passed (`bin`: 0)
  - `cupeler` (`tests/live_e2e.rs`): 11 passed (4 manifest/RBAC + 5 state-machine E2E + 2 runtime/HA E2E)
  - `cupeler-controller`: 144 passed (131 unit + 13 ESR model tests)
  - `cupeler-core`: 72 passed
  - `cupeler-sandbox`: 36 passed
  - `cupeler-types`: 8 passed
- `cargo test --offline --workspace --doc --all-features --locked`: 0 passed, 0 failed
- `RUSTDOCFLAGS="-D warnings" cargo doc --offline --workspace --no-deps --all-features --locked`: passed
- `cargo coverage --offline --locked`: **92.58% line coverage** (28,653 lines, 2,126 missed; gate `>= 85%`), 92.43% region coverage, 88.99% function coverage
