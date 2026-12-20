# Cupeler Phase 4 Notes (Production `deploy/`, `Dockerfile` & E2E Suite)

## Status & Branch

- **Phase:** 4 — Production Kubernetes manifests, least-privilege RBAC, hardened `Deployment`, example `Cupel` resources, multi-arch `Dockerfile`, and manifest/E2E verification suite
- **Branch:** `antigravity/add-deploy-and-e2e`
- **Stacked base:** `antigravity/add-controller-runtime` (`12f6153`, Phase 3)
- **Prior PR references:**
  - Phase 2b (`KubeClusterPort`): [`cupeler/cupeler#5`](https://github.com/cupeler/cupeler/pull/5)
  - Phase 3 (`cupeler run` runtime): PR #6 (`antigravity/add-controller-runtime`)
  - Phase 4 (this branch): `antigravity/add-deploy-and-e2e`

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

3. **`deploy/rbac.yaml`**
   - `ServiceAccount` `cupeler-controller` in `cupeler-system`.
   - `ClusterRole` + `ClusterRoleBinding` `cupeler-controller`:
     - `cupeler.org`: `cupels` (`get`, `list`, `watch`, `patch`), `cupels/status` (`get`, `update` — required for `replace_status` HTTP `PUT`), `cupels/finalizers` (`update`).
     - `""`: `namespaces` (`get`, `list`, `create`, `patch`, `delete`), `pods` (`get`, `list`, `create`), `services` (`create`), `secrets` (`get`, `create`), `serviceaccounts` & `groups` (`impersonate` — no `users` impersonation).
     - `apps`: `deployments` (`get`, `patch`), `replicasets` (`list`).
     - `networking.k8s.io`: `networkpolicies` (`create`).
     - `coordination.k8s.io`: `leases` (`list`).
     - `apiextensions.k8s.io`: `customresourcedefinitions` (`get`).
     - `rbac.authorization.k8s.io`: `clusterroles`, `roles` (`get`); `clusterrolebindings`, `rolebindings` (`list`).
     - `*/*`: read-only `get`, `list` (all target object mutations execute under target-SA impersonation).
     - `nonResourceURLs`: `["/api", "/api/*", "/apis", "/apis/*"]` (`get`).
     - No `pods/exec`, `pods/log`, `pods/portforward`, or `services/proxy`.
   - Namespaced `Role` + `RoleBinding` `cupeler-leader-election` in `cupeler-system`:
     - `coordination.k8s.io`: `leases` (`get`, `create`, `update`, `patch`, `delete`) for `cupeler-controller-leader`.

4. **`deploy/deployment.yaml`**
   - Hardened `Deployment` `cupeler-controller` (`replicas: 2`) in `cupeler-system`:
     - Pod label `app.kubernetes.io/name: cupeler` (required by `scratch-apiserver-lockdown` `NetworkPolicy` alongside `kubernetes.io/metadata.name: cupeler-system` to allow TCP `6443`).
     - `serviceAccountName: cupeler-controller`, `automountServiceAccountToken: true`.
     - Pod `securityContext`: `runAsNonRoot: true`, `runAsUser: 65532`, `runAsGroup: 65532`, `fsGroup: 65532`, `seccompProfile.type: RuntimeDefault`.
     - Container `cupeler` (`ghcr.io/cupeler/cupeler:v0.1.0`): `args: ["run", "--leader-elect=true", "--metrics-bind-addr=0.0.0.0:8080"]`, downward-API `POD_NAMESPACE` and `POD_NAME`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, port `8080` (`http`), HTTP GET `/healthz` liveness and `/readyz` readiness probes, bounded `emptyDir` (`sizeLimit: 256Mi`) mounted at `/tmp` (required by `tempfile::tempdir()` for `kine` SQLite seeding).
   - `Service` `cupeler-metrics` exposing TCP `8080` selecting `app.kubernetes.io/name: cupeler`.

5. **`deploy/examples/`**
   - `deploy/examples/minkgw-audit.yaml`
   - `deploy/examples/minkgw-remediate.yaml`
   - `deploy/examples/generic-operator-audit.yaml`
   - All validated via `cupeler validate` (strict schema, PascalCase enums, matching `targetRef.namespace`, relative `replayExternalStatus` paths, valid `statusStrip` rules).

6. **`Dockerfile`**
   - Multi-stage build using `rust:1.100.1-bookworm` (`cargo build --release --locked --bin cupeler`) and `gcr.io/distroless/cc-debian12:nonroot` (`USER 65532:65532`, `EXPOSE 8080`, `ENTRYPOINT ["/cupeler"]`, `CMD ["run"]`), linking bundled SQLite (`rusqlite`) and `ring` cleanly for `linux/amd64` and `linux/arm64`.

7. **Docs**
   - Updated `README.md` (preserving existing badge URLs) and added Section 5 to `docs/architecture.md`.

## E2E & Manifest Verification Suite (`crates/cupeler/tests/live_e2e.rs`)

Zero new dependencies or `Cargo.toml`/`Cargo.lock` changes were needed (reuses `cupeler::cli::run_cli`, `cupeler_controller` public APIs, `InMemoryCluster`, `InMemorySandboxBackend`, `serde_yaml_ng`, `serde_json`, and `tokio::net::TcpStream`).

- **Manifest tests (3):**
  - `deploy_crd_matches_generated_cupel_crd_exactly`
  - `deploy_examples_pass_cupeler_validate`
  - `deploy_manifests_satisfy_security_rbac_and_network_policy_invariants`
- **Live-loop E2E tests (6):**
  - `e2e_audit_clean_converges`
  - `e2e_remediate_missing_child_bounces_and_reassays_to_converged`
  - `e2e_remediate_orphan_and_stale_status_fence_scrub_unfence_converges`
  - `e2e_write_war_circuit_breaks_and_clears_on_cupel_deletion`
  - `e2e_cupel_deletion_finalizes_orphan_sandbox_cleanup`
  - `e2e_http_probes_and_metrics_reflect_reconcile_lifecycle`

## Verification Results

All 6 `AGENTS.md` checks passed offline with `--offline --locked` and zero warnings:

- `cargo fmt --all -- --check`: passed
- `cargo clippy --offline --locked --workspace --all-targets --all-features -- -D warnings`: passed
- `cargo test --offline --locked --workspace --all-targets --all-features`: **263 passed, 0 failed**
  - `cupeler` (lib): 9 passed (`bin`: 0)
  - `cupeler` (`tests/live_e2e.rs`): 9 passed (3 manifest + 6 E2E)
  - `cupeler-controller`: 129 passed (116 unit + 13 ESR model tests)
  - `cupeler-core`: 72 passed
  - `cupeler-sandbox`: 36 passed
  - `cupeler-types`: 8 passed
- `cargo test --offline --locked --workspace --doc --all-features`: 0 passed, 0 failed
- `RUSTDOCFLAGS="-D warnings" cargo doc --offline --locked --workspace --no-deps --all-features`: passed
- `cargo coverage --offline --locked`: **93.22% line coverage** (26,956 lines, 1,828 missed; gate `>= 85%`), 92.88% region coverage, 89.02% function coverage
