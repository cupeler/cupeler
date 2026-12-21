# Cupeler Phase 4 Notes (Production `deploy/`, `Dockerfile` & E2E Suite)

## Status & Branch

- **Phase:** 4 — Production Kubernetes manifests, least-privilege RBAC, hardened `Deployment`, example `Cupel` resources, multi-arch `Dockerfile`, and manifest/E2E verification suite
- **Branch:** `antigravity/add-deploy-and-e2e`
- **Stacked base:** `antigravity/add-controller-runtime` (`364abea`, PR #6 with round-1/2/3/4 Gemini and Astra fixes)
- **Prior PR references:**
  - Phase 2b (`KubeClusterPort`): [`cupeler/cupeler#5`](https://github.com/cupeler/cupeler/pull/5) (`46fe349`)
  - Phase 3 (`cupeler run` runtime): PR #6 (`antigravity/add-controller-runtime`, `364abea`)
  - Phase 4 (this branch): `antigravity/add-deploy-and-e2e` (rebased onto `364abea`; commits `27a3024`, `8cad6d7`, `1c389b3`, `463141a`, plus round-4 fixes)

## Deliverables & Key Invariants

1. **`deploy/crd.yaml`**
   - Generated directly from `cargo run --offline --locked --bin cupeler -- crd` (902 lines, reflecting `maximum: 3600` on `prodQuietPeriodSeconds` from PR #5 `46fe349`).
   - Byte-for-byte parity enforced by `deploy_crd_matches_generated_cupel_crd_exactly`.

2. **`deploy/namespace.yaml`**
   - Creates `cupeler-system` with Pod Security Admission labels:
     - `pod-security.kubernetes.io/enforce: restricted`
     - `pod-security.kubernetes.io/audit: restricted`
     - `pod-security.kubernetes.io/warn: restricted`
     - `app.kubernetes.io/name: cupeler`
   - Deliberately omits `cupeler.org/managed-by: cupeler`, which is reserved for ephemeral `cupeler-assay-*` sandbox namespaces.

3. **`deploy/rbac.yaml`, `deploy/rbac-custom-crds-example.yaml` & `deploy/rbac-secret-snapshots-example.yaml`**
   - `ServiceAccount` `cupeler-controller` in `cupeler-system`.
   - `ClusterRole` + `ClusterRoleBinding` `cupeler-controller` — **zero `*` wildcards** in `apiGroups`, `resources`, or `verbs`:
     - `cupeler.org`: `cupels` (`get`, `list`, `watch`, `patch`), `cupels/status` (`get`, `update` — required for `replace_status` HTTP `PUT`), `cupels/finalizers` (`update`).
     - `""`: `namespaces` (`get`, `list`, `create`, `patch`, `delete`), `pods` (`get`, `list`, `create`), `services` (`get`, `list`, `create`), `secrets` (`get`, `create` — intentionally omits cluster-wide `list`; see `deploy/rbac-secret-snapshots-example.yaml`), `configmaps`, `endpoints`, `persistentvolumeclaims`, `persistentvolumes`, `serviceaccounts` (`get`, `list`).
     - `""` impersonation rule: `serviceaccounts` (`impersonate` only — no `users` or `groups`). `KubeClusterPort::attach_sa_impersonation` sends only `Impersonate-User: system:serviceaccount:<ns>:<sa>` so Kubernetes apiserver derives SA groups and `system:authenticated` automatically. Because adding `resourceNames` directly on a `ClusterRole` matches that SA name in every namespace, multi-tenant clusters should move this rule into a namespaced `Role`/`RoleBinding` (with `resourceNames`) in each approved target namespace.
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
   - Separately documented opt-in `deploy/rbac-secret-snapshots-example.yaml` (not part of the default install) defining a namespaced `Role`/`RoleBinding` (`cupeler-controller-secret-snapshots` in `apps-system`) granting read-only `get`/`list` on `""/secrets` only inside approved input namespaces.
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
7. **Astra P1 (`4990990656`) + Astra P2 (`4990990660`) — Runtime-driven HTTP metrics & 2-replica HA failover E2E:** Replaced manual-metric test with `runtime_drives_watch_reconcile_http_metrics_and_leadership_loss` and `ha_two_replica_readiness_and_rolling_restart_failover` driving real `run_controller_with_ports` (updated to `run_controller_with_ports_and_bound_addr` in round 2) instances over a zero-extra-dep loopback HTTP/1.1 mock Kubernetes API server (`Lease` CAS + chunked `Cupel` watch).
8. **Docs:** Synced `README.md`, `docs/architecture.md`, and `docs/cupeler-phase4-notes.md`.

### Round-2 P3 Polish & Rebase Alignment

1. **Gemini P3 (`4992173280`, `deploy/rbac.yaml:42`) — `ClusterRole` `resourceNames` scoping caveat:** Updated the inline comment in `deploy/rbac.yaml` and notes in `README.md`, `docs/architecture.md`, and this document to clarify that `resourceNames` on a `ClusterRole` matches that SA name in every namespace; multi-tenant clusters should move the `serviceaccounts` `impersonate` rule into a namespaced `Role`/`RoleBinding` (with `resourceNames`) in each approved target namespace.
2. **Gemini P3 (`4992173284`, `crates/cupeler/tests/live_e2e.rs:1085`) — TOCTOU-free ephemeral port binding:** Removed `pick_ephemeral_addr()` and switched both `runtime_drives_watch_reconcile_http_metrics_and_leadership_loss` and `ha_two_replica_readiness_and_rolling_restart_failover` to bind `127.0.0.1:0` directly via `cupeler_controller::runtime::run_controller_with_ports_and_bound_addr`, awaiting the `oneshot::Receiver<SocketAddr>` for each bound probe/metrics address. (Verified no stale `log_format`/`log_level` fields remained in `RuntimeConfig` literals in `live_e2e.rs`.)
3. **Rebase test alignment (`crates/cupeler-controller/src/kube_port/tests.rs`):** Updated `impersonated_delete_and_strip_status_enforce_headers_idempotency_and_fallbacks` (introduced in `13130c7`) to assert `del_req.impersonate_groups.is_empty()` so it matches the `Impersonate-Group` header removal from `4aa6524`.

### Round-3 Astra P2 Fixes

1. **Astra P2 (`4993146617`, `deploy/rbac.yaml:39`) — Scoped opt-in namespaced `Secret` snapshot RBAC & footprint test:** Added `deploy/rbac-secret-snapshots-example.yaml` (not part of the default install) defining a namespaced `Role`/`RoleBinding` (`cupeler-controller-secret-snapshots` in `apps-system`) granting read-only `get`/`list` on `""/secrets` only inside approved input namespaces, referenced it from `deploy/rbac.yaml`, documented both opt-in manifests (`deploy/rbac-custom-crds-example.yaml` and `deploy/rbac-secret-snapshots-example.yaml`) in `README.md`, `docs/architecture.md`, and this note, and added `namespaced_secret_and_custom_crd_opt_in_rbac_matches_footprint` in `crates/cupeler/tests/live_e2e.rs` verifying default, opt-in, and combined RBAC scopes.
2. **Astra P2 (`4993146618`, `crates/cupeler/tests/live_e2e.rs:1424`) — Synchronized mock watch subscriber & zero-error assertions:** Updated `runtime_drives_watch_reconcile_http_metrics_and_leadership_loss` to wait until `watch_tx.receiver_count() > 0` before emitting `ADDED`, assert `delivered >= 1`, and assert `cupeler_reconcile_errors_total == Some(0)` after `cupeler_reconciles_total >= 1`. Also asserted `cupeler_reconcile_errors_total == Some(0)` on both replicas and the surviving replica after failover in `ha_two_replica_readiness_and_rolling_restart_failover`.

### Round-4 Astra P1 Fix & Builder-Input Verification

1. **Astra P1 (`4995517554`, `Dockerfile:16`) — Copy `README.md` into builder stage:** Updated `COPY Cargo.toml Cargo.lock ./` to `COPY Cargo.toml Cargo.lock README.md ./` so `#![doc = include_str!("../../../README.md")]` in `crates/cupeler/src/lib.rs` resolves inside the Docker builder stage.
2. **Regenerated `deploy/crd.yaml`:** Re-ran `cargo run --offline --locked --bin cupeler -- crd > deploy/crd.yaml` (902 lines) so `prodQuietPeriodSeconds` includes `maximum: 3600.0` (and updated description `` `1..=3600` ``) from PR #5 `46fe349`, keeping `deploy_crd_matches_generated_cupel_crd_exactly` passing byte-for-byte.
3. **Builder-input test (`crates/cupeler/tests/live_e2e.rs`):** Added `dockerfile_builder_copies_all_required_compile_inputs`, which parses `.dockerignore` and `Dockerfile`'s builder-stage `COPY` instructions, asserts `Cargo.toml`, `Cargo.lock`, `README.md`, and `crates` are copied and not excluded, stages strictly the filtered builder inputs into a `tempfile::tempdir()`, walks every `.rs` file under `crates/` to verify all `include_str!` / `include_bytes!` targets exist in the staged context (including `README.md`), and runs `cargo metadata --offline --locked --no-deps --manifest-path <stage>/Cargo.toml`.
4. **CI builder-stage verification (`.github/workflows/ci.yml`):** Added `"Verify Dockerfile builder stage inputs"` in the `rust` job (gated on `matrix.arch == 'x86_64' && hashFiles('Dockerfile') != ''`) right after `"Build docs"`. It stages strictly the `.dockerignore`-filtered `Dockerfile` builder `COPY` inputs into a temporary directory via `python3` (cleaned up on `EXIT` via `trap`) and runs `cargo check --offline --locked --bin cupeler --manifest-path "$ctx/Cargo.toml"` with no Docker Hub pull dependency.

## E2E & Manifest Verification Suite (`crates/cupeler/tests/live_e2e.rs`)

Zero new dependencies or `Cargo.toml`/`Cargo.lock` changes were needed (reuses `cupeler::cli::run_cli`, `cupeler_controller` public APIs including `run_controller_with_ports_and_bound_addr`, `InMemoryCluster`, `InMemorySandboxBackend`, `futures`, `serde_yaml_ng`, `serde_json`, `tempfile`, and `tokio::net::{TcpListener, TcpStream}`).

- **Manifest, RBAC matcher & Dockerfile builder tests (6):**
  - `deploy_crd_matches_generated_cupel_crd_exactly`
  - `deploy_examples_pass_cupeler_validate`
  - `deploy_manifests_satisfy_security_rbac_and_network_policy_invariants`
  - `rbac_matcher_evaluates_wildcards_and_subresources`
  - `namespaced_secret_and_custom_crd_opt_in_rbac_matches_footprint`
  - `dockerfile_builder_copies_all_required_compile_inputs`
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

All 6 `AGENTS.md` checks passed offline with `--offline --locked` and zero warnings (plus the CI builder-stage script tested locally in an isolated temp dir):

- `cargo fmt --all -- --check`: passed
- `cargo clippy --offline --workspace --all-targets --all-features --locked -- -D warnings`: passed
- `cargo test --offline --workspace --all-targets --all-features --locked`: **305 passed, 0 failed**
  - `cupeler` (lib): 9 passed (`bin`: 0)
  - `cupeler` (`tests/live_e2e.rs`): 13 passed (6 manifest/RBAC/Dockerfile + 5 state-machine E2E + 2 runtime/HA E2E)
  - `cupeler-controller`: 167 passed (154 unit + 13 ESR model tests)
  - `cupeler-core`: 72 passed
  - `cupeler-sandbox`: 36 passed
  - `cupeler-types`: 8 passed
- `cargo test --offline --workspace --doc --all-features --locked`: 0 passed, 0 failed
- `RUSTDOCFLAGS="-D warnings" cargo doc --offline --workspace --no-deps --all-features --locked`: passed
- `cargo coverage --offline --locked`: **92.65% line coverage** (30,354 lines, 2,230 missed; gate `>= 85%`), 92.53% region coverage (33,039 regions, 2,467 missed), 89.34% function coverage (2,064 functions, 220 missed)
- CI builder-stage verification (`python3` staging + `cargo check --offline --locked --bin cupeler --manifest-path "$ctx/Cargo.toml"`): passed (1m 06s in clean temp dir)
