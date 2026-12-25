# CIP-0001: Reusable Crates for Idiomatic Verified Rust Kubernetes Controllers

- **CIP:** 0001
- **Title:** Reusable Crates for Idiomatic Verified Rust Kubernetes Controllers
- **Status:** Draft
- **Created:** 2026-12-25
- **Affected Components:** Workspace `Cargo.toml`, `cupeler-types`, `cupeler-core`, `cupeler-sandbox`, `cupeler-controller`, proposed new crates (`cupeler-esr`, `cupeler-k8s-model`, `cupeler-kube-runtime`, optional `cupeler-kine-harness`)
- **Schema / Deployment Impact:** None (`cupeler.org/v1alpha1` `Cupel` CRD, `deploy/` manifests, and CLI remain unchanged)

---

## 1. Context & Problem Statement

`cupeler` currently serves two distinct roles inside one repository:

1. **A language-agnostic, black-box runtime oracle** (`cupeler-core`, `cupeler-sandbox`, `cupeler run`) that verifies any compiled Kubernetes operator without modifying or recompiling it.
2. **Self-verification of `cupeler`'s own Rust controller** (`cupeler-controller`) using **MIP-0003** bounded *Eventually Stable Reconciliation* (ESR) model checking.

The second capability already works well enough to catch real history-dependence, restart-recovery, and fencing bugs before merge—yet none of it is packaged for reuse. Any Rust team building a verified `kube-rs` controller must either depend on `cupeler-controller` (dragging in `Cupel` domain types, `rusqlite`, `ring`, and `kube-apiserver` sandbox machinery) or re-implement the verification stack from scratch.

### Concrete Cross-Repo Duplication

Two real verified Rust controllers—`cupeler/cupeler` and [`minkgw/minkgw`](https://github.com/minkgw/minkgw)—already maintain parallel copies of the same foundational plumbing:

| Concern | `cupeler/cupeler` (`main`) | [`minkgw/minkgw`](https://github.com/minkgw/minkgw) | Current Gap / Friction |
| --- | --- | --- | --- |
| **Tarjan-SCC ESR graph checker** | [`esr_checker.rs`](../crates/cupeler-controller/src/esr_checker.rs) (568 lines, `std`-only) | [`minkgw-model-check`](https://github.com/minkgw/minkgw/tree/main/crates/minkgw-model-check) + [`checker.rs`](https://github.com/minkgw/minkgw/blob/main/crates/minkgw-controller/src/esr_model/checker.rs) | `cupeler`'s checker lacks MIP-0003 §2.2 **Quietness / `WriteLoop`**, `EdgeRef` disambiguation, and `sleep_blocked` partial-order reduction (POR) markers; bundled inside `cupeler-controller`. |
| **Deterministic 128-bit hashing** | [`DeterministicHasher`](../crates/cupeler-core/src/hash.rs) (172 lines, dual FNV-1a) | `TwinHasher` in [`api_server.rs`](https://github.com/minkgw/minkgw/blob/main/crates/minkgw-controller/src/esr_model/api_server.rs) | Re-implemented separately to avoid `RandomState` nondeterminism in state-space digests. |
| **Canonicalization & clean-start input stripping** | [`canonical.rs`](../crates/cupeler-core/src/canonical.rs) (858 lines) + [`sanitize.rs`](../crates/cupeler-core/src/sanitize.rs) (2,172 lines) | `canonical_observable`, `eq_without_rv_and_managed`, `clean_for_oracle` in `api_server.rs` | `cupeler-core` mixes generic K8s canonicalization with `cupeler-types` (`Cupel` CRD types); `eq_without_rv_and_managed` (preserving `lastTransitionTime`) is missing as a shared primitive. |
| **In-memory K8s API server & port layer** | [`ClusterPort`](../crates/cupeler-controller/src/port.rs) (19 sync methods) + [`InMemoryCluster`](../crates/cupeler-controller/src/port.rs) + [`KubeClusterPort`](../crates/cupeler-controller/src/kube_port/mod.rs) + `EpochGuardedClusterPort` + `ModelClusterPort` | JSON-backed `Cluster` behind `kube::Client::new(tower::service_fn(...), ...)` (`Atomic` & `Step` modes) | Writing a 19-method sync port trait forces `run_sync_on_handle` / `block_in_place` / `spawn_blocking` bridges on top of async `kube::Client`, duplicating epoch guards and fault injection. |
| **ESR explorer & scheduler harness** | [`esr_model.rs`](../crates/cupeler-controller/src/esr_model.rs) (2,575 lines on `main`, expanding further in [`#9`](https://github.com/cupeler/cupeler/pull/9)) | [`explorer.rs`](https://github.com/minkgw/minkgw/blob/main/crates/minkgw-controller/src/esr_model/explorer.rs) + [`scheduler.rs`](https://github.com/minkgw/minkgw/blob/main/crates/minkgw-controller/src/esr_model/scheduler.rs) | Every controller hand-rolls `Sim::digest()`, `ControllerState`, `explore_with_states`, `prepare_clean_start`, and `run_clean_start`. |
| **Production HA runtime plumbing** | [`leader.rs`](../crates/cupeler-controller/src/leader.rs) (1,461 lines), [`runtime.rs`](../crates/cupeler-controller/src/runtime.rs) (3,391 lines), [`http_server.rs`](../crates/cupeler-controller/src/http_server.rs) (539 lines), [`logging.rs`](../crates/cupeler-controller/src/logging.rs) (773 lines), [`cli.rs`](../crates/cupeler/src/cli.rs) (`TrackingDeserializer`) | `leader_election.rs` + custom runtime wiring | Nearly all of `LeaseElector`, `LeadershipEpoch` / `ActiveEpochSlot`, `epoch_guarded_kube_client`, `/healthz`+`/readyz`+`/metrics`, structured logging, and strict YAML validation are generic except default names/labels, yet locked inside `cupeler-controller` and `cupeler`. |
| **Coverage & CI splitting** | `#[cfg(all(test, not(coverage)))]` and split coverage gates ([`#9`](https://github.com/cupeler/cupeler/pull/9)) | `#[cfg(not(coverage))]` + split ESR workflows (MIP-0003 §6.1) | Conventions are documented in prose rather than encoded cleanly in crate boundaries. |

### Goals & Non-Goals

#### Goals
- **Extract a zero-dependency ESR verification core (`cupeler-esr`)** covering all four MIP-0003 §2.2 properties (Termination, Quietness, Stability, Convergence) plus declarative invariants, with reusable explorer and scheduler harnesses.
- **Make `async` `kube::Api<T>` controllers idiomatic to verify** via an in-memory Kubernetes API server (`cupeler-k8s-model`) mounted behind `tower::Service`—eliminating bespoke sync domain port traits for new controllers while continuing to support existing sync/sans-IO reconcilers.
- **Share hardened production HA & ESR-safe runtime helpers (`cupeler-kube-runtime`)** so write fencing, CAS finalizers, no-op-suppressed status updates, and clean-shutdown `Lease` election are reusable building blocks that prevent whole classes of ESR bugs by construction.
- **Preserve a strict, lightweight workspace DAG** so `cupeler-core` stays free of async runtimes, TLS stacks, and HTTP clients, and no existing `Cupel` CRD, CLI, or `deploy/` manifest breaks.
- **Adopt incrementally** across `cupeler/cupeler` first, then dogfood in `minkgw/minkgw` before publishing stable `0.1.0` releases.

#### Non-Goals
- Replacing `cupeler`'s black-box, zero-recompile runtime clean-start oracle (`cupeler run`).
- Replacing bounded model checking with deductive unbounded proofs (Verus/Anvil)—MIP-0003 §2.1 explains why bounded exploration of shipping Rust code is the chosen trade-off.
- Rewriting or verifying `kube-rs`, `tokio`, or `kube-apiserver` internals.
- Imposing a mandatory framework on controller business logic or store structures.
- Splitting these crates into a separate Git repository before dogfooding stabilizes their public APIs.

---

## 2. Design Options Considered

### 2.1 Reconciler-to-Cluster Boundary

| Option | Pros | Cons | Assessment |
| --- | --- | --- | --- |
| **A. Sync domain port traits (`ClusterPort`-style)** | Fast execution; trivial `Clone` of in-memory state; zero async polling machinery. | Every controller defines a bespoke N-method trait (19 methods in `cupeler`), an in-memory clone, epoch/fault wrappers, and `run_sync_on_handle` / `block_in_place` / `spawn_blocking` bridges back to async `kube::Client`. | **Supported, not default.** `cupeler-esr` remains runtime-agnostic so existing sync reconcilers like [`reconcile_cupel`](../crates/cupeler-controller/src/reconciler/mod.rs) continue working without forced rewrites. |
| **B. Pure sans-IO effect enum (`reconcile(snap) -> Vec<Effect>`)** | Completely deterministic and trivial to unit-test for single-step reconcilers. | Awkward for multi-step read-after-write flows, conflict retries, server-side apply merges, and pagination—drifts away from standard `kube-rs` idioms. | **Rejected** as primary API. |
| **C. Native `async` `kube::Client` over a `tower::Service` in-memory API server** | Controllers use standard `kube::Api<T>`. The exact same `tower` slot hosts `epoch_guarded_kube_client` in production and `InMemoryApiServer` in ESR tests, supporting both `TransportMode::Atomic` and `TransportMode::Step` per-API-call interleaving (proven in `minkgw`). | Requires careful deterministic async polling, `fieldsV1`/RV/GC fidelity modeling, and clear abstraction-gap documentation. | **Chosen primary path.** Best ergonomics and smallest gap between test and production code. |

### 2.2 Crate Packaging & Dependency Graph

| Option | Pros | Cons | Assessment |
| --- | --- | --- | --- |
| **1. Monolithic `cupeler-sdk` crate** | Single dependency line in `Cargo.toml`. | Pulls `tokio`, `kube`, `rusqlite`, `ring`, and `k8s-openapi` into pure graph-checking or non-async consumers (`cupeler-core`, dataplane model checkers like MIP-0004). | **Rejected.** |
| **2. Separate repository immediately** | Independent release cadence from day one. | High cross-repo churn and version skew while dogfooding APIs across `cupeler` and `minkgw`. | **Rejected for now.** Revisit after `0.1.0` dogfooding (Section 9, Q6). |
| **3. Layered workspace crates with feature-gated adapters** | Clean dependency DAG; `cupeler-esr` stays `std`-only; `cupeler-k8s-model` keeps `kube-client` and `schemars` optional; each crate is independently publishable once stabilized. | Slightly more workspace plumbing (`Cargo.toml` entries and re-exports). | **Chosen.** |

---

## 3. Proposed Workspace Crate Architecture

```mermaid
flowchart TD
    ESR["cupeler-esr (std-only: graph, checker, explore, hash, scheduler)"]
    K8SM["cupeler-k8s-model (K8s types, canonicalization, InMemoryApiServer, opt. kube-client/schemars)"]
    RT["cupeler-kube-runtime (LeaseElector, epoch fence, probes/metrics, FinalizerGuard, StatusPatcher)"]
    TYPES["cupeler-types (Cupel CRD; re-exports GvrSelector, ObjectKey, StatusStripRule)"]
    CORE["cupeler-core (discovery, quiescence, sanitize, diff, remediate; no async/TLS)"]
    SB["cupeler-sandbox (kine SQLite, PKI, NetworkPolicy, KubeSandboxBackend)"]
    KINE["cupeler-kine-harness (optional Phase 4: Tier-3 real apiserver test oracle)"]
    CTRL["cupeler-controller (Cupel reconciler, KubeClusterPort, runtime, ESR suite)"]
    BIN["cupeler (CLI & controller binary)"]

    K8SM --> ESR
    RT --> K8SM
    TYPES -->|"default-features=false, schemars"| K8SM
    CORE --> TYPES
    CORE -->|"no kube-client"| K8SM
    SB --> CORE
    SB --> TYPES
    KINE -.->|"optional Phase 4"| K8SM
    KINE -.-> SB
    CTRL --> CORE
    CTRL --> SB
    CTRL --> TYPES
    CTRL --> RT
    CTRL -.->|"dev-dep: esr + k8s-model"| ESR
    BIN --> CTRL
```

Key boundary invariants:

- **`cupeler-esr`** has **zero** external dependencies (`std` only) and enforces `#![forbid(unsafe_code)]`. It can be reused by both Kubernetes controllers and non-K8s state machines (such as dataplane or lease-protocol verifiers).
- **`cupeler-k8s-model`** defaults to `serde`, `serde_json`, and `cupeler-esr` only. Optional features:
  - `schemars`: enables `JsonSchema` derives on `GvrSelector`, `ObjectKey`, `StatusStripRule`, and `IgnorePathRule` for CRD generation.
  - `kube-client`: enables `kube` (`client`), `k8s-openapi`, `http`, `tower`, and `tokio` (`sync`) to expose `InMemoryApiServer::kube_client` and `TransportMode`.
- **`cupeler-types`** depends on `cupeler-k8s-model` with `default-features = false, features = ["schemars"]` and re-exports `GvrSelector`, `ObjectKey`, `StatusStripRule`, and `IgnorePathRule` so existing downstream imports remain backwards compatible.
- **`cupeler-core`** depends on `cupeler-types` and `cupeler-k8s-model` **without** `kube-client`, preserving its fast, zero-async, zero-TLS compilation profile.
- **`cupeler-kube-runtime`** encapsulates `kube` (`runtime`, `client`), `k8s-openapi`, `tokio`, `tower`, `http`, `futures`, `hostname`, `tracing`, and `cupeler-k8s-model` (with `kube-client`). Its `LeaseElector` protocol state machine is verified in dev-tests using `cupeler-esr`.

---

## 4. Detailed Crate Specifications

### 4.1 `cupeler-esr` — Generic Bounded ESR Verifier & Explorer (`std`-only)

#### Modules
- `graph`: Transition graph primitives (`EdgeKind`, `EdgeRef`, `CheckEdge<E>`, `CheckNode<E>`, `CheckGraph<E>`, `ShortestPaths`, `Components`, iterative Tarjan SCC).
- `checker`: Full MIP-0003 §2.2 verification engine and violation reporting.
- `model`: `EsrModel` (for cloneable state) and `ReplayWorld` (for non-`Clone` harnesses with deterministic multi-threaded BFS expansion, generalizing `minkgw-model-check::search::World`).
- `explore`: Bounded state-space explorer, oracle memoization, and optional sleep-set partial-order reduction (POR).
- `hash`: Relocated [`DeterministicHasher`](../crates/cupeler-core/src/hash.rs) (128-bit dual FNV-1a implementing `std::io::Write` and `std::hash::Hasher`).
- `scheduler`: Generic `WorkqueueScheduler<K>` modeling deduplicated dirty keys, per-key timer deadlines, error-backoff retries, `ControllerRestart` (flush local caches + trigger initial `LIST`), and configurable user/restart/fault/timer budgets.

#### Graph & Verification Properties
`cupeler-esr` upgrades the checker in [`esr_checker.rs`](../crates/cupeler-controller/src/esr_checker.rs) with `EdgeRef = (usize, usize)` (so parallel edges with identical debug labels remain uniquely replayable), `sleep_blocked: bool` (so POR-pruned stub nodes are never mistaken for resting places), and `StepOutcome { mutated_server: bool }` (or generic effect `E`).

For every reachable closed strongly connected component (resting place) in shortest-BFS-distance order, the checker verifies:

1. **Termination (no fairness assumption):** Every cycle of system steps lies inside a closed resting SCC and contains at least one `EdgeKind::SystemTimer` edge.
2. **Quietness (new vs. current `cupeler` checker):** No system edge inside a closed resting SCC mutates the server (`mutated_server == true`), catching steady-state timestamp-only or redundant `/status` rewrites even when the canonical observable stays constant.
3. **Stability:** All states inside a closed resting SCC produce the exact same canonical observable.
4. **Clean-Start Convergence:** Every member of a closed resting SCC matches the observable produced by starting a fresh controller on sanitized inputs (`prepare_clean_start`).
5. **Declarative Invariants:** Optional safety invariant checked eagerly on every explored state/transition and resting invariant checked on every state inside closed resting SCCs.

Outcomes distinguish verified convergence from inconclusive search exhaustion:

```rust
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EsrOutcome {
    Converged,
    Violations(Vec<EsrViolation>),
    Inconclusive {
        states: usize,
        edges: usize,
        max_states: usize,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EsrReport {
    pub states: usize,
    pub edges: usize,
    pub resting_components: usize,
    pub outcome: EsrOutcome,
}

impl EsrReport {
    pub fn assert_converges(&self) { /* panics with shortest BFS trace or INCONCLUSIVE */ }
}
```

#### Core Traits

```rust
pub trait EsrModel: Clone {
    type Step: Clone + std::fmt::Debug;
    type Digest: Copy + Eq + std::hash::Hash;
    type Observable: Eq + std::fmt::Debug + std::fmt::Display;

    fn digest(&self) -> Self::Digest;
    fn observable(&self) -> Self::Observable;
    fn enabled(&self) -> Vec<Self::Step>;
    fn edge_kind(step: &Self::Step) -> EdgeKind;

    /// Applies `step` and reports whether the step mutated authoritative state
    /// (used for Quietness / `WriteLoop` checks).
    fn apply(&mut self, step: &Self::Step) -> StepOutcome;

    /// Returns a fresh controller state started from sanitized inputs of `self`.
    fn prepare_clean_start(&self) -> Self;

    /// Optional invariant checked on every state in a closed resting SCC.
    fn check_resting_invariant(&self) -> Option<String> { None }

    /// Optional invariant checked eagerly on every reached state.
    fn check_safety_invariant(&self) -> Option<String> { None }
}

pub trait ReplayWorld: Sync {
    type Harness;
    type Key: Clone + std::fmt::Debug + Eq + std::hash::Hash + Send + Sync;
    type Step: Clone + std::fmt::Debug + PartialEq + Send + Sync;
    type Effect: Clone + std::fmt::Debug + PartialEq + Send;

    fn name(&self) -> &'static str;
    fn max_states(&self) -> usize;
    fn start(&self) -> Result<Self::Harness, Inconclusive>;
    fn key(harness: &Self::Harness) -> Self::Key;
    fn apply(harness: &mut Self::Harness, step: &Self::Step) -> Result<Self::Effect, Inconclusive>;
    fn enabled(&self, prefix: &[Self::Step], key: &Self::Key) -> Result<Vec<Self::Step>, Inconclusive>;
    fn edge_kind(step: &Self::Step) -> EdgeKind;
    fn mutated_server(effect: &Self::Effect) -> bool;
}
```

`ExploreConfig` configures `max_states`, `oracle_max_steps`, and `reduction: ReductionMode::{Full, SleepSet}`. Oracle evaluations are memoized by `fresh.digest()` (matching `explore_with_states` in `esr_model.rs`). When `SleepSet` is enabled, callers supply an independence predicate whose co-enabled pairs are checked at runtime for soundness.

---

### 4.2 `cupeler-k8s-model` — In-Memory Kubernetes API Server, Canonicalization & `kube::Client` Transport

#### Shared Primitives (default features; zero async deps)
- **Addressing & Snapshot Types:** [`GvrSelector`](../crates/cupeler-types/src/lib.rs), [`ObjectKey`](../crates/cupeler-types/src/lib.rs), `StoredObject`, `ClusterSnapshot`, `OwnerRefSummary`, `FieldPathSegment`, and `ListKeyScalar` moved from `cupeler-types` and `cupeler-core`.
- **Two Distinct Equality / Canonicalization Modes:**
  - `canonicalize_value` / `canonicalize_status` (for ESR **observables**): strips `resourceVersion`, `managedFields`, `selfLink`, condition timestamps (`lastTransitionTime`, etc.), and normalizes absent vs. empty root `status` / slices.
  - `eq_without_rv_and_managed` (for API **write no-op detection**): ignores *only* `resourceVersion` and `managedFields`, explicitly **preserving** `lastTransitionTime` so `cupeler-esr`'s Quietness check catches timestamp-only write loops.
- **Oracle Sanitization Helpers:** `StatusStripRule` (`WholeStatus`, `SharedSliceByField`), `RecoveryEvidence` metadata-shell retention (MIP-0003 §2.3), and generic `clean_cluster_for_oracle`.
- **Injectable Clock:** `Clock` trait (`now_unix_secs`, `now_rfc3339`) with `SystemClock` and deterministic `ManualClock`, unifying `ClockFn` ([`kube_port/mod.rs`](../crates/cupeler-controller/src/kube_port/mod.rs)) and `TimestampClockFn` ([`leader.rs`](../crates/cupeler-controller/src/leader.rs)).

#### In-Memory API Server (`api_server`)
`InMemoryApiServer` stores Kubernetes objects as canonical JSON indexed by `ObjectKey` and models the exact API server behaviors controllers rely on:

- **Optimistic concurrency & revisions:** Monotonic `resourceVersion` counter, deterministic UIDs and per-key incarnation tracking, `generation` bumps strictly on non-`/status` payload mutations, and `409 Conflict` / `404 NotFound` / `409 AlreadyExists`.
- **REST operations & subresources:** `GET`, `LIST` (with label/field selector filtering and pagination tokens), `POST`, `PUT`, `PATCH` (MergePatch, JSONPatch, and Server-Side Apply with `managedFields` tracking), `DELETE` (with `uid` / `resourceVersion` preconditions), `/status`, and `/scale`.
- **Deletion & GC semantics:** Split foreground delete (`metadata.deletionTimestamp` set when finalizers are non-empty; immediate removal once finalizers clear) and an optional explicit `gc_orphaned_objects()` step modeling asynchronous ownerReference garbage collection.
- **Watches & relists:** Per-GVR `VecDeque<WatchDelta>` streams with `enqueue_initial_list()` simulating controller restart relists.
- **Impersonation / RBAC hook:** Optional `Impersonate-User` policy callback so tests can verify least-privilege or target-SA-bounded mutations (`403 Forbidden`).
- **Write ledger & fault injection:** Records `last_writes: Vec<(ObjectKey, Option<String>)>` and `mutated_server: bool` per step. Supports pluggable `ApiFault` injection (`500 InternalError`, `429 TooManyRequests`, `409 Conflict`, `403 Forbidden`, Nth-write countdowns, and sticky faults).
- **Faithful state digest:** `digest(&mut DeterministicHasher)` includes `resourceVersion` ordering/incarnations, `managedFields`, object payloads, and pending watch queues so stale-cache states are never collapsed (MIP-0003 §2.4).

#### `kube::Client` Transport (`kube-client` feature)
Exposes a `tower::service_fn` adapter matching `minkgw`'s proven transport pattern:

```rust
pub enum TransportMode {
    /// Execute an entire async reconcile against the server as one model step.
    Atomic,
    /// Record/replay and pause at each individual HTTP request so the explorer
    /// can interleave competing watches, writes, restarts, or faults mid-reconcile.
    Step { /* recorded responses, cursor, pause notification */ },
}

impl InMemoryApiServer {
    pub fn kube_client(
        slot: Arc<Mutex<Self>>,
        mode: Arc<Mutex<TransportMode>>,
        default_ns: impl Into<String>,
    ) -> kube::Client { /* ... */ }
}
```

Using the same `kube::Client` type in production and in ESR tests eliminates the need for handwritten domain port traits (`ClusterPort`) and sync/async bridging (`run_sync_on_handle`).

---

### 4.3 `cupeler-kube-runtime` — Production HA Runtime & ESR-Safe Controller Building Blocks

Extracts the generic production runtime already hardened in `cupeler/cupeler` PRs #6 and #7 and adds small combinators for ESR-safe controller patterns:

- **Leader Election & Write Fencing** (from [`leader.rs`](../crates/cupeler-controller/src/leader.rs) and [`runtime.rs`](../crates/cupeler-controller/src/runtime.rs)):
  - `LeaseElector`, `LeaderConfig`, `default_lease_identity_from_env`.
  - `LeadershipEpoch`, `ActiveEpochSlot`, `LeadershipLostError`, and `epoch_guarded_kube_client(client, epoch_slot)` rejecting mutating HTTP methods (`POST`/`PUT`/`PATCH`/`DELETE`) before they leave the process once leadership is revoked.
  - Self-verification: `LeaseElector`'s acquire/renew/conflict/expiry/release protocol is model-checked with `cupeler-esr` (closing MIP-0003 Gap 5).
- **Observability, Logging & Strict Manifest Validation** (from [`http_server.rs`](../crates/cupeler-controller/src/http_server.rs), [`logging.rs`](../crates/cupeler-controller/src/logging.rs), and [`cli.rs`](../crates/cupeler/src/cli.rs)):
  - Zero-dependency HTTP/1.1 `/healthz`, `/readyz` (leader-synced + healthy-standby semantics), and Prometheus `/metrics` server (`spawn_http_server`) with extensible metric registry hooks.
  - `init_logging` / `init_logging_with_filter` for structured JSON or text logs.
  - `StrictYamlValidator` (generalizing `TrackingDeserializer` to catch unknown fields and exact dotted error paths for any `serde::Deserialize` CRD type).
- **ESR-Safe Reconciler Combinators:**
  - `ReconcileOutcome` (`AwaitChange | RequeueImmediate | RequeueAfter(Duration)`) with `From<ReconcileOutcome> for kube::runtime::controller::Action`.
  - `FinalizerGuard`: RV-CAS add/cleanup/remove helper handling split `deletionTimestamp` deletes idempotently without losing updates or spinning when already finalizing.
  - `StatusPatcher`: RV-CAS `/status` updater that suppresses semantic no-ops using `eq_without_rv_and_managed` and takes an injectable `Clock` for `lastTransitionTime`, preventing `WriteLoop` violations by construction.
  - `WriteAheadIntent`: lightweight conventions/helpers for persisting durable intent and receipt fields (e.g., restart/fence/attempt receipts) on CR `.status` or annotations prior to mutating external objects.
  - `ControllerRunner`: generic `kube::runtime::Controller` bootstrap wiring `LeaseElector`, `epoch_guarded_kube_client`, `/healthz`+`/readyz`+`/metrics`, graceful `SIGTERM`/`SIGINT` drain, and an opt-in `spawn_blocking` adapter for legacy synchronous reconcilers during migration.

---

### 4.4 Optional Phase 4 Crate: `cupeler-kine-harness` (Tier-3 Real-`apiserver` Integration Oracle)

`cupeler-sandbox` already contains a pure-Rust ephemeral ECDSA P-256 PKI generator ([`pki.rs`](../crates/cupeler-sandbox/src/pki.rs)), direct `k3s-io/kine` SQLite pre-seeder preserving parent `uid` and `generation` ([`kine.rs`](../crates/cupeler-sandbox/src/kine.rs)), and environment `.status` replay logic ([`replay.rs`](../crates/cupeler-sandbox/src/replay.rs)).

In Phase 4, decoupling those helpers from `cupeler.org/*` namespace annotations enables an optional `cupeler-kine-harness` dev-dependency so Rust controllers can execute live `kine` + `kube-apiserver` clean-start oracle checks inside `cargo test --ignored` / integration CI jobs—bridging Tier-2 bounded in-memory ESR checks and Tier-3 production `cupeler run` assays.

---

## 5. End-to-End Developer Experience Example

A downstream controller author writes standard `async` `kube-rs` code using `kube::Api<T>` plus `FinalizerGuard` and `StatusPatcher`, then tests it with `cupeler-k8s-model` and `cupeler-esr`:

```rust
// Production reconciler: idiomatic async kube-rs, no custom port trait required.
pub async fn reconcile_widget(
    obj: Arc<Widget>,
    client: kube::Client,
    clock: &dyn cupeler_k8s_model::Clock,
) -> Result<ReconcileOutcome, WidgetError> {
    let api: Api<Widget> = Api::namespaced(client.clone(), &obj.namespace().unwrap());
    let guard = FinalizerGuard::new("widgets.example.org/finalizer");

    if let Some(action) = guard.ensure_or_cleanup(&api, &obj, || async {
        cleanup_child_configmap(&client, &obj).await
    }).await? {
        return Ok(action);
    }

    let cm = build_child_configmap(&obj);
    apply_child_configmap(&client, &cm).await?;

    let desired_status = compute_status(&obj, clock.now_rfc3339());
    StatusPatcher::new(clock)
        .replace_if_changed(&api, &obj, desired_status)
        .await?;

    Ok(ReconcileOutcome::AwaitChange)
}

// Bounded ESR check: compiled out under `cargo coverage` per MIP-0003 §6.1.
#[cfg(all(test, not(coverage)))]
mod esr_tests {
    use cupeler_esr::{ExploreConfig, explore_model};
    use cupeler_k8s_model::{InMemoryApiServer, ManualClock, StatusStripRule, TransportMode};

    #[test]
    fn widget_reconciler_converges() {
        let initial = WidgetWorld::new(
            InMemoryApiServer::new(),
            ManualClock::from_unix_secs(1_700_000_000),
            TransportMode::Atomic,
            vec![StatusStripRule::whole_status(widget_gvr())],
        );

        let report = explore_model(initial, ExploreConfig {
            max_states: 20_000,
            ..ExploreConfig::default()
        });
        report.assert_converges();
    }
}
```

In production, `ControllerRunner` supplies the real `epoch_guarded_kube_client` and `SystemClock`. In ESR tests, `InMemoryApiServer::kube_client` fills the exact same parameter slot—zero duplicate reconciler logic and zero sync/async bridging.

---

## 6. Abstraction-Gap & Failure-Mode Matrix

| Component / Gap | Model Assumption (`cupeler-esr` + `cupeler-k8s-model`) | Production Reality (`kube-apiserver` + `kube-runtime` + `tokio`) | Mitigation |
| --- | --- | --- | --- |
| **API Server Semantics** | `InMemoryApiServer` enforces RV CAS, `generation`, split finalizers, `fieldsV1` SSA conflicts, and optional ownerRef GC. | Real `kube-apiserver` adds admission webhooks, CEL validation/defaults, OpenAPI structural pruning, and etcd watch compaction. | Document exact modeled subset; keep integration tests + optional `cupeler-kine-harness` / live `cupeler run` oracle to catch webhook/CEL/schema gaps. |
| **Reconcile Atomicity** | `TransportMode::Atomic` runs one `async` reconcile to completion between model steps. | Concurrent watches, user writes, or restarts interleave between individual HTTP calls inside a single reconcile. | Enable `TransportMode::Step` on high-risk multi-write flows; use RV/UID CAS preconditions and `WriteAheadIntent`. |
| **Clock & Lease Expiry** | `ManualClock` advances only on explicit timer/expiry steps. | Real nodes experience clock skew, GC pauses, and network partitions. | Enforce `renewDeadline < leaseDuration` in `LeaderConfig::validate()`; fence outbound writes synchronously with `epoch_guarded_kube_client`; model bounded clock skew in `LeaseElector` ESR checks. |
| **Scheduler & Concurrency** | `WorkqueueScheduler` runs one key per step with deterministic FIFO/set deduplication and restart relists. | `kube::runtime::Controller` runs concurrent workers (`concurrency >= 1`), reflector bookmarks, and periodic relists. | Keep controller state strictly in cluster objects; test single-key and cross-key interference scenarios explicitly. |
| **Bounded State Space** | Finite budgets (`user`, `restart`, `fault`, `timer`) and `max_states` cap. | Unbounded live cluster timeline. | Hitting `max_states` returns `EsrOutcome::Inconclusive` and fails CI loudly; pair with unit tests on unverified code and live runtime assays. |

---

## 7. CI, Coverage & Verification Strategy

- **Library crates are unverified production/test-library code:** `cupeler-esr`, `cupeler-k8s-model`, and `cupeler-kube-runtime` must all pass:
  - `#![forbid(unsafe_code)]`, MSRV (`rust-version = "1.100.1"`, Edition 2024), and `cargo clippy --workspace --all-targets --all-features -- -D warnings`.
  - Workspace line coverage gate (`cargo coverage`, `>= 85%`).
  - `cargo test --workspace --doc --all-features` and `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features`.
- **Downstream ESR suites stay coverage-friendly:** Scenario modules continue using `#[cfg(all(test, not(coverage)))]`, supporting both single-gate `cargo coverage` and the split `cargo coverage` / `cargo coverage-verified` workflow proposed in [`cupeler/cupeler#9`](https://github.com/cupeler/cupeler/pull/9) (following MIP-0003 §6.1).
- **Mandatory mutation tests:**
  - `cupeler-esr` tests each violation class directly on synthetic graphs and mutant models: `Livelock` (non-timer cycle and cycle with exit), `WriteLoop` (timestamp-only / status-rewrite loop at rest), `UnstableRestingPlace`, `InvariantViolation`, `OracleDivergence` (including non-representative SCC members), `Inconclusive`, and `sleep_blocked` stub exclusion.
  - `cupeler-k8s-model` tests RV/UID conflicts, `generation` non-bump on `/status`, split `deletionTimestamp` finalizers, `eq_without_rv_and_managed` preserving `lastTransitionTime`, watch relist replay, `ApiFault` countdowns, and `TransportMode::Step` interleaving.

---

## 8. Phased Implementation & Migration Plan

| Phase | Deliverable | Exit Criteria |
| --- | --- | --- |
| **Phase 1: `cupeler-esr`** | Create `crates/cupeler-esr` (`std`-only) containing `graph`, `checker` (adding `WriteLoop`, `EdgeRef`, `sleep_blocked`), `model`, `explore`, `hash` (`DeterministicHasher`), and `scheduler`. Migrate [`esr_model.rs`](../crates/cupeler-controller/src/esr_model.rs) and re-export `cupeler_esr::hash` from `cupeler-core::hash`. | Zero lost ESR scenarios in `cupeler-controller`; `cupeler-esr` passes `>= 85%` coverage and mutation tests with zero external dependencies. |
| **Phase 2: `cupeler-k8s-model`** | Create `crates/cupeler-k8s-model` with default lightweight features (`GvrSelector`, `ObjectKey`, `StoredObject`, `ClusterSnapshot`, `FieldPathSegment`, `canonical`, `eq_without_rv_and_managed`, `StatusStripRule`, `Clock`, `InMemoryApiServer`) plus optional `schemars` and `kube-client` (`TransportMode::{Atomic, Step}`). Re-export shared types from `cupeler-types` and `cupeler-core`. | `cupeler-core` remains async/TLS-free; `cupeler-types` emits byte-identical `deploy/crd.yaml`; `InMemoryApiServer` passes CAS/GC/SSA/fault tests and drives a real `kube::Api<T>` client end-to-end. |
| **Phase 3: `cupeler-kube-runtime`** | Create `crates/cupeler-kube-runtime` extracting `LeaseElector`, `LeadershipEpoch` / `ActiveEpochSlot` / `epoch_guarded_kube_client`, `spawn_http_server`, `init_logging`, and `StrictYamlValidator`; add `FinalizerGuard`, `StatusPatcher`, `WriteAheadIntent`, and `ControllerRunner`. Migrate [`runtime.rs`](../crates/cupeler-controller/src/runtime.rs), [`leader.rs`](../crates/cupeler-controller/src/leader.rs), and [`cli.rs`](../crates/cupeler/src/cli.rs). | `LeaseElector` protocol verified with `cupeler-esr` (closing MIP-0003 Gap 5); existing `live_e2e.rs` HA failover and probe/metrics tests pass unchanged. |
| **Phase 4: Dogfooding, Tier-3 Harness & `0.1.0` Publication** | Decouple optional `cupeler-kine-harness` from `cupeler-sandbox`. Prototype adoption in `minkgw/minkgw` (retiring duplicate `minkgw-model-check` / `api_server.rs` / `leader_election` plumbing). Complete public API audit, semver docs, and publish `0.1.0` crates. | At least two distinct verified Rust controllers (`cupeler` and `minkgw`) share the crates cleanly with no forked ESR checker or in-memory K8s transport. |

---

## 9. Open Questions & Decisions for Review

1. **Crate naming:** Should the reusable crates carry the `cupeler-` prefix (`cupeler-esr`, `cupeler-k8s-model`, `cupeler-kube-runtime`), or neutral names (e.g., `kube-esr`, `kube-model-server`, `kube-ha-runtime`) to signal broader applicability beyond `cupeler`'s black-box oracle?
2. **`cupeler-controller` long-term port strategy:** After Phase 3, should `reconcile_cupel` stay on its synchronous 19-method [`ClusterPort`](../crates/cupeler-controller/src/port.rs) (adopting `cupeler-esr` + `cupeler-kube-runtime` only), or migrate to `async` `kube::Api` over `cupeler-k8s-model` (retiring `InMemoryCluster`, `KubeClusterPort`, and `run_sync_on_handle`)?
3. **State-digest ergonomics:** Is manual `DeterministicHasher` implementation acceptable for `EsrModel::digest`, or should we plan an optional `#[derive(EsrDigest)]` proc-macro crate (`cupeler-esr-derive`) to prevent accidentally omitting fields from state identity?
4. **Async executor for `TransportMode::{Atomic, Step}`:** Should `cupeler-k8s-model` drive `async` reconcilers with a custom noop-waker poll loop (zero Tokio runtime overhead, fails fast on accidental real I/O) or `tokio::runtime::Builder::new_current_thread()` with `start_paused = true` (supports `tokio::time::sleep` / `tokio::sync::Notify` directly)?
5. **SSA fidelity ceiling in `InMemoryApiServer`:** Is structural `fieldsV1` field-ownership tracking and conflict detection sufficient, or should we support opt-in schema-aware associative-list merge keys (e.g., `containers` by `name`, `ports` by `containerPort`/`protocol`)?
6. **Repository lifecycle:** Should the crates stay inside `cupeler/cupeler` through `0.1.0` dogfooding on `cupeler` and `minkgw`, and only split `cupeler-esr` (or the whole family) into a dedicated repository if independent external governance becomes necessary?

---

## References

- [`docs/architecture.md`](architecture.md) — `cupeler` six-stage pipeline, `kine` pre-seeding, and self-verification design.
- [`docs/cupeler-phase3-notes.md`](cupeler-phase3-notes.md) — `cupeler run` runtime, `LeaseElector`, and write-fencing implementation notes.
- [`docs/cupeler-phase4-notes.md`](cupeler-phase4-notes.md) — Production manifests, RBAC hardening, and live-loop E2E suite.
- Anvil: *Verifying Liveness Properties of Kubernetes Controllers*, OSDI 2024.
- MIP-0003: [`minkgw/minkgw` `docs/mip-0003-verification.md`](https://github.com/minkgw/minkgw/blob/main/docs/mip-0003-verification.md) ([`minkgw/minkgw#50`](https://github.com/minkgw/minkgw/pull/50)) — Bounded ESR verification for Rust Kubernetes controllers.
- MIP-0004: [`minkgw/minkgw` `docs/mip-0004-dp-verification.md`](https://github.com/minkgw/minkgw/blob/main/docs/mip-0004-dp-verification.md) — Shared `minkgw-model-check` graph & replay-search routines.
- `cupeler/cupeler` PRs: [`#4`](https://github.com/cupeler/cupeler/pull/4) (`KubeSandboxBackend`), [`#5`](https://github.com/cupeler/cupeler/pull/5) (`KubeClusterPort`), [`#6`](https://github.com/cupeler/cupeler/pull/6) (`cupeler run` & `LeaseElector`), [`#7`](https://github.com/cupeler/cupeler/pull/7) (`deploy/` & `live_e2e.rs`), [`#9`](https://github.com/cupeler/cupeler/pull/9) (split coverage gates & expanded ESR model).
- [`kube-rs`](https://github.com/kube-rs/kube) — Idiomatic Rust Kubernetes client and controller runtime.
