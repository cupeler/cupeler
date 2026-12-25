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
| **Deterministic 128-bit hashing** | [`DeterministicHasher`](../crates/cupeler-core/src/hash.rs) (172 lines, dual FNV-1a; `io::Write` only, with `write_json` / `write_object_key`) | `TwinHasher` in [`api_server.rs`](https://github.com/minkgw/minkgw/blob/main/crates/minkgw-controller/src/esr_model/api_server.rs) | Re-implemented separately to avoid `RandomState` nondeterminism in state-space digests; K8s/JSON helper methods currently couple `hash.rs` to `serde_json` and `cupeler-types`. |
| **Canonicalization & clean-start input stripping** | [`canonical.rs`](../crates/cupeler-core/src/canonical.rs) (858 lines) + [`ownership.rs`](../crates/cupeler-core/src/ownership.rs) (2,061 lines) + [`sanitize.rs`](../crates/cupeler-core/src/sanitize.rs) (2,172 lines) | `canonical_observable`, `eq_without_rv_and_managed`, `clean_for_oracle` in `api_server.rs` | `canonical.rs` imports `cupeler_types::IgnorePathRule` and `ownership.rs` helpers (`parse_ignore_rules`, `remove_ignored_path`) and takes a cupeler-specific `is_provisioned_child` flag; `eq_without_rv_and_managed` (preserving `lastTransitionTime`) is missing as a shared primitive. |
| **In-memory K8s API server & port layer** | [`ClusterPort`](../crates/cupeler-controller/src/port.rs) (19 sync methods) + [`InMemoryCluster`](../crates/cupeler-controller/src/port.rs) + [`KubeClusterPort`](../crates/cupeler-controller/src/kube_port/mod.rs) + `EpochGuardedClusterPort` + `ModelClusterPort` | JSON-backed `Cluster` behind `kube::Client::new(tower::service_fn(...), ...)` (`Atomic` & `Step` modes) | Writing a 19-method sync port trait forces `run_sync_on_handle` (in [`kube_backend.rs`](../crates/cupeler-sandbox/src/kube_backend.rs), also shared by sync `SandboxBackend`) / `block_in_place` / `spawn_blocking` bridges on top of async `kube::Client`, duplicating epoch guards and fault injection. |
| **ESR explorer & scheduler harness** | [`esr_model.rs`](../crates/cupeler-controller/src/esr_model.rs) (2,575 lines on `main`, expanding further in [`#9`](https://github.com/cupeler/cupeler/pull/9)) | [`explorer.rs`](https://github.com/minkgw/minkgw/blob/main/crates/minkgw-controller/src/esr_model/explorer.rs) + [`scheduler.rs`](https://github.com/minkgw/minkgw/blob/main/crates/minkgw-controller/src/esr_model/scheduler.rs) | Every controller hand-rolls `Sim::digest()` (which in `cupeler` currently hashes raw `now_secs` and raw `resourceVersion`), `ControllerState`, `explore_with_states`, `prepare_clean_start`, and `run_clean_start`. |
| **Production HA runtime plumbing** | [`leader.rs`](../crates/cupeler-controller/src/leader.rs) (1,461 lines), [`runtime.rs`](../crates/cupeler-controller/src/runtime.rs) (3,391 lines), [`http_server.rs`](../crates/cupeler-controller/src/http_server.rs) (539 lines), [`logging.rs`](../crates/cupeler-controller/src/logging.rs) (773 lines), [`cli.rs`](../crates/cupeler/src/cli.rs) (`TrackingDeserializer`) | `leader_election.rs` + custom runtime wiring | Nearly all of `LeaseElector`, client-side epoch write-gating (`pub(crate)` today), `/healthz`+`/readyz`+`/metrics`, structured logging, and strict YAML validation are generic except default names/labels, yet locked inside `cupeler-controller` and `cupeler`. |
| **Coverage & CI splitting** | `#[cfg(all(test, not(coverage)))]` and split coverage gates ([`#9`](https://github.com/cupeler/cupeler/pull/9)) | `#[cfg(not(coverage))]` + split ESR workflows (MIP-0003 §6.1) | Conventions are documented in prose rather than encoded cleanly in crate boundaries. |

### Goals & Non-Goals

#### Goals
- **Extract a zero-dependency ESR verification core (`cupeler-esr`)** covering all four MIP-0003 §2.2 properties (Termination, Quietness, Stability, Convergence) plus declarative invariants, with reusable explorer and scheduler harnesses (and full property hooks on both `EsrModel` and `ReplayWorld`).
- **Make `async` `kube::Api<T>` controllers idiomatic to verify** via an in-memory Kubernetes API server (`cupeler-k8s-model`) mounted behind `tower::Service`—eliminating bespoke sync domain port traits for new controllers while continuing to support existing sync/sans-IO reconcilers.
- **Share hardened production HA & ESR-safe runtime helpers (`cupeler-kube-runtime`)**—reusing `kube::runtime::finalizer::finalizer` rather than duplicating it—so client-side epoch write-gating, no-op-suppressed status updates with preserved `lastTransitionTime`, and clean-shutdown `Lease` election are reusable building blocks.
- **Preserve a strict, lightweight workspace DAG** so `cupeler-core` stays free of async runtimes, TLS stacks, and HTTP clients, `cupeler-types` keeps sole ownership of the `Cupel` CRD wire schema, and no existing CRD, CLI, or `deploy/` manifest breaks.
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
| **C. Native `async` `kube::Client` over a `tower::Service` in-memory API server** | Controllers use standard `kube::Api<T>`. The exact same `tower` slot hosts client-side epoch gating in production and `InMemoryApiServer` in ESR tests, supporting both `TransportMode::Atomic` and `TransportMode::Step` per-API-call interleaving (proven in `minkgw`). | Requires a `current_thread` Tokio runtime (because `kube::Client::new` spawns a `tower::buffer::Buffer` worker), value-owned server state to avoid shallow `Clone` aliasing, `fieldsV1`/RV/GC fidelity modeling, and clear abstraction-gap documentation. | **Chosen primary path.** Best ergonomics and smallest gap between test and production code. |

### 2.2 Crate Packaging & Dependency Graph

| Option | Pros | Cons | Assessment |
| --- | --- | --- | --- |
| **1. Monolithic `cupeler-sdk` crate** | Single dependency line in `Cargo.toml`. | Pulls `tokio`, `kube`, `rusqlite`, `ring`, and `k8s-openapi` into pure graph-checking or non-async consumers (`cupeler-core`, dataplane model checkers like MIP-0004). | **Rejected.** |
| **2. Separate repository immediately** | Independent release cadence from day one. | High cross-repo churn and version skew while dogfooding APIs across `cupeler` and `minkgw`. | **Rejected for now.** Revisit after `0.1.0` dogfooding (Section 9, Q6). |
| **3. Layered workspace crates with feature-gated adapters** | Clean dependency DAG; `cupeler-esr` stays `std`-only; `cupeler-k8s-model` keeps `test-harness` (and optional `paused-time`) dev-only; `cupeler-types` keeps sole ownership of the `Cupel` CRD schema; each crate is independently publishable once stabilized. | Slightly more workspace plumbing (`Cargo.toml` entries and conversion impls). | **Chosen.** |

### 2.3 Model-Checking Engine (`cupeler-esr` vs. Existing Rust Crates)

Because these crates target Rust controller authors beyond `cupeler`, we weighed reusing an existing verification crate instead of extracting `cupeler-esr`:

| Crate | What It Provides | Gaps for MIP-0003 Controller Verification | Assessment |
| --- | --- | --- | --- |
| **[`stateright`](https://github.com/stateright/stateright)** | Mature general-purpose actor / distributed-system model checker in Rust with DFS/BFS explorers, liveness checking, and web UI. | No built-in MIP-0003 clean-start oracle comparison (computing a fresh controller run per resting SCC and memoizing by sanitized digest), no `System` vs. `SystemTimer` closed-SCC **Quietness / `WriteLoop`** check, no `sleep_blocked` POR stub tracking, and requires `Clone + Hash` models rather than supporting non-`Clone` `ReplayWorld` harnesses. Adds non-trivial dependencies (`serde`, UI/tracing features) compared to a `std`-only engine. | **Not chosen** for the core ESR checker. Worth re-evaluating only if a future consumer needs general distributed actor networks outside Kubernetes controller reconciliation. |
| **[`loom`](https://github.com/tokio-rs/loom) / [`shuttle`](https://github.com/awslabs/shuttle)** | Deterministic/randomized thread-interleaving explorers for concurrent Rust primitives. | Only intercept their own instrumented synchronization primitives; do not model `kube-apiserver` (RV conflicts, split finalizers, watch queues), `kube-runtime`, or clean-start convergence. | **Complementary only** (useful for low-level lock/channel code, not ESR convergence). |
| **`cupeler-esr` (extracted)** | ~600–900 lines of `std`-only Rust purpose-built for MIP-0003 §2.2 (Termination, Quietness/`WriteLoop`, Stability, Clean-Start Convergence, Invariants), supporting both `EsrModel` and non-`Clone` `ReplayWorld`, `EdgeRef` disambiguation, and `sleep_blocked` POR. | We maintain a small checker ourselves (mitigated by strict mutation tests in Section 7). | **Chosen.** Minimal dependency footprint and exact fit for Kubernetes controller ESR. |

---

## 3. Proposed Workspace Crate Architecture

```mermaid
flowchart TD
    ESR["cupeler-esr (std-only: graph, checker, explore, hash, scheduler)"]
    K8SM["cupeler-k8s-model (K8s types, paths, canonicalization, Clock; opt. test-harness / paused-time)"]
    RT["cupeler-kube-runtime (LeaseElector, epoch gate, probes/metrics, StatusPatcher, finalizer adapter)"]
    TYPES["cupeler-types (Cupel CRD schema owner; unchanged wire types)"]
    CORE["cupeler-core (discovery, quiescence, sanitize, diff, remediate; no async/TLS)"]
    SB["cupeler-sandbox (kine SQLite, PKI, NetworkPolicy, KubeSandboxBackend)"]
    KINE["cupeler-kine-harness (optional Phase 4: Tier-3 real apiserver test oracle)"]
    CTRL["cupeler-controller (Cupel reconciler, KubeClusterPort, runtime, ESR suite)"]
    BIN["cupeler (CLI & controller binary)"]

    K8SM --> ESR
    RT -->|"no test-harness"| K8SM
    CORE --> ESR
    CORE --> TYPES
    CORE -->|"no test-harness"| K8SM
    SB --> CORE
    SB --> TYPES
    KINE -.->|"optional Phase 4"| K8SM
    KINE -.-> SB
    CTRL --> CORE
    CTRL --> SB
    CTRL --> TYPES
    CTRL --> RT
    CTRL -.->|"dev-dep: esr + k8s-model/test-harness"| K8SM
    CTRL -.->|"dev-dep"| ESR
    BIN --> CTRL
```

Key boundary invariants:

- **`cupeler-esr`** has **zero** external dependencies (`std` only) and enforces `#![forbid(unsafe_code)]`. It can be reused by both Kubernetes controllers and non-K8s state machines (such as dataplane or lease-protocol verifiers).
- **`cupeler-k8s-model`** defaults to `serde`, `serde_json`, and `cupeler-esr` only (production-safe, zero async/TLS deps, no `schemars`). Its optional features are strictly **dev-only**:
  - `test-harness`: enables `InMemoryApiServer`, `KubeHarness`, `StepReplay`, and `TransportMode`, pulling in `kube` (`client`), `k8s-openapi`, `http`, `tower`, and `tokio` (`rt`, `sync`, `macros`). **`rt`** is required because `kube::Client::new` (`kube-client 5.3`) wraps the service in `tower::buffer::Buffer::new(service, 1024)`, which spawns a background worker via `tokio::spawn`; **`sync`** and **`macros`** are required for `TransportMode::Step`'s `tokio::sync::Notify` and `tokio::select!`. **Invariant:** no production crate (`cupeler-kube-runtime`, `cupeler-core`, `cupeler-sandbox`, `cupeler-controller`, or `cupeler`) ever enables `test-harness` in `[dependencies]`—only in `[dev-dependencies]`.
  - `paused-time` (implies `test-harness`, **off by default**): enables `tokio/test-util` solely for controllers that invoke `tokio::time::sleep`/`timeout` internally and explicitly opt into `Builder::start_paused(true)`. By default, `KubeHarness` uses a **plain `current_thread` Tokio runtime** (no `start_paused`, no `test-util`) because model time lives exclusively in `ManualClock`; paused time would silently auto-advance idle sleeps instead of surfacing them as explicit model timer steps.
- **`cupeler-types`** has **no dependency on `cupeler-k8s-model`**. CRD-facing wire structs (`GvrSelector`, `ObjectKey`, `StatusStripRule`, `StatusStripKind`, `IgnorePathRule`) remain owned by `cupeler-types`, insulating the user-facing `cupeler.org/v1alpha1` OpenAPI schema from library changes. `cupeler-core` provides lightweight `From` conversions between `cupeler-types` and `cupeler-k8s-model` types, and `deploy_crd_matches_generated_cupel_crd_exactly` ([`live_e2e.rs`](../crates/cupeler/tests/live_e2e.rs)) guards schema stability across every release.
- **`cupeler-core`** depends directly on `cupeler-esr` (allowing Phase 1 migration before `cupeler-k8s-model` exists), `cupeler-types`, and (in Phase 2) `cupeler-k8s-model` **without** `test-harness`—preserving its fast, zero-async, zero-TLS compilation profile.
- **`cupeler-kube-runtime`** encapsulates `kube` (`runtime`, `client`), `k8s-openapi`, `tokio`, `tower`, `http`, `futures`, `hostname`, `tracing`, and `cupeler-k8s-model` (**without** `test-harness` in `[dependencies]`, so `KubeHarness`, `InMemoryApiServer`, and `tokio/test-util` never leak into production binaries). Its `LeaseElector` protocol state machine is verified in `[dev-dependencies]` using `cupeler-esr` (and `cupeler-k8s-model/test-harness` if needed).

---

## 4. Detailed Crate Specifications

### 4.1 `cupeler-esr` — Generic Bounded ESR Verifier & Explorer (`std`-only)

#### Modules
- `graph`: Transition graph primitives (`EdgeKind`, `EdgeRef`, `CheckEdge<E>`, `CheckNode<E>`, `CheckGraph<E>`, `ShortestPaths`, `Components`, iterative Tarjan SCC).
- `checker`: Full MIP-0003 §2.2 verification engine and violation reporting.
- `model`: `EsrModel` (for cloneable state with an explicit non-`Clone` `Context`) and `ReplayWorld` (for non-`Clone` harnesses with deterministic multi-threaded BFS expansion, generalizing `minkgw-model-check::search::World`).
- `explore`: Bounded state-space explorer, oracle memoization, and optional sleep-set partial-order reduction (POR).
- `hash`: Relocated primitive core of [`DeterministicHasher`](../crates/cupeler-core/src/hash.rs) (128-bit dual FNV-1a). Today `DeterministicHasher` implements `std::io::Write` only (not `std::hash::Hasher`) and includes `write_json(&serde_json::Value)` and `write_object_key(&ObjectKey)`. In `cupeler-esr::hash`, it retains **only** primitive byte/integer/string methods + `io::Write` + a **newly added `std::hash::Hasher` impl**; `write_json` and `write_object_key` move to a `DeterministicHasherExt` extension trait in `cupeler-k8s-model` (and temporarily live in a local `cupeler-core` extension trait during Phase 1).
- `scheduler`: Generic `WorkqueueScheduler<K>` modeling deduplicated dirty keys, per-key timer deadlines, error-backoff retries, `ControllerRestart` (flush local caches + trigger initial `LIST`), and configurable user/restart/fault/timer budgets.

#### Graph & Verification Properties
`cupeler-esr` upgrades the checker in [`esr_checker.rs`](../crates/cupeler-controller/src/esr_checker.rs) with `EdgeRef = (usize, usize)` (so parallel edges with identical debug labels remain uniquely replayable), `sleep_blocked: bool` (so POR-pruned stub nodes are never mistaken for resting places), and `StepOutcome { mutated_server: bool }` (or generic effect `E`).

For every reachable closed strongly connected component (resting place) in shortest-BFS-distance order, the checker verifies:

1. **Termination (no fairness assumption):** Every cycle of system steps lies inside a closed resting SCC and contains at least one `EdgeKind::SystemTimer` edge.
2. **Quietness (new vs. current `cupeler` checker):** No system edge inside a closed resting SCC mutates the server (`mutated_server == true`), catching steady-state timestamp-only or redundant `/status` rewrites even when the canonical observable stays constant.
   - **Digest abstraction requirement:** Quietness only fires when repeated steady-state mutations **close a cycle** inside a closed resting SCC. If `digest()` hashes raw monotonic `resourceVersion` integers or raw monotonic clock timestamps (`now_secs` / `lastTransitionTime`), every mutating rewrite lands on a brand-new state until `max_states` is exhausted (`Inconclusive`) instead of reporting `WriteLoop`. Models targeting `WriteLoop` detection **must** abstract unbounded counters:
     - hash `resourceVersion` as **per-object relative ranks** (`1..=k` across server storage, watch queues, and controller caches—preserving staleness/`409 Conflict` fidelity from MIP-0003 §2.4 while closing rewrite cycles),
     - omit wall-clock timestamps such as `lastTransitionTime` from `digest()` (while preserving them in `eq_without_rv_and_managed`), and
     - quotient `ManualClock` time in `digest()` to **relative deadline readiness / bounded buckets**, never raw monotonic `now_unix_secs`.
   - Note: `cupeler-controller`'s current [`esr_model.rs`](../crates/cupeler-controller/src/esr_model.rs) hashes raw `now_secs` in `Sim::digest` and raw `resourceVersion` values in stored JSON; migrating to relative RV ranks and deadline-relative clock quotienting in Phases 1–2 is required to unlock `WriteLoop` detection on `reconcile_cupel`.
3. **Stability:** All states inside a closed resting SCC produce the exact same canonical observable.
4. **Clean-Start Convergence:** Every member of a closed resting SCC matches the observable produced by starting a fresh controller on sanitized inputs (`prepare_clean_start` / `clean_start_observable`).
5. **Declarative Invariants:** Optional safety invariant checked eagerly on every explored state/transition and resting invariant checked on every state inside closed resting SCCs.

Outcomes distinguish verified convergence from inconclusive search exhaustion:

```rust
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EsrOutcome {
    Converged,
    Violations(Vec<EsrViolation>), // Livelock | WriteLoop | UnstableRestingPlace | InvariantViolation | OracleDivergence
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

`EsrModel` separates cloneable model state from a reusable, non-`Clone` execution `Context` (e.g., `()` for pure sync models, or `KubeHarness` for async `kube::Client` models so shared `Arc`/runtime handles are never accidentally cloned into state):

```rust
pub trait EsrModel: Clone {
    /// Non-cloned execution harness passed to `apply` and clean-start runs
    /// (e.g., `()` for sync port models or `KubeHarness` for async `kube::Client`).
    type Context;
    type Step: Clone + std::fmt::Debug;
    type Digest: Copy + Eq + std::hash::Hash;
    type Observable: Eq + std::fmt::Debug + std::fmt::Display;

    fn digest(&self) -> Self::Digest;
    fn observable(&self) -> Self::Observable;
    fn enabled(&self) -> Vec<Self::Step>;
    fn edge_kind(step: &Self::Step) -> EdgeKind;

    /// Applies `step` and reports whether the step mutated authoritative state
    /// (used for Quietness / `WriteLoop` checks).
    fn apply(&mut self, ctx: &mut Self::Context, step: &Self::Step) -> StepOutcome;

    /// Returns a fresh controller state started from sanitized inputs of `self`.
    fn prepare_clean_start(&self) -> Self;

    /// Optional invariant checked on every state in a closed resting SCC.
    fn check_resting_invariant(&self) -> Option<String> { None }

    /// Optional invariant checked eagerly on every reached state.
    fn check_safety_invariant(&self) -> Option<String> { None }
}

/// Convenience wrapper for `EsrModel<Context = ()>`.
pub fn explore_model<M: EsrModel<Context = ()>>(initial: M, cfg: ExploreConfig) -> EsrReport { /* ... */ }
/// Full entry point for models requiring a non-`Clone` harness context.
pub fn explore_model_with_context<M: EsrModel>(
    initial: M,
    ctx: &mut M::Context,
    cfg: ExploreConfig,
) -> EsrReport { /* ... */ }
```

`ReplayWorld` supports non-`Clone` harnesses (generalizing `minkgw-model-check::search::World`) and carries full observable, optional oracle, and invariant hooks:

```rust
pub trait ReplayWorld: Sync {
    type Harness;
    type Key: Clone + std::fmt::Debug + Eq + std::hash::Hash + Send + Sync;
    type Step: Clone + std::fmt::Debug + PartialEq + Send + Sync;
    type Effect: Clone + std::fmt::Debug + PartialEq + Send;
    type Observable: Eq + std::fmt::Debug + std::fmt::Display;

    fn name(&self) -> &'static str;
    fn max_states(&self) -> usize;
    fn start(&self) -> Result<Self::Harness, Inconclusive>;
    fn key(harness: &Self::Harness) -> Self::Key;
    fn observable(harness: &Self::Harness) -> Self::Observable;
    fn apply(harness: &mut Self::Harness, step: &Self::Step) -> Result<Self::Effect, Inconclusive>;
    fn enabled(&self, prefix: &[Self::Step], key: &Self::Key) -> Result<Vec<Self::Step>, Inconclusive>;
    fn edge_kind(step: &Self::Step) -> EdgeKind;
    fn mutated_server(effect: &Self::Effect) -> bool;

    /// Returns the expected clean-start observable for `harness`, or `None` for
    /// non-controller worlds (e.g., dataplane/protocol models) that check
    /// Termination, Quietness, Stability, and invariants without a clean-start oracle.
    fn clean_start_observable(&self, _harness: &Self::Harness) -> Option<Self::Observable> { None }

    fn check_resting_invariant(_harness: &Self::Harness) -> Option<String> { None }
    fn check_safety_invariant(_harness: &Self::Harness) -> Option<String> { None }
}
```

`ExploreConfig` configures `max_states`, `oracle_max_steps`, and `reduction: ReductionMode::{Full, SleepSet}`. Oracle evaluations are memoized by `fresh.digest()` (matching `explore_with_states` in `esr_model.rs`). When `SleepSet` is enabled, callers supply an independence predicate whose co-enabled pairs are checked at runtime for soundness.

---

### 4.2 `cupeler-k8s-model` — In-Memory Kubernetes API Server, Canonicalization & `kube::Client` Transport

#### Shared Primitives (default features; zero async deps)
- **Library-owned K8s Model Types:** `GvrSelector`, `ObjectKey`, `StoredObject`, `ClusterSnapshot`, `OwnerRefSummary`, `FieldPathSegment`, `ListKeyScalar`, `StatusStripRule`, `StatusStripKind`, and `IgnorePathRule`. These are distinct from `cupeler-types`'s CRD wire structs (keeping `cupeler.org/v1alpha1` schema ownership inside `cupeler-types`, with `From` conversions in `cupeler-core`).
- **Path & Ignore-Rule Module (`paths`):** Splits generic JSON/FieldsV1 path helpers out of [`ownership.rs`](../crates/cupeler-core/src/ownership.rs) (2,061 lines)—specifically `ParsedIgnorePathRule`, `parse_ignore_path`, `parse_ignore_rules`, `remove_ignored_path`, `match_ignore_path`, `get_path`, and `get_managed_path`—while leaving `CupelSpec`/`ChildSelector` ownership logic in `cupeler-core`.
- **Two Distinct Equality / Canonicalization Modes:**
  - `canonicalize_value(v, &CanonicalizeOptions)` / `canonicalize_status` (for ESR **observables**): replaces `canonical.rs`'s cupeler-specific `is_provisioned_child: bool` parameter with `CanonicalizeOptions { strip_generated_identity: bool, extra_status_keys: Vec<String>, ignore_rules: Vec<ParsedIgnorePathRule> }`. Strips `resourceVersion`, `managedFields`, `selfLink`, condition timestamps (`lastTransitionTime`, etc.), and normalizes absent vs. empty root `status` / slices.
  - `eq_without_rv_and_managed` (for API **write no-op detection**): ignores *only* `resourceVersion` and `managedFields`, explicitly **preserving** `lastTransitionTime` so `cupeler-esr`'s Quietness check catches timestamp-only write loops.
- **Hasher Extension Trait (`hash_ext`):** `DeterministicHasherExt` extending `cupeler_esr::hash::DeterministicHasher` with `write_json(&serde_json::Value)` and `write_object_key(&ObjectKey)`.
- **Oracle Sanitization Helpers:** `StatusStripRule` (`StatusStripKind::{WholeStatus, SharedSliceByField}`), `RecoveryEvidence` metadata-shell retention (MIP-0003 §2.3), and generic `clean_cluster_for_oracle`.
- **Injectable Clock:** `Clock` trait (`now_unix_secs`, `now_rfc3339`) with `SystemClock` and deterministic `ManualClock`, unifying `ClockFn` ([`kube_port/mod.rs`](../crates/cupeler-controller/src/kube_port/mod.rs)) and `TimestampClockFn` ([`leader.rs`](../crates/cupeler-controller/src/leader.rs)).

#### In-Memory API Server (`api_server`)
`InMemoryApiServer` stores Kubernetes objects as canonical JSON indexed by `ObjectKey` and models the exact API server behaviors controllers rely on:

- **Optimistic concurrency, `generation` & subresource isolation:** Monotonic `resourceVersion` counter, deterministic UIDs and per-key incarnation tracking, and `409 Conflict` / `404 NotFound` / `409 AlreadyExists`. For resources with a `/status` subresource:
  - `metadata.generation` increments **only on changes outside `.metadata` and `.status`** (e.g., `.spec`, `.data`, `.rules`). Label, annotation, and finalizer patches never bump `generation`.
  - Main-resource writes ignore `.status` in the request payload (preserving existing `.status`), and `/status` writes ignore all non-`.status` fields (preserving `.spec` and `.metadata` other than `resourceVersion` CAS checks).
- **REST operations & subresources:** `GET`, `LIST` (with label/field selector filtering and pagination tokens), `POST`, `PUT`, `PATCH` (MergePatch, **JSONPatch including RFC 6902 `test` preconditions** so `kube::runtime::finalizer::finalizer` runs unmodified), `DELETE` (with `uid` / `resourceVersion` preconditions), `/status`, and `/scale`. For Server-Side Apply (`Patch::Apply`), see Section 9 Q5: if enabled in `0.1.0`, lists default to atomic with an explicit per-GVR list-map-key registry (`x-kubernetes-list-type`/`x-kubernetes-list-map-keys` or built-in overrides) and **fail loudly** on any SSA write touching an unregistered non-atomic list.
- **Deletion & GC semantics:** Split foreground delete (`metadata.deletionTimestamp` set when finalizers are non-empty; immediate removal once finalizers clear) and an optional explicit `gc_orphaned_objects()` step modeling asynchronous ownerReference garbage collection.
- **Watches & relists:** Per-GVR `VecDeque<WatchDelta>` streams with `enqueue_initial_list()` simulating controller restart relists.
- **Impersonation / RBAC hook:** Optional `Impersonate-User` policy callback so tests can verify least-privilege or target-SA-bounded mutations (`403 Forbidden`).
- **Write ledger, concurrency check & fault injection:** Records `last_writes: Vec<(ObjectKey, Option<String>)>` and `mutated_server: bool` per step. Tracks in-flight mutating requests so concurrent fan-out writes within a single reconcile are detected and reported (never silently dropped; Section 9 Q4). Supports pluggable `ApiFault` injection (`500 InternalError`, `429 TooManyRequests`, `409 Conflict`, `403 Forbidden`, Nth-write countdowns, and sticky faults).
- **Rank-abstracted state digest:** `digest_with_rv_ranks(&mut DeterministicHasher, &RvRankTable)` collects all `resourceVersion` values present across server storage, pending watch queues, and caller caches per `ObjectKey`, hashes **relative ranks (`1..=k`)** instead of absolute counters, includes `managedFields` and watch queues, and **omits** `lastTransitionTime` so steady-state write loops close a resting cycle while staleness/`409 Conflict` states stay distinct (MIP-0003 §2.4). Cross-object `LIST`/`WATCH` RV comparisons are tracked as an open design question in Section 9 Q8.

#### `kube::Client` Transport & Value-Ownership Rule (`test-harness` feature)
Because `EsrModel::apply` operates on cloned states (`let mut next = states[id].clone(); next.apply(&mut ctx, &step)`), **model states must own both `InMemoryApiServer` and any `StepReplay` record by value** and must **never** hold `Arc<Mutex<InMemoryApiServer>>`, replay cursors, or a `kube::Client` bound to a shared slot inside the cloned state (otherwise `Clone` is shallow and mutating `next` silently corrupts every previously explored state).

`cupeler-k8s-model` enforces this through a non-`Clone` `KubeHarness` passed as `EsrModel::Context`:

```rust
/// Per-state record/replay log for `TransportMode::Step`.
/// Owned by the cloned model state (and hashed into `digest()`), NEVER by `KubeHarness`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct StepReplay {
    pub recorded: Vec<RecordedResponse>,
}

pub enum StepRun<R> {
    Finished(R),
    /// Paused before sending the next unrecorded request after capturing one
    /// live request/response (or before the first request). Caller stores
    /// `next_replay` inside its cloned model state.
    Paused(StepReplay),
}

pub enum TransportMode {
    /// Execute an entire async reconcile against the server as one model step.
    Atomic,
    /// Record/replay and pause at each individual HTTP request so the explorer
    /// can interleave competing watches, writes, restarts, or faults mid-reconcile.
    Step { replay: StepReplay },
}

/// Non-`Clone` execution harness passed as `EsrModel::Context` (dev-only `test-harness` feature).
/// Owns a plain `current_thread` Tokio runtime (`rt`, required by `kube::Client::new`'s
/// internal `tower::buffer::Buffer` worker task). Paused time (`start_paused(true)`)
/// is gated behind the separate opt-in `paused-time` feature (`tokio/test-util`).
pub struct KubeHarness {
    rt: tokio::runtime::Runtime,
    slot: Arc<Mutex<Option<InMemoryApiServer>>>,
    mode: Arc<Mutex<ActiveTransport>>,
    client: kube::Client,
}

impl KubeHarness {
    pub fn new(default_ns: impl Into<String>) -> Self { /* plain current_thread runtime */ }

    /// Moves `server` into `self.slot` for `f` in `Atomic` mode and restores it
    /// via a `Drop` guard (even on panic). `debug_assert!`s an empty slot on
    /// entry and exit so state aliasing cannot occur silently.
    pub fn run_atomic<F, Fut, R>(&mut self, server: &mut InMemoryApiServer, f: F) -> R
    where
        F: FnOnce(kube::Client) -> Fut,
        Fut: std::future::Future<Output = R>,
    { /* std::mem::take -> block_on -> restore on drop */ }

    /// Advances a reconcile by one HTTP boundary in `Step` mode: replays
    /// `replay.recorded` without mutating `server`, executes the next request
    /// live once and records its response, then fires `pause_notify.notify_one()`
    /// on the following request. Inside `self.rt.block_on`, races `f` against
    /// `pause_notify.notified()` with `tokio::select! { biased; ... }`: on
    /// pause, `select!` **drops the reconcile future immediately**, the `Drop`
    /// guard restores `server`, and `StepRun::Paused(next_replay)` is returned
    /// so the caller persists it in its cloned model state.
    pub fn run_step<F, Fut, R>(
        &mut self,
        server: &mut InMemoryApiServer,
        replay: &StepReplay,
        f: F,
    ) -> StepRun<R>
    where
        F: FnOnce(kube::Client) -> Fut,
        Fut: std::future::Future<Output = R>,
    { /* std::mem::take -> block_on(select!) -> restore on drop */ }
}
```

**Determinism note for `tower::buffer::Buffer`:** `kube::Client::new` (`kube-client 5.3`) wraps the service in `tower::buffer::Buffer::new(service, 1024)`. On a `current_thread` runtime with sequential `.await` calls, at most one request is in flight at a time, so `Buffer` acts as a strictly ordered 1-deep FIFO pass-through. If a reconciler issues concurrent in-flight calls (e.g., `tokio::join!`), arrival order at the `Buffer` worker follows deterministic single-threaded poll order rather than enumerating all permutations; `InMemoryApiServer` flags concurrent in-flight mutating writes so that gap is never silent (see Section 9, Q4).

Using the same `kube::Client` type in production and in ESR tests eliminates the need for handwritten domain port traits (`ClusterPort`) for new controllers. Note that in `cupeler` itself, `run_sync_on_handle` lives in [`crates/cupeler-sandbox/src/kube_backend.rs`](../crates/cupeler-sandbox/src/kube_backend.rs) and is shared by both `KubeSandboxBackend` (sync `SandboxBackend`) and `KubeClusterPort` (sync `ClusterPort`), so retiring `run_sync_on_handle` also requires deciding whether `SandboxBackend` becomes async (Section 9, Q2).

---

### 4.3 `cupeler-kube-runtime` — Production HA Runtime & ESR-Safe Controller Building Blocks

Extracts the generic production runtime already hardened in `cupeler/cupeler` PRs #6 and #7 and adds small combinators for ESR-safe controller patterns:

- **Leader Election & Client-Side Epoch Write-Gating** (from [`leader.rs`](../crates/cupeler-controller/src/leader.rs) and [`runtime.rs`](../crates/cupeler-controller/src/runtime.rs)):
  - `LeaseElector`, `LeaderConfig`, `default_lease_identity_from_env`.
  - Public API design for `LeadershipEpoch`, `ActiveEpochSlot`, `LeadershipLostError`, and `epoch_guarded_kube_client(client, epoch_slot)` (all three epoch types/functions are `pub(crate)` in `runtime.rs` today and need clean public ergonomics such as opaque `EpochGuard` / `LeaderHandle` types, not just a file move).
  - **Scope & limits:** `epoch_guarded_kube_client` checks `epoch_slot.is_active()` before dispatching mutating HTTP methods (`POST`/`PUT`/`PATCH`/`DELETE`), **narrowing** the stale-leader window after local leadership loss. It is **client-side write-gating, not true server-side fencing**: a request that passes the check can still reach `kube-apiserver` after lease handover (e.g., after a GC/scheduling pause or network delay) because `kube-apiserver` does not validate lease epochs. Optimistic concurrency (`resourceVersion` / `uid` / `generation` preconditions) remains the true server-side defense against stale writes.
  - Self-verification: `LeaseElector`'s acquire/renew/conflict/expiry/release protocol is model-checked with `cupeler-esr` (closing MIP-0003 Gap 5).
- **Observability, Logging & Strict Manifest Validation** (from [`http_server.rs`](../crates/cupeler-controller/src/http_server.rs), [`logging.rs`](../crates/cupeler-controller/src/logging.rs), and [`cli.rs`](../crates/cupeler/src/cli.rs)):
  - Zero-dependency HTTP/1.1 `/healthz`, `/readyz` (leader-synced + healthy-standby semantics), and Prometheus `/metrics` server (`spawn_http_server`) with extensible metric registry hooks.
  - `init_logging` / `init_logging_with_filter` for structured JSON or text logs.
  - `StrictYamlValidator` (generalizing `TrackingDeserializer` to catch unknown fields and exact dotted error paths for any `serde::Deserialize` CRD type).
- **ESR-Safe Reconciler Combinators:**
  - `ReconcileOutcome` (`AwaitChange | RequeueImmediate | RequeueAfter(Duration)`) with `From<ReconcileOutcome> for kube::runtime::controller::Action`.
  - **Finalizers (`run_finalizer` adapter over `kube::runtime::finalizer::finalizer`):** `kube-runtime 5.3` already ships `kube::runtime::finalizer::finalizer`, which handles add, cleanup, and remove using JSON-Patch `test` preconditions. Rather than re-implementing that state machine, `cupeler-kube-runtime` recommends calling it directly and provides only a thin `run_finalizer` adapter mapping outcomes into `ReconcileOutcome` (plus an optional `RvFinalizerPatcher` only for controllers that require strict `resourceVersion` CAS on finalizer updates).
  - **`StatusPatcher` (apimachinery `SetStatusCondition` contract):** Callers compute logical desired status/conditions (`type_`, `status`, `reason`, `message`, `observed_generation`) **without** pre-stamping `lastTransitionTime`. `StatusPatcher::replace_if_changed` merges desired conditions against `obj.status.conditions`, **copying `lastTransitionTime` from the existing matching condition whenever `status` is unchanged** (stamping `clock.now_rfc3339()` only when inserting a new condition or when `status` transitions), and then compares full desired vs. live status with `eq_without_rv_and_managed` so unchanged reconciles issue **zero** `/status` writes.
  - `WriteAheadIntent`: lightweight conventions/helpers for persisting durable intent and receipt fields (e.g., restart/fence/attempt receipts) on CR `.status` or annotations prior to mutating external objects.
  - `ControllerRunner`: generic `kube::runtime::Controller` bootstrap wiring `LeaseElector`, client-side epoch write-gating, `/healthz`+`/readyz`+`/metrics`, graceful `SIGTERM`/`SIGINT` drain, and an opt-in `spawn_blocking` adapter for legacy synchronous reconcilers during migration.

---

### 4.4 Optional Phase 4 Crate: `cupeler-kine-harness` (Tier-3 Real-`apiserver` Integration Oracle)

`cupeler-sandbox` already contains a pure-Rust ephemeral ECDSA P-256 PKI generator ([`pki.rs`](../crates/cupeler-sandbox/src/pki.rs)), direct `k3s-io/kine` SQLite pre-seeder preserving parent `uid` and `generation` ([`kine.rs`](../crates/cupeler-sandbox/src/kine.rs)), and environment `.status` replay logic ([`replay.rs`](../crates/cupeler-sandbox/src/replay.rs)).

In Phase 4, decoupling those helpers from `cupeler.org/*` namespace annotations enables an optional `cupeler-kine-harness` dev-dependency so Rust controllers can execute live `kine` + `kube-apiserver` clean-start oracle checks inside `cargo test --ignored` / integration CI jobs—bridging Tier-2 bounded in-memory ESR checks and Tier-3 production `cupeler run` assays.

---

## 5. End-to-End Developer Experience Example

A downstream controller author writes standard `async` `kube-rs` code using `kube::Api<T>`, `kube::runtime::finalizer::finalizer` (via `run_finalizer`), and `StatusPatcher`, then tests it with `cupeler-k8s-model` (server owned by value + `KubeHarness` context) and `cupeler-esr`:

```rust
// Production reconciler: idiomatic async kube-rs, no custom port trait required.
pub async fn reconcile_widget(
    obj: Arc<Widget>,
    client: kube::Client,
    clock: &dyn cupeler_k8s_model::Clock,
) -> Result<ReconcileOutcome, WidgetError> {
    let api: Api<Widget> = Api::namespaced(client.clone(), &obj.namespace().unwrap());

    // Thin adapter around `kube::runtime::finalizer::finalizer` (JSON-Patch `test` preconditions).
    run_finalizer(&api, "widgets.example.org/finalizer", obj, |event| async move {
        match event {
            Event::Apply(w) => {
                apply_child_configmap(&client, &build_child_configmap(&w)).await?;

                // Logical conditions only: omit `lastTransitionTime`.
                // `StatusPatcher` preserves `lastTransitionTime` when `condition.status`
                // is unchanged (stamping `clock` only on transitions) and suppresses
                // no-op `/status` writes via `eq_without_rv_and_managed`.
                let desired_status = compute_status(&w);
                StatusPatcher::new(clock)
                    .replace_if_changed(&api, &w, desired_status)
                    .await?;
                Ok(ReconcileOutcome::AwaitChange)
            }
            Event::Cleanup(w) => {
                cleanup_child_configmap(&client, &w).await?;
                Ok(ReconcileOutcome::AwaitChange)
            }
        }
    })
    .await
}

// Bounded ESR check: compiled out under `cargo coverage` per MIP-0003 §6.1.
#[cfg(all(test, not(coverage)))]
mod esr_tests {
    use cupeler_esr::{ExploreConfig, explore_model_with_context};
    use cupeler_k8s_model::{InMemoryApiServer, KubeHarness, StatusStripRule, TransportMode};

    #[test]
    fn widget_reconciler_converges() {
        // `WidgetWorld` owns `InMemoryApiServer` by value (never `Arc<Mutex<_>>` or `kube::Client`),
        // and stores logical clock deadline state (not raw `now_unix_secs`) in `digest()`.
        let initial = WidgetWorld::new(
            InMemoryApiServer::new(),
            TransportMode::Atomic,
            vec![StatusStripRule::whole_status(widget_gvr())],
        );
        let mut harness = KubeHarness::new("default");

        let report = explore_model_with_context(
            initial,
            &mut harness,
            ExploreConfig {
                max_states: 20_000,
                ..ExploreConfig::default()
            },
        );
        report.assert_converges();
    }
}
```

In production, `ControllerRunner` supplies the epoch-gated `kube::Client` and `SystemClock`. In ESR tests, `KubeHarness::run_atomic` (or `run_step` with per-state `StepReplay`) lends each state's owned `InMemoryApiServer` into the exact same `kube::Client` parameter slot—zero duplicate reconciler logic, zero shallow-`Clone` aliasing, and zero sync/async bridging.

---

## 6. Abstraction-Gap & Failure-Mode Matrix

| Component / Gap | Model Assumption (`cupeler-esr` + `cupeler-k8s-model`) | Production Reality (`kube-apiserver` + `kube-runtime` + `tokio`) | Mitigation |
| --- | --- | --- | --- |
| **API Server Semantics** | `InMemoryApiServer` enforces RV CAS, spec-only `generation` bumps, main/`/status` field isolation, split finalizers, JSON-Patch `test`, optional fail-closed SSA (atomic lists by default + explicit per-GVR list-map keys; Section 9 Q5), and optional ownerRef GC. | Real `kube-apiserver` adds admission webhooks, CEL validation/defaults, OpenAPI structural pruning, and etcd watch compaction. | Document exact modeled subset; fail loudly on unregistered non-atomic SSA lists; keep integration tests + optional `cupeler-kine-harness` / live `cupeler run` oracle to catch webhook/CEL/schema gaps. |
| **Reconcile Atomicity** | `TransportMode::Atomic` runs one `async` reconcile to completion between model steps; `TransportMode::Step` pauses sequentially at each request through `Buffer` (dropping the paused future via `select!` and keeping `StepReplay` in cloned state). | Concurrent watches, user writes, or restarts interleave between HTTP calls inside a single reconcile; concurrent `tokio::join!` calls race on the wire. | Enable `TransportMode::Step` on high-risk multi-write flows; flag concurrent in-flight mutating writes explicitly; use RV/UID preconditions and `WriteAheadIntent`. |
| **Clock, Lease Expiry & Stale Leaders** | `ManualClock` advances only on explicit timer/expiry steps; `digest()` quotients time to relative deadline readiness. | Real nodes experience clock skew, GC/scheduling pauses, and network delays. A write passing `epoch_slot.is_active()` can still reach `kube-apiserver` after lease handover because the apiserver does not check lease epochs. | Enforce `lease > renew > retry` in `LeaderConfig::validate()`; treat `epoch_guarded_kube_client` strictly as client-side stale-window reduction; rely on **optimistic concurrency (`resourceVersion` / `uid` / `generation` preconditions)** as the real server-side defense. |
| **Scheduler & Concurrency** | `WorkqueueScheduler` runs one key per step with deterministic FIFO/set deduplication and restart relists. | `kube::runtime::Controller` runs concurrent workers (`concurrency >= 1`), reflector bookmarks, and periodic relists. | Keep controller state strictly in cluster objects; test single-key and cross-key interference scenarios explicitly. |
| **Bounded State Space** | Finite budgets (`user`, `restart`, `fault`, `timer`) and `max_states` cap. | Unbounded live cluster timeline. | Hitting `max_states` returns `EsrOutcome::Inconclusive` and fails CI loudly; pair with unit tests on unverified code and live runtime assays. |

---

## 7. CI, Coverage & Verification Strategy

- **Library crates are unverified production/test-library code:** `cupeler-esr`, `cupeler-k8s-model`, and `cupeler-kube-runtime` must all pass:
  - `#![forbid(unsafe_code)]`, MSRV (`rust-version = "1.100.1"`, Edition 2024), and `cargo clippy --workspace --all-targets --all-features -- -D warnings`.
  - Workspace line coverage gate (`cargo coverage`, `>= 85%`).
  - `cargo test --workspace --doc --all-features` and `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features`.
- **Downstream ESR suites stay coverage-friendly:** Scenario modules continue using `#[cfg(all(test, not(coverage)))]`, supporting both single-gate `cargo coverage` and the split `cargo coverage` / `cargo coverage-verified` workflow proposed in [`cupeler/cupeler#9`](https://github.com/cupeler/cupeler/pull/9) (following MIP-0003 §6.1).
- **Mandatory mutation tests & collision checks:**
  - `cupeler-esr` tests each violation class directly on synthetic graphs and mutant models: `Livelock` (non-timer cycle and cycle with exit), `WriteLoop` (both synthetic graph **and** an end-to-end explorer run on `InMemoryApiServer` + `ManualClock` where a timestamp-only status rewrite closes a resting cycle and reports `WriteLoop` rather than `Inconclusive`), `UnstableRestingPlace`, `InvariantViolation`, `OracleDivergence` (including non-representative SCC members), `Inconclusive`, and `sleep_blocked` stub exclusion.
  - Optional test/debug-mode **digest collision check** (Section 9 Q3): when two explored states share a digest, compare full `Debug`/serialized dumps (after declared abstractions) and panic if they differ, plus a mutation test that deliberately omits a state field from `digest()`.
  - `cupeler-k8s-model` tests RV/UID conflicts, **spec-only `generation` bumps** (label/annotation/finalizer patches leave `generation` unchanged), **main vs. `/status` endpoint field isolation**, split `deletionTimestamp` finalizers, **JSON-Patch `test` preconditions** (with `kube::runtime::finalizer::finalizer`), `eq_without_rv_and_managed` preserving `lastTransitionTime`, `digest_with_rv_ranks` closing rewrite cycles, watch relist replay, `ApiFault` countdowns, `TransportMode::Step` interleaving (including `StepReplay` isolation across branches and `select!` future drop on pause), concurrent in-flight write detection, and **state-isolation / aliasing checks** proving cloning a model and mutating the clone through `KubeHarness::run_atomic` / `run_step` never alters the original state's server, replay record, or digest.

---

## 8. Phased Implementation & Migration Plan

| Phase | Deliverable | Exit Criteria |
| --- | --- | --- |
| **Phase 1: `cupeler-esr`** | Create `crates/cupeler-esr` (`std`-only) containing `graph`, `checker` (adding `WriteLoop`, `EdgeRef`, `sleep_blocked`), `model` (`EsrModel` with `Context`, `ReplayWorld` with observable/oracle/invariants), `explore`, `hash` (primitive `DeterministicHasher` + new `std::hash::Hasher` impl), and `scheduler`. Add direct `cupeler-core -> cupeler-esr` dependency, re-export `cupeler_esr::hash::DeterministicHasher` from `cupeler-core::hash` (keeping `write_json`/`write_object_key` in a temporary `cupeler-core` extension trait until Phase 2), and migrate [`esr_model.rs`](../crates/cupeler-controller/src/esr_model.rs) (switching `Sim::digest` to relative RV ranks + deadline-relative clock quotienting for `WriteLoop`). | Zero lost ESR scenarios in `cupeler-controller`; `cupeler-esr` passes `>= 85%` coverage and mutation tests with zero external dependencies. |
| **Phase 2: `cupeler-k8s-model`** | Create `crates/cupeler-k8s-model` with production-safe default features (library-owned `GvrSelector`, `ObjectKey`, `StoredObject`, `ClusterSnapshot`, `FieldPathSegment`, `StatusStripRule`, `StatusStripKind`, `IgnorePathRule`; `paths` split out of `ownership.rs`; `canonical` refactored to `CanonicalizeOptions`; `eq_without_rv_and_managed`; `DeterministicHasherExt`; `Clock`) plus dev-only `test-harness` (`tokio` `rt`/`sync`/`macros`, `InMemoryApiServer` with spec-only `generation`, `/status` isolation, JSON-Patch `test`, concurrent-write detection, `digest_with_rv_ranks`, `KubeHarness`, `StepReplay`, `TransportMode::{Atomic, Step}`) and optional `paused-time` (`tokio/test-util`, off by default). Keep `cupeler-types` owning `Cupel` CRD wire types with `From` conversions in `cupeler-core`. | `cupeler-core` remains async/TLS-free; `cupeler-kube-runtime` never enables `test-harness` in `[dependencies]`; `cupeler-types` has zero dependency on `cupeler-k8s-model` and `deploy_crd_matches_generated_cupel_crd_exactly` stays green; `InMemoryApiServer` passes CAS/GC/JSON-Patch/`StepReplay`/aliasing/end-to-end `WriteLoop` tests and drives a real `kube::Api<T>` client. |
| **Phase 3: `cupeler-kube-runtime`** | Create `crates/cupeler-kube-runtime` extracting `LeaseElector`, public API wrappers for `LeadershipEpoch` / `ActiveEpochSlot` / `epoch_guarded_kube_client` (currently `pub(crate)` in `runtime.rs`), `spawn_http_server`, `init_logging`, and `StrictYamlValidator`; add `run_finalizer` (wrapping `kube::runtime::finalizer::finalizer`), `StatusPatcher` (preserving `lastTransitionTime` on unchanged condition status), `WriteAheadIntent`, and `ControllerRunner`. Migrate [`runtime.rs`](../crates/cupeler-controller/src/runtime.rs), [`leader.rs`](../crates/cupeler-controller/src/leader.rs), and [`cli.rs`](../crates/cupeler/src/cli.rs). | `LeaseElector` protocol verified with `cupeler-esr` (closing MIP-0003 Gap 5); existing `live_e2e.rs` HA failover and probe/metrics tests pass unchanged. |
| **Phase 4: Dogfooding, Tier-3 Harness & `0.1.0` Publication** | Decouple optional `cupeler-kine-harness` from `cupeler-sandbox`. Prototype adoption in `minkgw/minkgw` (retiring duplicate `minkgw-model-check` / `api_server.rs` / `leader_election` plumbing). Complete public API audit, semver docs, and publish `0.1.0` crates. | At least two distinct verified Rust controllers (`cupeler` and `minkgw`) share the crates cleanly with no forked ESR checker or in-memory K8s transport. |

---

## 9. Open Questions & Decisions for Review

1. **Crate naming:** Should the reusable crates carry the `cupeler-` prefix (`cupeler-esr`, `cupeler-k8s-model`, `cupeler-kube-runtime`), or neutral names?
   - *Current recommendation:* Keep `cupeler-*` while workspace-only (renaming is free before publish). Pick final names before `0.1.0` publication and **avoid bare `kube-*` prefixes** so they are not confused with official `kube-rs` crates (`kube-client`, `kube-runtime`, `kube-derive`).
2. **`cupeler-controller` long-term port strategy:** Should `reconcile_cupel` stay on its synchronous 19-method [`ClusterPort`](../crates/cupeler-controller/src/port.rs) or migrate to `async` `kube::Api` over `cupeler-k8s-model` (retiring `InMemoryCluster` and `KubeClusterPort`)? Note that `run_sync_on_handle` lives in [`cupeler-sandbox/src/kube_backend.rs`](../crates/cupeler-sandbox/src/kube_backend.rs) and is also used by `KubeSandboxBackend`, so retiring the sync/async bridge completely would additionally require making `SandboxBackend` async.
   - *Current recommendation:* Keep `reconcile_cupel` on `ClusterPort` for this CIP (adopting `cupeler-esr` and `cupeler-kube-runtime` only) and defer any staged async migration (`ClusterPort` + `SandboxBackend`) to a follow-up CIP after Phase 2 dogfooding.
3. **State-digest ergonomics:** Is manual `DeterministicHasher` implementation acceptable for `EsrModel::digest`, or should we plan an optional `#[derive(EsrDigest)]` proc-macro crate (`cupeler-esr-derive`)?
   - *Current recommendation:* Skip a proc-macro crate for `0.1.0`. Because `DeterministicHasher` implements `std::hash::Hasher`, plain-data state already works with `#[derive(Hash)]`, while abstracted fields (RV ranks, clock buckets) need manual handling regardless. Pair this with a test/debug-mode digest collision check and field-omission mutation tests (Section 7).
4. **Concurrent in-flight requests inside one `async` reconcile:** Because `kube::Client::new` (`kube-client 5.3`) wraps the service in `tower::buffer::Buffer::new(service, 1024)` (calling `tokio::spawn`), a hand-rolled no-op-waker loop cannot drive `kube::Client`—`KubeHarness` uses a plain `current_thread` Tokio runtime (`test-harness` feature). Is deterministic single-threaded poll order sufficient for concurrent calls (e.g., `tokio::join!`)?
   - *Current recommendation:* Single-threaded poll order is sufficient for `0.1.0`, and we should **not** add a bufferless request-trait seam. Verified against both repos: `cupeler`'s `kube_port` writes are sequential merge patches, and `minkgw/minkgw`'s `join!`/`try_join!` sites are in shutdown/prune/promotion/dataplane loops rather than concurrent mutating controller reconciles. `InMemoryApiServer` still detects and reports concurrent in-flight mutating requests so the gap is never silent; if permutation exploration is ever needed, `tower::buffer::Buffer` returns response futures polled by the caller, so permit-based ordering can live directly inside the in-memory `Service`.
5. **SSA fidelity ceiling in `InMemoryApiServer`:** Should `0.1.0` omit Server-Side Apply (`Patch::Apply`), or support fail-closed SSA with per-GVR list-map keys?
   - *Empirical note:* On `main`, `cupeler` uses `Patch::Merge` exclusively (no `Patch::Apply`), whereas **`minkgw/minkgw` *does* reconcile with `Patch::Apply` (SSA)** across `backend_tls_policy.rs`, `provisioner.rs`, `service_lifecycle.rs`, `status.rs`, and `tls_policy.rs`.
   - *Options:* (a) Omit SSA in `0.1.0` and add it in Phase 4 when dogfooding `minkgw`, or (b) include fail-closed SSA from Phase 2: lists default to atomic, list-map keys come from an explicit per-GVR registry (`x-kubernetes-list-type`/`x-kubernetes-list-map-keys` or built-in overrides), and applying to an unregistered non-atomic list fails loudly.
6. **Repository lifecycle:** Should the crates stay inside `cupeler/cupeler` through `0.1.0` dogfooding on `cupeler` and `minkgw`?
   - *Current recommendation:* Yes—keep all crates in `cupeler/cupeler` through `0.1.0` so API changes, tests, and CI move in single atomic PRs. Split `cupeler-esr` out first if an external adopter later needs an independent release cadence or MSRV.
7. **MSRV and semver policy for published library crates:** The workspace currently pins `rust-version = "1.100.1"` (Edition 2024). Before external adopters take dependencies, define the rolling MSRV support policy (e.g., `N` vs. `N-2` stable releases) and `0.x` semver expectations for `cupeler-esr`, `cupeler-k8s-model`, and `cupeler-kube-runtime`.
8. **Cross-object `resourceVersion` ordering for `LIST`/`WATCH`:** Per-object RV rank abstraction (`digest_with_rv_ranks`) is sound for single-object optimistic concurrency (`409 Conflict`), whereas `LIST`/`WATCH` `resourceVersion` arguments compare *across* objects. Decide whether `InMemoryApiServer` needs global or per-GVR relative RV ordering for RV-filtered `LIST`/`WATCH`, or whether per-object ranks suffice when modeled watches consume per-GVR `WatchDelta` queues and `enqueue_initial_list`.

---

## References

- [`docs/architecture.md`](architecture.md) — `cupeler` six-stage pipeline, `kine` pre-seeding, and self-verification design.
- [`docs/cupeler-phase3-notes.md`](cupeler-phase3-notes.md) — `cupeler run` runtime, `LeaseElector`, and write-gating implementation notes.
- [`docs/cupeler-phase4-notes.md`](cupeler-phase4-notes.md) — Production manifests, RBAC hardening, and live-loop E2E suite.
- Anvil: *Verifying Liveness Properties of Kubernetes Controllers*, OSDI 2024.
- MIP-0003: [`minkgw/minkgw` `docs/mip-0003-verification.md`](https://github.com/minkgw/minkgw/blob/main/docs/mip-0003-verification.md) ([`minkgw/minkgw#50`](https://github.com/minkgw/minkgw/pull/50)) — Bounded ESR verification for Rust Kubernetes controllers.
- MIP-0004: [`minkgw/minkgw` `docs/mip-0004-dp-verification.md`](https://github.com/minkgw/minkgw/blob/main/docs/mip-0004-dp-verification.md) — Shared `minkgw-model-check` graph & replay-search routines.
- `cupeler/cupeler` PRs: [`#4`](https://github.com/cupeler/cupeler/pull/4) (`KubeSandboxBackend`), [`#5`](https://github.com/cupeler/cupeler/pull/5) (`KubeClusterPort`), [`#6`](https://github.com/cupeler/cupeler/pull/6) (`cupeler run` & `LeaseElector`), [`#7`](https://github.com/cupeler/cupeler/pull/7) (`deploy/` & `live_e2e.rs`), [`#9`](https://github.com/cupeler/cupeler/pull/9) (split coverage gates & expanded ESR model).
- [`kube-rs`](https://github.com/kube-rs/kube) — Idiomatic Rust Kubernetes client and controller runtime (including `kube::runtime::finalizer::finalizer`).
- [`stateright`](https://github.com/stateright/stateright), [`loom`](https://github.com/tokio-rs/loom), and [`shuttle`](https://github.com/awslabs/shuttle) — Existing Rust model-checking and concurrency-testing libraries evaluated in Section 2.3.
