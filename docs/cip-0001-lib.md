# CIP-0001: Reusable Crates for Idiomatic Verified Rust Kubernetes Controllers

- **CIP:** 0001
- **Title:** Reusable Crates for Idiomatic Verified Rust Kubernetes Controllers
- **Status:** Phase 4 in progress — all in-repository work and `0.1.0` crates.io publication complete ([`cupeler-esr`](cip-0001-phase1-notes.md), [`cupeler-k8s-model`](cip-0001-phase2-notes.md), [`cupeler-kube-runtime`](cip-0001-phase3-notes.md), [`cupeler-kine-harness`](cip-0001-phase4-notes.md), packaged-crate CI smoke check, checksum-pinned live apiserver parity CI job, and `v0.1.0` release); remaining external step: `minkgw/minkgw` prototype adoption — see [`docs/cip-0001-phase4-notes.md`](cip-0001-phase4-notes.md) (downstream guide: [`docs/minkgw-adoption-guide.md`](minkgw-adoption-guide.md))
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
| **Tarjan-SCC ESR graph checker** | Previously `crates/cupeler-controller/src/esr_checker.rs` (568 lines, `std`-only; extracted to `crates/cupeler-esr` in Phase 1) | [`minkgw-model-check`](https://github.com/minkgw/minkgw/tree/main/crates/minkgw-model-check) + [`checker.rs`](https://github.com/minkgw/minkgw/blob/main/crates/minkgw-controller/src/esr_model/checker.rs) | `cupeler`'s checker previously lacked MIP-0003 §2.2 **Quietness / `WriteLoop`**, `EdgeRef` disambiguation, and `sleep_blocked` partial-order reduction (POR) markers; bundled inside `cupeler-controller`. |
| **Deterministic 128-bit hashing** | [`DeterministicHasher`](../crates/cupeler-core/src/hash.rs) (172 lines, dual FNV-1a; `io::Write` only, with `write_json` / `write_object_key`) | `TwinHasher` in [`api_server.rs`](https://github.com/minkgw/minkgw/blob/main/crates/minkgw-controller/src/esr_model/api_server.rs) | Re-implemented separately to avoid `RandomState` nondeterminism in state-space digests; K8s/JSON helper methods currently couple `hash.rs` to `serde_json` and `cupeler-types`. |
| **Canonicalization & clean-start input stripping** | [`canonical.rs`](../crates/cupeler-core/src/canonical.rs) (858 lines) + [`ownership.rs`](../crates/cupeler-core/src/ownership.rs) (2,061 lines) + [`sanitize.rs`](../crates/cupeler-core/src/sanitize.rs) (2,172 lines) | `canonical_observable`, `eq_without_rv_and_managed`, `clean_for_oracle` in `api_server.rs` | `canonical.rs` imports `cupeler_types::IgnorePathRule` and `ownership.rs` helpers (`parse_ignore_rules`, `remove_ignored_path`) and takes a cupeler-specific `is_provisioned_child` flag; `eq_without_rv_and_managed` (preserving `lastTransitionTime`) is missing as a shared primitive. |
| **In-memory K8s API server & port layer** | [`ClusterPort`](../crates/cupeler-controller/src/port.rs) (19 sync methods) + [`InMemoryCluster`](../crates/cupeler-controller/src/port.rs) + [`KubeClusterPort`](../crates/cupeler-controller/src/kube_port/mod.rs) + `EpochGuardedClusterPort` + `ModelClusterPort` | JSON-backed `Cluster` behind `kube::Client::new(tower::service_fn(...), ...)` (`Atomic` & `Step` modes) | Writing a 19-method sync port trait forces `run_sync_on_handle` (in [`kube_backend.rs`](../crates/cupeler-sandbox/src/kube_backend.rs), also shared by sync `SandboxBackend`) / `block_in_place` / `spawn_blocking` bridges on top of async `kube::Client`, duplicating epoch guards and fault injection. |
| **ESR explorer & scheduler harness** | [`esr_model.rs`](../crates/cupeler-controller/src/esr_model.rs) (3,746 lines on `main` after [`#9`](https://github.com/cupeler/cupeler/pull/9) merged; migrating to `cupeler-esr` in Phase 1) | [`explorer.rs`](https://github.com/minkgw/minkgw/blob/main/crates/minkgw-controller/src/esr_model/explorer.rs) + [`scheduler.rs`](https://github.com/minkgw/minkgw/blob/main/crates/minkgw-controller/src/esr_model/scheduler.rs) | Every controller hand-rolls `Sim::digest()` (which in `cupeler` previously hashed raw `now_secs` and raw `resourceVersion`), `ControllerState`, `explore_with_states`, `prepare_clean_start`, and `run_clean_start`. |
| **Production HA runtime plumbing** | [`leader.rs`](../crates/cupeler-controller/src/leader.rs) (1,461 lines), [`runtime.rs`](../crates/cupeler-controller/src/runtime.rs) (3,391 lines), [`http_server.rs`](../crates/cupeler-controller/src/http_server.rs) (539 lines), [`logging.rs`](../crates/cupeler-controller/src/logging.rs) (773 lines), [`cli.rs`](../crates/cupeler/src/cli.rs) (`TrackingDeserializer`) | `leader_election.rs` + custom runtime wiring | Nearly all of `LeaseElector`, client-side epoch write-gating (`pub(crate)` today), `/healthz`+`/readyz`+`/metrics`, structured logging, and strict YAML validation are generic except default names/labels, yet locked inside `cupeler-controller` and `cupeler`. |
| **Coverage & CI splitting** | `#[cfg(all(test, not(coverage)))]` and split coverage gates on `main` ([`#9`](https://github.com/cupeler/cupeler/pull/9), `e3616ed`) | `#[cfg(not(coverage))]` + split ESR workflows (MIP-0003 §6.1) | Conventions are documented in prose rather than encoded cleanly in crate boundaries. |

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
  - `paused-time` (implies `test-harness`, **off by default**): enables `tokio/test-util` solely to **add** `KubeHarness::new_paused()` for controllers that invoke `tokio::time::sleep`/`timeout` internally. **`KubeHarness::new()` always builds a plain `current_thread` runtime** (no `start_paused`), even when CI runs `--all-features`, so enabling `paused-time` never silently switches other ESR tests to auto-advancing time. Model time lives exclusively in `ManualClock` so idle sleeps cannot silently fast-forward instead of becoming explicit model timer steps.
- **`cupeler-types`** has **no dependency on `cupeler-k8s-model`**. CRD-facing wire structs (`GvrSelector`, `ObjectKey`, `StatusStripRule`, `StatusStripKind`, `IgnorePathRule`) remain owned by `cupeler-types`, insulating the user-facing `cupeler.org/v1alpha1` OpenAPI schema from library changes. Because implementing `From<cupeler_types::T> for cupeler_k8s_model::T` in a third crate violates Rust's orphan rule (`E0117`), `cupeler-core` provides **named conversion functions** (or a local extension trait) between `cupeler-types` and `cupeler-k8s-model` types, and `deploy_crd_matches_generated_cupel_crd_exactly` ([`live_e2e.rs`](../crates/cupeler/tests/live_e2e.rs)) guards schema stability alongside round-trip wire-fixture tests across every release.
- **`cupeler-core`** depends directly on `cupeler-esr` (allowing Phase 1 migration before `cupeler-k8s-model` exists), `cupeler-types`, and (in Phase 2) `cupeler-k8s-model` **without** `test-harness`—preserving its fast, zero-async, zero-TLS compilation profile.
- **`cupeler-kube-runtime`** encapsulates `kube` (`runtime`, `client`), `k8s-openapi`, `tokio`, `tower`, `http`, `futures`, `hostname`, `tracing`, and `cupeler-k8s-model` (**without** `test-harness` in `[dependencies]`, so `KubeHarness`, `InMemoryApiServer`, and `tokio/test-util` never leak into production binaries). A CI `cargo tree` check enforces this boundary (Section 7). Its `LeaseElector` protocol state machine is verified in `[dev-dependencies]` using `cupeler-esr` (and `cupeler-k8s-model/test-harness` if needed).

---

## 4. Detailed Crate Specifications

### 4.1 `cupeler-esr` — Generic Bounded ESR Verifier & Explorer (`std`-only)

#### Modules
- `graph`: Transition graph primitives (`EdgeKind`, `EdgeRef`, `CheckEdge<E>`, `CheckNode<E>`, `CheckGraph<E>`, `ShortestPaths`, `Components`, iterative Tarjan SCC).
- `checker`: Full MIP-0003 §2.2 verification engine and violation reporting.
- `model`: `EsrModel` (for cloneable state with an explicit non-`Clone` `Context`) and `ReplayWorld` (for non-`Clone` harnesses with deterministic multi-threaded BFS expansion, generalizing `minkgw-model-check::search::World`).
- `explore`: Bounded state-space explorer and oracle memoization (explorer-level sleep-set POR is deferred past Phase 1 because standard sleep sets drop edges and do not preserve SCC-based Termination/Quietness/Resting properties; `CheckGraph::set_sleep_blocked` remains available for sound graph-level POR builders).
- `hash`: Relocated primitive core of [`DeterministicHasher`](../crates/cupeler-core/src/hash.rs) (128-bit dual FNV-1a). Today `DeterministicHasher` implements `std::io::Write` only (not `std::hash::Hasher`) and includes `write_json(&serde_json::Value)` and `write_object_key(&ObjectKey)`. In `cupeler-esr::hash`, it retains **only** primitive byte/integer/string methods + `io::Write` + a **newly added `std::hash::Hasher` impl**; `write_json` and `write_object_key` move to a `DeterministicHasherExt` extension trait in `cupeler-k8s-model` (and temporarily live in a local `cupeler-core` extension trait during Phase 1).
- `scheduler`: Generic `WorkqueueScheduler<K>` modeling deduplicated dirty keys, per-key timer deadlines, error-backoff retries, `ControllerRestart` (flush local caches + trigger initial `LIST`), and configurable budgets for **user, restart, fault, pending-work clock advances, multi-step schedule triggers, and non-time-advancing timer steps**. **Unbudgeted `EdgeKind::SystemTimer` clock advances are enabled only in idle states** (workqueue empty, no deliverable watch events, and no paused `StepReplay` request—matching and extending `cupeler`'s `timer_allowed` guard in [`esr_model.rs`](../crates/cupeler-controller/src/esr_model.rs), previously at `#L936` before `#9` shifted line numbers and Phase 1 migration). Time passing while work is pending (queued keys, deliverable watch events, or a paused `TransportMode::Step` request such as advancing `ManualClock` at a paused `PATCH`) is modeled as a separate, **budgeted `EdgeKind::User` step** (e.g., `AdvanceClockDuringWork`), preventing non-closed `SystemTimer` self-loops that would trigger false `Livelock` under Termination's no-fairness rule. Exploration stays finite solely through `StateKey`'s bounded time relations, revision-domain RV ranks, and counter-domain ranks—never place a finite idle clock-advance countdown in `StateKey`, because exhausting the budget freezes time and lets a faulty timestamp-writing reconciler settle into a false-positive quiet SCC (reporting `Converged` instead of `WriteLoop`).

#### Graph & Verification Properties
`cupeler-esr` upgrades the checker previously in `crates/cupeler-controller/src/esr_checker.rs` (deleted in Phase 1) with `EdgeRef = (usize, usize)` (so parallel edges with identical debug labels remain uniquely replayable), `sleep_blocked: bool` (so POR-pruned stub nodes are never mistaken for resting places), and `StepOutcome { mutated_server: bool, exempt_periodic_write: bool }` (or generic effect `E`).

For every reachable closed strongly connected component (resting place) in shortest-BFS-distance order, the checker verifies:

1. **Termination (no fairness assumption):** Every cycle of system steps lies inside a closed resting SCC and contains at least one `EdgeKind::SystemTimer` edge.
2. **Quietness (new vs. current `cupeler` checker):** No **non-exempt** system edge inside a closed resting SCC mutates the server (`mutated_server && !exempt_periodic_write`), catching steady-state timestamp-only or redundant `/status` rewrites even when the canonical observable stays constant.
   - **Narrow `PeriodicWriteExemption` for healthy steady-state periodic writers:** Controllers that intentionally write on a schedule with constant canonical observables (such as `LeaseElector` renewing `spec.renewTime` or a one-step periodic `Cupel` audit updating `assayRunCounter`, `lastAssay`, and `nextAssayAtSecs`) may declare a `PeriodicWriteExemption` setting `exempt_periodic_write = true` **only when all four conditions hold**: (1) the step matches the declared named step, (2) the due-deadline guard holds *before* the write (e.g., `now >= nextAssayAtSecs` or `now >= next_renew_at`), (3) every modified field—mechanically verified against `InMemoryApiServer`'s pre/post JSON-pointer write diff (`last_changed_paths`; while `reconcile_cupel` stays on `ClusterPort` in Phase 1, the Phase 1 model computes its own pre/post diff), with no unallowed object creates/deletes—falls inside an explicit JSON-pointer allowlist, and (4) **minimum cadence after write:** immediately after the exempt write, the due-deadline guard is `false` and the new deadline is at least the declared minimum interval away (`new_deadline >= now + min_interval`), catching wrong-interval writers (e.g., 60s instead of spec 300s). Any other steady-state mutation (wrong step, premature write before deadline, wrong cadence, or touching any unallowlisted field such as `lastTransitionTime`) remains **`WriteLoop`**. **Multi-step periodic workflows** that temporarily change `observable()` (e.g., `Cupel`'s `Fencing -> Assaying -> Unfencing -> Idle`) are triggered via a **budgeted `EdgeKind::User` schedule trigger** rather than an unbudgeted `SystemTimer`, keeping resting SCCs stable (`UnstableRestingPlace` avoided) while idle `SystemTimer` still catches unexpected steady-state write loops.
   - **State-abstraction soundness invariant:** Two states may share a `StateKey` **only if they agree on enabled steps, observable, safety/resting invariant pass/fail status, `prepare_clean_start().state_key()`, mutation effects (`StepOutcome`), and successor keys**. Quietness only fires when repeated steady-state mutations **close a cycle** inside a closed resting SCC, so models targeting `WriteLoop` detection must abstract unbounded counters *without* collapsing behaviorally distinct states:
     - **Revision-domain RV ranks:** use **one order-preserving relative RV rank per modeled revision domain** (per resource type for independent watch streams), covering list watermarks, watch cursors, retained events, caches, and in-flight replay values, keeping absent and `"0"` distinct (global order only if a model promises a shared cross-resource timeline). If a watch cursor between writes A and B would replay only B, reversed write order must produce a different key.
     - **Order-preserving counter ranks & bounded small-difference buckets:** for unbounded monotonic counters that affect controller behavior only through equality or order—such as `assayRunCounter` / `runSeq` vs. active assay/sandbox IDs or lease transition/attempt counters—project values using **order-preserving relative ranks within each counter domain** (keeping absent distinct from `0`, preserving `==` and `<` while collapsing unbounded absolute magnitudes like `(3, 3)` and `(4, 4)`). For counters compared against fixed limits (e.g., retry caps) **or small offsets**—such as `generation` in `preserved_managers_across_restart` ([`status.rs`](../crates/cupeler-controller/src/reconciler/status.rs#L299-L301)), which accepts `live <= persisted + 1` and rejects `live < persisted`—retain the bounded threshold or signed small-difference bucket (e.g., `live - persisted` in `{<0, 0, 1, >1}`, modeled by `SmallDiffBucket::{Lt, Zero, One, GtOne}`) rather than pure rank order (which would collapse `(3, 4)` and `(3, 5)`) or saturating subtraction (which would collapse `live < persisted` with `live == persisted`).
     - **Bounded time relations (never blindly dropping timestamps):** dropping `lastTransitionTime` entirely can merge a state stamped `T` (where stamping `T` is a no-op) with one stamped `T-1` (where stamping `T` is a real write), letting traversal order hide `WriteLoop`. Retain **bounded time relations** for every stored timestamp that affects writes or branching—specifically `"stamp == current_tick"` plus any age/deadline comparisons the controller reads—while avoiding unbounded raw `now_unix_secs`.
     - **Debug-mode one-step bisimulation check (`ExploreConfig::check_bisimulation`, default `cfg!(debug_assertions)`):** whenever a newly reached state maps to an existing `StateKey`, the explorer compares the new state against the representative state's `enabled()` steps, typed `Eq` `observable()`, safety/resting invariant pass/fail status (`is_some()`), `prepare_clean_start().state_key()`, and—for each enabled step—full `StepOutcome` (`mutated_server` **and** `exempt_periodic_write`) plus the successor `StateKey`, panicking immediately on any mismatch. This catches unsound user `StateKey` projections (dropped timestamps, over-collapsed RV/counter ranks, merging a `due` and non-`due` state, hidden clean-start inputs, etc.) generally rather than relying only on hand-written paired-state tests, complementing exhaustive destructuring (Section 9 Q3).
   - Note: Prior to Phase 1 migration, [`esr_model.rs`](../crates/cupeler-controller/src/esr_model.rs) hashed raw `now_secs` in `Sim::digest`, hashed raw `resourceVersion` and growing `assayRunCounter`/`generation` values in stored JSON, and gated `now_secs` advances behind `schedule_ticks_remaining > 0` (originally `#L1163-L1168`, shifted by `#9`). Phase 1 migrates `esr_model.rs` onto `cupeler-esr` with typed `SimStateKey`, domain-scoped `RankTable`s, `SmallDiffBucket` for `observedManagersTargetGeneration`, bounded time-relation projections, a `(cupels, workloads, objects)` pre/post write diff, early pre-deadline `TimerRequeue`, and budgeted `EdgeKind::User` `Step::TriggerScheduledAssay` (see [`docs/cip-0001-phase1-notes.md`](cip-0001-phase1-notes.md)).
3. **Stability:** All states inside a closed resting SCC produce the exact same canonical observable.
4. **Clean-Start Convergence:** Every member of a closed resting SCC matches the observable produced by starting a fresh controller on sanitized inputs (`prepare_clean_start` / `clean_start_observable`).
5. **Declarative Invariants:** Optional safety invariant checked eagerly on every explored state/transition and resting invariant checked on every state inside closed resting SCCs.

Outcomes distinguish verified convergence from inconclusive search exhaustion or fail-closed model/server errors:

```rust
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inconclusive(pub String);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InconclusiveReason {
    MaxStatesExceeded { max_states: usize },
    OracleStepLimitExceeded { max_steps: usize },
    ModelError(Inconclusive),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EsrOutcome {
    Converged,
    Violations(Vec<EsrViolation>), // Livelock | WriteLoop | UnstableRestingPlace | InvariantViolation | OracleDivergence
    Inconclusive {
        states: usize,
        edges: usize,
        reason: InconclusiveReason,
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
    pub fn assert_converges(&self) { /* panics with shortest BFS trace or INCONCLUSIVE + reason */ }
}
```

#### Core Traits

`EsrModel` separates cloneable model state from a reusable, non-`Clone` execution `Context` (e.g., `()` for pure sync models, or `KubeHarness` for async `kube::Client` models so shared `Arc`/runtime handles are never accidentally cloned into state). It indexes visited states by a **typed, comparable `StateKey`** (hash locates candidate buckets; `Eq` decides merges), built via exhaustive destructuring so adding a field forces a compile-time projection decision. Whenever `state_key` or `apply` returns `Err(err)`—during exploration, clean-start oracle evaluation, or debug bisimulation checks—the explorer immediately stops and returns `EsrOutcome::Inconclusive { states, edges, reason: InconclusiveReason::ModelError(err) }` (never panicking and never returning `Converged`).

```rust
pub trait EsrModel: Clone {
    /// Non-cloned execution harness passed to `apply` and clean-start runs
    /// (e.g., `()` for sync port models or `KubeHarness` for async `kube::Client`).
    type Context;
    type Step: Clone + Eq + std::fmt::Debug;
    /// Typed, comparable state-key projection (derive `Hash, Eq`; equality merges states).
    type StateKey: Clone + Eq + std::hash::Hash;
    type Observable: Eq + std::fmt::Debug + std::fmt::Display;

    fn state_key(&self) -> Result<Self::StateKey, Inconclusive>;
    fn observable(&self) -> Self::Observable;
    fn enabled(&self) -> Vec<Self::Step>;
    fn edge_kind(step: &Self::Step) -> EdgeKind;

    /// Applies `step` and reports whether the step mutated authoritative state
    /// (used for Quietness / `WriteLoop` checks), or `Err(Inconclusive)` if a
    /// modeling gap, replay divergence, or projection error was encountered.
    fn apply(&mut self, ctx: &mut Self::Context, step: &Self::Step) -> Result<StepOutcome, Inconclusive>;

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
    fn exempt_periodic_write(_effect: &Self::Effect) -> bool { false }

    /// Returns the expected clean-start observable for `harness`, or `None` for
    /// non-controller worlds (e.g., dataplane/protocol models) that check
    /// Termination, Quietness, Stability, and invariants without a clean-start oracle.
    fn clean_start_observable(&self, _harness: &Self::Harness) -> Option<Self::Observable> { None }

    fn check_resting_invariant(_harness: &Self::Harness) -> Option<String> { None }
    fn check_safety_invariant(_harness: &Self::Harness) -> Option<String> { None }
}
```

`ExploreConfig` configures `max_states`, `oracle_max_steps`, and `check_bisimulation: bool` (defaulting to `cfg!(debug_assertions)`, enabling the one-step bisimulation check on `StateKey` merges described above, including safety/resting invariant pass/fail status and `prepare_clean_start().state_key()`). Oracle evaluations are memoized by `fresh.state_key()` (replacing raw-digest memoization in `esr_model.rs`). Explorer-level sleep-set POR is deferred past Phase 1; `CheckGraph::set_sleep_blocked` remains available for sound graph-level POR builders.

---

### 4.2 `cupeler-k8s-model` — In-Memory Kubernetes API Server, Canonicalization & `kube::Client` Transport

#### Shared Primitives (default features; zero async deps)
- **Library-owned K8s Model Types:** `GvrSelector`, `ObjectKey`, `StoredObject`, `ClusterSnapshot`, `OwnerRefSummary`, `FieldPathSegment`, `ListKeyScalar`, `StatusStripRule`, `StatusStripKind`, and `IgnorePathRule`. These are distinct from `cupeler-types`'s CRD wire structs (keeping `cupeler.org/v1alpha1` schema ownership inside `cupeler-types`). To avoid Rust's orphan rule (`E0117`), `cupeler-core` translates between them using **named conversion functions** (e.g., `to_model_object_key`, `from_model_object_key`) or a local extension trait—never `impl From<cupeler_types::T> for cupeler_k8s_model::T`.
- **Path & Ignore-Rule Module (`paths`):** Splits generic JSON/FieldsV1 path helpers out of [`ownership.rs`](../crates/cupeler-core/src/ownership.rs) (2,061 lines)—specifically `ParsedIgnorePathRule`, `parse_ignore_path`, `parse_ignore_rules`, `remove_ignored_path`, `match_ignore_path`, `get_path`, and `get_managed_path`—while leaving `CupelSpec`/`ChildSelector` ownership logic in `cupeler-core`.
- **Two Distinct Equality / Canonicalization Modes:**
  - `canonicalize_value(v, &CanonicalizeOptions)` / `canonicalize_status` (for ESR **observables**): replaces `canonical.rs`'s cupeler-specific `is_provisioned_child: bool` parameter with `CanonicalizeOptions { strip_generated_identity: bool, extra_status_keys: Vec<String>, ignore_rules: Vec<ParsedIgnorePathRule> }`. Strips `resourceVersion`, `managedFields`, `selfLink`, condition timestamps (`lastTransitionTime`, etc.), and normalizes absent vs. empty root `status` / slices.
  - `eq_without_rv_and_managed` (for API **write no-op detection**): ignores *only* `resourceVersion` and `managedFields`, explicitly **preserving** `lastTransitionTime` so `cupeler-esr`'s Quietness check catches timestamp-only write loops.
- **Hasher Extension Trait (`hash_ext`):** `DeterministicHasherExt` extending `cupeler_esr::hash::DeterministicHasher` with `write_json(&serde_json::Value)` and `write_object_key(&ObjectKey)`.
- **Oracle Sanitization Helpers:** `StatusStripRule` (`StatusStripKind::{WholeStatus, SharedSliceByField}`), `RecoveryEvidence` metadata-shell retention (MIP-0003 §2.3), and generic `clean_cluster_for_oracle`.
- **Injectable Clock:** `Clock` trait (`now_unix_secs`, `now_rfc3339`) with `SystemClock` and deterministic `ManualClock`, unifying `ClockFn` ([`kube_port/mod.rs`](../crates/cupeler-controller/src/kube_port/mod.rs)) and `TimestampClockFn` ([`leader.rs`](../crates/cupeler-controller/src/leader.rs)).

#### In-Memory API Server (`api_server`)
`InMemoryApiServer` stores Kubernetes objects as canonical JSON indexed by `ObjectKey` and models the exact API server behaviors controllers rely on:

- **Optimistic concurrency, per-resource `generation` strategy & subresource isolation:** Monotonic `resourceVersion` counter, deterministic UIDs and per-key incarnation tracking, and `409 Conflict` / `404 NotFound` / `409 AlreadyExists`. Generation increments are governed by a **per-GVR `GenerationStrategy`**, plus one **universal deletion rule**:
  - **Universal graceful-deletion rule (all resources, CRDs included):** on the **first** graceful/finalizer-pending `DELETE` that sets `metadata.deletionTimestamp`, **`metadata.generation` increments by 1 if `generation > 0`** (matching Kubernetes v1.34.0 `BeforeDelete` in `staging/src/k8s.io/apiserver/pkg/registry/rest/delete.go` and finalizer-pending deletion in `pkg/registry/generic/registry/store.go`). Repeated `DELETE` calls when `deletionTimestamp` is already set do **not** bump `generation` again. Note that `cupeler`'s current [`port.rs`](../crates/cupeler-controller/src/port.rs) does not bump `generation` on deletion; adding this rule closes that fidelity gap.
  - **CRDs with a `/status` subresource:** aside from the universal first-`deletionTimestamp` bump above, `metadata.generation` increments **only on changes outside `.metadata` and `.status`** (e.g., `.spec`, `.data`, `.rules`). Label, annotation, and finalizer patches never bump `generation`.
  - **Built-in `apps/v1` `Deployment` strategy:** aside from the universal first-`deletionTimestamp` bump above, matches upstream Kubernetes [`pkg/registry/apps/deployment/strategy.go`](https://github.com/kubernetes/kubernetes/blob/v1.34.0/pkg/registry/apps/deployment/strategy.go#L117-L123) (`PrepareForUpdate`) and `cupeler`'s existing [`port.rs`](../crates/cupeler-controller/src/port.rs) mark-scrub-complete logic—`generation` increments when `.spec` **or** `.metadata.annotations` change, and **not** on identical no-op repeats.
  - **Unregistered built-in resources:** explicitly rejected as unsupported (`Inconclusive` / error) rather than silently applying the CRD rule.
  - **Endpoint isolation (for resources with `/status`):** main-resource writes ignore `.status` in the request payload (preserving existing `.status`), and `/status` writes ignore all non-`.status` fields (preserving `.spec` and `.metadata` other than `resourceVersion` CAS checks).
- **REST operations & fail-closed SSA:** `GET`, `LIST` (with label/field selector filtering and pagination tokens), `POST`, `PUT`, `PATCH` (MergePatch and **JSONPatch including RFC 6902 `test` preconditions** so `kube::runtime::finalizer::finalizer` runs unmodified), `DELETE` (with `uid` / `resourceVersion` preconditions), `/status`, and `/scale`. For **fail-closed Server-Side Apply (`Patch::Apply`)** (Phase 2; Section 9 Q5):
  - Tracks per-field ownership in `metadata.managedFields`, returns `409 Conflict` when `force=false` would steal another manager's field, transfers ownership when `force=true`, removes fields the applier stops sending, and supports apply on both the main resource and `/status`.
  - **Explicit list topology:** distinguishes ***known atomic*** lists from ***unknown*** list topology (an empty registry never treats unknown lists as atomic!). Associative-map lists use an explicit per-GVR list-map-key registry (`x-kubernetes-list-type`/`x-kubernetes-list-map-keys` or built-in overrides). Any SSA operation touching an unknown/unregistered list topology or unsupported SSA shape **stops verification with `EsrOutcome::Inconclusive`** so controller error handling cannot turn a modeling gap into a passing run.
- **Deletion & GC semantics:** Split foreground delete: the first `DELETE` on an object with non-empty finalizers sets `metadata.deletionTimestamp` **and increments `metadata.generation` if `> 0`** (repeated `DELETE` while `deletionTimestamp` is set is a no-op; immediate removal occurs once finalizers clear), plus an optional explicit `gc_orphaned_objects()` step modeling asynchronous ownerReference garbage collection.
- **Watches & relists:** Per-GVR `VecDeque<WatchDelta>` streams with `enqueue_initial_list()` simulating controller restart relists.
- **Impersonation / RBAC hook:** Optional `Impersonate-User` policy callback so tests can verify least-privilege or target-SA-bounded mutations (`403 Forbidden`).
- **Write ledger, modeling-gap latch, overlap check & fault injection:** Records `last_writes: Vec<(ObjectKey, Option<String>)>`, pre/post changed JSON pointers (`last_changed_paths: Vec<(ObjectKey, Vec<String>)>`, used to mechanically verify `PeriodicWriteExemption` allowlists), `mutated_server: bool`, and an internal **modeling-gap latch** (`modeling_gap: Option<Inconclusive>`, read/cleared via `take_modeling_gap()`) recording the **first** unmodeled condition encountered on any HTTP call—unknown SSA list topology, unsupported SSA shape, unregistered built-in `GenerationStrategy`, or concurrent in-flight mutating overlap counted at `Service::call` (capturing `tokio::join!` fan-out dispatched by `tower::buffer::Buffer`'s worker before the caller polls response futures)—even if the reconciler catches, logs, or swallows the HTTP error response. `KubeHarness::run_atomic`, `KubeHarness::run_step`, and `dispatch_captured` all check `take_modeling_gap()` before returning so a modeling gap always ends verification with `Err(Inconclusive)` -> `EsrOutcome::Inconclusive { reason: InconclusiveReason::ModelError(..), .. }` (never silently dropping or masking a gap; Section 9 Q4). Supports pluggable `ApiFault` injection (`500 InternalError`, `429 TooManyRequests`, `409 Conflict`, `403 Forbidden`, Nth-write countdowns, and sticky faults).
- **Revision-domain & counter-domain state key projection:** `project_state_key(&self, domains: &RvDomainTable, counters: &CounterDomainTable, time_relations: &TimeRelations) -> ServerStateKey` builds a typed, comparable key (using `Eq` to merge states, not bare hash equality) with **one order-preserving relative RV rank per modeled revision domain** (per resource type for independent watch streams), covering list watermarks, watch cursors, retained events, caches, and in-flight replay values while keeping **absent distinct from `"0"`** (global order only when a model promises a shared cross-resource timeline; Section 9 Q8). It similarly ranks unbounded monotonic counters (`generation`/`observedGeneration`, `assayRunCounter`, etc.) within each counter domain (keeping absent distinct from `0`, preserving `==` and `<` plus any fixed-limit threshold relations) and retains caller-declared **bounded time relations** (e.g., `"stamp == current_tick"` and deadline/age comparisons) so write-affecting timestamp differences are never collapsed (Section 4.1).

#### `kube::Client` Transport & Value-Ownership Rule (`test-harness` feature)
Because `EsrModel::apply` operates on cloned states (`let mut next = states[id].clone(); next.apply(&mut ctx, &step)`), **model states must own both `InMemoryApiServer` and any `StepReplay` record by value** and must **never** hold `Arc<Mutex<InMemoryApiServer>>`, replay cursors, or a `kube::Client` bound to a shared slot inside the cloned state (otherwise `Clone` is shallow and mutating `next` silently corrupts every previously explored state).

`cupeler-k8s-model` enforces this through a non-`Clone` `KubeHarness` passed as `EsrModel::Context`:

```rust
/// Derived `PartialEq`/`Eq` is used ONLY for exact prefix and pause-point
/// replay divergence checks in `run_step`—NEVER inside `StateKey` (which uses
/// `CapturedRequestKey` produced via `ReplayBodyProjector`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedRequest {
    pub method: String,
    pub uri: String,
    pub headers: Vec<(String, String)>, // relevant headers (content-type, impersonation, etc.)
    pub body: Vec<u8>,
}

/// Derived `PartialEq`/`Eq` is for exact replay divergence checks only;
/// `StateKey` projects via `RecordedExchangeKey`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedExchange {
    pub request: CapturedRequest,
    pub response: RecordedResponse,
}

/// Comparable `StateKey` projection of a `StepReplay<I>`. `StateKey` MUST always
/// use this projected key—never `StepReplay`'s or `CapturedRequest`'s raw bytes,
/// absolute RVs/timestamps, or derived `Eq`—so mid-reconcile states converge
/// across cycles instead of exploding into `Inconclusive`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct StepReplayKey<K> {
    pub frozen_input_key: K,
    pub clock_reads: Vec<ClockSampleKey>,
    pub exchanges: Vec<RecordedExchangeKey>,
    pub pending_request: Option<CapturedRequestKey>,
}

/// Per-state runtime record/replay log for `TransportMode::Step`.
/// Owned by the cloned model state (NEVER by `KubeHarness`).
/// Requires only `I: Clone` (intentionally no `Eq` or `Hash`), so real Kubernetes
/// resources such as `Arc<Cupel>` or `Arc<Widget>`—whose `k8s-openapi 0.29.0`
/// `ObjectMeta` derives only `Clone, Debug, Default, PartialEq`—pass directly.
/// Callers may project `I` into either a typed key struct `K: Clone + Eq + Hash`
/// or canonicalized `serde_json::Value` (which implements `Eq + Hash` in
/// `serde_json` 1.0.157) via [`Self::project_key`].
#[derive(Clone, Debug)]
pub struct StepReplay<I> {
    pub frozen_input: I,
    pub clock_reads: Vec<ClockSample>,
    pub exchanges: Vec<RecordedExchange>,
    pub pending_request: Option<CapturedRequest>,
}

/// Declared projection for opaque `Vec<u8>` HTTP request/response bodies inside
/// `StepReplay` and detached post-restart wire requests. Empty bodies (e.g.,
/// `GET` / `DELETE` requests) are valid and map to a dedicated empty-body key;
/// non-empty bodies are decoded as JSON so embedded `resourceVersion`s,
/// monotonic counters, and timestamps are rewritten using `RvDomainTable`,
/// `CounterDomainTable`, and `TimeRelations`. Fails closed with `Err(Inconclusive)`
/// only on *non-empty* non-JSON or unprojectable bodies.
pub trait ReplayBodyProjector {
    type BodyKey: Clone + Eq + std::hash::Hash;
    fn project_body(
        &self,
        is_request: bool,
        method: &str,
        uri: &str,
        body: &[u8],
        domains: &RvDomainTable,
        counters: &CounterDomainTable,
        time_relations: &TimeRelations,
    ) -> Result<Self::BodyKey, Inconclusive>;
}

impl<I> StepReplay<I> {
    /// Starts a fresh step-mode replay log for `frozen_input`.
    pub fn new(frozen_input: I) -> Self {
        Self {
            frozen_input,
            clock_reads: Vec::new(),
            exchanges: Vec::new(),
            pending_request: None,
        }
    }

    /// Maps `frozen_input` explicitly to `K: Clone + Eq + Hash` and projects replay
    /// RVs, monotonic counters, timestamps, and opaque `Vec<u8>` HTTP bodies using
    /// the model's shared tables and `body_projector` (matching
    /// `InMemoryApiServer::project_state_key`).
    pub fn project_key<K: Clone + Eq + std::hash::Hash, P: ReplayBodyProjector>(
        &self,
        domains: &RvDomainTable,
        counters: &CounterDomainTable,
        time_relations: &TimeRelations,
        body_projector: &P,
        project_input: impl FnOnce(&I) -> K,
    ) -> Result<StepReplayKey<K>, Inconclusive> { /* ... */ }
}
pub enum StepRun<I, R> {
    Finished(R),
    /// Paused with `pending_request` captured (not yet committed to `server`).
    /// Caller stores `next_replay` inside its cloned model state.
    Paused(StepReplay<I>),
}

pub enum TransportMode<I> {
    /// Execute an entire async reconcile against the server as one model step.
    Atomic,
    /// Record/replay and pause at each individual HTTP request so the explorer
    /// can interleave competing watches, writes, restarts, or faults mid-reconcile.
    Step { replay: StepReplay<I> },
}

/// Non-`Clone` execution harness passed as `EsrModel::Context` (dev-only `test-harness` feature).
/// `new()` always owns a plain `current_thread` Tokio runtime (`rt`, required by
/// `kube::Client::new`'s internal `tower::buffer::Buffer` worker task).
/// Enabling `paused-time` (`tokio/test-util`) only **adds** `new_paused()` and never
/// changes `new()`'s behavior (safe under `--all-features`).
pub struct KubeHarness {
    rt: tokio::runtime::Runtime,
    slot: Arc<Mutex<Option<InMemoryApiServer>>>,
    mode: Arc<Mutex<ActiveTransport>>,
    client: kube::Client,
}

impl KubeHarness {
    pub fn new(default_ns: impl Into<String>) -> Self { /* always plain current_thread runtime */ }

    #[cfg(feature = "paused-time")]
    pub fn new_paused(default_ns: impl Into<String>) -> Self { /* current_thread + start_paused(true) */ }

    /// Moves `server` into `self.slot` for `f` in `Atomic` mode and restores it
    /// via a `Drop` guard (even on panic). Passes `(client, clock, input)` using
    /// Edition 2024 `AsyncFnOnce` so borrowed clock/input arguments match `run_step`.
    /// After restoring `server`, **checks `server.take_modeling_gap()` before returning**
    /// and yields `Err(gap)` regardless of what `f` returned (including when a
    /// reconciler swallows an HTTP error and returns `Ok(RequeueAfter)`).
    /// `debug_assert!`s an empty slot on entry and exit so state aliasing cannot occur silently.
    pub fn run_atomic<I, F, R>(
        &mut self,
        server: &mut InMemoryApiServer,
        clock: &dyn Clock,
        input: &I,
        f: F,
    ) -> Result<R, Inconclusive>
    where
        F: AsyncFnOnce(kube::Client, &dyn Clock, &I) -> R,
    { /* std::mem::take -> block_on -> restore on drop -> check server.take_modeling_gap() */ }

    /// Advances a reconcile by one HTTP boundary in `Step` mode (two phases):
    /// 1. *Prefix replay & pause-point verification:* Invokes
    ///    `f(client, &replay_clock, &replay.frozen_input)`. During prefix replay
    ///    (`0..replay.exchanges.len()`) and reconstruction of `pending_request`,
    ///    `replay_clock` serves strictly from `replay.clock_reads` (exhausting
    ///    `clock_reads` early or reaching the pause boundary with unconsumed samples
    ///    returns `Err(Inconclusive)`). Each replayed HTTP call is checked
    ///    (method, URI, relevant headers, body) against `replay.exchanges[i].request`
    ///    before returning the recorded response. At index `replay.exchanges.len()`
    ///    (when `replay.pending_request` is `Some(expected)`), the rebuilt request is
    ///    verified against `expected`—**any mismatch returns `Err(Inconclusive)`**—
    ///    before committing `expected` to `server` and appending the exchange.
    /// 2. *Post-pause execution & next capture:* Once `pending_request` has been
    ///    committed (or immediately on the initial step when `pending_request` is
    ///    `None`), `replay_clock` switches to live `clock` (`ManualClock`), recording
    ///    each new read into `next_replay.clock_reads`. `f` races against
    ///    `pause_notify.notified()` via `tokio::select! { biased; ... }`: on the next
    ///    HTTP request, the harness captures it into `next_replay.pending_request`,
    ///    fires `pause_notify`, **drops the reconcile future immediately**, restores
    ///    `server` via the `Drop` guard, **checks `server.take_modeling_gap()`**
    ///    (returning `Err(gap)` even if the reconciler swallowed an earlier error or
    ///    paused on a later request), and otherwise returns `Ok(StepRun::Paused(next_replay))`
    ///    (or `Ok(StepRun::Finished(r))` if `f` finishes first).
    pub fn run_step<I, F, R>(
        &mut self,
        server: &mut InMemoryApiServer,
        clock: &ManualClock,
        replay: &StepReplay<I>,
        f: F,
    ) -> Result<StepRun<I, R>, Inconclusive>
    where
        I: Clone,
        F: AsyncFnOnce(kube::Client, &dyn Clock, &I) -> R,
    { /* std::mem::take -> block_on(select!) -> restore on drop -> check server.take_modeling_gap() */ }
}
```

**`ControllerRestart` semantics for `StepReplay` and `pending_request`:**
- On `ControllerRestart`, **`StepReplay` is unconditionally cleared** (alongside flushing local caches and calling `enqueue_initial_list()`) so the new incarnation never replays the dead incarnation's `exchanges` or `clock_reads` and never resumes its dropped future.
- If `pending_request` is `Some(req)` at restart, `ControllerRestart` **branches into dropped vs. delivered (in-flight)**:
  - *Dropped branch:* `pending_request` is discarded immediately.
  - *Delivered / in-flight branch:* `pending_request` moves out of `StepReplay` into a detached in-flight wire slot (bounded by the restart budget and projected into `StateKey` as `CapturedRequestKey` via `RvDomainTable`, `CounterDomainTable`, `TimeRelations`, and `ReplayBodyProjector`—never raw bytes) that an `EdgeKind::User` step (`InMemoryApiServer::dispatch_captured(&mut self, &req) -> Result<(), Inconclusive>`, discarding the HTTP response because the originating process died while still propagating any latched modeling gap) can deliver at **any** subsequent interleaving—before or after the new incarnation's initial `LIST` or mid-reconcile—without breaking closedness of resting system SCCs (avoiding false `Livelock`).
- `prepare_clean_start` starts with an empty `StepReplay` and no detached in-flight requests.

**Determinism note for `tower::buffer::Buffer`:** `kube::Client::new` (`kube-client 5.3`) wraps the service in `tower::buffer::Buffer::new(service, 1024)`. On a `current_thread` runtime with sequential `.await` calls, at most one request is in flight at a time, so `Buffer` acts as a strictly ordered 1-deep FIFO pass-through. If a reconciler issues concurrent in-flight mutating calls (e.g., `tokio::join!`), the `Buffer` worker invokes `Service::call` for each request before the caller polls any response future; `InMemoryApiServer` counts in-flight requests at `Service::call` to detect overlap, **latches the gap in `modeling_gap`**, and `KubeHarness` returns `Err(Inconclusive)` -> `EsrOutcome::Inconclusive { reason: InconclusiveReason::ModelError(..), .. }` even if the reconciler swallows the error (see Section 9, Q4).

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
        // and projects bounded time relations + revision-domain RV ranks into `state_key()`.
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

In production, `ControllerRunner` supplies the epoch-gated `kube::Client` and `SystemClock`. In ESR tests, `KubeHarness::run_atomic` (or `run_step` with per-state `StepReplay<Arc<Widget>>`, requiring only `Clone` and projected into `StateKey` as `StepReplayKey<WidgetKey>`) lends each state's owned `InMemoryApiServer`, the harness clock (`&dyn Clock` / replaying clock), and the frozen input into the exact same `reconcile_widget` parameter slots—zero duplicate reconciler logic, zero shallow-`Clone` aliasing, and zero sync/async bridging.

---

## 6. Abstraction-Gap & Failure-Mode Matrix

| Component / Gap | Model Assumption (`cupeler-esr` + `cupeler-k8s-model`) | Production Reality (`kube-apiserver` + `kube-runtime` + `tokio`) | Mitigation |
| --- | --- | --- | --- |
| **API Server Semantics** | `InMemoryApiServer` enforces RV CAS, **per-resource `GenerationStrategy`** (CRD spec-only vs. `apps/v1` `Deployment` spec+annotations; unmodeled built-ins rejected) plus universal **first `deletionTimestamp` generation bump (if `> 0`)**, main/`/status` field isolation, split finalizers, JSON-Patch `test`, fail-closed SSA (distinguishing *known atomic* vs. *unknown* lists; Section 9 Q5), and optional ownerRef GC. | Real `kube-apiserver` adds admission webhooks, CEL validation/defaults, OpenAPI structural pruning, and etcd watch compaction. | Document exact modeled subset; fail verification with `EsrOutcome::Inconclusive` on unknown list topology or unsupported SSA/generation strategies; keep integration tests + optional `cupeler-kine-harness` / live `cupeler run` oracle to catch webhook/CEL/schema gaps. |
| **Reconcile Atomicity** | `TransportMode::Atomic` runs one `async` reconcile to completion between model steps; `TransportMode::Step` freezes input + clock reads, captures `pending_request` before pausing (dropping the paused future via `select!`), verifies replayed prefixes and pause-point request reconstruction, fails with `Inconclusive` on replay divergence, and on `ControllerRestart` clears `StepReplay` while branching `pending_request` into dropped vs. detached in-flight delivery. | Concurrent watches, user writes, or restarts interleave between HTTP calls inside a single reconcile; concurrent `tokio::join!` calls race on the wire. | Enable `TransportMode::Step` on high-risk multi-write flows; stop with `EsrOutcome::Inconclusive` on concurrent in-flight mutating overlap (counted at `Service::call`); use RV/UID preconditions and `WriteAheadIntent`. |
| **Clock, Lease Expiry & Stale Leaders** | `ManualClock` advances via idle-only `EdgeKind::SystemTimer` steps (nothing queued, no watch events, no paused request) or budgeted `EdgeKind::User` pending-work clock advances (`AdvanceClockDuringWork`); `StateKey` retains bounded time relations (`"stamp == current_tick"`, deadlines) and counter-domain ranks required by soundness. | Real nodes experience clock skew, GC/scheduling pauses, and network delays. A write passing `epoch_slot.is_active()` can still reach `kube-apiserver` after lease handover because the apiserver does not check lease epochs. | Enforce `lease > renew > retry` in `LeaderConfig::validate()`; treat `epoch_guarded_kube_client` strictly as client-side stale-window reduction; rely on **optimistic concurrency (`resourceVersion` / `uid` / `generation` preconditions)** as the real server-side defense. |
| **Scheduler & Concurrency** | `WorkqueueScheduler` runs one key per step with deterministic FIFO/set deduplication and restart relists. | `kube::runtime::Controller` runs concurrent workers (`concurrency >= 1`), reflector bookmarks, and periodic relists. | Keep controller state strictly in cluster objects; test single-key and cross-key interference scenarios explicitly. |
| **Bounded State Space** | Finite budgets for `user`, `restart`, `fault`, pending-work clock advances, multi-step schedule triggers, and non-time-advancing `timer` steps (idle-state `SystemTimer` clock advances are **unbudgeted** and bounded solely by `StateKey`'s finite time relations, revision-domain RV ranks, and counter-domain ranks), plus `max_states` cap. | Unbounded live cluster timeline. | Hitting `max_states`, `oracle_max_steps`, or a model/server error returns `EsrOutcome::Inconclusive` (with reason) and fails CI loudly. When a multi-step periodic workflow is started by a budgeted `EdgeKind::User` trigger, the idle clock stops before that deadline once the budget is spent—so faults appearing only after more scheduled runs than the budget allows are outside the bounded check. Pair with unit tests on unverified code and live runtime assays. |

---

## 7. CI, Coverage & Verification Strategy

- **Library crates are unverified production/test-library code:** `cupeler-esr`, `cupeler-k8s-model`, and `cupeler-kube-runtime` must all pass:
  - `#![forbid(unsafe_code)]`, each crate's CI-tested `rust-version` (Section 9 Q7; Edition 2024), and `cargo clippy --workspace --all-targets --all-features -- -D warnings`.
  - Workspace line coverage gate (`cargo coverage`, `>= 85%`).
  - `cargo test --workspace --doc --all-features` and `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features`.
  - **Dev-only feature isolation check:** CI runs `cargo tree -p cupeler -e normal,features` and `cargo tree -p cupeler-kube-runtime -e normal,features` and fails if `cupeler-k8s-model` enables `test-harness` or `tokio` enables `test-util` in production dependency graphs.
  - **External consumer smoke check:** CI builds a small standalone consumer against the packaged crates with minimal features (Section 9 Q6).
- **Downstream ESR suites stay coverage-friendly:** Scenario modules continue using `#[cfg(all(test, not(coverage)))]`, supporting both single-gate `cargo coverage` and the split `cargo coverage` / `cargo coverage-verified` workflow now on `main` ([`cupeler/cupeler#9`](https://github.com/cupeler/cupeler/pull/9), `e3616ed`, following MIP-0003 §6.1). Keep the anchored denylist in `.cargo/config.toml` in sync whenever adding or removing modules under `crates/cupeler-controller/src/` (for example, Phase 1 removes `esr_checker.rs`).
- **Mandatory mutation tests & regression checks:**
  - `cupeler-esr` tests each violation class directly on synthetic graphs and mutant models: `Livelock` (non-timer cycle and cycle with exit), `WriteLoop` (both synthetic graph **and** an end-to-end explorer run on `InMemoryApiServer` + `ManualClock` where a timestamp-only status rewrite closes a resting cycle and reports `WriteLoop` rather than `Inconclusive`, **plus a budget-1 timestamp-loop mutation test**—a faulty "stamp `now`" reconciler with non-clock timer budget 1 and time relation `stamp == current_tick`, confirming idle-only unbudgeted `SystemTimer` clock advances `T0 -> T1 -> ...` close the mutating cycle and report `WriteLoop` instead of freezing at budget 0 and reporting `Converged`), **healthy periodic controller must-pass tests** (both a `LeaseElector`-style `spec.renewTime` periodic writer and a one-step periodic `Cupel`-style `assayRunCounter`/`nextAssayAtSecs` writer using `PeriodicWriteExemption` + counter-domain ranks, verifying `Converged`, **plus negative mutants** where writing before the due deadline, touching an unallowlisted field like `lastTransitionTime`, or **writing at a wrong interval**—e.g., 60s instead of spec 300s—triggers `WriteLoop`), **4-state paused-work clock-advance test** (advancing `ManualClock` during a paused request via the budgeted `EdgeKind::User` `AdvanceClockDuringWork` step—confirming no false `Livelock`), **paired-state abstraction soundness** (two otherwise identical states with condition stamped `T` vs. `T-1`, tested in **both** insertion orders, confirming neither hides the mutating edge), **debug-mode one-step bisimulation check** (verifying an intentionally unsound `StateKey` that drops `lastTransitionTime` on the `T` vs. `T-1` pair—or merges `due` and non-`due` states differing in `exempt_periodic_write`—trips `check_bisimulation`), `UnstableRestingPlace`, `InvariantViolation`, `OracleDivergence` (including non-representative SCC members), **`Inconclusive` reason & error-channel tests** (`max_states` exhaustion, `oracle_max_steps` exhaustion, and `EsrModel::state_key`/`apply` returning `Err(Inconclusive)` returning `EsrOutcome::Inconclusive { reason: InconclusiveReason::ModelError(..), .. }` instead of panicking or converging), and `sleep_blocked` stub exclusion.
  - `cupeler-k8s-model` tests RV/UID conflicts, **per-resource `generation` strategy** (applying the same annotation patch to a `Cupel` CRD and an `apps/v1` `Deployment`, then repeating the identical patch—verifying **only** the first `Deployment` change increments `generation`, and unmodeled built-ins fail explicitly; plus **graceful deletion**, verifying the first `DELETE` on a finalized CRD with `observedGeneration == generation` and on an `apps/v1` `Deployment` sets `deletionTimestamp` and increments `generation` by 1 when `> 0`, while a repeated `DELETE` does not bump `generation` again), **main vs. `/status` endpoint field isolation**, split `deletionTimestamp` finalizers, **JSON-Patch `test` preconditions** (with `kube::runtime::finalizer::finalizer`), **fail-closed SSA** (disjoint apply, `force=false` conflict, `force=true` takeover, omitted-field removal on main and `/status`, *known atomic* vs. *unknown* list topology stopping with `Inconclusive`), `eq_without_rv_and_managed` preserving `lastTransitionTime`, revision-domain RV rank ordering (absent vs. `"0"` and reversed write orders across cursors), counter-domain rank ordering (absent vs. `0`, preserving `==` and `<` across growing `assayRunCounter`, plus bounded `{<0, 0, 1, >1}` small-difference bucket for `generation` vs. `observedManagersTargetGeneration`), `last_changed_paths` diff ledger verifying `PeriodicWriteExemption` allowlists, watch relist replay, `ApiFault` countdowns, `TransportMode::Step` interleaving (advancing `ManualClock` at a paused `PATCH` via the budgeted `EdgeKind::User` step—confirming **no false `Livelock`** and verifying the **original body built at `T`** reaches storage exactly once; rebuilt request differing from `pending_request` or clock-read count mismatch returning `Err(Inconclusive)` -> `EsrOutcome::Inconclusive { reason: ModelError(..), .. }`; **`ControllerRestart` mid-pause** clearing `StepReplay` and branching `pending_request` into dropped vs. delayed in-flight delivery via fallible `dispatch_captured` landing after the new incarnation's initial `LIST`; `ReplayBodyProjector` treating empty `GET`/`DELETE` bodies as valid, projecting JSON `Vec<u8>` bodies into ranked/bounded keys, and failing closed on non-empty non-JSON bodies; plus a **typed `k8s-openapi` compile smoke test** passing `StepReplay<Arc<Cupel>>` or `StepReplay<Arc<Widget>>`—embedding `k8s-openapi`'s non-`Eq`/non-`Hash` `ObjectMeta`—through `KubeHarness::run_step` and `StepReplay::project_key` into `StateKey: Eq + Hash`), **model-level fail-closed `Inconclusive` gap-latch tests** covering every declared unsupported case (unknown SSA list topology, concurrent in-flight mutating overlap detected at `Service::call`, unregistered built-in `GenerationStrategy`, replay divergence, non-empty non-JSON `ReplayBodyProjector` failure, `max_states` exhaustion)—explicitly including **a reconciler that swallows the HTTP error and returns `Ok(ReconcileOutcome::RequeueAfter(...))`**—proving both `run_atomic` and `run_step` yield `Err(Inconclusive)` -> `EsrOutcome::Inconclusive { reason: InconclusiveReason::ModelError(..), .. }`, `KubeHarness::new()` staying non-paused under `--all-features`, and **state-isolation / aliasing checks** proving cloning a model and mutating the clone through `KubeHarness::run_atomic` / `run_step` never alters the original state's server, replay record, or `StateKey`.

---

## 8. Phased Implementation & Migration Plan

| Phase | Deliverable | Exit Criteria |
| --- | --- | --- |
| **Phase 1: `cupeler-esr`** | Create `crates/cupeler-esr` (`std`-only, with a non-Kubernetes example in its README) containing `graph`, `checker` (adding `WriteLoop` with narrow 4-condition `PeriodicWriteExemption` via `StepOutcome::exempt_periodic_write`, `EdgeRef`, `sleep_blocked`), `model` (`EsrModel` with `Context`, `Step: Eq`, typed `StateKey`, `state_key`/`apply` returning `Result<_, Inconclusive>`, `EsrOutcome::Inconclusive { states, edges, reason: InconclusiveReason }`, `ReplayWorld` with observable/oracle/invariants/`exempt_periodic_write`), `explore` (with debug-mode one-step bisimulation check comparing full `StepOutcome`), `hash` (primitive `DeterministicHasher` + new `std::hash::Hasher` impl), and `scheduler` (with **idle-only unbudgeted** `SystemTimer` clock advances, **budgeted `EdgeKind::User`** pending-work clock advances and multi-step schedule triggers). Add direct `cupeler-core -> cupeler-esr` dependency, re-export `cupeler_esr::hash::DeterministicHasher` from `cupeler-core::hash` (keeping `write_json`/`write_object_key` in a temporary `cupeler-core` extension trait until Phase 2), and migrate [`esr_model.rs`](../crates/cupeler-controller/src/esr_model.rs) (switching `Sim::digest` to typed `StateKey` with revision-domain RV ranks, counter-domain ranks for `assayRunCounter`, `{<0, 0, 1, >1}` small-difference bucket for `generation`, and bounded time relations; narrowing periodic writes with a Phase 1 `ClusterPort` pre/post diff; keeping idle-only unbudgeted `SystemTimer` and budgeted `EdgeKind::User` multi-step schedule triggers). | Zero lost ESR scenarios in `cupeler-controller`; `cupeler-esr` passes `>= 85%` coverage, paired-state soundness and bisimulation checks, healthy periodic controller must-pass tests (plus premature/unallowlisted/wrong-interval `WriteLoop` mutants), paused-work `User` clock-advance non-livelock test, `Inconclusive` reason/error-channel tests, and budget-1 timestamp-loop mutation test with zero external dependencies. |
| **Phase 2: `cupeler-k8s-model`** | Create `crates/cupeler-k8s-model` with production-safe default features (library-owned `GvrSelector`, `ObjectKey`, `StoredObject`, `ClusterSnapshot`, `FieldPathSegment`, `StatusStripRule`, `StatusStripKind`, `IgnorePathRule`; `paths` split out of `ownership.rs`; `canonical` refactored to `CanonicalizeOptions`; `eq_without_rv_and_managed`; `DeterministicHasherExt`; `Clock`) plus dev-only `test-harness` (`tokio` `rt`/`sync`/`macros`, `InMemoryApiServer` with per-resource `GenerationStrategy` including first `deletionTimestamp` generation bump when `> 0`, `/status` isolation, JSON-Patch `test`, fail-closed SSA distinguishing *known atomic* vs. *unknown* lists, `Service::call`-level concurrent-write `Inconclusive`, internal `modeling_gap: Option<Inconclusive>` latch, `last_changed_paths` diff ledger verifying `PeriodicWriteExemption` allowlists, `project_state_key` taking `&RvDomainTable`, `&CounterDomainTable`, and `&TimeRelations`, `KubeHarness` passing `(kube::Client, &dyn Clock, &I)` via `AsyncFnOnce` and returning `Result<_, Inconclusive>` after checking `server.take_modeling_gap()`, runtime `StepReplay<I>` (`I: Clone`) separated from comparable `StepReplayKey<K>` (`K: Eq + Hash`) via `project_key` + `ReplayBodyProjector` for JSON `Vec<u8>` bodies and valid empty bodies with restart clear/branch semantics and fallible `dispatch_captured`, `TransportMode::{Atomic, Step}`) and additive `paused-time` (`KubeHarness::new_paused()`, `tokio/test-util`, off by default). Keep `cupeler-types` owning `Cupel` CRD wire types with **named conversion functions / local extension trait** in `cupeler-core` (no `E0117` `From` impls). | `cupeler-core` remains async/TLS-free; `cargo tree` verifies neither `cupeler` nor `cupeler-kube-runtime` enables `test-harness` or `tokio/test-util` in normal deps; `cupeler-types` has zero dependency on `cupeler-k8s-model`, `deploy_crd_matches_generated_cupel_crd_exactly` and wire-fixture round-trips stay green; `InMemoryApiServer` passes per-resource generation (including graceful deletion), SSA (all `minkgw` call-site shapes compared against a real apiserver), `StepReplay` (including replay divergence, restart branching, `ReplayBodyProjector` with empty & non-JSON bodies, and an `Arc<Cupel>` / `Arc<Widget>` compile smoke test), swallowed-error `Inconclusive` gap-latch tests, overlap, aliasing, and end-to-end `WriteLoop` tests. |
| **Phase 3: `cupeler-kube-runtime`** | Create `crates/cupeler-kube-runtime` extracting `LeaseElector`, public API wrappers for `LeadershipEpoch` / `ActiveEpochSlot` / `epoch_guarded_kube_client` (currently `pub(crate)` in `runtime.rs`), `spawn_http_server`, `init_logging`, and `StrictYamlValidator`; add `run_finalizer` (wrapping `kube::runtime::finalizer::finalizer`), `StatusPatcher` (preserving `lastTransitionTime` on unchanged condition status), `WriteAheadIntent`, and `ControllerRunner`. Migrate [`runtime.rs`](../crates/cupeler-controller/src/runtime.rs), [`leader.rs`](../crates/cupeler-controller/src/leader.rs), and [`cli.rs`](../crates/cupeler/src/cli.rs). | `LeaseElector` protocol verified with `cupeler-esr` (closing MIP-0003 Gap 5); existing `live_e2e.rs` HA failover and probe/metrics tests pass unchanged. |
| **Phase 4: Dogfooding, Tier-3 Harness & `0.1.0` Publication** | Decouple optional `cupeler-kine-harness` from `cupeler-sandbox`. Prototype adoption in `minkgw/minkgw` (retiring duplicate `minkgw-model-check` / `api_server.rs` / `leader_election` plumbing). Complete public API audit, semver docs, external-consumer CI smoke check, and publish `0.1.0` crates. | At least two distinct verified Rust controllers (`cupeler` and `minkgw`) share the crates cleanly with no forked ESR checker or in-memory K8s transport. |

---

## 9. Open Questions & Consensus Recommendations

1. **Crate naming:**
   - *Consensus recommendation:* Keep `cupeler-*` through `0.1.0` so the supported crate family stays clear and renaming stays free while workspace-only. Include a non-Kubernetes example in `cupeler-esr`'s README to highlight its general scope, and **avoid bare `kube-*` prefixes** if ever renamed before publication.
2. **`cupeler-controller` long-term port strategy:**
   - *Consensus recommendation:* Keep `reconcile_cupel` on [`ClusterPort`](../crates/cupeler-controller/src/port.rs) as the reference during this CIP. Long term, validate one vertical slice (fence → mark scrub complete → unfence) over async `kube::Api` comparing traces, conflicts, and restart recovery against `ClusterPort` before retiring either backend. Track migrating `SandboxBackend` (which shares `run_sync_on_handle` in [`cupeler-sandbox/src/kube_backend.rs`](../crates/cupeler-sandbox/src/kube_backend.rs)) separately.
3. **State-key / digest ergonomics:**
   - *Consensus recommendation:* Start with a **typed, comparable `StateKey` projection** deriving ordinary `Hash` and `Eq` (hash indexes candidates; key equality merges states), with hand-written rank and bounded time-relation projections using **exhaustive destructuring** so adding a field forces a compile-time decision. Defer any proc-macro derive crate until two consumers show repeated boilerplate.
4. **Concurrent in-flight requests inside one `async` reconcile:**
   - *Consensus recommendation:* Use a plain `current_thread` Tokio runtime for the real `kube::Client` (no bufferless seam). Guarantee sequential requests in `0.1.0` and report unsupported concurrent in-flight mutating overlap explicitly as **`EsrOutcome::Inconclusive`** (so controller error handling cannot turn a modeling gap into a passing run). Note empirically that `cupeler`'s `kube_port` writes are sequential and `minkgw`'s `join!`/`try_join!` sites are outside mutating controller reconciles. When fan-out permutations are needed later, expose pending operations directly inside the in-memory `Service` as model choices (including both commit orders for two writes with the same RV) while keeping the production `kube::Client` API.
5. **Server-Side Apply (`Patch::Apply`) in `InMemoryApiServer`:**
   - *Consensus recommendation:* Choose **fail-closed SSA in Phase 2** (option b) scoped to `minkgw`'s five cited call-site shapes (`backend_tls_policy.rs`, `provisioner.rs`, `service_lifecycle.rs`, `status.rs`, `tls_policy.rs`). Distinguish ***known atomic*** vs. ***unknown*** list topology (an empty registry never treats unknown lists as atomic!), enforce `managedFields` ownership, `409 Conflict` (`force=false`), ownership transfer (`force=true`), and omitted-field removal on main and `/status`. Stop verification with **`EsrOutcome::Inconclusive`** on unsupported operations or unknown list topology, and verify disjoint apply, conflict, force takeover, and field omission against a real apiserver in Phase 2 exit tests.
6. **Repository lifecycle:**
   - *Consensus recommendation:* Keep one workspace through both adoptions and `0.1.0`. Add a CI check building a small external consumer against the packaged crates with minimal features. Split `cupeler-esr` out first only when independent release cadence, MSRV, or maintainership justifies it.
7. **MSRV and semver policy for published library crates:**
   - *Consensus recommendation:* Give library crates their own `rust-version` pinned to the **lowest compiler version actually exercised per crate in CI** (starting with the tested workspace pin `1.100.1` unless a lower toolchain is green in CI). Hold that floor across all of `0.1.x`, reserve `0.2` for MSRV bumps or breaking API changes, and treat changes to verification semantics as release-note material even when signatures stay stable.
8. **Cross-object `resourceVersion` ordering for `LIST`/`WATCH`:**
   - *Consensus recommendation:* Use **one order-preserving relative RV rank per modeled revision domain** (per resource type for independent watch streams), covering list watermarks, watch cursors, retained events, caches, and in-flight replay values, keeping **absent and `"0"` distinct** (if a cursor between A and B would replay only B, reversed write order yields a different key). Use a global order only for a model promising a shared timeline across resources.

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
