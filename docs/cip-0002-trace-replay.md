# CIP-0002: Generic Trace-Replay Model Checking and Thread-Interleaving Primitives in `cupeler-esr`

- **CIP:** 0002
- **Title:** Generic Trace-Replay Model Checking and Thread-Interleaving Primitives in `cupeler-esr`
- **Status:** Draft (Revised after Review — Consensus Reached on Q1–Q5)
- **Created:** 2026-12-29
- **Affected Components:** `crates/cupeler-esr` (plus `.github/workflows/ci.yml` smoke-build version lookup and `docs/minkgw-adoption-guide.md` upon implementation)
- **Schema / Deployment Impact:** None (`cupeler.org/v1alpha1` `Cupel` CRD, `deploy/` runtime behavior, and controller runtime are unchanged; `cupeler-esr` remains zero-dependency `std`-only and `#![forbid(unsafe_code)]`. Note: `cupeler-core` has a normal dependency on `cupeler-esr`, so the `race` module enters `cupeler`'s binary dependency graph, though it pulls zero extra dependencies and is inert unless called; downstream operators keep `cupeler-esr` strictly in `[dev-dependencies]`.)

---

## 1. Context & Problem Statement

[CIP-0001](cip-0001-lib.md) extracted `cupeler-esr` (`0.1.0` on crates.io) as a generic, zero-dependency (`std`-only) verifier for **MIP-0003** bounded *Eventually Stable Reconciliation* (ESR). While `cupeler-esr` covers controller state-machine checking well, [`minkgw/minkgw`](https://github.com/minkgw/minkgw)'s **MIP-0004** (dataplane verification) introduced a separate test-only crate, [`crates/minkgw-model-check`](https://github.com/minkgw/minkgw/tree/main/crates/minkgw-model-check) (~850 LOC of `std`-only code plus tests), containing three general-purpose verification modules that overlap heavily with `cupeler-esr` yet cannot currently be replaced by `cupeler-esr 0.1.0`.

### Current Consumers of `crates/minkgw-model-check`

1. **Control-plane identity & gRPC stream model** (`crates/minkgw-controller/src/esr_model/identity.rs`):
   - Exercises the production `ConfigServer` and `DataPlaneAuthenticator` under a paused clock with asynchronous `TokenReview` responses, reconnects, and floods.
   - Uses `search::{World, explore, Exploration}`, `CheckGraph::{shortest_paths, components}`, `EdgeRef`, and a custom `Unsafe` / `BadCycle` / `BadEnd` progress verdict (not ESR's closed-resting-timer termination rule).
2. **Core dataplane models and unit race tests** (`crates/minkgw-dataplane-core/src/dp_model/` plus `pool.rs` and `outlier.rs`):
   - Models the listener manager, startup gate, config receiver, outlier ejection, idle sessions, L4 selection, and mirroring via `search::{World, assert_equal_futures}`, `CheckGraph::{any_sleep_blocked, forbidden_edge_at_rest, shortest_cycle, shortest_path_within}`, and a domain verdict (`UnsafeStep`, `BadCycle`, `BadTerminal`, `RestingEffect`, `MissedBind`).
   - Uses `race::{checkpoint, gate}` in `pool.rs` and `outlier.rs` to deterministically reproduce concurrent selection/ejection races.
3. **Proxy runtime models** (`crates/minkgw-dataplane/src/rama/dp_model/`):
   - Combines `race::{Stepped, Progress}` OS threads with `search::{World, explore, Exploration, assert_equal_futures}` in `budget.rs` (exhaustive interleaving **at checkpoint granularity** of concurrent HTTP/1 pool returns, takes, and sweeps), plus `arrival.rs` and `requests.rs`.

### Gap Comparison: `minkgw-model-check` vs. `cupeler-esr 0.1.0`

| Capability | `minkgw-model-check` | `cupeler-esr 0.1.0` | Gap to Close |
| --- | --- | --- | --- |
| Graph primitives (`CheckGraph`, `ShortestPaths`, `Components`, `EdgeRef`, Tarjan SCC, `shortest_cycle`) | `src/lib.rs` | `src/graph.rs` | Missing `shortest_path_within`, `forbidden_edge_at_rest`, and `any_sleep_blocked`; also fix `shortest_cycle` membership check before its self-loop fast path. |
| Raw trace-replay exploration returning `Exploration<W>` (`graph`, `keys`, `steps`) | `src/search.rs` (`explore`) | `src/explore.rs` (`explore_replay_world_with_threads`) | `explore_replay_world_with_threads` consumes `CheckGraph` immediately inside `verify_check_graph_core` and returns only `EsrReport`, preventing custom/progress verdicts and post-exploration edge assertions. |
| Lean non-controller replay trait | `search::World` (no `Observable` or `mutated_server`) | `model::ReplayWorld` (`clean_start_observable` already defaults to `None`; `Observable`/`observable` and `mutated_server` are mandatory) | Non-controller protocol/dataplane models must still supply dummy `Observable`/`observable` and `mutated_server` hooks, and cannot retrieve `Exploration<W>`. |
| Key-visible replay determinism check | `search::replay` asserts `W::key(&harness) == *expected` and returns `Inconclusive("divergent replay ...")` | `replay_step` and clean-start replay in `explore.rs` skip checking `keys[from_id]` | Key-visible hidden-state drift during prefix replay can go undetected in `cupeler-esr 0.1.0`. |
| Key-abstraction soundness cross-check | `search::assert_equal_futures(world, depth)` | Not present | Key-merge assertions (comparing `observable` and resting-invariant status) cannot catch over-merging that alters enabled steps, effects, or successor keys. |
| Parallel BFS worker setup, scheduling, and panics | `inherit_fault`, `AtomicUsize` work-stealing, index-ordered merge, `resume_unwind` | Static `tasks.chunks(...)`, no worker-init hook, `.expect("replay worker thread panicked")` | Thread-local fault-injection flags cannot propagate to workers, static chunking risks straggler imbalance, and panic payloads are replaced with a generic message. |
| Deterministic OS-thread interleaving | `src/race.rs` (`checkpoint`, `gate`/`Gate`/`Held`, `Stepped<T>`, `Progress<T>`) | Not present | Reusable `std`-only concurrency testing primitive is missing (also useful for `cupeler-kube-runtime` tests). |

### Goals & Non-Goals

**Goals:**
- Close all seven gaps above so `minkgw/minkgw` can retire `crates/minkgw-model-check` entirely and depend only on `cupeler-esr` (in `[dev-dependencies]`).
- Make `cupeler-esr`'s existing `ReplayWorld` explorer strictly sounder by enforcing key-visible prefix-replay verification (including terminal nodes) and deterministic panic/error reporting.
- Keep `cupeler-esr` zero-dependency (`std`-only), `#![forbid(unsafe_code)]`, portable to targets without 64-bit atomics, and compatible with Edition 2024 / MSRV `1.100.1`.
- Preserve deterministic, thread-count-independent exploration graphs, edge ordering, first error, and lowest-index panic reporting.
- Keep `race` safe against leaked thread-local gates on reused threads (via `!Send` `GateGuard`) and unbounded drops (via `patience`-bounded completion waits).

**Non-Goals:**
- Extracting dataplane-specific worlds or verdicts (`dp_model/verdict.rs`, `Effects::touches_sockets`, `Failure::MissedBind`, `rama/dp_model/*`) into `cupeler-esr`. Those stay in `minkgw`, layered directly over `cupeler-esr`'s graph and exploration APIs.
- Putting `#![cfg(not(coverage))]` at the published `cupeler-esr` crate root. Unlike a workspace-private crate, a published library must always compile normally; consumers gate their own `#[cfg(all(test, not(coverage)))]` model modules and `checkpoint(...)` calls (with `cupeler-esr` strictly in `[dev-dependencies]` so downstream production binaries incur zero cost).
- Replacing `loom` or `shuttle` (assessed in [CIP-0001 §2.3](cip-0001-lib.md)). `loom` and `shuttle` target low-level lock/channel code using shadow synchronization primitives; `cupeler_esr::race` targets unmodified production code built on real `std::sync`, `DashMap`, `ArcSwap`, and `tokio` primitives at named checkpoint granularity.
- Introducing a second async runtime or executor inside `cupeler-esr`.

---

## 2. Design Options Considered

### 2.1 Crate Packaging: Fold into `cupeler-esr` vs. New 5th Crate

| Option | Pros | Cons | Decision |
| --- | --- | --- | --- |
| **Fold into `cupeler-esr`** | Shares `CheckGraph`, `Components`, `ShortestPaths`, and `EdgeRef` directly with zero adapter layer; keeps `cupeler-esr` `std`-only and zero-dependency; avoids releasing/version-locking a 5th crate; reuses existing CI packaging & coverage gates. | Slightly broadens `cupeler-esr`'s scope beyond strict ESR (covers general bounded trace-replay & thread-interleaving verification). `race` also enters `cupeler`'s binary dep graph via `cupeler-core`, though it is inert unless called. | **Adopted (Q4/Q5)** |
| Separate 5th crate (`cupeler-model-check` or `cupeler-replay`) | Narrower crate name for `cupeler-esr`. | Duplicates graph/SCC types or forces a dependency edge from `cupeler-esr` onto the new crate; adds release/Trusted Publishing overhead for ~500 LOC of `std`-only code. | Rejected |

### 2.2 SemVer & Trait Hierarchy: `0.1.x` Additive vs. `0.2.0` Unified

- **Option A — Additive `0.1.1` (Adopted — Q1):**
  - Introduce a lean `TraceWorld` trait alongside the existing `ReplayWorld` trait.
  - Add defaulted `worker_init` and `step_label` methods to `ReplayWorld` so existing `0.1.0` implementors continue to compile unchanged, avoiding a `0.2.0` break that would ripple through `cupeler-k8s-model`'s re-exports of `cupeler-esr` types.
  - Share **one private BFS engine with a per-successor observation hook** powering both `TraceWorld` and `ReplayWorld` so there are not two parallel explorers to keep in sync.
- **Option B — Unified `0.2.0`:**
  - Make `ReplayWorld: TraceWorld` (or replace `ReplayWorld` with `TraceWorld` plus an ESR adapter).
  - *Caveat noted in review:* an ESR adapter that consumed only a merged `Exploration<W>` would lose existing per-incoming-successor checks (`observable` equality, resting-invariant status equality, and `check_safety_invariant` on the concrete harness before merging). Even under Option B, the shared engine would still require the per-successor observation hook.
  - *Decision:* Rejected for now in favor of **Option A** (zero downstream breaking churn; single shared internal BFS engine).

### 2.3 Progress Verdict Helper vs. Graph Primitives Only

| Option | Pros | Cons | Decision |
| --- | --- | --- | --- |
| Graph primitives + `Exploration<W>` only | Smallest possible API surface. | Every non-controller model (`identity.rs`, `dp_model/verdict.rs`, `rama/dp_model/run.rs`) re-implements the same ~70 LOC of `UnsafeStep` / `BadCycle` / `BadTerminal` / `RestingEffect` traversal over `CheckGraph`. | Rejected |
| **Graph primitives + `progress` verdict helper** | Small, domain-agnostic `progress` module parameterized by closures (`is_good`, `edge_violation`, `forbidden_at_rest`) with a flat `Result<(), ProgressError>` covers `identity.rs`, `rama/dp_model/run.rs`, and 4 of 5 checks in `dp_model/verdict.rs`, while domain checks like `MissedBind` stay cleanly in `minkgw` on top of `Exploration<W>`. | Adds one small module (~120 LOC) with explicit per-consumer cycle semantics distinct from ESR. | **Adopted (Q2)** |

---

## 3. Detailed Module & API Specifications

All new modules live under `crates/cupeler-esr/src/`, inherit `#![forbid(unsafe_code)]`, add zero dependencies outside `std`, and avoid unconditional 64-bit atomics.

### 3.1 `cupeler_esr::graph` Additions & Membership Fix

Add three methods to `CheckGraph<E>`, derive `PartialEq, Eq` on `CheckNode<E>` and `CheckGraph<E>` (matching `CheckEdge<E>`, required for `Exploration`/`ExploreError` equality), and share one internal BFS walk helper between `shortest_cycle` and `shortest_path_within`:

```rust
impl<E> CheckGraph<E> {
    /// Returns `true` if any node in `members` is marked `sleep_blocked`.
    #[must_use]
    pub fn any_sleep_blocked(&self, members: &[usize]) -> bool;

    /// Returns a shortest path over followed edges staying within `members`.
    ///
    /// Checks `members.contains(&from) && members.contains(&to)` before any
    /// zero-length shortcut: returns `Some(Vec::new())` when `from == to` and
    /// `from` is in `members`, and `None` if either endpoint is outside
    /// `members` or unreachable.
    #[must_use]
    pub fn shortest_path_within<F: Fn(&CheckEdge<E>) -> bool>(
        &self,
        from: usize,
        to: usize,
        members: &[usize],
        follow: F,
    ) -> Option<Vec<EdgeRef>>;

    /// Returns a reachable system edge staying inside `component` whose effect
    /// satisfies `forbidden_at_rest`, breaking ties deterministically by
    /// `(paths.distance(from), from, edge_index)`.
    #[must_use]
    pub fn forbidden_edge_at_rest<F: Fn(&E) -> bool>(
        &self,
        components: &Components,
        component: usize,
        paths: &ShortestPaths,
        forbidden_at_rest: F,
    ) -> Option<EdgeRef>;
}
```

**Bug fix and behavioral notes:**
- **Existing `shortest_cycle` bug fix:** `crates/cupeler-esr/src/graph.rs:276-286` currently checks self-loops *before* verifying `member_set.contains(&entry)`, so `shortest_cycle(0, &[1], follow_system)` erroneously returns a self-loop at `0` even though `0` is excluded. The shared helper must check endpoint membership **before** either the self-loop shortcut (`shortest_cycle`) or the zero-length shortcut (`shortest_path_within`).
- `forbidden_edge_at_rest` uses `edge.kind.is_system()` (matching `EdgeKind` in `cupeler-esr`) and filters to `paths.is_reachable(from)` so unreachable nodes with `distance == usize::MAX` are never returned.
- **Documented difference from `minkgw-model-check`:** `ShortestPaths::closest` in `cupeler-esr` filters unreachable nodes and breaks distance ties by `(distance, node_id)`, whereas `minkgw-model-check`'s `ShortestPaths::closest` uses slice order and does not filter unreachable entries. Callers relying on deterministic node-ID tie-breaking benefit from `cupeler-esr`'s existing contract.

### 3.2 `cupeler_esr::replay` — Generic Trace-Replay Explorer

#### Core trait

```rust
/// A non-`Clone` scenario explored by deterministic prefix replay without
/// requiring ESR's `Observable` or `mutated_server` hooks.
pub trait TraceWorld: Sync {
    /// Non-`Clone` harness reconstructed by [`Self::start`] on each thread.
    type Harness;
    /// Comparable state key identifying explored states.
    type Key: Clone + Debug + Eq + Hash + Send + Sync;
    /// Transition label/command type.
    type Step: Clone + Debug + PartialEq + Send + Sync;
    /// Effect payload recorded on every explored edge.
    type Effect: Clone + Debug + PartialEq + Send;

    /// Human-readable scenario name for diagnostics and reports.
    fn name(&self) -> &'static str;

    /// Maximum distinct states to explore before returning
    /// [`InconclusiveReason::MaxStatesExceeded`].
    fn max_states(&self) -> usize;

    /// Builds a fresh initial harness for replaying a prefix.
    fn start(&self) -> Result<Self::Harness, Inconclusive>;

    /// Extracts the comparable key for `harness`.
    fn key(harness: &Self::Harness) -> Self::Key;

    /// Applies `step` to `harness` and returns its observed effect.
    fn apply(harness: &mut Self::Harness, step: &Self::Step) -> Result<Self::Effect, Inconclusive>;

    /// Returns steps enabled in `(prefix, key)` in deterministic order.
    ///
    /// **Soundness requirement:** `explore_trace` invokes `enabled` only with
    /// the first-discovered prefix for each `Key`; implementations MUST ensure
    /// the returned step list depends only on `key` (otherwise merging is
    /// unsound beyond the depth checked by [`check_equal_futures`]).
    fn enabled(
        &self,
        prefix: &[Self::Step],
        key: &Self::Key,
    ) -> Result<Vec<Self::Step>, Inconclusive>;

    /// Classifies `step` as `User`, `System`, or `SystemTimer`.
    fn edge_kind(step: &Self::Step) -> EdgeKind;

    /// Formats `step` for `CheckEdge::label` (defaults to `format!("{step:?}")`).
    fn step_label(step: &Self::Step) -> String {
        format!("{step:?}")
    }

    /// Captures thread-local setup (for example, deliberate mutation/fault flags)
    /// from the calling thread and replays it before running tasks.
    ///
    /// The returned closure is `'static` (it must capture owned values rather
    /// than borrowing `self`). It is captured on the calling thread *before*
    /// spawning workers and invoked consistently on **both** single-thread
    /// (`threads == 1`) and multi-thread (`threads > 1`) paths so fault tests
    /// behave identically regardless of worker count. Called once per BFS level
    /// (negligible cost relative to prefix replay).
    fn worker_init(&self) -> Box<dyn Fn() + Send + Sync + 'static> {
        Box::new(|| {})
    }
}
```

#### Exploration result, partial error preservation, and entry points

All wrapper types (`Transition<W>`, `Exploration<W>`, `ExploreError<W>`, `EqualFuturesError<W>`) use **hand-written** `Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, and `std::error::Error` implementations bounded strictly on the associated types — never `#[derive(...)]`, which would spuriously require `W: Debug + Clone + Eq` and break `.unwrap()` / `.unwrap_err()` for plain `W: TraceWorld`. Specifically, `Clone`/`Debug`/`PartialEq`/`Display`/`Error` require only `W: TraceWorld` (since `Key`, `Step`, and `Effect` already require those bounds), while `Eq` impls add explicit `W::Step: Eq, W::Effect: Eq` bounds (and `CheckNode<E>` / `CheckGraph<E>` gain `PartialEq, Eq`). Result/error/config structs and enums are marked `#[non_exhaustive]` for additive `0.1.x` evolution.

```rust
pub struct Transition<W: TraceWorld> {
    pub step: W::Step,
    pub effect: W::Effect,
    pub to: W::Key,
}

/// Complete (or partial, inside [`ExploreError`]) transition graph produced by
/// [`explore_trace`]. Node `n` has key `keys[n]`, and `steps[n][i]` corresponds
/// to `graph.nodes[n].edges[i]`.
pub struct Exploration<W: TraceWorld> {
    pub graph: CheckGraph<W::Effect>,
    pub keys: Vec<W::Key>,
    pub steps: Vec<Vec<W::Step>>,
}

impl<W: TraceWorld> Exploration<W> {
    pub fn edge_count(&self) -> usize;
    pub fn edges(&self) -> impl Iterator<Item = (&W::Key, &W::Step, &W::Effect, &W::Key)>;
    pub fn steps_of(&self, edges: &[EdgeRef]) -> Vec<W::Step>;
}

/// Returned by [`explore_trace`] when exploration stops early (`max_states` or
/// model error).
///
/// **Usage constraint:** do **not** pass `err.partial.graph` to
/// [`check_progress`](crate::progress::check_progress) — unexpanded frontier
/// nodes have no outgoing edges, causing false `BadTerminal` violations or
/// false `Ok(())` results on truncated graphs. Only eager `UnsafeStep` checks
/// are sound on a partial graph; use [`ExploreError::first_unsafe_step`].
#[non_exhaustive]
pub struct ExploreError<W: TraceWorld> {
    pub reason: InconclusiveReason,
    pub partial: Exploration<W>,
    /// The transition `(from_node, transition)` that exceeded `max_states`,
    /// when `reason` is [`InconclusiveReason::MaxStatesExceeded`]. Preserved
    /// separately because no target node exists in `partial.graph`.
    pub overflow_step: Option<(usize, Transition<W>)>,
}

impl<W: TraceWorld> ExploreError<W> {
    /// Scans reachable edges in `self.partial.graph` **plus**
    /// `self.overflow_step` for the closest eager `UnsafeStep` violation
    /// without treating unexpanded frontier nodes as terminal states.
    pub fn first_unsafe_step(
        &self,
        edge_violation: impl Fn(&W::Effect) -> Option<String>,
    ) -> Option<(Vec<W::Step>, String)>;
}

pub fn replay_trace<W: TraceWorld>(
    world: &W,
    steps: &[W::Step],
    expected: &W::Key,
) -> Result<W::Harness, Inconclusive>;

pub fn trace_successors<W: TraceWorld>(
    world: &W,
    prefix: &[W::Step],
    key: &W::Key,
) -> Result<Vec<Transition<W>>, Inconclusive>;

/// Explores `world` using `std::thread::available_parallelism()` worker threads.
pub fn explore_trace<W: TraceWorld>(world: &W) -> Result<Exploration<W>, ExploreError<W>>;

/// Explores `world` with an explicit worker count. For any `threads >= 1`, the
/// output graph, node IDs, edge order, first reported `Err`,
/// `ExploreError::partial` (holding **exactly** the nodes and edges merged
/// strictly before the lowest failing task index), `ExploreError::overflow_step`
/// (the lowest-index overflow transition), and lowest-index **indexed task**
/// panic payload are identical.
pub fn explore_trace_with_threads<W: TraceWorld>(
    world: &W,
    threads: usize,
) -> Result<Exploration<W>, ExploreError<W>>;
```

#### Unmerged key-abstraction soundness check

Because the unmerged trace tree grows exponentially with depth, `check_equal_futures` requires explicit depth and transition bounds and rejects vacuous zero-revisit passes by default:

```rust
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EqualFuturesConfig {
    pub max_depth: usize,
    pub max_transitions: usize,
    pub min_revisits: usize,
}

impl EqualFuturesConfig {
    /// Creates a config with `min_revisits = 1` so `max_depth = 0` or a
    /// revisit-free tree cannot vacuously pass.
    #[must_use]
    pub const fn new(max_depth: usize, max_transitions: usize) -> Self {
        Self {
            max_depth,
            max_transitions,
            min_revisits: 1,
        }
    }
}

#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EqualFuturesReport {
    pub keys_seen: usize,
    pub revisits: usize,
    pub transitions_checked: usize,
}

#[non_exhaustive]
pub enum EqualFuturesError<W: TraceWorld> {
    Inconclusive(InconclusiveReason),
    TransitionLimitExceeded {
        max_transitions: usize,
    },
    InsufficientRevisits {
        revisits: usize,
        min_revisits: usize,
    },
    DivergentFutures {
        key: W::Key,
        prefix: Vec<W::Step>,
        expected: Vec<(W::Step, W::Effect, W::Key)>,
        observed: Vec<(W::Step, W::Effect, W::Key)>,
    },
}

/// Walks the unmerged trace tree up to `config.max_depth` (bounded by
/// `config.max_transitions`) and verifies that every revisit to the same `Key`
/// exposes identical `(Step, Effect, NextKey)` futures.
///
/// Passing provides bounded *evidence* for the key abstraction up to
/// `max_depth`, not a proof that merges beyond `max_depth` are sound.
pub fn check_equal_futures<W: TraceWorld>(
    world: &W,
    config: EqualFuturesConfig,
) -> Result<EqualFuturesReport, EqualFuturesError<W>>;

/// Convenience panicking wrapper returning [`EqualFuturesReport`].
pub fn assert_equal_futures<W: TraceWorld>(
    world: &W,
    config: EqualFuturesConfig,
) -> EqualFuturesReport;
```

#### Shared internal BFS engine, soundness fixes, and deterministic panics

Both `explore_trace_with_threads` and the existing `explore_replay_world_with_threads` delegate to one private BFS engine parameterized by a per-successor observation hook (preserving `ReplayWorld`'s existing pre-merge checks for `observable` equality, resting-invariant status equality, and `check_safety_invariant` on the concrete harness). That engine provides:

1. **Key-visible prefix-replay verification (including terminal nodes):**
   - Verify `W::key(&harness) == keys[from_id]` after replaying `prefixes[from_id]` in both `replay_step` and clean-start oracle evaluation (`verify_check_graph_core`).
   - Re-validate every discovered node **once**, including terminal nodes with no enabled steps (so a nondeterministic step into a `BadTerminal` state is caught even though that node is never expanded as a prefix).
   - On mismatch, fail closed with `InconclusiveReason::ModelError(Inconclusive("divergent replay ..."))`.
   - *Scope note:* this detects **key-visible** divergence only; hidden state that changes only `Effect` without affecting `Key` is not detected by key equality alone. Because this upgrade can turn some `Converged` results in `0.1.0` into `Inconclusive`, it will be called out in `CHANGELOG.md` for `0.1.1`.
2. **Dynamic `AtomicUsize` work-stealing with deterministic error & panic ordering:**
   - Wrap each worker task in `std::panic::catch_unwind(std::panic::AssertUnwindSafe(...))` and store each task's `TaskOutcome` (`Ok(val)`, `Err(reason)`, or `Panic(Box<dyn Any + Send>)`) under its task index.
   - After the `std::thread::scope` joins all workers, sort results strictly by task index.
   - **Precedence within a BFS level:** panics take precedence over `Err(Inconclusive)` — if any task panicked, call `std::panic::resume_unwind` with the **lowest task index's** panic payload; otherwise, if any task returned `Err`, return the **lowest task index's** `Err` (while preserving `partial` in `ExploreError`).
   - This eliminates both nondeterministic worker-join panic ordering and swallowed generic panic messages.
3. **Consistent `worker_init` invocation and initializer-panic handling:** capture `world.worker_init()` once per BFS level on the calling thread *before* spawning workers, and run it for both `threads == 1` and `threads > 1`. Wrap each worker's `worker_init()` call in `std::panic::catch_unwind(std::panic::AssertUnwindSafe(..))`, recording any initializer panic under worker index `0..worker_count` (and skipping further tasks on that worker). After join, resume the **lowest worker index's** initializer panic ahead of indexed task panics and `Err(Inconclusive)`. (The thread-count-invariant panic contract applies strictly to indexed task panics; for deterministic `worker_init` closures, worker `0` panics first for any `threads >= 1`.)

*(Under Option A, `ReplayWorld` also gains defaulted `worker_init` and `step_label` methods.)*

### 3.3 `cupeler_esr::race` — Deterministic OS-Thread Interleaving

Port `minkgw-model-check::race` with thread-bound RAII cleanup (**`!Send` `GateGuard` via `Rc<()>`**), missed-checkpoint visibility, and bounded `Stepped::drop`:

```rust
/// Default timeout waiting for a thread to reach or leave a checkpoint.
pub const DEFAULT_PATIENCE: Duration = Duration::from_secs(10);

/// Stops the calling thread if a [`Gate`] or [`Stepped`] stop list installed on
/// **this thread** names `name`.
///
/// Explores interleavings at **named checkpoint granularity only** — it does
/// not model arbitrary schedules between checkpoints or weak-memory reorderings.
///
/// # Precondition
///
/// Callers must not hold any lock that another participating thread needs while
/// paused at this checkpoint.
pub fn checkpoint(name: &str);

/// Creates a one-shot gate at `at` and the controlling [`Held`] handle.
/// `Gate` is `Send` so it can be moved into a worker thread before installation.
pub fn gate(at: &'static str) -> (Gate, Held);

impl Gate {
    /// Installs this gate on the current thread and returns a thread-bound
    /// (`!Send + !Sync`) RAII guard that removes the registration on drop if it
    /// was never hit.
    #[must_use]
    pub fn install(self) -> GateGuard;
}

impl GateGuard {
    /// Returns `true` if `checkpoint` consumed this gate on the current thread.
    #[must_use]
    pub fn was_hit(&self) -> bool;

    /// Panics if this gate was dropped without ever being hit.
    pub fn assert_hit(self);
}

impl Held {
    pub fn wait(&self);
    pub fn wait_timeout(&self, timeout: Duration);
    /// Releases the paused worker (dropping an unreleased `Held` also releases
    /// the worker immediately, including during unwinding).
    pub fn release(self);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress<T> {
    At(&'static str),
    Done(T),
}

pub struct Stepped<T> { /* ... */ }

impl<T: Send + 'static> Stepped<T> {
    pub fn new(stops: Vec<&'static str>, work: impl FnOnce() -> T + Send + 'static) -> Self;
    pub fn new_with_patience(
        stops: Vec<&'static str>,
        patience: Duration,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Self;
    /// Advances the worker to its next checkpoint or completion.
    ///
    /// # Panics
    ///
    /// Panics with an explicit message if called after [`Progress::Done`], if
    /// the worker blocks past `patience`, or forwards the worker's panic payload.
    pub fn step(&mut self) -> Progress<T>;

    /// Stop names that have not yet been reached (detects misspelled,
    /// compiled-out, or wrong-thread checkpoints).
    #[must_use]
    pub fn remaining_stops(&self) -> &[&'static str];

    /// Panics if any declared stop name remains unhit after completion.
    pub fn assert_all_stops(&self);
}
```

**Design & portability notes:**
- **Zero 64-bit atomics (`Rc<()>` token):** `Gate::install` creates an `Rc<()>` token shared between the thread-local entry (`RefCell<Vec<(Rc<()>, Gate)>>`) and `GateGuard` (no `AtomicU64`, so 32-bit targets without 64-bit atomics such as `powerpc-unknown-linux-gnu` compile cleanly). `Rc<()>` automatically makes `GateGuard: !Send + !Sync` under `#![forbid(unsafe_code)]`, so holding a guard across `.await` in a `Send` task fails to compile rather than dropping on the wrong thread. `Rc::ptr_eq` removes only that exact registration on drop, and records whether it was already consumed for `was_hit()`/`assert_hit()`.
- **Bounded `Stepped::drop`:** `Stepped` tracks worker completion over a dedicated result channel. `Drop` drops the release channel so the worker can proceed, then waits on the completion channel for up to `patience` (**never** an unbounded `join()`). If it completes within `patience`, the handle is joined cleanly and **any worker panic payload is forwarded via `std::panic::resume_unwind` when `!std::thread::panicking()`** (so assertion failures while draining after an early drop are never silently swallowed); if it times out, the thread is detached and `Drop` panics *only* when `!std::thread::panicking()` (turning reverse-lock-order deadlocks into clear panics without double-panic aborts).
- **Single-thread scope of `checkpoint`:** `checkpoint(name)` inspects only the calling thread's TLS gates and stop list; it never intercepts checkpoints on child threads spawned by the code under test.
- **No crate-root `#![cfg(not(coverage))]`:** consumers keep `cupeler-esr` in `[dev-dependencies]` and guard instrumentation sites with `#[cfg(all(test, not(coverage)))]`.

### 3.4 `cupeler_esr::progress` — Generic Progress-After-Inputs-Stop Verdict

MIP-0003 ESR and MIP-0004 Progress answer different questions over the same `CheckGraph`:

| Property | MIP-0003 ESR (`cupeler_esr::checker`) | MIP-0004 Progress (`cupeler_esr::progress`) |
| --- | --- | --- |
| Non-closed system cycle (has exit to good state) | **Fails** (`Livelock`) | **Fails** only if the cycle contains a `!is_good` state (`BadCycle`); under `forbidden_at_rest = \|_\| false`, a cycle of `is_good` states with a harmless exit passes. |
| System cycle without `SystemTimer` | **Fails** (`Livelock`) | Under `forbidden_at_rest = \|_\| false`, **passes** if every member satisfies `is_good` — a timer-free busy loop over `good` states passes, so passing does **not** imply quiescence. Under `forbidden_at_rest = \|_\| true`, **fails** (`RestingEffect`). |
| Bad terminal state (no outgoing system edge) | Checked via resting invariants / oracle | **Fails** (`BadTerminal`). |
| Effect on any edge (including parallel edges into visited states) | Checked via `mutated_server` inside closed resting SCCs (`WriteLoop`) | **Fails** eagerly (`UnsafeStep`) when `edge_violation(&effect)` returns `Some(detail)`. |
| Forbidden system effect inside a system SCC | Covered by `WriteLoop` (closed resting SCCs) or `Livelock` (non-closed system cycles) | **Fails** (`RestingEffect`) using `CheckGraph::forbidden_edge_at_rest` + shortest return cycle. |
| `sleep_blocked` node encountered | Excluded from resting checks per POR contract | Returns `Err(ProgressError::Inconclusive(..))` *after* checking eager `UnsafeStep` violations on reachable edges. |
| Empty graph (`nodes.is_empty()`) | Handled by checker | Returns `Err(ProgressError::Inconclusive(..))`, never a vacuous `Ok(())`. |

Proposed flat API (eliminating nested `Result<Result<_, _>, _>` so `is_ok()` / `?` / `.unwrap()` can never silently treat a counterexample as a pass):

```rust
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProgressFailure {
    UnsafeStep { detail: String },
    BadCycle,
    BadTerminal,
    RestingEffect,
}

#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgressCounterexample {
    pub failure: ProgressFailure,
    /// Indexed shortest path from node `0` (includes the offending step for
    /// `UnsafeStep` and ends at the entry node for `BadCycle` / `BadTerminal` /
    /// `RestingEffect`).
    pub path: Vec<EdgeRef>,
    /// Non-empty cycle witness for `BadCycle` and `RestingEffect`.
    pub cycle: Vec<EdgeRef>,
}

#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProgressError {
    Violation(ProgressCounterexample),
    Inconclusive(Inconclusive),
}

/// Checks progress after environment/user edges stop on a complete `CheckGraph`.
///
/// - Empty graphs return `Err(ProgressError::Inconclusive(..))`.
/// - All checks consider **reachable nodes only** (`paths.is_reachable(n)`).
/// - Priority order:
///   1. `UnsafeStep` on any reachable edge (checked *before* `sleep_blocked` so
///      concrete counterexamples survive pruning).
///   2. `ProgressError::Inconclusive` if any reachable node is `sleep_blocked`.
///   3. `BadCycle`, `BadTerminal`, `RestingEffect`.
pub fn check_progress<E>(
    graph: &CheckGraph<E>,
    is_good: impl Fn(usize) -> bool,
    edge_violation: impl Fn(&E) -> Option<String>,
    forbidden_at_rest: impl Fn(&E) -> bool,
) -> Result<(), ProgressError>;
```

#### Explicit per-consumer cycle policy

| Downstream Consumer | `forbidden_at_rest` Policy | Rationale |
| --- | --- | --- |
| `minkgw-controller/src/esr_model/identity.rs` | `\|_\| false` | Allows `good` cycles with harmless effects while rejecting `Unsafe`, `BadCycle`, and `BadEnd`. |
| `minkgw-dataplane-core/src/dp_model/verdict.rs` | `Effects::touches_sockets` | Allows quiet `good` timer/resting cycles, rejects socket-touching resting cycles; domain check `MissedBind` runs on `Exploration::graph` after `check_progress` returns `Ok(())`. |
| `minkgw-dataplane/src/rama/dp_model/run.rs` (`assert_holds`) | **`\|_\| true`** | Preserves Rama's strict no-cycle rule: rejecting every internal system edge inside any system SCC rejects *all* system cycles (including `good` self-loops). Maps `RestingEffect` to Rama's stuck diagnostic. |

*(Because `TraceWorld` intentionally omits `is_good` and `bounds`, `minkgw` keeps those two methods on a small local extension trait used by its generic scenario runners.)*

---

## 4. Concrete `minkgw/minkgw` Migration Map

| `minkgw` File / Module | Replacement Using `cupeler-esr` | Notes |
| --- | --- | --- |
| `crates/minkgw-model-check/` | **Retired** | Entire crate removed from `minkgw` workspace. |
| `minkgw-model-check::lib` | `cupeler_esr::graph::{CheckGraph, CheckEdge, CheckNode, Components, EdgeKind, EdgeRef, ShortestPaths}` | Uses `EdgeKind::{User, System, SystemTimer}` instead of `is_system`/`is_timer` booleans. |
| `minkgw-model-check::search` | `cupeler_esr::replay::{TraceWorld, Exploration, ExploreError, Transition, EqualFuturesConfig, EqualFuturesReport, EqualFuturesError, replay_trace, trace_successors, explore_trace, explore_trace_with_threads, check_equal_futures, assert_equal_futures}` | `inherit_fault` moves to `worker_init`; `is_good`/`bounds` stay on a local `minkgw` extension trait. |
| `minkgw-model-check::race` | `cupeler_esr::race::{checkpoint, gate, Gate, GateGuard, Held, Stepped, Progress, DEFAULT_PATIENCE}` | Call sites bind `let _guard = gate.install();` (which is `!Send`) and assert unhit stops where appropriate. |
| `minkgw-controller/src/esr_model/identity.rs` | `TraceWorld` + `explore_trace` + `progress::check_progress` | `forbidden_at_rest = \|_\| false`; maps `ProgressCounterexample` to its diagnostic. |
| `minkgw-dataplane-core/src/dp_model/{explore,run,verdict}.rs` | `cupeler_esr::replay` + `progress::check_progress` | `forbidden_at_rest = Effects::touches_sockets`; domain `Effects`, `describe()`, and `Failure::MissedBind` remain in `minkgw`. |
| `minkgw-dataplane-core/src/{pool,outlier}.rs` | `cupeler_esr::race::{checkpoint, gate}` | Guarded by `#[cfg(all(test, not(coverage)))]` (`cupeler-esr` in `[dev-dependencies]`). |
| `minkgw-dataplane/src/rama/dp_model/{budget,arrival,requests,run}.rs` | `cupeler_esr::race::{Stepped, Progress}` + `cupeler_esr::replay` + `progress::check_progress` | **`forbidden_at_rest = \|_\| true`** so every system cycle (including `good` self-loops) fails, matching existing `assert_holds` on all 32 two-node graphs; maps `RestingEffect` to its stuck diagnostic. |

---

## 5. Soundness & Failure-Mode Matrix

| Failure Mode | Mitigation in CIP-0002 |
| --- | --- |
| Key-visible divergent prefix replay (hidden global/env/RNG state) | `replay_trace`, `replay_step`, clean-start oracle replay, and once-per-node terminal-state re-validation assert `W::key(&harness) == expected`, failing closed with `Inconclusive`. *(Hidden state affecting only `Effect` without changing `Key` is outside key-only comparison.)* |
| Key over-merging hiding distinct future behavior | `check_equal_futures` walks the bounded unmerged trace tree (`max_depth`, `max_transitions`, `min_revisits >= 1`) and returns exact `(key, prefix, expected, observed)` divergence. |
| Thread-schedule nondeterminism in parallel BFS | Dynamic `AtomicUsize` work-stealing followed by sort-by-task-index before inserting nodes/edges, returning `Err`, populating `ExploreError::{partial, overflow_step}`, or resuming panics. |
| Nondeterministic or swallowed worker / initializer panics | `catch_unwind(AssertUnwindSafe(..))` wraps both `worker_init()` (ordered by worker index `0..worker_count`, taking precedence over tasks) and each indexed task (lowest task index wins over higher-index panics and `Err(Inconclusive)`), resumed via `std::panic::resume_unwind`. |
| Early `max_states` / model error hiding concrete counterexample or misleading `check_progress` | `ExploreError { reason, partial, overflow_step }` preserves already-discovered edges **plus** the exact overflow transition; callers use `ExploreError::first_unsafe_step` (never `check_progress(&err.partial.graph, ..)`). |
| Leaked thread-local `Gate` on reused worker threads | `Gate::install` returns `GateGuard: !Send + !Sync` holding an `Rc<()>` token (no 64-bit atomics); cross-thread drop fails to compile, and `Rc::ptr_eq` removes the exact registration on drop. |
| Silent missed checkpoints (typo, compiled out, wrong thread) | `GateGuard::was_hit`/`assert_hit` and `Stepped::remaining_stops`/`assert_all_stops`. |
| Deadlock or swallowed panic on `Stepped::drop` / lock-held checkpoint | Precondition documented; `Stepped::drop` uses a `patience`-bounded completion channel wait (never an unbounded `join()`), forwarding any draining worker panic via `resume_unwind` or panicking on timeout *only* when `!std::thread::panicking()`; `Held::drop` always unblocks its worker. |
| Nested `Result` masking a progress violation as `Ok` | Flat `Result<(), ProgressError>` (`Violation` vs. `Inconclusive`). |
| Crate-root `cfg(coverage)` breaking downstream builds | No `#![cfg(not(coverage))]` on `cupeler-esr`; downstream consumers keep `cupeler-esr` in `[dev-dependencies]` and gate their own instrumentation. |
| Parallel edges sharing the same label | `EdgeRef = (node, edge_index)` identifies every transition uniquely across `CheckGraph`, `ShortestPaths`, `shortest_path_within`, `shortest_cycle`, `forbidden_edge_at_rest`, and `ProgressCounterexample`. |

---

## 6. Testing, Coverage & CI Strategy

- **Unit & integration tests in `crates/cupeler-esr`:**
  - `graph`: `any_sleep_blocked`; excluded-entry regression tests for both `shortest_cycle` (including self-loop on excluded node `0`) and `shortest_path_within`; included-entry empty path (`shortest_path_within`) vs. non-empty cycle (`shortest_cycle`); `forbidden_edge_at_rest` (ignores non-system, exits, and unreachable nodes; deterministic `(distance, node, edge_idx)` tie-breaking); `PartialEq`/`Eq` on `CheckNode`/`CheckGraph`.
  - `replay`: thread-count invariance across `[1, 2, 5, 64]` (including `ExploreError::partial` and `overflow_step`); deterministic first-`Err` reporting across tied-depth errors; multi-panic deterministic lowest-index panic test (e.g., 8 tasks across 4 threads with tasks 1..7 panicking); panic-vs-`Err` precedence test; focused `worker_init` panic test (verifying lowest worker index wins ahead of task panics and `Err`); `worker_init` fault propagation tested on **both** `threads == 1` and `threads > 1`; key-visible divergent-replay detection on internal, oracle, and **terminal** nodes; `ExploreError::first_unsafe_step` catching both in-graph and `overflow_step` violations (plus confirming `partial` is never passed to `check_progress`); `check_equal_futures` catching intentional over-merging, `InsufficientRevisits`, and `TransitionLimitExceeded`; compile check proving `W: TraceWorld` without `Debug`/`Clone`/`Eq` works with `.unwrap()` / `.unwrap_err()`.
  - `race`: one-shot `gate` blocking/release; `compile_fail` doctest proving `GateGuard` is `!Send` (cannot be held across `.await` in a `Send` task) **paired with a compiling positive-control doctest** using the exact same setup holding an uninstalled `Gate` (`Gate: Send`); dropping the second of two same-name gates before hitting the first; `GateGuard::was_hit`/`assert_hit`; `Stepped` multi-stop sequencing and `remaining_stops`/`assert_all_stops`; `step()` panicking after `Done`; dropping an unreleased `Held` unblocking its worker; bounded `Stepped::drop` timeout with two lock-coupled `Stepped` workers (must fail/timeout instead of hanging); `Stepped::drop` forwarding a panic from a draining worker when `!std::thread::panicking()` (and not double-panicking when already unwinding); worker panic forwarding; and missed-checkpoint timeout failure.
  - `progress`: **Rama vs. identity parity test** (same `good` self-loop passes with `|_| false` and fails with `|_| true`); `UnsafeStep` on parallel duplicate-target edge; `UnsafeStep` beating `sleep_blocked` `Inconclusive`; `BadCycle` with exit to good state; `BadTerminal`; `RestingEffect`; empty-graph `Inconclusive`; and unreachable-node exclusion.
- **Coverage gates:** All new modules reside in `crates/cupeler-esr` and are covered by the existing `cargo coverage` (`>= 85%` unverified gate in `.cargo/config.toml`).
- **Packaging & CI:** Update CI's `Check external consumer smoke build` in `.github/workflows/ci.yml` to derive the workspace version dynamically from `Cargo.toml` (replacing hardcoded `0.1.0` paths) and exercise `cupeler_esr::replay`, `cupeler_esr::progress`, and `cupeler_esr::race` from the packaged `.crate` tarball.

---

## 7. Phased Implementation Plan

1. **Phase 1 — `graph` helpers, bug fix, & shared BFS engine:**
   - Fix `shortest_cycle` membership-before-fast-path ordering and add `any_sleep_blocked`, `shortest_path_within`, and `forbidden_edge_at_rest` in `crates/cupeler-esr/src/graph.rs` (sharing one internal BFS walk helper).
   - Extract the shared private BFS engine with a per-successor observation hook, adding key-visible prefix-replay verification (including terminal nodes), `AtomicUsize` work-stealing with `catch_unwind` index-ordered panic/`Err` reporting, and `worker_init` on both `threads == 1` and `threads > 1`.
2. **Phase 2 — `replay` and `progress` modules:**
   - Add `crates/cupeler-esr/src/replay.rs` (`TraceWorld`, `Transition`, `Exploration`, `ExploreError`, `EqualFuturesConfig`, `EqualFuturesReport`, `EqualFuturesError`, `replay_trace`, `trace_successors`, `explore_trace`, `explore_trace_with_threads`, `check_equal_futures`, `assert_equal_futures`) with hand-written bounded trait impls and `#[non_exhaustive]`.
   - Add `crates/cupeler-esr/src/progress.rs` (`ProgressFailure`, `ProgressCounterexample`, `ProgressError`, `check_progress`).
3. **Phase 3 — `race` module:**
   - Add `crates/cupeler-esr/src/race.rs` (`DEFAULT_PATIENCE`, `checkpoint`, `gate`, `Gate`, `GateGuard` with `Rc<()>` token, `Held`, `Stepped`, `Progress`).
4. **Phase 4 — Prototype migration, lockstep release & guide update:**
   - **First, prototype the `minkgw/minkgw` migration against a pinned git `rev` of `cupeler/cupeler`** to validate every signature and retire `crates/minkgw-model-check` while APIs can still change.
   - Update `.github/workflows/ci.yml`'s `Check external consumer smoke build` to derive the version dynamically from `Cargo.toml` instead of hardcoding `0.1.0`.
   - Cut a **lockstep workspace `v0.1.1` release** (because `cupeler-esr` uses `version.workspace = true` and `release.yml` requires all 9 workspace packages to match the tag's version, this bumps `[workspace.package].version` for all 9 crates, updates `deploy/deployment.yaml`'s image tag, and documents the new key-visible divergent-replay `Inconclusive` behavior in `CHANGELOG.md`).
   - Update `docs/minkgw-adoption-guide.md` (including updating the `minkgw-dataplane` / `minkgw-dataplane-core` row to reflect `[dev-dependencies]` verification usage).

---

## 8. Review Consensus & Decisions (Former Open Questions Q1–Q5)

All five design questions reached consensus during PR #22 review:

- **Q1 (SemVer & trait hierarchy):** **Option A** (`0.1.1` additive `TraceWorld` alongside `ReplayWorld`) backed by **one shared private BFS engine** with a per-successor observation hook (avoiding a `0.2.0` break across `cupeler-k8s-model`'s re-exports while preserving all existing ESR pre-merge checks).
- **Q2 (`progress` module inclusion):** **Include `cupeler_esr::progress::check_progress`** with a flat `Result<(), ProgressError>` and explicit per-consumer cycle policy (`|_| false` for identity, `touches_sockets` for `dp_model/verdict.rs`, **`|_| true` for Rama**). `minkgw` retains `is_good` and `bounds` on a local extension trait.
- **Q3 (`worker_init` signature):** **Keep the `'static` boxed closure** (`Box<dyn Fn() + Send + Sync + 'static>`), documented as capturing owned values rather than borrowing `self`, captured on the calling thread *before* spawning workers, and tested on both `threads == 1` and `threads > 1`.
- **Q4 (`race` gating):** **Always compile `cupeler_esr::race`** (zero extra deps, `Rc<()>` token for portability without 64-bit atomics, inert unless called). Acknowledge explicitly that `cupeler-core`'s normal dependency on `cupeler-esr` brings the module into `cupeler`'s binary dependency graph.
- **Q5 (Crate positioning):** **Keep the crate name `cupeler-esr`**, broaden its README/crate-level docs to cover general bounded trace-replay/interleaving verification, distinguish termination from eventual goodness in examples, and update `docs/minkgw-adoption-guide.md` where it currently states dataplane crates stay free of verification dependencies.

---

## 9. References

- [CIP-0001: Reusable Crates for Idiomatic Verified Rust Kubernetes Controllers](cip-0001-lib.md)
- [Adopting `cupeler-*` Reusable Crates in `minkgw/minkgw`](minkgw-adoption-guide.md)
- [`minkgw/minkgw` — MIP-0003: Verification](https://github.com/minkgw/minkgw/blob/main/docs/mip-0003-verification.md)
- [`minkgw/minkgw` — MIP-0004: Dataplane Verification](https://github.com/minkgw/minkgw/blob/main/docs/mip-0004-dp-verification.md)
- [`minkgw/minkgw` — `crates/minkgw-model-check`](https://github.com/minkgw/minkgw/tree/main/crates/minkgw-model-check)
- [`minkgw/minkgw` — `crates/minkgw-dataplane-core/src/dp_model/verdict.rs`](https://github.com/minkgw/minkgw/blob/main/crates/minkgw-dataplane-core/src/dp_model/verdict.rs)
- [`minkgw/minkgw` — `crates/minkgw-controller/src/esr_model/identity.rs`](https://github.com/minkgw/minkgw/blob/main/crates/minkgw-controller/src/esr_model/identity.rs)
- [`minkgw/minkgw` — `crates/minkgw-dataplane/src/rama/dp_model/budget.rs`](https://github.com/minkgw/minkgw/blob/main/crates/minkgw-dataplane/src/rama/dp_model/budget.rs)
- [`minkgw/minkgw` — `crates/minkgw-dataplane/src/rama/dp_model/run.rs`](https://github.com/minkgw/minkgw/blob/03fcfac75f32871751d4e59e980b4f1b20438c01/crates/minkgw-dataplane/src/rama/dp_model/run.rs#L35-L44)
