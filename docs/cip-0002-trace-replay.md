# CIP-0002: Generic Trace-Replay Model Checking and Thread-Interleaving Primitives in `cupeler-esr`

- **CIP:** 0002
- **Title:** Generic Trace-Replay Model Checking and Thread-Interleaving Primitives in `cupeler-esr`
- **Status:** Draft (Proposed for Review)
- **Created:** 2026-12-29
- **Affected Components:** `crates/cupeler-esr` (plus `docs/minkgw-adoption-guide.md` upon implementation)
- **Schema / Deployment Impact:** None (`cupeler.org/v1alpha1` `Cupel` CRD, `deploy/` manifests, controller runtime, and production dependency graphs are unchanged; `cupeler-esr` remains zero-dependency `std`-only and `#![forbid(unsafe_code)]`)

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
   - Combines `race::{Stepped, Progress}` OS threads with `search::{World, explore, Exploration, assert_equal_futures}` in `budget.rs` (exhaustive interleaving of concurrent HTTP/1 pool returns, takes, and sweeps), plus `arrival.rs` and `requests.rs`.

### Gap Comparison: `minkgw-model-check` vs. `cupeler-esr 0.1.0`

| Capability | `minkgw-model-check` | `cupeler-esr 0.1.0` | Gap to Close |
| --- | --- | --- | --- |
| Graph primitives (`CheckGraph`, `ShortestPaths`, `Components`, `EdgeRef`, Tarjan SCC, `shortest_cycle`) | `src/lib.rs` | `src/graph.rs` | Missing `shortest_path_within`, `forbidden_edge_at_rest`, and `any_sleep_blocked`. |
| Raw trace-replay exploration returning `Exploration<W>` (`graph`, `keys`, `steps`) | `src/search.rs` (`explore`) | `src/explore.rs` (`explore_replay_world_with_threads`) | `explore_replay_world_with_threads` consumes `CheckGraph` immediately inside `verify_check_graph_core` and returns only `EsrReport`, preventing custom/progress verdicts and post-exploration edge assertions. |
| Lean non-controller replay trait | `search::World` (no `Observable`, `mutated_server`, or `clean_start_observable`) | `model::ReplayWorld` (controller-oriented) | Non-controller protocol/dataplane models must supply dummy `Observable`, `mutated_server`, and `clean_start_observable` hooks. |
| Replay determinism check | `search::replay` asserts `W::key(&harness) == *expected` and returns `Inconclusive("divergent replay ...")` | `replay_step` and clean-start replay in `explore.rs` skip checking `keys[from_id]` | Hidden-state drift during prefix replay can go undetected in `cupeler-esr 0.1.0`. |
| Key-abstraction soundness cross-check | `search::assert_equal_futures(world, depth)` | Not present | Observable-only key-merge assertions cannot catch over-merging that alters enabled steps, effects, or successor keys. |
| Parallel BFS worker setup, scheduling, and panics | `inherit_fault`, `AtomicUsize` work-stealing, index-ordered merge, `resume_unwind` | Static `tasks.chunks(...)`, no worker-init hook, `.expect("replay worker thread panicked")` | Thread-local fault-injection flags cannot propagate to workers, static chunking risks straggler imbalance, and panic payloads are replaced with a generic message. |
| Deterministic OS-thread interleaving | `src/race.rs` (`checkpoint`, `gate`/`Gate`/`Held`, `Stepped<T>`, `Progress<T>`) | Not present | Reusable `std`-only concurrency testing primitive is missing (also useful for `cupeler-kube-runtime` tests). |

### Goals & Non-Goals

**Goals:**
- Close all six gaps above so `minkgw/minkgw` can retire `crates/minkgw-model-check` entirely and depend only on `cupeler-esr` (in `[dev-dependencies]`).
- Make `cupeler-esr`'s existing `ReplayWorld` explorer strictly sounder by enforcing intermediate-key verification on prefix replay and preserving worker panic payloads.
- Keep `cupeler-esr` zero-dependency (`std`-only), `#![forbid(unsafe_code)]`, and compatible with Edition 2024 / MSRV `1.100.1`.
- Preserve deterministic, thread-count-independent exploration graphs, edge ordering, and error reporting.
- Keep `race` safe against leaked thread-local gates on reused threads (e.g., Tokio workers or shared test runners).

**Non-Goals:**
- Extracting dataplane-specific worlds or verdicts (`dp_model/verdict.rs`, `Effects::touches_sockets`, `Failure::MissedBind`, `rama/dp_model/*`) into `cupeler-esr`. Those stay in `minkgw`, layered directly over `cupeler-esr`'s graph and exploration APIs.
- Putting `#![cfg(not(coverage))]` at the published `cupeler-esr` crate root. Unlike a workspace-private crate, a published library must always compile normally; consumers gate their own `#[cfg(all(test, not(coverage)))]` model modules and `checkpoint(...)` calls (with `cupeler-esr` in `[dev-dependencies]` so production binaries incur zero cost).
- Introducing a second async runtime or executor inside `cupeler-esr`.

---

## 2. Design Options Considered

### 2.1 Crate Packaging: Fold into `cupeler-esr` vs. New 5th Crate

| Option | Pros | Cons | Decision |
| --- | --- | --- | --- |
| **Fold into `cupeler-esr`** | Shares `CheckGraph`, `Components`, `ShortestPaths`, and `EdgeRef` directly with zero adapter layer; keeps `cupeler-esr` `std`-only and zero-dependency; avoids releasing/version-locking a 5th crate; reuses existing CI packaging & coverage gates. | Slightly broadens `cupeler-esr`'s scope beyond strict ESR (covers general bounded trace-replay & thread-interleaving verification). | **Recommended** |
| Separate 5th crate (`cupeler-model-check` or `cupeler-replay`) | Narrower crate name for `cupeler-esr`. | Duplicates graph/SCC types or forces a dependency edge from `cupeler-esr` onto the new crate, adds release/Trusted Publishing overhead for ~500 LOC of `std`-only code. | Rejected |

### 2.2 SemVer & Trait Hierarchy: `0.1.x` Additive vs. `0.2.0` Unified

- **Option A — Additive `0.1.1`:**
  - Introduce a lean `TraceWorld` trait alongside the existing `ReplayWorld` trait.
  - Add defaulted `worker_init` and `step_label` methods to `ReplayWorld` so existing `0.1.0` implementors continue to compile unchanged.
  - Upgrade `explore_replay_world_with_threads` internally (replay key check, `AtomicUsize` work-stealing, `resume_unwind`).
  - *Trade-off:* Zero breaking changes for `0.1.0` callers (smooth immediate adoption), at the cost of carrying two replay traits (`TraceWorld` and `ReplayWorld`) until `0.2.0`.
- **Option B — Unified `0.2.0`:**
  - Make `ReplayWorld: TraceWorld` (or replace `ReplayWorld` with `TraceWorld` + an ESR oracle adapter consuming `Exploration<W>`).
  - *Trade-off:* Cleaner single-trait design with zero duplication long-term, at the cost of a minor-version breaking bump (`0.2.0`, acceptable under pre-1.0 SemVer).

**Recommendation:** Favor **Option A** for immediate non-breaking dogfooding in `minkgw`—or **Option B** if reviewers prefer landing the cleaner single-trait hierarchy now while `0.1.0` has few external consumers (tracked in Open Question Q1).

### 2.3 Progress Verdict Helper vs. Graph Primitives Only

| Option | Pros | Cons | Decision |
| --- | --- | --- | --- |
| Graph primitives + `Exploration<W>` only | Smallest possible API surface. | Every non-controller model (`identity.rs`, `dp_model/verdict.rs`, `rama/dp_model/run.rs`) re-implements the same ~70 LOC of `UnsafeStep` / `BadCycle` / `BadTerminal` / `RestingEffect` traversal over `CheckGraph`. | Rejected |
| **Graph primitives + `progress` verdict helper** | Small, domain-agnostic `progress` module parameterized by closures (`is_good`, `edge_violation`, `forbidden_at_rest`) covers `identity.rs`, `rama/dp_model/run.rs`, and 4 of 5 checks in `dp_model/verdict.rs`, while domain checks like `MissedBind` stay cleanly in `minkgw` on top of `Exploration<W>`. | Adds one small module (~120 LOC) with clear semantics distinct from ESR. | **Recommended** (Open Question Q2) |

---

## 3. Detailed Module & API Specifications

All new modules live under `crates/cupeler-esr/src/`, inherit `#![forbid(unsafe_code)]`, and add zero dependencies outside `std`.

### 3.1 `cupeler_esr::graph` Additions

Add three methods to `CheckGraph<E>` (keeping `shortest_cycle` sharing the same internal BFS walk helper as `shortest_path_within`):

```rust
impl<E> CheckGraph<E> {
    /// Returns `true` if any node in `members` is marked `sleep_blocked`.
    #[must_use]
    pub fn any_sleep_blocked(&self, members: &[usize]) -> bool;

    /// Returns a shortest path over followed edges staying within `members`.
    ///
    /// Returns `Some(Vec::new())` when `from == to` and `from` is in `members`,
    /// and `None` if either endpoint is outside `members` or unreachable.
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

**Behavioral notes:**
- `forbidden_edge_at_rest` uses `edge.kind.is_system()` (matching `EdgeKind` in `cupeler-esr`) and filters to `paths.is_reachable(from)` so unreachable nodes with `distance == usize::MAX` are never returned.
- **Documented difference from `minkgw-model-check`:** `ShortestPaths::closest` in `cupeler-esr` filters unreachable nodes and breaks distance ties by `(distance, node_id)`, whereas `minkgw-model-check`'s `ShortestPaths::closest` uses slice order and does not filter unreachable entries. Callers relying on deterministic node-ID tie-breaking benefit from `cupeler-esr`'s existing contract.

### 3.2 `cupeler_esr::replay` — Generic Trace-Replay Explorer

#### Core trait

```rust
/// A non-`Clone` scenario explored by deterministic prefix replay without
/// coupling exploration to ESR's clean-start oracle or `StepOutcome` model.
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
    /// from the calling thread and replays it at the start of each scoped worker
    /// thread.
    ///
    /// Uses a boxed closure so the trait remains defaultable without RPITIT
    /// default-method constraints; called once per BFS level (negligible cost
    /// relative to prefix replay). See Open Question Q3.
    fn worker_init(&self) -> Box<dyn Fn() + Send + Sync> {
        Box::new(|| {})
    }
}
```

#### Exploration result and entry points

```rust
pub struct Transition<W: TraceWorld> {
    pub step: W::Step,
    pub effect: W::Effect,
    pub to: W::Key,
}

/// Complete reachable transition graph produced by [`explore_trace`].
/// Node `n` has key `keys[n]`, and `steps[n][i]` corresponds to `graph.nodes[n].edges[i]`.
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
pub fn explore_trace<W: TraceWorld>(world: &W) -> Result<Exploration<W>, InconclusiveReason>;

/// Explores `world` with an explicit worker count; output graph, node IDs, edge
/// order, and first reported error are identical for any `threads >= 1`.
pub fn explore_trace_with_threads<W: TraceWorld>(
    world: &W,
    threads: usize,
) -> Result<Exploration<W>, InconclusiveReason>;
```

#### Unmerged key-abstraction soundness check

```rust
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EqualFuturesReport {
    pub keys_seen: usize,
    pub revisits: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EqualFuturesError<W: TraceWorld> {
    Inconclusive(InconclusiveReason),
    DivergentFutures {
        key: W::Key,
        prefix: Vec<W::Step>,
        expected: Vec<(W::Step, W::Effect, W::Key)>,
        observed: Vec<(W::Step, W::Effect, W::Key)>,
    },
}

/// Walks the unmerged trace tree up to `depth` and verifies that every visit to
/// the same `Key` exposes identical `(Step, Effect, NextKey)` futures.
pub fn check_equal_futures<W: TraceWorld>(
    world: &W,
    depth: usize,
) -> Result<EqualFuturesReport, EqualFuturesError<W>>;

/// Convenience panicking wrapper returning [`EqualFuturesReport`].
///
/// Unlike `minkgw-model-check`'s hardcoded `assert!(revisits > futures.len())`,
/// callers decide the minimum revisit threshold appropriate for each scenario.
pub fn assert_equal_futures<W: TraceWorld>(world: &W, depth: usize) -> EqualFuturesReport;
```

#### Soundness and parallelism upgrades to existing `explore_replay_world_with_threads`

Regardless of Option A vs. Option B in Section 2.2, the existing `ReplayWorld` explorer (`crates/cupeler-esr/src/explore.rs`) will gain three improvements:

1. **Prefix-replay key verification (soundness fix):** verify `W::key(&harness) == keys[from_id]` after replaying `prefixes[from_id]` in both `replay_step` and clean-start oracle evaluation (`verify_check_graph_core`'s oracle closure). On mismatch, fail closed with `InconclusiveReason::ModelError(Inconclusive("divergent replay ..."))` instead of silently continuing with drifted hidden state.
2. **Dynamic `AtomicUsize` work-stealing with deterministic merge:** expand each BFS level via an `AtomicUsize` index counter across scoped worker threads, then sort results back by task index before inserting nodes/edges and reporting errors. This balances uneven prefix replay costs without making graph IDs or the first reported error depend on thread scheduling.
3. **Panic payload propagation:** replace `.expect("replay worker thread panicked")` with `std::panic::resume_unwind(panic)` so assertion failures inside a `ReplayWorld` or `TraceWorld` surface their original panic message and location.

*(If Option A is chosen, `ReplayWorld` also gains defaulted `worker_init` and `step_label` methods.)*

### 3.3 `cupeler_esr::race` — Deterministic OS-Thread Interleaving

Port `minkgw-model-check::race` with one safety hardening fix (**RAII `GateGuard`**) and configurable patience:

```rust
/// Default timeout waiting for a thread to reach a gated/stepped checkpoint.
pub const DEFAULT_PATIENCE: Duration = Duration::from_secs(10);

/// Stops the calling thread if a [`Gate`] or [`Stepped`] stop list names `name`.
///
/// # Precondition
///
/// Callers must not hold any lock that another participating thread needs while
/// paused at this checkpoint.
pub fn checkpoint(name: &str);

/// Creates a one-shot gate at `at` and the controlling [`Held`] handle.
pub fn gate(at: &'static str) -> (Gate, Held);

impl Gate {
    /// Installs this gate on the current thread and returns an RAII guard that
    /// removes the gate if it was never hit before the guard drops.
    ///
    /// Prevents unconsumed gates from leaking onto reused threads (such as
    /// Tokio worker pools or test runners).
    #[must_use]
    pub fn install(self) -> GateGuard;
}

impl Held {
    pub fn wait(&self);
    pub fn wait_timeout(&self, timeout: Duration);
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
    pub fn step(&mut self) -> Progress<T>;
}
```

**Design notes:**
- `Gate` carries an internal monotonic `u64` ID so `GateGuard::drop` removes only its own entry if still unconsumed (using `AtomicU64` + `RefCell<Vec<(u64, Gate)>>`, strictly `std`-only and `#![forbid(unsafe_code)]`).
- `Stepped::drop` drops the release channel so the worker runs to completion, and skips `join()` when `std::thread::panicking()` is true (preventing double-panic aborts if a step failed while the worker remained blocked).
- Unlike `minkgw-model-check`, `cupeler-esr` has no crate-root `#![cfg(not(coverage))]`. Consumers keep `cupeler-esr` in `[dev-dependencies]` and guard instrumentation sites with `#[cfg(all(test, not(coverage)))]`.

### 3.4 `cupeler_esr::progress` — Generic Progress-After-Inputs-Stop Verdict

MIP-0003 ESR and MIP-0004 Progress answer different questions over the same `CheckGraph`:

| Property | MIP-0003 ESR (`cupeler_esr::checker`) | MIP-0004 Progress (`cupeler_esr::progress`) |
| --- | --- | --- |
| Non-closed system cycle (has exit to good state) | **Fails** (`Livelock`) | **Fails** only if the cycle contains a `!is_good` state (`BadCycle`); a cycle of `is_good` states with a harmless exit and no forbidden effects passes. |
| System cycle without `SystemTimer` | **Fails** (`Livelock`) | **Passes** if every member satisfies `is_good` and no edge triggers `forbidden_at_rest`. |
| Bad terminal state (no outgoing system edge) | Checked via resting invariants / oracle | **Fails** (`BadTerminal`). |
| Effect on any edge (including parallel edges into visited states) | Checked via `mutated_server` inside closed resting SCCs (`WriteLoop`) | **Fails** eagerly (`UnsafeStep`) when `edge_violation(&effect)` returns `Some(detail)`. |
| Forbidden system effect inside a system SCC | Covered by `WriteLoop` | **Fails** (`RestingEffect`) using `CheckGraph::forbidden_edge_at_rest` + shortest return cycle. |
| `sleep_blocked` node encountered | Excluded from resting checks per POR contract | Returns `Err(Inconclusive)` (fails closed without panicking). |

Proposed API:

```rust
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProgressFailure {
    UnsafeStep { detail: String },
    BadCycle,
    BadTerminal,
    RestingEffect,
}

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

/// Checks progress after environment/user edges stop on a complete `CheckGraph`.
///
/// Outer `Err(Inconclusive)` means the graph was pruned (`any_sleep_blocked`);
/// inner `Err(ProgressCounterexample)` reports the earliest violation in
/// priority order: `UnsafeStep`, `BadCycle`, `BadTerminal`, `RestingEffect`.
pub fn check_progress<E>(
    graph: &CheckGraph<E>,
    is_good: impl Fn(usize) -> bool,
    edge_violation: impl Fn(&E) -> Option<String>,
    forbidden_at_rest: impl Fn(&E) -> bool,
) -> Result<Result<(), ProgressCounterexample>, Inconclusive>;
```

Domain-specific checks (such as `minkgw`'s `Failure::MissedBind`) remain outside `cupeler-esr` and run cleanly on `Exploration::graph` after `check_progress` returns `Ok(Ok(()))`.

---

## 4. Concrete `minkgw/minkgw` Migration Map

| `minkgw` File / Module | Replacement Using `cupeler-esr` | Notes |
| --- | --- | --- |
| `crates/minkgw-model-check/` | **Retired** | Entire crate removed from `minkgw` workspace. |
| `minkgw-model-check::lib` | `cupeler_esr::graph::{CheckGraph, CheckEdge, CheckNode, Components, EdgeKind, EdgeRef, ShortestPaths}` | Uses `EdgeKind::{User, System, SystemTimer}` instead of `is_system`/`is_timer` booleans. |
| `minkgw-model-check::search` | `cupeler_esr::replay::{TraceWorld, Exploration, Transition, replay_trace, trace_successors, explore_trace, explore_trace_with_threads, check_equal_futures, assert_equal_futures}` | `inherit_fault` moves to `worker_init`. |
| `minkgw-model-check::race` | `cupeler_esr::race::{checkpoint, gate, Gate, GateGuard, Held, Stepped, Progress, DEFAULT_PATIENCE}` | Call sites bind `let _guard = gate.install();` so unused gates clean up automatically. |
| `minkgw-controller/src/esr_model/identity.rs` | `TraceWorld` + `explore_trace` + `progress::check_progress` | `verdict()` collapses to a thin wrapper over `check_progress` (passing `\|_| false` for `forbidden_at_rest`). |
| `minkgw-dataplane-core/src/dp_model/{explore,run,verdict}.rs` | `cupeler_esr::replay` + `progress::check_progress` | Domain `Effects`, `describe()`, and `Failure::MissedBind` remain in `minkgw`. |
| `minkgw-dataplane-core/src/{pool,outlier}.rs` | `cupeler_esr::race::{checkpoint, gate}` | Guarded by `#[cfg(all(test, not(coverage)))]`. |
| `minkgw-dataplane/src/rama/dp_model/{budget,arrival,requests,run}.rs` | `cupeler_esr::race::{Stepped, Progress}` + `cupeler_esr::replay` + `progress::check_progress` | `assert_holds` maps directly to `check_progress`. |

---

## 5. Soundness & Failure-Mode Matrix

| Failure Mode | Mitigation in CIP-0002 |
| --- | --- |
| Divergent prefix replay (hidden global/env/RNG state) | `replay_trace`, `replay_step`, and clean-start oracle replay assert `W::key(&harness) == expected`, failing closed with `Inconclusive`. |
| Key over-merging hiding distinct future behavior | `check_equal_futures` walks the unmerged trace tree to depth `d` and returns the exact diverging `(key, prefix, expected, observed)`. |
| Thread-schedule nondeterminism in parallel BFS | Dynamic `AtomicUsize` work-stealing followed by sort-by-task-index before inserting nodes/edges or returning errors. |
| Swallowed panic payload from worker thread | `std::panic::resume_unwind(panic)` preserves original message/location in both `replay` and `explore_replay_world_with_threads`. |
| Leaked thread-local `Gate` on reused worker threads | `Gate::install` returns `GateGuard`, which removes its entry by unique ID on drop if still unconsumed. |
| Crate-root `cfg(coverage)` breaking downstream builds | No `#![cfg(not(coverage))]` on `cupeler-esr`; consumers keep `cupeler-esr` in `[dev-dependencies]` and gate their own instrumentation. |
| Deadlock from checkpoint called while holding a lock | Precondition documented on `checkpoint` and `Stepped::new`; `Stepped::drop` avoids `join()` when unwinding; finite `patience` timeout turns hangs into clear panics. |
| Parallel edges sharing the same label | `EdgeRef = (node, edge_index)` identifies every transition uniquely across `CheckGraph`, `ShortestPaths`, `shortest_path_within`, `shortest_cycle`, `forbidden_edge_at_rest`, and `ProgressCounterexample`. |

---

## 6. Testing, Coverage & CI Strategy

- **Unit tests in `crates/cupeler-esr`:**
  - `graph`: `any_sleep_blocked`, `shortest_path_within` (self, unreachable, outside-members, parallel-edge index distinction), `forbidden_edge_at_rest` (ignores non-system, exits, and unreachable nodes; deterministic `(distance, node, edge_idx)` tie-breaking).
  - `replay`: thread-count invariance across `[1, 2, 5, 64]`, deterministic first-error reporting across tied-depth errors, `worker_init` thread-local fault propagation, divergent-replay detection (both `explore_trace` and `explore_replay_world_with_threads`), `check_equal_futures` catching intentional over-merging, and panic-payload propagation via `resume_unwind`.
  - `race`: one-shot `gate` blocking/release, `GateGuard` cleanup preventing leakage onto reused threads, `Stepped` multi-stop sequencing, `Drop` releasing blocked workers without double-panic, worker panic forwarding, and missed-checkpoint timeout failure.
  - `progress`: `UnsafeStep` on parallel duplicate-target edge, `BadCycle` with exit to good state, legal `good` cycle with harmless exit, `BadTerminal`, `RestingEffect`, and `Err(Inconclusive)` on `sleep_blocked` graphs.
- **Coverage gates:** All new modules reside in `crates/cupeler-esr` and are covered by the existing `cargo coverage` (`>= 85%` unverified gate in `.cargo/config.toml`).
- **Packaging & CI:** Update CI's `Check external consumer smoke build` in `.github/workflows/ci.yml` to exercise `cupeler_esr::replay`, `cupeler_esr::progress`, and `cupeler_esr::race` from the packaged `.crate` tarball to confirm `std`-only isolation.

---

## 7. Phased Implementation Plan

1. **Phase 1 — `graph` helpers & `explore_replay_world` upgrades:**
   - Add `any_sleep_blocked`, `shortest_path_within`, and `forbidden_edge_at_rest` to `crates/cupeler-esr/src/graph.rs` (sharing the BFS helper with `shortest_cycle`).
   - Add prefix-replay key verification, `AtomicUsize` work-stealing with deterministic merge, and `resume_unwind` to `explore_replay_world_with_threads`.
2. **Phase 2 — `replay` and `progress` modules:**
   - Add `crates/cupeler-esr/src/replay.rs` (`TraceWorld`, `Transition`, `Exploration`, `replay_trace`, `trace_successors`, `explore_trace`, `explore_trace_with_threads`, `check_equal_futures`, `assert_equal_futures`).
   - Add `crates/cupeler-esr/src/progress.rs` (`ProgressFailure`, `ProgressCounterexample`, `check_progress`).
   - *(If Q1 selects Option B, unify `ReplayWorld` on top of `TraceWorld` here.)*
3. **Phase 3 — `race` module:**
   - Add `crates/cupeler-esr/src/race.rs` (`DEFAULT_PATIENCE`, `checkpoint`, `gate`, `Gate`, `GateGuard`, `Held`, `Stepped`, `Progress`).
4. **Phase 4 — Release & downstream migration:**
   - Publish `cupeler-esr` (`0.1.1` for Option A or `0.2.0` for Option B), update `docs/minkgw-adoption-guide.md`, and retire `crates/minkgw-model-check` in `minkgw/minkgw`.

---

## 8. Open Questions for Review

- **Q1 (SemVer & trait hierarchy):** Should we ship **Option A** (`0.1.1`, additive `TraceWorld` alongside existing `ReplayWorld` for zero breaking changes) or **Option B** (`0.2.0`, unifying `ReplayWorld` on top of `TraceWorld` so there is only one replay trait)?
- **Q2 (`progress` module inclusion):** Should `cupeler-esr` include the generic `progress::check_progress` verdict helper, or expose only the `CheckGraph` helpers and `Exploration<W>`?
- **Q3 (`worker_init` signature):** Is a defaultable `fn worker_init(&self) -> Box<dyn Fn() + Send + Sync>` acceptable (one allocation per BFS level, zero boilerplate for callers that do not need it), or should `TraceWorld` use an associated type / RPITIT hook?
- **Q4 (`race` gating):** Should `cupeler_esr::race` always be compiled (zero extra deps, small module, simplest consumer `Cargo.toml`), or sit behind an opt-in Cargo feature (e.g., `race`)?
- **Q5 (Crate positioning):** With `replay`, `progress`, and `race` included, are we comfortable keeping the crate named `cupeler-esr` and broadening its README/crate-level docs to cover both ESR and general bounded trace-replay/interleaving verification?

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
