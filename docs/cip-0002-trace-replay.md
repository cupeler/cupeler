# CIP-0002: Rename `cupeler-esr` to `cupeler` and Add Generic Trace-Replay Model Checking & Thread-Interleaving Primitives

- **CIP:** 0002
- **Title:** Rename `cupeler-esr` to `cupeler` and Add Generic Trace-Replay Model Checking & Thread-Interleaving Primitives
- **Status:** Draft (Amended for `cupeler-esr` → `cupeler` Rename — Proposed for Review)
- **Created:** 2026-12-29
- **Affected Components:** `Cargo.toml`, `crates/cupeler` (renamed from `crates/cupeler-esr`), `crates/cupeler-cli` (renamed from `crates/cupeler`, keeping `[[bin]] name = "cupeler"`), `crates/cupeler-{k8s-model,kube-runtime,kine-harness,core,controller}`, `.github/workflows/{ci,release}.yml`, `README.md`, `docs/minkgw-adoption-guide.md`
- **Schema / Deployment Impact:** None (`cupeler.org/v1alpha1` `Cupel` CRD, `deploy/` runtime behavior, `Dockerfile`, and shipped `cupeler` binary/container image remain unchanged; the `cupeler` library stays zero-dependency `std`-only and `#![forbid(unsafe_code)]`; `cupeler-cli` stays `publish = false`. Note: `cupeler-k8s-model` depends on `cupeler`, `cupeler-core` depends on `cupeler-k8s-model`, and `cupeler-cli` depends on `cupeler-core`, so `cupeler::race` enters `cupeler-cli`'s binary dependency graph while remaining zero-dependency and inert unless called; downstream operators keep `cupeler` in `[dev-dependencies]`, or transitively via `cupeler-k8s-model`'s default features.)

---

## 1. Context & Problem Statement

[CIP-0001](cip-0001-lib.md) extracted `cupeler-esr` (`0.1.0` on crates.io) as a generic, zero-dependency (`std`-only) verifier for **MIP-0003** bounded *Eventually Stable Reconciliation* (ESR). While `cupeler-esr` covers controller state-machine checking well, [`minkgw/minkgw`](https://github.com/minkgw/minkgw)'s **MIP-0004** (dataplane verification) introduced a separate test-only crate, [`crates/minkgw-model-check`](https://github.com/minkgw/minkgw/tree/main/crates/minkgw-model-check) (~850 LOC of `std`-only code plus tests), containing three general-purpose verification modules that overlap heavily with `cupeler-esr` yet cannot currently be replaced by `cupeler-esr 0.1.0`.

### Why Rename `cupeler-esr` → `cupeler` Now

1. **Matches the post-CIP-0002 scope:** With trace-replay BFS, progress verdicts, and checkpoint thread-interleaving (`race`) added alongside ESR, the crate is a general zero-dependency (`std`-only) bounded state-space model checker (analogous to `stateright`, `loom`, or `proptest`), not an ESR-only library. A top-level name `cupeler` is immediately clearer to dataplane, proxy, and protocol authors.
2. **Claims the flagship `cupeler` name on crates.io:** `cupeler` currently returns `HTTP 404` on crates.io because the existing `crates/cupeler` binary package sets `publish = false`. Publishing the core library as `cupeler` before external adoption avoids confusion or name squatting.
3. **Avoids a broken facade crate later:** Reserving `cupeler` for a future feature-gated umbrella crate (`k8s-model` / `kube-runtime` / `test-harness` features) would fight Cargo's feature unification between `[dependencies]` and `[dev-dependencies]`, breaking the strict dev-only feature isolation invariant enforced in CI.
4. **Clean product-vs-library positioning:** `crates/cupeler/README.md` and `Cargo.toml` `description` will state in the first sentence that `cupeler` on crates.io is the core `std`-only verification library and link to GitHub Releases / GHCR for the Kubernetes runtime oracle binary (built as `[[bin]] name = "cupeler"` from the internal `cupeler-cli` package).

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

| Capability | `minkgw-model-check` | `cupeler-esr 0.1.0` | Gap to Close in `cupeler 0.2.0` |
| --- | --- | --- | --- |
| Graph primitives (`CheckGraph`, `ShortestPaths`, `Components`, `EdgeRef`, Tarjan SCC, `shortest_cycle`) | `src/lib.rs` | `src/graph.rs` | Missing `shortest_path_within`, `forbidden_edge_at_rest`, and `any_sleep_blocked`; also fix `shortest_cycle` membership check before its self-loop fast path and derive `PartialEq, Eq` on `CheckNode`/`CheckGraph`. |
| Raw trace-replay exploration returning `Exploration<W>` (`graph`, `keys`, `steps`) | `src/search.rs` (`explore`) | `src/explore.rs` (`explore_replay_world_with_threads`) | `explore_replay_world_with_threads` consumes `CheckGraph` immediately inside `verify_check_graph_core` and returns only `EsrReport`, preventing custom/progress verdicts and post-exploration edge assertions. |
| Lean non-controller replay trait | `search::World` (no `Observable` or `mutated_server`) | `model::ReplayWorld` (`clean_start_observable` already defaults to `None`; `Observable`/`observable` and `mutated_server` are mandatory) | Non-controller protocol/dataplane models must supply dummy `Observable`/`observable` and `mutated_server` hooks and cannot retrieve `Exploration<W>`. |
| Key-visible replay determinism check | `search::replay` asserts `W::key(&harness) == *expected` and returns `Inconclusive("divergent replay ...")` | `replay_step` and clean-start replay in `explore.rs` skip checking `keys[from_id]` | Key-visible hidden-state drift during prefix replay can go undetected in `cupeler-esr 0.1.0`. |
| Key-abstraction soundness cross-check | `search::assert_equal_futures(world, depth)` | Not present | Key-merge assertions (comparing `observable` and resting-invariant status) cannot catch over-merging that alters enabled steps, effects, or successor keys. |
| Parallel BFS worker setup, scheduling, and panics | `inherit_fault`, `AtomicUsize` work-stealing, index-ordered merge, `resume_unwind` | Static `tasks.chunks(...)`, no worker-init hook, `.expect("replay worker thread panicked")` | Thread-local fault-injection flags cannot propagate to workers, static chunking risks straggler imbalance, and panic payloads are replaced with a generic message. |
| Deterministic OS-thread interleaving | `src/race.rs` (`checkpoint`, `gate`/`Gate`/`Held`, `Stepped<T>`, `Progress<T>`) | Not present | Reusable `std`-only concurrency testing primitive is missing (also useful for `cupeler-kube-runtime` tests). |

### Goals & Non-Goals

**Goals:**
- Rename `cupeler-esr` → **`cupeler`** (moving the unpublished binary package `crates/cupeler` → **`crates/cupeler-cli`** while keeping `[[bin]] name = "cupeler"`) before external adoption of `0.1.0`.
- Close all seven gaps above so `minkgw/minkgw` can retire `crates/minkgw-model-check` entirely and depend only on `cupeler` (in `[dev-dependencies]`).
- Unify `ReplayWorld` as a clean subtrait of `TraceWorld` (`pub trait ReplayWorld: TraceWorld`) in lockstep **`v0.2.0`**, backed by one shared private BFS engine.
- Make prefix-replay verification strictly sounder by enforcing key-visible prefix-replay verification (including terminal nodes) and deterministic panic/error reporting.
- Keep `cupeler` zero-dependency (`std`-only), `#![forbid(unsafe_code)]`, portable to targets without 64-bit atomics, and compatible with Edition 2024 / MSRV `1.100.1`.
- Preserve deterministic, thread-count-independent exploration graphs, edge ordering, `ExploreError::{partial, overflow_step}`, first error, and lowest-index indexed-task panic reporting.
- Keep `race` safe against leaked thread-local gates on reused threads (via `!Send` `GateGuard`) and unbounded drops (via `patience`-bounded completion waits).
- Provide a clean migration path on crates.io by publishing a single terminal `cupeler-esr 0.2.0` deprecation-pointer release pointing to `cupeler`.

**Non-Goals:**
- Extracting dataplane-specific worlds or verdicts (`dp_model/verdict.rs`, `Effects::touches_sockets`, `Failure::MissedBind`, `rama/dp_model/*`) into `cupeler`. Those stay in `minkgw`, layered directly over `cupeler`'s graph and exploration APIs.
- Putting `#![cfg(not(coverage))]` at the published `cupeler` crate root. Unlike a workspace-private crate, a published library must always compile normally; consumers gate their own `#[cfg(all(test, not(coverage)))]` model modules and `checkpoint(...)` calls (with `cupeler` strictly in `[dev-dependencies]` so downstream production binaries incur zero cost).
- Maintaining a permanent 5th `cupeler-esr` shim crate inside the workspace or `release.yml`.
- Replacing `loom` or `shuttle` (assessed in [CIP-0001 §2.3](cip-0001-lib.md)). `loom` and `shuttle` target low-level lock/channel code using shadow synchronization primitives; `cupeler::race` targets unmodified production code built on real `std::sync`, `DashMap`, `ArcSwap`, and `tokio` primitives at named checkpoint granularity.
- Introducing a second async runtime or executor inside `cupeler`.

---

## 2. Design Options Considered

### 2.1 Crate Packaging & Naming: Rename `cupeler-esr` → `cupeler` vs. Keep `cupeler-esr` vs. New 5th Crate

| Option | Pros | Cons | Decision |
| --- | --- | --- | --- |
| **Rename `cupeler-esr` → `cupeler` (and `crates/cupeler` → `cupeler-cli`, `[[bin]] name = "cupeler"`)** | Claims flagship crates.io name (currently `404`); matches broader ESR + trace-replay + progress + `race` scope; shares `CheckGraph`, `Components`, `ShortestPaths`, and `EdgeRef` directly with zero adapter layer; keeps zero dependencies and 4 published crates; leaves shipped `cupeler` binary/Docker image unchanged. | Requires lockstep `v0.2.0` bump, one-time initial-publish bootstrap for brand-new `cupeler`, and one terminal `cupeler-esr 0.2.0` deprecation-pointer upload; crates.io README/description must clearly state it is a library (not `cargo install cupeler`). | **Adopted (Amended Q5)** |
| Keep `cupeler-esr` | Additive `0.1.1` possible; zero crates.io bootstrap churn. | Leaves the root `cupeler` name unclaimed and misnames a general trace-replay/`race` verifier as ESR-only. | Superseded |
| Separate 5th crate (`cupeler-model-check` or `cupeler-replay`) | Narrower crate name for `cupeler-esr`. | Duplicates graph/SCC types or forces a dependency edge from `cupeler-esr` onto the new crate; adds permanent release/Trusted Publishing overhead for ~500 LOC of `std`-only code. | Rejected |

### 2.2 SemVer & Trait Hierarchy: `0.2.0` Unified Subtrait `pub trait ReplayWorld: TraceWorld`

Because renaming `cupeler-esr` → `cupeler` (re-exported by `cupeler-k8s-model` and depended on by `cupeler-kine-harness`) already requires a lockstep **`v0.2.0`** release, the sole reason the earlier draft deferred unifying `ReplayWorld` (preserving `0.1.1` non-breaking compatibility) no longer applies.

- **Adopted (`0.2.0` Unified Subtrait — Amended Q1):**
  - Define lean `pub trait TraceWorld: Sync` with the 11 core replay items (plus defaulted `step_label` and `worker_init`).
  - Define **`pub trait ReplayWorld: TraceWorld`** adding only the 7 ESR-specific items (`Observable`, `observable`, `mutated_server`, `exempt_periodic_write`, `clean_start_observable`, `check_resting_invariant`, `check_safety_invariant`).
  - Zero duplicated methods: every `ReplayWorld` works directly with `explore_trace`, `replay_trace`, `trace_successors`, and `check_equal_futures`.
  - Keep **one shared private BFS engine with a per-successor observation hook** powering both `explore_trace_with_threads` and `explore_replay_world_with_threads`, preserving 100% of existing pre-merge ESR checks (`observable` equality, resting-invariant status equality, and `check_safety_invariant` on the concrete harness before merging).
  - Note: the only existing `impl ReplayWorld` blocks in this repository are in `crates/cupeler-esr/tests/esr_mutations.rs` (moving to `crates/cupeler/tests/esr_mutations.rs`).
- **Rejected alternative (parallel traits at `0.2.0`):** carrying two unrelated replay traits in a fresh `0.2.0` major/minor rename adds permanent API surface with zero backwards-compatibility benefit.

### 2.3 Progress Verdict Helper vs. Graph Primitives Only

| Option | Pros | Cons | Decision |
| --- | --- | --- | --- |
| Graph primitives + `Exploration<W>` only | Smallest possible API surface. | Every non-controller model (`identity.rs`, `dp_model/verdict.rs`, `rama/dp_model/run.rs`) re-implements the same ~70 LOC of `UnsafeStep` / `BadCycle` / `BadTerminal` / `RestingEffect` traversal over `CheckGraph`. | Rejected |
| **Graph primitives + `progress` verdict helper** | Small, domain-agnostic `progress` module parameterized by closures (`is_good`, `edge_violation`, `forbidden_at_rest`) with a flat `Result<(), ProgressError>` covers `identity.rs`, `rama/dp_model/run.rs`, and 4 of 5 checks in `dp_model/verdict.rs`, while domain checks like `MissedBind` stay cleanly in `minkgw` on top of `Exploration<W>`. | Adds one small module (~120 LOC) with explicit per-consumer cycle semantics distinct from ESR. | **Adopted (Q2)** |

### 2.4 Workspace Rename Mechanics, CI/Release Updates, `cupeler-esr` Deprecation Pointer, & `cupeler 0.2.0` Bootstrap

#### Package & directory mapping

| Current | Renamed | Publishable | Key Details |
| --- | --- | --- | --- |
| `crates/cupeler` (`name = "cupeler"`) | `crates/cupeler-cli` (`name = "cupeler-cli"`) | `publish = false` | Add explicit `[[bin]] name = "cupeler" path = "src/main.rs"`; library target becomes `cupeler_cli`. Update `src/main.rs` and `tests/live_e2e.rs` (`use cupeler::cli` → `use cupeler_cli::cli`). Keep `#![doc = include_str!("../../../README.md")]` in `crates/cupeler-cli/src/lib.rs` so the relative path and `.dockerignore` stay unchanged. `src/cli.rs` already prints `cupeler <CARGO_PKG_VERSION>`. |
| `crates/cupeler-esr` (`name = "cupeler-esr"`) | `crates/cupeler` (`name = "cupeler"`) | Yes | Keep `readme = "README.md"` and `crates/cupeler/LICENSE`; update `description`, `keywords`, and `README.md` (first sentence identifies it as the `std`-only verification library and links GitHub Releases / GHCR for the CLI). **No `[[bin]]` target**, so `cargo build --release --locked --bin cupeler` in `Dockerfile`, `ci.yml`, and `release.yml` remains unambiguous. |

#### Workspace dependency updates

- Update root `Cargo.toml` (`[workspace.dependencies]`): replace `cupeler-esr = { version = "0.1.0", path = "crates/cupeler-esr" }` with `cupeler = { version = "<ver>", path = "crates/cupeler" }`.
- Update `crates/cupeler-{k8s-model,kube-runtime,kine-harness,controller}/Cargo.toml` and Rust `use cupeler_esr::` imports → `use cupeler::`.
- Drop the unused direct `cupeler-esr` dependency from `crates/cupeler-core/Cargo.toml` (`cupeler` remains present transitively through `cupeler-k8s-model`).

#### CI & release workflow touchpoints

- **`.github/workflows/ci.yml`:**
  - `Run examples`: `cargo run -p cupeler --example job_lease --locked`.
  - `Verify README examples`: `cargo test -p cupeler --test esr_mutations readme_job_lease_example_stays_in_sync --locked`, `cargo run -p cupeler --example job_lease --locked`, and `cargo test -p cupeler-cli --test readme_widget_example --locked`.
  - Dev-only feature isolation loop: replace old `cupeler` with `cupeler-cli`, and assert `cargo tree -p cupeler -e normal --locked` has zero external dependencies.
  - `Check external consumer smoke build`:
    - Derive `$version` dynamically from `Cargo.toml` instead of hardcoding `0.1.0`.
    - **Critical glob fix:** replace `cupeler-*-0.1.0.crate` (which would silently **miss** `cupeler-<version>.crate` because it has only one hyphen!) with an explicit `for crate in cupeler cupeler-k8s-model cupeler-kube-runtime cupeler-kine-harness` loop unpacking `${crate}-${version}.crate`.
    - Switch the `pkg-test/Cargo.toml` heredoc from `<<'EOF'` to `<<EOF` so `$version` expands, and patch `cupeler = { path = "$smoke/unpacked/cupeler-${version}" }`.
- **`.github/workflows/release.yml`:**
  - Update `LICENSE` copy loop, `cargo metadata` assertion (still 9 packages total: **5 unpublished** — `cupeler-cli`, `cupeler-controller`, `cupeler-core`, `cupeler-sandbox`, `cupeler-types`; **4 published** — `cupeler`, `cupeler-k8s-model`, `cupeler-kube-runtime`, `cupeler-kine-harness`), crates.io existence check, dev-only feature isolation loop (`cupeler-cli`), `cargo publish --dry-run`, topological publish order (`cupeler` → `cupeler-k8s-model` → `cupeler-kube-runtime` → `cupeler-kine-harness`), and release notes list.
  - Sparse-index URL computation (`cut -c1-2` / `cut -c3-4`) stays valid for `cupeler` (7 characters → `https://index.crates.io/cu/pe/cupeler`).
  - `Dockerfile` and `release.yml` `--bin cupeler` build steps require **no changes**.

#### Updating `cupeler-esr` on crates.io (one-time terminal `0.2.0` deprecation pointer)

Because crates.io metadata (`description`, `README`, `Cargo.toml`) for an already-published version (`cupeler-esr 0.1.0`) is **immutable**, it cannot be edited in place. To point `https://crates.io/crates/cupeler-esr` at `cupeler` as we go directly to `0.2.0` **without** keeping a permanent 5th crate in the workspace or `release.yml`:

1. Remove `cupeler-esr` from the workspace in Phase 0 so `release.yml` manages only the 4 active crates.
2. Immediately after `v0.2.0` publishes `cupeler 0.2.0` on crates.io, publish **one final, terminal `cupeler-esr 0.2.0` deprecation-pointer crate** (from a temporary directory, not committed as a workspace member):
   - `name = "cupeler-esr"`, `version = "0.2.0"`, `edition = "2024"`, `license = "Apache-2.0"`
   - `description = "Deprecated: renamed to \`cupeler\`. Please depend on \`cupeler\` instead."`
   - `[badges] maintenance = { status = "deprecated" }`
   - `README.md` pointing prominently to `https://crates.io/crates/cupeler`
   - `[dependencies] cupeler = "0.2.0"`
   - `src/lib.rs`:
     ```rust
     #![forbid(unsafe_code)]
     #![deprecated(
         since = "0.2.0",
         note = "cupeler-esr has been renamed to `cupeler`; depend on `cupeler = \"0.2.0\"` instead"
     )]

     pub use cupeler::*;
     ```
3. Leave `cupeler-esr 0.2.0` **un-yanked** (and optionally yank `0.1.0` once `0.2.0` is live) so crates.io displays the updated description and README as the default crate page and anyone using `cupeler-esr` sees a compile-time deprecation warning pointing straight to `cupeler`. Because `cupeler-esr 0.2.0` is terminal, it is never bumped again in `0.2.1+`/`0.3.0+`.

#### `cupeler 0.2.0` initial-publish authentication

Because `cupeler` does not exist on crates.io yet (`HTTP 404`), Trusted Publishing (OIDC) cannot perform its initial upload. Two options exist for `v0.2.0`:

1. **Least-privilege manual bootstrap (recommended):** manually run `cargo publish -p cupeler` once for `0.2.0` using a short-lived `publish-new` token scoped only to `cupeler`, immediately configure Trusted Publishing on `cupeler` (`cupeler/cupeler`, `release.yml`, blank environment), revoke the token, and then push tag `v0.2.0`. `release.yml` sees `cupeler 0.2.0` as HTTP `200`, verifies it on the sparse index, and publishes the remaining 3 crates purely via OIDC with no GitHub Actions secret stored.
2. **Temporary workflow token:** temporarily configure `CARGO_REGISTRY_TOKEN` (`publish-new` + `publish-update`) as a GitHub Actions secret for `v0.2.0`, push tag `v0.2.0`, then configure Trusted Publishing on `cupeler` and delete/revoke the token.

---

## 3. Detailed Module & API Specifications

All new modules live under `crates/cupeler/src/`, inherit `#![forbid(unsafe_code)]`, add zero dependencies outside `std`, and avoid unconditional 64-bit atomics.

### 3.1 `cupeler::graph` Additions & Membership Fix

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
- **Existing `shortest_cycle` bug fix:** `crates/cupeler-esr/src/graph.rs:276-286` (moved to `crates/cupeler/src/graph.rs`) currently checks self-loops *before* verifying `member_set.contains(&entry)`, so `shortest_cycle(0, &[1], follow_system)` erroneously returns a self-loop at `0` even though `0` is excluded. The shared helper must check endpoint membership **before** either the self-loop shortcut (`shortest_cycle`) or the zero-length shortcut (`shortest_path_within`).
- `forbidden_edge_at_rest` uses `edge.kind.is_system()` (matching `EdgeKind` in `cupeler`) and filters to `paths.is_reachable(from)` so unreachable nodes with `distance == usize::MAX` are never returned.
- **Documented difference from `minkgw-model-check`:** `ShortestPaths::closest` in `cupeler` filters unreachable nodes and breaks distance ties by `(distance, node_id)`, whereas `minkgw-model-check`'s `ShortestPaths::closest` uses slice order and does not filter unreachable entries. Callers relying on deterministic node-ID tie-breaking benefit from `cupeler`'s existing contract.

### 3.2 `cupeler::replay` — Generic Trace-Replay Explorer & Unified `ReplayWorld`

#### Core traits (`TraceWorld` and `ReplayWorld: TraceWorld`)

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

/// Extension of [`TraceWorld`] for ESR controller verification, adding only the
/// 7 ESR-specific items with zero duplication of [`TraceWorld`].
pub trait ReplayWorld: TraceWorld {
    type Observable: Eq + Debug + Display + Send;

    fn observable(harness: &Self::Harness) -> Self::Observable;
    fn mutated_server(effect: &Self::Effect) -> bool;
    fn exempt_periodic_write(_effect: &Self::Effect) -> bool {
        false
    }
    fn clean_start_observable(&self, _harness: &Self::Harness) -> Option<Self::Observable> {
        None
    }
    fn check_resting_invariant(_harness: &Self::Harness) -> Option<String> {
        None
    }
    fn check_safety_invariant(_harness: &Self::Harness) -> Option<String> {
        None
    }
}
```

#### Exploration result, partial error preservation, and entry points

All wrapper types (`Transition<W>`, `Exploration<W>`, `ExploreError<W>`, `EqualFuturesError<W>`) use **hand-written** `Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, and `std::error::Error` implementations bounded strictly on the associated types — never `#[derive(...)]`, which would spuriously require `W: Debug + Clone + Eq` and break `.unwrap()` / `.unwrap_err()` for plain `W: TraceWorld`. Specifically, `Clone`/`Debug`/`PartialEq`/`Display`/`Error` require only `W: TraceWorld` (since `Key`, `Step`, and `Effect` already require those bounds), while `Eq` impls add explicit `W::Step: Eq, W::Effect: Eq` bounds (and `CheckNode<E>` / `CheckGraph<E>` gain `PartialEq, Eq`). Result/error/config structs and enums are marked `#[non_exhaustive]` for evolution.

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

Both `explore_trace_with_threads` and `explore_replay_world_with_threads` delegate to one private BFS engine parameterized by a per-successor observation hook (preserving `ReplayWorld`'s existing pre-merge checks for `observable` equality, resting-invariant status equality, and `check_safety_invariant` on the concrete harness). That engine provides:

1. **Key-visible prefix-replay verification (including terminal nodes):**
   - Verify `W::key(&harness) == keys[from_id]` after replaying `prefixes[from_id]` in both `replay_step` and clean-start oracle evaluation (`verify_check_graph_core`).
   - Re-validate every discovered node **once**, including terminal nodes with no enabled steps (so a nondeterministic step into a `BadTerminal` state is caught even though that node is never expanded as a prefix).
   - On mismatch, fail closed with `InconclusiveReason::ModelError(Inconclusive("divergent replay ..."))`.
   - *Scope note:* this detects **key-visible** divergence only; hidden state that changes only `Effect` without affecting `Key` is not detected by key equality alone. Because this upgrade can turn some `Converged` results from `cupeler-esr 0.1.0` into `Inconclusive`, it will be called out in `CHANGELOG.md` for `v0.2.0`.
2. **Dynamic `AtomicUsize` work-stealing with deterministic error & panic ordering:**
   - Wrap each worker task in `std::panic::catch_unwind(std::panic::AssertUnwindSafe(...))` and store each task's `TaskOutcome` (`Ok(val)`, `Err(reason)`, or `Panic(Box<dyn Any + Send>)`) under its task index.
   - After the `std::thread::scope` joins all workers, sort results strictly by task index.
   - **Precedence within a BFS level:** panics take precedence over `Err(Inconclusive)` — if any task panicked, call `std::panic::resume_unwind` with the **lowest task index's** panic payload; otherwise, if any task returned `Err`, return the **lowest task index's** `Err` (while preserving `partial` and `overflow_step` in `ExploreError`).
   - This eliminates both nondeterministic worker-join panic ordering and swallowed generic panic messages.
3. **Consistent `worker_init` invocation and initializer-panic handling:** capture `world.worker_init()` once per BFS level on the calling thread *before* spawning workers, and run it for both `threads == 1` and `threads > 1`. Wrap each worker's `worker_init()` call in `std::panic::catch_unwind(std::panic::AssertUnwindSafe(..))`, recording any initializer panic under worker index `0..worker_count` (and skipping further tasks on that worker). After join, resume the **lowest worker index's** initializer panic ahead of indexed task panics and `Err(Inconclusive)`. (The thread-count-invariant panic contract applies strictly to indexed task panics; for deterministic `worker_init` closures, worker `0` panics first for any `threads >= 1`.)

### 3.3 `cupeler::race` — Deterministic OS-Thread Interleaving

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
- **No crate-root `#![cfg(not(coverage))]`:** consumers keep `cupeler` in `[dev-dependencies]` and guard instrumentation sites with `#[cfg(all(test, not(coverage)))]`.

### 3.4 `cupeler::progress` — Generic Progress-After-Inputs-Stop Verdict

MIP-0003 ESR and MIP-0004 Progress answer different questions over the same `CheckGraph`:

| Property | MIP-0003 ESR (`cupeler::checker`) | MIP-0004 Progress (`cupeler::progress`) |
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

| `minkgw` File / Module | Replacement Using `cupeler` | Notes |
| --- | --- | --- |
| `crates/minkgw-model-check/` | **Retired** | Entire crate removed from `minkgw` workspace. |
| `minkgw-model-check::lib` | `cupeler::graph::{CheckGraph, CheckEdge, CheckNode, Components, EdgeKind, EdgeRef, ShortestPaths}` | Uses `EdgeKind::{User, System, SystemTimer}` instead of `is_system`/`is_timer` booleans. |
| `minkgw-model-check::search` | `cupeler::replay::{TraceWorld, Exploration, ExploreError, Transition, EqualFuturesConfig, EqualFuturesReport, EqualFuturesError, replay_trace, trace_successors, explore_trace, explore_trace_with_threads, check_equal_futures, assert_equal_futures}` | `inherit_fault` moves to `worker_init`; `is_good`/`bounds` stay on a local `minkgw` extension trait. |
| `minkgw-model-check::race` | `cupeler::race::{checkpoint, gate, Gate, GateGuard, Held, Stepped, Progress, DEFAULT_PATIENCE}` | Call sites bind `let _guard = gate.install();` (which is `!Send`) and assert unhit stops where appropriate. |
| `minkgw-controller/src/esr_model/identity.rs` | `TraceWorld` + `explore_trace` + `progress::check_progress` | `forbidden_at_rest = \|_\| false`; maps `ProgressCounterexample` to its diagnostic. |
| `minkgw-dataplane-core/src/dp_model/{explore,run,verdict}.rs` | `cupeler::replay` + `progress::check_progress` | `forbidden_at_rest = Effects::touches_sockets`; domain `Effects`, `describe()`, and `Failure::MissedBind` remain in `minkgw`. |
| `minkgw-dataplane-core/src/{pool,outlier}.rs` | `cupeler::race::{checkpoint, gate}` | Guarded by `#[cfg(all(test, not(coverage)))]` (`cupeler` in `[dev-dependencies]`). |
| `minkgw-dataplane/src/rama/dp_model/{budget,arrival,requests,run}.rs` | `cupeler::race::{Stepped, Progress}` + `cupeler::replay` + `progress::check_progress` | **`forbidden_at_rest = \|_\| true`** so every system cycle (including `good` self-loops) fails, matching existing `assert_holds` on all 32 two-node graphs; maps `RestingEffect` to its stuck diagnostic. |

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
| Smoke-build glob silently skipping `cupeler-<version>.crate` | Explicit `for crate in cupeler cupeler-k8s-model cupeler-kube-runtime cupeler-kine-harness` loop unpacking `${crate}-${version}.crate` with dynamic `$version` lookup. |
| Conflicting `--bin cupeler` target after rename | Library `crates/cupeler` defines no `[[bin]]`; only `crates/cupeler-cli` defines `[[bin]] name = "cupeler"`. |
| Crate-root `cfg(coverage)` breaking downstream builds | No `#![cfg(not(coverage))]` on `cupeler`; downstream consumers keep `cupeler` in `[dev-dependencies]` and gate their own instrumentation. |
| Parallel edges sharing the same label | `EdgeRef = (node, edge_index)` identifies every transition uniquely across `CheckGraph`, `ShortestPaths`, `shortest_path_within`, `shortest_cycle`, `forbidden_edge_at_rest`, and `ProgressCounterexample`. |

---

## 6. Testing, Coverage & CI Strategy

- **Rename verification (Phase 0):**
  - `cargo build --release --locked --bin cupeler` succeeds unambiguously and `./target/release/cupeler version` outputs `cupeler <version>`.
  - `cupeler-cli`'s `live_e2e` and `readme_widget_example` integration tests pass.
  - `cargo tree -p cupeler -e normal --locked` shows zero external dependencies.
  - `ci.yml` external consumer smoke build unpacks `cupeler-${version}.crate` explicitly (plus the 3 companion crates) using dynamically derived `$version`.
- **Unit & integration tests in `crates/cupeler`:**
  - `graph`: `any_sleep_blocked`; excluded-entry regression tests for both `shortest_cycle` (including self-loop on excluded node `0`) and `shortest_path_within`; included-entry empty path (`shortest_path_within`) vs. non-empty cycle (`shortest_cycle`); `forbidden_edge_at_rest` (ignores non-system, exits, and unreachable nodes; deterministic `(distance, node, edge_idx)` tie-breaking); `PartialEq`/`Eq` on `CheckNode`/`CheckGraph`.
  - `replay`: thread-count invariance across `[1, 2, 5, 64]` (including `ExploreError::partial` and `overflow_step`); deterministic first-`Err` reporting across tied-depth errors; multi-panic deterministic lowest-index panic test (e.g., 8 tasks across 4 threads with tasks 1..7 panicking); panic-vs-`Err` precedence test; focused `worker_init` panic test (verifying lowest worker index wins ahead of task panics and `Err`); `worker_init` fault propagation tested on **both** `threads == 1` and `threads > 1`; key-visible divergent-replay detection on internal, oracle, and **terminal** nodes; `ExploreError::first_unsafe_step` catching both in-graph and `overflow_step` violations (plus confirming `partial` is never passed to `check_progress`); `check_equal_futures` catching intentional over-merging, `InsufficientRevisits`, and `TransitionLimitExceeded`; `ReplayWorld: TraceWorld` interoperability with `explore_trace`/`check_equal_futures`; compile check proving `W: TraceWorld` without `Debug`/`Clone`/`Eq` works with `.unwrap()` / `.unwrap_err()`.
  - `race`: one-shot `gate` blocking/release; `compile_fail` doctest proving `GateGuard` is `!Send` (cannot be held across `.await` in a `Send` task) **paired with a compiling positive-control doctest** using the exact same setup holding an uninstalled `Gate` (`Gate: Send`); dropping the second of two same-name gates before hitting the first; `GateGuard::was_hit`/`assert_hit`; `Stepped` multi-stop sequencing and `remaining_stops`/`assert_all_stops`; `step()` panicking after `Done`; dropping an unreleased `Held` unblocking its worker; bounded `Stepped::drop` timeout with two lock-coupled `Stepped` workers (must fail/timeout instead of hanging); `Stepped::drop` forwarding a panic from a draining worker when `!std::thread::panicking()` (and not double-panicking when already unwinding); worker panic forwarding; and missed-checkpoint timeout failure.
  - `progress`: **Rama vs. identity parity test** (same `good` self-loop passes with `|_| false` and fails with `|_| true`); `UnsafeStep` on parallel duplicate-target edge; `UnsafeStep` beating `sleep_blocked` `Inconclusive`; `BadCycle` with exit to good state; `BadTerminal`; `RestingEffect`; empty-graph `Inconclusive`; and unreachable-node exclusion.
- **Coverage gates:** All new modules reside in `crates/cupeler` and are covered by the existing `cargo coverage` (`>= 85%` unverified gate in `.cargo/config.toml`).
- **Packaging & CI:** Update CI's `Check external consumer smoke build` in `.github/workflows/ci.yml` to exercise `cupeler::replay`, `cupeler::progress`, and `cupeler::race` from the packaged `.crate` tarball.

---

## 7. Phased Implementation Plan

0. **Phase 0 — Workspace & workflow rename (`cupeler-esr` → `cupeler`, `crates/cupeler` → `crates/cupeler-cli`):**
   - Mechanical rename PR first (keeping `[workspace.package].version = "0.1.0"` and `deploy/deployment.yaml` pointing at live `v0.1.0` on `main` until Phase 4).
   - Remove `cupeler-esr` from the workspace; rename `crates/cupeler` → `crates/cupeler-cli` (`[[bin]] name = "cupeler"`) and `crates/cupeler-esr` → `crates/cupeler` (no `[[bin]]`).
   - Update workspace/crate `Cargo.toml` files (dropping unused direct dep in `cupeler-core`), Rust imports, `crates/cupeler/README.md` (library-first description linking GitHub Releases / GHCR for the CLI), `.github/workflows/ci.yml` (including dynamic `$version` lookup and replacing the `cupeler-*-0.1.0.crate` glob), and `.github/workflows/release.yml`.
1. **Phase 1 — `graph` helpers, bug fix, & shared BFS engine (`ReplayWorld: TraceWorld`):**
   - Fix `shortest_cycle` membership-before-fast-path ordering, derive `PartialEq, Eq` on `CheckNode`/`CheckGraph`, and add `any_sleep_blocked`, `shortest_path_within`, and `forbidden_edge_at_rest` in `crates/cupeler/src/graph.rs` (sharing one internal BFS walk helper).
   - Unify `ReplayWorld: TraceWorld` over the shared private BFS engine with a per-successor observation hook, adding key-visible prefix-replay verification (including terminal nodes), `AtomicUsize` work-stealing with `catch_unwind` index-ordered panic/`Err` reporting, and `worker_init` on both `threads == 1` and `threads > 1` (with worker-index initializer-panic ordering).
2. **Phase 2 — `replay` and `progress` modules:**
   - Add `crates/cupeler/src/replay.rs` (`TraceWorld`, `Transition`, `Exploration`, `ExploreError` with `overflow_step` and `first_unsafe_step`, `EqualFuturesConfig`, `EqualFuturesReport`, `EqualFuturesError`, `replay_trace`, `trace_successors`, `explore_trace`, `explore_trace_with_threads`, `check_equal_futures`, `assert_equal_futures`) with hand-written bounded trait impls and `#[non_exhaustive]`.
   - Add `crates/cupeler/src/progress.rs` (`ProgressFailure`, `ProgressCounterexample`, `ProgressError`, `check_progress`).
3. **Phase 3 — `race` module:**
   - Add `crates/cupeler/src/race.rs` (`DEFAULT_PATIENCE`, `checkpoint`, `gate`, `Gate`, `GateGuard` with `Rc<()>` token, `Held`, `Stepped`, `Progress`).
4. **Phase 4 — Prototype migration, lockstep `v0.2.0` release, `cupeler-esr 0.2.0` deprecation pointer, & doc updates:**
   - **First, prototype the `minkgw/minkgw` migration against a pinned git `rev` of `cupeler/cupeler`** to validate every signature and retire `crates/minkgw-model-check` while APIs can still change.
   - Bump lockstep workspace version directly to **`0.2.0`** (`Cargo.toml`, `deploy/deployment.yaml` → `ghcr.io/cupeler/cupeler:v0.2.0`, and `CHANGELOG.md` documenting the `cupeler-esr` → `cupeler` rename, `ReplayWorld: TraceWorld`, and key-visible divergent-replay `Inconclusive` behavior).
   - Bootstrap `cupeler 0.2.0` on crates.io (Option 1 recommended: one-time manual `publish-new` scoped to `cupeler` + Trusted Publishing + revoke token; or Option 2 temporary workflow secret), push tag `v0.2.0` to publish all 4 workspace crates and release artifacts, then publish the **one-time terminal `cupeler-esr 0.2.0` deprecation-pointer crate** (un-yanked, pointing to `cupeler`, optionally yanking `cupeler-esr 0.1.0`).
   - Open a follow-up docs PR updating `README.md` and `docs/minkgw-adoption-guide.md` to `cupeler = "0.2.0"` and companion `0.2.0` crates (including updating the `minkgw-dataplane` / `minkgw-dataplane-core` row to reflect `[dev-dependencies]` verification usage).

---

## 8. Review Consensus & Amendment Decisions (Q1–Q5)

- **Q1 (SemVer & trait hierarchy — Amended):** **`0.2.0` unified `pub trait ReplayWorld: TraceWorld`** backed by **one shared private BFS engine** with a per-successor observation hook. Because the `cupeler-esr` → `cupeler` rename already requires lockstep `v0.2.0`, unifying `ReplayWorld: TraceWorld` eliminates parallel traits while preserving all existing ESR pre-merge checks.
- **Q2 (`progress` module inclusion):** **Include `cupeler::progress::check_progress`** with a flat `Result<(), ProgressError>` and explicit per-consumer cycle policy (`\|_\| false` for identity, `touches_sockets` for `dp_model/verdict.rs`, **`\|_\| true` for Rama**). `minkgw` retains `is_good` and `bounds` on a local extension trait.
- **Q3 (`worker_init` signature):** **Keep the `'static` boxed closure** (`Box<dyn Fn() + Send + Sync + 'static>`), documented as capturing owned values rather than borrowing `self`, captured on the calling thread *before* spawning workers, wrapped in `catch_unwind` under worker index `0..worker_count`, and tested on both `threads == 1` and `threads > 1`.
- **Q4 (`race` gating):** **Always compile `cupeler::race`** (zero extra deps, `Rc<()>` token for portability without 64-bit atomics, inert unless called). Acknowledge explicitly that `cupeler-cli`'s transitive dependency on `cupeler` (via `cupeler-core` → `cupeler-k8s-model`) brings the module into the binary dependency graph.
- **Q5 (Crate naming & positioning — Amended):** **Rename `cupeler-esr` → `cupeler`** (moving the unpublished binary package `crates/cupeler` → `crates/cupeler-cli` with `[[bin]] name = "cupeler"`), go directly to lockstep **`v0.2.0`**, publish a single terminal un-yanked `cupeler-esr 0.2.0` deprecation-pointer crate redirecting crates.io visitors and downstream builds to `cupeler`, clearly mark `cupeler` as the `std`-only verification library in its README/description, distinguish termination from eventual goodness in examples, and update `docs/minkgw-adoption-guide.md`.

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
