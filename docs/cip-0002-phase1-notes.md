# CIP-0002 Phase 1 Notes: `graph` Helpers, `TraceWorld`, & Shared BFS Engine

- **Branch:** `antigravity/cip-0002-phase1-graph-and-bfs`
- **Design Doc:** [`docs/cip-0002-trace-replay.md`](cip-0002-trace-replay.md) (§3.1, §3.2, §5, §6, §7 Phase 1)
- **Base Commit:** `main` (`9f0b6614c2a0c9447e534bc386d304c00bfb9809`)

## Summary of Changes

1. **`crates/cupeler/src/graph.rs` (§3.1):**
   - Derived `PartialEq, Eq` on `CheckNode<E>` and `CheckGraph<E>` (matching `CheckEdge<E>`).
   - Fixed `shortest_cycle` bug: checks `members.contains(&entry)` **before** any self-loop shortcut.
   - Shared one internal BFS walk helper (`shortest_non_empty_walk`) between `shortest_cycle` and `shortest_path_within`.
   - Added:
     - `CheckGraph::any_sleep_blocked(&self, members: &[usize]) -> bool`
     - `CheckGraph::shortest_path_within<F: Fn(&CheckEdge<E>) -> bool>(&self, from: usize, to: usize, members: &[usize], follow: F) -> Option<Vec<EdgeRef>>` (checks endpoint membership before the zero-length shortcut `Some(Vec::new())` when `from == to`).
     - `CheckGraph::forbidden_edge_at_rest<F: Fn(&E) -> bool>(&self, components: &Components, component: usize, paths: &ShortestPaths, forbidden_at_rest: F) -> Option<EdgeRef>` (uses `edge.kind.is_system()`, filters to `paths.is_reachable(from)`, and breaks ties deterministically by `(paths.distance(from), from, edge_index)`).

2. **`crates/cupeler/src/replay.rs`, `model.rs`, & `lib.rs` (§3.2):**
   - Added initial `crates/cupeler/src/replay.rs` defining `pub trait TraceWorld: Sync` with the 11 core items plus defaulted `step_label` and `worker_init` (`Box<dyn Fn() + Send + Sync + 'static>`).
   - Re-exported `pub mod replay;` and `pub use replay::TraceWorld;` from `crates/cupeler/src/lib.rs`.
   - Unified `pub trait ReplayWorld: TraceWorld` in `crates/cupeler/src/model.rs`, keeping only the 7 ESR-specific items (`Observable`, `observable`, `mutated_server`, `exempt_periodic_write`, `clean_start_observable`, `check_resting_invariant`, `check_safety_invariant`) with zero duplication.
   - Split all 7 existing `impl ReplayWorld` blocks in `crates/cupeler/tests/esr_mutations.rs` into `impl TraceWorld` + `impl ReplayWorld` and imported `TraceWorld`.

3. **Shared private BFS engine in `crates/cupeler/src/explore.rs` (§3.2):**
   - Extracted `pub(crate) fn explore_bfs<W: TraceWorld, O: BfsObserver<W>>` (with `BfsTransition`, `BfsComplete`, `BfsStopped`, `BfsOutcome`, and `replay_prefix`) so `explore_replay_world_with_threads` preserves all existing pre-merge ESR checks (`observable` equality, `resting_invariant.is_some()` equality, and `check_safety_invariant` before merge) and Phase 2's `explore_trace_with_threads` can reuse the same engine directly.
   - Preserved `keys`, `steps`, and `overflow_step` in `BfsStopped` for Phase 2's `ExploreError::{partial, overflow_step}`.
   - Enforced key-visible prefix-replay verification (`W::key(&harness) == expected`) in:
     - every step replay task,
     - clean-start oracle replay inside `verify_check_graph_core`, and
     - terminal-node validation tasks (`BfsTask::ValidateNode(from_id)`), re-validating every discovered node once including terminal root and leaf nodes, failing closed with `InconclusiveReason::ModelError(Inconclusive("divergent replay ..."))`.
   - Replaced static `tasks.chunks(...)` with dynamic `AtomicUsize` work-stealing inside `std::thread::scope` (no 64-bit atomics, `#![forbid(unsafe_code)]`, zero external deps).
   - Captured `world.worker_init()` once per BFS level on the calling thread before spawning workers, invoking it on both `threads == 1` and `threads > 1`.
   - Wrapped both each worker's `worker_init()` call (recorded under worker index `0..worker_count`, skipping tasks on that worker) and each indexed task (recorded under its task index) in `std::panic::catch_unwind(std::panic::AssertUnwindSafe(...))`.
   - Resumed/reported strictly in deterministic order:
     1. lowest worker index's `worker_init` panic (`std::panic::resume_unwind`),
     2. lowest task index's task panic (`std::panic::resume_unwind`),
     3. lowest task index's `Err(InconclusiveReason)` (preserving nodes/edges merged strictly before the lowest failing task index).

4. **PR #24 Review Follow-Up (`PRRT_kwDOWTgljc7KXIpk`):**
   - Updated `docs/architecture.md` line 326 (`cupeler-esr` -> `cupeler`) and line 412 (`crates/cupeler/tests/live_e2e.rs` -> `crates/cupeler-cli/tests/live_e2e.rs`).

5. **Tests Added (§6):**
   - `crates/cupeler/src/graph.rs`: `shortest_cycle_and_path_within_check_membership_before_shortcuts`, `any_sleep_blocked_and_check_graph_equality`, `forbidden_edge_at_rest_filters_and_breaks_ties_deterministically`.
   - `crates/cupeler/tests/esr_mutations.rs` (`cip0002_phase1_tests`): `worker_init_propagates_tls_fault_on_single_and_multi_thread`, `worker_init_panic_beats_task_panic_and_err_and_skips_worker_tasks`, `multi_panic_resumes_lowest_task_index_and_beats_lower_err`, `key_visible_divergent_replay_detected_on_internal_terminal_and_oracle_nodes`, `thread_count_invariance_across_1_2_5_64`, `step_label_override_is_used_in_violation_traces`.

## Verification Results

- `cargo fmt --all -- --check`: PASS
- `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`: PASS
- `cargo test --workspace --all-targets --all-features --locked`: PASS (**435 passed, 0 failed, 1 ignored**; `cupeler` lib: 27 passed, `esr_mutations`: 47 passed)
- `cargo test --workspace --doc --all-features --locked`: PASS (0 failed, 1 ignored)
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked`: PASS (zero `output filename collision`, generated `target/doc/cupeler/index.html` and 8 other files)
- `cargo tree -p cupeler -e normal --locked`: PASS (`cupeler v0.1.0` only — zero external dependencies)
- `cargo coverage --locked`: PASS (**92.17%** lines, `34,460 / 37,386`; `cupeler/src/graph.rs` 97.93%, `cupeler/src/explore.rs` 88.23% lines / 100.00% functions, `cupeler/src/replay.rs` 100.00%, `cupeler/src/model.rs` 83.33%)
  - *Environment note:* First `cargo coverage --locked` attempt hit a disk-full linker `Bus error` (`target/debug` had grown to 73G on a 98G overlay); removing `target/debug` resolved it cleanly with zero code changes.
- `cargo llvm-cov clean --workspace && cargo coverage-verified --locked -- esr_model:: reconciler::tests::`: PASS (**92.05%** lines, `2,871 / 3,119`, `98.22%` functions, 75 passed in 59.94s)
