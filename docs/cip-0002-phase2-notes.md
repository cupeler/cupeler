# CIP-0002 Phase 2 Notes: `cupeler::replay`, `cupeler::progress`, & Phase 1 Review Follow-Ups

- **Branch:** `antigravity/cip-0002-phase2-replay-progress`
- **Design Doc:** [`docs/cip-0002-trace-replay.md`](cip-0002-trace-replay.md) (§3.2, §3.4, §5, §6, §7 Phase 2)
- **Base Commit:** `main` (`b3d0523f08dbc2b16d28449b8922987a9f521fb8`)

## Summary of Changes

### 1. Phase 1 Review Follow-Ups (PR #25, Claude)

- **Early-stop on task panic (`crates/cupeler/src/explore.rs`):** After recording a `TaskOutcome::Panic`, the worker sets `next_ref.store(task_count, Ordering::Relaxed)` and returns immediately. Indices are claimed in increasing order, so all indices below the panicking task were already claimed and lowest-index panic precedence still holds.
- **Consistent calling-thread `worker_init` (`crates/cupeler/src/explore.rs`):** `explore_bfs` invokes `world.worker_init()` once on the calling thread (wrapped in `catch_unwind` + `resume_unwind`) right after the `max_states == 0` guard and before `world.start()`, ensuring root `start()`, `enabled()`, and clean-start oracle replays observe the same thread-local setup on both `threads == 1` and `threads > 1`.
- **Unified `worker` closure (`crates/cupeler/src/explore.rs`):** Collapsed the duplicated single-threaded and multi-threaded `catch_unwind` + `TaskOutcome` loops into one `worker` closure claiming from `next_task`, invoked directly when `worker_count == 1` and spawned via `std::thread::Builder::new().name(format!("cupeler-bfs-{worker_idx}")).spawn_scoped(scope, worker)` when `worker_count > 1`.
- **Move `step` instead of cloning (`crates/cupeler/src/explore.rs`):** Called `graph.add_edge(from_id, to_id, step_label, W::edge_kind(&step), out.effect)` first, then moved `step` into `steps[from_id].push(step)`.
- **Reuse `replay_trace` (`crates/cupeler/src/explore.rs`):** Delegated `replay_prefix` directly to `crate::replay::replay_trace`.
- **Reuse `graph.rs` helpers (`crates/cupeler/src/checker.rs`):** Replaced the manual `sleep_blocked` scan and `'quiet` loop in `verify_check_graph_core` with `graph.any_sleep_blocked(members)` and `graph.forbidden_edge_at_rest(&comps, cid, &sp, &is_disallowed_write)`.
- **Docs & changelog (`crates/cupeler/README.md`, `CHANGELOG.md`):** Documented `TraceWorld`, `replay`, and `progress` in `crates/cupeler/README.md`, and added an `## [Unreleased]` section to `CHANGELOG.md` noting the `cupeler-esr` -> `cupeler` rename, `ReplayWorld: TraceWorld` split, key-visible divergent-replay checks, and new `replay`/`progress` APIs. Confirmed `sh scripts/ci/extract-changelog.sh 0.1.0 CHANGELOG.md` continues to work cleanly.

### 2. Complete `cupeler::replay` (`crates/cupeler/src/replay.rs`, §3.2)

- Added `Transition<W>`, `Exploration<W>` (`edge_count`, `edges`, `steps_of`), and `#[non_exhaustive] ExploreError<W>` (`reason`, `partial`, `overflow_step`, `first_unsafe_step`).
- Added `#[non_exhaustive]` `EqualFuturesConfig` (`new(max_depth, max_transitions)` with `min_revisits: 1`), `EqualFuturesReport`, and `EqualFuturesError<W>`.
- Implemented hand-written `Clone`, `Debug`, `PartialEq`, `Eq` (adding explicit `W::Step: Eq, W::Effect: Eq` bounds on `Eq`), `Display`, and `std::error::Error` (on error types) without requiring `W: Clone + Debug + Eq`.
- Added `replay_trace`, `trace_successors`, `explore_trace`, `explore_trace_with_threads` (delegating directly to `explore_bfs` with a zero-sized `NoopObserver`), `check_equal_futures`, and `assert_equal_futures`.
- Re-exported all public types and functions from `crates/cupeler/src/lib.rs` (keeping `cupeler::replay::*` public).

### 3. New `cupeler::progress` (`crates/cupeler/src/progress.rs`, §3.4)

- Added `#[non_exhaustive]` `ProgressFailure` (`UnsafeStep { detail }`, `BadCycle`, `BadTerminal`, `RestingEffect`), `ProgressCounterexample`, and `ProgressError` (`Violation`, `Inconclusive(Inconclusive)` implementing `Display` and `std::error::Error`, matching CIP-0002 §3.4 verbatim).
- Implemented `check_progress` over reachable nodes with exact §3.4 priority ordering: empty graph -> `Inconclusive`, eager `UnsafeStep` (checked before `sleep_blocked`, deterministic `(distance, from, edge_index)` tie-break), reachable `sleep_blocked` -> `Inconclusive`, then `BadCycle`, `BadTerminal`, and `RestingEffect` (using `graph.forbidden_edge_at_rest`, `graph.shortest_cycle`, and `graph.shortest_path_within`).
- Re-exported `pub mod progress;` and its public items from `crates/cupeler/src/lib.rs`.

### 4. CI Smoke Build (`.github/workflows/ci.yml`)

- Added `external_consumer_runs_trace_replay_and_progress` to `consumer/tests/smoke.rs` exercising `TraceWorld`, `explore_trace`, and `check_progress` against the packaged `cupeler` tarball.

### 5. Tests Added & Updated (§6 + Phase 1 Mutation Survivors)

- `crates/cupeler/tests/esr_mutations.rs`: Updated `worker_init_panic_beats_task_panic_and_err_and_skips_worker_tasks` to assign distinct `"init-panic-{w}"` payloads by worker name and delay worker 0 so `.last()` fails deterministically.
- `crates/cupeler/tests/replay_progress.rs` (9 tests):
  - `task_panic_stops_claiming_further_tasks_in_level` (1 call on 1 thread, `1..=8` on 4 threads for 100 panicking tasks)
  - `worker_init_covers_calling_thread_consistently_across_thread_counts` (matching Claude's PR #25 repro on `threads == 1` and `threads == 2`)
  - `first_err_and_partial_invariance_across_1_2_5_64` (kills last-`Err` mutation)
  - `max_states_cap_partial_steps_and_overflow_invariance_across_1_2_5_64` (asserts exact `nodes.len() == max_states`, exact `partial.steps`, and exact `overflow_step`; kills `>=` -> `>` and `steps[0]` mutations)
  - `first_unsafe_step_catches_in_graph_edge_and_handles_empty_partial`
  - `replay_trace_trace_successors_and_exploration_helpers`
  - `check_equal_futures_catches_over_merging_insufficient_revisits_and_limit`
  - `replay_world_interop_with_explore_trace_and_equal_futures`
  - `wrapper_types_do_not_require_world_debug_clone_or_eq`
- `crates/cupeler/src/progress.rs` (9 unit tests): Rama vs. identity parity on a good self-loop, `UnsafeStep` on parallel duplicate-target edge with tie-break, `UnsafeStep` beating `sleep_blocked` `Inconclusive`, `BadCycle` with exit to good state, `BadTerminal`, multi-hop `RestingEffect`, empty-graph `Inconclusive`, unreachable-node exclusion, and `std::error::Error` trait assertion.

## Verification Results

- `cargo fmt --all -- --check`: PASS
- `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`: PASS
- `cargo test --workspace --all-targets --all-features --locked`: PASS (**453 passed, 0 failed, 2 ignored**; `cupeler` lib: 36 passed, `esr_mutations`: 47 passed, `replay_progress`: 9 passed)
- `cargo test --workspace --doc --all-features --locked`: PASS (0 failed, 1 ignored)
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked`: PASS (zero `output filename collision`, generated `target/doc/cupeler/replay/fn.explore_trace.html`, `target/doc/cupeler/progress/fn.check_progress.html`, and `target/doc/cupeler_cli/index.html`)
- `cargo tree -p cupeler -e normal --locked`: PASS (`cupeler v0.1.0` only — zero external dependencies)
- `sh scripts/ci/extract-changelog.sh 0.1.0 CHANGELOG.md >/dev/null`: PASS
- `check_equal_futures` treats `config.max_depth` as an **inclusive** prefix-length bound (evaluates prefixes at `prefix.len() <= max_depth` and enqueues children while `prefix.len() < max_depth`), catching divergent revisits that land exactly at `max_depth` (PR #26 Astra review follow-up `PRRT_kwDOWTgljc7Kjwli`).
- `cargo coverage --locked`: PASS (**91.89%** lines, `34,870 / 37,947`; `cupeler/src/graph.rs` 97.93%, `cupeler/src/explore.rs` 88.11% lines / 100.00% functions, `cupeler/src/checker.rs` 85.31%, `cupeler/src/progress.rs` 84.03%, `cupeler/src/replay.rs` 67.44%)
- `cargo llvm-cov clean --workspace && cargo coverage-verified --locked -- esr_model:: reconciler::tests::`: PASS (**92.05%** lines, `2,871 / 3,119`, `98.22%` functions, 75 passed in 62.50s)
- External consumer smoke build (offline, `.github/workflows/ci.yml` script): PASS (`cargo package -p cupeler` verified cleanly; `external-consumer-smoke` including `external_consumer_runs_trace_replay_and_progress` and standalone `cupeler-k8s-model --all-features` both passed with zero feature leaks)
