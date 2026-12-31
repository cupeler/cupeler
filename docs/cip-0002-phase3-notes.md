# CIP-0002 Phase 3 Notes: `cupeler::race` & Phase 2 Review Follow-Ups

- **Branch:** `antigravity/cip-0002-phase3-race`
- **Design Doc:** [`docs/cip-0002-trace-replay.md`](cip-0002-trace-replay.md) (§3.2, §3.3, §5, §6, §7 Phase 3)
- **Base Commit:** `main` (`1098214341d4a3e309bca05fdd412adfb404de36`)

## Summary of Changes

### 1. New `cupeler::race` Module (`crates/cupeler/src/race.rs`, §3.3)

- Zero external dependencies (`std`-only), `#![forbid(unsafe_code)]`, and zero 64-bit atomics (uses `Rc<()>` token + `Rc<Cell<bool>>` hit flag in thread-local `RefCell<Vec<RegisteredGate>>`, making `GateGuard: !Send + !Sync` automatically).
- Exported `pub mod race;` from `crates/cupeler/src/lib.rs` (normal dependency tree remains `cupeler v0.1.0` only).
- Public API per CIP-0002 §3.3:
  - `DEFAULT_PATIENCE: Duration = Duration::from_secs(10)`
  - `checkpoint(name: &str)` (calling-thread TLS only; documents lock-holding precondition and single-thread scope)
  - `gate(at: &'static str) -> (Gate, Held)` (`Gate: Send`)
  - `Gate::install(self) -> GateGuard` (`#[must_use]`)
  - `GateGuard::{was_hit, assert_hit}` (`Drop` removes exact registration via `Rc::ptr_eq` when unhit)
  - `Held::{wait, wait_timeout, release}` (`Drop` unblocks paused worker immediately, including during unwinding)
  - `Progress<T>` (`At(&'static str)` | `Done(T)`)
  - `Stepped<T>` (`new`, `new_with_patience`, `step`, `remaining_stops`, `assert_all_stops`)
- Bounded `Stepped::drop` and `Stepped::step`: a dedicated reaper thread owns the worker's `JoinHandle` and waits for true OS-thread termination (including thread-local destructors). Neither `step()` nor `Drop` ever calls `JoinHandle::join` directly. `Drop` sends `ReaperCmd::Discard { suppress_panic }` so the reaper disposes of any unclaimed return value `T` inside `catch_unwind` (and drops any panic payload on-reaper when `suppress_panic` is `true`) before sending a payload-free `Option<PanicPayload>` completion outcome over `discard_done`. Thus a blocking or panicking `T::drop` cannot bypass `patience` or `std::thread::panicking()` suppression (PR #27 Astra findings `PRRT_kwDOWTgljc7K5zxW` and `PRRT_kwDOWTgljc7K6FFM`).
- Doctests: `compile_fail,E0277` doctest on `GateGuard` proving it cannot be held across `.await` in a `Send` future, paired with a compiling positive-control doctest on `Gate` using the exact same setup.

### 2. Phase 2 Review Follow-Ups Closed (PR #26, Claude)

- **`TraceWorld::worker_init` docs & simplification (`PRRT_kwDOWTgljc7KyTX3`):**
  - Documented idempotency, calling-thread side-effect persistence, and that `replay_trace`/`trace_successors` do not invoke `worker_init`.
  - Removed redundant `catch_unwind` + `resume_unwind` around `caller_init()` in `crates/cupeler/src/explore.rs`.
  - Updated `docs/cip-0002-trace-replay.md` §3.2 note for the extra calling-thread run.
- **Unified BFS structs (`PRRT_kwDOWTgljc7KyTX9`):**
  - Removed `BfsTransition<W>` in favor of public `replay::Transition<W>`.
  - Updated `BfsStopped<W>` to hold `partial: Exploration<W>`, moving it directly in `explore_trace_with_threads`.
- **Bounded wide-node `check_equal_futures` (`PRRT_kwDOWTgljc7KyTYC`):**
  - Checked `enabled.len()` against the remaining `max_transitions` budget *before* replaying steps in `check_equal_futures`.
  - Factored `replay::replay_step` (returning `ReplayedStep<W>`) and `trace_enabled_successors`, avoiding duplicate `world.enabled()` calls and sharing the per-step replay helper with `run_bfs_task`.
- **Shared `closest_edge_violation` (`PRRT_kwDOWTgljc7KyTYE`):**
  - Extracted `pub(crate) fn closest_edge_violation` in `crates/cupeler/src/progress.rs`, reused by both `progress::check_progress` and `ExploreError::first_unsafe_step`.
- **Mutation-killing & wide-node regression tests (`PRRT_kwDOWTgljc7KyTYH`):**
  - `crates/cupeler/tests/replay_progress.rs`: `check_equal_futures_min_revisits_and_exact_transition_boundary`, `check_equal_futures_invokes_worker_init`, `first_unsafe_step_picks_closest_in_graph_edge`, `task_zero_panic_stops_other_workers_from_claiming_slow_tasks`, and `check_equal_futures_rejects_wide_node_before_any_apply` (1,000 steps, `max_transitions: 10`, `0` `apply` calls).
  - `crates/cupeler/src/progress.rs`: `precedence_prefers_bad_cycle_then_bad_terminal_then_resting_effect` and `selects_closest_bad_terminal_and_resting_effect`.
- **Docs nits:**
  - `CHANGELOG.md` `[Unreleased]`: added `cupeler::race` under `### Added` and the Phase 1 `CheckGraph::shortest_cycle` membership-check fix under `### Fixed`.
  - `crates/cupeler/README.md`: restored mention of `ReplayWorld` merged-key `observable` and resting-invariant checks and listed `race` under `## Modules`.

### 3. Tests Added for `cupeler::race` (§6)

18 unit tests in `crates/cupeler/src/race.rs` covering: one-shot `gate` blocking/release, dropping the second of two same-name gates (`Rc::ptr_eq`), dropping a hit first gate preserving the second, `GateGuard::was_hit`/`assert_hit` (pass and panic + TLS cleanup), dropping an unreleased `Held`, `wait_timeout` on missed checkpoint, `Stepped` multi-stop sequencing and `remaining_stops`/`assert_all_stops` (pass and panic), `step()` panicking after `Done`, early `Stepped::drop` draining (including before first `step()`), worker panic forwarding through `step()`, draining panic forwarding on `Drop` and suppression during unwind, `step()` timeout via `new_with_patience`, bounded `Stepped::drop` timeout with two lock-coupled workers (plus no double-panic during unwind), calling-thread-only `checkpoint` scoping, controller-synchronized slow TLS destructor timeouts for both `Stepped::drop` and `Stepped::step`, slow return-value destructor timeout on the reaper, and panicking return-value destructor forwarding / unwind suppression.

### 4. CI Smoke Build (`.github/workflows/ci.yml`)

- Added `external_consumer_runs_race_primitives` to `consumer/tests/smoke.rs` exercising `checkpoint`, `gate`, `Stepped`, and `Progress` from the packaged `cupeler` `.crate` tarball.

## Verification Results

- `cargo fmt --all -- --check`: PASS
- `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`: PASS
- `cargo test --workspace --all-targets --all-features --locked`: PASS (**478 passed, 0 failed, 1 ignored**; `cupeler` lib: 56 passed, `esr_mutations`: 47 passed, `replay_progress`: 14 passed)
- `cargo test --workspace --doc --all-features --locked`: PASS (**2 passed, 0 failed, 1 ignored**; both `race::Gate` positive control and `race::GateGuard` `compile_fail,E0277` passed)
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked`: PASS (zero warnings, zero `output filename collision`)
- `cargo tree -p cupeler -e normal --locked`: PASS (`cupeler v0.1.0` only — zero external dependencies)
- `sh scripts/ci/extract-changelog.sh 0.1.0 CHANGELOG.md >/dev/null`: PASS
- `cargo coverage --locked`: PASS (**91.99%** lines, `35,522 / 38,613`; `race.rs`: 96.76% lines / 100.00% functions, `progress.rs`: 87.82% lines, `explore.rs`: 88.11% lines / 100.00% functions, `replay.rs`: 69.34% lines, `graph.rs`: 97.93% lines)
- `cargo llvm-cov clean --workspace && cargo coverage-verified --locked -- esr_model:: reconciler::tests::`: PASS (**92.05%** lines, `2,871 / 3,119`, `98.22%` functions, 75 passed in 61.17s)
- External consumer smoke build (offline, `.github/workflows/ci.yml` script): PASS (prior commit `9f5dd30`, unchanged packaging/public API; 3/3 consumer tests incl. `external_consumer_runs_race_primitives` and standalone `cupeler-k8s-model --all-features`, zero feature leaks)
