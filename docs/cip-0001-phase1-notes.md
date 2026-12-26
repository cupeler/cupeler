# CIP-0001 Phase 1 Notes: `cupeler-esr` Extraction & `esr_model.rs` Migration

- **Branch:** `antigravity/cip-0001-phase1-cupeler-esr`
- **Design Doc:** [`docs/cip-0001-lib.md`](cip-0001-lib.md)
- **Status:** PR #11 open; Round 2 review fixes (Claude `PRR_kwDOWTgljc8AAAABhCII8w`) verified locally.

## Round 2 Review Fixes (PR #11)

1. **Removed unsound `ReductionMode::SleepSet` (`PRRT_kwDOWTgljc7JBQcc`):**
   - Removed `ReductionMode`, `ExploreConfig::reduction`, `explore_model_with_sleep_set`, and `verify_runtime_independence` from `cupeler-esr` because standard sleep sets drop edges and do not preserve SCC-based Termination, Quietness, or Resting properties.
   - Kept `CheckNode::sleep_blocked` / `CheckGraph::set_sleep_blocked` for sound graph-level POR stub builders.
   - Replaced the `SleepSet` test with `jobs_resting_invariant_violation_detected_by_explore_model` proving `explore_model` catches `"B without A"` at `["RunB"]`.

2. **Typed `Eq` observable comparisons (`PRRT_kwDOWTgljc7JBQcd`):**
   - Added `format_observable_pair` (falling back to `Debug` when `Display` strings collide) and `verify_check_graph_core` in `crates/cupeler-esr/src/checker.rs`.
   - Made `verify_check_graph_with_hooks` and `verify_check_graph` generic over `Obs: Eq + Display + Debug`, added `+ Send` on `ReplayWorld::Observable`, and switched both `explore_model_with_context` and `explore_replay_world_with_threads` to compare typed `Observable` values with `Eq` directly (formatting only on diagnostics).

3. **Clean-start bisimulation & `ReplayWorld` merge checks (`PRRT_kwDOWTgljc7JBQcf`):**
   - Extended `check_one_step_bisimulation` to also verify `prepare_clean_start().state_key()` equality (all 19 `cupeler-controller::esr_model::` tests pass with this enabled).
   - Added `debug_assert!` checks on `ReplayWorld` merged keys comparing `observable` equality and `resting_invariant.is_some()`.

4. **Preserve collected violations on `Inconclusive` exits (`PRRT_kwDOWTgljc7JBQci`):**
   - `verify_check_graph_core` returns already-collected `Violations` when a later SCC's oracle returns `Err(InconclusiveReason)`.
   - Added `finalize_early_inconclusive` in `explore.rs` so `max_states` and `ModelError` early returns in both explorers preserve any recorded `safety_violations`.

5. **Dead API cleanup & mutant-killing tests (`PRRT_kwDOWTgljc7JBQck`):**
   - Removed redundant `RankTable::build` from `crates/cupeler-esr/src/projection.rs`.
   - Added `assert_converges` panic tests (violations, empty violations, inconclusive), exact trace assertions across all 5 violation kinds, and `checker_reports_exact_traces_and_non_timer_cycle_edges_in_mixed_scc` (killing `find_non_timer_cycle` `==` -> `!=`).

6. **CIP-0001 doc sync (`PRRT_kwDOWTgljc7JBQcm`):**
   - Updated `docs/cip-0001-lib.md` to specify signed `{<0, 0, 1, >1}` buckets (matching `SmallDiffBucket::{Lt, Zero, One, GtOne}`), expanded bisimulation checks, and deferral of explorer-level sleep-set POR.

## Round 1 Review Fixes (PR #11)

1. **`crates/cupeler-esr/src/hash.rs` (`PRRT_kwDOWTgljc7JAXRs`):**
   - Overrode all 12 stable typed `std::hash::Hasher` integer methods (`write_u8`..`write_isize`) with canonical little-endian byte order and fixed 64-bit `usize`/`isize` encoding (`as u64`/`as i64`). Documented that `Hasher::write_str` is unstable (`hasher_prefixfree_extras`) on Rust 1.100.1 while stable `str::hash` delegates to `write` + `write_u8(0xff)`, matching `DeterministicHasher::write_delimited`.
   - Strengthened `typed_hasher_overrides_use_canonical_little_endian_and_fixed_width` with explicit LE byte literals and `usize`/`u64`, `isize`/`i64`, `str::hash` parity, and added `derived_hash_composite_matches_canonical_le_golden` freezing canonical golden digests (`h_one = 997_995_913_261_147_841`, `hex = "1c39f13d4ddd6ae688f03361ca72c613"`).

2. **`crates/cupeler-esr/src/explore.rs` (`PRRT_kwDOWTgljc7JAXRm`):**
   - Added `SafetyOrigin::{Node, Incoming { from, label }}` and tracked `safety_invariants: Vec<Option<String>>` per node in both `explore_model_with_context` and `explore_replay_world_with_threads`.
   - Evaluated `check_safety_invariant()` on the concrete incoming successor **before** `visited.get(...)` deduplication so a merged `StateKey` can never hide a reached safety violation or drop the violating incoming edge trace.
   - Extended `check_one_step_bisimulation` to compare safety and resting invariant pass/fail status (`is_some()`), catching every `None` vs `Some(_)` mismatch without false-panicking on projected-out diagnostic formatting.
   - Added collision/bisimulation regression tests in `crates/cupeler-esr/tests/esr_mutations.rs` for `EsrModel` (`check_bisimulation: false` and `true`), resting-invariant bisimulation mismatch, and `ReplayWorld` (1- and 2-thread parity).

3. **`crates/cupeler-esr/README.md` & `examples/job_lease.rs` (`PRRT_kwDOWTgljc7JAXRp`):**
   - Replaced the non-convergent `JobModel` README example with a genuinely convergent version (`ExpireLease` modeled as a bounded `EdgeKind::User` fault with `expiry_budget`, `IdleTick` as `EdgeKind::SystemTimer`, and `Reconcile` acquiring/renewing or completing the job without cyclic system SCC exits).
   - Added runnable `crates/cupeler-esr/examples/job_lease.rs` matching the README snippet verbatim, `readme_job_lease_example_stays_in_sync` (using `std::fs::read_to_string`, not `include_str!`), and CI checks in both the `rust` and `docs` jobs in `.github/workflows/ci.yml`.

## Verification Results (all `--offline --locked`)

- `cargo fmt --all -- --check`: PASS
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`: PASS
- `cargo tree -p cupeler-esr`: PASS (zero external dependencies)
- `cargo run -p cupeler-esr --example job_lease`: PASS (converges under `ExploreConfig::default()`)
- `cargo test --workspace --all-targets --all-features`: PASS (**349 passed, 0 failed**: `cupeler-esr` lib 24, `esr_mutations` 40, `cupeler-controller` lib 150 incl. all 19 `esr_model::` tests with clean-start bisimulation enabled, `cupeler-core` 74, `cupeler-sandbox` 36, `cupeler-types` 8, `cupeler` lib 9, `live_e2e` 8)
- `cargo test --workspace --doc --all-features`: PASS (0 failed)
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features`: PASS
- `cargo llvm-cov clean --workspace && cargo coverage --summary-only`: PASS (**93.11%**, `26,899 / 28,888` lines; `cupeler-esr` **93.15%** — `hash.rs`/`projection.rs`/`scheduler.rs` 100%, `graph.rs` 98.77%, `explore.rs` 87.95%, `checker.rs` 85.35%, `model.rs` 83.33%)
- `cargo llvm-cov clean --workspace && cargo coverage-verified --summary-only -- esr_model:: reconciler::tests::`: PASS (**92.05%**, `2,871 / 3,119` lines, `98.22%` functions, `59.96s` with clean-start bisimulation enabled)

## Summary of Changes

1. **New `std`-only crate `crates/cupeler-esr` (`#![forbid(unsafe_code)]`, zero external dependencies):**
   - `graph`: `EdgeKind`, `EdgeRef`, `StepOutcome`, `CheckEdge`, `CheckNode`, `CheckGraph`, `ShortestPaths`, `Components`, iterative Tarjan SCC.
   - `checker`: `Inconclusive`, `InconclusiveReason`, `EsrViolation` (including `WriteLoop`), `EsrOutcome`, `EsrReport`, `PeriodicWriteRule`, `PeriodicWriteCheck`, `verify_check_graph`, `verify_check_graph_with_hooks`.
   - `model`: `EsrModel` (with non-`Clone` `Context`, typed `StateKey`, fallible `state_key`/`apply`) and `ReplayWorld`.
   - `explore`: `ExploreConfig` (with debug-mode `check_bisimulation`), `ReductionMode`, `explore_model`, `explore_model_with_context`, `explore_model_with_sleep_set`, `explore_replay_world`, `explore_replay_world_with_threads`.
   - `hash`: primitive `DeterministicHasher` (adding `std::hash::Hasher`) and `DeterministicBuildHasher`.
   - `projection`: `RankTable<T>`, `SmallDiffBucket`, `DeadlineRelation`, `TimestampRelation`.
   - `scheduler`: `SchedulerBudgets`, `WorkqueueScheduler`.

2. **`cupeler-core::hash` migration:**
   - Re-exports `DeterministicBuildHasher` and `DeterministicHasher` from `cupeler_esr::hash`.
   - Keeps `write_object_key` and `write_json` in a temporary `DeterministicHasherExt` trait (scheduled to move to `cupeler-k8s-model` in Phase 2).
   - Updated `crates/cupeler-core/src/sanitize.rs` and `crates/cupeler-core/src/snapshot.rs` to import `DeterministicHasherExt`.

3. **`cupeler-controller` migration:**
   - Deleted `crates/cupeler-controller/src/esr_checker.rs` and removed `pub mod esr_checker;` from `crates/cupeler-controller/src/lib.rs`.
   - Migrated `crates/cupeler-controller/src/esr_model.rs` off `Sim::digest()`, `explore_with_states`, and `run_clean_start` onto `cupeler_esr::EsrModel<Context = ()>` and `cupeler_esr::explore_model` (plus a thin `ObservedSim` wrapper implementing `EsrModel<Context = ObservedFlags>` for reachability assertions without global state).
   - Retained all 18 existing ESR scenarios and both existing mutant tests (`esr_mutation_leaked_sandbox_detected`, `esr_mutation_ephemeral_memory_detected`), and added `esr_mutation_steady_state_write_loop_detected` (`MutantMode::RewriteStatusAtRest` -> `EsrViolation::WriteLoop`).

## `SimStateKey` Projection Design

`Sim::state_key_impl` builds a typed, comparable `SimStateKey` (`#[derive(Clone, Debug, PartialEq, Eq, Hash)]`) via exhaustive destructuring of `Sim`, `ModelClusterPort`, `InMemoryCluster`, `TargetWorkloadState`, `ModelSandboxBackend`, `InMemorySandboxBackend`, `InMemorySandboxEntry`, `ActiveSandboxInfo`, `ControllerState`, and `CupelStatus`:

- **Separate revision domains (`RankTable<RvValue<'_>>`):** `cupel_rvs` (for `Cupel` metadata and `watch_queue`) and `obj_rvs` (for `objects`, `heal_on_bounce`, `PersistedFencePlan` action preconditions, and sandbox snapshots), parsing numeric RVs by integer value while keeping `None` (`0`) distinct from `Some("0")` (`>= 1`).
- **Counter domains (`RankTable`) & exact `Cupel` generations:** `run_seqs` covers `assayRunCounter`, `activeAssay.runSeq`, `-rN` suffixes on `assay_id`/`sandbox_namespace`/`lastRemediationAssayId`/`fence_plan.assay_id`/`pending_bounce.assay_id`/`restarted-generation`, and `sandbox.info.run_seq`; `target_gens` ranks target `Deployment` generations while `Cupel` generations remain exact (`Option<i64>`/`i64`) so `Cupel`-generation comparisons (including circuit-breaker re-arming) stay exact.
- **Small-difference bucket (`SmallDiffBucket`):** `observedManagersTargetGeneration` records `SmallDiffBucket::from_live_and_persisted` against both raw `workload.generation` and `effective_workload_gen(w)`, preserving `status.rs`'s `live <= persisted + 1` check.
- **Bounded time relations (no raw `now_secs`):** `NowBucket` (`Zero | Below60(u64) | AtLeast60`, matching `InMemoryCluster::observation_frames`), `DeadlineRelation` for `next_assay_at_secs`, `last_remediation_at_secs + prod_quiet_period_seconds`, `rollout_wait_started_at_secs + max_settle_timeout_seconds`, `fence_plan.fenced_at_secs + MAX_FENCE_DRAIN_WAIT_SECS`, `TimerPendingKey`, `TimestampRelation` for condition `lastTransitionTime`, `last_remediation_at_secs`, `rollout_wait_started_at_secs`, and `fence_plan.fenced_at_secs`, plus `next_assay_eq_now_plus_interval`.
- **Canonical fence-plan annotations in `observable()`:** `canonical_workload_annotations` normalizes transient `assay_id` run-seq suffixes, `fenced_at_secs`, `target_generation`, and action `preconditions.resource_version` inside `FENCE_PLAN_ANNOTATION`.
- **Deliberately excluded monotonic counters:** `InMemoryCluster::rv` (strictly advances above already-ranked `cupels`/`watch_queue` RVs) and `InMemorySandboxBackend::total_provisioned` (test-only counter never read by controller logic).

## Periodic Re-Assay Split & Write Diff

- **`Step::TriggerScheduledAssay` (`EdgeKind::User`):** enabled only when idle, settled at `next_assay_at_secs == Some(deadline)` with `timer_pending == Some(deadline)`, and `schedule_ticks_remaining > 0`. Decrements `schedule_ticks_remaining`, advances `now_secs = deadline`, and queues `ReconcileCupel`.
- **`Step::TimerRequeue` (`EdgeKind::SystemTimer`):** when settled at `next_assay_at_secs == Some(deadline)`, fires an early pre-deadline wake-up (`now` stays `< deadline`) so `ReconcileCupel` performs zero writes and closes a quiet resting SCC. Bounded retryable `ScrubAbandoned` states (`remediation_attempts < max_remediation_attempts` in `Remediate` mode) are excluded from `is_settled_for_schedule` and advance `now_secs = next_deadline` via `TimerRequeue` as transient retry backoff.
- **Pre/post write diff on `Step::ReconcileCupel`:** captures `(cupels, workloads, objects)` before and after `reconcile_cupel`, returning `StepOutcome::mutated()` iff any changed.
- **`MutantMode::RewriteStatusAtRest`:** simulates a controller ignoring its own status-only watch event while bumping `assay_run_counter` on every settled timer requeue, verifying `EsrViolation::WriteLoop` detection (not `Livelock`).
