# CIP-0001 Phase 1 Notes: `cupeler-esr` Extraction & `esr_model.rs` Migration

- **Branch:** `antigravity/cip-0001-phase1-cupeler-esr`
- **Design Doc:** [`docs/cip-0001-lib.md`](cip-0001-lib.md)
- **Status:** Verified locally; opening Phase 1 PR.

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

## Verification Results (all `--offline --locked`)

- `cargo fmt --all -- --check`: PASS
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`: PASS
- `cargo tree -p cupeler-esr`: PASS (zero external dependencies)
- `cargo test --workspace --all-targets --all-features`: PASS (**330 passed, 0 failed**: `cupeler-esr` lib 22, `esr_mutations` 23, `cupeler-controller` lib 150 incl. all 19 `esr_model::` tests with `check_bisimulation: true`, `cupeler-core` 74, `cupeler-sandbox` 36, `cupeler-types` 8, `cupeler` lib 9, `live_e2e` 8)
- `cargo test --workspace --doc --all-features`: PASS (0 failed)
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features`: PASS
- `cargo llvm-cov clean --workspace && cargo coverage --summary-only`: PASS (**93.03%**, `26,732 / 28,736` lines; `cupeler-esr` **91.67%** — `hash.rs`/`projection.rs`/`scheduler.rs` 100%, `graph.rs` 98.77%, `explore.rs` 87.61%, `checker.rs` 83.33%; `cupeler-core/src/hash.rs` 100%)
- `cargo llvm-cov clean --workspace && cargo coverage-verified --summary-only -- esr_model:: reconciler::tests::`: PASS (**92.05%**, `2,871 / 3,119` lines, `98.22%` functions, `53.95s` with `check_bisimulation: true`)
