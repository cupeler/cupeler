# `cupeler`

`cupeler` on crates.io is the core, zero-dependency (`std`-only),
`#![forbid(unsafe_code)]` verification library — providing **MIP-0003 §2.2**
bounded Eventually Stable Reconciliation (ESR) verification, generic
trace-replay state-space exploration, random walks beyond the exhaustive bound,
progress-after-inputs-stop verdicts, and deterministic OS-thread checkpoint
interleaving (`race`). For the Kubernetes
runtime oracle CLI binary and container image (`cupeler run`, `cupeler crd`,
`cupeler validate`), use
[GitHub Releases](https://github.com/cupeler/cupeler/releases) or
`ghcr.io/cupeler/cupeler` (built from the unpublished `cupeler-cli` workspace
package).

Although extracted from the `cupeler` Kubernetes controller verification suite,
this crate has no Kubernetes, async runtime, or serialization dependencies and
works for any finite state machine or concurrent Rust component.

> **Renamed from `cupeler-esr` at `0.2.0`:** All four published crates
> (`cupeler`, `cupeler-k8s-model`, `cupeler-kube-runtime`, and
> `cupeler-kine-harness`) ship in lockstep at `0.2.0`. Earlier `0.1.0` users
> upgrading from `cupeler-esr` should switch to `cupeler = "0.2.0"`.

## Properties Verified

For every reachable strongly connected component (SCC) of system edges
(`EdgeKind::System` and `EdgeKind::SystemTimer`):

1. **Termination (no fairness assumption):** Every system cycle lies inside a
   closed resting SCC and contains at least one `EdgeKind::SystemTimer` edge
   (otherwise `EsrViolation::Livelock`).
2. **Quietness:** No disallowed server-mutating system edge occurs inside a
   closed resting SCC (otherwise `EsrViolation::WriteLoop`). Expected periodic
   writers can opt into `StepOutcome::exempt_periodic_write()` only when all
   four `PeriodicWriteRule` conditions hold (named step, due before write,
   changed JSON pointers strictly within the allowlist with no creates/deletes,
   and not due immediately after with `next_deadline >= now + min_interval`).
3. **Stability:** Every state within a closed resting SCC produces the same
   canonical observable (otherwise `EsrViolation::UnstableRestingPlace`).
4. **Clean-Start Convergence:** Every state within a closed resting SCC matches
   the observable produced by a fresh run starting from sanitized inputs
   (otherwise `EsrViolation::OracleDivergence`).
5. **Invariants:** Optional eager safety invariants checked on every explored
   state and resting invariants checked on every closed resting state
   (`EsrViolation::InvariantViolation`).

Nodes marked `sleep_blocked` on a `CheckGraph` by a sound graph-level
partial-order reduction (POR) builder are excluded from resting-component
checks while still reporting non-timer `Livelock` cycles.

Any search bound hit (`max_states`, `oracle_max_steps`) or fail-closed
`Err(Inconclusive)` returned by a model returns `EsrOutcome::Inconclusive` with
an explicit `InconclusiveReason` instead of panicking or falsely converging (any
concrete violations already collected are preserved and returned instead).

## `EsrModel` vs. `ReplayWorld`

- **`EsrModel`**: For cloneable state paired with a reusable, non-`Clone`
  `Context` (e.g., `()` for pure sync models, or an async harness wrapper).
  Explored via `explore_model` or `explore_model_with_context`. Supports
  debug-mode one-step bisimulation checks (`ExploreConfig::check_bisimulation`,
  defaulting to `cfg!(debug_assertions)`) comparing enabled steps, typed `Eq`
  observables, safety/resting invariant pass/fail status,
  `prepare_clean_start().state_key()`, and per-step outcomes/successor keys to
  catch unsound `StateKey` projections.
- **`TraceWorld` / `ReplayWorld`**: For non-`Clone` harnesses explored via
  deterministic BFS prefix replay. `TraceWorld` requires no `Observable` or
  `mutated_server` hooks and produces a full `Exploration<W>` via
  `explore_trace` / `explore_trace_with_threads` (pairing with
  `progress::check_progress` for non-ESR progress verdicts and
  `check_equal_futures` / `assert_equal_futures` for bounded key-abstraction
  checks). `ReplayWorld: TraceWorld` adds ESR hooks for
  `explore_replay_world` / `explore_replay_world_with_threads`, while keeping
  merged-key `observable` and resting-invariant checks on every key merge.
  Results from each BFS layer are merged in deterministic order regardless of
  thread count.

## Combining with Property Testing

Exhaustive search covers every order of events, but only over the data you wrote
down. Property testing covers the data. `cupeler` works with any generator
(`proptest`, `cargo fuzz`, or a plain list of integers) and depends on none:

| You want to cover | Use | A passing run means |
| --- | --- | --- |
| Every schedule of a small, fixed world | `explore_model`, `explore_trace` | Proof within the bound |
| Every schedule of many generated worlds | `explore_model` in a property test, with `EsrReport::into_result` | Proof for each world tried |
| Long schedules of a large world | `walk_model`, `walk_trace` | No bug on the paths tried |

Every error implements `std::error::Error`, so `?` works in a `proptest!` body:

```rust,ignore
proptest! {
    // Small worlds: check every schedule of each one.
    #[test]
    fn converges_from_any_world(world in any_small_world()) {
        explore_model(world, ExploreConfig::default()).into_result()?;
    }

    // Large worlds: check one long random schedule of each.
    #[test]
    fn survives_long_schedules(
        world in any_large_world(),
        choices in prop::collection::vec(0..32usize, 0..200),
    ) {
        walk_model(world, choices, ExploreConfig::default())?;
    }
}
```

A walk runs the chosen steps, stops all `EdgeKind::User` input, lets the system
settle, and then checks the properties above on that path. Failures shrink to a
short schedule in a small world. A reported violation is always real, but a
passing walk says nothing about other paths, so keep the exhaustive tests. For
generated Kubernetes clusters, see the `proptest` feature of
[`cupeler-k8s-model`](https://crates.io/crates/cupeler-k8s-model).

## Modules

- `graph`: `CheckGraph`, `CheckNode`, `CheckEdge`, `EdgeKind`, `EdgeRef`,
  `StepOutcome`, iterative Tarjan SCC, shortest paths, and cycle extraction.
- `checker`: `EsrOutcome`, `EsrReport`, `EsrError`, `EsrViolation`,
  `Inconclusive`, `InconclusiveReason`, `PeriodicWriteRule`, `PeriodicWriteCheck`, and
  `verify_check_graph` / `verify_check_graph_with_hooks`.
- `model`: `EsrModel` and `ReplayWorld` (subtrait of `TraceWorld`).
- `replay`: `TraceWorld`, `Transition`, `Exploration`, `ExploreError`,
  `EqualFuturesConfig`, `EqualFuturesReport`, `EqualFuturesError`,
  `replay_trace`, `trace_successors`, `explore_trace`,
  `explore_trace_with_threads`, `check_equal_futures`, and
  `assert_equal_futures`.
- `progress`: `ProgressFailure`, `ProgressCounterexample`, `ProgressError`, and
  `check_progress` for progress-after-inputs-stop verdicts over `CheckGraph`.
- `race`: `DEFAULT_PATIENCE`, `checkpoint`, `gate`, `Gate`, `GateGuard`,
  `Held`, `Progress`, and `Stepped` for deterministic OS-thread interleaving at
  named checkpoints.
- `explore`: `ExploreConfig` and the ESR `explore_*` entry points.
- `walk`: `walk_model`, `walk_model_with_context`, `walk_trace`, `Walk`,
  `WalkError`, and `ProgressViolation` for checking one long schedule.
- `projection`: `RankTable`, `SmallDiffBucket`, `DeadlineRelation`, and
  `TimestampRelation` helpers for sound, finite `StateKey` projections.
- `scheduler`: `WorkqueueScheduler` and `SchedulerBudgets` enforcing idle-only
  unbudgeted `SystemTimer` clock advances and budgeted `EdgeKind::User`
  pending-work clock advances / schedule triggers.
- `hash`: Primitive dual-lane 128-bit FNV-1a `DeterministicHasher` and
  `DeterministicBuildHasher`.

## Non-Kubernetes Example (Idempotent Job Lease)

```rust
use cupeler::{
    DeadlineRelation, EdgeKind, EsrModel, ExploreConfig, Inconclusive, StepOutcome, explore_model,
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct JobModel {
    job_requested: bool,
    job_done: bool,
    now_secs: u64,
    lease_expires_at: Option<u64>,
    request_budget: u8,
    expiry_budget: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct JobKey {
    job_requested: bool,
    job_done: bool,
    lease_rel: Option<DeadlineRelation>,
    request_budget: u8,
    expiry_budget: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum JobStep {
    SubmitJob,
    Reconcile,
    ExpireLease,
    IdleTick,
}

impl EsrModel for JobModel {
    type Context = ();
    type Step = JobStep;
    type StateKey = JobKey;
    type Observable = &'static str;

    fn state_key(&self) -> Result<Self::StateKey, Inconclusive> {
        Ok(JobKey {
            job_requested: self.job_requested,
            job_done: self.job_done,
            lease_rel: self
                .lease_expires_at
                .map(|d| DeadlineRelation::from_now_and_deadline(self.now_secs, d)),
            request_budget: self.request_budget,
            expiry_budget: self.expiry_budget,
        })
    }

    fn observable(&self) -> Self::Observable {
        if self.job_done { "done" } else { "pending" }
    }

    fn enabled(&self) -> Vec<Self::Step> {
        let mut steps = Vec::new();
        if !self.job_requested && self.request_budget > 0 {
            steps.push(JobStep::SubmitJob);
        }
        if self.job_requested && !self.job_done {
            steps.push(JobStep::Reconcile);
        }
        if self.lease_expires_at.is_some_and(|d| self.now_secs < d)
            && !self.job_done
            && self.expiry_budget > 0
        {
            steps.push(JobStep::ExpireLease);
        }
        if !self.job_requested || self.job_done {
            steps.push(JobStep::IdleTick);
        }
        steps
    }

    fn edge_kind(step: &Self::Step) -> EdgeKind {
        match step {
            JobStep::SubmitJob | JobStep::ExpireLease => EdgeKind::User,
            JobStep::Reconcile => EdgeKind::System,
            JobStep::IdleTick => EdgeKind::SystemTimer,
        }
    }

    fn apply(&mut self, _ctx: &mut (), step: &Self::Step) -> Result<StepOutcome, Inconclusive> {
        match step {
            JobStep::SubmitJob => {
                self.job_requested = true;
                self.request_budget -= 1;
                Ok(StepOutcome::no_op())
            }
            JobStep::Reconcile => {
                let needs_lease = self.lease_expires_at.is_none_or(|d| self.now_secs >= d);
                if needs_lease {
                    self.lease_expires_at = Some(self.now_secs + 30);
                } else {
                    self.job_done = true;
                    self.lease_expires_at = None;
                }
                Ok(StepOutcome::mutated())
            }
            JobStep::ExpireLease => {
                if let Some(deadline) = self.lease_expires_at {
                    self.now_secs = deadline;
                }
                self.expiry_budget -= 1;
                Ok(StepOutcome::no_op())
            }
            JobStep::IdleTick => {
                self.now_secs += 30;
                Ok(StepOutcome::no_op())
            }
        }
    }

    fn prepare_clean_start(&self) -> Self {
        Self {
            job_requested: self.job_requested,
            job_done: false,
            now_secs: 0,
            lease_expires_at: None,
            request_budget: 0,
            expiry_budget: 0,
        }
    }
}

fn main() {
    let report = explore_model(
        JobModel {
            job_requested: false,
            job_done: false,
            now_secs: 0,
            lease_expires_at: None,
            request_budget: 1,
            expiry_budget: 1,
        },
        ExploreConfig::default(),
    );
    report.assert_converges();
}
```

## Versioning & MSRV

- Pre-1.0 SemVer (`0.2.0`): minor bumps (`0.x.0`) may introduce breaking API
  changes; patch bumps (`0.2.x`) are backwards-compatible.
- Minimum Supported Rust Version (MSRV): **1.100.1** (Edition 2024).
- `#![forbid(unsafe_code)]`.
