//! Integration tests for CIP-0002 Phase 2 (`cupeler::replay`,
//! `cupeler::progress`, and Phase 1 review follow-ups in `explore.rs`).

use std::cell::Cell;
use std::error::Error;
use std::fmt::{Debug, Display};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use cupeler::{
    EdgeKind, EqualFuturesConfig, EqualFuturesError, Exploration, ExploreError, Inconclusive,
    InconclusiveReason, ReplayWorld, StepOutcome, TraceWorld, Transition, assert_equal_futures,
    check_equal_futures, explore_trace, explore_trace_with_threads, replay_trace, trace_successors,
};

fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "<non-string panic>".to_owned()
    }
}

#[test]
fn task_panic_stops_claiming_further_tasks_in_level() {
    // Use one static counter per test case since `apply` has no `&self`.
    static CALLS_1: AtomicUsize = AtomicUsize::new(0);
    static CALLS_4: AtomicUsize = AtomicUsize::new(0);

    struct CountingPanicSingle;
    impl TraceWorld for CountingPanicSingle {
        type Harness = usize;
        type Key = usize;
        type Step = usize;
        type Effect = ();

        fn name(&self) -> &'static str {
            "counting-panic-1"
        }
        fn max_states(&self) -> usize {
            200
        }
        fn start(&self) -> Result<usize, Inconclusive> {
            Ok(0)
        }
        fn key(h: &usize) -> usize {
            *h
        }
        fn apply(_h: &mut usize, step: &usize) -> Result<(), Inconclusive> {
            CALLS_1.fetch_add(1, Ordering::SeqCst);
            panic!("boom-{step}");
        }
        fn enabled(&self, _prefix: &[usize], key: &usize) -> Result<Vec<usize>, Inconclusive> {
            Ok(if *key == 0 {
                (0..100).collect()
            } else {
                vec![]
            })
        }
        fn edge_kind(_step: &usize) -> EdgeKind {
            EdgeKind::User
        }
    }

    struct CountingPanicQuad;
    impl TraceWorld for CountingPanicQuad {
        type Harness = usize;
        type Key = usize;
        type Step = usize;
        type Effect = ();

        fn name(&self) -> &'static str {
            "counting-panic-4"
        }
        fn max_states(&self) -> usize {
            200
        }
        fn start(&self) -> Result<usize, Inconclusive> {
            Ok(0)
        }
        fn key(h: &usize) -> usize {
            *h
        }
        fn apply(_h: &mut usize, step: &usize) -> Result<(), Inconclusive> {
            CALLS_4.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(5));
            panic!("boom-{step}");
        }
        fn enabled(&self, _prefix: &[usize], key: &usize) -> Result<Vec<usize>, Inconclusive> {
            Ok(if *key == 0 {
                (0..100).collect()
            } else {
                vec![]
            })
        }
        fn edge_kind(_step: &usize) -> EdgeKind {
            EdgeKind::User
        }
    }

    let res1 = catch_unwind(AssertUnwindSafe(|| {
        let _ = explore_trace_with_threads(&CountingPanicSingle, 1);
    }));
    assert_eq!(panic_message(res1.unwrap_err()), "boom-0");
    assert_eq!(CALLS_1.load(Ordering::SeqCst), 1);

    let res4 = catch_unwind(AssertUnwindSafe(|| {
        let _ = explore_trace_with_threads(&CountingPanicQuad, 4);
    }));
    assert_eq!(panic_message(res4.unwrap_err()), "boom-0");
    let calls_4 = CALLS_4.load(Ordering::SeqCst);
    assert!(
        (1..=8).contains(&calls_4),
        "expected early-stop well below 100 calls on 4 threads, got {calls_4}"
    );
}

#[test]
fn worker_init_covers_calling_thread_consistently_across_thread_counts() {
    // Regression matching Claude's PR #25 repro:
    // worker_init sets a thread-local FAULT flag read by apply, root has 2 steps.
    // Clean-start oracle replays on the calling thread, so threads == 1 and
    // threads == 2 must agree instead of diverging.
    thread_local! {
        static FAULT_1: Cell<bool> = const { Cell::new(false) };
        static FAULT_2: Cell<bool> = const { Cell::new(false) };
    }

    struct FaultWorld {
        slot: u8,
    }

    impl TraceWorld for FaultWorld {
        type Harness = usize;
        type Key = usize;
        type Step = usize;
        type Effect = StepOutcome;

        fn name(&self) -> &'static str {
            "caller-init-fault"
        }
        fn max_states(&self) -> usize {
            16
        }
        fn start(&self) -> Result<usize, Inconclusive> {
            Ok(0)
        }
        fn key(h: &usize) -> usize {
            *h
        }
        fn apply(h: &mut usize, step: &usize) -> Result<StepOutcome, Inconclusive> {
            // Encoding matches repro: FAULT adds 10 to the key.
            let fault = if *step >= 100 {
                FAULT_2.get()
            } else {
                FAULT_1.get()
            };
            let base = step % 100;
            *h = base + usize::from(fault) * 10;
            Ok(StepOutcome::no_op())
        }
        fn enabled(&self, _prefix: &[usize], key: &usize) -> Result<Vec<usize>, Inconclusive> {
            Ok(if *key == 0 {
                if self.slot == 1 {
                    vec![1, 2]
                } else {
                    vec![101, 102]
                }
            } else {
                vec![]
            })
        }
        fn edge_kind(_step: &usize) -> EdgeKind {
            EdgeKind::System
        }
        fn worker_init(&self) -> Box<dyn Fn() + Send + Sync + 'static> {
            let slot = self.slot;
            Box::new(move || {
                if slot == 1 {
                    FAULT_1.set(true);
                } else {
                    FAULT_2.set(true);
                }
            })
        }
    }

    impl ReplayWorld for FaultWorld {
        type Observable = &'static str;

        fn observable(_h: &usize) -> &'static str {
            "ok"
        }
        fn mutated_server(effect: &StepOutcome) -> bool {
            effect.mutated_server
        }
        fn clean_start_observable(&self, _h: &usize) -> Option<&'static str> {
            Some("ok")
        }
    }

    // Ensure clean starting TLS state on the calling thread for both slots.
    FAULT_1.set(false);
    FAULT_2.set(false);

    let r1 = cupeler::explore_replay_world_with_threads(&FaultWorld { slot: 1 }, 1);
    r1.assert_converges();

    let r2 = cupeler::explore_replay_world_with_threads(&FaultWorld { slot: 2 }, 2);
    r2.assert_converges();
    assert_eq!(r1, r2);
}

#[test]
fn first_err_and_partial_invariance_across_1_2_5_64() {
    struct MultiErrWorld;

    impl TraceWorld for MultiErrWorld {
        type Harness = usize;
        type Key = usize;
        type Step = usize;
        type Effect = &'static str;

        fn name(&self) -> &'static str {
            "multi-err"
        }
        fn max_states(&self) -> usize {
            32
        }
        fn start(&self) -> Result<usize, Inconclusive> {
            Ok(0)
        }
        fn key(h: &usize) -> usize {
            *h
        }
        fn apply(h: &mut usize, step: &usize) -> Result<&'static str, Inconclusive> {
            // Steps 1 and 2 succeed; steps 3 and 5 fail (step 5 finishes first!).
            if *step == 3 {
                std::thread::sleep(Duration::from_millis(20));
                return Err(Inconclusive("err-3".to_owned()));
            }
            if *step == 5 {
                return Err(Inconclusive("err-5".to_owned()));
            }
            *h = *step;
            Ok("ok")
        }
        fn enabled(&self, _prefix: &[usize], key: &usize) -> Result<Vec<usize>, Inconclusive> {
            Ok(if *key == 0 {
                vec![1, 2, 3, 4, 5]
            } else {
                vec![]
            })
        }
        fn edge_kind(_step: &usize) -> EdgeKind {
            EdgeKind::User
        }
    }

    let baseline = explore_trace_with_threads(&MultiErrWorld, 1).unwrap_err();
    assert_eq!(
        baseline.reason,
        InconclusiveReason::ModelError(Inconclusive("err-3".to_owned()))
    );
    assert_eq!(baseline.partial.keys, vec![0, 1, 2]);
    assert_eq!(baseline.partial.steps, vec![vec![1, 2], vec![], vec![]]);
    assert_eq!(baseline.partial.edge_count(), 2);
    assert_eq!(baseline.overflow_step, None);
    assert!(baseline.to_string().contains("err-3"));

    for threads in [2usize, 5, 64] {
        assert_eq!(
            explore_trace_with_threads(&MultiErrWorld, threads).unwrap_err(),
            baseline,
            "mismatch for threads={threads}"
        );
    }
}

#[test]
fn max_states_cap_partial_steps_and_overflow_invariance_across_1_2_5_64() {
    struct OverflowWorld;

    impl TraceWorld for OverflowWorld {
        type Harness = usize;
        type Key = usize;
        type Step = usize;
        type Effect = &'static str;

        fn name(&self) -> &'static str {
            "overflow-world"
        }
        fn max_states(&self) -> usize {
            4
        }
        fn start(&self) -> Result<usize, Inconclusive> {
            Ok(0)
        }
        fn key(h: &usize) -> usize {
            *h
        }
        fn apply(h: &mut usize, step: &usize) -> Result<&'static str, Inconclusive> {
            *h = *step;
            Ok(if *step == 12 {
                "overflow-unsafe"
            } else if *step == 2 {
                "in-graph-ok"
            } else {
                "ok"
            })
        }
        fn enabled(&self, _prefix: &[usize], key: &usize) -> Result<Vec<usize>, Inconclusive> {
            Ok(match *key {
                0 => vec![1, 2],
                1 => vec![11, 12],
                2 => vec![21, 22],
                _ => vec![],
            })
        }
        fn edge_kind(_step: &usize) -> EdgeKind {
            EdgeKind::System
        }
    }

    let baseline = explore_trace_with_threads(&OverflowWorld, 1).unwrap_err();
    assert_eq!(
        baseline.reason,
        InconclusiveReason::MaxStatesExceeded { max_states: 4 }
    );
    assert_eq!(baseline.partial.graph.nodes.len(), 4);
    assert_eq!(baseline.partial.keys, vec![0, 1, 2, 11]);
    // Kills `steps[from_id].push` -> `steps[0].push` mutation!
    assert_eq!(
        baseline.partial.steps,
        vec![vec![1, 2], vec![11], vec![], vec![]]
    );
    assert_eq!(
        baseline.overflow_step,
        Some((
            1,
            Transition {
                step: 12,
                effect: "overflow-unsafe",
                to: 12,
            }
        ))
    );
    assert!(baseline.to_string().contains("overflow step from node 1"));

    for threads in [2usize, 5, 64] {
        assert_eq!(
            explore_trace_with_threads(&OverflowWorld, threads).unwrap_err(),
            baseline,
            "mismatch for threads={threads}"
        );
    }

    // first_unsafe_step catches overflow_step violations without treating frontier nodes as terminal.
    assert_eq!(
        baseline
            .first_unsafe_step(|&e| (e == "overflow-unsafe").then(|| "hit-overflow".to_owned())),
        Some((vec![1, 12], "hit-overflow".to_owned()))
    );
    // And returns None when no edge violates.
    assert_eq!(baseline.first_unsafe_step(|_| None), None);
}

#[test]
fn first_unsafe_step_catches_in_graph_edge_and_handles_empty_partial() {
    struct InGraphUnsafe;
    impl TraceWorld for InGraphUnsafe {
        type Harness = usize;
        type Key = usize;
        type Step = &'static str;
        type Effect = &'static str;
        fn name(&self) -> &'static str {
            "in-graph-unsafe"
        }
        fn max_states(&self) -> usize {
            2
        }
        fn start(&self) -> Result<usize, Inconclusive> {
            Ok(0)
        }
        fn key(h: &usize) -> usize {
            *h
        }
        fn apply(h: &mut usize, step: &&'static str) -> Result<&'static str, Inconclusive> {
            match *step {
                "a" => {
                    *h = 1;
                    Ok("bad-in-graph")
                }
                _ => {
                    *h = 2;
                    Ok("bad-overflow")
                }
            }
        }
        fn enabled(
            &self,
            _prefix: &[&'static str],
            key: &usize,
        ) -> Result<Vec<&'static str>, Inconclusive> {
            Ok(match *key {
                0 => vec!["a", "b"],
                _ => vec![],
            })
        }
        fn edge_kind(_step: &&'static str) -> EdgeKind {
            EdgeKind::System
        }
    }

    let err = explore_trace_with_threads(&InGraphUnsafe, 1).unwrap_err();
    assert_eq!(
        err.first_unsafe_step(|&e| e.starts_with("bad").then(|| e.to_owned())),
        Some((vec!["a"], "bad-in-graph".to_owned()))
    );

    // max_states == 0 yields empty partial graph.
    struct ZeroCap;
    impl TraceWorld for ZeroCap {
        type Harness = usize;
        type Key = usize;
        type Step = &'static str;
        type Effect = &'static str;
        fn name(&self) -> &'static str {
            "zero-cap"
        }
        fn max_states(&self) -> usize {
            0
        }
        fn start(&self) -> Result<usize, Inconclusive> {
            Ok(0)
        }
        fn key(h: &usize) -> usize {
            *h
        }
        fn apply(_h: &mut usize, _step: &&'static str) -> Result<&'static str, Inconclusive> {
            Ok("ok")
        }
        fn enabled(
            &self,
            _prefix: &[&'static str],
            _key: &usize,
        ) -> Result<Vec<&'static str>, Inconclusive> {
            Ok(vec![])
        }
        fn edge_kind(_step: &&'static str) -> EdgeKind {
            EdgeKind::System
        }
    }
    let zero_err = explore_trace(&ZeroCap).unwrap_err();
    assert_eq!(zero_err.first_unsafe_step(|_| Some("x".to_owned())), None);
}

#[test]
fn replay_trace_trace_successors_and_exploration_helpers() {
    struct DiamondWorld;
    impl TraceWorld for DiamondWorld {
        type Harness = (usize, usize);
        type Key = usize;
        type Step = &'static str;
        type Effect = usize;

        fn name(&self) -> &'static str {
            "diamond"
        }
        fn max_states(&self) -> usize {
            16
        }
        fn start(&self) -> Result<(usize, usize), Inconclusive> {
            Ok((0, 0))
        }
        fn key(h: &(usize, usize)) -> usize {
            h.0
        }
        fn apply(h: &mut (usize, usize), step: &&'static str) -> Result<usize, Inconclusive> {
            match *step {
                "left" => {
                    h.0 = 1;
                    h.1 = 10;
                }
                "right" => {
                    h.0 = 1;
                    h.1 = 20;
                }
                "finish" => {
                    h.0 = 2;
                }
                _ => {}
            }
            Ok(h.0)
        }
        fn enabled(
            &self,
            _prefix: &[&'static str],
            key: &usize,
        ) -> Result<Vec<&'static str>, Inconclusive> {
            Ok(match *key {
                0 => vec!["left", "right"],
                1 => vec!["finish"],
                _ => vec![],
            })
        }
        fn edge_kind(_step: &&'static str) -> EdgeKind {
            EdgeKind::System
        }
    }

    let ok_h = replay_trace(&DiamondWorld, &["left"], &1).expect("replay ok");
    assert_eq!(ok_h, (1, 10));

    let div_err = replay_trace(&DiamondWorld, &["left"], &99).unwrap_err();
    assert!(div_err.0.starts_with("divergent replay"));

    let succ = trace_successors(&DiamondWorld, &[], &0).expect("successors");
    assert_eq!(
        succ,
        vec![
            Transition {
                step: "left",
                effect: 1,
                to: 1,
            },
            Transition {
                step: "right",
                effect: 1,
                to: 1,
            },
        ]
    );

    let exp = explore_trace(&DiamondWorld).expect("explore");
    assert_eq!(exp.edge_count(), 3);
    let edges: Vec<_> = exp.edges().collect();
    assert_eq!(
        edges,
        vec![
            (&0, &"left", &1, &1),
            (&0, &"right", &1, &1),
            (&1, &"finish", &2, &2),
        ]
    );
    assert_eq!(exp.steps_of(&[(0, 1), (1, 0)]), vec!["right", "finish"]);

    let report = assert_equal_futures(&DiamondWorld, EqualFuturesConfig::new(3, 100));
    assert!(report.revisits >= 1);
    assert_eq!(report.keys_seen, 3);
}

#[test]
fn check_equal_futures_catches_over_merging_insufficient_revisits_and_limit() {
    // Hidden bit `h.1` changes effect on "act" even though `key` hides it.
    struct OverMergedWorld;
    impl TraceWorld for OverMergedWorld {
        type Harness = (usize, bool);
        type Key = usize;
        type Step = &'static str;
        type Effect = bool;

        fn name(&self) -> &'static str {
            "over-merged"
        }
        fn max_states(&self) -> usize {
            16
        }
        fn start(&self) -> Result<(usize, bool), Inconclusive> {
            Ok((0, false))
        }
        fn key(h: &(usize, bool)) -> usize {
            h.0
        }
        fn apply(h: &mut (usize, bool), step: &&'static str) -> Result<bool, Inconclusive> {
            match *step {
                "a" => {
                    h.0 = 1;
                    h.1 = false;
                    Ok(false)
                }
                "b" => {
                    h.0 = 1;
                    h.1 = true;
                    Ok(true)
                }
                "act" => {
                    h.0 = 2;
                    Ok(h.1)
                }
                _ => Ok(false),
            }
        }
        fn enabled(
            &self,
            _prefix: &[&'static str],
            key: &usize,
        ) -> Result<Vec<&'static str>, Inconclusive> {
            Ok(match *key {
                0 => vec!["a", "b"],
                1 => vec!["act"],
                _ => vec![],
            })
        }
        fn edge_kind(_step: &&'static str) -> EdgeKind {
            EdgeKind::System
        }
    }

    // Boundary regression: the divergent revisit lands exactly at prefix.len() == max_depth == 1.
    let err = check_equal_futures(&OverMergedWorld, EqualFuturesConfig::new(1, 100)).unwrap_err();
    assert!(matches!(
        err,
        EqualFuturesError::DivergentFutures {
            key: 1,
            ref prefix,
            ref expected,
            ref observed,
        } if prefix == &vec!["b"]
            && expected == &vec![("act", false, 2)]
            && observed == &vec![("act", true, 2)]
    ));
    assert!(err.to_string().contains("divergent futures"));

    // Larger depth catches the same divergence.
    let deeper_err =
        check_equal_futures(&OverMergedWorld, EqualFuturesConfig::new(3, 100)).unwrap_err();
    assert_eq!(deeper_err, err);

    // assert_equal_futures panics cleanly on failure.
    let panic_res = catch_unwind(AssertUnwindSafe(|| {
        assert_equal_futures(&OverMergedWorld, EqualFuturesConfig::new(1, 100))
    }));
    assert!(panic_message(panic_res.unwrap_err()).contains("equal-futures check failed"));

    // max_depth == 0 evaluates root (len 0) with zero revisits and cannot vacuously pass.
    let zero_depth =
        check_equal_futures(&OverMergedWorld, EqualFuturesConfig::new(0, 100)).unwrap_err();
    assert_eq!(
        zero_depth,
        EqualFuturesError::InsufficientRevisits {
            revisits: 0,
            min_revisits: 1,
        }
    );
    assert!(zero_depth.to_string().contains("min_revisits"));

    // Transition limit exceeded.
    let limit_err =
        check_equal_futures(&OverMergedWorld, EqualFuturesConfig::new(3, 1)).unwrap_err();
    assert_eq!(
        limit_err,
        EqualFuturesError::TransitionLimitExceeded { max_transitions: 1 }
    );
    assert!(limit_err.to_string().contains("max_transitions"));
}

#[test]
fn replay_world_interop_with_explore_trace_and_equal_futures() {
    struct InteropWorld;
    impl TraceWorld for InteropWorld {
        type Harness = usize;
        type Key = usize;
        type Step = &'static str;
        type Effect = StepOutcome;

        fn name(&self) -> &'static str {
            "interop"
        }
        fn max_states(&self) -> usize {
            16
        }
        fn start(&self) -> Result<usize, Inconclusive> {
            Ok(0)
        }
        fn key(h: &usize) -> usize {
            *h
        }
        fn apply(h: &mut usize, _step: &&'static str) -> Result<StepOutcome, Inconclusive> {
            *h = (*h + 1) % 2;
            Ok(StepOutcome::no_op())
        }
        fn enabled(
            &self,
            _prefix: &[&'static str],
            _key: &usize,
        ) -> Result<Vec<&'static str>, Inconclusive> {
            Ok(vec!["flip"])
        }
        fn edge_kind(_step: &&'static str) -> EdgeKind {
            EdgeKind::SystemTimer
        }
    }

    impl ReplayWorld for InteropWorld {
        type Observable = usize;

        fn observable(h: &usize) -> usize {
            *h
        }
        fn mutated_server(effect: &StepOutcome) -> bool {
            effect.mutated_server
        }
    }

    let exp = explore_trace(&InteropWorld).expect("explore_trace on ReplayWorld");
    assert_eq!(exp.keys, vec![0, 1]);
    assert_eq!(exp.edge_count(), 2);

    let report = check_equal_futures(&InteropWorld, EqualFuturesConfig::new(4, 20))
        .expect("check_equal_futures on ReplayWorld");
    assert_eq!(report.keys_seen, 2);
    assert!(report.revisits >= 1);
}

#[test]
fn wrapper_types_do_not_require_world_debug_clone_or_eq() {
    // PlainWorld deliberately does NOT implement Debug, Clone, PartialEq, or Eq.
    struct PlainWorld;

    impl TraceWorld for PlainWorld {
        type Harness = usize;
        type Key = usize;
        type Step = &'static str;
        type Effect = &'static str;

        fn name(&self) -> &'static str {
            "plain"
        }
        fn max_states(&self) -> usize {
            8
        }
        fn start(&self) -> Result<usize, Inconclusive> {
            Ok(0)
        }
        fn key(h: &usize) -> usize {
            *h
        }
        fn apply(h: &mut usize, _step: &&'static str) -> Result<&'static str, Inconclusive> {
            *h = 0;
            Ok("loop")
        }
        fn enabled(
            &self,
            _prefix: &[&'static str],
            _key: &usize,
        ) -> Result<Vec<&'static str>, Inconclusive> {
            Ok(vec!["tick"])
        }
        fn edge_kind(_step: &&'static str) -> EdgeKind {
            EdgeKind::SystemTimer
        }
    }

    fn assert_value_traits<T: Clone + Debug + PartialEq + Eq>() {}
    fn assert_error_traits<T: Clone + Debug + Display + Error + PartialEq + Eq>() {}

    assert_value_traits::<Transition<PlainWorld>>();
    assert_value_traits::<Exploration<PlainWorld>>();
    assert_error_traits::<ExploreError<PlainWorld>>();
    assert_error_traits::<EqualFuturesError<PlainWorld>>();

    let _exp = explore_trace(&PlainWorld).unwrap();
    let _report = check_equal_futures(&PlainWorld, EqualFuturesConfig::new(3, 10)).unwrap();
    let _err = check_equal_futures(&PlainWorld, EqualFuturesConfig::new(0, 10)).unwrap_err();
}

#[test]
fn check_equal_futures_min_revisits_and_exact_transition_boundary() {
    // Root 0 has two steps ("a", "b") that both lead to key 1.
    // Key 1 has one step ("tick") looping back to key 1.
    // At max_depth = 1:
    // - prefix [] (key 0): 2 transitions ("a", "b") -> enqueues ["a"]->1, ["b"]->1.
    // - prefix ["a"] (key 1): 1 transition ("tick") -> records key 1.
    // - prefix ["b"] (key 1): 1 transition ("tick") -> revisit #1 of key 1.
    // Total transitions = 4, total revisits = 1.
    struct RevisitWorld;
    impl TraceWorld for RevisitWorld {
        type Harness = u8;
        type Key = u8;
        type Step = &'static str;
        type Effect = u8;

        fn name(&self) -> &'static str {
            "revisit-boundary"
        }
        fn max_states(&self) -> usize {
            8
        }
        fn start(&self) -> Result<u8, Inconclusive> {
            Ok(0)
        }
        fn key(h: &u8) -> u8 {
            *h
        }
        fn apply(h: &mut u8, _step: &&'static str) -> Result<u8, Inconclusive> {
            *h = 1;
            Ok(1)
        }
        fn enabled(
            &self,
            _prefix: &[&'static str],
            key: &u8,
        ) -> Result<Vec<&'static str>, Inconclusive> {
            Ok(if *key == 0 {
                vec!["a", "b"]
            } else {
                vec!["tick"]
            })
        }
        fn edge_kind(_step: &&'static str) -> EdgeKind {
            EdgeKind::SystemTimer
        }
    }

    // min_revisits > 1 fails when only 1 revisit occurs at depth 1.
    let mut cfg_high = EqualFuturesConfig::new(1, 10);
    cfg_high.min_revisits = 2;
    assert_eq!(
        check_equal_futures(&RevisitWorld, cfg_high).unwrap_err(),
        EqualFuturesError::InsufficientRevisits {
            revisits: 1,
            min_revisits: 2,
        }
    );

    // At depth 2, prefixes ["a","tick"] and ["b","tick"] also revisit key 1 (3 revisits total).
    let mut cfg_exact_revisits = EqualFuturesConfig::new(2, 10);
    cfg_exact_revisits.min_revisits = 3;
    let rep = check_equal_futures(&RevisitWorld, cfg_exact_revisits).expect("exact min_revisits");
    assert_eq!(rep.revisits, 3);
    assert_eq!(rep.transitions_checked, 6);

    // Exact max_transitions boundary: 4 succeeds, 3 fails.
    let exact_ok =
        check_equal_futures(&RevisitWorld, EqualFuturesConfig::new(1, 4)).expect("exact limit");
    assert_eq!(exact_ok.transitions_checked, 4);
    assert_eq!(
        check_equal_futures(&RevisitWorld, EqualFuturesConfig::new(1, 3)).unwrap_err(),
        EqualFuturesError::TransitionLimitExceeded { max_transitions: 3 }
    );
}

#[test]
fn check_equal_futures_invokes_worker_init() {
    thread_local! {
        static EQ_FLAG: Cell<bool> = const { Cell::new(false) };
    }

    struct InitCheckedWorld;
    impl TraceWorld for InitCheckedWorld {
        type Harness = bool;
        type Key = bool;
        type Step = &'static str;
        type Effect = bool;

        fn name(&self) -> &'static str {
            "eq-worker-init"
        }
        fn max_states(&self) -> usize {
            8
        }
        fn start(&self) -> Result<bool, Inconclusive> {
            Ok(EQ_FLAG.get())
        }
        fn key(h: &bool) -> bool {
            *h
        }
        fn apply(h: &mut bool, _step: &&'static str) -> Result<bool, Inconclusive> {
            assert!(EQ_FLAG.get(), "worker_init must run before apply");
            *h = true;
            Ok(EQ_FLAG.get())
        }
        fn enabled(
            &self,
            _prefix: &[&'static str],
            key: &bool,
        ) -> Result<Vec<&'static str>, Inconclusive> {
            assert!(*key, "worker_init must run before start()");
            Ok(vec!["tick"])
        }
        fn edge_kind(_step: &&'static str) -> EdgeKind {
            EdgeKind::SystemTimer
        }
        fn worker_init(&self) -> Box<dyn Fn() + Send + Sync + 'static> {
            Box::new(|| EQ_FLAG.set(true))
        }
    }

    EQ_FLAG.set(false);
    let report =
        check_equal_futures(&InitCheckedWorld, EqualFuturesConfig::new(1, 10)).expect("pass");
    assert_eq!(report.revisits, 1);
    assert!(EQ_FLAG.get());
}

#[test]
fn first_unsafe_step_picks_closest_in_graph_edge() {
    struct TwoUnsafeWorld;
    impl TraceWorld for TwoUnsafeWorld {
        type Harness = usize;
        type Key = usize;
        type Step = &'static str;
        type Effect = &'static str;

        fn name(&self) -> &'static str {
            "two-unsafe"
        }
        fn max_states(&self) -> usize {
            4
        }
        fn start(&self) -> Result<usize, Inconclusive> {
            Ok(0)
        }
        fn key(h: &usize) -> usize {
            *h
        }
        fn apply(h: &mut usize, step: &&'static str) -> Result<&'static str, Inconclusive> {
            match *step {
                "a" => {
                    *h = 1;
                    Ok("ok")
                }
                "b" => {
                    *h = 2;
                    Ok("bad-near-b")
                }
                "a1" => {
                    *h = 3;
                    Ok("bad-far-a1")
                }
                _ => {
                    *h = 4;
                    Ok("ok-overflow")
                }
            }
        }
        fn enabled(
            &self,
            _prefix: &[&'static str],
            key: &usize,
        ) -> Result<Vec<&'static str>, Inconclusive> {
            Ok(match *key {
                0 => vec!["a", "b"],
                1 => vec!["a1", "a2"],
                _ => vec![],
            })
        }
        fn edge_kind(_step: &&'static str) -> EdgeKind {
            EdgeKind::System
        }
    }

    // Graph has bad-near-b at (distance=1, from=0, idx=1) and bad-far-a1 at
    // (distance=2, from=1, idx=0). Closest edge must win.
    let err = explore_trace_with_threads(&TwoUnsafeWorld, 1).unwrap_err();
    assert!(err.overflow_step.is_some());
    assert_eq!(
        err.first_unsafe_step(|&e| e.starts_with("bad-").then(|| e.to_owned())),
        Some((vec!["b"], "bad-near-b".to_owned()))
    );
}

#[test]
fn task_zero_panic_stops_other_workers_from_claiming_slow_tasks() {
    const TOTAL: usize = 1_000;
    static CALLS: AtomicUsize = AtomicUsize::new(0);

    struct OnlyTaskZeroPanics;
    impl TraceWorld for OnlyTaskZeroPanics {
        type Harness = usize;
        type Key = usize;
        type Step = usize;
        type Effect = ();

        fn name(&self) -> &'static str {
            "only-task-0-panics"
        }
        fn max_states(&self) -> usize {
            2_000
        }
        fn start(&self) -> Result<usize, Inconclusive> {
            Ok(0)
        }
        fn key(h: &usize) -> usize {
            *h
        }
        fn apply(h: &mut usize, step: &usize) -> Result<(), Inconclusive> {
            CALLS.fetch_add(1, Ordering::SeqCst);
            if *step == 0 {
                panic!("task-0-boom");
            }
            std::thread::sleep(Duration::from_millis(10));
            *h = *step + 1;
            Ok(())
        }
        fn enabled(&self, _prefix: &[usize], key: &usize) -> Result<Vec<usize>, Inconclusive> {
            Ok(if *key == 0 {
                (0..TOTAL).collect()
            } else {
                vec![]
            })
        }
        fn edge_kind(_step: &usize) -> EdgeKind {
            EdgeKind::User
        }
    }

    let res = catch_unwind(AssertUnwindSafe(|| {
        let _ = explore_trace_with_threads(&OnlyTaskZeroPanics, 4);
    }));
    assert_eq!(panic_message(res.unwrap_err()), "task-0-boom");
    let calls = CALLS.load(Ordering::SeqCst);
    assert!(
        (1..TOTAL).contains(&calls),
        "expected workers to stop claiming before all {TOTAL} tasks after task 0 panicked, got {calls} calls"
    );
}

#[test]
fn check_equal_futures_rejects_wide_node_before_any_apply() {
    static APPLY_CALLS: AtomicUsize = AtomicUsize::new(0);

    struct WideWorld;
    impl TraceWorld for WideWorld {
        type Harness = usize;
        type Key = usize;
        type Step = usize;
        type Effect = ();

        fn name(&self) -> &'static str {
            "wide-world"
        }
        fn max_states(&self) -> usize {
            2000
        }
        fn start(&self) -> Result<usize, Inconclusive> {
            Ok(0)
        }
        fn key(h: &usize) -> usize {
            *h
        }
        fn apply(_h: &mut usize, _step: &usize) -> Result<(), Inconclusive> {
            APPLY_CALLS.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn enabled(&self, _prefix: &[usize], key: &usize) -> Result<Vec<usize>, Inconclusive> {
            Ok(if *key == 0 {
                (0..1000).collect()
            } else {
                vec![]
            })
        }
        fn edge_kind(_step: &usize) -> EdgeKind {
            EdgeKind::User
        }
    }

    let err = check_equal_futures(&WideWorld, EqualFuturesConfig::new(2, 10)).unwrap_err();
    assert_eq!(
        err,
        EqualFuturesError::TransitionLimitExceeded {
            max_transitions: 10
        }
    );
    assert_eq!(
        APPLY_CALLS.load(Ordering::SeqCst),
        0,
        "wide node exceeding max_transitions must perform zero apply calls"
    );
}
