//! Deterministic OS-thread interleaving at named checkpoints.
//!
//! Unlike `loom` or `shuttle`, `cupeler::race` drives unmodified production
//! code built on real `std::sync` primitives by pausing participating threads
//! at explicit [`checkpoint`] calls.
//!
//! This module uses only `std`, inherits `#![forbid(unsafe_code)]`, and avoids
//! 64-bit atomics by keying thread-local [`Gate`] registrations with an
//! `Rc<()>` token (which also makes [`GateGuard`] `!Send + !Sync`).
//!
//! Downstream consumers typically keep `cupeler` in `[dev-dependencies]` and
//! guard production checkpoint calls with `#[cfg(all(test, not(coverage)))]`.

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::rc::Rc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, SyncSender, channel, sync_channel};
use std::time::Duration;

/// Default timeout waiting for a thread to reach or leave a checkpoint.
pub const DEFAULT_PATIENCE: Duration = Duration::from_secs(10);

struct RegisteredGate {
    token: Rc<()>,
    hit: Rc<Cell<bool>>,
    gate: Gate,
}

struct Stops {
    left: Vec<&'static str>,
    reached: Sender<&'static str>,
    released: Receiver<()>,
}

thread_local! {
    static GATES: RefCell<Vec<RegisteredGate>> = const { RefCell::new(Vec::new()) };
    static STOPS: RefCell<Option<Stops>> = const { RefCell::new(None) };
}

/// The worker's side of a one-shot checkpoint gate.
///
/// `Gate` is `Send` so it can be moved into a worker thread (or held across an
/// `.await` point in a `Send` future) before calling [`Gate::install`].
///
/// ```
/// use std::future::Future;
/// use cupeler::race::{Gate, gate};
///
/// fn assert_send<F: Future + Send>(_: F) {}
///
/// let (g, _held) = gate("tick");
/// assert_send(async move {
///     let held_gate: Gate = g;
///     std::future::ready(()).await;
///     drop(held_gate);
/// });
/// ```
pub struct Gate {
    at: &'static str,
    reached: Sender<()>,
    released: Receiver<()>,
}

/// Thread-bound (`!Send + !Sync`) RAII guard returned by [`Gate::install`].
///
/// Dropping an unhit `GateGuard` removes only that exact registration from the
/// calling thread's gate list (matched via `Rc::ptr_eq`), preventing leaked
/// gates on reused worker threads. Because it holds an `Rc` token, holding a
/// `GateGuard` across `.await` in a `Send` future fails to compile:
///
/// ```compile_fail,E0277
/// use std::future::Future;
/// use cupeler::race::{GateGuard, gate};
///
/// fn assert_send<F: Future + Send>(_: F) {}
///
/// let (g, _held) = gate("tick");
/// assert_send(async move {
///     let guard: GateGuard = g.install();
///     std::future::ready(()).await;
///     drop(guard);
/// });
/// ```
pub struct GateGuard {
    at: &'static str,
    token: Rc<()>,
    hit: Rc<Cell<bool>>,
}

/// The test controller's side of a one-shot checkpoint gate.
///
/// Dropping an unreleased `Held` immediately unblocks the paused worker,
/// including while unwinding after an assertion failure.
pub struct Held {
    at: &'static str,
    reached: Receiver<()>,
    _release: Sender<()>,
}

/// Creates a one-shot gate at `at` and the controlling [`Held`] handle.
///
/// [`Gate`] is `Send` so it can be moved into a worker thread before
/// installation.
#[must_use]
pub fn gate(at: &'static str) -> (Gate, Held) {
    let (reached_tx, reached_rx) = channel();
    let (release_tx, release_rx) = channel();
    (
        Gate {
            at,
            reached: reached_tx,
            released: release_rx,
        },
        Held {
            at,
            reached: reached_rx,
            _release: release_tx,
        },
    )
}

impl Gate {
    /// Installs this gate on the current thread and returns a thread-bound
    /// (`!Send + !Sync`) RAII guard that removes the registration on drop if it
    /// was never hit.
    ///
    /// Installing multiple gates with the same checkpoint name pauses on
    /// successive passes in FIFO order.
    ///
    /// # Pitfall: do not discard the returned guard
    ///
    /// Avoid `let _ = gate.install();` or `.for_each(|gate| { gate.install(); })` —
    /// both immediately drop the returned [`GateGuard`] and deregister the gate
    /// before any [`checkpoint`] can hit it. Bind the guard for the full scope
    /// instead (`let _guard = gate.install();`), or collect multiple guards
    /// (`let _guards: Vec<_> = gates.into_iter().map(Gate::install).collect();`).
    #[must_use]
    pub fn install(self) -> GateGuard {
        let at = self.at;
        let token = Rc::new(());
        let hit = Rc::new(Cell::new(false));
        let reg = RegisteredGate {
            token: Rc::clone(&token),
            hit: Rc::clone(&hit),
            gate: self,
        };
        GATES.with_borrow_mut(|gates| gates.push(reg));
        GateGuard { at, token, hit }
    }
}

impl GateGuard {
    /// Returns `true` if [`checkpoint`] consumed this gate on the current
    /// thread.
    #[must_use]
    pub fn was_hit(&self) -> bool {
        self.hit.get()
    }

    /// Panics if this gate was dropped without ever being hit.
    pub fn assert_hit(self) {
        assert!(
            self.was_hit(),
            "gate at checkpoint '{}' was dropped without ever being hit",
            self.at
        );
    }
}

impl Drop for GateGuard {
    fn drop(&mut self) {
        if !self.hit.get() {
            // Treat TLS destruction (AccessError) as nothing installed so
            // dropping a TLS-held GateGuard never aborts on thread exit.
            let _ = GATES.try_with(|gates| {
                gates
                    .borrow_mut()
                    .retain(|reg| !Rc::ptr_eq(&reg.token, &self.token));
            });
        }
    }
}

impl Held {
    /// Waits up to [`DEFAULT_PATIENCE`] for the worker to pause at this gate.
    ///
    /// # Panics
    ///
    /// Panics if the worker drops the gate without hitting it or does not
    /// reach the checkpoint before [`DEFAULT_PATIENCE`] elapses.
    pub fn wait(&self) {
        self.wait_timeout(DEFAULT_PATIENCE);
    }

    /// Waits up to `timeout` for the worker to pause at this gate.
    ///
    /// # Panics
    ///
    /// Panics if the worker drops the gate without hitting it or does not
    /// reach the checkpoint before `timeout` elapses.
    pub fn wait_timeout(&self, timeout: Duration) {
        if let Err(err) = self.reached.recv_timeout(timeout) {
            panic!(
                "no worker stopped at checkpoint '{}' within {timeout:?}: {err}",
                self.at
            );
        }
    }

    /// Releases the paused worker. Dropping an unreleased [`Held`] also
    /// releases the worker immediately, including during unwinding.
    pub fn release(self) {}
}

/// Where a single [`Stepped::step`] call ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress<T> {
    /// The worker paused at the named checkpoint.
    At(&'static str),
    /// The worker finished and returned `T`.
    Done(T),
}

type PanicPayload = Box<dyn Any + Send>;

enum ReaperCmd<T> {
    Return(SyncSender<std::thread::Result<T>>),
    Discard {
        suppress_panic: bool,
        done: SyncSender<Option<PanicPayload>>,
    },
}

#[cfg(test)]
type HookFn = Box<dyn FnOnce() + Send>;

#[cfg(test)]
struct ReaperSendHooks {
    before_reply_send: Option<HookFn>,
    after_reply_send: Option<HookFn>,
}

#[cfg(test)]
impl ReaperSendHooks {
    const fn none() -> Self {
        Self {
            before_reply_send: None,
            after_reply_send: None,
        }
    }

    fn on_before_reply_send(&mut self) {
        if let Some(f) = self.before_reply_send.take() {
            f();
        }
    }

    fn on_after_reply_send(&mut self) {
        if let Some(f) = self.after_reply_send.take() {
            f();
        }
    }
}

#[cfg(not(test))]
struct ReaperSendHooks;

#[cfg(not(test))]
impl ReaperSendHooks {
    #[inline]
    const fn none() -> Self {
        Self
    }

    #[inline]
    fn on_before_reply_send(&mut self) {}

    #[inline]
    fn on_after_reply_send(&mut self) {}
}

#[cfg(test)]
struct CtrlTimeoutHook {
    after_recv_timeout: Option<HookFn>,
}

#[cfg(test)]
impl CtrlTimeoutHook {
    const fn none() -> Self {
        Self {
            after_recv_timeout: None,
        }
    }

    fn on_after_recv_timeout(&mut self) {
        if let Some(f) = self.after_recv_timeout.take() {
            f();
        }
    }
}

#[cfg(not(test))]
struct CtrlTimeoutHook;

#[cfg(not(test))]
impl CtrlTimeoutHook {
    #[inline]
    const fn none() -> Self {
        Self
    }

    #[inline]
    fn on_after_recv_timeout(&mut self) {}
}

/// A worker thread driven deterministically from one checkpoint to the next.
///
/// A dedicated reaper thread owns the worker's `JoinHandle` and waits for true
/// OS-thread termination (including thread-local destructors). Neither
/// [`Stepped::step`] nor `Drop` ever calls `JoinHandle::join` directly, and
/// both reply paths use zero-capacity rendezvous channels (`sync_channel(0)`)
/// so no return value `T` or panic payload can buffer between `recv_timeout`
/// returning `Timeout` and dropping the receiver. `Drop` instructs the reaper
/// to dispose of any unclaimed return value `T` off-thread before sending a
/// completion/panic outcome so a blocking or panicking `T::drop` cannot bypass
/// `patience` or `std::thread::panicking()` suppression.
///
/// Dropping a `Stepped` worker releases it and waits up to its configured
/// `patience` on the reaper's disposal channel. If a previous [`Stepped::step`]
/// already timed out, `Drop` releases the worker (if still paused) and returns
/// immediately without waiting again. Otherwise, if the worker and `T::drop`
/// finish in time, any panic payload is forwarded via
/// [`std::panic::resume_unwind`] when `!std::thread::panicking()`; if it times
/// out, the receiver is dropped before detaching the reaper so any in-flight
/// panic payload is disposed of off-thread, and `Drop` panics only when
/// `!std::thread::panicking()`.
pub struct Stepped<T> {
    remaining: Vec<&'static str>,
    patience: Duration,
    reached: Receiver<&'static str>,
    release: Option<Sender<()>>,
    reaper: Option<Sender<ReaperCmd<T>>>,
    step_timed_out: bool,
    ctrl_hooks: CtrlTimeoutHook,
}

impl<T: Send + 'static> Stepped<T> {
    /// Spawns a worker using [`DEFAULT_PATIENCE`]. Each entry of `stops`
    /// pauses the worker once at the matching checkpoint.
    pub fn new(stops: Vec<&'static str>, work: impl FnOnce() -> T + Send + 'static) -> Self {
        Self::new_with_patience(stops, DEFAULT_PATIENCE, work)
    }

    /// Spawns a worker with an explicit `patience` timeout for checkpoint
    /// waits and bounded termination/drop waiting.
    pub fn new_with_patience(
        stops: Vec<&'static str>,
        patience: Duration,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Self {
        Self::spawn_with_hooks(
            stops,
            patience,
            work,
            ReaperSendHooks::none(),
            CtrlTimeoutHook::none(),
        )
    }

    #[cfg(test)]
    fn new_with_patience_and_hooks(
        stops: Vec<&'static str>,
        patience: Duration,
        work: impl FnOnce() -> T + Send + 'static,
        reaper_hooks: ReaperSendHooks,
        ctrl_hooks: CtrlTimeoutHook,
    ) -> Self {
        Self::spawn_with_hooks(stops, patience, work, reaper_hooks, ctrl_hooks)
    }

    fn spawn_with_hooks(
        stops: Vec<&'static str>,
        patience: Duration,
        work: impl FnOnce() -> T + Send + 'static,
        mut reaper_hooks: ReaperSendHooks,
        ctrl_hooks: CtrlTimeoutHook,
    ) -> Self {
        let (reached_tx, reached_rx) = channel();
        let (release_tx, release_rx) = channel::<()>();
        let (cmd_tx, cmd_rx) = channel::<ReaperCmd<T>>();
        let worker_stops = stops.clone();
        let worker = std::thread::spawn(move || {
            struct ClearStops;
            impl Drop for ClearStops {
                fn drop(&mut self) {
                    STOPS.with_borrow_mut(|slot| *slot = None);
                }
            }

            let _clear_stops = ClearStops;
            // Wait for the first step() before installing stops. If dropped
            // before step(), release_rx disconnects and work() runs unimpeded.
            if release_rx.recv().is_ok() {
                STOPS.with_borrow_mut(|slot| {
                    *slot = Some(Stops {
                        left: worker_stops,
                        reached: reached_tx,
                        released: release_rx,
                    });
                });
            }
            work()
        });
        // Wait for true OS-thread termination (including TLS destructors) and
        // dispose of unclaimed return values and panic payloads off-thread so
        // the controller never blocks in JoinHandle::join or runs an arbitrary
        // destructor in Drop or on timeout.
        std::thread::spawn(move || {
            let outcome = worker.join();
            match cmd_rx.recv() {
                Ok(ReaperCmd::Return(result_tx)) => {
                    reaper_hooks.on_before_reply_send();
                    if let Err(err) = result_tx.send(outcome) {
                        let _ = catch_unwind(AssertUnwindSafe(|| drop(err.0)));
                    }
                    reaper_hooks.on_after_reply_send();
                }
                Ok(ReaperCmd::Discard {
                    suppress_panic,
                    done,
                }) => {
                    let err_payload = match outcome {
                        Ok(val) => catch_unwind(AssertUnwindSafe(|| drop(val))).err(),
                        Err(payload) => Some(payload),
                    };
                    if suppress_panic {
                        let _ = catch_unwind(AssertUnwindSafe(|| drop(err_payload)));
                        reaper_hooks.on_before_reply_send();
                        let _ = done.send(None);
                        reaper_hooks.on_after_reply_send();
                    } else {
                        reaper_hooks.on_before_reply_send();
                        if let Err(err) = done.send(err_payload) {
                            let _ = catch_unwind(AssertUnwindSafe(|| drop(err.0)));
                        }
                        reaper_hooks.on_after_reply_send();
                    }
                }
                Err(_) => {
                    let _ = catch_unwind(AssertUnwindSafe(|| drop(outcome)));
                }
            }
        });
        Self {
            remaining: stops,
            patience,
            reached: reached_rx,
            release: Some(release_tx),
            reaper: Some(cmd_tx),
            step_timed_out: false,
            ctrl_hooks,
        }
    }

    /// Advances the worker to its next checkpoint or completion.
    ///
    /// # Panics
    ///
    /// Panics with an explicit message if called after [`Progress::Done`], if
    /// called after a previous `step()` timed out, if the worker blocks past
    /// `patience` (including during OS-thread/TLS teardown), or forwards the
    /// worker's panic payload.
    pub fn step(&mut self) -> Progress<T> {
        if self.step_timed_out {
            panic!(
                "Stepped::step called after a previous step timed out \
                 (remaining stops: {:?})",
                self.remaining
            );
        }
        let Some(release) = self.release.as_ref() else {
            panic!("Stepped::step called after Progress::Done");
        };
        // A worker that has panicked is reported via ReaperCmd::Return on Disconnected.
        let _ = release.send(());
        match self.reached.recv_timeout(self.patience) {
            Ok(name) => {
                if let Some(pos) = self.remaining.iter().position(|&stop| stop == name) {
                    self.remaining.remove(pos);
                }
                Progress::At(name)
            }
            Err(RecvTimeoutError::Timeout) => {
                self.step_timed_out = true;
                panic!(
                    "Stepped worker blocked between checkpoints for more than {:?} \
                     (remaining stops: {:?})",
                    self.patience, self.remaining
                );
            }
            Err(RecvTimeoutError::Disconnected) => {
                self.release = None;
                let reaper = self.reaper.take().expect("Stepped worker reaped once");
                let (result_tx, result_rx) = sync_channel(0);
                let _ = reaper.send(ReaperCmd::Return(result_tx));
                match result_rx.recv_timeout(self.patience) {
                    Ok(Ok(val)) => Progress::Done(val),
                    Ok(Err(payload)) => resume_unwind(payload),
                    Err(RecvTimeoutError::Timeout) => {
                        self.step_timed_out = true;
                        self.ctrl_hooks.on_after_recv_timeout();
                        // Zero-capacity `sync_channel(0)` guarantees no value can buffer in
                        // `result_rx` between `Timeout` and drop: dropping `result_rx` before
                        // panicking disconnects the rendezvous so any in-flight or later
                        // `result_tx.send(outcome)` fails with `SendError` and disposes of `T`
                        // (or panic payload) on the reaper thread.
                        drop(result_rx);
                        drop(reaper);
                        panic!(
                            "Stepped worker did not finish exiting within {:?} \
                             (remaining stops: {:?}); detaching thread",
                            self.patience, self.remaining
                        );
                    }
                    Err(RecvTimeoutError::Disconnected) => {
                        panic!(
                            "Stepped reaper exited before reporting worker outcome \
                             (remaining stops: {:?})",
                            self.remaining
                        );
                    }
                }
            }
        }
    }

    /// Stop names that have not yet been reached (detects misspelled,
    /// compiled-out, or wrong-thread checkpoints).
    #[must_use]
    pub fn remaining_stops(&self) -> &[&'static str] {
        &self.remaining
    }

    /// Panics if any declared stop name remains unhit.
    pub fn assert_all_stops(&self) {
        assert!(
            self.remaining.is_empty(),
            "Stepped worker did not reach declared stop(s): {:?}",
            self.remaining
        );
    }
}

impl<T> Drop for Stepped<T> {
    fn drop(&mut self) {
        // Drop the release sender so any paused worker unblocks immediately.
        self.release = None;
        let Some(reaper) = self.reaper.take() else {
            return;
        };
        if self.step_timed_out {
            return;
        }
        let suppress_panic = std::thread::panicking();
        let (done_tx, done_rx) = sync_channel(0);
        let _ = reaper.send(ReaperCmd::Discard {
            suppress_panic,
            done: done_tx,
        });
        match done_rx.recv_timeout(self.patience) {
            Ok(None) => {}
            Ok(Some(payload)) => {
                if !suppress_panic {
                    resume_unwind(payload);
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                self.ctrl_hooks.on_after_recv_timeout();
                // Zero-capacity `sync_channel(0)` ensures no panic payload can buffer
                // in `done_rx` between `Timeout` and drop: dropping `done_rx` forces
                // any in-flight or later `done.send(...)` to fail with `SendError` so
                // the reaper disposes of any `PanicPayload` off-thread.
                drop(done_rx);
                drop(reaper);
                if !suppress_panic {
                    panic!(
                        "Stepped worker did not finish within {:?} on drop \
                         (remaining stops: {:?}); detaching thread",
                        self.patience, self.remaining
                    );
                }
            }
            Err(RecvTimeoutError::Disconnected) => {
                if !suppress_panic {
                    panic!(
                        "Stepped reaper exited before reporting worker outcome on drop \
                         (remaining stops: {:?})",
                        self.remaining
                    );
                }
            }
        }
    }
}

/// Stops the calling thread if a [`Gate`] or [`Stepped`] stop list installed on
/// **this thread** names `name`.
///
/// Explores interleavings at **named checkpoint granularity only** — it does
/// not model arbitrary schedules between checkpoints or weak-memory
/// reorderings. Calling `checkpoint` inspects only the calling thread's
/// thread-local registrations and never intercepts checkpoints on child threads
/// spawned by the code under test.
///
/// Calling `checkpoint` during thread-local destruction is a safe no-op.
///
/// # Precondition
///
/// Callers must not hold any lock that another participating thread needs while
/// paused at this checkpoint.
pub fn checkpoint(name: &str) {
    // Treat TLS destruction (AccessError) as nothing installed so checkpoint
    // calls from TLS destructors never abort during thread teardown.
    let _ = STOPS.try_with(|slot| {
        let mut slot = slot.borrow_mut();
        let Some(stops) = slot.as_mut() else { return };
        if let Some(pos) = stops.left.iter().position(|stop| *stop == name) {
            let stop = stops.left.remove(pos);
            let _ = stops.reached.send(stop);
            let _ = stops.released.recv();
        }
    });
    let reg = GATES
        .try_with(|gates| {
            let mut gates = gates.borrow_mut();
            let pos = gates.iter().position(|reg| reg.gate.at == name)?;
            Some(gates.remove(pos))
        })
        .ok()
        .flatten();
    if let Some(reg) = reg {
        reg.hit.set(true);
        // Either channel closes only when the controller releases or unwinds.
        let _ = reg.gate.reached.send(());
        let _ = reg.gate.released.recv();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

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
    fn gate_blocks_once_and_releases_cleanly() {
        let steps = AtomicUsize::new(0);
        let work = || {
            for name in ["other", "read", "read"] {
                checkpoint(name);
                steps.fetch_add(1, Ordering::SeqCst);
            }
        };
        let (g, held) = gate("read");
        std::thread::scope(|s| {
            let worker = s.spawn(|| {
                let guard = g.install();
                assert!(!guard.was_hit());
                work();
                assert!(guard.was_hit());
                guard.assert_hit();
            });
            held.wait();
            assert_eq!(steps.load(Ordering::SeqCst), 1, "stopped before update");
            // A thread without a gate passes the same checkpoint immediately.
            work();
            assert_eq!(steps.load(Ordering::SeqCst), 4);
            held.release();
            worker.join().unwrap();
        });
        assert_eq!(steps.load(Ordering::SeqCst), 6);
    }

    #[test]
    fn dropping_second_of_two_same_name_gates_preserves_first() {
        let (g1, h1) = gate("dup");
        let (g2, h2) = gate("dup");

        let guard1 = g1.install();
        let guard2 = g2.install();
        drop(guard2);

        let hit = std::thread::spawn(move || {
            h1.wait_timeout(Duration::from_secs(2));
            h1.release();
        });

        checkpoint("dup");
        hit.join().unwrap();
        assert!(guard1.was_hit());
        guard1.assert_hit();

        // g2 was removed when guard2 dropped, so h2 sees Disconnected immediately.
        let err = catch_unwind(AssertUnwindSafe(|| {
            h2.wait_timeout(Duration::from_millis(50));
        }));
        assert!(panic_message(err.unwrap_err()).contains("no worker stopped at checkpoint 'dup'"));
    }

    #[test]
    fn dropping_hit_first_gate_preserves_second_same_name_gate() {
        let (g1, h1) = gate("dup-hit");
        let (g2, h2) = gate("dup-hit");

        let guard1 = g1.install();
        let guard2 = g2.install();

        let controller = std::thread::spawn(move || {
            h1.wait_timeout(Duration::from_secs(2));
            h1.release();
            h2.wait_timeout(Duration::from_secs(2));
            h2.release();
        });

        checkpoint("dup-hit");
        assert!(guard1.was_hit());
        drop(guard1);

        assert!(!guard2.was_hit());
        checkpoint("dup-hit");
        assert!(guard2.was_hit());
        guard2.assert_hit();

        controller.join().unwrap();
    }

    #[test]
    fn gate_guard_assert_hit_panics_when_unhit_and_cleans_up_tls() {
        let (g, _h) = gate("never");
        let guard = g.install();
        assert!(!guard.was_hit());
        let err = catch_unwind(AssertUnwindSafe(|| guard.assert_hit()));
        assert!(
            panic_message(err.unwrap_err())
                .contains("gate at checkpoint 'never' was dropped without ever being hit")
        );

        // TLS must be clean after assert_hit dropped the unhit registration.
        checkpoint("never");
    }

    #[test]
    fn dropping_unreleased_held_unblocks_worker_immediately() {
        let finished = Arc::new(AtomicBool::new(false));
        let finished_bg = Arc::clone(&finished);
        let (g, held) = gate("pause");
        let worker = std::thread::spawn(move || {
            let guard = g.install();
            checkpoint("pause");
            assert!(guard.was_hit());
            finished_bg.store(true, Ordering::SeqCst);
        });
        held.wait_timeout(Duration::from_secs(2));
        assert!(!finished.load(Ordering::SeqCst));
        drop(held);
        worker.join().unwrap();
        assert!(finished.load(Ordering::SeqCst));
    }

    #[test]
    fn held_wait_timeout_panics_on_missed_checkpoint() {
        let (g, held) = gate("missing");
        let worker = std::thread::spawn(move || {
            let _guard = g.install();
            checkpoint("other");
        });
        worker.join().unwrap();
        let err = catch_unwind(AssertUnwindSafe(|| {
            held.wait_timeout(Duration::from_millis(50));
        }));
        assert!(
            panic_message(err.unwrap_err()).contains("no worker stopped at checkpoint 'missing'")
        );
    }

    #[test]
    fn stepped_sequences_stops_and_tracks_remaining() {
        let passes = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&passes);
        let mut worker = Stepped::new(vec!["read", "retry", "read"], move || {
            for name in ["read", "other", "read", "read"] {
                checkpoint(name);
                passes.fetch_add(1, Ordering::SeqCst);
            }
            "done"
        });
        assert_eq!(seen.load(Ordering::SeqCst), 0, "waits for first step");
        assert_eq!(worker.remaining_stops(), &["read", "retry", "read"]);

        assert_eq!(worker.step(), Progress::At("read"));
        assert_eq!(seen.load(Ordering::SeqCst), 0);
        assert_eq!(worker.remaining_stops(), &["retry", "read"]);

        assert_eq!(worker.step(), Progress::At("read"));
        assert_eq!(seen.load(Ordering::SeqCst), 2);
        assert_eq!(worker.remaining_stops(), &["retry"]);

        assert_eq!(worker.step(), Progress::Done("done"));
        assert_eq!(seen.load(Ordering::SeqCst), 4);
        assert_eq!(worker.remaining_stops(), &["retry"]);

        let err = catch_unwind(AssertUnwindSafe(|| worker.assert_all_stops()));
        assert!(
            panic_message(err.unwrap_err()).contains("did not reach declared stop(s): [\"retry\"]")
        );
    }

    #[test]
    fn stepped_assert_all_stops_passes_and_step_after_done_panics() {
        let mut worker = Stepped::new(vec!["a", "b"], || {
            checkpoint("a");
            checkpoint("b");
            42
        });
        assert_eq!(worker.step(), Progress::At("a"));
        assert_eq!(worker.step(), Progress::At("b"));
        assert_eq!(worker.step(), Progress::Done(42));
        worker.assert_all_stops();

        let err = catch_unwind(AssertUnwindSafe(|| worker.step()));
        assert!(panic_message(err.unwrap_err()).contains("called after Progress::Done"));
    }

    #[test]
    fn stepped_drop_drains_healthy_worker_including_before_first_step() {
        let passes = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&passes);
        let mut worker = Stepped::new(vec!["read", "read"], move || {
            for _ in 0..2 {
                checkpoint("read");
                passes.fetch_add(1, Ordering::SeqCst);
            }
        });
        assert_eq!(worker.step(), Progress::At("read"));
        drop(worker);
        assert_eq!(seen.load(Ordering::SeqCst), 2);

        let ran = Arc::new(AtomicBool::new(false));
        let ran_bg = Arc::clone(&ran);
        let unstarted = Stepped::new(vec!["never"], move || {
            checkpoint("never");
            ran_bg.store(true, Ordering::SeqCst);
        });
        drop(unstarted);
        assert!(ran.load(Ordering::SeqCst));
    }

    #[test]
    fn stepped_forwards_worker_panic_through_step() {
        let err = catch_unwind(AssertUnwindSafe(|| {
            Stepped::new(Vec::new(), || panic!("the worker failed")).step()
        }));
        assert!(panic_message(err.unwrap_err()).contains("the worker failed"));
    }

    #[test]
    fn stepped_drop_forwards_draining_panic_and_suppresses_during_unwind() {
        let mut w1 = Stepped::new(vec!["p"], || {
            checkpoint("p");
            panic!("drain-boom");
        });
        assert_eq!(w1.step(), Progress::At("p"));
        let err = catch_unwind(AssertUnwindSafe(|| drop(w1)));
        assert!(panic_message(err.unwrap_err()).contains("drain-boom"));

        // When the caller is already unwinding, Drop must not double-panic.
        let unwind_err = catch_unwind(AssertUnwindSafe(|| {
            let mut w2 = Stepped::new(vec!["p"], || {
                checkpoint("p");
                panic!("suppressed-drain-boom");
            });
            assert_eq!(w2.step(), Progress::At("p"));
            panic!("caller-boom");
        }));
        assert!(panic_message(unwind_err.unwrap_err()).contains("caller-boom"));
    }

    #[test]
    fn stepped_step_times_out_when_worker_blocks() {
        let (release_tx, release_rx) = channel::<()>();
        let err = catch_unwind(AssertUnwindSafe(|| {
            let mut worker =
                Stepped::new_with_patience(vec!["after"], Duration::from_millis(50), move || {
                    let _ = release_rx.recv();
                    checkpoint("after");
                });
            let _ = worker.step();
        }));
        drop(release_tx);
        assert!(panic_message(err.unwrap_err()).contains("blocked between checkpoints"));
    }

    #[test]
    fn stepped_drop_times_out_with_lock_coupled_workers() {
        let l1 = Arc::new(Mutex::new(()));
        let l2 = Arc::new(Mutex::new(()));

        let l1_a = Arc::clone(&l1);
        let l2_a = Arc::clone(&l2);
        let mut worker_a =
            Stepped::new_with_patience(vec!["after_l1"], Duration::from_millis(60), move || {
                let _g1 = l1_a.lock().unwrap();
                checkpoint("after_l1");
                let _g2 = l2_a.lock().unwrap();
            });

        let l1_b = Arc::clone(&l1);
        let l2_b = Arc::clone(&l2);
        let mut worker_b =
            Stepped::new_with_patience(vec!["after_l2"], Duration::from_millis(60), move || {
                let _g2 = l2_b.lock().unwrap();
                checkpoint("after_l2");
                let _g1 = l1_b.lock().unwrap();
            });

        assert_eq!(worker_a.step(), Progress::At("after_l1"));
        assert_eq!(worker_b.step(), Progress::At("after_l2"));

        // Dropping worker_a unblocks it into l2 (held by worker_b), so its Drop
        // times out, detaches, and panics. During unwinding, worker_b's Drop
        // unblocks into l1 (held by worker_a), times out, detaches, and does
        // NOT double-panic abort.
        let err = catch_unwind(AssertUnwindSafe(move || {
            drop(worker_a);
            drop(worker_b);
        }));
        let msg = panic_message(err.unwrap_err());
        assert!(
            msg.contains("did not finish within") && msg.contains("detaching thread"),
            "unexpected panic message: {msg}"
        );
    }

    #[test]
    fn checkpoint_only_affects_calling_thread() {
        let child_done = Arc::new(AtomicBool::new(false));
        let child_done_bg = Arc::clone(&child_done);
        let (g, held) = gate("scoped");
        let guard = g.install();

        // A child thread spawned by code under test must not hit the parent's gate.
        std::thread::spawn(move || {
            checkpoint("scoped");
            child_done_bg.store(true, Ordering::SeqCst);
        })
        .join()
        .unwrap();

        assert!(child_done.load(Ordering::SeqCst));
        assert!(!guard.was_hit());
        drop(guard);
        drop(held);
    }

    #[test]
    fn stepped_drop_times_out_on_slow_tls_destructor() {
        struct SlowTls(Option<(Sender<()>, Receiver<()>)>);
        impl Drop for SlowTls {
            fn drop(&mut self) {
                if let Some((started_tx, release_rx)) = self.0.take() {
                    let _ = started_tx.send(());
                    let _ = release_rx.recv_timeout(Duration::from_secs(5));
                }
            }
        }
        thread_local! {
            static SLOW_TLS: RefCell<Option<SlowTls>> = const { RefCell::new(None) };
        }

        let (tls_started_tx, tls_started_rx) = channel();
        let (tls_release_tx, tls_release_rx) = channel();
        let (done_tx, done_rx) = channel();
        let mut worker =
            Stepped::new_with_patience(vec!["before_exit"], Duration::from_millis(50), move || {
                SLOW_TLS.with_borrow_mut(|slot| {
                    *slot = Some(SlowTls(Some((tls_started_tx, tls_release_rx))));
                });
                checkpoint("before_exit");
            });

        assert_eq!(worker.step(), Progress::At("before_exit"));
        std::thread::spawn(move || {
            let err = catch_unwind(AssertUnwindSafe(move || drop(worker)));
            let _ = done_tx.send(err);
        });

        // Guarantee the worker actually entered its TLS destructor before we
        // release it after Stepped::drop has timed out.
        tls_started_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("worker must enter TLS destructor");
        let err = done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("Stepped::drop must time out instead of waiting for TLS destructor");
        let msg = panic_message(err.unwrap_err());
        assert!(
            msg.contains("did not finish within") && msg.contains("detaching thread"),
            "unexpected panic message: {msg}"
        );
        drop(tls_release_tx);
    }

    #[test]
    fn stepped_step_times_out_on_slow_tls_destructor() {
        struct SlowTls(Option<(Sender<()>, Receiver<()>)>);
        impl Drop for SlowTls {
            fn drop(&mut self) {
                if let Some((started_tx, release_rx)) = self.0.take() {
                    let _ = started_tx.send(());
                    let _ = release_rx.recv_timeout(Duration::from_secs(5));
                }
            }
        }
        thread_local! {
            static SLOW_TLS_STEP: RefCell<Option<SlowTls>> = const { RefCell::new(None) };
        }

        let (tls_started_tx, tls_started_rx) = channel();
        let (tls_release_tx, tls_release_rx) = channel();
        let (done_tx, done_rx) = channel();
        let mut worker =
            Stepped::new_with_patience(vec!["before_exit"], Duration::from_millis(50), move || {
                SLOW_TLS_STEP.with_borrow_mut(|slot| {
                    *slot = Some(SlowTls(Some((tls_started_tx, tls_release_rx))));
                });
                checkpoint("before_exit");
            });

        assert_eq!(worker.step(), Progress::At("before_exit"));
        std::thread::spawn(move || {
            let err = catch_unwind(AssertUnwindSafe(move || {
                let _ = worker.step();
            }));
            let _ = done_tx.send(err);
        });

        tls_started_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("worker must enter TLS destructor");
        let err = done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("Stepped::step must time out instead of waiting for TLS destructor");
        let msg = panic_message(err.unwrap_err());
        assert!(
            msg.contains("did not finish exiting within") && msg.contains("detaching thread"),
            "unexpected panic message: {msg}"
        );
        drop(tls_release_tx);
    }

    #[test]
    fn stepped_drop_times_out_on_slow_return_value_destructor() {
        struct SlowDrop {
            started: Sender<()>,
            release: Receiver<()>,
        }
        impl Drop for SlowDrop {
            fn drop(&mut self) {
                let _ = self.started.send(());
                let _ = self.release.recv_timeout(Duration::from_secs(5));
            }
        }

        let (drop_started_tx, drop_started_rx) = channel();
        let (drop_release_tx, drop_release_rx) = channel();
        let (done_tx, done_rx) = channel();
        let mut worker =
            Stepped::new_with_patience(vec!["before_exit"], Duration::from_millis(50), move || {
                checkpoint("before_exit");
                SlowDrop {
                    started: drop_started_tx,
                    release: drop_release_rx,
                }
            });

        assert!(matches!(worker.step(), Progress::At("before_exit")));
        std::thread::spawn(move || {
            let err = catch_unwind(AssertUnwindSafe(move || drop(worker)));
            let _ = done_tx.send(err);
        });

        // Guarantee T::drop started on the reaper before checking Drop's timeout.
        drop_started_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("return value destructor must run on reaper");
        let err = done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("Stepped::drop must time out instead of waiting for T::drop");
        let msg = panic_message(err.unwrap_err());
        assert!(
            msg.contains("did not finish within") && msg.contains("detaching thread"),
            "unexpected panic message: {msg}"
        );
        drop(drop_release_tx);
    }

    #[test]
    fn stepped_drop_handles_panicking_return_value_destructor() {
        struct PanicOnDrop(&'static str);
        impl Drop for PanicOnDrop {
            fn drop(&mut self) {
                panic!("{}", self.0);
            }
        }

        let mut w1 = Stepped::new(vec!["p"], || {
            checkpoint("p");
            PanicOnDrop("return-drop-boom")
        });
        assert!(matches!(w1.step(), Progress::At("p")));
        let err = catch_unwind(AssertUnwindSafe(|| drop(w1)));
        assert!(panic_message(err.unwrap_err()).contains("return-drop-boom"));

        // When the caller is already unwinding, a panicking T::drop on the
        // reaper must not double-panic or overwrite the caller's panic.
        let unwind_err = catch_unwind(AssertUnwindSafe(|| {
            let mut w2 = Stepped::new(vec!["p"], || {
                checkpoint("p");
                PanicOnDrop("suppressed-return-drop-boom")
            });
            assert!(matches!(w2.step(), Progress::At("p")));
            panic!("caller-boom");
        }));
        assert!(panic_message(unwind_err.unwrap_err()).contains("caller-boom"));
    }

    #[test]
    fn checkpoint_during_tls_teardown_is_noop() {
        struct CallCheckpoint(&'static str);
        impl Drop for CallCheckpoint {
            fn drop(&mut self) {
                checkpoint(self.0);
            }
        }
        thread_local! {
            static ON_EXIT: RefCell<Option<CallCheckpoint>> = const { RefCell::new(None) };
        }

        let (done_tx, done_rx) = channel();
        std::thread::spawn(move || {
            // Register ON_EXIT before touching STOPS/GATES so LIFO TLS teardown
            // destroys STOPS and GATES before CallCheckpoint::drop runs.
            ON_EXIT.with_borrow_mut(|slot| {
                *slot = Some(CallCheckpoint("tls-teardown"));
            });
            checkpoint("init-tls");
            let _ = done_tx.send(());
        })
        .join()
        .expect("checkpoint during TLS teardown must not abort or panic");
        done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("worker ran to completion");
    }

    #[test]
    fn gate_guard_dropped_during_tls_teardown_does_not_abort() {
        thread_local! {
            static HELD_GUARD: RefCell<Option<GateGuard>> = const { RefCell::new(None) };
        }

        let (g, held) = gate("tls-guard-drop");
        std::thread::spawn(move || {
            // Register HELD_GUARD before GATES so LIFO TLS teardown destroys
            // GATES before GateGuard::drop runs.
            HELD_GUARD.with(|slot| assert!(slot.borrow().is_none()));
            let guard = g.install();
            HELD_GUARD.with_borrow_mut(|slot| *slot = Some(guard));
        })
        .join()
        .expect("dropping a TLS-held GateGuard during TLS teardown must not abort or panic");
        drop(held);
    }

    #[test]
    fn stepped_step_after_timeout_panics_and_drop_returns_immediately() {
        let (release_tx, release_rx) = channel::<()>();
        let mut worker =
            Stepped::new_with_patience(vec!["after"], Duration::from_millis(50), move || {
                let _ = release_rx.recv();
                checkpoint("after");
            });

        let first = catch_unwind(AssertUnwindSafe(|| {
            let _ = worker.step();
        }));
        assert!(panic_message(first.unwrap_err()).contains("blocked between checkpoints"));

        let second = catch_unwind(AssertUnwindSafe(|| {
            let _ = worker.step();
        }));
        assert!(
            panic_message(second.unwrap_err()).contains("after a previous step timed out"),
            "expected explicit post-timeout step panic"
        );

        // Worker is still blocked on release_rx; post-timeout Drop must return
        // immediately without waiting another patience window or panicking.
        drop(worker);
        drop(release_tx);
    }

    #[test]
    fn stepped_step_timeout_rendezvous_drops_return_value_on_reaper() {
        struct SlowTls(Option<Receiver<()>>);
        impl Drop for SlowTls {
            fn drop(&mut self) {
                if let Some(release_rx) = self.0.take() {
                    let _ = release_rx.recv_timeout(Duration::from_secs(5));
                }
            }
        }
        struct DropTracker(Sender<std::thread::ThreadId>);
        impl Drop for DropTracker {
            fn drop(&mut self) {
                let _ = self.0.send(std::thread::current().id());
            }
        }
        thread_local! {
            static SLOW_TLS_RENDEZVOUS: RefCell<Option<SlowTls>> = const { RefCell::new(None) };
        }

        let barrier = Arc::new(std::sync::Barrier::new(2));
        let barrier_reaper = Arc::clone(&barrier);
        let barrier_ctrl = Arc::clone(&barrier);
        let (tls_release_tx, tls_release_rx) = channel::<()>();
        let (reaper_id_tx, reaper_id_rx) = channel();
        let (send_returned_tx, send_returned_rx) = channel();
        let (send_after_tx, send_after_rx) = channel();
        let (drop_thread_tx, drop_thread_rx) = channel();

        let reaper_hooks = ReaperSendHooks {
            before_reply_send: Some(Box::new(move || {
                let _ = reaper_id_tx.send(std::thread::current().id());
                barrier_reaper.wait();
            })),
            after_reply_send: Some(Box::new(move || {
                let _ = send_returned_tx.send(());
                let _ = send_after_tx.send(());
            })),
        };
        let ctrl_hooks = CtrlTimeoutHook {
            after_recv_timeout: Some(Box::new(move || {
                drop(tls_release_tx);
                barrier_ctrl.wait();
                // Zero-capacity rendezvous must block instead of buffering into result_rx.
                assert!(matches!(
                    send_returned_rx.recv_timeout(Duration::from_millis(50)),
                    Err(RecvTimeoutError::Timeout)
                ));
            })),
        };

        let mut worker = Stepped::new_with_patience_and_hooks(
            vec!["before_exit"],
            Duration::from_millis(50),
            move || {
                SLOW_TLS_RENDEZVOUS.with_borrow_mut(|slot| {
                    *slot = Some(SlowTls(Some(tls_release_rx)));
                });
                checkpoint("before_exit");
                DropTracker(drop_thread_tx)
            },
            reaper_hooks,
            ctrl_hooks,
        );

        assert!(matches!(worker.step(), Progress::At("before_exit")));
        let ctrl_id = std::thread::current().id();
        let err = catch_unwind(AssertUnwindSafe(|| {
            let _ = worker.step();
        }));
        let msg = panic_message(err.unwrap_err());
        assert!(
            msg.contains("did not finish exiting within") && msg.contains("detaching thread"),
            "unexpected panic message: {msg}"
        );

        let second = catch_unwind(AssertUnwindSafe(|| {
            let _ = worker.step();
        }));
        assert!(
            panic_message(second.unwrap_err()).contains("after a previous step timed out"),
            "expected explicit post-timeout step panic"
        );

        let reaper_id = reaper_id_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("reaper thread id");
        send_after_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("reaper send must finish after result_rx drops");
        let dropped_on = drop_thread_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("return value must be dropped");
        assert_eq!(dropped_on, reaper_id);
        assert_ne!(dropped_on, ctrl_id);
    }

    #[test]
    fn stepped_drop_timeout_rendezvous_drops_panic_payload_on_reaper() {
        struct PanicPayloadTracker(Sender<std::thread::ThreadId>);
        impl Drop for PanicPayloadTracker {
            fn drop(&mut self) {
                let _ = self.0.send(std::thread::current().id());
            }
        }

        let barrier = Arc::new(std::sync::Barrier::new(2));
        let barrier_reaper = Arc::clone(&barrier);
        let barrier_ctrl = Arc::clone(&barrier);
        let (work_release_tx, work_release_rx) = channel::<()>();
        let (reaper_id_tx, reaper_id_rx) = channel();
        let (send_returned_tx, send_returned_rx) = channel();
        let (send_after_tx, send_after_rx) = channel();
        let (drop_thread_tx, drop_thread_rx) = channel();

        let reaper_hooks = ReaperSendHooks {
            before_reply_send: Some(Box::new(move || {
                let _ = reaper_id_tx.send(std::thread::current().id());
                barrier_reaper.wait();
            })),
            after_reply_send: Some(Box::new(move || {
                let _ = send_returned_tx.send(());
                let _ = send_after_tx.send(());
            })),
        };
        let ctrl_hooks = CtrlTimeoutHook {
            after_recv_timeout: Some(Box::new(move || {
                drop(work_release_tx);
                barrier_ctrl.wait();
                // Zero-capacity rendezvous must block instead of buffering PanicPayload into done_rx.
                assert!(matches!(
                    send_returned_rx.recv_timeout(Duration::from_millis(50)),
                    Err(RecvTimeoutError::Timeout)
                ));
            })),
        };

        let mut worker = Stepped::new_with_patience_and_hooks(
            vec!["ready"],
            Duration::from_millis(50),
            move || {
                checkpoint("ready");
                let _ = work_release_rx.recv_timeout(Duration::from_secs(5));
                std::panic::panic_any(PanicPayloadTracker(drop_thread_tx));
            },
            reaper_hooks,
            ctrl_hooks,
        );

        assert!(matches!(worker.step(), Progress::At("ready")));
        let ctrl_id = std::thread::current().id();
        let err = catch_unwind(AssertUnwindSafe(move || drop(worker)));
        let msg = panic_message(err.unwrap_err());
        assert!(
            msg.contains("did not finish within") && msg.contains("on drop"),
            "unexpected panic message: {msg}"
        );

        let reaper_id = reaper_id_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("reaper thread id");
        send_after_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("reaper send must finish after done_rx drops");
        let dropped_on = drop_thread_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("panic payload must be dropped");
        assert_eq!(dropped_on, reaper_id);
        assert_ne!(dropped_on, ctrl_id);
    }
}
