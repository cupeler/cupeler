//! Non-`Clone` [`kube::Client`] execution harness supporting both
//! [`TransportMode::Atomic`] and per-HTTP-boundary [`TransportMode::Step`]
//! record/replay execution against a value-owned [`InMemoryApiServer`].
//!
//! Model states own [`InMemoryApiServer`] and [`StepReplay`] by value;
//! [`KubeHarness`] holds only the Tokio runtime, temporary server slot, and
//! [`kube::Client`], restoring the server via a `Drop` guard even on panic and
//! propagating any latched modeling gap before returning.

use std::convert::Infallible;
use std::fmt;
use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::Poll;

use cupeler_esr::checker::Inconclusive;
use cupeler_esr::projection::TimestampRelation;
use http_body_util::BodyExt;
use serde_json::Value;
use tokio::sync::Notify;

use crate::api_server::{
    CounterDomainTable, InMemoryApiServer, RvDomainTable, TimeRelations, parse_gvr_from_uri,
    project_json_payload,
};
use crate::clock::{Clock, ManualClock};

/// Captured HTTP request exchanged with [`InMemoryApiServer`].
///
/// Derived `PartialEq`/`Eq` is used ONLY for exact prefix and pause-point
/// replay divergence checks in [`KubeHarness::run_step`] — never inside
/// `StateKey` (use [`CapturedRequestKey`] via [`ReplayBodyProjector`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedRequest {
    /// HTTP verb (`"GET"`, `"POST"`, `"PUT"`, `"PATCH"`, `"DELETE"`).
    pub method: String,
    /// Full request URI including path and query string.
    pub uri: String,
    /// Sorted, lowercased header name/value pairs.
    pub headers: Vec<(String, String)>,
    /// Raw request body bytes.
    pub body: Vec<u8>,
}

impl CapturedRequest {
    /// Projects this request into a finite [`CapturedRequestKey`] using the
    /// shared RV, counter, and time-relation tables.
    ///
    /// # Errors
    ///
    /// Returns [`Inconclusive`] if `body_projector` fails to project the body.
    pub fn project_key<P: ReplayBodyProjector>(
        &self,
        domains: &RvDomainTable,
        counters: &CounterDomainTable,
        time_relations: &TimeRelations,
        body_projector: &P,
    ) -> Result<CapturedRequestKey<P::BodyKey>, Inconclusive> {
        let body = body_projector.project_body(
            true,
            &self.method,
            &self.uri,
            &self.body,
            domains,
            counters,
            time_relations,
        )?;
        Ok(CapturedRequestKey {
            method: self.method.clone(),
            uri: normalize_uri_for_key(&self.uri, domains)?,
            headers: normalize_headers(&self.headers),
            body,
        })
    }
}

/// Recorded HTTP response returned by [`InMemoryApiServer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedResponse {
    /// HTTP status code.
    pub status: u16,
    /// Header name/value pairs.
    pub headers: Vec<(String, String)>,
    /// Raw response body bytes.
    pub body: Vec<u8>,
}

/// Single recorded HTTP request/response exchange.
///
/// Derived `PartialEq`/`Eq` is for exact replay divergence checks only;
/// `StateKey` projects via [`RecordedExchangeKey`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedExchange {
    /// Request sent by the client.
    pub request: CapturedRequest,
    /// Response returned by the server.
    pub response: RecordedResponse,
}

/// Exact clock reading recorded during [`KubeHarness::run_step`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClockSample {
    /// Unix timestamp in seconds.
    pub unix_secs: u64,
    /// Formatted RFC 3339 UTC timestamp string.
    pub rfc3339: String,
}

/// Bounded `StateKey` projection of a [`ClockSample`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ClockSampleKey {
    /// Ordering relation between the recorded sample and current model tick.
    pub relation: TimestampRelation,
}

/// Comparable `StateKey` projection of a [`CapturedRequest`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CapturedRequestKey<B> {
    /// HTTP verb.
    pub method: String,
    /// URI with any numeric `resourceVersion` query value ranked in its domain.
    pub uri: String,
    /// Sorted, lowercased headers.
    pub headers: Vec<(String, String)>,
    /// Projected body key.
    pub body: B,
}

/// Comparable `StateKey` projection of a [`RecordedExchange`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RecordedExchangeKey<B> {
    /// Projected request.
    pub request: CapturedRequestKey<B>,
    /// Response HTTP status code.
    pub response_status: u16,
    /// Sorted, lowercased response headers.
    pub response_headers: Vec<(String, String)>,
    /// Projected response body key.
    pub response_body: B,
}

/// Comparable `StateKey` projection of a [`StepReplay`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct StepReplayKey<K, B> {
    /// Projected frozen reconcile input.
    pub frozen_input_key: K,
    /// Bounded clock-read relations.
    pub clock_reads: Vec<ClockSampleKey>,
    /// Projected committed exchanges.
    pub exchanges: Vec<RecordedExchangeKey<B>>,
    /// Projected pending (uncommitted) request, if paused.
    pub pending_request: Option<CapturedRequestKey<B>>,
}

/// Projected HTTP body representation produced by [`JsonBodyProjector`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum JsonBodyKey {
    /// Empty HTTP body (e.g., `GET` or `DELETE` without body).
    Empty,
    /// Canonicalized JSON body with RV, counter, and time-relation projections.
    Json(Value),
}

/// Declared projection for opaque `Vec<u8>` HTTP request/response bodies inside
/// [`StepReplay`] and detached post-restart wire requests.
pub trait ReplayBodyProjector {
    /// Comparable, hashable projected body key type.
    type BodyKey: Clone + fmt::Debug + Eq + std::hash::Hash;

    /// Projects raw HTTP body bytes into `Self::BodyKey`, returning
    /// `Err(Inconclusive)` if the body cannot be projected soundly.
    ///
    /// # Errors
    ///
    /// Returns [`Inconclusive`] for unprojectable bodies or unregistered RV /
    /// counter values in active domains.
    #[allow(clippy::too_many_arguments)]
    fn project_body(
        &self,
        is_request: bool,
        method: &str,
        uri: &str,
        body: &[u8],
        domains: &RvDomainTable,
        counters: &CounterDomainTable,
        time_relations: &TimeRelations,
    ) -> Result<Self::BodyKey, Inconclusive>;
}

/// Default fail-closed JSON [`ReplayBodyProjector`].
///
/// Empty bodies map to [`JsonBodyKey::Empty`], valid JSON bodies are projected
/// through the shared RV/counter/time-relation tables, and non-empty non-JSON
/// bodies fail closed with [`Inconclusive`].
#[derive(Clone, Copy, Debug, Default)]
pub struct JsonBodyProjector;

impl ReplayBodyProjector for JsonBodyProjector {
    type BodyKey = JsonBodyKey;

    fn project_body(
        &self,
        _is_request: bool,
        _method: &str,
        uri: &str,
        body: &[u8],
        domains: &RvDomainTable,
        counters: &CounterDomainTable,
        time_relations: &TimeRelations,
    ) -> Result<Self::BodyKey, Inconclusive> {
        if body.is_empty() {
            return Ok(JsonBodyKey::Empty);
        }
        let val: Value = serde_json::from_slice(body).map_err(|err| {
            Inconclusive(format!(
                "non-JSON HTTP body cannot be projected for {uri}: {err}"
            ))
        })?;
        let gvr_hint = parse_gvr_from_uri(uri);
        let projected =
            project_json_payload(&val, gvr_hint.as_ref(), domains, counters, time_relations)?;
        Ok(JsonBodyKey::Json(projected))
    }
}

/// Per-state record/replay log for [`TransportMode::Step`].
///
/// Owned by the cloned model state (never by [`KubeHarness`]). Requires only
/// `I: Clone` so Kubernetes resource types whose `ObjectMeta` does not
/// implement `Eq` or `Hash` can be passed directly.
#[derive(Clone, Debug)]
pub struct StepReplay<I> {
    /// Frozen input passed on every replay of this reconcile invocation.
    pub frozen_input: I,
    /// Clock readings observed across prefix replay and live execution.
    pub clock_reads: Vec<ClockSample>,
    /// Committed HTTP exchanges preceding the current pause point.
    pub exchanges: Vec<RecordedExchange>,
    /// Captured next HTTP request not yet committed to the server.
    pub pending_request: Option<CapturedRequest>,
}

impl<I> StepReplay<I> {
    /// Starts a fresh step-mode replay log for `frozen_input`.
    #[must_use]
    pub fn new(frozen_input: I) -> Self {
        Self {
            frozen_input,
            clock_reads: Vec::new(),
            exchanges: Vec::new(),
            pending_request: None,
        }
    }

    /// Projects this replay log into a comparable, finite [`StepReplayKey`].
    ///
    /// # Errors
    ///
    /// Returns [`Inconclusive`] if any request or response body fails to
    /// project.
    pub fn project_key<K, P>(
        &self,
        domains: &RvDomainTable,
        counters: &CounterDomainTable,
        time_relations: &TimeRelations,
        body_projector: &P,
        project_input: impl FnOnce(&I) -> K,
    ) -> Result<StepReplayKey<K, P::BodyKey>, Inconclusive>
    where
        K: Clone + Eq + std::hash::Hash,
        P: ReplayBodyProjector,
    {
        let frozen_input_key = project_input(&self.frozen_input);
        let clock_reads = self
            .clock_reads
            .iter()
            .map(|sample| ClockSampleKey {
                relation: TimestampRelation::from_stamp_and_now(
                    sample.unix_secs,
                    time_relations.now_secs,
                ),
            })
            .collect();

        let mut exchanges = Vec::with_capacity(self.exchanges.len());
        for ex in &self.exchanges {
            let req_key =
                ex.request
                    .project_key(domains, counters, time_relations, body_projector)?;
            let resp_body = body_projector.project_body(
                false,
                &ex.request.method,
                &ex.request.uri,
                &ex.response.body,
                domains,
                counters,
                time_relations,
            )?;
            exchanges.push(RecordedExchangeKey {
                request: req_key,
                response_status: ex.response.status,
                response_headers: normalize_headers(&ex.response.headers),
                response_body: resp_body,
            });
        }

        let pending_request = match &self.pending_request {
            Some(req) => {
                Some(req.project_key(domains, counters, time_relations, body_projector)?)
            }
            None => None,
        };

        Ok(StepReplayKey {
            frozen_input_key,
            clock_reads,
            exchanges,
            pending_request,
        })
    }
}

/// Result of advancing a reconcile by one HTTP boundary via
/// [`KubeHarness::run_step`].
#[derive(Clone, Debug)]
pub enum StepRun<I, R> {
    /// Reconcile completed with result `R`.
    Finished(R),
    /// Reconcile paused with the next uncommitted request captured inside
    /// `StepReplay::pending_request`.
    Paused(StepReplay<I>),
}

/// Selects between whole-reconcile and per-HTTP-request execution.
#[derive(Clone, Debug)]
pub enum TransportMode<I> {
    /// Run an entire async reconcile against the server as one model step.
    Atomic,
    /// Record/replay and pause at each individual HTTP request.
    Step {
        /// Current step replay log owned by the model state.
        replay: StepReplay<I>,
    },
}

// ---------------------------------------------------------------------------
// Internal replay clock and transport state
// ---------------------------------------------------------------------------

struct ClockSnapshot {
    unix_secs: u64,
    rfc3339: String,
}

struct ReplayClockState {
    replay_samples: Vec<ClockSample>,
    replay_cursor: usize,
    use_live: bool,
    live: ClockSnapshot,
    recorded_reads: Vec<ClockSample>,
    error: Option<Inconclusive>,
}

impl ReplayClockState {
    fn sample(&mut self) -> ClockSample {
        if self.use_live {
            let sample = ClockSample {
                unix_secs: self.live.unix_secs,
                rfc3339: self.live.rfc3339.clone(),
            };
            self.recorded_reads.push(sample.clone());
            return sample;
        }
        if self.replay_cursor < self.replay_samples.len() {
            let sample = self.replay_samples[self.replay_cursor].clone();
            self.replay_cursor += 1;
            self.recorded_reads.push(sample.clone());
            return sample;
        }
        if self.error.is_none() {
            self.error = Some(Inconclusive(format!(
                "step replay exhausted recorded clock_reads ({} samples)",
                self.replay_samples.len()
            )));
        }
        ClockSample {
            unix_secs: 0,
            rfc3339: "1970-01-01T00:00:00Z".into(),
        }
    }

    fn check_prefix_consumed(&self) -> Result<(), Inconclusive> {
        if let Some(err) = &self.error {
            return Err(err.clone());
        }
        if self.replay_cursor != self.replay_samples.len() {
            return Err(Inconclusive(format!(
                "step replay had unconsumed clock_reads ({} of {} used)",
                self.replay_cursor,
                self.replay_samples.len()
            )));
        }
        Ok(())
    }
}

struct ReplayClockHandle(Arc<Mutex<ReplayClockState>>);

impl Clock for ReplayClockHandle {
    fn now_unix_secs(&self) -> u64 {
        lock_unpoison(&self.0).sample().unix_secs
    }

    fn now_rfc3339(&self) -> String {
        lock_unpoison(&self.0).sample().rfc3339
    }
}

struct StepState {
    expected_exchanges: Vec<RecordedExchange>,
    exchange_cursor: usize,
    expected_pending: Option<CapturedRequest>,
    pending_committed: bool,
    recorded_exchanges: Vec<RecordedExchange>,
    captured_next: Option<CapturedRequest>,
    pause_notify: Arc<Notify>,
    clock_state: Arc<Mutex<ReplayClockState>>,
    step_error: Option<Inconclusive>,
}

impl StepState {
    fn set_error(&mut self, err: Inconclusive) {
        if self.step_error.is_none() {
            self.step_error = Some(err);
        }
    }
}

enum ActiveTransport {
    Idle,
    Atomic,
    Step(Box<StepState>),
}

struct InFlightGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::SeqCst);
    }
}

struct ServerRestoreGuard<'a> {
    target: &'a mut InMemoryApiServer,
    slot: Arc<Mutex<Option<InMemoryApiServer>>>,
    clock_slot: Arc<Mutex<Option<ClockSnapshot>>>,
    mode: Arc<Mutex<ActiveTransport>>,
    active_run_id: Arc<AtomicU64>,
}

impl Drop for ServerRestoreGuard<'_> {
    fn drop(&mut self) {
        self.active_run_id.store(0, Ordering::SeqCst);
        if let Some(restored) = lock_unpoison(&self.slot).take() {
            *self.target = restored;
        }
        *lock_unpoison(&self.clock_slot) = None;
        *lock_unpoison(&self.mode) = ActiveTransport::Idle;
    }
}

/// Non-`Clone` execution harness wrapping a `current_thread` Tokio runtime and
/// a [`kube::Client`] wired directly to a temporarily slotted
/// [`InMemoryApiServer`].
pub struct KubeHarness {
    default_ns: String,
    paused: bool,
    rt: tokio::runtime::Runtime,
    baseline_alive_tasks: usize,
    slot: Arc<Mutex<Option<InMemoryApiServer>>>,
    clock: Arc<Mutex<Option<ClockSnapshot>>>,
    mode: Arc<Mutex<ActiveTransport>>,
    in_flight_mutating: Arc<AtomicUsize>,
    active_run_id: Arc<AtomicU64>,
    next_run_id: u64,
    client: kube::Client,
}

impl fmt::Debug for KubeHarness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KubeHarness")
            .field("default_namespace", &self.client.default_namespace())
            .field(
                "in_flight_mutating",
                &self.in_flight_mutating.load(Ordering::SeqCst),
            )
            .finish_non_exhaustive()
    }
}

impl KubeHarness {
    /// Creates a new [`KubeHarness`] backed by a plain `current_thread` Tokio
    /// runtime (never `start_paused`, even when `paused-time` is enabled).
    #[must_use]
    pub fn new(default_ns: impl Into<String>) -> Self {
        let default_ns = default_ns.into();
        let rt = Self::build_runtime(false);
        Self::with_runtime(rt, default_ns, false)
    }

    /// Creates a new [`KubeHarness`] backed by a `current_thread` Tokio
    /// runtime with paused time enabled (`tokio::time::sleep`/`timeout`
    /// support for controllers that await timers internally).
    #[cfg(feature = "paused-time")]
    #[must_use]
    pub fn new_paused(default_ns: impl Into<String>) -> Self {
        let default_ns = default_ns.into();
        let rt = Self::build_runtime(true);
        Self::with_runtime(rt, default_ns, true)
    }

    fn build_runtime(paused: bool) -> tokio::runtime::Runtime {
        #[cfg(feature = "paused-time")]
        if paused {
            return tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .start_paused(true)
                .build()
                .expect("build paused current_thread tokio runtime");
        }
        let _ = paused;
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("build current_thread tokio runtime")
    }

    fn with_runtime(rt: tokio::runtime::Runtime, default_ns: String, paused: bool) -> Self {
        let slot: Arc<Mutex<Option<InMemoryApiServer>>> = Arc::new(Mutex::new(None));
        let clock: Arc<Mutex<Option<ClockSnapshot>>> = Arc::new(Mutex::new(None));
        let mode: Arc<Mutex<ActiveTransport>> = Arc::new(Mutex::new(ActiveTransport::Idle));
        let in_flight_mutating = Arc::new(AtomicUsize::new(0));
        let active_run_id = Arc::new(AtomicU64::new(0));

        let svc_slot = Arc::clone(&slot);
        let svc_clock = Arc::clone(&clock);
        let svc_mode = Arc::clone(&mode);
        let svc_in_flight = Arc::clone(&in_flight_mutating);
        let svc_active_run = Arc::clone(&active_run_id);

        let svc = tower::service_fn(move |req: http::Request<kube::client::Body>| {
            let call_run_id = svc_active_run.load(Ordering::SeqCst);
            let is_orphan = call_run_id == 0;

            // Detect concurrent in-flight mutating overlap synchronously at
            // Service::call (before returning the async future) so
            // tokio::join! fan-out dispatched via tower::buffer::Buffer is
            // caught even if the caller drops or swallows errors.
            let is_mutating = matches!(req.method().as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
            let mut in_flight_guard = None;
            if !is_orphan && is_mutating {
                let prev = svc_in_flight.fetch_add(1, Ordering::SeqCst);
                if prev >= 1
                    && let Some(server) = lock_unpoison(&svc_slot).as_mut()
                {
                    server.latch_modeling_gap(Inconclusive(format!(
                        "concurrent in-flight mutating HTTP request detected ({} {})",
                        req.method(),
                        req.uri()
                    )));
                }
                in_flight_guard = Some(InFlightGuard {
                    counter: Arc::clone(&svc_in_flight),
                });
            }

            let slot = Arc::clone(&svc_slot);
            let clock = Arc::clone(&svc_clock);
            let mode = Arc::clone(&svc_mode);
            let active_run = Arc::clone(&svc_active_run);

            async move {
                let _guard = in_flight_guard;
                if is_orphan || active_run.load(Ordering::SeqCst) != call_run_id {
                    if let Some(server) = lock_unpoison(&slot).as_mut() {
                        server.latch_modeling_gap(Inconclusive(
                            "request from a previous run or leaked background task intercepted"
                                .into(),
                        ));
                    }
                    return Ok::<_, Infallible>(build_http_response(&internal_error_response(
                        "orphaned request from a previous run rejected",
                    )));
                }
                let captured = capture_http_request(req).await;
                let (captured, body_err) = match captured {
                    Ok(c) => (c, None),
                    Err(err) => (
                        CapturedRequest {
                            method: "GET".into(),
                            uri: "/".into(),
                            headers: Vec::new(),
                            body: Vec::new(),
                        },
                        Some(err),
                    ),
                };

                if let Some(err) = body_err {
                    if let Some(server) = lock_unpoison(&slot).as_mut() {
                        server.latch_modeling_gap(err);
                    }
                    return Ok::<_, Infallible>(build_http_response(&internal_error_response(
                        "failed to collect request body",
                    )));
                }

                // Re-verify run ID right before dispatching in case a task was
                // resumed after its originating run ended.
                if active_run.load(Ordering::SeqCst) != call_run_id {
                    if let Some(server) = lock_unpoison(&slot).as_mut() {
                        server.latch_modeling_gap(Inconclusive(
                            "request from a previous run or leaked background task intercepted"
                                .into(),
                        ));
                    }
                    return Ok::<_, Infallible>(build_http_response(&internal_error_response(
                        "orphaned request from a previous run rejected",
                    )));
                }

                // Dispatch according to active transport mode without holding
                // the mode mutex across any await point.
                let step_action = {
                    let mut mode_guard = lock_unpoison(&mode);
                    match &mut *mode_guard {
                        ActiveTransport::Idle | ActiveTransport::Atomic => StepAction::Atomic,
                        ActiveTransport::Step(st) => {
                            let idx = st.exchange_cursor;
                            if idx < st.expected_exchanges.len() {
                                let expected = &st.expected_exchanges[idx];
                                if captured != expected.request {
                                    let err = Inconclusive(format!(
                                        "step replay divergence at exchange {idx}: expected {} {}, got {} {}",
                                        expected.request.method,
                                        expected.request.uri,
                                        captured.method,
                                        captured.uri
                                    ));
                                    let notify = Arc::clone(&st.pause_notify);
                                    st.set_error(err);
                                    StepAction::Pause(notify)
                                } else {
                                    st.exchange_cursor += 1;
                                    st.recorded_exchanges.push(expected.clone());
                                    StepAction::Return(expected.response.clone())
                                }
                            } else if !st.pending_committed
                                && let Some(expected) = st.expected_pending.clone()
                            {
                                if captured != expected {
                                    let err = Inconclusive(format!(
                                        "pause-point request mismatch: expected {} {}, got {} {}",
                                        expected.method,
                                        expected.uri,
                                        captured.method,
                                        captured.uri
                                    ));
                                    let notify = Arc::clone(&st.pause_notify);
                                    st.set_error(err);
                                    StepAction::Pause(notify)
                                } else {
                                    let clock_check =
                                        lock_unpoison(&st.clock_state).check_prefix_consumed();
                                    if let Err(err) = clock_check {
                                        let notify = Arc::clone(&st.pause_notify);
                                        st.set_error(err);
                                        StepAction::Pause(notify)
                                    } else {
                                        st.pending_committed = true;
                                        lock_unpoison(&st.clock_state).use_live = true;
                                        StepAction::CommitPendingAndRecord(expected)
                                    }
                                }
                            } else {
                                // Ensure prefix clock samples were fully consumed
                                // before capturing the next pause point.
                                let prefix_done = {
                                    let mut cs = lock_unpoison(&st.clock_state);
                                    if !cs.use_live {
                                        if let Err(err) = cs.check_prefix_consumed() {
                                            Err(err)
                                        } else {
                                            cs.use_live = true;
                                            Ok(())
                                        }
                                    } else {
                                        Ok(())
                                    }
                                };
                                let notify = Arc::clone(&st.pause_notify);
                                if let Err(err) = prefix_done {
                                    st.set_error(err);
                                } else {
                                    st.captured_next = Some(captured.clone());
                                }
                                StepAction::Pause(notify)
                            }
                        }
                    }
                };

                match step_action {
                    StepAction::Return(resp) => Ok(build_http_response(&resp)),
                    StepAction::Pause(notify) => {
                        notify.notify_one();
                        std::future::pending::<()>().await;
                        unreachable!("pause future is dropped before resolving")
                    }
                    StepAction::CommitPendingAndRecord(expected) => {
                        let resp = dispatch_on_slot(&slot, &clock, &expected);
                        if let ActiveTransport::Step(st) = &mut *lock_unpoison(&mode) {
                            st.recorded_exchanges.push(RecordedExchange {
                                request: expected,
                                response: resp.clone(),
                            });
                        }
                        Ok(build_http_response(&resp))
                    }
                    StepAction::Atomic => {
                        let resp = dispatch_on_slot(&slot, &clock, &captured);
                        Ok(build_http_response(&resp))
                    }
                }
            }
        });

        let client = {
            let _enter = rt.enter();
            kube::Client::new(svc, default_ns.clone())
        };
        rt.block_on(tokio::task::yield_now());
        let baseline_alive_tasks = rt.metrics().num_alive_tasks();

        Self {
            default_ns,
            paused,
            rt,
            baseline_alive_tasks,
            slot,
            clock,
            mode,
            in_flight_mutating,
            active_run_id,
            next_run_id: 0,
            client,
        }
    }

    fn rebuild_runtime(&mut self) {
        let next_run_id = self.next_run_id;
        let rt = Self::build_runtime(self.paused);
        let mut fresh = Self::with_runtime(rt, self.default_ns.clone(), self.paused);
        fresh.next_run_id = next_run_id;
        *self = fresh;
    }

    /// Returns a cloned [`kube::Client`] bound to this harness's service slot.
    #[must_use]
    pub fn client(&self) -> kube::Client {
        self.client.clone()
    }

    /// Moves `server` into this harness for the duration of `f` in
    /// [`TransportMode::Atomic`], restoring it via a `Drop` guard (even on
    /// panic) and checking [`InMemoryApiServer::take_modeling_gap`] and leaked
    /// background tasks before returning.
    ///
    /// # Errors
    ///
    /// Returns [`Inconclusive`] if any modeling gap, concurrent mutating
    /// overlap, or leaked `tokio::spawn` background task was detected during
    /// `f` (even if `f` returned `Ok`).
    pub fn run_atomic<I, F, R>(
        &mut self,
        server: &mut InMemoryApiServer,
        clock: &dyn Clock,
        input: &I,
        f: F,
    ) -> Result<R, Inconclusive>
    where
        F: AsyncFnOnce(kube::Client, &dyn Clock, &I) -> R,
    {
        if self.rt.metrics().num_alive_tasks() > self.baseline_alive_tasks {
            self.rebuild_runtime();
        }
        debug_assert!(
            lock_unpoison(&self.slot).is_none(),
            "harness slot must be empty on entry"
        );
        debug_assert_eq!(
            self.in_flight_mutating.load(Ordering::SeqCst),
            0,
            "in_flight_mutating must be 0 on entry"
        );

        self.next_run_id = self.next_run_id.wrapping_add(1).max(1);
        self.active_run_id.store(self.next_run_id, Ordering::SeqCst);

        let moved = std::mem::take(server);
        *lock_unpoison(&self.slot) = Some(moved);
        *lock_unpoison(&self.clock) = Some(ClockSnapshot {
            unix_secs: clock.now_unix_secs(),
            rfc3339: clock.now_rfc3339(),
        });
        *lock_unpoison(&self.mode) = ActiveTransport::Atomic;

        let client = self.client.clone();
        let result = {
            let _guard = ServerRestoreGuard {
                target: server,
                slot: Arc::clone(&self.slot),
                clock_slot: Arc::clone(&self.clock),
                mode: Arc::clone(&self.mode),
                active_run_id: Arc::clone(&self.active_run_id),
            };
            self.rt.block_on(f(client, clock, input))
        };

        debug_assert!(
            lock_unpoison(&self.slot).is_none(),
            "harness slot must be empty on exit"
        );
        if let Some(gap) = server.take_modeling_gap() {
            if self.rt.metrics().num_alive_tasks() > self.baseline_alive_tasks {
                self.rebuild_runtime();
            }
            return Err(gap);
        }
        let alive = self.rt.metrics().num_alive_tasks();
        if alive > self.baseline_alive_tasks {
            let leaked = alive - self.baseline_alive_tasks;
            self.rebuild_runtime();
            return Err(Inconclusive(format!(
                "reconciler left {leaked} leaked background task(s) alive after completion"
            )));
        }
        Ok(result)
    }

    /// Advances a reconcile by one HTTP boundary in [`TransportMode::Step`].
    ///
    /// Phase 1 replays `replay.clock_reads`, `replay.exchanges`, and
    /// `replay.pending_request` strictly (mismatch or unconsumed samples fail
    /// closed with [`Inconclusive`]). Phase 2 switches the clock to live
    /// `clock` (`ManualClock`), captures the next HTTP request into
    /// `StepRun::Paused(next_replay)`, notifies `pause_notify`, and drops the
    /// reconcile future immediately using biased `std::future::poll_fn`.
    ///
    /// # Errors
    ///
    /// Returns [`Inconclusive`] if a modeling gap was latched (checked first,
    /// before replay errors), if leaked `tokio::spawn` background tasks remain
    /// after completion, or if replay verification / clock consumption fails.
    pub fn run_step<I, F, R>(
        &mut self,
        server: &mut InMemoryApiServer,
        clock: &ManualClock,
        replay: &StepReplay<I>,
        f: F,
    ) -> Result<StepRun<I, R>, Inconclusive>
    where
        I: Clone,
        F: AsyncFnOnce(kube::Client, &dyn Clock, &I) -> R,
    {
        if self.rt.metrics().num_alive_tasks() > self.baseline_alive_tasks {
            self.rebuild_runtime();
        }
        debug_assert!(
            lock_unpoison(&self.slot).is_none(),
            "harness slot must be empty on entry"
        );
        debug_assert_eq!(
            self.in_flight_mutating.load(Ordering::SeqCst),
            0,
            "in_flight_mutating must be 0 on entry"
        );

        let is_initial = replay.exchanges.is_empty() && replay.pending_request.is_none();
        if is_initial && !replay.clock_reads.is_empty() {
            return Err(Inconclusive(format!(
                "initial step replay must have empty clock_reads, got {}",
                replay.clock_reads.len()
            )));
        }

        let live_snapshot = ClockSnapshot {
            unix_secs: clock.now_unix_secs(),
            rfc3339: clock.now_rfc3339(),
        };
        let clock_state = Arc::new(Mutex::new(ReplayClockState {
            replay_samples: replay.clock_reads.clone(),
            replay_cursor: 0,
            use_live: is_initial,
            live: ClockSnapshot {
                unix_secs: live_snapshot.unix_secs,
                rfc3339: live_snapshot.rfc3339.clone(),
            },
            recorded_reads: Vec::new(),
            error: None,
        }));
        let replay_clock = ReplayClockHandle(Arc::clone(&clock_state));
        let pause_notify = Arc::new(Notify::new());

        let step_state = Box::new(StepState {
            expected_exchanges: replay.exchanges.clone(),
            exchange_cursor: 0,
            expected_pending: replay.pending_request.clone(),
            pending_committed: replay.pending_request.is_none(),
            recorded_exchanges: Vec::new(),
            captured_next: None,
            pause_notify: Arc::clone(&pause_notify),
            clock_state: Arc::clone(&clock_state),
            step_error: None,
        });

        self.next_run_id = self.next_run_id.wrapping_add(1).max(1);
        self.active_run_id.store(self.next_run_id, Ordering::SeqCst);

        let moved = std::mem::take(server);
        *lock_unpoison(&self.slot) = Some(moved);
        *lock_unpoison(&self.clock) = Some(live_snapshot);
        *lock_unpoison(&self.mode) = ActiveTransport::Step(step_state);

        let client = self.client.clone();
        let (race_outcome, finished_state) = {
            let _guard = ServerRestoreGuard {
                target: server,
                slot: Arc::clone(&self.slot),
                clock_slot: Arc::clone(&self.clock),
                mode: Arc::clone(&self.mode),
                active_run_id: Arc::clone(&self.active_run_id),
            };
            let outcome = self.rt.block_on(async {
                let mut notified = pin!(pause_notify.notified());
                let mut fut = pin!(f(client, &replay_clock, &replay.frozen_input));
                // Biased polling: check pause_notify BEFORE polling `fut`, and
                // re-check immediately after Pending in case polling `fut`
                // synchronously triggered notify_one().
                std::future::poll_fn(|cx| {
                    if notified.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(RaceOutcome::Paused);
                    }
                    match fut.as_mut().poll(cx) {
                        Poll::Ready(val) => Poll::Ready(RaceOutcome::Finished(val)),
                        Poll::Pending => {
                            if notified.as_mut().poll(cx).is_ready() {
                                Poll::Ready(RaceOutcome::Paused)
                            } else {
                                Poll::Pending
                            }
                        }
                    }
                })
                .await
            });
            let extracted =
                match std::mem::replace(&mut *lock_unpoison(&self.mode), ActiveTransport::Idle) {
                    ActiveTransport::Step(st) => st,
                    ActiveTransport::Idle | ActiveTransport::Atomic => {
                        unreachable!("mode must remain Step during run_step")
                    }
                };
            (outcome, extracted)
        };

        debug_assert!(
            lock_unpoison(&self.slot).is_none(),
            "harness slot must be empty on exit"
        );

        // Always check latched modeling gaps FIRST (even if the reconciler
        // swallowed an error or paused on a later request).
        if let Some(gap) = server.take_modeling_gap() {
            if self.rt.metrics().num_alive_tasks() > self.baseline_alive_tasks {
                self.rebuild_runtime();
            }
            return Err(gap);
        }
        let alive = self.rt.metrics().num_alive_tasks();
        if alive > self.baseline_alive_tasks {
            let leaked = alive - self.baseline_alive_tasks;
            self.rebuild_runtime();
            return Err(Inconclusive(format!(
                "reconciler left {leaked} leaked background task(s) alive after completion"
            )));
        }
        if let Some(err) = finished_state.step_error {
            return Err(err);
        }
        let clock_guard = lock_unpoison(&clock_state);
        if let Some(err) = clock_guard.error.clone() {
            return Err(err);
        }

        match race_outcome {
            RaceOutcome::Paused => {
                let pending_request = finished_state.captured_next.ok_or_else(|| {
                    Inconclusive("step replay paused without capturing a pending request".into())
                })?;
                Ok(StepRun::Paused(StepReplay {
                    frozen_input: replay.frozen_input.clone(),
                    clock_reads: clock_guard.recorded_reads.clone(),
                    exchanges: finished_state.recorded_exchanges,
                    pending_request: Some(pending_request),
                }))
            }
            RaceOutcome::Finished(val) => {
                if finished_state.exchange_cursor != finished_state.expected_exchanges.len() {
                    return Err(Inconclusive(format!(
                        "step replay finished early with unconsumed exchanges ({} of {})",
                        finished_state.exchange_cursor,
                        finished_state.expected_exchanges.len()
                    )));
                }
                if !finished_state.pending_committed {
                    return Err(Inconclusive(
                        "step replay finished before reaching expected pending_request".into(),
                    ));
                }
                clock_guard.check_prefix_consumed()?;
                Ok(StepRun::Finished(val))
            }
        }
    }
}

enum StepAction {
    Atomic,
    Return(RecordedResponse),
    CommitPendingAndRecord(CapturedRequest),
    Pause(Arc<Notify>),
}

enum RaceOutcome<R> {
    Finished(R),
    Paused,
}

fn dispatch_on_slot(
    slot: &Arc<Mutex<Option<InMemoryApiServer>>>,
    clock_slot: &Arc<Mutex<Option<ClockSnapshot>>>,
    req: &CapturedRequest,
) -> RecordedResponse {
    let clock_val = lock_unpoison(clock_slot)
        .as_ref()
        .map_or(0, |snap| snap.unix_secs);
    let clock = ManualClock::new(clock_val);
    let mut guard = lock_unpoison(slot);
    let Some(server) = guard.as_mut() else {
        return internal_error_response("KubeHarness server slot is empty");
    };
    server.handle_http(req, &clock)
}

async fn capture_http_request(
    req: http::Request<kube::client::Body>,
) -> Result<CapturedRequest, Inconclusive> {
    let method = req.method().as_str().to_string();
    let uri = req.uri().to_string();
    let mut headers = Vec::with_capacity(req.headers().len());
    for (name, value) in req.headers() {
        let val_str = value.to_str().map_err(|err| {
            Inconclusive(format!(
                "non-UTF-8 request header {name:?} on {method} {uri}: {err}"
            ))
        })?;
        headers.push((name.as_str().to_ascii_lowercase(), val_str.to_string()));
    }
    headers.sort();
    let body = req
        .into_body()
        .collect()
        .await
        .map_err(|err| Inconclusive(format!("failed to read HTTP request body: {err}")))?
        .to_bytes()
        .to_vec();
    Ok(CapturedRequest {
        method,
        uri,
        headers,
        body,
    })
}

fn build_http_response(resp: &RecordedResponse) -> http::Response<kube::client::Body> {
    let mut builder = http::Response::builder().status(resp.status);
    for (k, v) in &resp.headers {
        builder = builder.header(k.as_str(), v.as_str());
    }
    builder
        .body(kube::client::Body::from(resp.body.clone()))
        .expect("build http response")
}

fn internal_error_response(message: &str) -> RecordedResponse {
    let body = serde_json::json!({
        "kind": "Status",
        "apiVersion": "v1",
        "metadata": {},
        "status": "Failure",
        "reason": "InternalError",
        "message": message,
        "code": 500,
    });
    RecordedResponse {
        status: 500,
        headers: vec![("content-type".into(), "application/json".into())],
        body: serde_json::to_vec(&body).expect("serialize status"),
    }
}

fn normalize_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
        .collect();
    out.sort();
    out
}

fn normalize_uri_for_key(uri: &str, domains: &RvDomainTable) -> Result<String, Inconclusive> {
    let Some((path, raw_query)) = uri.split_once('?') else {
        return Ok(uri.to_string());
    };
    let gvr_hint = parse_gvr_from_uri(uri);
    let mut pairs: Vec<(String, String)> = Vec::new();
    for p in raw_query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = p.split_once('=').unwrap_or((p, ""));
        if k == "resourceVersion"
            && !v.is_empty()
            && let Some(gvr) = gvr_hint.as_ref()
            && domains.domains.contains_key(gvr)
        {
            let rank = domains.rank(gvr, Some(v))?;
            pairs.push((k.to_string(), format!("rank:{rank}")));
        } else {
            pairs.push((k.to_string(), v.to_string()));
        }
    }
    pairs.sort();
    if pairs.is_empty() {
        Ok(path.to_string())
    } else {
        let joined = pairs
            .into_iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("&");
        Ok(format!("{path}?{joined}"))
    }
}

fn lock_unpoison<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
