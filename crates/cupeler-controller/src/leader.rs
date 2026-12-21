//! `coordination.k8s.io/v1` `Lease` leader election with optimistic
//! concurrency (`resourceVersion` CAS), fail-closed renewal deadlines, and
//! best-effort release on graceful shutdown.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures::future::{self, Either};
use futures::pin_mut;
use k8s_openapi::api::coordination::v1::{Lease, LeaseSpec};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{MicroTime, ObjectMeta};
use k8s_openapi::jiff::Timestamp;
use kube::api::{Api, PostParams};
use tokio::sync::watch;

use crate::runtime::ActiveEpochSlot;

/// Wall-clock source returning a [`Timestamp`] (injectable for deterministic tests).
pub type TimestampClockFn = Arc<dyn Fn() -> Timestamp + Send + Sync>;

/// Resolves a unique default leader-election holder identity using `env`:
/// non-empty trimmed `POD_NAME` -> `HOSTNAME` -> OS hostname -> `"cupeler"`,
/// suffixed with a fresh per-instance identifier (`-<pid>-<seq>-<rand>`).
#[must_use]
pub fn default_lease_identity_from_env<F>(env: F) -> String
where
    F: Fn(&str) -> Option<String>,
{
    static INSTANCE_SEQ: AtomicU64 = AtomicU64::new(1);

    let base = env("POD_NAME")
        .filter(|v| !v.trim().is_empty())
        .map(|v| v.trim().to_string())
        .or_else(|| {
            env("HOSTNAME")
                .filter(|v| !v.trim().is_empty())
                .map(|v| v.trim().to_string())
        })
        .or_else(|| {
            hostname::get().ok().and_then(|host| {
                let s = host.to_string_lossy();
                (!s.trim().is_empty()).then(|| s.trim().to_string())
            })
        })
        .unwrap_or_else(|| "cupeler".to_string());

    let pid = std::process::id();
    let seq = INSTANCE_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u128(nanos);
    hasher.write_u64(seq);
    let rand = hasher.finish() & 0xffff_ffff;
    format!("{base}-{pid:x}-{seq:x}-{rand:08x}")
}

/// Resolves a unique default leader-election holder identity from process
/// environment variables: `POD_NAME` -> `HOSTNAME` -> OS hostname -> `"cupeler"`,
/// with a fresh per-instance suffix appended on every call.
#[must_use]
pub fn default_lease_identity() -> String {
    default_lease_identity_from_env(|k| std::env::var(k).ok())
}

/// Parameters controlling `Lease`-based leader election.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaderConfig {
    /// Name of the `coordination.k8s.io/v1` `Lease` object.
    pub lease_name: String,
    /// Namespace containing the `Lease` object.
    pub lease_namespace: String,
    /// Unique holder identity written to `spec.holderIdentity`.
    pub identity: String,
    /// Duration a lease remains valid after its last `renewTime` (seconds).
    pub lease_duration_secs: u64,
    /// Maximum time the current leader retries renewal before stepping down (seconds).
    pub renew_deadline_secs: u64,
    /// Interval between acquire/renew attempts (seconds).
    pub retry_period_secs: u64,
}

impl Default for LeaderConfig {
    fn default() -> Self {
        Self {
            lease_name: "cupeler-controller-leader".into(),
            lease_namespace: "cupeler-system".into(),
            identity: default_lease_identity(),
            lease_duration_secs: 15,
            renew_deadline_secs: 10,
            retry_period_secs: 2,
        }
    }
}

impl LeaderConfig {
    /// Validates non-empty identifiers and `lease_duration > renew_deadline > retry_period > 0`.
    pub fn validate(&self) -> Result<(), String> {
        if self.lease_name.trim().is_empty() {
            return Err("lease name must not be empty".into());
        }
        if self.lease_namespace.trim().is_empty() {
            return Err("lease namespace must not be empty".into());
        }
        if self.identity.trim().is_empty() {
            return Err("lease identity must not be empty".into());
        }
        if self.retry_period_secs == 0 {
            return Err("retry-period-seconds must be > 0".into());
        }
        if self.renew_deadline_secs <= self.retry_period_secs {
            return Err("renew-deadline-seconds must be > retry-period-seconds".into());
        }
        if self.lease_duration_secs <= self.renew_deadline_secs {
            return Err("lease-duration-seconds must be > renew-deadline-seconds".into());
        }
        if i32::try_from(self.lease_duration_secs).is_err() {
            return Err("lease-duration-seconds must fit in i32".into());
        }
        Ok(())
    }
}

fn is_conflict_or_not_found(err: &kube::Error) -> bool {
    matches!(err, kube::Error::Api(status) if status.code == 409 || status.code == 404)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ObservedLeaseRecord {
    holder: String,
    acquire_time: Option<Timestamp>,
    renew_time: Option<Timestamp>,
    lease_duration_secs: u64,
    lease_transitions: Option<i32>,
}

fn observed_lease_record(spec: &LeaseSpec, default_duration_secs: u64) -> ObservedLeaseRecord {
    let duration_secs = spec
        .lease_duration_seconds
        .and_then(|d| if d > 0 { u64::try_from(d).ok() } else { None })
        .unwrap_or(default_duration_secs);
    ObservedLeaseRecord {
        holder: spec.holder_identity.clone().unwrap_or_default(),
        acquire_time: spec.acquire_time.as_ref().map(|t| t.0),
        renew_time: spec.renew_time.as_ref().map(|t| t.0),
        lease_duration_secs: duration_secs,
        lease_transitions: spec.lease_transitions,
    }
}

enum StepOutcome {
    AcquiredOrRenewed,
    ConflictOrReleased,
    TransientError,
    PeerObserved {
        record: ObservedLeaseRecord,
        observed_at: tokio::time::Instant,
    },
    EmptyHolder,
}

/// Leader elector over a Kubernetes `coordination.k8s.io/v1` `Lease`.
pub struct LeaseElector {
    config: LeaderConfig,
    api: Api<Lease>,
    clock: TimestampClockFn,
    leader_tx: watch::Sender<bool>,
    lease_healthy_tx: watch::Sender<bool>,
    epoch_slot: Option<ActiveEpochSlot>,
    renew_deadline: Duration,
    retry_period: Duration,
    renew_deadline_at: Option<tokio::time::Instant>,
    observed: Option<(ObservedLeaseRecord, tokio::time::Instant)>,
    currently_leader: bool,
}

impl Drop for LeaseElector {
    fn drop(&mut self) {
        if let Some(slot) = &self.epoch_slot {
            slot.revoke_and_clear();
        }
    }
}

impl LeaseElector {
    /// Creates a [`LeaseElector`] using the system wall clock.
    #[must_use]
    pub fn new(client: kube::Client, config: LeaderConfig) -> Self {
        Self::with_clock(client, config, Arc::new(Timestamp::now))
    }

    /// Creates a [`LeaseElector`] with an injectable clock (for unit tests).
    #[must_use]
    pub fn with_clock(client: kube::Client, config: LeaderConfig, clock: TimestampClockFn) -> Self {
        let renew_deadline = Duration::from_secs(config.renew_deadline_secs);
        let retry_period = Duration::from_secs(config.retry_period_secs.max(1));
        let api = Api::namespaced(client, &config.lease_namespace);
        let (leader_tx, _rx) = watch::channel(false);
        let (lease_healthy_tx, _health_rx) = watch::channel(false);
        Self {
            config,
            api,
            clock,
            leader_tx,
            lease_healthy_tx,
            epoch_slot: None,
            renew_deadline,
            retry_period,
            renew_deadline_at: None,
            observed: None,
            currently_leader: false,
        }
    }

    /// Attaches an [`ActiveEpochSlot`] that is synchronously revoked and cleared
    /// whenever this elector loses, releases, or drops leadership.
    pub(crate) fn with_epoch_slot(mut self, slot: ActiveEpochSlot) -> Self {
        self.epoch_slot = Some(slot);
        self
    }

    #[cfg(test)]
    fn with_clock_and_durations(
        client: kube::Client,
        config: LeaderConfig,
        clock: TimestampClockFn,
        renew_deadline: Duration,
        retry_period: Duration,
    ) -> Self {
        let mut elector = Self::with_clock(client, config, clock);
        elector.renew_deadline = renew_deadline;
        elector.retry_period = retry_period;
        elector
    }

    /// Subscribes to leadership state transitions (`true` when elected).
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<bool> {
        self.leader_tx.subscribe()
    }

    /// Subscribes to `Lease` API polling health (`true` after a successful
    /// apiserver `Lease` poll, `false` on error, timeout, or shutdown).
    #[must_use]
    pub fn subscribe_lease_healthy(&self) -> watch::Receiver<bool> {
        self.lease_healthy_tx.subscribe()
    }

    /// Returns whether this elector currently holds the lease.
    #[must_use]
    pub fn is_leader(&self) -> bool {
        self.currently_leader
    }

    fn set_lease_healthy(&self, healthy: bool) {
        self.lease_healthy_tx.send_if_modified(|cur| {
            if *cur == healthy {
                false
            } else {
                *cur = healthy;
                true
            }
        });
    }

    fn set_leader(&mut self, leader: bool) {
        if !leader && let Some(slot) = &self.epoch_slot {
            slot.revoke_and_clear();
        }
        if self.currently_leader != leader {
            self.currently_leader = leader;
            let _ = self.leader_tx.send(leader);
            if leader {
                tracing::info!(
                    lease = %self.config.lease_name,
                    namespace = %self.config.lease_namespace,
                    identity = %self.config.identity,
                    "acquired leader lease"
                );
            } else {
                // Re-revoke after publishing `false` on `leader_tx` to complete the
                // Dekker barrier against `run_controller_inner`'s store-then-load
                // (`epoch_slot.set(...)` -> `if !*leader_rx.borrow()`).
                if let Some(slot) = &self.epoch_slot {
                    slot.revoke_and_clear();
                }
                tracing::warn!(
                    lease = %self.config.lease_name,
                    namespace = %self.config.lease_namespace,
                    identity = %self.config.identity,
                    "lost or released leader lease"
                );
            }
        }
    }

    fn drop_leadership(&mut self, clear_observed: bool) {
        self.renew_deadline_at = None;
        if clear_observed {
            self.observed = None;
        }
        self.set_leader(false);
    }

    async fn attempt_io(
        api: Api<Lease>,
        config: LeaderConfig,
        now_wall: Timestamp,
        prior_observed: Option<(ObservedLeaseRecord, tokio::time::Instant)>,
    ) -> StepOutcome {
        let duration_i32 = i32::try_from(config.lease_duration_secs).unwrap_or(i32::MAX);

        let existing = match api.get_opt(&config.lease_name).await {
            Ok(opt) => opt,
            Err(err) => {
                tracing::warn!(error = %err, lease = %config.lease_name, "failed to get leader lease");
                return StepOutcome::TransientError;
            }
        };

        let Some(lease) = existing else {
            // Lease does not exist yet: attempt create-if-missing.
            let fresh = Lease {
                metadata: ObjectMeta {
                    name: Some(config.lease_name.clone()),
                    namespace: Some(config.lease_namespace.clone()),
                    ..ObjectMeta::default()
                },
                spec: Some(LeaseSpec {
                    holder_identity: Some(config.identity.clone()),
                    lease_duration_seconds: Some(duration_i32),
                    acquire_time: Some(MicroTime(now_wall)),
                    renew_time: Some(MicroTime(now_wall)),
                    lease_transitions: Some(0),
                    ..LeaseSpec::default()
                }),
            };
            return match api.create(&PostParams::default(), &fresh).await {
                Ok(_) => StepOutcome::AcquiredOrRenewed,
                Err(err) => {
                    tracing::debug!(error = %err, lease = %config.lease_name, "failed to create leader lease");
                    if is_conflict_or_not_found(&err) {
                        StepOutcome::ConflictOrReleased
                    } else {
                        StepOutcome::TransientError
                    }
                }
            };
        };

        let spec = lease.spec.clone().unwrap_or_default();
        let holder = spec.holder_identity.as_deref().unwrap_or("");
        if holder == config.identity {
            let mut updated = lease;
            let acquire_time = spec.acquire_time.or(Some(MicroTime(now_wall)));
            updated.spec = Some(LeaseSpec {
                holder_identity: Some(config.identity.clone()),
                lease_duration_seconds: Some(duration_i32),
                acquire_time,
                renew_time: Some(MicroTime(now_wall)),
                lease_transitions: spec.lease_transitions,
                ..spec
            });
            return match api
                .replace(&config.lease_name, &PostParams::default(), &updated)
                .await
            {
                Ok(_) => StepOutcome::AcquiredOrRenewed,
                Err(err) => {
                    tracing::warn!(error = %err, lease = %config.lease_name, "failed to renew leader lease");
                    if is_conflict_or_not_found(&err) {
                        StepOutcome::ConflictOrReleased
                    } else {
                        StepOutcome::TransientError
                    }
                }
            };
        }

        // Explicitly released lease: acquirable immediately without waiting.
        if holder.is_empty() {
            let transitions = spec.lease_transitions.unwrap_or(0).saturating_add(1);
            let mut updated = lease;
            updated.spec = Some(LeaseSpec {
                holder_identity: Some(config.identity.clone()),
                lease_duration_seconds: Some(duration_i32),
                acquire_time: Some(MicroTime(now_wall)),
                renew_time: Some(MicroTime(now_wall)),
                lease_transitions: Some(transitions),
                ..spec
            });
            return match api
                .replace(&config.lease_name, &PostParams::default(), &updated)
                .await
            {
                Ok(_) => StepOutcome::AcquiredOrRenewed,
                Err(err) => {
                    if is_conflict_or_not_found(&err) {
                        tracing::debug!(error = %err, lease = %config.lease_name, "lost race to acquire released leader lease");
                        StepOutcome::EmptyHolder
                    } else {
                        tracing::warn!(error = %err, lease = %config.lease_name, "failed to acquire released leader lease");
                        StepOutcome::TransientError
                    }
                }
            };
        }

        // Peer-held lease: track strictly via local monotonic observation timer.
        let rec = observed_lease_record(&spec, config.lease_duration_secs);
        let now_mono = tokio::time::Instant::now();
        let observed_at = match prior_observed {
            Some((prev, at)) if prev == rec => at,
            _ => now_mono,
        };
        if now_mono.saturating_duration_since(observed_at)
            >= Duration::from_secs(rec.lease_duration_secs)
        {
            let transitions = spec.lease_transitions.unwrap_or(0).saturating_add(1);
            let mut updated = lease;
            updated.spec = Some(LeaseSpec {
                holder_identity: Some(config.identity.clone()),
                lease_duration_seconds: Some(duration_i32),
                acquire_time: Some(MicroTime(now_wall)),
                renew_time: Some(MicroTime(now_wall)),
                lease_transitions: Some(transitions),
                ..spec
            });
            return match api
                .replace(&config.lease_name, &PostParams::default(), &updated)
                .await
            {
                Ok(_) => StepOutcome::AcquiredOrRenewed,
                Err(err) => {
                    if is_conflict_or_not_found(&err) {
                        tracing::debug!(error = %err, lease = %config.lease_name, "lost race to acquire expired leader lease");
                        StepOutcome::ConflictOrReleased
                    } else {
                        tracing::warn!(error = %err, lease = %config.lease_name, "failed to acquire expired leader lease");
                        StepOutcome::TransientError
                    }
                }
            };
        }

        StepOutcome::PeerObserved {
            record: rec,
            observed_at,
        }
    }

    /// Executes a single acquire-or-renew step and returns the resulting
    /// leadership state.
    pub async fn step(&mut self) -> bool {
        let attempt_start = tokio::time::Instant::now();
        let now_wall = (self.clock)();
        let was_leader = self.currently_leader;

        let io_deadline = if was_leader {
            let deadline = self.renew_deadline_at.unwrap_or(attempt_start);
            if attempt_start >= deadline {
                self.set_lease_healthy(false);
                self.drop_leadership(true);
                return false;
            }
            deadline
        } else {
            attempt_start + self.renew_deadline
        };

        let prior_observed = if was_leader {
            None
        } else {
            self.observed.clone()
        };
        let io_res = tokio::time::timeout_at(
            io_deadline,
            Self::attempt_io(
                self.api.clone(),
                self.config.clone(),
                now_wall,
                prior_observed,
            ),
        )
        .await;

        let completed_at = tokio::time::Instant::now();
        let Ok(outcome) = io_res else {
            self.set_lease_healthy(false);
            if was_leader {
                tracing::warn!(lease = %self.config.lease_name, "leader lease renewal timed out at renew deadline");
                self.drop_leadership(true);
            } else {
                tracing::debug!(lease = %self.config.lease_name, "standby lease acquire attempt timed out");
            }
            return self.currently_leader;
        };

        // Enforce absolute monotonic deadline even on a late Ok(_) response.
        if was_leader && completed_at >= io_deadline {
            tracing::warn!(lease = %self.config.lease_name, "leader lease renewal completed past renew deadline; stepping down");
            self.set_lease_healthy(false);
            self.drop_leadership(true);
            return false;
        }
        if !was_leader
            && completed_at.saturating_duration_since(attempt_start) >= self.renew_deadline
        {
            tracing::debug!(lease = %self.config.lease_name, "rejecting stale standby acquire completed past renew deadline");
            self.set_lease_healthy(false);
            self.observed = None;
            return false;
        }

        match outcome {
            StepOutcome::AcquiredOrRenewed => {
                self.set_lease_healthy(true);
                self.renew_deadline_at = Some(attempt_start + self.renew_deadline);
                self.observed = None;
                self.set_leader(true);
            }
            StepOutcome::ConflictOrReleased => {
                self.set_lease_healthy(true);
                self.drop_leadership(true);
            }
            StepOutcome::EmptyHolder => {
                self.set_lease_healthy(true);
                self.drop_leadership(true);
            }
            StepOutcome::PeerObserved {
                record,
                observed_at,
            } => {
                self.set_lease_healthy(true);
                self.observed = Some((record, observed_at));
                self.renew_deadline_at = None;
                self.set_leader(false);
            }
            StepOutcome::TransientError => {
                self.set_lease_healthy(false);
                if !was_leader {
                    self.renew_deadline_at = None;
                }
            }
        }

        self.currently_leader
    }

    /// Best-effort release of the `Lease` on graceful shutdown. Clears
    /// `holderIdentity` and `renewTime` via `resourceVersion` CAS so a standby
    /// can acquire immediately without resetting `leaseTransitions`.
    pub async fn release(&mut self) {
        let had_leader = self.currently_leader;
        self.drop_leadership(true);
        if !had_leader {
            return;
        }
        let release_timeout = Duration::from_secs(self.config.retry_period_secs.clamp(1, 5));
        let api = self.api.clone();
        let lease_name = self.config.lease_name.clone();
        let identity = self.config.identity.clone();
        let res = tokio::time::timeout(release_timeout, async move {
            let Ok(Some(mut lease)) = api.get_opt(&lease_name).await else {
                return;
            };
            let spec = lease.spec.clone().unwrap_or_default();
            if spec.holder_identity.as_deref() != Some(identity.as_str()) {
                return;
            }
            lease.spec = Some(LeaseSpec {
                holder_identity: None,
                renew_time: None,
                ..spec
            });
            if let Err(err) = api.replace(&lease_name, &PostParams::default(), &lease).await {
                tracing::warn!(error = %err, lease = %lease_name, "best-effort leader lease release failed");
            }
        })
        .await;
        if res.is_err() {
            tracing::warn!(
                lease = %self.config.lease_name,
                timeout_secs = release_timeout.as_secs(),
                "best-effort leader lease release timed out"
            );
        }
    }

    /// Returns the next wake deadline for [`Self::run`], or `None` when the
    /// leader renewal deadline has already elapsed (dropping leadership and
    /// marking `lease_healthy = false`).
    fn next_run_wake_at(&mut self, now: tokio::time::Instant) -> Option<tokio::time::Instant> {
        let mut wake_at = now + self.retry_period;
        if self.currently_leader {
            match self.renew_deadline_at {
                Some(deadline) if now < deadline => {
                    wake_at = wake_at.min(deadline);
                }
                _ => {
                    self.set_lease_healthy(false);
                    self.drop_leadership(true);
                    return None;
                }
            }
        }
        Some(wake_at)
    }

    /// Runs the election loop until `shutdown` becomes `true`, then performs
    /// best-effort lease release.
    pub async fn run(mut self, mut shutdown: watch::Receiver<bool>) {
        loop {
            if *shutdown.borrow() {
                break;
            }
            let _ = self.step().await;
            if *shutdown.borrow() {
                break;
            }
            let Some(wake_at) = self.next_run_wake_at(tokio::time::Instant::now()) else {
                continue;
            };
            let sleep_fut = tokio::time::sleep_until(wake_at);
            let shutdown_fut = shutdown.changed();
            pin_mut!(sleep_fut, shutdown_fut);
            if matches!(
                future::select(sleep_fut, shutdown_fut).await,
                Either::Right(_)
            ) {
                break;
            }
        }
        self.release().await;
        self.set_lease_healthy(false);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use bytes::Bytes;
    use http::{Request, Response, StatusCode};
    use http_body_util::BodyExt;
    use kube::client::Body;
    use serde_json::{Value, json};
    use tower::service_fn;

    use super::*;

    struct MockLeaseApi {
        next_rv: u64,
        lease: Option<Value>,
        inject_error: Option<(StatusCode, &'static str)>,
        inject_write_error: Option<(StatusCode, &'static str)>,
        force_replace_conflict: bool,
        get_delay: Option<Duration>,
        write_delay: Option<Duration>,
    }

    impl MockLeaseApi {
        fn new() -> Self {
            Self {
                next_rv: 1,
                lease: None,
                inject_error: None,
                inject_write_error: None,
                force_replace_conflict: false,
                get_delay: None,
                write_delay: None,
            }
        }
    }

    fn json_response(status: StatusCode, value: Value) -> Response<Body> {
        Response::builder()
            .status(status)
            .header("content-type", "application/json")
            .body(Body::from(Bytes::from(value.to_string())))
            .expect("response")
    }

    fn status_response(code: u16, reason: &str) -> Response<Body> {
        json_response(
            StatusCode::from_u16(code).expect("code"),
            json!({
                "kind": "Status",
                "apiVersion": "v1",
                "status": "Failure",
                "reason": reason,
                "message": reason,
                "code": code,
            }),
        )
    }

    fn mock_client(state: Arc<Mutex<MockLeaseApi>>) -> kube::Client {
        let svc = service_fn(move |req: Request<Body>| {
            let state = Arc::clone(&state);
            async move {
                let method = req.method().as_str().to_string();
                let body_bytes = req
                    .into_body()
                    .collect()
                    .await
                    .expect("collect body")
                    .to_bytes();
                let delay = {
                    let mut st = state.lock().expect("lock");
                    match method.as_str() {
                        "GET" => st.get_delay.take(),
                        "POST" | "PUT" => st.write_delay.take(),
                        _ => None,
                    }
                };
                if let Some(d) = delay {
                    tokio::time::sleep(d).await;
                }
                let mut st = state.lock().expect("lock");
                if let Some((code, reason)) = st.inject_error.take() {
                    return Ok::<_, std::convert::Infallible>(status_response(
                        code.as_u16(),
                        reason,
                    ));
                }
                if matches!(method.as_str(), "POST" | "PUT")
                    && let Some((code, reason)) = st.inject_write_error.take()
                {
                    return Ok::<_, std::convert::Infallible>(status_response(
                        code.as_u16(),
                        reason,
                    ));
                }
                match method.as_str() {
                    "GET" => match st.lease.clone() {
                        Some(l) => Ok(json_response(StatusCode::OK, l)),
                        None => Ok(status_response(404, "NotFound")),
                    },
                    "POST" => {
                        if st.lease.is_some() {
                            return Ok(status_response(409, "AlreadyExists"));
                        }
                        let mut doc: Value = serde_json::from_slice(&body_bytes).expect("json");
                        let rv = st.next_rv.to_string();
                        st.next_rv += 1;
                        doc["metadata"]["resourceVersion"] = json!(rv);
                        st.lease = Some(doc.clone());
                        Ok(json_response(StatusCode::CREATED, doc))
                    }
                    "PUT" => {
                        if st.force_replace_conflict {
                            st.force_replace_conflict = false;
                            return Ok(status_response(409, "Conflict"));
                        }
                        let mut doc: Value = serde_json::from_slice(&body_bytes).expect("json");
                        let req_rv = doc["metadata"]["resourceVersion"].as_str();
                        let cur_rv = st
                            .lease
                            .as_ref()
                            .and_then(|l| l["metadata"]["resourceVersion"].as_str());
                        if st.lease.is_none() || req_rv != cur_rv {
                            return Ok(status_response(409, "Conflict"));
                        }
                        let rv = st.next_rv.to_string();
                        st.next_rv += 1;
                        doc["metadata"]["resourceVersion"] = json!(rv);
                        st.lease = Some(doc.clone());
                        Ok(json_response(StatusCode::OK, doc))
                    }
                    _ => Ok(status_response(405, "MethodNotAllowed")),
                }
            }
        });
        kube::Client::new(svc, "cupeler-system")
    }

    fn run_async<F: std::future::Future<Output = ()>>(fut: F) {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("rt");
        rt.block_on(fut);
    }

    fn ts(secs: i64) -> Timestamp {
        Timestamp::from_second(secs).expect("ts")
    }

    fn test_config(identity: &str) -> LeaderConfig {
        LeaderConfig {
            lease_name: "cupeler-leader".into(),
            lease_namespace: "cupeler-system".into(),
            identity: identity.into(),
            lease_duration_secs: 15,
            renew_deadline_secs: 10,
            retry_period_secs: 2,
        }
    }

    fn short_config(identity: &str) -> LeaderConfig {
        LeaderConfig {
            lease_name: "cupeler-leader".into(),
            lease_namespace: "cupeler-system".into(),
            identity: identity.into(),
            lease_duration_secs: 1,
            renew_deadline_secs: 1,
            retry_period_secs: 1,
        }
    }

    #[test]
    fn validates_leader_config() {
        assert!(test_config("pod-a").validate().is_ok());
        assert!(!default_lease_identity().is_empty());

        let mut bad = test_config("");
        assert!(bad.validate().is_err());

        bad = test_config("pod-a");
        bad.retry_period_secs = 0;
        assert!(bad.validate().is_err());

        bad = test_config("pod-a");
        bad.renew_deadline_secs = 2;
        assert!(bad.validate().is_err());

        bad = test_config("pod-a");
        bad.lease_duration_secs = 10;
        assert!(bad.validate().is_err());

        bad = test_config("pod-a");
        bad.lease_name = "  ".into();
        assert!(bad.validate().is_err());

        bad = test_config("pod-a");
        bad.lease_namespace = "".into();
        assert!(bad.validate().is_err());
    }

    #[test]
    fn acquire_renew_conflict_deadline_takeover_and_release() {
        run_async(async {
            let now = Arc::new(Mutex::new(ts(1_000)));
            let clock: TimestampClockFn = {
                let now = Arc::clone(&now);
                Arc::new(move || *now.lock().expect("clock"))
            };
            let state = Arc::new(Mutex::new(MockLeaseApi::new()));

            let mut pod_a = LeaseElector::with_clock_and_durations(
                mock_client(Arc::clone(&state)),
                short_config("pod-a"),
                Arc::clone(&clock),
                Duration::from_millis(180),
                Duration::from_millis(50),
            );
            let mut rx_a = pod_a.subscribe();

            // 1. Acquire new lease
            assert!(pod_a.step().await);
            assert!(pod_a.is_leader());
            assert!(*rx_a.borrow_and_update());
            let created = state.lock().expect("lock").lease.clone().expect("lease");
            assert_eq!(created["spec"]["holderIdentity"], "pod-a");
            assert_eq!(created["spec"]["leaseTransitions"], 0);

            // 2. Standby cannot acquire while active
            let mut pod_b = LeaseElector::with_clock_and_durations(
                mock_client(Arc::clone(&state)),
                short_config("pod-b"),
                Arc::clone(&clock),
                Duration::from_millis(180),
                Duration::from_millis(50),
            );
            assert!(!pod_b.step().await);
            assert!(!pod_b.is_leader());

            // 3. Renew advances renewTime
            *now.lock().expect("clock") = ts(1_004);
            assert!(pod_a.step().await);
            let renewed = state.lock().expect("lock").lease.clone().expect("lease");
            let renewed_ts: Timestamp = renewed["spec"]["renewTime"]
                .as_str()
                .expect("renewTime string")
                .parse()
                .expect("valid timestamp");
            assert_eq!(renewed_ts, ts(1_004));

            // 4. Transient error within monotonic renew deadline keeps leadership
            state.lock().expect("lock").inject_error =
                Some((StatusCode::INTERNAL_SERVER_ERROR, "InternalError"));
            assert!(pod_a.step().await);

            // 5. Past monotonic renew deadline, step() drops leadership locally without issuing I/O
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert!(!pod_a.step().await);
            assert!(!*rx_a.borrow_and_update());

            // 6. Standby must wait out full local monotonic lease_duration (1s) since last observed record
            assert!(!pod_b.step().await);
            tokio::time::sleep(Duration::from_millis(1_050)).await;
            assert!(pod_b.step().await);
            let taken = state.lock().expect("lock").lease.clone().expect("lease");
            assert_eq!(taken["spec"]["holderIdentity"], "pod-b");
            assert_eq!(taken["spec"]["leaseTransitions"], 1);

            // 7. 409 conflict on renew immediately steps down
            state.lock().expect("lock").force_replace_conflict = true;
            assert!(!pod_b.step().await);

            // Re-acquire (already held by us) and release on shutdown
            assert!(pod_b.step().await);
            pod_b.release().await;
            assert!(!pod_b.is_leader());
            let released = state.lock().expect("lock").lease.clone().expect("lease");
            assert!(released["spec"].get("holderIdentity").is_none());
            assert!(released["spec"].get("renewTime").is_none());
            assert_eq!(released["spec"]["leaseTransitions"], 1);

            // pod-a can immediately acquire released lease, incrementing leaseTransitions
            assert!(pod_a.step().await);
            assert!(pod_a.is_leader());
            let reacquired = state.lock().expect("lock").lease.clone().expect("lease");
            assert_eq!(reacquired["spec"]["leaseTransitions"], 2);
        });
    }

    #[test]
    fn clock_skew_never_steals_leadership_and_empty_holder_acquires_immediately() {
        run_async(async {
            let leader_wall = Arc::new(Mutex::new(ts(1_000)));
            let standby_wall = Arc::new(Mutex::new(ts(1_060))); // +60s wall-clock skew ahead of leader
            let leader_clock: TimestampClockFn = {
                let c = Arc::clone(&leader_wall);
                Arc::new(move || *c.lock().expect("leader clock"))
            };
            let standby_clock: TimestampClockFn = {
                let c = Arc::clone(&standby_wall);
                Arc::new(move || *c.lock().expect("standby clock"))
            };
            let state = Arc::new(Mutex::new(MockLeaseApi::new()));

            let mut leader = LeaseElector::with_clock_and_durations(
                mock_client(Arc::clone(&state)),
                short_config("leader"),
                leader_clock,
                Duration::from_millis(250),
                Duration::from_millis(50),
            );
            let mut standby = LeaseElector::with_clock_and_durations(
                mock_client(Arc::clone(&state)),
                short_config("standby"),
                standby_clock,
                Duration::from_millis(250),
                Duration::from_millis(50),
            );

            assert!(leader.step().await);
            // Standby sees leader's lease stamped 60s behind its own wall clock,
            // yet MUST NOT steal leadership while leader keeps renewing.
            for i in 1..=6 {
                *leader_wall.lock().expect("clock") = ts(1_000 + i);
                *standby_wall.lock().expect("clock") = ts(1_060 + i);
                assert!(leader.step().await);
                assert!(
                    !standby.step().await,
                    "standby must not steal leadership despite +60s wall-clock skew (iter {i})"
                );
                tokio::time::sleep(Duration::from_millis(220)).await;
            }

            // Once leader stops renewing, standby still waits local monotonic lease_duration (1s)
            assert!(!standby.step().await);
            tokio::time::sleep(Duration::from_millis(1_050)).await;
            assert!(standby.step().await);
            assert!(standby.is_leader());

            // Expired former leader drops locally first; explicit empty holderIdentity
            // is then acquirable immediately without waiting.
            assert!(!leader.step().await);
            {
                let mut st = state.lock().expect("lock");
                if let Some(ref mut l) = st.lease {
                    l["spec"]["holderIdentity"] = json!("");
                }
            }
            assert!(leader.step().await);
            assert!(leader.is_leader());
        });
    }

    #[test]
    fn blocked_get_delayed_put_stale_acquire_and_bounded_run_sleep() {
        run_async(async {
            let now = Arc::new(Mutex::new(ts(2_000)));
            let clock: TimestampClockFn = {
                let now = Arc::clone(&now);
                Arc::new(move || *now.lock().expect("clock"))
            };
            let state = Arc::new(Mutex::new(MockLeaseApi::new()));

            let mut leader = LeaseElector::with_clock_and_durations(
                mock_client(Arc::clone(&state)),
                short_config("pod-a"),
                Arc::clone(&clock),
                Duration::from_millis(150),
                Duration::from_millis(500),
            );
            let mut leader_rx = leader.subscribe();

            // Acquire initially
            assert!(leader.step().await);
            assert!(leader.is_leader());

            // 1. Blocked GET exceeding renew_deadline drops leadership before peer lease expires (1s)
            state.lock().expect("lock").get_delay = Some(Duration::from_millis(300));
            let t0 = tokio::time::Instant::now();
            assert!(!leader.step().await);
            let elapsed = t0.elapsed();
            assert!(
                elapsed < Duration::from_millis(280),
                "step should abort at renew_deadline, took {elapsed:?}"
            );
            assert!(!leader.is_leader());
            assert!(!*leader_rx.borrow_and_update());

            // 2. Delayed PUT exceeding renew_deadline drops leadership promptly
            assert!(leader.step().await);
            state.lock().expect("lock").write_delay = Some(Duration::from_millis(300));
            let t1 = tokio::time::Instant::now();
            assert!(!leader.step().await);
            let elapsed = t1.elapsed();
            assert!(
                elapsed < Duration::from_millis(280),
                "step should abort delayed PUT at renew_deadline, took {elapsed:?}"
            );
            assert!(!leader.is_leader());

            // 3. Standby acquire with delayed POST/PUT must NOT publish stale leadership
            let mut standby = LeaseElector::with_clock_and_durations(
                mock_client(Arc::clone(&state)),
                short_config("pod-b"),
                Arc::clone(&clock),
                Duration::from_millis(150),
                Duration::from_millis(500),
            );
            let mut standby_rx = standby.subscribe();
            {
                let mut st = state.lock().expect("lock");
                st.lease = None;
                st.write_delay = Some(Duration::from_millis(300));
            }
            assert!(!standby.step().await);
            assert!(!standby.is_leader());
            assert!(!*standby_rx.borrow_and_update());

            // 4. run() bounds sleep to min(now + retry_period, renew_deadline_at)
            //    so leadership drops at ~150ms even when retry_period is 500ms.
            let runner = LeaseElector::with_clock_and_durations(
                mock_client(Arc::clone(&state)),
                short_config("pod-c"),
                clock,
                Duration::from_millis(150),
                Duration::from_millis(500),
            );
            let mut runner_rx = runner.subscribe();
            let (stop_tx, stop_rx) = watch::channel(false);
            let task = tokio::spawn(runner.run(stop_rx));

            // Wait to acquire
            tokio::time::timeout(Duration::from_millis(500), async {
                while !*runner_rx.borrow_and_update() {
                    runner_rx.changed().await.expect("rx");
                }
            })
            .await
            .expect("acquired");

            // Inject 500 error so next step cannot renew; watch should drop at ~150ms
            // (well before the 500ms retry_period!).
            state.lock().expect("lock").inject_error =
                Some((StatusCode::INTERNAL_SERVER_ERROR, "boom"));
            let drop_start = tokio::time::Instant::now();
            tokio::time::timeout(Duration::from_millis(400), async {
                while *runner_rx.borrow_and_update() {
                    runner_rx.changed().await.expect("rx");
                }
            })
            .await
            .expect("leadership should drop at renew_deadline, not wait for retry_period");
            let drop_elapsed = drop_start.elapsed();
            assert!(
                drop_elapsed < Duration::from_millis(350),
                "run() dropped leadership too slowly: {drop_elapsed:?}"
            );

            let _ = stop_tx.send(true);
            task.await.expect("join");
        });
    }

    #[test]
    fn release_times_out_on_hung_apiserver_and_clears_leadership() {
        run_async(async {
            let now = Arc::new(Mutex::new(ts(3_000)));
            let clock: TimestampClockFn = {
                let now = Arc::clone(&now);
                Arc::new(move || *now.lock().expect("clock"))
            };
            let state = Arc::new(Mutex::new(MockLeaseApi::new()));

            let mut elector = LeaseElector::with_clock_and_durations(
                mock_client(Arc::clone(&state)),
                short_config("pod-hung"),
                clock,
                Duration::from_millis(200),
                Duration::from_millis(50),
            );
            let mut leader_rx = elector.subscribe();

            assert!(elector.step().await);
            assert!(elector.is_leader());
            assert!(*leader_rx.borrow_and_update());

            // Simulate a hung apiserver on release()'s GET call.
            state.lock().expect("lock").get_delay = Some(Duration::from_secs(30));
            let t0 = tokio::time::Instant::now();
            elector.release().await;
            let elapsed = t0.elapsed();

            assert!(!elector.is_leader());
            assert!(!*leader_rx.borrow_and_update());
            // retry_period_secs == 1 -> timeout clamped to 1s.
            assert!(
                elapsed < Duration::from_secs(3),
                "release() should time out promptly, took {elapsed:?}"
            );
        });
    }

    #[test]
    fn lease_healthy_tracks_polls_errors_and_shutdown() {
        run_async(async {
            let now = Arc::new(Mutex::new(ts(4_000)));
            let clock: TimestampClockFn = {
                let now = Arc::clone(&now);
                Arc::new(move || *now.lock().expect("clock"))
            };
            let state = Arc::new(Mutex::new(MockLeaseApi::new()));
            let mut leader = LeaseElector::with_clock_and_durations(
                mock_client(Arc::clone(&state)),
                short_config("leader"),
                Arc::clone(&clock),
                Duration::from_millis(200),
                Duration::from_millis(50),
            );
            assert!(leader.step().await);

            let standby = LeaseElector::with_clock_and_durations(
                mock_client(Arc::clone(&state)),
                short_config("standby"),
                clock,
                Duration::from_millis(200),
                Duration::from_millis(50),
            );
            let mut healthy_rx = standby.subscribe_lease_healthy();
            assert!(!*healthy_rx.borrow());

            let (stop_tx, stop_rx) = watch::channel(false);
            let task = tokio::spawn(standby.run(stop_rx));

            // Standby observes peer lease -> lease_healthy becomes true.
            tokio::time::timeout(Duration::from_millis(500), async {
                while !*healthy_rx.borrow_and_update() {
                    healthy_rx.changed().await.expect("rx");
                }
            })
            .await
            .expect("standby lease_healthy should flip true after PeerObserved");

            // Transient API error -> lease_healthy becomes false.
            state.lock().expect("lock").inject_error =
                Some((StatusCode::INTERNAL_SERVER_ERROR, "boom"));
            tokio::time::timeout(Duration::from_millis(500), async {
                while *healthy_rx.borrow_and_update() {
                    healthy_rx.changed().await.expect("rx");
                }
            })
            .await
            .expect("lease_healthy should flip false on transient error");

            // Next successful poll recovers lease_healthy -> true.
            tokio::time::timeout(Duration::from_millis(500), async {
                while !*healthy_rx.borrow_and_update() {
                    healthy_rx.changed().await.expect("rx");
                }
            })
            .await
            .expect("lease_healthy should recover on next successful poll");

            // Shutdown clears lease_healthy -> false.
            let _ = stop_tx.send(true);
            task.await.expect("join");
            assert!(!*healthy_rx.borrow_and_update());
        });
    }

    #[test]
    fn default_lease_identity_same_hostname_elects_single_leader() {
        run_async(async {
            let env = |key: &str| (key == "HOSTNAME").then(|| "shared-host".to_string());
            let id_a = default_lease_identity_from_env(env);
            let id_b = default_lease_identity_from_env(env);
            assert!(id_a.starts_with("shared-host-"), "got {id_a}");
            assert!(id_b.starts_with("shared-host-"), "got {id_b}");
            assert_ne!(id_a, id_b);

            let now = Arc::new(Mutex::new(ts(5_000)));
            let clock: TimestampClockFn = {
                let now = Arc::clone(&now);
                Arc::new(move || *now.lock().expect("clock"))
            };
            let state = Arc::new(Mutex::new(MockLeaseApi::new()));

            let mut elector_a = LeaseElector::with_clock_and_durations(
                mock_client(Arc::clone(&state)),
                short_config(&id_a),
                Arc::clone(&clock),
                Duration::from_millis(200),
                Duration::from_millis(50),
            );
            let mut elector_b = LeaseElector::with_clock_and_durations(
                mock_client(Arc::clone(&state)),
                short_config(&id_b),
                clock,
                Duration::from_millis(200),
                Duration::from_millis(50),
            );

            let a_leader = elector_a.step().await;
            let b_leader = elector_b.step().await;
            assert!(a_leader, "first elector should acquire the lease");
            assert!(
                !b_leader,
                "second elector with same HOSTNAME must remain standby"
            );
            assert!(elector_a.is_leader());
            assert!(!elector_b.is_leader());
            let holder = state
                .lock()
                .expect("lock")
                .lease
                .as_ref()
                .and_then(|l| l["spec"]["holderIdentity"].as_str())
                .map(str::to_string);
            assert_eq!(holder.as_deref(), Some(id_a.as_str()));
        });
    }

    #[test]
    fn takeover_replace_forbidden_and_server_error_mark_lease_unhealthy() {
        run_async(async {
            let now = Arc::new(Mutex::new(ts(6_000)));
            let clock: TimestampClockFn = {
                let now = Arc::clone(&now);
                Arc::new(move || *now.lock().expect("clock"))
            };
            let state = Arc::new(Mutex::new(MockLeaseApi::new()));

            let mut elector = LeaseElector::with_clock_and_durations(
                mock_client(Arc::clone(&state)),
                short_config("contender"),
                clock,
                Duration::from_millis(200),
                Duration::from_millis(50),
            );
            let healthy_rx = elector.subscribe_lease_healthy();

            // --- Empty-holder takeover errors: PUT 403 and PUT 500 ---
            state.lock().expect("lock").lease = Some(json!({
                "apiVersion": "coordination.k8s.io/v1",
                "kind": "Lease",
                "metadata": {
                    "name": "cupeler-leader",
                    "namespace": "cupeler-system",
                    "resourceVersion": "1"
                },
                "spec": {
                    "holderIdentity": "",
                    "leaseDurationSeconds": 1,
                    "leaseTransitions": 1
                }
            }));

            for (code, reason) in [
                (StatusCode::FORBIDDEN, "Forbidden"),
                (StatusCode::INTERNAL_SERVER_ERROR, "InternalError"),
            ] {
                state.lock().expect("lock").inject_write_error = Some((code, reason));
                assert!(!elector.step().await);
                assert!(
                    !*healthy_rx.borrow(),
                    "empty-holder PUT {code} must mark lease_healthy=false"
                );
                // Recovery on next successful poll (conflict still counts as healthy API poll).
                state.lock().expect("lock").force_replace_conflict = true;
                assert!(!elector.step().await);
                assert!(
                    *healthy_rx.borrow(),
                    "subsequent 409 poll must restore lease_healthy=true"
                );
            }

            // --- Expired-holder takeover errors: PUT 403 and PUT 500 ---
            state.lock().expect("lock").lease = Some(json!({
                "apiVersion": "coordination.k8s.io/v1",
                "kind": "Lease",
                "metadata": {
                    "name": "cupeler-leader",
                    "namespace": "cupeler-system",
                    "resourceVersion": "2"
                },
                "spec": {
                    "holderIdentity": "stale-holder",
                    "leaseDurationSeconds": 1,
                    "leaseTransitions": 2
                }
            }));

            for (code, reason) in [
                (StatusCode::FORBIDDEN, "Forbidden"),
                (StatusCode::INTERNAL_SERVER_ERROR, "InternalError"),
            ] {
                // Observe peer lease and wait out local monotonic leaseDurationSeconds (1s)
                // (409 ConflictOrReleased clears prior_observed as required).
                assert!(!elector.step().await);
                assert!(*healthy_rx.borrow());
                tokio::time::sleep(Duration::from_millis(1_050)).await;

                state.lock().expect("lock").inject_write_error = Some((code, reason));
                assert!(!elector.step().await);
                assert!(
                    state.lock().expect("lock").inject_write_error.is_none(),
                    "expired-holder PUT {code} must have been dispatched"
                );
                assert!(
                    !*healthy_rx.borrow(),
                    "expired-holder PUT {code} must mark lease_healthy=false"
                );
                // Recovery on next successful poll (409 conflict is healthy).
                state.lock().expect("lock").force_replace_conflict = true;
                assert!(!elector.step().await);
                assert!(
                    *healthy_rx.borrow(),
                    "subsequent 409 poll after expired-holder {code} must restore lease_healthy=true"
                );
            }
        });
    }

    #[test]
    fn epoch_slot_revoked_synchronously_on_step_down_and_drop() {
        run_async(async {
            let now = Arc::new(Mutex::new(ts(7_000)));
            let clock: TimestampClockFn = {
                let now = Arc::clone(&now);
                Arc::new(move || *now.lock().expect("clock"))
            };
            let state = Arc::new(Mutex::new(MockLeaseApi::new()));
            let slot = ActiveEpochSlot::new();

            let mut elector = LeaseElector::with_clock_and_durations(
                mock_client(Arc::clone(&state)),
                short_config("pod-slot"),
                clock,
                Duration::from_millis(200),
                Duration::from_millis(50),
            )
            .with_epoch_slot(slot.clone());

            assert!(elector.step().await);
            let epoch1 = crate::runtime::LeadershipEpoch::new();
            slot.set(epoch1.clone());
            assert!(slot.is_active());
            assert!(epoch1.is_active());

            // 409 conflict on renew synchronously revokes both slot and epoch token.
            state.lock().expect("lock").force_replace_conflict = true;
            assert!(!elector.step().await);
            assert!(!slot.is_active());
            assert!(!epoch1.is_active());

            // Dropping the elector also synchronously revokes the slot.
            assert!(elector.step().await);
            let epoch2 = crate::runtime::LeadershipEpoch::new();
            slot.set(epoch2.clone());
            assert!(slot.is_active());
            drop(elector);
            assert!(!slot.is_active());
            assert!(!epoch2.is_active());
        });
    }

    #[test]
    fn run_deadline_overrun_marks_lease_unhealthy_and_drops_leadership() {
        run_async(async {
            let now = Arc::new(Mutex::new(ts(8_000)));
            let clock: TimestampClockFn = {
                let now = Arc::clone(&now);
                Arc::new(move || *now.lock().expect("clock"))
            };
            let state = Arc::new(Mutex::new(MockLeaseApi::new()));
            let slot = ActiveEpochSlot::new();

            let mut elector = LeaseElector::with_clock_and_durations(
                mock_client(Arc::clone(&state)),
                short_config("pod-overrun"),
                clock,
                Duration::from_millis(200),
                Duration::from_millis(50),
            )
            .with_epoch_slot(slot.clone());
            let mut leader_rx = elector.subscribe();
            let mut healthy_rx = elector.subscribe_lease_healthy();

            assert!(elector.step().await);
            assert!(elector.is_leader());
            assert!(*leader_rx.borrow_and_update());
            assert!(*healthy_rx.borrow_and_update());
            let epoch1 = crate::runtime::LeadershipEpoch::new();
            slot.set(epoch1.clone());

            // Simulate now >= renew_deadline_at in run()'s post-step check.
            let past_deadline = elector.renew_deadline_at.expect("renew_deadline_at set");
            assert!(elector.next_run_wake_at(past_deadline).is_none());
            assert!(!elector.is_leader());
            assert!(!*leader_rx.borrow_and_update());
            assert!(!*healthy_rx.borrow_and_update());
            assert!(!slot.is_active());
            assert!(!epoch1.is_active());

            // Missing renew_deadline_at while still marked leader also fails closed.
            assert!(elector.step().await);
            assert!(*healthy_rx.borrow_and_update());
            elector.renew_deadline_at = None;
            assert!(
                elector
                    .next_run_wake_at(tokio::time::Instant::now())
                    .is_none()
            );
            assert!(!elector.is_leader());
            assert!(!*healthy_rx.borrow_and_update());
        });
    }
}
