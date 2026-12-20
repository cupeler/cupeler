//! `coordination.k8s.io/v1` `Lease` leader election with optimistic
//! concurrency (`resourceVersion` CAS), fail-closed renewal deadlines, and
//! best-effort release on graceful shutdown.

use std::sync::Arc;
use std::time::Duration;

use futures::future::{self, Either};
use futures::pin_mut;
use k8s_openapi::api::coordination::v1::{Lease, LeaseSpec};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{MicroTime, ObjectMeta};
use k8s_openapi::jiff::Timestamp;
use kube::api::{Api, PostParams};
use tokio::sync::watch;

/// Wall-clock source returning a [`Timestamp`] (injectable for deterministic tests).
pub type TimestampClockFn = Arc<dyn Fn() -> Timestamp + Send + Sync>;

/// Resolves the default leader-election holder identity:
/// `POD_NAME` -> `HOSTNAME` -> OS hostname -> `cupeler-<pid>`.
#[must_use]
pub fn default_lease_identity() -> String {
    if let Ok(val) = std::env::var("POD_NAME")
        && !val.trim().is_empty()
    {
        return val.trim().to_string();
    }
    if let Ok(val) = std::env::var("HOSTNAME")
        && !val.trim().is_empty()
    {
        return val.trim().to_string();
    }
    if let Ok(host) = hostname::get() {
        let s = host.to_string_lossy();
        if !s.trim().is_empty() {
            return s.trim().to_string();
        }
    }
    format!("cupeler-{}", std::process::id())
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

fn lease_is_expired(spec: &LeaseSpec, now: Timestamp, default_duration_secs: u64) -> bool {
    let holder = spec.holder_identity.as_deref().unwrap_or("");
    if holder.is_empty() {
        return true;
    }
    let Some(renew_time) = spec.renew_time.as_ref().or(spec.acquire_time.as_ref()) else {
        return true;
    };
    let duration_secs = spec
        .lease_duration_seconds
        .and_then(|d| if d > 0 { u64::try_from(d).ok() } else { None })
        .unwrap_or(default_duration_secs);
    let duration_ms = i128::from(duration_secs) * 1000;
    let elapsed_ms = i128::from(now.as_millisecond()) - i128::from(renew_time.0.as_millisecond());
    elapsed_ms >= duration_ms
}

/// Leader elector over a Kubernetes `coordination.k8s.io/v1` `Lease`.
pub struct LeaseElector {
    config: LeaderConfig,
    api: Api<Lease>,
    clock: TimestampClockFn,
    leader_tx: watch::Sender<bool>,
    last_renewed: Option<Timestamp>,
    currently_leader: bool,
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
        let api = Api::namespaced(client, &config.lease_namespace);
        let (leader_tx, _rx) = watch::channel(false);
        Self {
            config,
            api,
            clock,
            leader_tx,
            last_renewed: None,
            currently_leader: false,
        }
    }

    /// Subscribes to leadership state transitions (`true` when elected).
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<bool> {
        self.leader_tx.subscribe()
    }

    /// Returns whether this elector currently holds the lease.
    #[must_use]
    pub fn is_leader(&self) -> bool {
        self.currently_leader
    }

    fn set_leader(&mut self, leader: bool) {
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
                tracing::warn!(
                    lease = %self.config.lease_name,
                    namespace = %self.config.lease_namespace,
                    identity = %self.config.identity,
                    "lost or released leader lease"
                );
            }
        }
    }

    fn check_renew_deadline(&mut self, now: Timestamp) {
        if !self.currently_leader {
            return;
        }
        let deadline_ms = i128::from(self.config.renew_deadline_secs) * 1000;
        let expired = match self.last_renewed {
            None => true,
            Some(last) => {
                i128::from(now.as_millisecond()) - i128::from(last.as_millisecond()) >= deadline_ms
            }
        };
        if expired {
            self.last_renewed = None;
            self.set_leader(false);
        }
    }

    /// Executes a single acquire-or-renew step and returns the resulting
    /// leadership state.
    pub async fn step(&mut self) -> bool {
        let now = (self.clock)();
        let duration_i32 = i32::try_from(self.config.lease_duration_secs).unwrap_or(i32::MAX);

        let existing = match self.api.get_opt(&self.config.lease_name).await {
            Ok(opt) => opt,
            Err(err) => {
                tracing::warn!(error = %err, lease = %self.config.lease_name, "failed to get leader lease");
                self.check_renew_deadline(now);
                return self.currently_leader;
            }
        };

        let Some(lease) = existing else {
            // Lease does not exist yet: attempt create-if-missing.
            let fresh = Lease {
                metadata: ObjectMeta {
                    name: Some(self.config.lease_name.clone()),
                    namespace: Some(self.config.lease_namespace.clone()),
                    ..ObjectMeta::default()
                },
                spec: Some(LeaseSpec {
                    holder_identity: Some(self.config.identity.clone()),
                    lease_duration_seconds: Some(duration_i32),
                    acquire_time: Some(MicroTime(now)),
                    renew_time: Some(MicroTime(now)),
                    lease_transitions: Some(0),
                    ..LeaseSpec::default()
                }),
            };
            match self.api.create(&PostParams::default(), &fresh).await {
                Ok(_) => {
                    self.last_renewed = Some(now);
                    self.set_leader(true);
                }
                Err(err) => {
                    tracing::debug!(error = %err, lease = %self.config.lease_name, "failed to create leader lease");
                    if is_conflict_or_not_found(&err) {
                        self.last_renewed = None;
                        self.set_leader(false);
                    } else {
                        self.check_renew_deadline(now);
                    }
                }
            }
            return self.currently_leader;
        };

        let spec = lease.spec.clone().unwrap_or_default();
        let holder = spec.holder_identity.as_deref().unwrap_or("");
        let held_by_us = holder == self.config.identity;

        if held_by_us {
            let mut updated = lease;
            let acquire_time = spec.acquire_time.or(Some(MicroTime(now)));
            updated.spec = Some(LeaseSpec {
                holder_identity: Some(self.config.identity.clone()),
                lease_duration_seconds: Some(duration_i32),
                acquire_time,
                renew_time: Some(MicroTime(now)),
                lease_transitions: spec.lease_transitions,
                ..spec
            });
            match self
                .api
                .replace(&self.config.lease_name, &PostParams::default(), &updated)
                .await
            {
                Ok(_) => {
                    self.last_renewed = Some(now);
                    self.set_leader(true);
                }
                Err(err) => {
                    tracing::warn!(error = %err, lease = %self.config.lease_name, "failed to renew leader lease");
                    if is_conflict_or_not_found(&err) {
                        self.last_renewed = None;
                        self.set_leader(false);
                    } else {
                        self.check_renew_deadline(now);
                    }
                }
            }
            return self.currently_leader;
        }

        if lease_is_expired(&spec, now, self.config.lease_duration_secs) {
            let transitions = spec.lease_transitions.unwrap_or(0).saturating_add(1);
            let mut updated = lease;
            updated.spec = Some(LeaseSpec {
                holder_identity: Some(self.config.identity.clone()),
                lease_duration_seconds: Some(duration_i32),
                acquire_time: Some(MicroTime(now)),
                renew_time: Some(MicroTime(now)),
                lease_transitions: Some(transitions),
                ..spec
            });
            match self
                .api
                .replace(&self.config.lease_name, &PostParams::default(), &updated)
                .await
            {
                Ok(_) => {
                    self.last_renewed = Some(now);
                    self.set_leader(true);
                }
                Err(err) => {
                    tracing::debug!(error = %err, lease = %self.config.lease_name, "lost race to acquire expired leader lease");
                    self.last_renewed = None;
                    self.set_leader(false);
                }
            }
        } else {
            // Lease actively held by another identity.
            self.last_renewed = None;
            self.set_leader(false);
        }

        self.currently_leader
    }

    /// Best-effort release of the `Lease` on graceful shutdown. Clears
    /// `holderIdentity` and `renewTime` via `resourceVersion` CAS so a standby
    /// can acquire immediately without resetting `leaseTransitions`.
    pub async fn release(&mut self) {
        let had_leader = self.currently_leader;
        self.last_renewed = None;
        self.set_leader(false);
        if !had_leader {
            return;
        }
        let Ok(Some(mut lease)) = self.api.get_opt(&self.config.lease_name).await else {
            return;
        };
        let spec = lease.spec.clone().unwrap_or_default();
        if spec.holder_identity.as_deref() != Some(self.config.identity.as_str()) {
            return;
        }
        lease.spec = Some(LeaseSpec {
            holder_identity: None,
            renew_time: None,
            ..spec
        });
        if let Err(err) = self
            .api
            .replace(&self.config.lease_name, &PostParams::default(), &lease)
            .await
        {
            tracing::warn!(error = %err, lease = %self.config.lease_name, "best-effort leader lease release failed");
        }
    }

    /// Runs the election loop until `shutdown` becomes `true`, then performs
    /// best-effort lease release.
    pub async fn run(mut self, mut shutdown: watch::Receiver<bool>) {
        let period = Duration::from_secs(self.config.retry_period_secs.max(1));
        loop {
            if *shutdown.borrow() {
                break;
            }
            let _ = self.step().await;
            if *shutdown.borrow() {
                break;
            }
            let sleep_fut = tokio::time::sleep(period);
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
        force_replace_conflict: bool,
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
                let mut st = state.lock().expect("lock");
                if let Some((code, reason)) = st.inject_error.take() {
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
            let state = Arc::new(Mutex::new(MockLeaseApi {
                next_rv: 1,
                lease: None,
                inject_error: None,
                force_replace_conflict: false,
            }));

            let mut pod_a = LeaseElector::with_clock(
                mock_client(Arc::clone(&state)),
                test_config("pod-a"),
                Arc::clone(&clock),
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
            let mut pod_b = LeaseElector::with_clock(
                mock_client(Arc::clone(&state)),
                test_config("pod-b"),
                Arc::clone(&clock),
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

            // 4. Transient error within deadline keeps leadership
            state.lock().expect("lock").inject_error =
                Some((StatusCode::INTERNAL_SERVER_ERROR, "InternalError"));
            *now.lock().expect("clock") = ts(1_008);
            assert!(pod_a.step().await);

            // 5. Transient error past renew deadline loses leadership fail-closed
            state.lock().expect("lock").inject_error =
                Some((StatusCode::INTERNAL_SERVER_ERROR, "InternalError"));
            *now.lock().expect("clock") = ts(1_015);
            assert!(!pod_a.step().await);
            assert!(!*rx_a.borrow_and_update());

            // 6. Expired lease acquired by pod-b, incrementing leaseTransitions
            *now.lock().expect("clock") = ts(1_020);
            assert!(pod_b.step().await);
            let taken = state.lock().expect("lock").lease.clone().expect("lease");
            assert_eq!(taken["spec"]["holderIdentity"], "pod-b");
            assert_eq!(taken["spec"]["leaseTransitions"], 1);

            // 7. 409 conflict on renew immediately steps down
            state.lock().expect("lock").force_replace_conflict = true;
            *now.lock().expect("clock") = ts(1_022);
            assert!(!pod_b.step().await);

            // Re-acquire and release on shutdown
            *now.lock().expect("clock") = ts(1_040);
            assert!(pod_b.step().await);
            pod_b.release().await;
            assert!(!pod_b.is_leader());
            let released = state.lock().expect("lock").lease.clone().expect("lease");
            assert!(released["spec"].get("holderIdentity").is_none());
            assert!(released["spec"].get("renewTime").is_none());
            assert_eq!(released["spec"]["leaseTransitions"], 1);

            // pod-a can immediately acquire released lease, incrementing leaseTransitions
            *now.lock().expect("clock") = ts(1_041);
            assert!(pod_a.step().await);
            assert!(pod_a.is_leader());
            let reacquired = state.lock().expect("lock").lease.clone().expect("lease");
            assert_eq!(reacquired["spec"]["leaseTransitions"], 2);
        });
    }
}
