//! Client-side leadership epoch tokens, RAII guards, and `kube::Client`
//! write-gating middleware.
//!
//! # Scope & Limits
//!
//! [`epoch_guarded_kube_client`] checks [`ActiveEpochSlot::is_active`]
//! immediately before dispatching mutating HTTP methods (`POST`, `PUT`,
//! `PATCH`, `DELETE`). This **narrows** the stale-leader window after local
//! leadership loss, but it is **client-side write-gating, not server-side
//! fencing**: a request that passes the check can still reach `kube-apiserver`
//! after lease handover (e.g., following a GC pause or network delay) because
//! `kube-apiserver` does not validate lease epochs. Optimistic concurrency
//! (`resourceVersion` / `uid` / `generation` preconditions) remains the true
//! server-side defense against stale writes.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use thiserror::Error;

/// Error returned by the per-request HTTP dispatch guard when leadership has
/// been revoked before a mutating Kubernetes request leaves the process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("leadership lost")]
pub struct LeadershipLostError;

/// Returns `true` if `err` was produced by [`epoch_guarded_kube_client`]
/// rejecting a mutating request after leadership loss.
#[must_use]
pub fn is_leadership_lost(err: &kube::Error) -> bool {
    matches!(err, kube::Error::Service(inner) if inner.is::<LeadershipLostError>())
}

/// Revocable per-epoch leadership token shared across queued and in-flight
/// reconciliations.
#[derive(Clone, Debug)]
pub struct LeadershipEpoch {
    active: Arc<AtomicBool>,
}

impl LeadershipEpoch {
    /// Creates a new active [`LeadershipEpoch`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            active: Arc::new(AtomicBool::new(true)),
        }
    }

    /// Returns `true` while this epoch has not been revoked.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    /// Permanently revokes this epoch.
    pub fn revoke(&self) {
        self.active.store(false, Ordering::Release);
    }

    fn same_token(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.active, &other.active)
    }
}

impl Default for LeadershipEpoch {
    fn default() -> Self {
        Self::new()
    }
}

/// Shared slot holding the currently active [`LeadershipEpoch`], cleared
/// synchronously as soon as the leader elector loses or releases leadership.
#[derive(Clone, Default, Debug)]
pub struct ActiveEpochSlot {
    current: Arc<std::sync::Mutex<Option<LeadershipEpoch>>>,
}

impl ActiveEpochSlot {
    /// Creates an empty (inactive) [`ActiveEpochSlot`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Installs `epoch` as the active epoch, revoking any displaced prior epoch.
    pub fn set(&self, epoch: LeadershipEpoch) {
        let mut guard = self.current.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(prev) = guard.replace(epoch) {
            prev.revoke();
        }
    }

    /// Creates a fresh active [`LeadershipEpoch`], installs it in the slot, and
    /// returns a clone of the token.
    #[must_use]
    pub fn activate_new(&self) -> LeadershipEpoch {
        let epoch = LeadershipEpoch::new();
        self.set(epoch.clone());
        epoch
    }

    /// Activates a new epoch and returns an RAII [`EpochGuard`] that revokes
    /// the epoch when dropped.
    pub fn enter(&self) -> EpochGuard {
        let epoch = self.activate_new();
        EpochGuard {
            slot: self.clone(),
            epoch,
        }
    }

    /// Revokes and clears the currently installed epoch, if any.
    pub fn revoke_and_clear(&self) {
        let mut guard = self.current.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(epoch) = guard.take() {
            epoch.revoke();
        }
    }

    /// Clears the slot only if it still holds `expected`, and always revokes
    /// `expected`.
    fn revoke_if_current(&self, expected: &LeadershipEpoch) {
        expected.revoke();
        let mut guard = self.current.lock().unwrap_or_else(|e| e.into_inner());
        if guard.as_ref().is_some_and(|cur| cur.same_token(expected)) {
            guard.take();
        }
    }

    /// Returns a clone of the currently installed epoch, if any.
    #[must_use]
    pub fn current(&self) -> Option<LeadershipEpoch> {
        let guard = self.current.lock().unwrap_or_else(|e| e.into_inner());
        guard.clone()
    }

    /// Returns `true` if an unrevoked epoch is currently installed.
    #[must_use]
    pub fn is_active(&self) -> bool {
        let guard = self.current.lock().unwrap_or_else(|e| e.into_inner());
        guard.as_ref().is_some_and(LeadershipEpoch::is_active)
    }

    /// Wraps `client` with [`epoch_guarded_kube_client`] bound to this slot.
    #[must_use]
    pub fn guard_client(&self, client: kube::Client) -> kube::Client {
        epoch_guarded_kube_client(client, self.clone())
    }
}

/// RAII guard for a single installed [`LeadershipEpoch`]. Dropping the guard
/// revokes its epoch and clears the [`ActiveEpochSlot`] if this guard's epoch
/// is still current.
#[must_use = "dropping EpochGuard immediately revokes the leadership epoch"]
pub struct EpochGuard {
    slot: ActiveEpochSlot,
    epoch: LeadershipEpoch,
}

impl EpochGuard {
    /// Returns a reference to the guarded [`LeadershipEpoch`].
    #[must_use]
    pub fn epoch(&self) -> &LeadershipEpoch {
        &self.epoch
    }

    /// Returns `true` if this guard's epoch is still active.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.epoch.is_active()
    }

    /// Explicitly revokes this guard's epoch and clears it from the slot if
    /// still current.
    pub fn revoke(&self) {
        self.slot.revoke_if_current(&self.epoch);
    }
}

impl Drop for EpochGuard {
    fn drop(&mut self) {
        self.slot.revoke_if_current(&self.epoch);
    }
}

/// Wraps a `kube::Client` so every non-read HTTP request checks `epoch_slot`
/// immediately before leaving the process. On an inactive epoch, returns
/// `kube::Error::Service(Box<LeadershipLostError>)` without touching the
/// underlying transport.
///
/// Read-only methods (`GET`, `HEAD`, `OPTIONS`) pass through unconditionally so
/// reflectors and diagnostics remain usable on standbys.
///
/// This is **client-side write-gating, not server-side fencing**; combine it
/// with optimistic concurrency preconditions (`resourceVersion`, `uid`,
/// `generation`) on mutating Kubernetes writes.
#[must_use]
pub fn epoch_guarded_kube_client(
    client: kube::Client,
    epoch_slot: ActiveEpochSlot,
) -> kube::Client {
    let default_ns = client.default_namespace().to_string();
    let svc = tower::service_fn(move |req: http::Request<kube::client::Body>| {
        let client = client.clone();
        let epoch_slot = epoch_slot.clone();
        async move {
            if !matches!(
                *req.method(),
                http::Method::GET | http::Method::HEAD | http::Method::OPTIONS
            ) && !epoch_slot.is_active()
            {
                return Err(
                    Box::new(LeadershipLostError) as Box<dyn std::error::Error + Send + Sync>
                );
            }
            client
                .send(req)
                .await
                .map_err(|err| Box::new(err) as Box<dyn std::error::Error + Send + Sync>)
        }
    });
    kube::Client::new(svc, default_ns)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_slot_and_guard_lifecycle() {
        let slot = ActiveEpochSlot::new();
        assert!(!slot.is_active());
        assert!(slot.current().is_none());

        let first = slot.activate_new();
        assert!(first.is_active());
        assert!(slot.is_active());

        // Replacing an epoch revokes the displaced token.
        let guard = slot.enter();
        assert!(!first.is_active());
        assert!(guard.is_active());
        assert!(slot.is_active());

        // If a newer epoch replaces `guard`'s epoch, dropping `guard` must not
        // clear the newer epoch.
        let third = slot.activate_new();
        assert!(!guard.is_active());
        drop(guard);
        assert!(third.is_active());
        assert!(slot.is_active());

        let fourth_guard = slot.enter();
        assert!(!third.is_active());
        assert!(fourth_guard.is_active());
        drop(fourth_guard);
        assert!(!slot.is_active());
        assert!(slot.current().is_none());

        let def_epoch = LeadershipEpoch::default();
        assert!(def_epoch.is_active());
        def_epoch.revoke();
        assert!(!def_epoch.is_active());
    }
}
