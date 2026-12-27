//! `coordination.k8s.io/v1` `Lease` leader election re-exported from
//! [`cupeler_kube_runtime::leader`] with `"cupeler"` default identity fallback.

pub use cupeler_kube_runtime::leader::{
    LeaderConfig, LeaseElector, LeaseElectorState, MonotonicClockFn, ObservedLeaseRecord,
    TimestampClockFn,
};

/// Resolves a unique default leader-election holder identity using `env`:
/// non-empty trimmed `POD_NAME` -> `HOSTNAME` -> OS hostname -> `"cupeler"`,
/// suffixed with a fresh per-instance identifier (`-<pid>-<seq>-<rand>`).
#[must_use]
pub fn default_lease_identity_from_env<F>(env: F) -> String
where
    F: Fn(&str) -> Option<String>,
{
    cupeler_kube_runtime::leader::default_lease_identity_from_env_with_fallback(env, "cupeler")
}

/// Resolves a unique default leader-election holder identity from process
/// environment variables: `POD_NAME` -> `HOSTNAME` -> OS hostname -> `"cupeler"`,
/// with a fresh per-instance suffix appended on every call.
#[must_use]
pub fn default_lease_identity() -> String {
    cupeler_kube_runtime::leader::default_lease_identity_with_fallback("cupeler")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_lease_identity_uses_cupeler_fallback_and_unique_suffix() {
        let a = default_lease_identity_from_env(|k| (k == "POD_NAME").then(|| "cupeler-0".into()));
        let b = default_lease_identity_from_env(|k| (k == "POD_NAME").then(|| "cupeler-0".into()));
        assert!(a.starts_with("cupeler-0-"), "unexpected identity {a}");
        assert!(b.starts_with("cupeler-0-"), "unexpected identity {b}");
        assert_ne!(a, b, "identities must be unique per invocation");
        assert!(!default_lease_identity().is_empty());
    }
}
