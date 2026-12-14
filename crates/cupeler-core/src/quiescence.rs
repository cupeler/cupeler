//! Production cluster quiescence evaluation and oscillation / SSA write-war
//! detection.

use std::collections::{BTreeMap, BTreeSet};

use cupeler_types::ObjectKey;

/// Observed version tuple for a single object at a sampling point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectVersionSample {
    /// Object `metadata.generation` (`None` if omitted by kind).
    pub generation: Option<i64>,
    /// Object `metadata.resourceVersion`.
    pub resource_version: String,
    /// Manager name from the latest `managedFields` write, if available.
    pub last_manager: Option<String>,
}

/// Snapshot of watched object versions at a point in time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservationFrame {
    /// Monotonic observation timestamp in seconds.
    pub timestamp_secs: u64,
    /// Version sample per watched object key.
    pub versions: BTreeMap<ObjectKey, ObjectVersionSample>,
}

/// Result of inspecting consecutive [`ObservationFrame`]s.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuiescenceVerdict {
    /// Fewer than two frames exist; cannot yet verify a quiet period.
    InsufficientSamples,
    /// Changes were seen within the `quiet_period_secs` window.
    Settling {
        /// Seconds elapsed since the last observed mutation.
        elapsed_quiet_secs: u64,
    },
    /// No `resourceVersion` or membership churn for at least `quiet_period_secs`.
    Quiescent {
        /// Consecutive quiet duration observed.
        quiet_secs: u64,
    },
    /// Single field manager repeatedly wrote without advancing `generation`.
    SingleControllerHotLoop {
        /// Object experiencing write churn.
        key: ObjectKey,
        /// Responsible field manager, if known.
        manager: Option<String>,
        /// Number of `resourceVersion` transitions observed without spec change.
        rv_changes: usize,
    },
    /// Two or more field managers alternated writes without advancing `generation`.
    TwoControllerWriteWar {
        /// Contested object key.
        key: ObjectKey,
        /// Alternating field managers observed.
        managers: Vec<String>,
        /// Number of `resourceVersion` transitions observed without spec change.
        rv_changes: usize,
    },
}

/// Evaluates whether production objects are quiescent or caught in an
/// oscillation / multi-controller write war.
#[must_use]
pub fn evaluate_quiescence(
    frames: &[ObservationFrame],
    quiet_period_secs: u64,
    churn_threshold: usize,
) -> QuiescenceVerdict {
    if frames.len() < 2 {
        return QuiescenceVerdict::InsufficientSamples;
    }

    let threshold = churn_threshold.max(1);
    let mut last_change_ts = frames[0].timestamp_secs;
    let mut churn_counts: BTreeMap<ObjectKey, usize> = BTreeMap::new();
    let mut churn_managers: BTreeMap<ObjectKey, BTreeSet<String>> = BTreeMap::new();

    for pair in frames.windows(2) {
        let prev = &pair[0];
        let curr = &pair[1];
        let mut frame_changed = prev.versions.len() != curr.versions.len();

        for (key, curr_sample) in &curr.versions {
            match prev.versions.get(key) {
                None => {
                    frame_changed = true;
                }
                Some(prev_sample) => {
                    if prev_sample.resource_version != curr_sample.resource_version {
                        frame_changed = true;
                        if prev_sample.generation == curr_sample.generation {
                            *churn_counts.entry(key.clone()).or_default() += 1;
                            let mgrs = churn_managers.entry(key.clone()).or_default();
                            if let Some(m) = &prev_sample.last_manager {
                                mgrs.insert(m.clone());
                            }
                            if let Some(m) = &curr_sample.last_manager {
                                mgrs.insert(m.clone());
                            }
                        } else {
                            // A spec generation advance resets churn tracking.
                            churn_counts.remove(key);
                            churn_managers.remove(key);
                        }
                    }
                }
            }
        }

        if frame_changed {
            last_change_ts = curr.timestamp_secs;
        }
    }

    let latest_ts = frames.last().map_or(0, |f| f.timestamp_secs);
    let quiet_secs = latest_ts.saturating_sub(last_change_ts);
    let settled = quiet_secs >= quiet_period_secs && last_change_ts < latest_ts;

    if !settled {
        for (key, rv_changes) in churn_counts {
            if rv_changes >= threshold {
                let managers: Vec<String> = churn_managers
                    .remove(&key)
                    .map(|s| s.into_iter().collect())
                    .unwrap_or_default();
                if managers.len() >= 2 {
                    return QuiescenceVerdict::TwoControllerWriteWar {
                        key,
                        managers,
                        rv_changes,
                    };
                }
                return QuiescenceVerdict::SingleControllerHotLoop {
                    key,
                    manager: managers.into_iter().next(),
                    rv_changes,
                };
            }
        }
    }

    if quiet_secs >= quiet_period_secs {
        QuiescenceVerdict::Quiescent { quiet_secs }
    } else {
        QuiescenceVerdict::Settling {
            elapsed_quiet_secs: quiet_secs,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cupeler_types::GvrSelector;

    fn key(name: &str) -> ObjectKey {
        ObjectKey::namespaced(GvrSelector::core("v1", "services"), "apps", name)
    }

    fn frame(
        ts: u64,
        k: &ObjectKey,
        generation: Option<i64>,
        rv: &str,
        mgr: Option<&str>,
    ) -> ObservationFrame {
        let mut versions = BTreeMap::new();
        versions.insert(
            k.clone(),
            ObjectVersionSample {
                generation,
                resource_version: rv.to_string(),
                last_manager: mgr.map(str::to_string),
            },
        );
        ObservationFrame {
            timestamp_secs: ts,
            versions,
        }
    }

    #[test]
    fn insufficient_settling_and_quiescent_transitions() {
        let k = key("svc");
        assert_eq!(
            evaluate_quiescence(&[frame(0, &k, Some(1), "1", None)], 10, 3),
            QuiescenceVerdict::InsufficientSamples
        );
        assert_eq!(
            evaluate_quiescence(
                &[
                    frame(0, &k, Some(1), "1", None),
                    frame(5, &k, Some(1), "2", None),
                    frame(10, &k, Some(1), "2", None),
                ],
                10,
                3
            ),
            QuiescenceVerdict::Settling {
                elapsed_quiet_secs: 5
            }
        );
        assert_eq!(
            evaluate_quiescence(
                &[
                    frame(0, &k, Some(1), "1", None),
                    frame(5, &k, Some(1), "2", None),
                    frame(20, &k, Some(1), "2", None),
                ],
                10,
                3
            ),
            QuiescenceVerdict::Quiescent { quiet_secs: 15 }
        );
    }

    #[test]
    fn detects_single_controller_hot_loop_and_two_controller_write_war() {
        let k = key("route");
        let hot = [
            frame(0, &k, Some(2), "10", Some("op-a")),
            frame(1, &k, Some(2), "11", Some("op-a")),
            frame(2, &k, Some(2), "12", Some("op-a")),
            frame(3, &k, Some(2), "13", Some("op-a")),
        ];
        assert_eq!(
            evaluate_quiescence(&hot, 30, 3),
            QuiescenceVerdict::SingleControllerHotLoop {
                key: k.clone(),
                manager: Some("op-a".into()),
                rv_changes: 3
            }
        );

        let war = [
            frame(0, &k, Some(2), "10", Some("op-a")),
            frame(1, &k, Some(2), "11", Some("op-b")),
            frame(2, &k, Some(2), "12", Some("op-a")),
            frame(3, &k, Some(2), "13", Some("op-b")),
        ];
        assert_eq!(
            evaluate_quiescence(&war, 30, 3),
            QuiescenceVerdict::TwoControllerWriteWar {
                key: k,
                managers: vec!["op-a".into(), "op-b".into()],
                rv_changes: 3
            }
        );
    }

    #[test]
    fn spec_generation_bump_resets_churn_counter() {
        let k = key("gw");
        let frames = [
            frame(0, &k, Some(1), "1", Some("op-a")),
            frame(1, &k, Some(1), "2", Some("op-a")),
            frame(2, &k, Some(2), "3", Some("user")),
            frame(3, &k, Some(2), "4", Some("op-a")),
            frame(4, &k, Some(2), "4", Some("op-a")),
        ];
        assert_eq!(
            evaluate_quiescence(&frames, 30, 2),
            QuiescenceVerdict::Settling {
                elapsed_quiet_secs: 1
            }
        );
    }
}
