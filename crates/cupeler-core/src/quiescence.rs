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
    /// Per-field-path owners (`fieldsV1` path -> manager) for fine-grained
    /// write-war attribution across `metadata.generation` bumps.
    pub field_owners: BTreeMap<String, String>,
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
    /// Target controller repeatedly wrote without advancing `generation`.
    SingleControllerHotLoop {
        /// Object experiencing write churn.
        key: ObjectKey,
        /// Responsible field manager, if known.
        manager: Option<String>,
        /// Number of `resourceVersion` transitions observed without spec change.
        rv_changes: usize,
    },
    /// Two or more field managers alternated writes on the same resource or field path.
    TwoControllerWriteWar {
        /// Contested object key.
        key: ObjectKey,
        /// Alternating field managers observed.
        managers: Vec<String>,
        /// Number of contested writes/alternations observed.
        rv_changes: usize,
    },
}

#[derive(Default)]
struct PathWarState {
    seen_writers: BTreeSet<String>,
    prev_writer: Option<String>,
    warring_writers: BTreeSet<String>,
    true_bounces: usize,
}

#[derive(Default)]
struct WriteWarTracker {
    seen_writers: BTreeSet<String>,
    prev_writer: Option<String>,
    warring_writers: BTreeSet<String>,
    true_bounces: usize,
    alt_transitions: usize,
    // Per field path bounce tracking.
    path_state: BTreeMap<String, PathWarState>,
    prev_field_owners: BTreeMap<String, String>,
}

impl WriteWarTracker {
    fn record_path_write(&mut self, path: &str, writer: &str) -> bool {
        if writer.is_empty() {
            return false;
        }
        let mut alt = false;
        let ps = self.path_state.entry(path.to_string()).or_default();
        if let Some(prev_w) = &ps.prev_writer
            && prev_w != writer
        {
            alt = true;
            if ps.seen_writers.contains(writer) {
                ps.true_bounces += 1;
                ps.warring_writers.insert(prev_w.clone());
                ps.warring_writers.insert(writer.to_string());
            }
        }
        ps.seen_writers.insert(writer.to_string());
        ps.prev_writer = Some(writer.to_string());
        alt
    }

    fn observe(&mut self, curr: &ObjectVersionSample, is_rv_change: bool) {
        if !curr.field_owners.is_empty() || !self.prev_field_owners.is_empty() {
            let mut frame_had_alt = false;
            for (path, writer) in &curr.field_owners {
                if self.record_path_write(path, writer) {
                    frame_had_alt = true;
                }
            }
            if is_rv_change
                && let Some(remover) = curr.last_manager.as_deref()
                && !remover.is_empty()
            {
                let removed_paths: Vec<String> = self
                    .prev_field_owners
                    .keys()
                    .filter(|p| !curr.field_owners.contains_key(p.as_str()))
                    .cloned()
                    .collect();
                for path in removed_paths {
                    if self.record_path_write(&path, remover) {
                        frame_had_alt = true;
                    }
                }
            }
            if frame_had_alt {
                self.alt_transitions += 1;
            }
            self.prev_field_owners = curr.field_owners.clone();
            return;
        }

        if let Some(writer) = &curr.last_manager
            && !writer.is_empty()
        {
            if let Some(prev) = &self.prev_writer
                && prev != writer
            {
                self.alt_transitions += 1;
                if self.seen_writers.contains(writer) {
                    self.true_bounces += 1;
                    self.warring_writers.insert(prev.clone());
                    self.warring_writers.insert(writer.clone());
                }
            }
            self.seen_writers.insert(writer.clone());
            self.prev_writer = Some(writer.clone());
        }
    }
}

/// Attribution rules controlling which `managedFields[].manager` identities
/// count as belonging to the target operator during quiescence, hot-loop, and
/// write-war evaluation.
#[derive(Clone, Debug, Default)]
pub struct QuiescenceAttribution<'a> {
    /// Unambiguous manager names attributed across the entire discovered
    /// footprint (explicit `spec.discovery.fieldManagers` and non-generic
    /// shadow-learned managers). When `None`, any manager is attributed.
    pub target_managers: Option<&'a BTreeSet<String>>,
    /// Generic confirmed manager names (e.g. kubebuilder's `"manager"`)
    /// attributed only on keys present in `scoped_owned_keys`.
    pub scoped_generic_managers: Option<&'a BTreeSet<String>>,
    /// Object keys demonstrably owned by the target (strongly-owned children
    /// and status-output resources) where `scoped_generic_managers` participate
    /// in hot-loop and write-war classification without claiming unrelated
    /// operators' resources.
    pub scoped_owned_keys: Option<&'a BTreeSet<ObjectKey>>,
}

impl QuiescenceAttribution<'_> {
    fn attributes_manager(&self, key: &ObjectKey, manager: Option<&str>) -> bool {
        match (self.target_managers, manager) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(targets), Some(mgr)) => {
                targets.contains(mgr)
                    || (self
                        .scoped_generic_managers
                        .is_some_and(|generics| generics.contains(mgr))
                        && self
                            .scoped_owned_keys
                            .is_some_and(|owned| owned.contains(key)))
            }
        }
    }
}

/// Evaluates whether production objects are quiescent or caught in an
/// oscillation / multi-controller write war.
///
/// Only frames with `timestamp_secs >= since_ts` are evaluated. Quiet-duration
/// baselines (`last_change_ts`) span all eligible frames so idle periodic
/// schedules never reset into `InsufficientSamples`, while churn and write-war
/// accounting is bounded to the trailing `2 * quiet_period_secs` window. When
/// `target_managers` is `Some(set)`, both `SingleControllerHotLoop` and
/// `TwoControllerWriteWar` require participation by at least one target
/// manager, and when `field_owners` is supplied, independent spec vs status
/// updates by different managers never falsely trip `TwoControllerWriteWar`.
#[must_use]
pub fn evaluate_quiescence(
    frames: &[ObservationFrame],
    quiet_period_secs: u64,
    churn_threshold: usize,
    target_managers: Option<&BTreeSet<String>>,
    since_ts: Option<u64>,
) -> QuiescenceVerdict {
    evaluate_quiescence_with_attribution(
        frames,
        quiet_period_secs,
        churn_threshold,
        &QuiescenceAttribution {
            target_managers,
            scoped_generic_managers: None,
            scoped_owned_keys: None,
        },
        since_ts,
    )
}

fn sample_changed(prev: Option<&ObjectVersionSample>, curr: &ObjectVersionSample) -> bool {
    prev.is_none_or(|p| p.resource_version != curr.resource_version)
}

/// Returns `true` when `prev` and `curr` differ in object membership or any
/// object's `resourceVersion`, matching [`evaluate_quiescence_with_attribution`].
#[must_use]
pub fn frames_differ(prev: &ObservationFrame, curr: &ObservationFrame) -> bool {
    prev.versions.len() != curr.versions.len()
        || curr
            .versions
            .iter()
            .any(|(key, curr_sample)| sample_changed(prev.versions.get(key), curr_sample))
}

/// Bounded O(N)-memory quiescence tracker for callers that disable churn
/// classification (equivalent to [`evaluate_quiescence`] with
/// `churn_threshold = usize::MAX`, `target_managers = None`, `since_ts = None`).
#[derive(Clone, Debug, Default)]
pub struct BoundedQuiescenceTracker {
    last_frame: Option<ObservationFrame>,
    last_change_ts: Option<u64>,
}

impl BoundedQuiescenceTracker {
    /// Creates an empty tracker with no baseline frame.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Clears the baseline frame and last-change timestamp.
    pub fn reset(&mut self) {
        self.last_frame = None;
        self.last_change_ts = None;
    }

    /// Incorporates `frame` sampled over `[scan_started_at, scan_finished_at]`.
    /// Baseline changes record `scan_finished_at`, while unchanged confirmations
    /// measure quiet time up to `scan_started_at`, excluding collection latency.
    pub fn observe_interval(
        &mut self,
        frame: ObservationFrame,
        scan_started_at: u64,
        scan_finished_at: u64,
        quiet_period_secs: u64,
    ) -> QuiescenceVerdict {
        let change_ts = scan_finished_at.max(scan_started_at);
        let Some(prev) = &self.last_frame else {
            self.last_change_ts = Some(change_ts);
            self.last_frame = Some(frame);
            return QuiescenceVerdict::InsufficientSamples;
        };

        if frames_differ(prev, &frame) {
            self.last_change_ts = Some(change_ts);
            self.last_frame = Some(frame);
            return QuiescenceVerdict::Settling {
                elapsed_quiet_secs: 0,
            };
        }

        let last_change_ts = self.last_change_ts.unwrap_or(prev.timestamp_secs);
        self.last_frame = Some(frame);
        let quiet_secs = scan_started_at.saturating_sub(last_change_ts);
        if quiet_secs >= quiet_period_secs && last_change_ts < scan_started_at {
            QuiescenceVerdict::Quiescent { quiet_secs }
        } else {
            QuiescenceVerdict::Settling {
                elapsed_quiet_secs: quiet_secs,
            }
        }
    }

    /// Incorporates `frame` and returns the current [`QuiescenceVerdict`].
    pub fn observe(
        &mut self,
        frame: ObservationFrame,
        quiet_period_secs: u64,
    ) -> QuiescenceVerdict {
        let ts = frame.timestamp_secs;
        self.observe_interval(frame, ts, ts, quiet_period_secs)
    }
}

/// Variant of [`evaluate_quiescence`] accepting [`QuiescenceAttribution`] so
/// learned generic manager names (such as `"manager"`) participate in hot-loop
/// and write-war detection on demonstrably target-owned resources without
/// attributing unrelated operators' writes elsewhere in the footprint.
#[must_use]
pub fn evaluate_quiescence_with_attribution(
    frames: &[ObservationFrame],
    quiet_period_secs: u64,
    churn_threshold: usize,
    attribution: &QuiescenceAttribution<'_>,
    since_ts: Option<u64>,
) -> QuiescenceVerdict {
    let min_ts = since_ts.unwrap_or(0);
    let filtered: Vec<&ObservationFrame> = frames
        .iter()
        .filter(|f| f.timestamp_secs >= min_ts)
        .collect();
    if filtered.len() < 2 {
        return QuiescenceVerdict::InsufficientSamples;
    }

    let latest_ts = filtered.last().map_or(0, |f| f.timestamp_secs);
    let window_cutoff = latest_ts.saturating_sub(quiet_period_secs.max(1).saturating_mul(2));

    let threshold = churn_threshold.max(1);
    let war_bounce_threshold = threshold.saturating_sub(1).max(2);
    let mut last_change_ts = filtered[0].timestamp_secs;
    let mut non_gen_churn: BTreeMap<ObjectKey, usize> = BTreeMap::new();
    let mut non_gen_managers: BTreeMap<ObjectKey, BTreeSet<String>> = BTreeMap::new();
    let mut wars: BTreeMap<ObjectKey, WriteWarTracker> = BTreeMap::new();

    for pair in filtered.windows(2) {
        let prev = pair[0];
        let curr = pair[1];
        let in_window = curr.timestamp_secs >= window_cutoff;
        let mut frame_changed = prev.versions.len() != curr.versions.len();

        for (key, curr_sample) in &curr.versions {
            match prev.versions.get(key) {
                None => {
                    frame_changed = true;
                    if in_window {
                        wars.entry(key.clone())
                            .or_default()
                            .observe(curr_sample, false);
                    }
                }
                Some(prev_sample) => {
                    if sample_changed(Some(prev_sample), curr_sample) {
                        frame_changed = true;
                        if in_window {
                            let tracker = wars.entry(key.clone()).or_insert_with(|| {
                                let mut t = WriteWarTracker::default();
                                t.observe(prev_sample, false);
                                t
                            });
                            tracker.observe(curr_sample, true);
                            if prev_sample.generation == curr_sample.generation {
                                let attributed_to_target = attribution
                                    .attributes_manager(key, curr_sample.last_manager.as_deref());
                                if attributed_to_target {
                                    *non_gen_churn.entry(key.clone()).or_default() += 1;
                                    if let Some(m) = &curr_sample.last_manager {
                                        non_gen_managers
                                            .entry(key.clone())
                                            .or_default()
                                            .insert(m.clone());
                                    }
                                } else {
                                    // An intervening non-target write breaks consecutive
                                    // target-only non-generation churn so legitimate 1:1
                                    // external/target reactions do not trigger a hot-loop.
                                    non_gen_churn.remove(key);
                                    non_gen_managers.remove(key);
                                }
                            } else {
                                // A spec generation advance resets single-writer non-gen churn
                                // (though alternating writer tracking continues across spec edits).
                                non_gen_churn.remove(key);
                                non_gen_managers.remove(key);
                            }
                        }
                    }
                }
            }
        }

        if frame_changed {
            last_change_ts = curr.timestamp_secs;
        }
    }

    let quiet_secs = latest_ts.saturating_sub(last_change_ts);
    let settled = quiet_secs >= quiet_period_secs && last_change_ts < latest_ts;

    if !settled {
        // Prioritize alternating two-controller write wars involving the target.
        for (key, tracker) in wars {
            if !tracker.path_state.is_empty() {
                let mut managers = BTreeSet::new();
                for ps in tracker.path_state.values() {
                    let target_participates = ps
                        .warring_writers
                        .iter()
                        .any(|w| attribution.attributes_manager(&key, Some(w)));
                    if ps.warring_writers.len() >= 2
                        && ps.true_bounces >= war_bounce_threshold
                        && target_participates
                    {
                        managers.extend(ps.warring_writers.iter().cloned());
                    }
                }
                if managers.len() >= 2 {
                    return QuiescenceVerdict::TwoControllerWriteWar {
                        key,
                        managers: managers.into_iter().collect(),
                        rv_changes: tracker.alt_transitions.max(threshold),
                    };
                }
            } else {
                let target_participates = tracker
                    .warring_writers
                    .iter()
                    .any(|w| attribution.attributes_manager(&key, Some(w)));
                if tracker.warring_writers.len() >= 2
                    && tracker.true_bounces >= war_bounce_threshold
                    && target_participates
                {
                    return QuiescenceVerdict::TwoControllerWriteWar {
                        key,
                        managers: tracker.warring_writers.into_iter().collect(),
                        rv_changes: tracker.alt_transitions.max(threshold),
                    };
                }
            }
        }

        for (key, rv_changes) in non_gen_churn {
            if rv_changes >= threshold {
                let manager = non_gen_managers
                    .remove(&key)
                    .and_then(|s| s.into_iter().next());
                return QuiescenceVerdict::SingleControllerHotLoop {
                    key,
                    manager,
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
        frame_with_fields(ts, k, generation, rv, mgr, BTreeMap::new())
    }

    fn frame_with_fields(
        ts: u64,
        k: &ObjectKey,
        generation: Option<i64>,
        rv: &str,
        mgr: Option<&str>,
        field_owners: BTreeMap<String, String>,
    ) -> ObservationFrame {
        let mut versions = BTreeMap::new();
        versions.insert(
            k.clone(),
            ObjectVersionSample {
                generation,
                resource_version: rv.to_string(),
                last_manager: mgr.map(str::to_string),
                field_owners,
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
            evaluate_quiescence(&[frame(0, &k, Some(1), "1", None)], 10, 3, None, None),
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
                3,
                None,
                None,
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
                3,
                None,
                None,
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
        let targets = BTreeSet::from(["op-a".to_string()]);
        assert_eq!(
            evaluate_quiescence(&hot, 30, 3, Some(&targets), None),
            QuiescenceVerdict::SingleControllerHotLoop {
                key: k.clone(),
                manager: Some("op-a".into()),
                rv_changes: 3
            }
        );

        // Non-target writer (e.g. kubelet heartbeat) is ignored as SingleControllerHotLoop.
        let kubelet = [
            frame(0, &k, None, "10", Some("kubelet")),
            frame(1, &k, None, "11", Some("kubelet")),
            frame(2, &k, None, "12", Some("kubelet")),
            frame(3, &k, None, "13", Some("kubelet")),
        ];
        assert_eq!(
            evaluate_quiescence(&kubelet, 30, 3, Some(&targets), None),
            QuiescenceVerdict::Settling {
                elapsed_quiet_secs: 0
            }
        );

        let war = [
            frame(0, &k, Some(2), "10", Some("op-a")),
            frame(1, &k, Some(2), "11", Some("op-b")),
            frame(2, &k, Some(2), "12", Some("op-a")),
            frame(3, &k, Some(2), "13", Some("op-b")),
        ];
        assert_eq!(
            evaluate_quiescence(&war, 30, 3, Some(&targets), None),
            QuiescenceVerdict::TwoControllerWriteWar {
                key: k,
                managers: vec!["op-a".into(), "op-b".into()],
                rv_changes: 3
            }
        );
    }

    #[test]
    fn detects_alternating_spec_write_war_across_generation_bumps() {
        let k = key("deploy");
        let frames = [
            frame_with_fields(
                0,
                &k,
                Some(1),
                "10",
                Some("hpa"),
                BTreeMap::from([("f:spec.f:replicas".into(), "hpa".into())]),
            ),
            frame_with_fields(
                2,
                &k,
                Some(2),
                "11",
                Some("op"),
                BTreeMap::from([("f:spec.f:replicas".into(), "op".into())]),
            ),
            frame_with_fields(
                4,
                &k,
                Some(3),
                "12",
                Some("hpa"),
                BTreeMap::from([("f:spec.f:replicas".into(), "hpa".into())]),
            ),
            frame_with_fields(
                6,
                &k,
                Some(4),
                "13",
                Some("op"),
                BTreeMap::from([("f:spec.f:replicas".into(), "op".into())]),
            ),
        ];
        assert!(matches!(
            evaluate_quiescence(&frames, 30, 3, None, None),
            QuiescenceVerdict::TwoControllerWriteWar { .. }
        ));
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
            evaluate_quiescence(&frames, 30, 2, None, None),
            QuiescenceVerdict::Settling {
                elapsed_quiet_secs: 1
            }
        );
    }

    #[test]
    fn non_target_or_disjoint_field_updates_never_trigger_write_war() {
        let k = key("svc");
        let target = BTreeSet::from(["minkgw-controller".to_string()]);

        // Astra's scenario: last_manager alternates A, B, A, B while field_owners stay fixed
        // (A owns f:spec, B owns f:status), and neither is the target controller.
        let disjoint_fields = [
            frame_with_fields(
                0,
                &k,
                Some(1),
                "10",
                Some("ctrl-a"),
                BTreeMap::from([
                    ("f:spec".into(), "ctrl-a".into()),
                    ("f:status".into(), "ctrl-b".into()),
                ]),
            ),
            frame_with_fields(
                1,
                &k,
                Some(1),
                "11",
                Some("ctrl-b"),
                BTreeMap::from([
                    ("f:spec".into(), "ctrl-a".into()),
                    ("f:status".into(), "ctrl-b".into()),
                ]),
            ),
            frame_with_fields(
                2,
                &k,
                Some(2),
                "12",
                Some("ctrl-a"),
                BTreeMap::from([
                    ("f:spec".into(), "ctrl-a".into()),
                    ("f:status".into(), "ctrl-b".into()),
                ]),
            ),
            frame_with_fields(
                3,
                &k,
                Some(2),
                "13",
                Some("ctrl-b"),
                BTreeMap::from([
                    ("f:spec".into(), "ctrl-a".into()),
                    ("f:status".into(), "ctrl-b".into()),
                ]),
            ),
        ];
        assert!(matches!(
            evaluate_quiescence(&disjoint_fields, 30, 3, Some(&target), None),
            QuiescenceVerdict::Settling { .. }
        ));

        // Target owns f:spec and external status controller owns f:status -> still not a write war!
        let target_vs_status = [
            frame_with_fields(
                0,
                &k,
                Some(1),
                "10",
                Some("minkgw-controller"),
                BTreeMap::from([
                    ("f:spec".into(), "minkgw-controller".into()),
                    ("f:status".into(), "kube-controller-manager".into()),
                ]),
            ),
            frame_with_fields(
                1,
                &k,
                Some(1),
                "11",
                Some("kube-controller-manager"),
                BTreeMap::from([
                    ("f:spec".into(), "minkgw-controller".into()),
                    ("f:status".into(), "kube-controller-manager".into()),
                ]),
            ),
            frame_with_fields(
                2,
                &k,
                Some(2),
                "12",
                Some("minkgw-controller"),
                BTreeMap::from([
                    ("f:spec".into(), "minkgw-controller".into()),
                    ("f:status".into(), "kube-controller-manager".into()),
                ]),
            ),
            frame_with_fields(
                3,
                &k,
                Some(2),
                "13",
                Some("kube-controller-manager"),
                BTreeMap::from([
                    ("f:spec".into(), "minkgw-controller".into()),
                    ("f:status".into(), "kube-controller-manager".into()),
                ]),
            ),
        ];
        assert!(matches!(
            evaluate_quiescence(&target_vs_status, 30, 3, Some(&target), None),
            QuiescenceVerdict::Settling { .. }
        ));

        // Even actual same-field bouncing between two unrelated controllers A and B
        // does not implicate the target when neither A nor B is in target_managers.
        let bystander_war = [
            frame(0, &k, Some(1), "10", Some("ctrl-a")),
            frame(1, &k, Some(1), "11", Some("ctrl-b")),
            frame(2, &k, Some(1), "12", Some("ctrl-a")),
            frame(3, &k, Some(1), "13", Some("ctrl-b")),
        ];
        assert!(matches!(
            evaluate_quiescence(&bystander_war, 30, 3, Some(&target), None),
            QuiescenceVerdict::Settling { .. }
        ));
    }

    #[test]
    fn single_multi_field_rollback_stays_below_write_war_threshold() {
        let k = key("svc");
        let target = BTreeSet::from(["target-op".to_string()]);
        let both_target = BTreeMap::from([
            ("f:spec.f:ports".into(), "target-op".into()),
            ("f:spec.f:selector".into(), "target-op".into()),
        ]);
        let both_other = BTreeMap::from([
            ("f:spec.f:ports".into(), "other-op".into()),
            ("f:spec.f:selector".into(), "other-op".into()),
        ]);

        // Three frames (target -> other -> target) flipping two fields simultaneously
        // is only 1 bounce per path and must NOT trigger TwoControllerWriteWar at threshold 3.
        let three_frames = [
            frame_with_fields(0, &k, Some(1), "1", Some("target-op"), both_target.clone()),
            frame_with_fields(1, &k, Some(1), "2", Some("other-op"), both_other.clone()),
            frame_with_fields(2, &k, Some(1), "3", Some("target-op"), both_target),
        ];
        assert!(matches!(
            evaluate_quiescence(&three_frames, 30, 3, Some(&target), None),
            QuiescenceVerdict::Settling { .. }
        ));

        // A 4th frame flipping back reaches 2 true bounces per contested path -> write war!
        let mut four_frames = three_frames.to_vec();
        four_frames.push(frame_with_fields(
            3,
            &k,
            Some(1),
            "4",
            Some("other-op"),
            both_other,
        ));
        assert_eq!(
            evaluate_quiescence(&four_frames, 30, 3, Some(&target), None),
            QuiescenceVerdict::TwoControllerWriteWar {
                key: k,
                managers: vec!["other-op".into(), "target-op".into()],
                rv_changes: 3,
            }
        );
    }

    #[test]
    fn detects_add_delete_write_war_resets_intervening_churn_and_preserves_idle_periodic_baseline()
    {
        let k = key("svc");
        let target = BTreeSet::from(["target-op".to_string()]);

        // 1. Add/delete write war across generation bumps: Controller A adds `f:spec.f:loadBalancerClass`,
        //    Controller B deletes it (other static fields keep `field_owners` non-empty).
        let with_field = BTreeMap::from([
            ("f:spec.f:type".into(), "helm".into()),
            ("f:spec.f:loadBalancerClass".into(), "target-op".into()),
        ]);
        let without_field = BTreeMap::from([("f:spec.f:type".into(), "helm".into())]);
        let add_del_frames = [
            frame_with_fields(0, &k, Some(1), "1", Some("target-op"), with_field.clone()),
            frame_with_fields(2, &k, Some(2), "2", Some("rival-op"), without_field.clone()),
            frame_with_fields(4, &k, Some(3), "3", Some("target-op"), with_field.clone()),
            frame_with_fields(6, &k, Some(4), "4", Some("rival-op"), without_field),
            frame_with_fields(8, &k, Some(5), "5", Some("target-op"), with_field),
        ];
        assert_eq!(
            evaluate_quiescence(&add_del_frames, 30, 3, Some(&target), None),
            QuiescenceVerdict::TwoControllerWriteWar {
                key: k.clone(),
                managers: vec!["rival-op".into(), "target-op".into()],
                rv_changes: 4,
            }
        );

        // 2. Intervening non-target writes break consecutive target non-gen churn.
        let reacting_frames = [
            frame_with_fields(
                0,
                &k,
                Some(1),
                "1",
                Some("ext"),
                BTreeMap::from([("f:status.f:lb".into(), "ext".into())]),
            ),
            frame_with_fields(
                2,
                &k,
                Some(1),
                "2",
                Some("target-op"),
                BTreeMap::from([
                    ("f:status.f:lb".into(), "ext".into()),
                    ("f:status.f:synced".into(), "target-op".into()),
                ]),
            ),
            frame_with_fields(
                4,
                &k,
                Some(1),
                "3",
                Some("ext"),
                BTreeMap::from([
                    ("f:status.f:lb".into(), "ext".into()),
                    ("f:status.f:synced".into(), "target-op".into()),
                ]),
            ),
            frame_with_fields(
                6,
                &k,
                Some(1),
                "4",
                Some("target-op"),
                BTreeMap::from([
                    ("f:status.f:lb".into(), "ext".into()),
                    ("f:status.f:synced".into(), "target-op".into()),
                ]),
            ),
            frame_with_fields(
                8,
                &k,
                Some(1),
                "5",
                Some("ext"),
                BTreeMap::from([
                    ("f:status.f:lb".into(), "ext".into()),
                    ("f:status.f:synced".into(), "target-op".into()),
                ]),
            ),
            frame_with_fields(
                10,
                &k,
                Some(1),
                "6",
                Some("target-op"),
                BTreeMap::from([
                    ("f:status.f:lb".into(), "ext".into()),
                    ("f:status.f:synced".into(), "target-op".into()),
                ]),
            ),
        ];
        assert!(matches!(
            evaluate_quiescence(&reacting_frames, 30, 3, Some(&target), None),
            QuiescenceVerdict::Settling { .. }
        ));

        // 3. Idle periodic schedule (`[0, 30, 330]` with `quiet_period = 30`) stays Quiescent.
        let idle_periodic = [
            frame_with_fields(0, &k, Some(1), "1", Some("target-op"), BTreeMap::new()),
            frame_with_fields(30, &k, Some(1), "1", Some("target-op"), BTreeMap::new()),
            frame_with_fields(330, &k, Some(1), "1", Some("target-op"), BTreeMap::new()),
        ];
        assert_eq!(
            evaluate_quiescence(&idle_periodic, 30, 3, Some(&target), None),
            QuiescenceVerdict::Quiescent { quiet_secs: 330 }
        );
    }

    #[test]
    fn scoped_generic_manager_detects_hot_loop_and_write_war_only_on_owned_keys() {
        let owned_deploy = ObjectKey::namespaced(
            GvrSelector::new("apps", "v1", "deployments"),
            "apps",
            "child-deploy",
        );
        let unrelated_cm =
            ObjectKey::namespaced(GvrSelector::core("v1", "configmaps"), "apps", "other-op-cm");
        let empty_targets = BTreeSet::new();
        let generics = BTreeSet::from(["manager".to_string()]);
        let owned_keys = BTreeSet::from([owned_deploy.clone()]);
        let attr = QuiescenceAttribution {
            target_managers: Some(&empty_targets),
            scoped_generic_managers: Some(&generics),
            scoped_owned_keys: Some(&owned_keys),
        };

        // 1. Hot-loop by generic `manager` on strongly-owned child Deployment is detected.
        let owned_hot = [
            frame(0, &owned_deploy, Some(2), "1", Some("manager")),
            frame(10, &owned_deploy, Some(2), "2", Some("manager")),
            frame(20, &owned_deploy, Some(2), "3", Some("manager")),
            frame(30, &owned_deploy, Some(2), "4", Some("manager")),
        ];
        assert!(matches!(
            evaluate_quiescence_with_attribution(&owned_hot, 30, 3, &attr, None),
            QuiescenceVerdict::SingleControllerHotLoop { key, manager, .. }
                if key == owned_deploy && manager.as_deref() == Some("manager")
        ));

        // 2. Alternating write-war between generic `manager` and a rival on owned child is detected.
        let owned_war = [
            frame(0, &owned_deploy, Some(2), "1", Some("manager")),
            frame(10, &owned_deploy, Some(2), "2", Some("rival-op")),
            frame(20, &owned_deploy, Some(2), "3", Some("manager")),
            frame(30, &owned_deploy, Some(2), "4", Some("rival-op")),
        ];
        assert!(matches!(
            evaluate_quiescence_with_attribution(&owned_war, 30, 3, &attr, None),
            QuiescenceVerdict::TwoControllerWriteWar { key, .. } if key == owned_deploy
        ));

        // 3. Churn or write-war by another operator's `manager` on an unowned ConfigMap stays Settling.
        let unrelated_war = [
            frame(0, &unrelated_cm, Some(1), "1", Some("manager")),
            frame(10, &unrelated_cm, Some(1), "2", Some("other-rival")),
            frame(20, &unrelated_cm, Some(1), "3", Some("manager")),
            frame(30, &unrelated_cm, Some(1), "4", Some("other-rival")),
        ];
        assert!(matches!(
            evaluate_quiescence_with_attribution(&unrelated_war, 30, 3, &attr, None),
            QuiescenceVerdict::Settling { .. }
        ));
    }

    #[test]
    fn bounded_quiescence_tracker_matches_evaluate_quiescence_and_resets() {
        let a = ObjectKey::namespaced(GvrSelector::core("v1", "configmaps"), "apps", "a");
        let b = ObjectKey::namespaced(GvrSelector::core("v1", "configmaps"), "apps", "b");
        let mk_frame = |ts: u64, entries: &[(&ObjectKey, &str)]| ObservationFrame {
            timestamp_secs: ts,
            versions: entries
                .iter()
                .map(|(k, rv)| {
                    (
                        (*k).clone(),
                        ObjectVersionSample {
                            generation: Some(1),
                            resource_version: (*rv).to_string(),
                            last_manager: None,
                            field_owners: BTreeMap::new(),
                        },
                    )
                })
                .collect(),
        };

        let seq = vec![
            mk_frame(100, &[(&a, "1")]),
            mk_frame(105, &[(&a, "1")]),
            mk_frame(110, &[(&a, "1"), (&b, "1")]), // add b
            mk_frame(120, &[(&a, "1"), (&b, "1")]),
            mk_frame(125, &[(&a, "1"), (&b, "2")]), // rv change on b
            mk_frame(135, &[(&a, "1"), (&b, "2")]),
            mk_frame(140, &[(&a, "1")]), // delete b
            mk_frame(140, &[(&a, "1")]), // same timestamp (quiet=0 < quiet_period=0? false)
            mk_frame(154, &[(&a, "1")]), // 14s quiet (< 15)
            mk_frame(155, &[(&a, "1")]), // 15s quiet (>= 15)
        ];

        assert!(!frames_differ(&seq[0], &seq[1]));
        assert!(frames_differ(&seq[1], &seq[2]));
        assert!(frames_differ(&seq[3], &seq[4]));
        assert!(frames_differ(&seq[5], &seq[6]));

        let mut tracker = BoundedQuiescenceTracker::new();
        for i in 0..seq.len() {
            let expected = evaluate_quiescence(&seq[..=i], 15, usize::MAX, None, None);
            let actual = tracker.observe(seq[i].clone(), 15);
            assert_eq!(actual, expected, "mismatch at step {i}");
        }

        // Also check quiet_period_secs == 0 on same timestamp returns Settling.
        tracker.reset();
        assert_eq!(
            tracker.observe(mk_frame(200, &[(&a, "1")]), 0),
            QuiescenceVerdict::InsufficientSamples
        );
        assert_eq!(
            tracker.observe(mk_frame(200, &[(&a, "1")]), 0),
            QuiescenceVerdict::Settling {
                elapsed_quiet_secs: 0
            }
        );
        assert_eq!(
            tracker.observe(mk_frame(201, &[(&a, "1")]), 0),
            QuiescenceVerdict::Quiescent { quiet_secs: 1 }
        );

        // Collection latency exclusion: changed scan [100, 112] followed by unchanged
        // [119, 119] has only 7s quiet (not 19s); [127, 127] reaches 15s quiet.
        tracker.reset();
        assert_eq!(
            tracker.observe_interval(mk_frame(112, &[(&a, "1")]), 100, 112, 15),
            QuiescenceVerdict::InsufficientSamples
        );
        assert_eq!(
            tracker.observe_interval(mk_frame(119, &[(&a, "1")]), 119, 119, 15),
            QuiescenceVerdict::Settling {
                elapsed_quiet_secs: 7
            }
        );
        assert_eq!(
            tracker.observe_interval(mk_frame(127, &[(&a, "1")]), 127, 127, 15),
            QuiescenceVerdict::Quiescent { quiet_secs: 15 }
        );
    }
}
