//! Kubernetes API port abstraction ([`ClusterPort`]) and an in-memory
//! cluster implementation ([`InMemoryCluster`]) modeling optimistic concurrency
//! (`resourceVersion`), finalizers, watch queues, and target workloads.

use std::collections::{BTreeMap, VecDeque};

use cupeler_core::discovery::{ControllerTargetInfo, DiscoveredFootprint};
use cupeler_core::quiescence::{ObjectVersionSample, ObservationFrame};
use cupeler_core::sanitize::apply_status_strip_rule;
use cupeler_core::snapshot::ClusterSnapshot;
use cupeler_sandbox::backend::SandboxError;
use cupeler_types::{Cupel, CupelStatus, ObjectKey, StatusStripRule, TargetRef};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use serde_json::json;
use thiserror::Error;

/// Errors returned by [`ClusterPort`] operations.
#[derive(Debug, Error)]
pub enum PortError {
    /// Optimistic concurrency `resourceVersion` mismatch.
    #[error("resourceVersion conflict: {0}")]
    Conflict(String),
    /// Referenced Kubernetes object does not exist.
    #[error("object not found: {0}")]
    NotFound(String),
    /// Invalid or malformed object state.
    #[error("invalid object state: {0}")]
    Invalid(String),
    /// Failure originating from the scratch sandbox backend.
    #[error("sandbox error: {0}")]
    Sandbox(#[from] SandboxError),
}

/// Abstract Kubernetes API boundary for `reconcile_cupel`.
pub trait ClusterPort {
    /// Reads the live [`Cupel`] if present.
    fn get_cupel(&self, ns: &str, name: &str) -> Result<Option<Cupel>, PortError>;

    /// Patches `metadata.finalizers` using optimistic concurrency (`resource_version`).
    ///
    /// When `deletionTimestamp` is set and `finalizers` becomes empty, the
    /// object is deleted from storage immediately (matching `kube-apiserver`).
    fn patch_cupel_finalizers(
        &mut self,
        ns: &str,
        name: &str,
        resource_version: Option<&str>,
        finalizers: Vec<String>,
    ) -> Result<Cupel, PortError>;

    /// Updates `/status` on the [`Cupel`] resource if changed.
    fn update_cupel_status(
        &mut self,
        ns: &str,
        name: &str,
        resource_version: Option<&str>,
        status: CupelStatus,
    ) -> Result<Cupel, PortError>;

    /// Introspects the target controller workload and its `ServiceAccount` RBAC.
    fn inspect_target(
        &self,
        ns: &str,
        target_ref: &TargetRef,
    ) -> Result<ControllerTargetInfo, PortError>;

    /// Reads current target workload annotations and replica count.
    fn target_annotations_and_replicas(
        &self,
        ns: &str,
        target_ref: &TargetRef,
    ) -> Result<(BTreeMap<String, String>, Option<i32>), PortError>;

    /// Returns recent observation frames for prod quiescence & oscillation checks.
    fn observation_frames(
        &self,
        ns: &str,
        target_ref: &TargetRef,
        footprint: &DiscoveredFootprint,
    ) -> Result<Vec<ObservationFrame>, PortError>;

    /// Captures a consistent snapshot of target-related cluster objects.
    fn snapshot_cluster(
        &self,
        footprint: Option<&DiscoveredFootprint>,
        target_ns: &str,
    ) -> Result<ClusterSnapshot, PortError>;

    /// Places a fence (`fenced_by` + `pause_annotation`) on the target workload.
    ///
    /// When `fenced_by` is `Some(owner)`, stores the durable ownership marker
    /// `cupeler.org/fenced-by: <owner>`.
    fn apply_target_fence(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        pause_annotation: &str,
        fenced_by: Option<&str>,
    ) -> Result<(), PortError>;

    /// Removes the fence annotations and restores/restarts the target workload.
    fn unfence_and_restart_target(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        pause_annotation: &str,
        fenced_by: Option<&str>,
        restart_token: &str,
    ) -> Result<(), PortError>;

    /// Triggers a rolling pod bounce via `spec.template.metadata.annotations`.
    fn bounce_target_pods(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        restart_token: &str,
    ) -> Result<(), PortError>;

    /// Applies the durable circuit-breaker latch (`cupeler.org/circuit-broken`)
    /// and optionally scales replicas to `0`.
    fn circuit_break_target(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        pause_annotation: &str,
        allow_scale_zero: bool,
    ) -> Result<(), PortError>;

    /// Idempotently deletes an orphaned object from the cluster.
    fn delete_object(&mut self, key: &ObjectKey) -> Result<(), PortError>;

    /// Strips controller-owned `.status` from an object using `rule`.
    fn strip_object_status(
        &mut self,
        key: &ObjectKey,
        rule: &StatusStripRule,
    ) -> Result<(), PortError>;
}

/// Watch event queued by [`InMemoryCluster`].
#[derive(Clone, Debug, PartialEq)]
pub enum WatchDelta {
    /// Object created or updated.
    Upsert(Box<Cupel>),
    /// Object removed from etcd storage.
    Deleted {
        /// Object namespace.
        namespace: String,
        /// Object name.
        name: String,
    },
}

/// Simulated target controller `Deployment` metadata and annotations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetWorkloadState {
    /// Target RBAC and container introspection data.
    pub info: ControllerTargetInfo,
    /// Current `spec.replicas`.
    pub replicas: i32,
    /// Deployment `metadata.annotations`.
    pub annotations: BTreeMap<String, String>,
    /// Pod template annotations (`spec.template.metadata.annotations`).
    pub template_annotations: BTreeMap<String, String>,
    /// True when the workload is currently trapped in a two-controller write war.
    pub write_war_active: bool,
    /// Contested object key during a write war.
    pub contested_key: Option<ObjectKey>,
}

/// Deterministic in-memory Kubernetes API server for unit tests and MIP-0003
/// ESR model checking.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct InMemoryCluster {
    /// Stored `Cupel` CRs indexed by `(namespace, name)`.
    pub cupels: BTreeMap<(String, String), Cupel>,
    /// Target controller workloads indexed by `(namespace, name)`.
    pub workloads: BTreeMap<(String, String), TargetWorkloadState>,
    /// Target operator cluster objects.
    pub objects: ClusterSnapshot,
    /// Optional explicit observation frames overriding default synthesis.
    pub custom_frames: Option<Vec<ObservationFrame>>,
    /// Ordered `Cupel` watch stream consumed by the controller reflector.
    pub watch_queue: VecDeque<WatchDelta>,
    /// Monotonic `resourceVersion` counter.
    pub rv: u64,
}

impl InMemoryCluster {
    fn next_rv(&mut self) -> String {
        self.rv += 1;
        self.rv.to_string()
    }

    /// Creates or replaces a `Cupel` spec in the cluster, bumping `generation`
    /// and emitting a watch event.
    pub fn upsert_cupel(&mut self, mut cupel: Cupel) -> Cupel {
        let ns = cupel
            .metadata
            .namespace
            .clone()
            .unwrap_or_else(|| "default".into());
        let name = cupel.metadata.name.clone().expect("cupel name");
        cupel.metadata.namespace = Some(ns.clone());

        if let Some(existing) = self.cupels.get(&(ns.clone(), name.clone())) {
            let old_gen = existing.metadata.generation.unwrap_or(1);
            let new_gen = if existing.spec != cupel.spec {
                old_gen + 1
            } else {
                old_gen
            };
            cupel.metadata.uid = existing.metadata.uid.clone();
            cupel.metadata.generation = Some(new_gen);
            if cupel.metadata.finalizers.is_none() {
                cupel.metadata.finalizers = existing.metadata.finalizers.clone();
            }
            if cupel.status.is_none() {
                cupel.status = existing.status.clone();
            }
        } else {
            if cupel.metadata.uid.is_none() {
                cupel.metadata.uid = Some(format!("cupel-{ns}-{name}"));
            }
            if cupel.metadata.generation.is_none() {
                cupel.metadata.generation = Some(1);
            }
        }
        cupel.metadata.resource_version = Some(self.next_rv());
        self.cupels.insert((ns, name), cupel.clone());
        self.watch_queue
            .push_back(WatchDelta::Upsert(Box::new(cupel.clone())));
        cupel
    }

    /// Marks a `Cupel` for deletion (or removes it immediately if it has no finalizers).
    pub fn request_delete_cupel(&mut self, ns: &str, name: &str) {
        let key = (ns.to_string(), name.to_string());
        let Some(mut existing) = self.cupels.get(&key).cloned() else {
            return;
        };
        let has_finalizers = existing
            .metadata
            .finalizers
            .as_ref()
            .is_some_and(|f| !f.is_empty());
        if !has_finalizers {
            self.cupels.remove(&key);
            self.watch_queue.push_back(WatchDelta::Deleted {
                namespace: ns.into(),
                name: name.into(),
            });
            return;
        }
        if existing.metadata.deletion_timestamp.is_none() {
            let ts: Time = serde_json::from_value(json!("2026-12-14T12:00:00Z"))
                .expect("valid RFC3339 timestamp");
            existing.metadata.deletion_timestamp = Some(ts);
            existing.metadata.resource_version = Some(self.next_rv());
            self.cupels.insert(key, existing.clone());
            self.watch_queue
                .push_back(WatchDelta::Upsert(Box::new(existing)));
        }
    }

    /// Re-queues an initial `LIST` watch stream for all live `Cupel`s (after restart).
    pub fn enqueue_initial_list(&mut self) {
        self.watch_queue.clear();
        for cupel in self.cupels.values() {
            self.watch_queue
                .push_back(WatchDelta::Upsert(Box::new(cupel.clone())));
        }
    }

    fn workload_mut(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
    ) -> Result<&mut TargetWorkloadState, PortError> {
        let target_ns = target_ref.namespace.as_deref().unwrap_or(ns);
        self.workloads
            .get_mut(&(target_ns.to_string(), target_ref.name.clone()))
            .ok_or_else(|| PortError::NotFound(format!("{target_ns}/{}", target_ref.name)))
    }

    fn workload(
        &self,
        ns: &str,
        target_ref: &TargetRef,
    ) -> Result<&TargetWorkloadState, PortError> {
        let target_ns = target_ref.namespace.as_deref().unwrap_or(ns);
        self.workloads
            .get(&(target_ns.to_string(), target_ref.name.clone()))
            .ok_or_else(|| PortError::NotFound(format!("{target_ns}/{}", target_ref.name)))
    }
}

impl ClusterPort for InMemoryCluster {
    fn get_cupel(&self, ns: &str, name: &str) -> Result<Option<Cupel>, PortError> {
        Ok(self
            .cupels
            .get(&(ns.to_string(), name.to_string()))
            .cloned())
    }

    fn patch_cupel_finalizers(
        &mut self,
        ns: &str,
        name: &str,
        resource_version: Option<&str>,
        finalizers: Vec<String>,
    ) -> Result<Cupel, PortError> {
        let key = (ns.to_string(), name.to_string());
        let existing = self
            .cupels
            .get(&key)
            .ok_or_else(|| PortError::NotFound(format!("{ns}/{name}")))?;
        if let Some(expected_rv) = resource_version
            && existing.metadata.resource_version.as_deref() != Some(expected_rv)
        {
            return Err(PortError::Conflict(format!("{ns}/{name}")));
        }

        let mut updated = existing.clone();
        let next_finalizers = if finalizers.is_empty() {
            None
        } else {
            Some(finalizers)
        };
        if updated.metadata.finalizers == next_finalizers
            && !(updated.metadata.deletion_timestamp.is_some() && next_finalizers.is_none())
        {
            return Ok(updated);
        }

        updated.metadata.finalizers = next_finalizers;
        if updated.metadata.deletion_timestamp.is_some() && updated.metadata.finalizers.is_none() {
            self.cupels.remove(&key);
            self.watch_queue.push_back(WatchDelta::Deleted {
                namespace: ns.into(),
                name: name.into(),
            });
            return Ok(updated);
        }

        updated.metadata.resource_version = Some(self.next_rv());
        self.cupels.insert(key, updated.clone());
        self.watch_queue
            .push_back(WatchDelta::Upsert(Box::new(updated.clone())));
        Ok(updated)
    }

    fn update_cupel_status(
        &mut self,
        ns: &str,
        name: &str,
        resource_version: Option<&str>,
        status: CupelStatus,
    ) -> Result<Cupel, PortError> {
        let key = (ns.to_string(), name.to_string());
        let existing = self
            .cupels
            .get(&key)
            .ok_or_else(|| PortError::NotFound(format!("{ns}/{name}")))?;
        if let Some(expected_rv) = resource_version
            && existing.metadata.resource_version.as_deref() != Some(expected_rv)
        {
            return Err(PortError::Conflict(format!("{ns}/{name}")));
        }
        if existing.status.as_ref() == Some(&status) {
            return Ok(existing.clone());
        }

        let mut updated = existing.clone();
        updated.status = Some(status);
        updated.metadata.resource_version = Some(self.next_rv());
        self.cupels.insert(key, updated.clone());
        self.watch_queue
            .push_back(WatchDelta::Upsert(Box::new(updated.clone())));
        Ok(updated)
    }

    fn inspect_target(
        &self,
        ns: &str,
        target_ref: &TargetRef,
    ) -> Result<ControllerTargetInfo, PortError> {
        Ok(self.workload(ns, target_ref)?.info.clone())
    }

    fn target_annotations_and_replicas(
        &self,
        ns: &str,
        target_ref: &TargetRef,
    ) -> Result<(BTreeMap<String, String>, Option<i32>), PortError> {
        let w = self.workload(ns, target_ref)?;
        Ok((w.annotations.clone(), Some(w.replicas)))
    }

    fn observation_frames(
        &self,
        ns: &str,
        target_ref: &TargetRef,
        _footprint: &DiscoveredFootprint,
    ) -> Result<Vec<ObservationFrame>, PortError> {
        if let Some(frames) = &self.custom_frames {
            return Ok(frames.clone());
        }
        let w = self.workload(ns, target_ref)?;
        if w.write_war_active
            && w.replicas > 0
            && !w
                .annotations
                .get("cupeler.org/circuit-broken")
                .is_some_and(|v| v == "true")
            && let Some(key) = &w.contested_key
        {
            return Ok(vec![0u64, 1, 2, 3]
                .into_iter()
                .map(|ts| {
                    let mgr = if ts % 2 == 0 { "op-a" } else { "op-b" };
                    ObservationFrame {
                        timestamp_secs: ts,
                        versions: BTreeMap::from([(
                            key.clone(),
                            ObjectVersionSample {
                                generation: Some(1),
                                resource_version: format!("{}", 100 + ts),
                                last_manager: Some(mgr.into()),
                            },
                        )]),
                    }
                })
                .collect());
        }

        let versions: BTreeMap<ObjectKey, ObjectVersionSample> = self
            .objects
            .objects
            .iter()
            .map(|(k, o)| {
                (
                    k.clone(),
                    ObjectVersionSample {
                        generation: o.generation(),
                        resource_version: o.resource_version().unwrap_or("1").to_string(),
                        last_manager: o.managed_field_managers().into_iter().next(),
                    },
                )
            })
            .collect();

        Ok(vec![
            ObservationFrame {
                timestamp_secs: 0,
                versions: versions.clone(),
            },
            ObservationFrame {
                timestamp_secs: 60,
                versions,
            },
        ])
    }

    fn snapshot_cluster(
        &self,
        _footprint: Option<&DiscoveredFootprint>,
        _target_ns: &str,
    ) -> Result<ClusterSnapshot, PortError> {
        Ok(self.objects.clone())
    }

    fn apply_target_fence(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        pause_annotation: &str,
        fenced_by: Option<&str>,
    ) -> Result<(), PortError> {
        let w = self.workload_mut(ns, target_ref)?;
        w.annotations.insert(pause_annotation.into(), "true".into());
        if let Some(owner) = fenced_by {
            w.annotations
                .insert("cupeler.org/fenced-by".into(), owner.into());
        }
        w.replicas = 0;
        Ok(())
    }

    fn unfence_and_restart_target(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        pause_annotation: &str,
        fenced_by: Option<&str>,
        restart_token: &str,
    ) -> Result<(), PortError> {
        let w = self.workload_mut(ns, target_ref)?;
        if let Some(expected_owner) = fenced_by {
            if w.annotations
                .get("cupeler.org/fenced-by")
                .map(String::as_str)
                != Some(expected_owner)
            {
                return Ok(());
            }
            w.annotations.remove("cupeler.org/fenced-by");
        }
        w.annotations.remove(pause_annotation);
        if w.replicas == 0 {
            w.replicas = 1;
        }
        w.template_annotations.insert(
            "cupeler.org/restarted-generation".into(),
            restart_token.into(),
        );
        Ok(())
    }

    fn bounce_target_pods(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        restart_token: &str,
    ) -> Result<(), PortError> {
        let w = self.workload_mut(ns, target_ref)?;
        w.template_annotations.insert(
            "cupeler.org/restarted-generation".into(),
            restart_token.into(),
        );
        Ok(())
    }

    fn circuit_break_target(
        &mut self,
        ns: &str,
        target_ref: &TargetRef,
        pause_annotation: &str,
        allow_scale_zero: bool,
    ) -> Result<(), PortError> {
        let w = self.workload_mut(ns, target_ref)?;
        w.annotations
            .insert("cupeler.org/circuit-broken".into(), "true".into());
        w.annotations.insert(pause_annotation.into(), "true".into());
        if allow_scale_zero {
            w.replicas = 0;
        }
        Ok(())
    }

    fn delete_object(&mut self, key: &ObjectKey) -> Result<(), PortError> {
        self.objects.remove(key);
        Ok(())
    }

    fn strip_object_status(
        &mut self,
        key: &ObjectKey,
        rule: &StatusStripRule,
    ) -> Result<(), PortError> {
        if let Some(obj) = self.objects.objects.get_mut(key)
            && apply_status_strip_rule(&mut obj.raw, rule)
        {
            self.rv += 1;
            let next = self.rv.to_string();
            if let Some(meta) = obj.raw.get_mut("metadata").and_then(|m| m.as_object_mut()) {
                meta.insert("resourceVersion".into(), json!(next));
            }
        }
        Ok(())
    }
}
