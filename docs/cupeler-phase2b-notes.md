# Cupeler Phase 2b Notes (`KubeClusterPort`)

## Status & Pull Request

- **Phase:** 2b — Live `KubeClusterPort` implementation & target Deployment/CRD provisioning
- **Pull request:** https://github.com/cupeler/cupeler/pull/5 (`cupeler/cupeler#5`)
- **Branch:** `antigravity/add-kube-cluster-port`
- **Base commits:**
  - `8fce9d1` — `feat(controller): add live KubeClusterPort and wire target Deployment/CRD provisioning`
  - `6898a92` — `fix(controller): address PR #5 review findings on KubeClusterPort`
  - `4797702` — `fix(controller): address PR #5 round-2 review findings and add Phase 2b notes`
- **CI runs (prior commits):** `50557614449`, `50560912322`

## Key Invariants

- **`PersistedFencePlan`:**
  - `is_complete_for_resume()` requires `generation`, `fenced_at_secs`, non-empty `assay_id`, non-empty `target_uid`, and `target_generation >= 1`.
  - `target_uid` and `target_generation` capture the post-fence target revision and remain immutable across drain wait; mismatches before `scrub_completed == true` abort cleanly via `ScrubAbandoned`.
  - Kubernetes increments `Deployment` `metadata.generation` on both `spec` and `metadata.annotations` changes. Because `shadow_assay` only writes brand-new fences (active fences are handled by `drive_active_fence`), the first fence of even a zero-replica `Deployment` advances `target_generation` to `generation.max(1).saturating_add(1)`.
  - `InMemoryCluster` mirrors this rule in `mark_target_scrub_completed`, `unfence_and_restart_target`, `circuit_break_target`, and `clear_circuit_breaker` whenever `replicas`, `annotations`, or `template_annotations` actually change. In `drive_active_fence`, `carried_fence_managers` is re-advanced immediately after `mark_target_scrub_completed` (before `persist_remediation_receipt` and `unfence_and_restart_target`), and resuming with `plan.scrub_completed == true` preserves `observedFieldManagers` when `Deployment.metadata.generation == plan.target_generation + 1` (while still rejecting unrelated external rollouts).
- **`CachedResourceMeta` & Remediation Verification:**
  - Keyed by exact `(group, version, resource)` and stores `namespaced`, `kind`, and `has_status_subresource` (true iff `<plural>/status` appears in the version's `APIResourceList`).
  - `record_api_resource_list` evicts all cached `(group, version, *)` entries under the same lock before inserting the newly fetched `APIResourceList`, and `evict_group_version_meta` clears `(group, version, *)` whenever `/api/v1` or `/apis/{group}/{version}` returns `404` during `gvr_has_status_subresource` or `discover_apis`, preventing stale metadata for removed resources/versions.
  - `strip_object_status_async` targets `Some("status")` or `None` directly with no blind `/status` -> main-resource fallback.
  - On `404` from either `PUT` or `PATCH`-after-`403`, a non-impersonated GET distinguishes object deletion (`Ok(None)`) from write-endpoint drift on a live object (invalidates `resource_meta` via `invalidate_resource_meta` and returns `PortError::Conflict` so `drive_active_fence` aborts via `ScrubAbandoned` and restores the target).
  - On `2xx` status-strip responses, `WholeStatus` treats recursively empty `.status` values (`null`, `{}`, and Go zero-value nested objects like `{"loadBalancer": {}}`) as clean both pre-write (skipping `PUT`/`PATCH` and `expected_rv`) and post-write. On `subresource == Some("status")`, `WholeStatus` only flags a write as ignored when the returned `.status` is both identical to the original and non-empty (so CRD OpenAPI `.status` defaults on `/status` `2xx` never trigger false aborts); on the main resource (`subresource.is_none()`), any non-empty `.status` still invalidates `resource_meta` and returns `PortError::Conflict`. `SharedSliceByField` always re-applies the rule post-write.
- **CRD Webhook Normalization:**
  - `normalize_crd_conversion` collects `storage_versions` strictly from `spec.versions` entries with `storage == true` (ignoring historical `status.storedVersions`). Single-version webhook CRDs are rewritten to `conversion.strategy: "None"`, non-storage versions are forced to `served: false`, and `status.storedVersions` is reset to `[storage_ver]`.
- **Drain & Pagination Safety:**
  - `count_live_owned_pods` lists `ReplicaSet`s without `dep.spec.selector` so foreign `ReplicaSet`s omitting selector labels still register in `foreign_rs_uids`; `Pod` listing remains label-filtered.
  - `for_each_gvr_object_in_scope` tracks `saw_any_page` across the entire namespace loop: a `PortError::NotFound` on the very first page before any namespace returned a page returns `Ok(())` immediately without probing the remaining namespaces, while any `NotFound` after `saw_any_page || continue_token.is_some()` returns `PortError::Transport` without mutating `observation_history`.
- **`KubeClusterPortConfig` & `ObservationHistoryCache`:**
  - `max_observation_frames` is clamped to `>= MIN_OBSERVATION_FRAMES`.
  - `max_observation_scopes` defaults to `256` and is clamped to `>= 1`.
  - `ObservationHistoryCache` bounds both resident scopes and the deferred contender FIFO to `max_observation_scopes`. Resident entries stay protected against floods of one-off scans while stale entries (`>= 600s`), cold single-frame entries (`>= 2 * limit` accesses idle), and completed (`>= 2`-frame) entries rotated out for recurring contenders ensure eventual progress for every scope under capacity-plus-one contention.

## Next Phase

- **Phase 3 (`antigravity/add-controller-runtime`):** Wire the live `KubeClusterPort` and `KubeSandboxBackend` into the controller binary/runtime loop (`kube::runtime::Controller`).
