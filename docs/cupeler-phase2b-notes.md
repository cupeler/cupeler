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
  - On `2xx` status-strip responses, `WholeStatus` unifies pre-write and post-write checks via `is_clean_whole_status` using the CRD's OpenAPI v3 `.status` schema defaults (`crd_whole_status_default`, cached in `crd_status_defaults` and evicted alongside `resource_meta`). Recursively empty `.status` values and exact matches to the stripped CRD default are treated as clean both pre-write (skipping `expected_rv` and `PUT`/`PATCH`, making replayed scrubs idempotent after server-defaulted writes bump `resourceVersion`) and post-write on both `/status` and the main resource; any other non-empty `.status` invalidates both caches and returns `PortError::Conflict`. `SharedSliceByField` always re-applies the rule post-write.
- **CRD Webhook Normalization:**
  - `normalize_crd_conversion` collects `storage_versions` strictly from `spec.versions` entries with `storage == true` (ignoring historical `status.storedVersions`). Single-version webhook CRDs are rewritten to `conversion.strategy: "None"`, non-storage versions are forced to `served: false`, and `status.storedVersions` is reset to `[storage_ver]`.
- **Drain & Pagination Safety:**
  - `count_live_owned_pods` lists `ReplicaSet`s without `dep.spec.selector` so foreign `ReplicaSet`s omitting selector labels still register in `foreign_rs_uids`; `Pod` listing remains label-filtered.
  - `for_each_gvr_object_in_scope` tracks `saw_any_page` across the entire namespace loop: a `PortError::NotFound` on the very first page before any namespace returned a page returns `Ok(())` immediately without probing the remaining namespaces, while any `NotFound` after `saw_any_page || continue_token.is_some()` returns `PortError::Transport` without mutating `observation_history`.
- **`KubeClusterPortConfig`, `ObservationHistoryCache`, and Quiescence Polling:**
  - `max_observation_frames` is clamped to `>= MIN_OBSERVATION_FRAMES`.
  - `max_observation_scopes` defaults to `256` and is clamped to `>= 1`.
  - `ClusterPort::observation_frames_with_quiet_period` (defaulting to `observation_frames`) lets `KubeClusterPort` size per-entry `protect_secs = (2 * quiet_period_secs + 60).max(120)` and `stale_secs = (2 * protect_secs).max(600)` so scopes with `prodQuietPeriodSeconds >= 120` never expire waiting or 1-sample entries before their next poll.
  - `ObservationHistoryCache` bounds both resident scopes and the deferred contender `BTreeMap` to `max_observation_scopes` without popping waiting entries on overflow (expired contenders prune after `w.protect_secs`). Single-sample resident entries are protected strictly by wall clock (`e.protect_secs`, never evicted by request count), stale entries evict after `e.stale_secs`, and recurring contenders (`hits >= 2`) rotate out the oldest admitted resident (`admitted_seq`) once it has accumulated at least `OBSERVATION_SCOPE_MIN_SAMPLES_BEFORE_ROTATION` (`PROD_OSCILLATION_CHURN_THRESHOLD + 1 = 4` polls, incremented even when identical middle frames collapse) so both quiet-window settlement and 3-transition oscillation detection complete for every scope under `2 * cap` / `2 * cap + 1` round-robin contention.
  - During `WaitingProdQuiescent` (`InsufficientSamples` / `Settling`), `reconcile_cupel` requeues via `prod_quiescence_poll_secs` (at most half of `prodQuietPeriodSeconds`, clamped to `>= 1`) while keeping the full `prodQuietPeriodSeconds` requirement for `Quiescent` and post-remediation quiet waits unchanged.
- **Empty vs. Non-Empty Fence Plan Manager Preservation (Round 7):**
  - In `drive_active_fence`, when `parsed_plan` carries `target_uid` and `target_generation`, `target_st.generation == expected_gen + 1` preserves `observedFieldManagers` only when `plan.scrub_completed && !plan.actions.is_empty()` (because empty plans are born with `scrub_completed == true` and never call `mark_target_scrub_completed`). Empty plans and incomplete scrubs require `target_st.generation == expected_gen`. `abort_fence_scrub` receives the precomputed `carried_fence_managers` so external generation bumps during an active fence drop stale managers on abort as well.
- **Round 8 Hardening (`2939186` review findings):**
  - **Exact Kubernetes `defaulting.Default` semantics (`discovery.rs`):** `materialize_schema_default` returns `None` immediately when the enclosing schema lacks `"default"`; `apply_schema_defaults` recursively fills missing property defaults (only when the property itself declares `"default"`), non-nullable `null` defaults, `additionalProperties` map entries, and `items` array elements without synthesizing absent nested objects.
  - **Clamped observation scope windows (`kube_port/mod.rs`):** Added `MAX_OBSERVATION_SCOPE_PROTECT_SECS = 900` and `MAX_OBSERVATION_SCOPE_STALE_SECS = 1_800`, clamped `protect_secs_for_quiet_period(q) = (q + 60).clamp(120, 900)`, added `stale_secs_for_protect(p) = (p * 2).clamp(600, 1_800)`, and clamped `protect_secs` inside `ObservationHistoryCache::get_or_admit_with_protect` so extreme `prodQuietPeriodSeconds` values cannot pin cache slots across tenants.
  - **Interrupted post-unfence completion recovery (`reconciler/target_control.rs`, `reconciler/mod.rs`):** Added Step 5b `finish_interrupted_completed_unfence` immediately after `finish_interrupted_abort` to recover `RecordingRemediationAttempt` + `RemediationReceiptOutcome::Completed` after an unfence already landed, carrying `observedFieldManagers` across the `+1` generation hop, clearing `targetLock`, and transitioning to `WaitingPostRemediationSettle` (where rollout completion is still enforced).
  - **Shared bounce guard (`port.rs`, `kube_port/workload.rs`):** Extracted `ensure_target_not_fenced_or_circuit_broken` and called it from both `KubeClusterPort::bounce_target_pods_async` and `InMemoryCluster::bounce_target_pods`.
  - **Discovery cache eviction & empty-version keying (`discovery.rs`):** `record_api_resource_list` now calls `evict_group_version_meta(group, version)` before locking `resource_meta` so `crd_status_defaults` refreshes on every discovery pass; `evict_group_version_meta` also evicts empty-version entries for `group`; `invalidate_resource_meta` clears matching `(group, *, resource)` entries when `gvr.version` is empty; `extract_crd_status_default` returns `(resolved_ver, default_opt)` so unversioned CRDs (e.g., `v1beta1`) cache under their real served version instead of `"v1"`.

## Next Phase

- **Phase 3 (`antigravity/add-controller-runtime`):** Wire the live `KubeClusterPort` and `KubeSandboxBackend` into the controller binary/runtime loop (`kube::runtime::Controller`).
