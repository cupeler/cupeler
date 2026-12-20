# Cupeler Phase 2b Notes (`KubeClusterPort`)

## Status & Pull Request

- **Phase:** 2b — Live `KubeClusterPort` implementation & target Deployment/CRD provisioning
- **Pull request:** https://github.com/cupeler/cupeler/pull/5 (`cupeler/cupeler#5`)
- **Branch:** `antigravity/add-kube-cluster-port`
- **Base commits:**
  - `8fce9d1` — `feat(controller): add live KubeClusterPort and wire target Deployment/CRD provisioning`
  - `6898a92` — `fix(controller): address PR #5 review findings on KubeClusterPort`
- **CI runs (prior commits):** `50557614449`, `50560912322`
- **Review rounds:**
  - **Round 1:** 11 review threads resolved (committed in `6898a92`).
  - **Round 2:** 6 review threads (+ 1 optional test cleanup) addressed locally on `antigravity/add-kube-cluster-port`; pending coordinator push and thread resolution.

## Round 2 Fixes Summary

1. **Astra P1 (`PRRT_kwDOWTgljc7GmAW-`, `dbId=4990728645`) — Preserve target identity across drain wait**
   - `PersistedFencePlan` (`crates/cupeler-controller/src/port.rs`) now persists `target_uid: Option<String>` and `target_generation: Option<i64>` and requires both (non-empty `target_uid`, `target_generation >= 1`) in `is_complete_for_resume`.
   - `apply_target_fence_async` (`crates/cupeler-controller/src/kube_port/workload.rs`) omits `spec.replicas` from the merge patch when the target `Deployment` is already at `0` replicas so `metadata.generation` is not unnecessarily bumped.
   - `shadow_assay.rs` records `target_uid` and the exact expected post-fence `target_generation` (`gen.max(1)` if already at `0`, else `gen.max(1).saturating_add(1)`).
   - `drive_active_fence` (`crates/cupeler-controller/src/reconciler/target_control.rs`) aborts via `abort_fence_scrub` (`ScrubAbandoned`, restoring replicas with zero child mutations) whenever `!plan.scrub_completed` and live `(uid, generation)` diverges from the persisted plan — even if pods finished draining while `replicas == 0`. `ScrubTargetGuard` is constructed from the persisted plan rather than live `target_st`.

2. **Gemini P2 (`PRRT_kwDOWTgljc7Gl-xc`, `dbId=4990718199`) — Discover `/status` subresource existence & verify deletion on 404**
   - `CachedResourceMeta` (`crates/cupeler-controller/src/kube_port/mod.rs`) now records `has_status_subresource: bool`, populated by `record_api_resource_list` from `<plural>/status` entries.
   - `gvr_has_status_subresource` (`crates/cupeler-controller/src/kube_port/discovery.rs`) returns the cached bit or performs a non-impersonated `APIResourceList` GET on `/api/<ver>` or `/apis/<group>/<ver>` (`Ok(false)` on 404).
   - `strip_object_status_async` (`crates/cupeler-controller/src/kube_port/remediate.rs`) targets `Some("status")` or `None` directly with no blind `/status` -> main-resource fallback.
   - `try_put_then_patch_endpoint` returns `Result<(), PortError>` and verifies object absence via non-impersonated `get_opt_unimpersonated` on any `404` from `PUT` or `PATCH`-after-`403` (returning `Ok(())` only if the object is gone, otherwise surfacing `PortError::NotFound`).

3. **Gemini P2 (`PRRT_kwDOWTgljc7Gl-xe`, `dbId=4990718201`) — Strict `spec.versions` storage matching for CRD webhook conversion**
   - `normalize_crd_conversion` (`crates/cupeler-controller/src/kube_port/discovery.rs`) collects `storage_versions` strictly from `spec.versions` entries with `storage == true` (dropping the `status.storedVersions` union).
   - When stripping `conversion.strategy: "Webhook"` to `{"strategy": "None"}`, non-storage entries in `spec.versions` are forced to `served: false` and `status.storedVersions` is reset to `[storage_ver]`.

4. **Gemini P3 (`PRRT_kwDOWTgljc7Gl-xh`, `dbId=4990718204`) — Unfiltered `ReplicaSet` listing**
   - `count_live_owned_pods` (`crates/cupeler-controller/src/kube_port/workload.rs`) calls `list_all_typed(&rs_api)` without `dep.spec.selector` so foreign `ReplicaSet`s (e.g., Argo Rollouts) that omit the Deployment selector labels still register in `foreign_rs_uids`. `pod_api` remains label-filtered.

5. **Astra P2 (`PRRT_kwDOWTgljc7GmAXA`, `dbId=4990728647`) — Reject incomplete paginated LISTs**
   - `for_each_gvr_object_in_scope` (`crates/cupeler-controller/src/kube_port/discovery.rs`) only treats `PortError::NotFound` as skip/break when `continue_token.is_none()`. Mid-scan `404`s return `PortError::Transport`, leaving `observation_history` untouched.

6. **Astra P2 (`PRRT_kwDOWTgljc7GmAXB`, `dbId=4990728648`) — Bound retained observation scopes**
   - `KubeClusterPortConfig` adds `max_observation_scopes: usize` (default `256`, clamped to `>= 1`).
   - `observation_history` is wrapped in `ObservationHistoryCache` with LRU eviction (smallest `last_access` removed when inserting a new scope at capacity).

7. **Optional test cleanup (`kube_port/tests.rs`)**
   - Updated the `/api/v1/namespaces` assertion in snapshot tests from `r.query.is_none()` to `!r.query.as_deref().is_some_and(|q| q.contains("labelSelector="))`.

## Key Invariants

- **`PersistedFencePlan`:**
  - `is_complete_for_resume()` requires `generation`, `fenced_at_secs`, non-empty `assay_id`, non-empty `target_uid`, and `target_generation >= 1`.
  - `target_uid` and `target_generation` capture the post-fence target revision and remain immutable across drain wait; mismatches before `scrub_completed == true` abort cleanly via `ScrubAbandoned`.
- **`KubeClusterPortConfig`:**
  - `max_observation_frames` is clamped to `>= MIN_OBSERVATION_FRAMES`.
  - `max_observation_scopes` defaults to `256` and is clamped to `>= 1`.
- **`CachedResourceMeta`:**
  - Keyed by exact `(group, version, resource)`.
  - Stores `namespaced`, `kind`, and `has_status_subresource` (true iff `<plural>/status` appears in the version's `APIResourceList`).

## Next Phase

- **Phase 3 (`antigravity/add-controller-runtime`):** Wire the live `KubeClusterPort` and `KubeSandboxBackend` into the controller binary/runtime loop (`kube::runtime::Controller`).
