# `cupeler-k8s-model`

Reusable Kubernetes model types, JSON/`FieldsV1` path helpers, observable
canonicalization, injectable clock, clean-start oracle sanitization, and a
dev-only value-owned in-memory Kubernetes API server harness behind
`kube::Client` for bounded ESR verification (`cupeler`).

## Feature Flags & Dev-Only Isolation

| Feature | Dependencies added | Intended use |
| --- | --- | --- |
| `default` (`[]`) | `cupeler`, `serde`, `serde_json` | Production library crates (`cupeler-core`). Zero async, TLS, or HTTP dependencies. |
| `test-harness` | `http`, `http-body-util`, `kube` (`client`), `tokio` (`rt`, `sync`), `tower` (`util`) | `[dev-dependencies]` only. Enables `api_server` and `harness`. |
| `paused-time` | `test-harness`, `tokio/test-util` | `[dev-dependencies]` only. Enables `KubeHarness::new_paused` for controllers that await `tokio::time` timers. |
| `proptest` | `proptest` | `[dev-dependencies]` only. Enables `strategies` for generated clusters. |

Keep `test-harness`, `paused-time`, and `proptest` strictly in
`[dev-dependencies]`. CI verifies that production dependency trees
(`cupeler-cli`, `cupeler-core`, `cupeler-controller`) never enable them or
`tokio/test-util`, and that `cupeler-k8s-model --no-default-features` pulls no
async, HTTP, or `proptest` crates.

`KubeHarness::new(default_ns)` always constructs a plain `current_thread` Tokio
runtime (never `start_paused`), even when the `paused-time` feature is enabled.
Call `KubeHarness::new_paused(default_ns)` explicitly when paused Tokio timers
are required.

## Modules

### Always available (default features)

- `types`: `GvrSelector`, `ObjectKey`, `StatusStripKind`, `StatusStripRule`,
  `IgnorePathRule`, `ListKeyScalar`, `FieldPathSegment`, `OwnerRefSummary`,
  `StoredObject`, and `ClusterSnapshot` (wire-compatible with `cupeler-types`
  without depending on `schemars` or `cupeler-types`).
- `hash_ext`: Re-exports `DeterministicBuildHasher` and `DeterministicHasher`
  from `cupeler` and adds `DeterministicHasherExt` (`write_object_key`,
  `write_json`).
- `paths`: `FieldsV1` and JSON path helpers (`get_path`, `get_managed_path`,
  `parse_ignore_path`, `remove_ignored_path`, `match_ignore_path`,
  `ParsedIgnorePathRule`, `parse_ignore_rules`).
- `canonical`: `CanonicalizeOptions`, `canonicalize_value`,
  `canonicalize_value_for_gvr`, `canonicalize_status`,
  `canonicalize_status_in_conditions`, and `eq_without_rv_and_managed` (ignores
  only top-level `/metadata/resourceVersion` and `/metadata/managedFields`,
  preserving `lastTransitionTime` and user payload keys).
- `oracle`: `OracleSanitizeConfig`, `RecoveryEvidence`,
  `apply_status_strip_rule`, and `clean_cluster_for_oracle`.
- `clock`: `Clock`, `SystemClock`, value-owned `ManualClock(u64)` (no
  `Arc`/`Mutex`), and pure-`std` `format_unix_secs_rfc3339`.

### Behind `test-harness` (dev-only)

- `api_server`: Value-owned `InMemoryApiServer`, `ResourceRegistry` /
  `ResourceRegistration`, `GenerationStrategy`, `ListTopology`, `ApiFault`,
  `RbacRequest` / `RbacPolicyFn`, `WatchDelta`, `RvValue`, `RvDomainTable`,
  `CounterDomainTable`, `TimeRelationSpec`, `TimeRelations`, and
  `ServerStateKey`.
- `harness`: Non-`Clone` `KubeHarness`, `TransportMode`, `StepReplay`,
  `StepRun`, `CapturedRequest`, `RecordedResponse`, `RecordedExchange`,
  `ClockSample`, projected `*Key` types, `ReplayBodyProjector`, and
  `JsonBodyProjector`.

### Behind `proptest` (dev-only)

- `strategies`: `cluster_snapshot`, `SnapshotShape`, `ResourceShape`, and
  `conditions`. You supply `spec` and `status` strategies, and the clusters come
  with the relations that controllers get wrong: owner chains, deleted owners,
  fields shared between managers, finalizers, and objects being deleted.

```rust
use cupeler_k8s_model::GvrSelector;
use cupeler_k8s_model::strategies::{ResourceShape, SnapshotShape, cluster_snapshot, conditions};
use proptest::prelude::*;
use serde_json::json;

fn shape() -> SnapshotShape {
    let widgets = ResourceShape::new(GvrSelector::new("example.org", "v1", "widgets"), "Widget")
        .spec((0..3).prop_map(|size| json!({ "size": size })))
        .status(conditions(["Ready"]).prop_map(|c| json!({ "conditions": c })));
    let services = ResourceShape::new(GvrSelector::core("v1", "services"), "Service");
    SnapshotShape::new([widgets, services]).managers(["widget-controller", "user"])
}

proptest! {
    #[test]
    fn holds_for_any_cluster(cluster in cluster_snapshot(&shape())) {
        // Call your controller's pure functions here, or seed an `InMemoryApiServer`.
        for object in cluster.objects.values() {
            prop_assert!(!object.has_malformed_owner_references());
        }
    }
}
```

## Fail-Closed `InMemoryApiServer` / `KubeHarness` Contract

- **Value-owned model state:** Cloned ESR model states own `InMemoryApiServer`,
  `ManualClock`, and `StepReplay<I>` by value (no `Arc<Mutex<_>>` aliasing).
  `KubeHarness` temporarily moves the server into its internal slot using
  `std::mem::take` and restores it via a `Drop` guard even on panic.
  `StepReplay<I>` requires only `I: Clone`, allowing typed `k8s-openapi` /
  `kube` objects with non-`Eq`/non-`Hash` `ObjectMeta` to be projected into a
  comparable `StepReplayKey`.
- **Fail-closed modeling gaps:** Any unmodeled operation latches
  `modeling_gap = Some(Inconclusive(...))` on `InMemoryApiServer` and returns
  HTTP `500`. Both `KubeHarness::run_atomic` and `KubeHarness::run_step` check
  `take_modeling_gap()` before returning (ahead of replay errors) and surface
  `Err(Inconclusive)` even when the reconciler swallows HTTP errors and returns
  `Ok(())`. Latched gaps include:
  - unregistered GVRs (including unregistered built-ins such as `batch/v1/jobs`
    or `v1/pods`),
  - unknown Server-Side Apply list topologies (every array encountered during
    SSA validation, extraction, conflict detection, merge, or pruning must be
    registered as `Atomic`, `MapByKeys`, or `Set`), and missing or `null` merge
    keys on `MapByKeys` elements in either the patch or the live object
    (for built-in `v1/services` `spec.ports` and `apps/v1/deployments`
    container `ports`, omitted `protocol` defaults to `"TCP"` on writes),
  - `application/strategic-merge-patch+json`, non-JSON or non-object SSA bodies,
  - streaming watch queries (`?watch=true`), `dryRun`, `resourceVersionMatch`,
    non-`Ignore` `fieldValidation`, `POST` with `metadata.generateName`,
    `DELETE` collection, unsupported `fieldSelector` keys, non-`Background`
    `propagationPolicy`, `orphanDependents`, and `gracePeriodSeconds`,
  - concurrent in-flight mutating HTTP overlap detected synchronously at
    `Service::call` (before returning the async future) and leaked background
    `tokio::spawn` tasks detected via runtime task count + run-ID tagging.
- **SSA parity status:** Server-Side Apply and `Update` `managedFields`
  tracking (including `decodeLiveOrNew` starting-manager handling, per-element
  `MapByKeys`/`Set` update diffs, `MapByKeys` item retention requiring merge key
  field ownership or `.` matching `structured-merge-diff v6.3.0`, returning
  `422 Invalid` on schema-governed CRD fields (`ResourceRegistration::is_crd`,
  including CRDs inside `*.k8s.io` groups, excluding top-level `ObjectMeta`
  `/metadata/*`, which normalizes emptied `labels`, `annotations`, `finalizers`,
  and `ownerReferences` while preserving explicit `f:labels: {}` /
  `f:annotations: {}` ownership) when omitting a co-owned field would empty a
  previously non-empty list or object (built-in types treat it as empty and
  remove the field), skipping empty `Set`/`MapByKeys` lists when computing Apply
  ownership regardless of live length (keeping `Atomic` lists and the
  `before-first-apply` Update path intact; explicit empty objects still record
  `{}`), matching `kube-apiserver v1.34.3` on explicit `entries: []` (200 sole
  / 422 co-owned) and explicit `spec: {}` (422 sole & co-owned when emptying a
  non-empty object), strict
  `DeleteOptions.preconditions` typing (returns `400` in the model;
  `kube-apiserver` returns `500`, rejecting either way), custom-resource
  `/scale` RV-less updates, and whole-object `managed.is_empty()` checks for
  `before-first-apply`) are exercised offline against `InMemoryApiServer` in CI
  via `crates/cupeler-kine-harness/tests/apiserver_ssa_parity.rs` (including
  `StatusPatcher::with_ssa`). Known nuances: (1) `/scale` `managedFields`
  tracking models stricter built-in HPA conflict behavior across both custom
  resources and `apps/v1/deployments` rather than every version-specific
  `ScaleREST` ownership quirk; (2) atomic maps on built-in types (such as
  Service `spec.selector`, Pod/Deployment template `nodeSelector`, and
  Deployment `spec.selector`) are currently merged key-by-key rather than
  tracked as single atomic map fields (`ListTopology` models list granularity
  only); (3) synthesized `before-first-apply` Update entries keep empty
  associative list markers intact; and (4) built-in `Update` writes of an empty
  map (such as `ConfigMap` `data: {}`) record an empty map entry whereas
  `kube-apiserver` omits it. The matching live `kine v0.14.5` +
  `kube-apiserver v1.34.3`
  test in that file runs in CI via the checksum-pinned `Live apiserver SSA
  parity` job and locally via
  `cargo test -p cupeler-kine-harness --test apiserver_ssa_parity -- --ignored`
  when `kine` and `kube-apiserver` binaries are installed.
- **Per-resource `generation`, unconditional updates, and graceful deletion:**
  `CrdWithStatusSubresource` bumps `generation` only on changes outside
  `.metadata` and `.status`; `CrdWithoutStatusSubresource` bumps on any change
  outside `.metadata`; `SpecOnly` (e.g., `PodDisruptionBudget`) bumps only on
  `.spec` changes; `AppsV1Deployment` bumps on `.spec` or
  `.metadata.annotations` changes (never on identical repeats); `NoGeneration`
  never bumps on non-deletion updates. Spec/body changes continue bumping
  `generation` while `deletionTimestamp` is set (finalizer-only cleanup does
  not). `PUT` (including `/status` and `/scale`) without
  `metadata.resourceVersion` returns `422` when `allow_unconditional_update` is
  `false` (CRDs, `Lease`, `PodDisruptionBudget`). `POST` with a non-empty
  `metadata.resourceVersion` returns `400`. Universally, the **first** `DELETE`
  that sets `metadata.deletionTimestamp` on a finalized object increments
  `metadata.generation` by 1 when `generation > 0`; repeated `DELETE` calls
  while `deletionTimestamp` is set are no-ops.
- **Endpoint isolation, fault injection, & diff ledger:** When
  `has_status_subresource` is `true`, main-resource writes ignore `.status` and
  `/status` writes ignore non-`.status` fields. `/scale` reads and writes
  `spec.replicas` / `status.replicas` (sharing `spec.replicas` field ownership
  with main-resource writes). `inject_write_fault(fault, skip_writes, count)`
  matches mutating requests only so preceding `GET`/`LIST` calls do not
  consume a lost-write-response fault. `last_changed_paths()` records RFC 6901
  JSON pointers (ignoring only `/metadata/resourceVersion` and
  `/metadata/managedFields`, preserving `lastTransitionTime`), and
  `created_or_deleted_objects()` reports any create/delete since the last
  `reset_step_ledger()` (even if canceled out), so
  `cupeler::PeriodicWriteRule` allowlists can be checked safely.
- **Revision, counter, and time-relation projections:** `RvDomainTable` and
  `CounterDomainTable` map absent values to `0` and present values (including
  `"0"` / `0`) to 1-based ranks (`>= 1`). `project_state_key` omits exact
  `metadata.creationTimestamp` and `metadata.deletionTimestamp` age by default
  (`deletionTimestamp` keeps only a present/absent bit); controllers depending
  on object age or deletion timeouts should declare those paths via
  `TimeRelations::with_timestamp` or
  `TimeRelations::with_age_threshold(pointer, threshold_secs)`. Condition
  timestamps always project into bounded `TimestampRelation` values so
  timestamp-only write loops cannot hide behind collapsed raw timestamps.
  If a modeling gap is latched (including via direct `handle_http` calls),
  `project_state_key` fails closed by returning `Err(Inconclusive)`.
- **`TransportMode::Step` record/replay:** `KubeHarness::run_step` replays
  `clock_reads`, `exchanges`, and `pending_request` strictly (divergences and
  clock-read count mismatches return `Err(Inconclusive)`), then switches to the
  live `ManualClock` and pauses at the next HTTP request via biased
  `std::future::poll_fn` polling `pause_notify.notified()` before the reconcile
  future (no `tokio/macros` required). `JsonBodyProjector` projects empty
  bodies to `JsonBodyKey::Empty`, projects valid JSON canonically, and fails
  closed with `Err(Inconclusive)` on non-empty non-JSON bodies.

## Versioning & MSRV

- Pre-1.0 SemVer (`0.2.0`): minor bumps (`0.x.0`) may introduce breaking API
  changes; patch bumps (`0.2.x`) are backwards-compatible.
- Minimum Supported Rust Version (MSRV): **1.100.1** (Edition 2024).
- `#![forbid(unsafe_code)]`.

## Tests

Run both default and all-features test suites:

```bash
cargo test -p cupeler-k8s-model
cargo test -p cupeler-k8s-model --all-features
```
