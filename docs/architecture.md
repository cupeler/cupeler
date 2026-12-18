# Cupeler Architecture

## 1. Origin & Formal Property: Eventually Stable Reconciliation via Clean-Start Oracle

A *cupeler* (`/ˈkjuːpələr/`) is an assayer who tests metal purity in a *cupel*
by oxidizing and stripping away accumulated dross and impurities. `cupeler`
applies the same principle to Kubernetes controllers and operators: once a live
cluster has stopped changing, a fresh copy of the operator started from clean,
sanitized inputs must converge to the exact same observable state as the live
controller.

This property is **Eventually Stable Reconciliation (ESR)** from Anvil
(OSDI 2024) and **MIP-0003** (`minkgw/minkgw#50`). Any divergence between the
live cluster and the clean-start shadow exposes **history dependence**:

- missed watch or internal event-bus notifications (e.g., split finalizer delete
  paths like `minkgw/minkgw#49` or prune eviction bypasses like
  `minkgw/minkgw#51`),
- stale or leaked `.status` fields (e.g., `status.parents` entries not cleaned
  up or compared without parent identity like `minkgw/minkgw#52`),
- orphaned child resources left behind by a deleted parent, or
- poisoned in-memory controller state or multi-controller SSA write wars.

### Why `?dryRun=All` Is Insufficient

Kubernetes `?dryRun=All` against a production API server cannot test multi-step
reconcilers: if step 1 creates or patches an object and step 2 reads that object
from the watch cache or via `GET`, `?dryRun=All` drops step 1's write, causing
step 2 to fail or compute the wrong decision. `cupeler` therefore runs a real,
disposable scratch control plane (`kube-apiserver` + pre-seeded `kine` SQLite)
inside an isolated namespace so the unmodified target operator binary runs its
genuine reconciliation loop end-to-end.

---

## 2. Six-Stage Zero-Recompile Assay Pipeline

```mermaid
flowchart TD
    A["1. Auto-Discovery (Deployment, SA RBAC, ownerReferences, managedFields)"] --> B["2. WaitProdQuiescent (watch write churn across prodQuietPeriod)"]
    B -- "churn without generation advance" --> O{"Write war or hot-loop?"}
    O -- "2+ managers" --> CB["CircuitBreak (pause annotation / scale 0)"]
    O -- "1 manager" --> HL["Flag SingleControllerHotLoop"]
    B -- "quiescent" --> C["3. SnapshotAndSanitize (strip children, owned status, keep uid/generation)"]
    C --> D["4. BootScratchSandbox (cupeler-assay-id Namespace, NetworkPolicy, kine SQLite, Shadow Pod)"]
    D --> E["5. WaitShadowQuiescent and Canonical Diff (replayExternalStatus + volatile field strip)"]
    E -- "converged" --> P["Pass (teardown sandbox, record Converged)"]
    E -- "diverged and audit mode" --> AU["Report Diverged (record DriftClass and recommendation)"]
    E -- "diverged and remediate mode" --> R["6. Guarded Remediation (Bounce or Fence -> Scrub -> Unfence/Restart)"]
```

1. **Auto-Discovery (~80% automatic):** Given `spec.targetRef` pointing at a
   live controller `Deployment`, inspect its container image/args/env, its
   `ServiceAccount` RBAC (`get`/`list`/`watch` verbs identify watched input
   GVRs; `create`/`update`/`patch`/`delete` verbs identify candidate output
   GVRs; `create` scopes child ownership; `*/status` write rules identify
   status outputs; non-listable resources such as `tokenreviews`,
   `subjectaccessreviews`, and `bindings` are excluded before discovery),
   `metadata.ownerReferences`, API `served_versions` alongside complete built-in
   Kubernetes group defaults (without guessing `"v1"` for unversioned custom
   resources), per-GVR `ResourceScope` (`Cluster` vs. `Namespaces(BTreeSet)`),
   and live `metadata.managedFields[].manager`. Discovery completeness flags
   (`discoveryHasWildcardRbac`, `discoveryHasUnversionedCrd`) and
   shadow-learned field managers (`observedFieldManagers`) are persisted
   directly in `CupelStatus`. Explicit overrides in `spec.discovery` and
   `spec.statusStrip` cover unowned cross-namespace children, shared `.status`
   slices, and recovery evidence.
2. **Wait for Prod Quiescence & Oscillation Detection:** Sample `resourceVersion`
   and `generation` across footprint-scoped GVRs until zero spec or status
   churn occurs for `prodQuietPeriodSeconds`. Persistent `resourceVersion`
   churn (`PROD_OSCILLATION_CHURN_THRESHOLD = 3`) without `metadata.generation`
   advancing flags either a `SingleControllerHotLoop` (1 field manager) or a
   `TwoControllerWriteWar` (2+ conflicting managers involving a target manager
   with per-field-path bounce counting so a single multi-field revert never
   falsely trips the breaker).
3. **Snapshot & Sanitize Inputs:**
   - Capture environment-owned `.status` fragments (e.g.,
     `Service.status.loadBalancer`) before stripping children so they can be
     replayed during the shadow run.
   - Strip controller-provisioned child objects: requires an input owner (or
     dangling ref matching a watched input GVR), `controller: true`
     `ownerReference` unconditionally excluding built-in subcontroller
     hierarchies (such as `Deployment -> ReplicaSet -> Pod` or
     `Service -> EndpointSlice`, even when the target co-manages fields on those
     objects), `create` permission within the target's `ResourceScope`, plus
     confirmed `managedFields` attribution once `explicit_field_managers` or
     shadow-learned `observedFieldManagers` are established (deferring negative
     `managedFields` filtering until confirmed so default kubebuilder `"manager"`
     names work without manual hints), plus `spec.discovery.extraChildSelectors`.
   - Preserve surviving co-managed objects (such as a ReplicaSet `Pod` patched
     by the target operator) while protecting root input payloads (never
     stripping `.spec` or `.data` paths from root inputs). Unambiguously unique
     or explicitly opted-in (`spec.discovery.fieldManagers`) paths are stripped
     pre-seed (`comanaged_field_paths` / `SpecMismatch`), while shared default
     managers (such as kubebuilder `"manager"`) are attributed by actual
     shadow mutations relative to the boot seed rather than stripping other
     operators' fields cluster-wide. Keyed associative list elements
     (`k:{"name":...}` -> `f:...`) are handled without clobbering sibling
     elements and without flattening unsupported selectors (`v:...` / `i:...`)
     to parent objects.
   - Preserve `recoveryEvidence` objects as metadata shells (`uid`,
     `ownerReferences`, labels, annotations) with `.spec` and `.status` removed
     when a controller intentionally relies on durable existence across cold
     starts (MIP-0003 §2.3).
   - Strip controller-owned `.status` via `StatusOwnership::strip_status`—either
     whole `.status` (`WholeStatus`) or controller-owned slices
     (`SharedSliceByField`, such as Gateway API
     `status.parents[?(@.controllerName == '...')]`).
4. **Boot Ephemeral Scratch Sandbox:** Provision an isolated
   `cupeler-assay-<id>` `Namespace`, pre-seed a `kine` SQLite database (failing
   with `CupelPhase::Inconclusive` / `AssayVerdict::SandboxFailed` if real
   referenced `Namespace` objects are missing, projected via chunked Secrets,
   while `ClusterPort::snapshot_cluster` guarantees real `v1/Namespace` objects
   for referenced namespaces), start `kine` + `kube-apiserver`
   (`--storage-media-type=application/json`, numeric `UID`/`GID`/`fsGroup =
   65534`, `readOnlyRootFilesystem: true`, `sizeLimit`-bounded `emptyDir`s, and
   `NET_BIND_SERVICE` capability on `kube-apiserver`), apply default-deny
   `NetworkPolicy` lockdown (plus paired positive-control and locked-down
   egress canary Pods invoked with direct `nc` argv), and launch a cloned Pod of
   the target operator pointing solely at the scratch `kube-apiserver`.
5. **Wait for Shadow Quiescence & Canonical Diff:** Observe the scratch control
   plane until no mutations occur for `oracleQuietPeriodSeconds` (failing with
   `ShadowTimedOut` if `maxSettleTimeoutSeconds` is exceeded, or
   `CupelPhase::Inconclusive` / `SandboxFailed` on sandbox crashes or missing
   seed namespaces). Learn concrete `metadata.managedFields[].manager` names
   written inside the sandbox (`observe_shadow_writes` comparing `shadow`
   against the boot-time `SanitizedSeed`, skipping `/status` and reserved
   control-plane writers such as `kubelet` and `kube-apiserver`, ignoring `time`
   drift, preferring newly created objects inside creatable scopes for
   `status.observedFieldManagers` bound to `observedManagersTargetUid` and
   `observedManagersTargetGeneration` so subsequent scheduled assays reuse them
   in 1 sandbox pass while new target generations reset cleanly, and preserving
   object-local `changed_comanaged_paths` from other in-scope non-reserved
   patch writers without granting them cluster-wide ownership), triggering a
   1-pass `RefiningFieldManagers` re-seed if newly confirmed managers change
   the sanitized seed. Re-verify target `UID`, `generation`, rollout completion,
   and `SanitizedSeed::digest()` before accepting results (ignoring target
   status/`resourceVersion` noise; note that updates to `.status` on other
   watched input objects still invalidate an active run via
   `SnapshotChanged`, bounding retries at `MAX_SNAPSHOT_INVALIDATIONS = 3` and
   recording `CupelPhase::Inconclusive` / `AssayVerdict::Inconclusive` rather
   than false divergence). Normalize volatile fields (`resourceVersion`,
   `managedFields`, `lastTransitionTime`, `selfLink`, empty vs. absent status
   slices, server-allocated Service/PVC/Pod fields while preserving `"clusterIP":
   "None"` on headless Services, intermediate child UID links, built-in
   controller metadata stamps, and `spec.diff.ignorePaths`) and diff whole
   canonical objects (`Live Prod Observable` vs. `Fresh Shadow Observable`).
6. **Guarded Remediation (`audit` vs. `remediate`):**
   - *Same-namespace & target-SA enforcement:* `Cupel` targets are validated
     against the `Cupel` namespace and `spec.discovery` selectors are bounded
     by the target `ServiceAccount`'s RBAC (and verified pre-fence before any
     scale-down); every delete/strip enforces target-SA impersonation,
     `uid`/`resourceVersion` preconditions, and `remediation.maxScrubOps`.
     Fences (`cupeler.org/fenced-by`) and circuit breakers
     (`cupeler.org/circuit-broken-by`) enforce atomic mutual exclusion over
     target ownership so concurrent sibling `Cupel`s wait cleanly for release and
     reassess rather than mixing control annotations or clobbering
     `pre-fence-replicas`.
   - *In-memory / missed-event drift* (prod lacks objects or status that a
     clean start creates): `BounceTargetPods`, followed by waiting for rollout
     completion (`observedGeneration >= generation`, `status.replicas ==
     spec.replicas` so surge pods finish scaling down, `updatedReplicas`, and
     `availableReplicas`) and a fresh `prodQuietPeriodSeconds` window before
     re-assaying.
   - *Leftover `.status` or orphaned child objects* (prod retains state that a
     clean start omits or mismatches): strict 2-phase ordering—write
     `Remediating` + `ActiveTargetLock` and **FenceTarget** (pause annotation /
     scale to `0`, persisting `generation` and `fenced_at_secs` in
     `PersistedFencePlan`), wait for `are_pods_terminated()` (`observedGeneration
     >= generation`, zero `status.replicas`, and confirmation from
     `terminatingReplicas` or live owned `Pod`s, bounded by
     `MAX_FENCE_DRAIN_WAIT_SECS = 120`, immediately cancelling obsolete scrubs via
     `FenceCancelled` without running scrub actions if `Cupel` switches away
     from `Remediate` or bumps generation mid-drain), then execute
     **ScrubOrphanedObject / ScrubStaleStatus** inside a single shared
     `drive_active_fence` executor that aborts cleanly (`ScrubAbandoned`,
     restoring replicas and counting the attempt) on terminal
     `Forbidden`/`Conflict`/`Invalid` errors while retrying transient `Transport`
     errors, **UnfenceAndRestartTarget**, and wait for rollout + fresh quiet
     period.
   - *Two-controller SSA oscillation / write war*: **CircuitBreak** persists
     `ActiveTargetLock` ahead of scale-down (`Remediating` ->
     `CircuitBreakingTarget`), records `circuit-broken-by` /
     `circuit-broken-generation` / `pre-fence-replicas`, applies the pause
     annotation, and scales the offending `Deployment` to `0`, clearing cleanly
     on `Cupel` deletion, invalid spec edit, target edit, or `Cupel`
     generation/mode reset (and allowing observer `Cupel`s in `CircuitBroken` to
     reassess cleanly once the breaker owner removes the live latch).
     Single-writer churn (`SingleControllerHotLoop`) is report-only and never
     scales to `0`.

---

## 3. Four Critical Implementation Details

1. **Direct `kine` SQLite Pre-Seeding (Never `POST` Snapshots via REST):**
   `POST`ing objects to a fresh `kube-apiserver` regenerates `metadata.uid` and
   resets `metadata.generation` to `1`. That breaks controllers deriving child
   names or hashes from parent `UID`, and causes `status.observedGeneration`
   (`1` vs. prod's `N`) mismatches. `cupeler-sandbox` writes rows idempotently
   into the `k3s-io/kine` SQLite schema (`CREATE TABLE kine (...)` using
   upstream `DefaultStorageFactory` + `SpecialDefaultResourcePrefixes` keys,
   while preserving real `v1/Namespace` objects), stripping `resourceVersion`
   and preserving exact `metadata.uid` and `generation`.
2. **Environment-Owned `.status` Replay Stub (`replayExternalStatus`):**
   A scratch sandbox runs without `kubelet`, cloud load-balancer controllers, or
   core `Deployment` controllers. When the shadow operator provisions a child
   object (such as a `Service` or `Deployment`) matching a prod key captured
   before sanitization, `cupeler`'s replay stub patches the saved
   environment-owned `.status` fragment (e.g., `Service.status.loadBalancer.ingress`)
   onto the scratch object so status-dependent reconcilers can finish converging.
3. **Default-Deny Egress `NetworkPolicy` & Secret/Token Isolation:**
   Shadow operator Pods strip `envFrom`, non-allowlisted `env` variables,
   non-allowlisted `volumes`/`volumeMounts`, `ports` (`hostPort`),
   `volumeDevices`, `priorityClassName`, and `imagePullSecrets` (unless
   explicitly opted in via `podOverrides.imagePullSecrets`), disambiguate any
   `cupeler-tmp` volume name conflict and bound `emptyDir` volumes with
   `sizeLimit`, build hardened `SecurityContext` and `PodSecurityContext` from
   allowlists (`runAsNonRoot: true`, numeric `runAsUser: 65532` fallback, non-zero
   UID/GID/`fsGroup`/`supplementalGroups` and `Localhost` seccomp only,
   `readOnlyRootFilesystem: true`, `drop: ["ALL"]`, `automountServiceAccountToken:
   false`), use an injected `KUBECONFIG` pointing only at the scratch
   `kube-apiserver`, and enforce strict `NetworkPolicy` rules (`Ingress`: allow
   TCP `6443` only from the shadow Pod and `cupeler` controller namespace;
   `Egress`: allow TCP `6443` to the scratch apiserver Pod only). Stateful
   operators cannot reach production backends or secrets during an assay.
4. **Leader-Election & Container Overrides (`podOverrides`):**
   Shadow Pods select `containerName` / `kubectl.kubernetes.io/default-container`
   (or require explicit selection on multi-container Pods via
   `InvalidManifest`), strip both single-dash (`-kubeconfig`, `-master`,
   `-leader-elect`) and double-dash CLI flag forms across `command` and `args`,
   rewrite leader-election flags to `false`, and sanitize target
   `coordination.k8s.io/v1` `Lease`s from the scratch seed so the shadow
   controller begins reconciling immediately without waiting out a prod lease
   TTL.

---

## 4. Closing *"Quis custodiet ipsos custodes?"*

`cupeler` itself is a small, domain-agnostic Kubernetes controller managing
`Cupel` (`cupeler.org/v1alpha1`) resources. Its reconciliation loop is formally
checked from day one in `crates/cupeler-controller` using **MIP-0003's bounded
ESR explorer**:

- **Zero Ephemeral-Only State:** Progress across restarts relies exclusively on
  durable cluster state (`Cupel` finalizer `cupeler.org/finalizer`, `CupelStatus`
  with `assayRunCounter`, `activeTargetLock`, `snapshotInvalidationCount`,
  `observedFieldManagers`, `observedManagersTargetUid`,
  `observedManagersTargetGeneration`, `discoveryHasWildcardRbac`,
  `discoveryHasUnversionedCrd`, `nextAssayAtSecs`, `lastRemediationAtSecs`, and
  bounded `remediationAttempts`, target-UID/generation and
  `SanitizedSeed::digest()`-bound `cupeler-assay-*` sandboxes, and
  `cupeler.org/fenced-by`, `cupeler.org/pre-fence-replicas`,
  `cupeler.org/fence-plan`, `cupeler.org/circuit-broken`,
  `cupeler.org/circuit-broken-by`, and `cupeler.org/circuit-broken-generation`
  annotations on the target `Deployment`). Mid-flight `ControllerRestart`,
  generalized transient port write faults (including write-ahead circuit-breaker
  locking), sticky scrub `Forbidden`/`Conflict` faults, mid-drain `SwitchToAudit`
  cancellations, invalid spec edits, and retargeting recover without leaking
  sandboxes, leaving targets fenced or circuit-broken after deletion/retarget,
  or losing pre-fence replica counts.
- **ESR Properties Checked (`esr_checker.rs` & `esr_model.rs`):**
  1. **Termination (no fairness assumption):** Every cycle of system steps lies
     inside a closed strongly connected component (Tarjan SCC) and contains a
     `Timer` step.
  2. **Stability:** All states inside a closed resting component share the same
     canonical observable.
  3. **Declarative Resting Invariants:** Closed resting states must have zero
     leaked sandboxes, zero leaked `activeTargetLock` entries or fence/pause/
     circuit-breaker annotations on deletion or non-remediating/non-broken
     rest, preserved built-in subcontroller children (e.g., `EndpointSlice`),
     and restored replica counts.
  4. **Clean-Start Convergence:** Every resting state's observable matches a
     fresh `cupeler` controller started on the resting cluster with `Cupel.status`
     and `cupeler`-owned sandboxes stripped.

### Dependency Contract & Abstraction-Gap Matrix

| Component / Gap | Model Assumption (`esr_model.rs`) | Production Reality (`kube-apiserver` + `kine`) | Mitigation |
| --- | --- | --- | --- |
| **ClusterPort** | Atomic per-step operations with `resourceVersion`/`uid` CAS checks, target-SA RBAC enforcement, `NotFound` eviction, sticky scrub faults, and transient transport fault injection | Concurrent HTTP/TLS calls over `kube::Client` | Single-key controller queue, CAS preconditions, write-ahead locks, 2-phase drain (`DrainFencedPods` / `terminatingReplicas`), and target-SA impersonation |
| **Reconcile Atomicity** | Each `reconcile_cupel` call runs atomically between modeled steps | `kube-runtime` serializes per-object reconciles | Keep controller state strictly in cluster objects |
| **Sandbox Lifecycle** | Abstract `SandboxBackend` bound to `SanitizedSeed::digest()`, `target_uid`, and `target_generation` settles cleanly, fails, or times out | Real `kine` + `kube-apiserver` + shadow Pod startup | Digest/target invalidation + `MAX_SNAPSHOT_INVALIDATIONS` (`Inconclusive`) + `maxSettleTimeoutSeconds` + finalizer cleanup |
| **Bounded World** | Bounded `Cupel` user actions (`InvalidSpec`, `RetargetMissingDeployment`, mode switches mid-drain, deletes), periodic schedule advances, generalized + sticky port faults, and `ControllerRestart` faults | Unbounded cluster timeline | Multiple targeted scenarios + retry-bound + mutant tests in CI |
