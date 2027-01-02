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
   - Objects written only by explicit `spec.discovery.fieldManagers` names are
     stripped too, and so are the objects below them that only those names wrote.
     This does not carry down to watched inputs, because the shadow run must see
     every input that the live target sees. On this weaker evidence, remediation
     reports leftovers and never deletes them. It also leaves the orphans below
     such a leftover in place: the live target may still react to the leftover,
     and would recreate them. If the target watches the leftover, every orphan
     whose owners do not lead to an input stays too, such as an ownerless
     `extraChildSelectors` match, because it could be for that leftover. The diff
     ignores references to leftovers that stay, since no restart removes them.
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
   `cupeler-assay-<id>` `Namespace` labeled with
   `pod-security.kubernetes.io/enforce: restricted`, pre-seed a `kine` SQLite
   database (failing with `CupelPhase::Inconclusive` /
   `AssayVerdict::SandboxFailed` if real referenced `Namespace` objects are
   missing, synthesizing credential-free `<ns>/default` `ServiceAccount`s with
   `automountServiceAccountToken: false` and `cupeler.org/scratch-synthesized: "true"`
   for scratch Pod admission without importing production credentials (filtered
   out of `read_kine_entries` and `diff_observables` whenever untouched by a
   non-reserved field manager), and seeding deterministic CRD UIDs and
   `status.storedVersions`, projected via chunked Secrets while
   `ClusterPort::snapshot_cluster` unconditionally guarantees real
   `v1/Namespace` objects for referenced namespaces and `target_ns`),
   start `kine` (`?_journal=WAL&cache=shared&_busy_timeout=30000&_txlock=immediate`
   and `--metrics-bind-address=0`) + `kube-apiserver` (`"kube-apiserver"` in
   `command`, `--storage-media-type=application/json`,
   `--disable-admission-plugins=MutatingAdmissionWebhook,ValidatingAdmissionWebhook,ResourceQuota`,
   numeric `UID`/`GID`/`fsGroup = 65534`, `readOnlyRootFilesystem: true`,
   `sizeLimit`-bounded `emptyDir`s, and `drop: ["ALL"]` with zero added
   capabilities on unprivileged port `6443`), apply default-deny
   `NetworkPolicy` lockdown (plus paired positive-control and locked-down
   egress canary Pods invoked with direct `nc` argv and rejected leading-hyphen
   hosts), and launch a cloned Pod of the target operator pointing solely at
   the scratch `kube-apiserver`.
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
   `observedManagersTargetGeneration` so subsequent scheduled assays and
   post-remediation verification after self-initiated bounces/unfences reuse
   them in 1 sandbox pass while external target rollouts reset cleanly, and
   preserving object-local `changed_comanaged_paths` from other in-scope
   non-reserved patch writers without granting them cluster-wide ownership),
   persisting `RefiningFieldManagers` status and monotonic `assayRunCounter`
   before tearing down Pass 1 and booting a 1-pass re-seed directly from
   `Arc::new(refined_seed)` (without re-listing the cluster or colliding on a
   terminating sandbox `Namespace`) and preserving non-explicit confirmed
   managers even when Pass 2 makes zero non-status writes. Check target `UID`,
   `generation`, and rollout completion *before* interpreting terminal shadow
   outcomes, and re-verify prod quiescence plus `SanitizedSeed::digest()`
   (covering canonicalized replay status and child-classification sets) before
   accepting results (bounding retries at `MAX_SNAPSHOT_INVALIDATIONS = 3` and
   recording `CupelPhase::Inconclusive` / `AssayVerdict::Inconclusive` rather
   than false divergence). Detect split finalizer delete drift
   (`prod = Some`, `shadow = None` on seeded inputs) alongside `fieldsV1` `v:`
   set-value finalizer selectors, normalize volatile fields (`resourceVersion`,
   `managedFields`, `lastTransitionTime` including inside `SharedSliceByField`
   `status.conditions` rules, `selfLink`, empty vs. absent status slices,
   server-allocated Service IP addresses while preserving requested
   `ipFamilyPolicy` and headless `"clusterIP": "None"`, directly provisioned
   `Pod` `kube-api-access-*` SA token volumes, bound PVC provisioner/node
   annotations, intermediate child UID links, built-in controller metadata
   stamps and finalizers including `batch.kubernetes.io/job-tracking`, and
   `spec.diff.ignorePaths`) and diff whole canonical objects (`Live Prod
   Observable` vs. `Fresh Shadow Observable`).
6. **Guarded Remediation (`audit` vs. `remediate`):**
   - *Same-namespace, target-SA & conditional target-revision enforcement:*
     `Cupel` targets are validated against the `Cupel` namespace and
     `spec.discovery` / `spec.statusStrip` selectors are bounded by the target
     `ServiceAccount`'s RBAC (intersecting read and `/status`-write scopes
     across namespaces for `statusStrip`, retrying
     `UnauthorizedDiscoveryPolicy` and `DiscoveryIncomplete` on the periodic
     schedule so external RBAC grants recover without editing the `Cupel`,
     requiring named `"delete"`—not `"deletecollection"`—for object deletion
     preflight and `Remediate` selectors, and keeping `recoveryEvidence`
     objects report-only rather than auto-deleting ambiguous markers); every delete/strip enforces target-SA
     impersonation, `uid`/`resourceVersion` preconditions (treating
     already-terminating finalizing objects matching `uid` as idempotently
     deleted on retry), and `remediation.maxScrubOps` plus a
     `MAX_FENCE_PLAN_BYTES = 128 KiB` serialized-plan ceiling
     (`FencePlanTooLarge`). Fence, circuit-breaker, and bounce writes carry
     `TargetExpectedRevision` (`uid` + `generation`) so a concurrent rollout or
     same-name replacement returns `Conflict` and is left untouched. Fences
     (`cupeler.org/fenced-by`) and circuit breakers
     (`cupeler.org/circuit-broken-by`) enforce exact owner mutual exclusion so
     concurrent sibling `Cupel`s wait cleanly and read-only `Audit` `Cupel`s
     never clear unowned manual latches.
   - *In-memory / missed-event drift* (prod lacks objects or status that a
     clean start creates, including missing-in-prod controller `.status`):
     write-ahead `pendingBounce` persisted on `CupelStatus` before calling
     `BounceTargetPods` (reconciled against the target pod template's
     `cupeler.org/restarted-generation` annotation on retry so a status conflict
     or crash consumes `maxRemediationAttempts` exactly once), followed by
     waiting for rollout AND old-pod termination completion
     (`observedGeneration >= generation`, `status.replicas == spec.replicas`,
     `terminatingReplicas == 0`, `live_owned_pods <= desired`,
     `updatedReplicas`, and `availableReplicas`) and starting a full fresh
     `prodQuietPeriodSeconds` window (`WaitingPostRemediationQuiet`) on the
     first observed complete rollout—even if the rollout finished between polls.
   - *Leftover `.status` or orphaned child objects* (prod retains state that a
     clean start omits or mismatches): strict 2-phase ordering—write
     `Remediating` + `ActiveTargetLock` and **FenceTarget** (pause annotation /
     scale to `0`, persisting `assay_id`, `generation`, and `fenced_at_secs` in
     `PersistedFencePlan`), wait for `are_pods_terminated()` (`observedGeneration
     >= generation`, zero `status.replicas`, and confirmation from
     `terminatingReplicas` or live owned `Pod`s, bounded by
     `MAX_FENCE_DRAIN_WAIT_SECS = 120`, immediately cancelling obsolete scrubs via
     `FenceCancelled` without running scrub actions if `Cupel` switches away
     from `Remediate` or bumps generation mid-drain, or aborting via
     `ScrubAbandoned` if `cupeler.org/fence-plan` is missing, malformed, or
     missing required fields such as `fencedAtSecs`), execute
     **ScrubOrphanedObject / ScrubStaleStatus** inside a single shared
     `drive_active_fence` executor that aborts cleanly (`ScrubAbandoned`,
     restoring replicas and counting the attempt) on terminal
     `Forbidden`/`Conflict`/`Invalid` errors while retrying transient `Transport`
     errors, durably persist the attempt receipt (`lastRemediationAssayId`,
     `lastRemediationOutcome: Completed | Aborted`, `remediationAttempts`,
     `remediationGeneration`, `lastRemediationAtSecs`) *before* calling
     **UnfenceAndRestartTarget** so a crash across the unfence/status gap never
     double-fences and an interrupted abort goes straight to unfence & cleanup
     without resuming abandoned scrub actions, and wait for rollout + fresh quiet
     period.
   - *Two-controller SSA oscillation / write war*: **CircuitBreak** persists
     `ActiveTargetLock` ahead of mutation (`Remediating` ->
     `CircuitBreakingTarget`), records `circuit-broken-by` /
     `circuit-broken-generation` / `pre-fence-replicas`, applies the pause
     annotation, and scales the offending `Deployment` to `0` when
     `allowScaleToZeroCircuitBreak` is `true` (or settles cleanly as a
     pause-only breaker when `false`), clearing cleanly on `Cupel` deletion,
     invalid spec edit, target edit, or `Cupel` generation/mode reset (and
     polling periodically from observer `Cupel`s so siblings reassess once the
     breaker owner removes the live latch). Single-writer churn
     (`SingleControllerHotLoop`) is report-only and never scales to `0`.

---

## 3. Four Critical Implementation Details

1. **Direct `kine` SQLite Pre-Seeding (Never `POST` Snapshots via REST):**
   `POST`ing objects to a fresh `kube-apiserver` regenerates `metadata.uid` and
   resets `metadata.generation` to `1`. That breaks controllers deriving child
   names or hashes from parent `UID`, and causes `status.observedGeneration`
   (`1` vs. prod's `N`) mismatches. `cupeler-sandbox` writes MVCC head rows
   idempotently into the `k3s-io/kine` SQLite schema (`CREATE TABLE kine (...)`
   using upstream `DefaultStorageFactory` + `SpecialDefaultResourcePrefixes`
   keys sharing the single built-in Kubernetes group table with `cupeler-core`,
   preserving real `v1/Namespace` objects, and synthesizing credential-free
   `<ns>/default` `ServiceAccount`s for Pod admission), stripping
   `resourceVersion` and preserving exact `metadata.uid` and `generation`.
2. **Environment-Owned `.status` Replay Stub (`replayExternalStatus`):**
   A scratch sandbox runs without `kubelet`, cloud load-balancer controllers, or
   core `Deployment` controllers. When the shadow operator provisions a child
   object (such as a `Service` or `Deployment`) matching a prod key captured
   before sanitization—excluding target-owned `.status` fields and merging
   shared slices without overwriting shadow target entries—`cupeler`'s replay
   stub patches the saved environment-owned `.status` fragment (e.g.,
   `Service.status.loadBalancer.ingress`) onto the scratch object so
   status-dependent reconcilers can finish converging.
3. **Default-Deny Egress `NetworkPolicy` & Secret/Token Isolation:**
   Shadow operator Pods strip `envFrom`, non-allowlisted `env` variables (and
   reject `valueFrom` on allowlisted env vars so `fieldRef`/`secretKeyRef`
   cannot leak or inject the sandbox namespace), non-allowlisted or unsafe
   `volumes`/`volumeMounts` (fail-closed validation rejecting `hostPath`,
   `persistentVolumeClaim`, `csi`, and `projected` `serviceAccountToken`
   sources), `ports` (`hostPort`), probes (`livenessProbe`, `readinessProbe`,
   `startupProbe`), `lifecycle`, `podAffinity`/`podAntiAffinity` and
   `topologySpreadConstraints` (preserving `nodeAffinity` only),
   `volumeDevices`, `priorityClassName`, and `imagePullSecrets` (unless
   explicitly opted in via `podOverrides.imagePullSecrets`), disable
   `enableServiceLinks`, apply reserved `KUBECONFIG`/`KUBERNETES_SERVICE_*` env
   vars after user overrides, disambiguate any `cupeler-tmp` volume name
   conflict and bound `emptyDir` volumes with `sizeLimit`, build hardened
   `SecurityContext` and `PodSecurityContext` from allowlists inside a
   `pod-security.kubernetes.io/enforce: restricted` namespace
   (`runAsNonRoot: true`, numeric `runAsUser: 65532` fallback, non-zero
   UID/GID/`fsGroup`/`supplementalGroups` and `Localhost` seccomp only,
   `readOnlyRootFilesystem: true`, `drop: ["ALL"]`, `automountServiceAccountToken:
   false`), and enforce strict `NetworkPolicy` rules (`Ingress`: allow TCP
   `6443` only from the shadow Pod and `cupeler` controller namespace;
   `Egress`: allow TCP `6443` to the scratch apiserver Pod only). Stateful
   operators cannot reach production backends or secrets during an assay.
4. **Leader-Election & Container Overrides (`podOverrides`):**
   Shadow Pods select `containerName` / `kubectl.kubernetes.io/default-container`
   (or require explicit selection on multi-container Pods via
   `InvalidManifest`), strip both single-dash (`-kubeconfig`, `-master`,
   `-leader-elect`) and double-dash CLI flag forms across `command` and `args`,
   rewrite leader-election flags to `false`, and drop noise `Event`s and
   `coordination.k8s.io/v1` `Lease`s (matching `spec.holderIdentity` prefixes
   as well as manager/name hints for hashed Kubebuilder `Lease`s) from the
   scratch seed so the shadow controller begins reconciling immediately without
   waiting out a prod lease TTL or tripping `SnapshotChanged` on renewals.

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
  `discoveryHasUnversionedCrd`, `nextAssayAtSecs`, `lastRemediationAtSecs`,
  `lastRemediationAssayId`, and bounded `remediationAttempts`,
  target-UID/generation and `SanitizedSeed::digest()`-bound `cupeler-assay-*`
  sandboxes, and `cupeler.org/fenced-by`, `cupeler.org/pre-fence-replicas`,
  `cupeler.org/fence-plan`, `cupeler.org/circuit-broken`,
  `cupeler.org/circuit-broken-by`, and `cupeler.org/circuit-broken-generation`
  annotations on the target `Deployment`). Mid-flight `ControllerRestart`,
  multi-write port fault countdowns (1st..Nth writes including write-ahead
  circuit-breaker locking and the post-unfence/status gap), sticky scrub
  `Forbidden`/`Conflict` faults, mid-drain `SwitchToAudit` cancellations,
  `ShadowTimedOut`, `MAX_FENCE_DRAIN_WAIT_SECS` timeouts,
  `RefiningFieldManagers` passes, autonomous `TimerRequeue` schedule deadlines,
  invalid spec edits, and retargeting recover without leaking sandboxes,
  leaving targets fenced or circuit-broken after deletion/retarget, or losing
  pre-fence replica counts.
- **ESR Properties Checked (`cupeler` & `esr_model.rs`):**
  1. **Termination (no fairness assumption):** Every cycle of system steps lies
     inside a closed strongly connected component (Tarjan SCC) and contains a
     `SystemTimer` step.
  2. **Quietness:** No disallowed server-mutating system edge occurs inside a
     closed resting SCC, catching steady-state write loops even when the
     canonical observable stays constant.
  3. **Stability:** All states inside a closed resting component share the same
     canonical observable.
  4. **Declarative Resting Invariants:** Closed resting states must have zero
     leaked sandboxes, zero stuck-terminating `Cupel`s, no transient
     `RunningShadow`/`Remediating` phases at rest, zero leaked
     `activeTargetLock` entries or fence/pause/circuit-breaker annotations on
     deletion or non-remediating/non-broken rest, preserved built-in
     subcontroller children (e.g., `EndpointSlice`), and restored replica
     counts.
  5. **Clean-Start Convergence:** Every member of every reachable closed
     resting SCC matches the clean-start oracle (a fresh `cupeler` controller
     started on that resting cluster with `Cupel.status` and `cupeler`-owned
     sandboxes stripped), while the typed `SimStateKey` projection preserves
     revision-domain `resourceVersion` ranks, counter-domain ranks, bounded
     `generation` differences, and bounded time relations so behaviorally
     distinct runtime states are never collapsed.
- **Property Tests:** Exhaustive exploration covers every event order, but only
  over a few fixed clusters and small budgets. `proptest` suites cover the rest:
  - `cupeler-core` sanitizes, diffs, and remediates generated clusters
    (`tests/properties.rs`), checking for example that a faithful operator never
    diverges and that remediation deletes only the target's own children.
  - `reconcile_cupel` and `LeaseElector` run long random schedules
    (`cupeler::walk`) with larger fault, restart, and user budgets. The same
    walks must catch every broken controller that the exhaustive tests catch.
  - `cupeler` and `InMemoryApiServer`, which every ESR result relies on, are
    checked against brute-force definitions and the laws of server-side apply.

### Dependency Contract & Abstraction-Gap Matrix

| Component / Gap | Model Assumption (`esr_model.rs`) | Production Reality (`kube-apiserver` + `kine`) | Mitigation |
| --- | --- | --- | --- |
| **ClusterPort** | Atomic per-step operations with `resourceVersion`/`uid`/target-revision CAS checks, target-SA RBAC enforcement, `NotFound` eviction, sticky scrub faults, and multi-write transient transport fault countdowns | Concurrent HTTP/TLS calls over `kube::Client` | Single-key controller queue, CAS + `TargetExpectedRevision` preconditions, write-ahead locks, durable `lastRemediationAssayId` receipts, 2-phase drain (`DrainFencedPods` / `terminatingReplicas`), and target-SA impersonation |
| **Reconcile Atomicity** | Each `reconcile_cupel` call runs atomically between modeled steps | `kube-runtime` serializes per-object reconciles | Keep controller state strictly in cluster objects |
| **Sandbox Lifecycle** | `InMemorySandboxBackend::with_simulator` bound to `SanitizedSeed::digest()`, `target_uid`, and `target_generation` validates seed namespaces, emits `managedFields`, and settles, fails, or times out | Real `kine` (WAL) + `kube-apiserver` (webhooks/ResourceQuota disabled) + shadow Pod startup | Digest/target/quiescence invalidation + `MAX_SNAPSHOT_INVALIDATIONS` (`Inconclusive`) + `maxSettleTimeoutSeconds` + finalizer cleanup |
| **Bounded World** | Bounded `Cupel` user actions (`InvalidSpec`, `RetargetMissingDeployment`, `MutateProdGateway`, mode switches mid-drain, deletes), autonomous `TimerRequeue` schedule deadlines, multi-write + sticky port faults, drain/shadow/rollout timeouts, `ExternalTargetBump`, sibling fence/breaker contention, `RefiningFieldManagers`, `BounceTargetPods` + faults, pause-only breaker, `SingleControllerHotLoop`, pre-fence guards (`MaxScrubOpsExceeded`, `ScrubUnauthorizedByTargetRbac`), and `ControllerRestart` faults | Unbounded cluster timeline | 18 targeted exhaustive scenarios + retry-bound + mutant tests + random walks with larger budgets in CI, paired with split coverage gates (`cargo coverage` for unverified code; `cargo coverage-verified` for `reconciler/` under ESR + boundary tests) |

---

## 5. Production Runtime, Deployment & Security Hardening

`cupeler` ships as a single static-friendly distroless binary (`Dockerfile`)
paired with production manifests in `deploy/`:

- **Controller Runtime (`cupeler run`):** Runs `kube::runtime::Controller` over
  live `KubeClusterPort` and `KubeSandboxBackend` ports, executing synchronous
  `reconcile_cupel` calls on `tokio::task::spawn_blocking` workers. Configurable
  via CLI flags and env vars (`WATCH_NAMESPACE`, `POD_NAMESPACE`, `POD_NAME`,
  `LEADER_ELECT`, `RUST_LOG`).
- **Leader Election:** Uses `coordination.k8s.io/v1` `Lease` CAS semantics
  (`cupeler-controller-leader` in `cupeler-system` by default) with immediate
  step-down on `409`/`404` or `renewDeadline` expiry and best-effort release on
  graceful shutdown (`SIGTERM`/`SIGINT`).
- **Probes & Metrics:** Serves HTTP/1.1 on `--metrics-bind-addr` (default
  `0.0.0.0:8080`) with `/healthz`, `/readyz` (`200` on the leader after initial
  `Cupel` store `InitDone` sync and on healthy standbys monitoring the `Lease`),
  and Prometheus `/metrics`, exposed via a headless `cupeler-metrics` `Service`
  (`clusterIP: None`) so Prometheus scrapes each pod IP independently.
- **Least-Privilege RBAC (`deploy/rbac.yaml`):** Contains zero `*` wildcards
  in `apiGroups`, `resources`, or `verbs`. Grants `cupels/status` `update`
  (matching `replace_status` HTTP `PUT`), `impersonate` on `serviceaccounts`
  only (never `users` or `groups`; `KubeClusterPort` sends only
  `Impersonate-User` so the apiserver derives SA groups automatically; because
  `resourceNames` on a `ClusterRole` matches that SA name in every namespace,
  multi-tenant clusters should move this rule into a namespaced
  `Role`/`RoleBinding` with `resourceNames` in each approved target namespace),
  explicit read-only
  (`get`, `list`) snapshot rules across built-in Kubernetes and Gateway API
  resources (omitting cluster-wide `secrets` `list`), with opt-in read-only
  templates `deploy/rbac-custom-crds-example.yaml` (for custom CRDs) and
  `deploy/rbac-secret-snapshots-example.yaml` (for namespaced `Secret` input
  snapshots), and a namespaced `Role` scoped to `create` plus named `get`/`update`
  on `cupeler-controller-leader`. Target object mutations always execute under
  target-SA impersonation. No `pods/exec`, `pods/log`, `pods/attach`,
  `pods/portforward`, `services/proxy`, or `nodes/proxy` permissions are
  granted.
- **Pod Security & NetworkPolicy Alignment (`deploy/namespace.yaml`,
  `deploy/deployment.yaml`):** Runs `replicas: 2` with soft `podAntiAffinity`
  across `kubernetes.io/hostname` in `cupeler-system` under Pod Security
  Admission `restricted` (without `cupeler.org/managed-by: cupeler`), non-root
  `65532:65532`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`,
  `capabilities.drop: ["ALL"]`, `seccompProfile.type: RuntimeDefault`, bounded
  `256Mi` `emptyDir` at `/tmp` for `kine` SQLite seeding, and pod label
  `app.kubernetes.io/name: cupeler` to satisfy `scratch-apiserver-lockdown`
  ingress rules on TCP `6443`.
- **Container Image (`Dockerfile`, `.dockerignore`):** Multi-stage build using
  `rust:1.100.1-bookworm` (`CARGO_PROFILE_RELEASE_STRIP=symbols`) and
  `gcr.io/distroless/cc-debian12:nonroot` targeting both `linux/amd64` and
  `linux/arm64` so bundled SQLite (`rusqlite`) and `ring` link cleanly.
- **Manifest & Runtime-Driven E2E Verification
  (`crates/cupeler-cli/tests/live_e2e.rs`):** Guards byte-for-byte parity between
  `deploy/crd.yaml` and `cupeler crd`, validates all `deploy/examples/*.yaml`
  via `cupeler validate`, enforces zero-wildcard RBAC invariants with a
  wildcard- and subresource-aware matcher plus `Deployment`/`Service` checks,
  and exercises real `run_controller_with_ports` instances over a loopback
  HTTP/1.1 mock Kubernetes API server verifying live watch-driven `/metrics`,
  leadership loss, simultaneous `2/2 Ready` HA standbys, and rolling-restart
  failover.

