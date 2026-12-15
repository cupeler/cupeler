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
   GVRs; `*/status` write rules identify status outputs), `metadata.ownerReferences`,
   and live `metadata.managedFields[].manager`. Explicit overrides in
   `spec.discovery` and `spec.statusStrip` cover unowned cross-namespace
   children, shared `.status` slices, and recovery evidence.
2. **Wait for Prod Quiescence & Oscillation Detection:** Sample `resourceVersion`
   and `generation` across watched GVRs until zero spec or status churn occurs
   for `prodQuietPeriodSeconds`. Persistent `resourceVersion` churn without
   `metadata.generation` advancing flags either a `SingleControllerHotLoop` (1
   field manager) or a `TwoControllerWriteWar` (2+ alternating managers).
3. **Snapshot & Sanitize Inputs:**
   - Capture environment-owned `.status` fragments (e.g.,
     `Service.status.loadBalancer`) before stripping children so they can be
     replayed during the shadow run.
   - Strip controller-provisioned child objects (`ownerReferences` pointing to
     input parents plus `spec.discovery.extraChildSelectors`).
   - Preserve `recoveryEvidence` objects as metadata shells (`uid`,
     `ownerReferences`, labels, annotations) with `.spec` and `.status` removed
     when a controller intentionally relies on durable existence across cold
     starts (MIP-0003 §2.3).
   - Strip controller-owned `.status`—either whole `.status` (`WholeStatus`)
     or controller-owned slices (`SharedSliceByField`, such as Gateway API
     `status.parents[?(@.controllerName == '...')]`).
3. **Boot Ephemeral Scratch Sandbox:** Provision an isolated
   `cupeler-assay-<id>` `Namespace`, pre-seed a `kine` SQLite database (failing
   if real referenced `Namespace` objects are missing, projected via chunked
   Secrets), start `kine` + `kube-apiserver` (`--storage-media-type=application/json`),
   apply default-deny `NetworkPolicy` lockdown (plus optional egress canary
   verification), and launch a cloned Pod of the target operator pointing solely
   at the scratch `kube-apiserver`.
4. **Wait for Shadow Quiescence & Canonical Diff:** Observe the scratch control
   plane until no mutations occur for `oracleQuietPeriodSeconds` (failing with
   `ShadowTimedOut` if `maxSettleTimeoutSeconds` is exceeded, or
   `SandboxFailed` on sandbox crashes). Normalize volatile fields (`resourceVersion`,
   `managedFields`, `lastTransitionTime`, `selfLink`, empty vs. absent status
   slices, server-allocated Service/PVC/Pod fields, intermediate child UID links,
   and `spec.diff.ignorePaths`) and diff whole canonical objects (`Live Prod
   Observable` vs. `Fresh Shadow Observable`).
5. **Guarded Remediation (`audit` vs. `remediate`):**
   - *Same-namespace & target-SA enforcement:* `Cupel` targets are validated
     against the `Cupel` namespace and `spec.discovery` selectors are bounded
     by the target `ServiceAccount`'s RBAC; every delete/strip enforces
     target-SA impersonation, `uid`/`resourceVersion` preconditions, and
     `remediation.maxScrubOps`.
   - *In-memory / missed-event drift* (prod lacks objects or status that a
     clean start creates): `BounceTargetPods`, followed by waiting for rollout
     completion (`observedGeneration`, `updatedReplicas`, `availableReplicas`) and
     a fresh `prodQuietPeriodSeconds` window before re-assaying.
   - *Leftover `.status` or orphaned child objects* (prod retains state that a
     clean start omits or mismatches): strict ordering **FenceTarget** (pause
     annotation / scale) -> **ScrubOrphanedObject / ScrubStaleStatus** ->
     **UnfenceAndRestartTarget**, then wait for rollout + fresh quiet period.
   - *Two-controller SSA oscillation / write war*: **CircuitBreak** (record
     `circuit-broken-by` / `circuit-broken-generation` / `pre-fence-replicas`,
     apply pause annotation, and scale offending `Deployment` to `0`), clearing
     cleanly on `Cupel` deletion or a `Cupel` generation/mode reset. Single-writer
     churn (`SingleControllerHotLoop`) is report-only and never scales to `0`.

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
   Shadow operator Pods strip `envFrom`, non-allowlisted `env` variables, and
   non-allowlisted `volumes`/`volumeMounts` by default, run with restricted Pod
   Security contexts and `automountServiceAccountToken: false`, use an injected
   `KUBECONFIG` pointing only at the scratch `kube-apiserver`, and enforce
   strict `NetworkPolicy` rules (`Ingress`: allow TCP `6443` only from the shadow
   Pod and `cupeler` controller namespace; `Egress`: allow TCP `6443` to the
   scratch apiserver Pod only). Stateful operators cannot reach production
   backends or secrets during an assay.
4. **Leader-Election & Container Overrides (`podOverrides`):**
   Shadow Pods select `containerName` / `kubectl.kubernetes.io/default-container`
   / non-sidecar container, rewrite `--leader-elect` / `--enable-leader-election`
   across both `command` and `args`, and sanitization removes target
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
  with `assayRunCounter`, `nextAssayAtSecs`, `lastRemediationAtSecs`, and bounded
  `remediationAttempts`, snapshot-digest-bound `cupeler-assay-*` sandboxes, and
  `cupeler.org/fenced-by`, `cupeler.org/pre-fence-replicas`,
  `cupeler.org/fence-plan`, `cupeler.org/circuit-broken`,
  `cupeler.org/circuit-broken-by`, and `cupeler.org/circuit-broken-generation`
  annotations on the target `Deployment`). Mid-flight `ControllerRestart` and
  generalized port write faults recover without leaking sandboxes, leaving
  targets fenced or circuit-broken after deletion, or losing pre-fence replica
  counts.
- **ESR Properties Checked (`esr_checker.rs` & `esr_model.rs`):**
  1. **Termination (no fairness assumption):** Every cycle of system steps lies
     inside a closed strongly connected component (Tarjan SCC) and contains a
     `Timer` step.
  2. **Stability:** All states inside a closed resting component share the same
     canonical observable.
  3. **Declarative Resting Invariants:** Closed resting states must have zero
     leaked sandboxes, zero leftover fence/pause/circuit-breaker annotations on
     deletion or non-remediating/non-broken rest, and restored replica counts.
  4. **Clean-Start Convergence:** Every resting state's observable matches a
     fresh `cupeler` controller started on the resting cluster with `Cupel.status`
     and `cupeler`-owned sandboxes stripped.

### Dependency Contract & Abstraction-Gap Matrix

| Component / Gap | Model Assumption (`esr_model.rs`) | Production Reality (`kube-apiserver` + `kine`) | Mitigation |
| --- | --- | --- | --- |
| **ClusterPort** | Atomic per-step operations with `resourceVersion`/`uid` CAS checks, target-SA RBAC enforcement, `NotFound` eviction, and generalized write-fault injection | Concurrent HTTP/TLS calls over `kube::Client` | Single-key controller queue, CAS preconditions, and target-SA impersonation |
| **Reconcile Atomicity** | Each `reconcile_cupel` call runs atomically between modeled steps | `kube-runtime` serializes per-object reconciles | Keep controller state strictly in cluster objects |
| **Sandbox Lifecycle** | Abstract `SandboxBackend` bound to `snapshot_digest` settles cleanly, fails, or times out | Real `kine` + `kube-apiserver` + shadow Pod startup | Digest mismatch invalidation + `maxSettleTimeoutSeconds` + finalizer cleanup |
| **Bounded World** | Bounded `Cupel` user actions, periodic schedule advances, generalized port write faults, and `ControllerRestart` faults | Unbounded cluster timeline | Multiple targeted scenarios + retry-bound + mutant tests in CI |
