# Cupeler Phase 3 Notes (`cupeler run` Controller Runtime)

## Status & Branch

- **Phase:** 3 — Live `cupeler run` controller runtime, `coordination.k8s.io/v1` `Lease` leader election, zero-extra-dependency HTTP/1.1 probe/metrics server, and structured `tracing::Subscriber`
- **Branch:** `antigravity/add-controller-runtime`
- **Base:** `main` (`46fe349`, PR #5)

## Offline Cargo Constraints

The build environment's offline Cargo cache did not contain `httpdate`, `h2`,
`tokio-macros`, `futures-executor`, `tracing-subscriber`, or `prometheus`.
Phase 3 therefore uses only cached, minimal dependencies:

- `futures = { version = "0.3", default-features = false, features = ["std", "async-await"] }` (no `futures-executor`)
- `tokio = { version = "1", features = ["rt", "rt-multi-thread", "time", "sync", "net", "io-util", "signal"] }` (no `macros` — sync `fn main()`, explicit `tokio::runtime::Builder`, `futures::future::select` instead of `tokio::select!`)
- `kube = { workspace = true, features = ["runtime", "client", "rustls-tls", "ring"] }` in `cupeler-controller` (`kube-runtime-5.3.0`)
- `hostname = "0.4"` for default leader-election identity fallback
- `tracing = "0.1"` with a bespoke zero-extra-dependency subscriber
- Hand-rolled HTTP/1.1 probe/metrics server over `tokio::net::TcpListener`

## Module Architecture

1. **`crates/cupeler-controller/src/logging.rs`**
   - `LogFormat::{Json, Text}` and `LogLevel::{Error, Warn, Info, Debug, Trace}` with `FromStr`, `Display`, and backwards-compatible `LogLevel::from_rust_log`.
   - `LogFilter { default_level, cupeler_directives }` (no `Copy`; `level_for_target(&self, ...)` and `allows(&self, ...)`) parsed via `LogFilter::from_rust_log` matches `cupeler` (all `cupeler*` targets, length 7) and more specific `cupeler::*` / `cupeler_*` directives (`cupeler_controller`, `cupeler_sandbox`, `cupeler_core`, `cupeler_types`) using longest-prefix matching at exact or `::` boundaries (last directive wins on ties), keeps external dependency targets (`hyper`, `rustls`, `kube_client`) at `default_level`, and ignores unrelated or malformed `target=level` directives (`kube=debug`, `hyper=trace`, `warn=debug`).
   - `StructuredSubscriber<W>` implementing `tracing::Subscriber` with target-aware `LogFilter` (`new` for uniform level, `with_filter` for `LogFilter`), ISO-8601 timestamps via `k8s_openapi::jiff::Timestamp::now()`, JSON string escaping, compact text output, field visitor (`i64`, `u64`, `bool`, `str`, `debug`), and injectable writer for deterministic tests.
   - `init_logging(format, level)` and `init_logging_with_filter(format, filter)` install the global default subscriber writing to `stderr`.

2. **`crates/cupeler-controller/src/http_server.rs`**
   - `RuntimeMetrics` exposes lock-free atomic counters/gauges (`reconciles_total`, `reconcile_errors_total`, `outcome_await_change_total`, `outcome_requeue_immediate_total`, `outcome_requeue_after_total`, `last_reconcile_duration_ms`, `last_lock_wait_ms`, `live`, `ready`, `leader_elected`) and `render_prometheus()` (including `cupeler_last_lock_wait_ms` measured separately from reconcile execution duration).
   - `spawn_http_server(bind_addr, metrics)` serves `GET`/`HEAD` over HTTP/1.1 with `Connection: close`, `Content-Length`, 8 KiB max header size (`431` on overflow), 5 s read timeout, and graceful shutdown via `watch::Receiver<bool>`:
     - `/healthz`: `200 ok` when `live`, else `503`
     - `/readyz`: `200 ready` when `ready`, else `503`
     - `/metrics`: `200` `text/plain; version=0.0.4; charset=utf-8`
     - Other paths -> `404`, non-`GET`/`HEAD` -> `405` (`Allow: GET, HEAD`), malformed request line (not exactly 3 tokens or version not `HTTP/1.1`/`HTTP/1.0`) -> `400`.
   - Calls `stream.shutdown().await` after flushing and performs a bounded drain on `431` rejections so clients reliably receive the HTTP response instead of TCP `RST`.

3. **`crates/cupeler-controller/src/leader.rs`**
   - `LeaderConfig` with `validate()` enforcing non-empty identifiers and `lease_duration_secs > renew_deadline_secs > retry_period_secs > 0`.
   - `default_lease_identity_from_env(env)` (and delegating `default_lease_identity()`) resolves non-empty trimmed `POD_NAME` -> `HOSTNAME` -> OS hostname -> `"cupeler"` and appends a fresh per-instance unique suffix (`-<pid>-<seq>-<rand>`) using `AtomicU64`, `SystemTime`, and `RandomState` OS entropy so co-located instances sharing a `HOSTNAME` never collide on `holderIdentity`.
   - `LeaseElector` over `Api<Lease>` (`coordination.k8s.io/v1`):
     - Create-if-missing on `404`.
     - **Local monotonic observation timer:** peer-held leases are tracked via `ObservedLeaseRecord` (`holder`, `acquire_time`, `renew_time`, `lease_duration_secs`, `lease_transitions`) paired with a local `tokio::time::Instant`. Wall-clock timestamps are only stamped on our own writes and are never compared against a peer's timestamps across replicas. An explicit empty `holderIdentity` (`""`) is immediately acquirable without waiting.
     - **Absolute monotonic renewal deadline:** `renew_deadline_at: Option<tokio::time::Instant>` is set to `attempt_start + renew_deadline` on successful acquire/renew. If `attempt_start >= deadline`, `step()` drops leadership locally without issuing network I/O. The full `GET` + `PUT`/`POST` I/O sequence is wrapped in `tokio::time::timeout_at`, stepping down on timeout or late `Ok(_)` completion past `deadline` (and rejecting stale standby acquires completing past `renew_deadline`). `run()` bounds its sleep via `next_run_wake_at` to `min(now + retry_period, renew_deadline_at)` and calls `set_lease_healthy(false)` before `drop_leadership(true)` if the deadline is already overrun.
     - Immediate step-down on `409`/`404` during renewal; fail-closed step-down if transient errors persist past `renew_deadline_at`.
     - **Takeover error classification:** empty-holder and expired-holder `replace` errors check `is_conflict_or_not_found(&err)` so `409`/`404` count as lost races (healthy API poll) while `403`/`500` and other errors classify as `StepOutcome::TransientError` and flip `lease_healthy` to `false` (dropping standby `/readyz` to `503` until recovery).
     - **Synchronous epoch-slot revocation (Dekker barrier):** `with_epoch_slot(ActiveEpochSlot)` synchronously calls `slot.revoke_and_clear()` on `set_leader(false)` both before and immediately after publishing `false` on `leader_tx` (closing the store-then-load race with `run_controller_inner`), and on `Drop`; the redundant revoke in `drop_leadership` is removed.
     - **Bounded shutdown release:** best-effort release clearing `holderIdentity` and `renewTime` via RV CAS is wrapped in `tokio::time::timeout(retry_period_secs.clamp(1, 5))` so standbys take over immediately without resetting `leaseTransitions` and a hung apiserver never stalls shutdown.
     - Broadcasts leadership transitions on `subscribe()` and `Lease` API polling health on `subscribe_lease_healthy()` (`true` after a successful poll, `false` on error, timeout, late deadline completion, overrun, or shutdown); supports injectable `TimestampClockFn` for deterministic tests.

4. **`crates/cupeler-controller/src/runtime.rs`**
   - `RuntimeConfig` with `Default` (`concurrency: 1`) and `validate()` covering non-empty/non-whitespace `namespace` (when `Some`, trimmed before `Api::namespaced`), controller namespace, leader election, HTTP bind address, concurrency, optional paired egress canary, observation buffer bounds, and error requeue backoff (unused `log_format`/`log_level` fields removed).
   - **Revocable `LeadershipEpoch` & `ActiveEpochSlot`:** each leader epoch creates a fresh `LeadershipEpoch` (`Arc<AtomicBool>`) registered in a shared `ActiveEpochSlot`; non-leader-elect mode keeps one active epoch for the process lifetime and clears it on shutdown/exit. The leader-elected supervisor loop is factored into `run_leader_supervisor` (shared by `run_controller_inner` and deterministic unit tests): the outer loop reads `*leader_rx.borrow_and_update()` so subsequent `false -> true` transitions bump the watch version relative to epoch start, and the post-`epoch_slot.set`, inner, and drain loops (including graceful shutdown drain, where `future::select` continues watching `leader_rx.changed()` alongside `&mut epoch`) all check `!epoch_token.is_active() || !*leader_rx.borrow()` so a revoked epoch always shuts down and restarts cleanly even when `LeaseElector` reacquires and coalesces `false -> true` in `tokio::sync::watch`. Reconciles check `epoch.is_active()` before acquiring `ports.lock_owned().await`, right after acquiring the lock, inside `tokio::task::spawn_blocking`, and on every `EpochGuardedClusterPort` (including `observation_frames_with_quiet_period`) and `EpochGuardedSandboxBackend` call.
   - **Per-write HTTP dispatch guard (`epoch_guarded_kube_client`):** `tower::service_fn` middleware (with `tower.workspace = true` promoted to `[dependencies]` without modifying `Cargo.lock`) wraps the `kube::Client` passed to both `KubeClusterPort` and `KubeSandboxBackend` (while keeping `LeaseElector` and the `Cupel` watcher unguarded). Every non-`GET`/`HEAD`/`OPTIONS` HTTP request checks `epoch_slot.is_active()` immediately before touching the transport and returns `kube::Error::Service(Box<LeadershipLostError>)` if inactive (never HTTP `409`, so neither `delete_object_async` nor `KubeSandboxBackend`'s `AlreadyExists` handlers can swallow it). `kube_port::map_kube_error` maps `LeadershipLostError` to `PortError::Conflict("leadership lost")`.
   - `RuntimePorts<C, S>` wrapped in `Arc<tokio::sync::Mutex<_>>`; lock wait duration is recorded separately in `cupeler_last_lock_wait_ms` before running synchronous `reconcile_cupel` inside `tokio::task::spawn_blocking`.
   - `map_outcome_to_action` maps `AwaitChange` -> `Action::await_change()`, `RequeueImmediate` -> `Action::requeue(Duration::ZERO)`, and `RequeueAfterSecs(n)` -> `Action::requeue(Duration::from_secs(n.max(1)))`.
   - **`InitDone`-gated leader `/readyz` & health-gated standby `/readyz`:**
     - **Standby (`leader_elect == true`, `is_leader == false`):** `/readyz` starts `503` and flips to `200 OK` once `LeaseElector` completes a successful apiserver `Lease` poll (`lease_healthy == true`), with `cupeler_leader_elected == 0`; flips back to `503` on poll error/timeout/shutdown.
     - **Leader (`leader_elect == true`, `is_leader == true`):** `/readyz` resets to `503` on acquisition and only flips to `200` after `Store::wait_until_ready()` resolves on `watcher::Event::InitDone` (including empty `items: []` lists) while `epoch.is_active()` and `stop_rx` is `false`, with `cupeler_leader_elected == 1`.
     - **Non-leader-elected (`leader_elect == false`):** `/readyz` stays `503` until `Store::wait_until_ready()` succeeds.
     - **Shutdown-drain readiness guard:** both drain paths send `stop_tx.send(true)` / `epoch_stop_tx.send(true)` before `metrics.set_ready(false)`, and `wait_and_mark_ready` exits early if stopped/revoked, races `store.wait_until_ready()` against `wait_for_true(stop_rx)`, and re-checks `stop_rx` and `epoch.is_active()` after `set_ready(true)` so late `InitDone` during drain can never leave `/readyz` at `200 OK`.
     - Both loops race the epoch `JoinHandle` via `futures::future::select` alongside shutdown (and `leader_rx`/`lease_healthy_rx` when leader-elected), immediately clearing `ready` on unexpected exit or shutdown.
   - `run_controller_with_ports_and_bound_addr` exposes the bound `SocketAddr` via `oneshot::Sender<SocketAddr>` so integration tests can bind `127.0.0.1:0` with zero bind-and-drop TOCTOU.
   - `run_controller` constructs live `KubeClusterPort` and `KubeSandboxBackend` over `epoch_guarded_kube_client` and passes the unguarded `client` + `epoch_slot` to `run_controller_inner`.

5. **`crates/cupeler/src/cli.rs` & `crates/cupeler/src/main.rs`**
   - Added `Command::Run(Box<RunArgs>)` (`Box` satisfies `clippy::large_enum_variant`), `parse_args_with_env` for env-isolated testing, `--help`/`-h` recognized anywhere in `cupeler run` arguments, `RunArgs.log_filter` preserving separate `RUST_LOG` target overrides (with explicit `--log-level` overriding uniformly), redundant `RunArgs.log_level` removed, and updated `HELP_TEXT`.
   - Explicit `--lease-identity` is preserved verbatim; when unset, `parse_run_args` delegates to `cupeler_controller::leader::default_lease_identity_from_env(&env)` (removing the duplicate `POD_NAME`/`HOSTNAME` lookup).
   - Sync `fn main()` builds a multi-thread Tokio runtime, initializes structured logging directly from `args.log_format` and `args.log_filter` via `init_logging_with_filter`, creates `kube::Client::try_default().await`, wires `ctrl_c()` + Unix `SIGTERM` via `futures::future::select`, invokes `run_controller`, and exits `0` on clean shutdown, `1` on runtime error, or `2` on CLI error.

## `cupeler run` CLI Flag Contract

All value flags accept both `--flag value` and `--flag=value`.

| Flag | Env Default | Default | Notes |
| --- | --- | --- | --- |
| `--namespace <NS>` | `WATCH_NAMESPACE` | all namespaces | Optional; empty string watches all namespaces |
| `--controller-namespace <NS>` | `POD_NAMESPACE` | `cupeler-system` | Must be non-empty |
| `--leader-elect[=<BOOL>]` / `--no-leader-elect` | `LEADER_ELECT` | `true` | Supports bare `--leader-elect`, `--leader-elect true`, `--leader-elect=false`, `--no-leader-elect` |
| `--lease-name <NAME>` | — | `cupeler-controller-leader` | Must be non-empty |
| `--lease-namespace <NS>` | — | same as `--controller-namespace` | Must be non-empty |
| `--lease-identity <ID>` | `POD_NAME`, `HOSTNAME`, OS hostname | `cupeler-<pid>-<seq>-<rand>` | Explicit flag preserved verbatim; unset gets unique `-<pid>-<seq>-<rand>` suffix |
| `--lease-duration-seconds <N>` | — | `15` | Must satisfy `duration > renew_deadline > retry_period > 0` and fit in `i32` |
| `--renew-deadline-seconds <N>` | — | `10` | Must satisfy `renew_deadline > retry_period` |
| `--retry-period-seconds <N>` | — | `2` | Must be `> 0` |
| `--metrics-bind-addr <ADDR>` | — | `0.0.0.0:8080` | Valid `SocketAddr` |
| `--concurrency <N>` | — | `1` | Must be `>= 1` |
| `--log-format <json\|text>` | — | `json` | Case-insensitive |
| `--log-level <LEVEL>` | `RUST_LOG` | `info` | `error\|warn\|info\|debug\|trace` |
| `--egress-canary-host <HOST>` | — | none | Must be paired with `--egress-canary-port`; non-empty, must not start with `-` |
| `--egress-canary-port <PORT>` | — | none | Must be paired with `--egress-canary-host`; non-zero `u16` |
| `--max-observation-frames <N>` | — | `64` | Must be `>= 1` |
| `--max-observation-scopes <N>` | — | `256` | Must be `>= 1` |
| `--error-requeue-seconds <N>` | — | `15` | Must be `>= 1` |

## Verification Results

All 6 `AGENTS.md` checks passed offline with `--offline --locked` and zero warnings (Round 4):

- `cargo fmt --all -- --check`: passed
- `cargo clippy --offline --workspace --all-targets --all-features --locked -- -D warnings`: passed
- `cargo test --offline --workspace --all-targets --all-features --locked`: **289 passed, 0 failed**
  - `cupeler` (lib): 9 passed (`bin`: 0)
  - `cupeler-controller`: 164 passed (151 unit + 13 ESR model tests)
  - `cupeler-core`: 72 passed
  - `cupeler-sandbox`: 36 passed
  - `cupeler-types`: 8 passed
- `cargo test --offline --workspace --doc --all-features --locked`: 0 passed, 0 failed
- `RUSTDOCFLAGS="-D warnings" cargo doc --offline --workspace --no-deps --all-features --locked`: passed
- `cargo coverage --offline --locked`: **92.57% line coverage** (30,340 lines, 2,253 missed; gate `>= 85%`), 92.46% region coverage, 89.14% function coverage
  - `cupeler-controller/src/http_server.rs`: 97.18% lines
  - `cupeler-controller/src/kube_port/mod.rs`: 97.15% lines
  - `cupeler-controller/src/leader.rs`: 96.49% lines (98.89% functions)
  - `cupeler-controller/src/logging.rs`: 90.60% lines
  - `cupeler-controller/src/runtime.rs`: 81.18% lines
  - `cupeler/src/cli.rs`: 95.21% lines

## Next Phase

- **Phase 4 (`antigravity/add-deploy-and-e2e`):** Container image (`Dockerfile`), Kubernetes deployment manifests / RBAC / CRD bundle (matching the `cupeler run` flags and `/healthz`, `/readyz`, `/metrics` endpoints above), and live cluster end-to-end verification tests.
