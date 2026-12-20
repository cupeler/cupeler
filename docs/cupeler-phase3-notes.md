# Cupeler Phase 3 Notes (`cupeler run` Controller Runtime)

## Status & Branch

- **Phase:** 3 — Live `cupeler run` controller runtime, `coordination.k8s.io/v1` `Lease` leader election, zero-extra-dependency HTTP/1.1 probe/metrics server, and structured `tracing::Subscriber`
- **Branch:** `antigravity/add-controller-runtime`
- **Stacked base:** `antigravity/add-kube-cluster-port` (`4797702`)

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
   - `LogFormat::{Json, Text}` and `LogLevel::{Error, Warn, Info, Debug, Trace}` with `FromStr`, `Display`, and `LogLevel::from_rust_log`.
   - `StructuredSubscriber<W>` implementing `tracing::Subscriber` with ISO-8601 timestamps via `k8s_openapi::jiff::Timestamp::now()`, JSON string escaping, compact text output, field visitor (`i64`, `u64`, `bool`, `str`, `debug`), and injectable writer for deterministic tests.
   - `init_logging(format, level)` installs the global default subscriber writing to `stderr`.

2. **`crates/cupeler-controller/src/http_server.rs`**
   - `RuntimeMetrics` exposes lock-free atomic counters/gauges (`reconciles_total`, `reconcile_errors_total`, `outcome_await_change_total`, `outcome_requeue_immediate_total`, `outcome_requeue_after_total`, `last_reconcile_duration_ms`, `live`, `ready`, `leader_elected`) and `render_prometheus()`.
   - `spawn_http_server(bind_addr, metrics)` serves `GET`/`HEAD` over HTTP/1.1 with `Connection: close`, `Content-Length`, 8 KiB max header size (`431` on overflow), 5 s read timeout, and graceful shutdown via `watch::Receiver<bool>`:
     - `/healthz`: `200 ok` when `live`, else `503`
     - `/readyz`: `200 ready` when `ready`, else `503`
     - `/metrics`: `200` `text/plain; version=0.0.4; charset=utf-8`
     - Other paths -> `404`, non-`GET`/`HEAD` -> `405` (`Allow: GET, HEAD`), malformed request line -> `400`.
   - Calls `stream.shutdown().await` after flushing and performs a bounded drain on `431` rejections so clients reliably receive the HTTP response instead of TCP `RST`.

3. **`crates/cupeler-controller/src/leader.rs`**
   - `LeaderConfig` with `validate()` enforcing non-empty identifiers and `lease_duration_secs > renew_deadline_secs > retry_period_secs > 0`.
   - `default_lease_identity()` resolves `POD_NAME` -> `HOSTNAME` -> OS hostname -> `cupeler-<pid>`.
   - `LeaseElector` over `Api<Lease>` (`coordination.k8s.io/v1`):
     - Create-if-missing on `404`.
     - Acquire-if-unheld-or-expired and renew using `resourceVersion` CAS (`replace`), incrementing `leaseTransitions` on takeover.
     - Immediate step-down on `409`/`404` during renewal; fail-closed step-down if transient errors persist past `renew_deadline_secs`.
     - Best-effort shutdown release clearing `holderIdentity` and `renewTime` via RV CAS so standbys take over immediately without resetting `leaseTransitions`.
     - Broadcasts leadership transitions on `tokio::sync::watch::Receiver<bool>`; supports injectable `TimestampClockFn` for deterministic tests.

4. **`crates/cupeler-controller/src/runtime.rs`**
   - `RuntimeConfig` with `Default` and `validate()` covering watch scope, controller namespace, leader election, HTTP bind address, concurrency, optional paired egress canary, observation buffer bounds, error requeue backoff, and logging options.
   - `RuntimePorts<C, S>` wrapped in `Arc<tokio::sync::Mutex<_>>`; reconciliations acquire `lock_owned().await` and run synchronous `reconcile_cupel` inside `tokio::task::spawn_blocking` so `run_sync_on_handle` never starves Tokio worker threads.
   - `map_outcome_to_action` maps `AwaitChange` -> `Action::await_change()`, `RequeueImmediate` -> `Action::requeue(Duration::ZERO)`, and `RequeueAfterSecs(n)` -> `Action::requeue(Duration::from_secs(n.max(1)))`.
   - `run_controller_with_ports` starts the HTTP server immediately (`/healthz` `200`, `/readyz` `503`), gates the `kube::runtime::Controller` stream on `LeaseElector` when `leader_elect` is `true` (dropping `/readyz` back to `503` immediately on leadership loss), and on shutdown stops the controller epoch, releases the lease, clears `ready`/`live`, and shuts down the HTTP server cleanly.
   - `run_controller` constructs live `KubeClusterPort` and `KubeSandboxBackend` and delegates to `run_controller_with_ports`.

5. **`crates/cupeler/src/cli.rs` & `crates/cupeler/src/main.rs`**
   - Added `Command::Run(Box<RunArgs>)` (`Box` satisfies `clippy::large_enum_variant`), `parse_args_with_env` for env-isolated testing, and updated `HELP_TEXT`.
   - Sync `fn main()` builds a multi-thread Tokio runtime, initializes structured logging, creates `kube::Client::try_default().await`, wires `ctrl_c()` + Unix `SIGTERM` via `futures::future::select`, invokes `run_controller`, and exits `0` on clean shutdown, `1` on runtime error, or `2` on CLI error.

## `cupeler run` CLI Flag Contract

All value flags accept both `--flag value` and `--flag=value`.

| Flag | Env Default | Default | Notes |
| --- | --- | --- | --- |
| `--namespace <NS>` | `WATCH_NAMESPACE` | all namespaces | Optional; empty string watches all namespaces |
| `--controller-namespace <NS>` | `POD_NAMESPACE` | `cupeler-system` | Must be non-empty |
| `--leader-elect[=<BOOL>]` / `--no-leader-elect` | `LEADER_ELECT` | `true` | Supports bare `--leader-elect`, `--leader-elect true`, `--leader-elect=false`, `--no-leader-elect` |
| `--lease-name <NAME>` | — | `cupeler-controller-leader` | Must be non-empty |
| `--lease-namespace <NS>` | — | same as `--controller-namespace` | Must be non-empty |
| `--lease-identity <ID>` | `POD_NAME`, `HOSTNAME`, OS hostname | `cupeler-<pid>` | Must be non-empty |
| `--lease-duration-seconds <N>` | — | `15` | Must satisfy `duration > renew_deadline > retry_period > 0` and fit in `i32` |
| `--renew-deadline-seconds <N>` | — | `10` | Must satisfy `renew_deadline > retry_period` |
| `--retry-period-seconds <N>` | — | `2` | Must be `> 0` |
| `--metrics-bind-addr <ADDR>` | — | `0.0.0.0:8080` | Valid `SocketAddr` |
| `--concurrency <N>` | — | `4` | Must be `>= 1` |
| `--log-format <json\|text>` | — | `json` | Case-insensitive |
| `--log-level <LEVEL>` | `RUST_LOG` | `info` | `error\|warn\|info\|debug\|trace` |
| `--egress-canary-host <HOST>` | — | none | Must be paired with `--egress-canary-port`; non-empty, must not start with `-` |
| `--egress-canary-port <PORT>` | — | none | Must be paired with `--egress-canary-host`; non-zero `u16` |
| `--max-observation-frames <N>` | — | `64` | Must be `>= 1` |
| `--max-observation-scopes <N>` | — | `256` | Must be `>= 1` |
| `--error-requeue-seconds <N>` | — | `15` | Must be `>= 1` |

## Verification Results

All 6 `AGENTS.md` checks passed offline with `--offline --locked` and zero warnings:

- `cargo fmt --all -- --check`: passed
- `cargo clippy --offline --locked --workspace --all-targets --all-features -- -D warnings`: passed
- `cargo test --offline --locked --workspace --all-targets --all-features`: **247 passed, 0 failed**
  - `cupeler` (lib): 9 passed (`bin`: 0)
  - `cupeler-controller`: 122 passed (109 unit + 13 ESR model tests)
  - `cupeler-core`: 72 passed
  - `cupeler-sandbox`: 36 passed
  - `cupeler-types`: 8 passed
- `cargo test --offline --locked --workspace --doc --all-features`: 0 passed, 0 failed
- `RUSTDOCFLAGS="-D warnings" cargo doc --offline --locked --workspace --no-deps --all-features`: passed
- `cargo coverage --offline --locked`: **93.18% line coverage** (26,842 lines, 1,830 missed; gate `>= 85%`), 92.80% region coverage, 89.06% function coverage
  - `cupeler-controller/src/http_server.rs`: 97.02% lines
  - `cupeler-controller/src/leader.rs`: 91.34% lines (100.00% functions)
  - `cupeler-controller/src/logging.rs`: 87.79% lines
  - `cupeler-controller/src/runtime.rs`: 81.04% lines
  - `cupeler/src/cli.rs`: 95.39% lines

## Next Phase

- **Phase 4 (`antigravity/add-deploy-and-e2e`):** Container image (`Dockerfile`), Kubernetes deployment manifests / RBAC / CRD bundle (matching the `cupeler run` flags and `/healthz`, `/readyz`, `/metrics` endpoints above), and live cluster end-to-end verification tests.
