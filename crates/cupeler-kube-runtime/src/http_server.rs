//! Zero-extra-dependency HTTP/1.1 health, readiness, and Prometheus metrics
//! server over `tokio::net::TcpListener`.

use std::fmt::Write as _;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use futures::future::{self, Either};
use futures::pin_mut;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::outcome::ReconcileOutcome;

/// Maximum permitted HTTP request header block size (8 KiB).
pub const MAX_HEADER_BYTES: usize = 8 * 1024;
/// Maximum time spent waiting for a client request header block.
pub const READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Hook invoked at the end of [`RuntimeMetrics::render_prometheus`] to append
/// controller-specific Prometheus exposition lines.
pub type ExtraMetricsRenderer = Arc<dyn Fn(&mut String) + Send + Sync>;

/// Lock-free runtime metrics and probe flags exposed on `/healthz`, `/readyz`,
/// and `/metrics`.
pub struct RuntimeMetrics {
    prefix: String,
    extra_renderers: Vec<ExtraMetricsRenderer>,
    /// Total reconciliation invocations completed (success + error).
    pub reconciles_total: AtomicU64,
    /// Total reconciliation invocations that returned an error.
    pub reconcile_errors_total: AtomicU64,
    /// Reconciliations returning [`ReconcileOutcome::AwaitChange`].
    pub outcome_await_change_total: AtomicU64,
    /// Reconciliations returning [`ReconcileOutcome::RequeueImmediate`].
    pub outcome_requeue_immediate_total: AtomicU64,
    /// Reconciliations returning [`ReconcileOutcome::RequeueAfter`].
    pub outcome_requeue_after_total: AtomicU64,
    /// Duration of the most recent completed reconciliation in milliseconds.
    pub last_reconcile_duration_ms: AtomicU64,
    /// Time spent waiting for the controller state mutex before the most recent reconciliation (ms).
    pub last_lock_wait_ms: AtomicU64,
    /// Liveness probe flag served on `/healthz`.
    pub live: AtomicBool,
    /// Readiness probe flag served on `/readyz`.
    pub ready: AtomicBool,
    /// Whether this controller instance currently holds the leader lease.
    pub leader_elected: AtomicBool,
}

impl std::fmt::Debug for RuntimeMetrics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimeMetrics")
            .field("prefix", &self.prefix)
            .field("extra_renderers", &self.extra_renderers.len())
            .field("reconciles_total", &self.reconciles_total)
            .field("reconcile_errors_total", &self.reconcile_errors_total)
            .field("live", &self.live)
            .field("ready", &self.ready)
            .field("leader_elected", &self.leader_elected)
            .finish()
    }
}

impl Default for RuntimeMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl RuntimeMetrics {
    /// Creates a new zero-initialized [`RuntimeMetrics`] with the default
    /// `"controller"` Prometheus metric prefix.
    #[must_use]
    pub fn new() -> Self {
        Self::with_prefix("controller")
    }

    /// Creates a new zero-initialized [`RuntimeMetrics`] using `prefix` for
    /// all exported Prometheus metric names (e.g., `"cupeler"` emits
    /// `cupeler_reconciles_total`, `cupeler_live`, etc.).
    #[must_use]
    pub fn with_prefix(prefix: impl Into<String>) -> Self {
        Self {
            prefix: prefix.into(),
            extra_renderers: Vec::new(),
            reconciles_total: AtomicU64::new(0),
            reconcile_errors_total: AtomicU64::new(0),
            outcome_await_change_total: AtomicU64::new(0),
            outcome_requeue_immediate_total: AtomicU64::new(0),
            outcome_requeue_after_total: AtomicU64::new(0),
            last_reconcile_duration_ms: AtomicU64::new(0),
            last_lock_wait_ms: AtomicU64::new(0),
            live: AtomicBool::new(false),
            ready: AtomicBool::new(false),
            leader_elected: AtomicBool::new(false),
        }
    }

    /// Registers a callback whose output is appended to `/metrics`.
    #[must_use]
    pub fn with_extra_metrics(mut self, renderer: ExtraMetricsRenderer) -> Self {
        self.extra_renderers.push(renderer);
        self
    }

    /// Returns the configured Prometheus metric prefix.
    #[must_use]
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// Sets the liveness flag (`/healthz`).
    pub fn set_live(&self, live: bool) {
        self.live.store(live, Ordering::Release);
    }

    /// Sets the readiness flag (`/readyz`).
    pub fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::Release);
    }

    /// Sets the leader-elected gauge.
    pub fn set_leader_elected(&self, leader: bool) {
        self.leader_elected.store(leader, Ordering::Release);
    }

    /// Records time spent waiting for the controller state mutex before a reconciliation.
    pub fn record_lock_wait(&self, elapsed: Duration) {
        let ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        self.last_lock_wait_ms.store(ms, Ordering::Relaxed);
    }

    /// Records a successful reconciliation outcome and elapsed duration.
    pub fn record_reconcile_success(&self, outcome: ReconcileOutcome, elapsed: Duration) {
        self.reconciles_total.fetch_add(1, Ordering::Relaxed);
        match outcome {
            ReconcileOutcome::AwaitChange => {
                self.outcome_await_change_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            ReconcileOutcome::RequeueImmediate => {
                self.outcome_requeue_immediate_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            ReconcileOutcome::RequeueAfter(_) => {
                self.outcome_requeue_after_total
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        let ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        self.last_reconcile_duration_ms.store(ms, Ordering::Relaxed);
    }

    /// Records a failed reconciliation attempt and elapsed duration.
    pub fn record_reconcile_error(&self, elapsed: Duration) {
        self.reconciles_total.fetch_add(1, Ordering::Relaxed);
        self.reconcile_errors_total.fetch_add(1, Ordering::Relaxed);
        let ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        self.last_reconcile_duration_ms.store(ms, Ordering::Relaxed);
    }

    /// Renders all metrics in Prometheus text exposition format (`0.0.4`).
    #[must_use]
    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(1024);
        let p = &self.prefix;
        let reconciles = self.reconciles_total.load(Ordering::Relaxed);
        let errors = self.reconcile_errors_total.load(Ordering::Relaxed);
        let await_change = self.outcome_await_change_total.load(Ordering::Relaxed);
        let requeue_imm = self.outcome_requeue_immediate_total.load(Ordering::Relaxed);
        let requeue_after = self.outcome_requeue_after_total.load(Ordering::Relaxed);
        let last_ms = self.last_reconcile_duration_ms.load(Ordering::Relaxed);
        let last_lock_wait_ms = self.last_lock_wait_ms.load(Ordering::Relaxed);
        let live = u8::from(self.live.load(Ordering::Acquire));
        let ready = u8::from(self.ready.load(Ordering::Acquire));
        let leader = u8::from(self.leader_elected.load(Ordering::Acquire));

        let _ = writeln!(
            out,
            "# HELP {p}_reconciles_total Total reconciliations completed.\n\
             # TYPE {p}_reconciles_total counter\n\
             {p}_reconciles_total {reconciles}\n\
             # HELP {p}_reconcile_errors_total Total reconciliations returning an error.\n\
             # TYPE {p}_reconcile_errors_total counter\n\
             {p}_reconcile_errors_total {errors}\n\
             # HELP {p}_reconcile_outcomes_total Reconciliation outcomes grouped by kind.\n\
             # TYPE {p}_reconcile_outcomes_total counter\n\
             {p}_reconcile_outcomes_total{{outcome=\"await_change\"}} {await_change}\n\
             {p}_reconcile_outcomes_total{{outcome=\"requeue_immediate\"}} {requeue_imm}\n\
             {p}_reconcile_outcomes_total{{outcome=\"requeue_after\"}} {requeue_after}\n\
             # HELP {p}_last_reconcile_duration_ms Duration of the most recent reconciliation in milliseconds.\n\
             # TYPE {p}_last_reconcile_duration_ms gauge\n\
             {p}_last_reconcile_duration_ms {last_ms}\n\
             # HELP {p}_last_lock_wait_ms Time spent waiting for the controller state mutex before the most recent reconciliation in milliseconds.\n\
             # TYPE {p}_last_lock_wait_ms gauge\n\
             {p}_last_lock_wait_ms {last_lock_wait_ms}\n\
             # HELP {p}_live Liveness probe status (1 = live, 0 = not live).\n\
             # TYPE {p}_live gauge\n\
             {p}_live {live}\n\
             # HELP {p}_ready Readiness probe status (1 = ready, 0 = not ready).\n\
             # TYPE {p}_ready gauge\n\
             {p}_ready {ready}\n\
             # HELP {p}_leader_elected Whether this instance currently holds the leader Lease.\n\
             # TYPE {p}_leader_elected gauge\n\
             {p}_leader_elected {leader}"
        );
        for renderer in &self.extra_renderers {
            renderer(&mut out);
        }
        out
    }
}

/// Handle to a running HTTP/1.1 probe and metrics server.
pub struct HttpServerHandle {
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    join_handle: JoinHandle<()>,
}

impl HttpServerHandle {
    /// Returns the actual bound address (useful when binding port `0`).
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Signals the server to stop accepting connections and awaits shutdown.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.join_handle.await;
    }
}

/// Binds `bind_addr` and spawns the HTTP/1.1 probe and metrics server.
pub async fn spawn_http_server(
    bind_addr: SocketAddr,
    metrics: Arc<RuntimeMetrics>,
) -> io::Result<HttpServerHandle> {
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let join_handle = tokio::spawn(serve_loop(listener, metrics, shutdown_rx));
    Ok(HttpServerHandle {
        local_addr,
        shutdown_tx,
        join_handle,
    })
}

async fn serve_loop(
    listener: TcpListener,
    metrics: Arc<RuntimeMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let accepted = {
            let accept_fut = listener.accept();
            let shutdown_fut = shutdown_rx.changed();
            pin_mut!(accept_fut, shutdown_fut);
            match future::select(accept_fut, shutdown_fut).await {
                Either::Left((res, _)) => res,
                Either::Right((_, _)) => break,
            }
        };
        match accepted {
            Ok((stream, _peer)) => {
                let metrics = Arc::clone(&metrics);
                tokio::spawn(async move {
                    let _ = handle_connection(stream, &metrics).await;
                });
            }
            Err(err) => {
                tracing::warn!(error = %err, "http server accept error");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

struct HttpResponse {
    status: &'static str,
    content_type: &'static str,
    allow: Option<&'static str>,
    body: String,
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some(pos + 4);
    }
    buf.windows(2).position(|w| w == b"\n\n").map(|p| p + 2)
}

fn route_request(method: &str, target: &str, metrics: &RuntimeMetrics) -> (HttpResponse, bool) {
    let is_head = method == "HEAD";
    if method != "GET" && method != "HEAD" {
        return (
            HttpResponse {
                status: "405 Method Not Allowed",
                content_type: "text/plain; charset=utf-8",
                allow: Some("GET, HEAD"),
                body: "method not allowed\n".into(),
            },
            false,
        );
    }
    let path = target.split('?').next().unwrap_or(target);
    let resp = match path {
        "/healthz" => {
            if metrics.live.load(Ordering::Acquire) {
                HttpResponse {
                    status: "200 OK",
                    content_type: "text/plain; charset=utf-8",
                    allow: None,
                    body: "ok\n".into(),
                }
            } else {
                HttpResponse {
                    status: "503 Service Unavailable",
                    content_type: "text/plain; charset=utf-8",
                    allow: None,
                    body: "not live\n".into(),
                }
            }
        }
        "/readyz" => {
            if metrics.ready.load(Ordering::Acquire) {
                HttpResponse {
                    status: "200 OK",
                    content_type: "text/plain; charset=utf-8",
                    allow: None,
                    body: "ready\n".into(),
                }
            } else {
                HttpResponse {
                    status: "503 Service Unavailable",
                    content_type: "text/plain; charset=utf-8",
                    allow: None,
                    body: "not ready\n".into(),
                }
            }
        }
        "/metrics" => HttpResponse {
            status: "200 OK",
            content_type: "text/plain; version=0.0.4; charset=utf-8",
            allow: None,
            body: metrics.render_prometheus(),
        },
        _ => HttpResponse {
            status: "404 Not Found",
            content_type: "text/plain; charset=utf-8",
            allow: None,
            body: "not found\n".into(),
        },
    };
    (resp, is_head)
}

async fn write_response(
    stream: &mut TcpStream,
    resp: &HttpResponse,
    head_only: bool,
) -> io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n",
        resp.status,
        resp.content_type,
        resp.body.len()
    );
    if let Some(allow) = resp.allow {
        let _ = write!(head, "Allow: {allow}\r\n");
    }
    head.push_str("Connection: close\r\n\r\n");
    stream.write_all(head.as_bytes()).await?;
    if !head_only {
        stream.write_all(resp.body.as_bytes()).await?;
    }
    stream.flush().await?;
    let _ = stream.shutdown().await;
    Ok(())
}

async fn handle_connection(mut stream: TcpStream, metrics: &RuntimeMetrics) -> io::Result<()> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0_u8; 1024];

    let read_result = tokio::time::timeout(READ_TIMEOUT, async {
        loop {
            if find_header_end(&buf).is_some() {
                return Ok(true);
            }
            if buf.len() >= MAX_HEADER_BYTES {
                return Ok(false);
            }
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Ok(false);
            }
            let remaining = MAX_HEADER_BYTES - buf.len();
            if n > remaining {
                buf.extend_from_slice(&chunk[..remaining]);
                return Ok(find_header_end(&buf).is_some());
            }
            buf.extend_from_slice(&chunk[..n]);
        }
    })
    .await;

    match read_result {
        Ok(Ok(true)) => {}
        Ok(Ok(false)) => {
            if buf.len() >= MAX_HEADER_BYTES {
                let resp = HttpResponse {
                    status: "431 Request Header Fields Too Large",
                    content_type: "text/plain; charset=utf-8",
                    allow: None,
                    body: "request headers too large\n".into(),
                };
                write_response(&mut stream, &resp, false).await?;
                let mut drained = 0usize;
                let _ = tokio::time::timeout(Duration::from_millis(100), async {
                    while drained < MAX_HEADER_BYTES {
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => drained += n,
                        }
                    }
                })
                .await;
            }
            return Ok(());
        }
        Ok(Err(err)) => return Err(err),
        Err(_) => return Ok(()),
    }

    let request_text = String::from_utf8_lossy(&buf);
    let first_line = request_text.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let (method, target) = match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(method), Some(target), Some("HTTP/1.1" | "HTTP/1.0"), None) => (method, target),
        _ => {
            let resp = HttpResponse {
                status: "400 Bad Request",
                content_type: "text/plain; charset=utf-8",
                allow: None,
                body: "bad request\n".into(),
            };
            return write_response(&mut stream, &resp, false).await;
        }
    };

    let (resp, head_only) = route_request(method, target, metrics);
    write_response(&mut stream, &resp, head_only).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_async<F: std::future::Future<Output = ()>>(fut: F) {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("tokio runtime");
        rt.block_on(fut);
    }

    async fn send_raw(addr: SocketAddr, req: &str) -> String {
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        stream.write_all(req.as_bytes()).await.expect("write");
        let mut out = String::new();
        stream.read_to_string(&mut out).await.expect("read");
        out
    }

    #[test]
    fn serves_health_ready_metrics_custom_prefix_head_errors_and_shuts_down() {
        let default_metrics = RuntimeMetrics::default();
        assert_eq!(default_metrics.prefix(), "controller");
        assert!(
            default_metrics
                .render_prometheus()
                .contains("controller_reconciles_total 0")
        );

        run_async(async {
            let metrics = Arc::new(RuntimeMetrics::with_prefix("cupeler").with_extra_metrics(
                Arc::new(|out| {
                    let _ = writeln!(out, "cupeler_custom_gauge 9");
                }),
            ));
            metrics.set_live(true);

            let bind: SocketAddr = "127.0.0.1:0".parse().expect("addr");
            let server = spawn_http_server(bind, Arc::clone(&metrics))
                .await
                .expect("spawn");
            let addr = server.local_addr();

            let health = send_raw(addr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
            assert!(health.starts_with("HTTP/1.1 200 OK\r\n"));
            assert!(health.contains("Content-Type: text/plain; charset=utf-8\r\n"));
            assert!(health.ends_with("\r\n\r\nok\n"));

            let ready_before =
                send_raw(addr, "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
            assert!(ready_before.starts_with("HTTP/1.1 503 Service Unavailable\r\n"));
            assert!(ready_before.contains("Content-Type: text/plain; charset=utf-8\r\n"));

            metrics.set_ready(true);
            metrics.set_leader_elected(true);
            let ready_after = send_raw(
                addr,
                "GET /readyz?verbose=1 HTTP/1.1\r\nHost: localhost\r\n\r\n",
            )
            .await;
            assert!(ready_after.starts_with("HTTP/1.1 200 OK\r\n"));
            assert!(ready_after.contains("Content-Type: text/plain; charset=utf-8\r\n"));

            metrics.set_live(false);
            let not_live = send_raw(addr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
            assert!(not_live.starts_with("HTTP/1.1 503 Service Unavailable\r\n"));
            metrics.set_live(true);

            metrics.record_lock_wait(Duration::from_millis(7));
            metrics
                .record_reconcile_success(ReconcileOutcome::AwaitChange, Duration::from_millis(12));
            metrics.record_reconcile_success(
                ReconcileOutcome::RequeueImmediate,
                Duration::from_millis(5),
            );
            metrics.record_reconcile_success(
                ReconcileOutcome::requeue_after_secs(30),
                Duration::from_millis(8),
            );
            metrics.record_reconcile_error(Duration::from_millis(42));

            let prom = send_raw(addr, "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
            assert!(prom.starts_with("HTTP/1.1 200 OK\r\n"));
            assert!(prom.contains("Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n"));
            assert!(prom.contains("cupeler_reconciles_total 4"));
            assert!(prom.contains("cupeler_reconcile_errors_total 1"));
            assert!(prom.contains("cupeler_reconcile_outcomes_total{outcome=\"await_change\"} 1"));
            assert!(
                prom.contains("cupeler_reconcile_outcomes_total{outcome=\"requeue_immediate\"} 1")
            );
            assert!(prom.contains("cupeler_reconcile_outcomes_total{outcome=\"requeue_after\"} 1"));
            assert!(prom.contains("cupeler_last_reconcile_duration_ms 42"));
            assert!(prom.contains("cupeler_last_lock_wait_ms 7"));
            assert!(prom.contains("cupeler_live 1"));
            assert!(prom.contains("cupeler_ready 1"));
            assert!(prom.contains("cupeler_leader_elected 1"));
            assert!(prom.contains("cupeler_custom_gauge 9"));

            let head = send_raw(addr, "HEAD /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
            assert!(head.starts_with("HTTP/1.1 200 OK\r\n"));
            assert!(head.contains("Content-Length: 3\r\n"));
            assert!(head.ends_with("\r\n\r\n"));

            let nf = send_raw(addr, "GET /unknown HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
            assert!(nf.starts_with("HTTP/1.1 404 Not Found\r\n"));
            assert!(nf.contains("Content-Type: text/plain; charset=utf-8\r\n"));

            let mna = send_raw(addr, "POST /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
            assert!(mna.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));
            assert!(mna.contains("Allow: GET, HEAD\r\n"));
            assert!(mna.contains("Content-Type: text/plain; charset=utf-8\r\n"));

            let bad = send_raw(addr, "GARBAGE\r\n\r\n").await;
            assert!(bad.starts_with("HTTP/1.1 400 Bad Request\r\n"));
            assert!(bad.contains("Content-Type: text/plain; charset=utf-8\r\n"));

            let extra_tok = send_raw(
                addr,
                "GET /healthz HTTP/1.1 EXTRA\r\nHost: localhost\r\n\r\n",
            )
            .await;
            assert!(extra_tok.starts_with("HTTP/1.1 400 Bad Request\r\n"));

            let bad_ver = send_raw(addr, "GET /healthz HTTP/2.0\r\nHost: localhost\r\n\r\n").await;
            assert!(bad_ver.starts_with("HTTP/1.1 400 Bad Request\r\n"));

            let http10 = send_raw(addr, "GET /healthz HTTP/1.0\r\nHost: localhost\r\n\r\n").await;
            assert!(http10.starts_with("HTTP/1.1 200 OK\r\n"));

            let huge = format!(
                "GET /healthz HTTP/1.1\r\nX-Big: {}\r\n\r\n",
                "a".repeat(9000)
            );
            let too_big = send_raw(addr, &huge).await;
            assert!(too_big.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"));

            server.shutdown().await;
            assert!(TcpStream::connect(addr).await.is_err());
        });
    }
}
