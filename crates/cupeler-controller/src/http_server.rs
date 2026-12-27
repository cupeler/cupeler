//! HTTP/1.1 health, readiness, and Prometheus metrics server re-exported from
//! [`cupeler_kube_runtime::http_server`] with the `"cupeler"` metric prefix.

pub use cupeler_kube_runtime::http_server::{
    HttpServerHandle, MAX_HEADER_BYTES, READ_TIMEOUT, RuntimeMetrics, spawn_http_server,
};

/// Creates a zero-initialized [`RuntimeMetrics`] using the `"cupeler"`
/// Prometheus metric prefix (e.g., `cupeler_reconciles_total`).
#[must_use]
pub fn cupeler_metrics() -> RuntimeMetrics {
    RuntimeMetrics::with_prefix("cupeler")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cupeler_metrics_uses_cupeler_prefix() {
        let metrics = cupeler_metrics();
        metrics.set_live(true);
        let rendered = metrics.render_prometheus();
        assert!(rendered.contains("cupeler_reconciles_total 0"));
        assert!(rendered.contains("cupeler_live 1"));
    }
}
