//! Structured JSON/text `tracing::Subscriber` re-exported from
//! [`cupeler_kube_runtime::logging`] with `"cupeler"` workspace prefix helper.

pub use cupeler_kube_runtime::logging::{
    LogFilter, LogFormat, LogLevel, StructuredSubscriber, init_logging, init_logging_with_filter,
    write_json_escaped,
};

/// Parses a `RUST_LOG`-style specification using `"cupeler"` as the workspace
/// prefix so `cupeler=debug` matches `cupeler`, `cupeler::*`, and `cupeler_*`.
#[must_use]
pub fn cupeler_log_filter(spec: &str) -> LogFilter {
    LogFilter::from_rust_log_for_prefix(spec, "cupeler")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cupeler_log_filter_applies_cupeler_workspace_prefix() {
        let filter = cupeler_log_filter("warn,cupeler=debug,cupeler_controller::leader=info");
        assert_eq!(filter.default_level, LogLevel::Warn);
        assert_eq!(
            filter.level_for_target("cupeler_controller::runtime"),
            LogLevel::Debug
        );
        assert_eq!(
            filter.level_for_target("cupeler_controller::leader"),
            LogLevel::Info
        );
        assert_eq!(filter.level_for_target("kube::client"), LogLevel::Warn);
    }
}
