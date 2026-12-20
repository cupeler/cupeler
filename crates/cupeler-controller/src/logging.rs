//! Zero-extra-dependency structured [`tracing::Subscriber`] supporting JSON and
//! compact text output with ISO-8601 timestamps via `k8s_openapi::jiff`.

use std::fmt::{self, Write as _};
use std::io::{self, Write};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use k8s_openapi::jiff::Timestamp;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

/// Output encoding for controller logs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LogFormat {
    /// One JSON object per line (default, suited for cluster log collectors).
    #[default]
    Json,
    /// Compact human-readable key-value lines.
    Text,
}

impl fmt::Display for LogFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json => f.write_str("json"),
            Self::Text => f.write_str("text"),
        }
    }
}

impl FromStr for LogFormat {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "json" => Ok(Self::Json),
            "text" => Ok(Self::Text),
            other => Err(format!(
                "invalid log format `{other}` (expected `json` or `text`)"
            )),
        }
    }
}

/// Minimum severity emitted by [`StructuredSubscriber`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    /// Only `ERROR` events.
    Error,
    /// `WARN` and `ERROR` events.
    Warn,
    /// `INFO`, `WARN`, and `ERROR` events (default).
    #[default]
    Info,
    /// `DEBUG` and higher severity events.
    Debug,
    /// All events including `TRACE`.
    Trace,
}

impl LogLevel {
    /// Returns the matching [`tracing::Level`].
    #[must_use]
    pub const fn to_tracing_level(self) -> Level {
        match self {
            Self::Error => Level::ERROR,
            Self::Warn => Level::WARN,
            Self::Info => Level::INFO,
            Self::Debug => Level::DEBUG,
            Self::Trace => Level::TRACE,
        }
    }

    /// Returns `true` if an event at `level` should be emitted under `self`.
    #[must_use]
    pub fn allows(self, level: &Level) -> bool {
        let ev = match *level {
            Level::ERROR => Self::Error,
            Level::WARN => Self::Warn,
            Level::INFO => Self::Info,
            Level::DEBUG => Self::Debug,
            Level::TRACE => Self::Trace,
        };
        ev <= self
    }

    /// Parses a `RUST_LOG`-style directive string (e.g. `"debug"`,
    /// `"warn,cupeler=debug"`, or `"cupeler_controller=trace"`), falling back
    /// to [`LogLevel::Info`] when empty or unparseable.
    ///
    /// Prefer [`LogFilter::from_rust_log`] when filtering external dependency
    /// targets separately from `cupeler*` workspace crates.
    #[must_use]
    pub fn from_rust_log(spec: &str) -> Self {
        let filter = LogFilter::from_rust_log(spec);
        filter.cupeler_level.unwrap_or(filter.default_level)
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for LogLevel {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "error" => Ok(Self::Error),
            "warn" | "warning" => Ok(Self::Warn),
            "info" => Ok(Self::Info),
            "debug" => Ok(Self::Debug),
            "trace" => Ok(Self::Trace),
            other => Err(format!(
                "invalid log level `{other}` (expected `error`, `warn`, `info`, `debug`, or `trace`)"
            )),
        }
    }
}

fn is_cupeler_target(target: &str) -> bool {
    target == "cupeler" || target.starts_with("cupeler::") || target.starts_with("cupeler_")
}

/// Target-aware log filter tracking separate default (external dependency) and
/// `cupeler*` workspace crate severities.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogFilter {
    /// Minimum severity for external dependency targets (e.g. `hyper`,
    /// `rustls`, `kube_client`) and fallback when `cupeler_level` is `None`.
    pub default_level: LogLevel,
    /// Optional override for `cupeler`, `cupeler::*`, and `cupeler_*` targets.
    pub cupeler_level: Option<LogLevel>,
}

impl Default for LogFilter {
    fn default() -> Self {
        Self::uniform(LogLevel::Info)
    }
}

impl LogFilter {
    /// Creates a uniform filter applying `level` to all targets.
    #[must_use]
    pub const fn uniform(level: LogLevel) -> Self {
        Self {
            default_level: level,
            cupeler_level: None,
        }
    }

    /// Returns the effective minimum severity for `target`.
    #[must_use]
    pub fn level_for_target(self, target: &str) -> LogLevel {
        if is_cupeler_target(target) {
            self.cupeler_level.unwrap_or(self.default_level)
        } else {
            self.default_level
        }
    }

    /// Returns `true` if an event for `target` at `level` should be emitted.
    #[must_use]
    pub fn allows(self, target: &str, level: &Level) -> bool {
        self.level_for_target(target).allows(level)
    }

    /// Parses a `RUST_LOG`-style directive string into
    /// `(default_level, cupeler_level)`.
    ///
    /// Recognizes bare global levels, `cupeler`, `cupeler::*`, and `cupeler_*`
    /// workspace crate targets (`cupeler_controller`, `cupeler_sandbox`,
    /// `cupeler_core`, `cupeler_types`), and ignores unrelated crate targets
    /// (e.g. `kube=debug`, `hyper=trace`) without elevating global or `cupeler`
    /// severity.
    #[must_use]
    pub fn from_rust_log(spec: &str) -> Self {
        let mut default_level: Option<LogLevel> = None;
        let mut cupeler_level: Option<LogLevel> = None;
        for part in spec.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((target, lvl)) = trimmed.split_once('=') {
                if let Ok(parsed) = lvl.parse::<LogLevel>() {
                    let target_norm = target.trim().to_ascii_lowercase();
                    if is_cupeler_target(&target_norm) {
                        cupeler_level = Some(parsed);
                    } else if matches!(
                        target_norm.as_str(),
                        "error" | "warn" | "info" | "debug" | "trace"
                    ) {
                        default_level = Some(parsed);
                    }
                }
            } else if let Ok(parsed) = trimmed.parse::<LogLevel>() {
                default_level = Some(parsed);
            }
        }
        Self {
            default_level: default_level.unwrap_or(LogLevel::Info),
            cupeler_level,
        }
    }
}

#[derive(Debug, Default)]
struct FieldCollector {
    message: Option<String>,
    fields: Vec<(String, FieldValue)>,
}

#[derive(Debug, PartialEq)]
enum FieldValue {
    I64(i64),
    U64(u64),
    Bool(bool),
    Str(String),
}

impl FieldCollector {
    fn record_value(&mut self, field: &Field, value: FieldValue) {
        if field.name() == "message" {
            let rendered = match value {
                FieldValue::Str(s) => s,
                FieldValue::I64(v) => v.to_string(),
                FieldValue::U64(v) => v.to_string(),
                FieldValue::Bool(v) => v.to_string(),
            };
            self.message = Some(rendered);
        } else {
            self.fields.push((field.name().to_string(), value));
        }
    }
}

impl Visit for FieldCollector {
    fn record_i64(&mut self, field: &Field, value: i64) {
        self.record_value(field, FieldValue::I64(value));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.record_value(field, FieldValue::U64(value));
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.record_value(field, FieldValue::Bool(value));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.record_value(field, FieldValue::Str(value.to_string()));
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.record_value(field, FieldValue::Str(format!("{value:?}")));
    }
}

/// Appends `input` as a JSON-escaped string (without surrounding quotes).
pub fn write_json_escaped(out: &mut String, input: &str) {
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
}

fn format_event(
    format: LogFormat,
    timestamp: &str,
    level: &Level,
    target: &str,
    collector: &FieldCollector,
) -> String {
    let mut line = String::with_capacity(128);
    let level_str = match *level {
        Level::ERROR => "ERROR",
        Level::WARN => "WARN",
        Level::INFO => "INFO",
        Level::DEBUG => "DEBUG",
        Level::TRACE => "TRACE",
    };
    match format {
        LogFormat::Json => {
            line.push_str("{\"timestamp\":\"");
            write_json_escaped(&mut line, timestamp);
            line.push_str("\",\"level\":\"");
            line.push_str(level_str);
            line.push_str("\",\"target\":\"");
            write_json_escaped(&mut line, target);
            line.push('"');
            if let Some(msg) = &collector.message {
                line.push_str(",\"message\":\"");
                write_json_escaped(&mut line, msg);
                line.push('"');
            }
            for (key, value) in &collector.fields {
                line.push_str(",\"");
                write_json_escaped(&mut line, key);
                line.push_str("\":");
                match value {
                    FieldValue::I64(v) => {
                        let _ = write!(line, "{v}");
                    }
                    FieldValue::U64(v) => {
                        let _ = write!(line, "{v}");
                    }
                    FieldValue::Bool(v) => line.push_str(if *v { "true" } else { "false" }),
                    FieldValue::Str(s) => {
                        line.push('"');
                        write_json_escaped(&mut line, s);
                        line.push('"');
                    }
                }
            }
            line.push_str("}\n");
        }
        LogFormat::Text => {
            let _ = write!(line, "{timestamp} {level_str} {target}:");
            if let Some(msg) = &collector.message {
                line.push(' ');
                line.push_str(msg);
            }
            for (key, value) in &collector.fields {
                let _ = write!(line, " {key}=");
                match value {
                    FieldValue::I64(v) => {
                        let _ = write!(line, "{v}");
                    }
                    FieldValue::U64(v) => {
                        let _ = write!(line, "{v}");
                    }
                    FieldValue::Bool(v) => line.push_str(if *v { "true" } else { "false" }),
                    FieldValue::Str(s) => {
                        if s.contains(' ') || s.contains('"') || s.contains('\n') {
                            line.push('"');
                            write_json_escaped(&mut line, s);
                            line.push('"');
                        } else {
                            line.push_str(s);
                        }
                    }
                }
            }
            line.push('\n');
        }
    }
    line
}

/// Structured [`tracing::Subscriber`] writing formatted lines to any
/// thread-safe [`Write`] sink.
pub struct StructuredSubscriber<W> {
    format: LogFormat,
    filter: LogFilter,
    writer: Arc<Mutex<W>>,
    next_span_id: AtomicU64,
}

impl<W> StructuredSubscriber<W> {
    /// Creates a new subscriber writing to `writer` at `format` and uniform `level`.
    #[must_use]
    pub fn new(format: LogFormat, level: LogLevel, writer: Arc<Mutex<W>>) -> Self {
        Self::with_filter(format, LogFilter::uniform(level), writer)
    }

    /// Creates a new subscriber writing to `writer` with target-aware `filter`.
    #[must_use]
    pub fn with_filter(format: LogFormat, filter: LogFilter, writer: Arc<Mutex<W>>) -> Self {
        Self {
            format,
            filter,
            writer,
            next_span_id: AtomicU64::new(1),
        }
    }
}

impl<W: Write + Send + 'static> Subscriber for StructuredSubscriber<W> {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        self.filter.allows(metadata.target(), metadata.level())
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        let id = self.next_span_id.fetch_add(1, Ordering::Relaxed);
        Id::from_u64(id)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let metadata = event.metadata();
        if !self.enabled(metadata) {
            return;
        }
        let mut collector = FieldCollector::default();
        event.record(&mut collector);
        let timestamp = Timestamp::now().to_string();
        let line = format_event(
            self.format,
            &timestamp,
            metadata.level(),
            metadata.target(),
            &collector,
        );
        if let Ok(mut guard) = self.writer.lock() {
            let _ = guard.write_all(line.as_bytes());
        }
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

/// Installs a global [`StructuredSubscriber`] writing to `stderr` with a
/// uniform `level`.
pub fn init_logging(
    format: LogFormat,
    level: LogLevel,
) -> Result<(), tracing::subscriber::SetGlobalDefaultError> {
    init_logging_with_filter(format, LogFilter::uniform(level))
}

/// Installs a global [`StructuredSubscriber`] writing to `stderr` using a
/// target-aware [`LogFilter`].
pub fn init_logging_with_filter(
    format: LogFormat,
    filter: LogFilter,
) -> Result<(), tracing::subscriber::SetGlobalDefaultError> {
    let subscriber =
        StructuredSubscriber::with_filter(format, filter, Arc::new(Mutex::new(io::stderr())));
    tracing::subscriber::set_global_default(subscriber)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Default)]
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);

    impl SharedBuf {
        fn contents(&self) -> String {
            let bytes = self.0.lock().expect("lock").clone();
            String::from_utf8(bytes).expect("utf8")
        }
    }

    impl Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().expect("lock").extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn parses_format_and_level_and_rust_log() {
        assert_eq!("json".parse::<LogFormat>(), Ok(LogFormat::Json));
        assert_eq!("TEXT".parse::<LogFormat>(), Ok(LogFormat::Text));
        assert!("yaml".parse::<LogFormat>().is_err());
        assert_eq!(LogFormat::Json.to_string(), "json");
        assert_eq!(LogFormat::Text.to_string(), "text");

        assert_eq!("error".parse::<LogLevel>(), Ok(LogLevel::Error));
        assert_eq!("warning".parse::<LogLevel>(), Ok(LogLevel::Warn));
        assert_eq!("info".parse::<LogLevel>(), Ok(LogLevel::Info));
        assert_eq!("debug".parse::<LogLevel>(), Ok(LogLevel::Debug));
        assert_eq!("trace".parse::<LogLevel>(), Ok(LogLevel::Trace));
        assert!("verbose".parse::<LogLevel>().is_err());
        assert_eq!(LogLevel::Info.to_string(), "info");
        assert_eq!(LogLevel::Warn.to_tracing_level(), Level::WARN);

        assert_eq!(LogLevel::from_rust_log("debug"), LogLevel::Debug);
        assert_eq!(
            LogLevel::from_rust_log("warn,cupeler_controller=trace"),
            LogLevel::Trace
        );
        assert_eq!(LogLevel::from_rust_log(""), LogLevel::Info);
        assert_eq!(LogLevel::from_rust_log("hyper=debug"), LogLevel::Info);

        assert_eq!(
            LogFilter::from_rust_log("warn,cupeler=debug"),
            LogFilter {
                default_level: LogLevel::Warn,
                cupeler_level: Some(LogLevel::Debug),
            }
        );
        assert_eq!(
            LogFilter::from_rust_log("error,cupeler_sandbox=debug"),
            LogFilter {
                default_level: LogLevel::Error,
                cupeler_level: Some(LogLevel::Debug),
            }
        );
        assert_eq!(
            LogFilter::from_rust_log("warn,kube=debug"),
            LogFilter {
                default_level: LogLevel::Warn,
                cupeler_level: None,
            }
        );
        assert_eq!(
            LogFilter::from_rust_log("error,cupeler_core=trace"),
            LogFilter {
                default_level: LogLevel::Error,
                cupeler_level: Some(LogLevel::Trace),
            }
        );
        assert_eq!(
            LogFilter::from_rust_log("error,cupeler_types=info"),
            LogFilter {
                default_level: LogLevel::Error,
                cupeler_level: Some(LogLevel::Info),
            }
        );
        assert_eq!(
            LogFilter::from_rust_log("error,cupeler::cli=debug"),
            LogFilter {
                default_level: LogLevel::Error,
                cupeler_level: Some(LogLevel::Debug),
            }
        );
        assert_eq!(
            LogFilter::default(),
            LogFilter {
                default_level: LogLevel::Info,
                cupeler_level: None,
            }
        );
    }

    #[test]
    fn subscriber_filters_external_vs_cupeler_targets() {
        let buf = SharedBuf::default();
        let filter = LogFilter::from_rust_log("warn,cupeler=debug");
        let sub = StructuredSubscriber::with_filter(
            LogFormat::Json,
            filter,
            Arc::new(Mutex::new(buf.clone())),
        );

        tracing::subscriber::with_default(sub, || {
            tracing::debug!(target: "hyper::proto", "hidden external debug");
            tracing::warn!(target: "hyper::proto", "visible external warn");
            tracing::debug!(target: "cupeler_controller::runtime", "visible cupeler debug");
            tracing::debug!(target: "cupeler_sandbox::kube_backend", "visible sandbox debug");
            tracing::trace!(target: "cupeler_controller::runtime", "hidden cupeler trace");
        });

        let output = buf.contents();
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 3, "expected 3 lines, got: {output}");
        assert!(output.contains("visible external warn"));
        assert!(output.contains("visible cupeler debug"));
        assert!(output.contains("visible sandbox debug"));
        assert!(!output.contains("hidden external debug"));
        assert!(!output.contains("hidden cupeler trace"));
    }

    #[test]
    fn json_escaping_handles_special_and_control_chars() {
        let mut out = String::new();
        write_json_escaped(&mut out, "a\"b\\c\n\r\t\x08\x0c\x01ok");
        assert_eq!(out, r#"a\"b\\c\n\r\t\b\f\u0001ok"#);
    }

    #[test]
    fn subscriber_filters_levels_and_formats_json_and_text_fields() {
        let buf = SharedBuf::default();
        let writer = Arc::new(Mutex::new(buf.clone()));
        let sub = StructuredSubscriber::new(LogFormat::Json, LogLevel::Info, writer);

        tracing::subscriber::with_default(sub, || {
            tracing::debug!("hidden debug message");
            let span = tracing::info_span!("reconcile", ns = "default");
            let _enter = span.enter();
            let dbg = vec![1, 2];
            tracing::info!(
                count = -4_i64,
                attempts = 7_u64,
                leader = true,
                detail = "line1\nline2 \"quoted\"",
                items = ?dbg,
                "reconciled cupel"
            );
            tracing::warn!(active = false, "warning emitted");
        });

        let output = buf.contents();
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 2, "expected 2 lines, got: {output}");

        let first: serde_json::Value = serde_json::from_str(lines[0]).expect("valid json");
        assert_eq!(first["level"], "INFO");
        assert_eq!(first["message"], "reconciled cupel");
        assert_eq!(first["count"], -4);
        assert_eq!(first["attempts"], 7);
        assert_eq!(first["leader"], true);
        assert_eq!(first["detail"], "line1\nline2 \"quoted\"");
        assert_eq!(first["items"], "[1, 2]");
        assert!(first["timestamp"].as_str().unwrap_or("").contains('T'));

        let second: serde_json::Value = serde_json::from_str(lines[1]).expect("valid json");
        assert_eq!(second["level"], "WARN");
        assert_eq!(second["active"], false);

        // Text formatting
        let text_buf = SharedBuf::default();
        let text_sub = StructuredSubscriber::new(
            LogFormat::Text,
            LogLevel::Trace,
            Arc::new(Mutex::new(text_buf.clone())),
        );
        tracing::subscriber::with_default(text_sub, || {
            tracing::error!(
                delta = -1_i64,
                code = 500_u64,
                ok = false,
                note = "has space",
                tag = "plain",
                "boom"
            );
        });
        let text_out = text_buf.contents();
        assert!(text_out.contains(" ERROR "));
        assert!(text_out.contains("boom"));
        assert!(text_out.contains("delta=-1"));
        assert!(text_out.contains("code=500"));
        assert!(text_out.contains("ok=false"));
        assert!(text_out.contains("note=\"has space\""));
        assert!(text_out.contains("tag=plain"));
    }

    #[test]
    fn format_event_covers_all_levels_and_non_string_message() {
        let collector = FieldCollector {
            message: Some("hello".into()),
            ..Default::default()
        };
        for level in [
            Level::ERROR,
            Level::WARN,
            Level::INFO,
            Level::DEBUG,
            Level::TRACE,
        ] {
            let line = format_event(
                LogFormat::Json,
                "2026-01-01T00:00:00Z",
                &level,
                "t",
                &collector,
            );
            assert!(line.ends_with("}\n"));
        }
        assert!(LogLevel::Info.allows(&Level::ERROR));
        assert!(LogLevel::Info.allows(&Level::INFO));
        assert!(!LogLevel::Info.allows(&Level::DEBUG));
        assert!(!LogLevel::Info.allows(&Level::TRACE));
    }
}
