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

    /// Parses a `RUST_LOG`-style directive string, falling back to
    /// [`LogLevel::Info`] when empty or unparseable.
    #[must_use]
    pub fn from_rust_log(spec: &str) -> Self {
        let filter = LogFilter::from_rust_log(spec);
        filter
            .directives
            .last()
            .map_or(filter.default_level, |(_, lvl)| *lvl)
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

fn target_matches_workspace_prefix(target: &str, prefix: &str) -> bool {
    target == prefix
        || target
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with("::") || rest.starts_with('_'))
}

fn target_matches_module_prefix(target: &str, prefix: &str) -> bool {
    target == prefix
        || target
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with("::"))
}

/// Target-aware log filter tracking separate default and longest-prefix target
/// directives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogFilter {
    /// Minimum severity for unmatched targets.
    pub default_level: LogLevel,
    /// Optional workspace root prefix (e.g., `"cupeler"`) whose exact bare
    /// directive matches `prefix`, `prefix::*`, and `prefix_*` targets.
    pub workspace_prefix: Option<String>,
    /// Ordered `(target_prefix, level)` overrides. Longest prefix wins; on
    /// ties, the last directive wins.
    pub directives: Vec<(String, LogLevel)>,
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
            workspace_prefix: None,
            directives: Vec::new(),
        }
    }

    /// Returns the effective minimum severity for `target`.
    #[must_use]
    pub fn level_for_target(&self, target: &str) -> LogLevel {
        let mut best: Option<(usize, LogLevel)> = None;
        for (prefix, level) in &self.directives {
            let matched = if self.workspace_prefix.as_deref() == Some(prefix.as_str()) {
                target_matches_workspace_prefix(target, prefix)
            } else {
                target_matches_module_prefix(target, prefix)
            };
            if matched {
                let len = prefix.len();
                match best {
                    Some((best_len, _)) if len < best_len => {}
                    _ => best = Some((len, *level)),
                }
            }
        }
        best.map_or(self.default_level, |(_, lvl)| lvl)
    }

    /// Returns `true` if an event for `target` at `level` should be emitted.
    #[must_use]
    pub fn allows(&self, target: &str, level: &Level) -> bool {
        self.level_for_target(target).allows(level)
    }

    /// Parses a `RUST_LOG`-style directive string recognizing bare global
    /// levels and any valid non-level `target=level` directive.
    #[must_use]
    pub fn from_rust_log(spec: &str) -> Self {
        let mut default_level: Option<LogLevel> = None;
        let mut directives: Vec<(String, LogLevel)> = Vec::new();
        for part in spec.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((target, lvl)) = trimmed.split_once('=') {
                if let Ok(parsed) = lvl.parse::<LogLevel>() {
                    let target_norm = target.trim().to_ascii_lowercase();
                    if !target_norm.is_empty() && target_norm.parse::<LogLevel>().is_err() {
                        directives.push((target_norm, parsed));
                    }
                }
            } else if let Ok(parsed) = trimmed.parse::<LogLevel>() {
                default_level = Some(parsed);
            }
        }
        Self {
            default_level: default_level.unwrap_or(LogLevel::Info),
            workspace_prefix: None,
            directives,
        }
    }

    /// Parses a `RUST_LOG`-style directive string recognizing bare global
    /// levels and only targets matching `prefix`, `prefix::*`, or `prefix_*`
    /// (ignoring unrelated external dependency directives such as `kube=debug`).
    #[must_use]
    pub fn from_rust_log_for_prefix(spec: &str, prefix: &str) -> Self {
        let prefix_norm = prefix.trim().to_ascii_lowercase();
        let mut default_level: Option<LogLevel> = None;
        let mut directives: Vec<(String, LogLevel)> = Vec::new();
        for part in spec.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((target, lvl)) = trimmed.split_once('=') {
                if let Ok(parsed) = lvl.parse::<LogLevel>() {
                    let target_norm = target.trim().to_ascii_lowercase();
                    if target_matches_workspace_prefix(&target_norm, &prefix_norm) {
                        directives.push((target_norm, parsed));
                    }
                }
            } else if let Ok(parsed) = trimmed.parse::<LogLevel>() {
                default_level = Some(parsed);
            }
        }
        Self {
            default_level: default_level.unwrap_or(LogLevel::Info),
            workspace_prefix: Some(prefix_norm),
            directives,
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
    fn parses_format_level_generic_and_prefix_filters() {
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
            LogLevel::from_rust_log("warn,my_app=trace"),
            LogLevel::Trace
        );
        assert_eq!(LogLevel::from_rust_log(""), LogLevel::Info);

        let generic = LogFilter::from_rust_log("warn,kube=debug,my_app::sub=trace,warn=error");
        assert_eq!(generic.level_for_target("hyper"), LogLevel::Warn);
        assert_eq!(generic.level_for_target("kube::client"), LogLevel::Debug);
        assert_eq!(generic.level_for_target("my_app::sub"), LogLevel::Trace);
        assert_eq!(generic.level_for_target("warn"), LogLevel::Warn);

        let prefixed = LogFilter::from_rust_log_for_prefix(
            "warn,cupeler=debug,cupeler_controller::leader=info,kube=trace",
            "cupeler",
        );
        assert_eq!(prefixed.level_for_target("kube::client"), LogLevel::Warn);
        assert_eq!(prefixed.level_for_target("cupeler"), LogLevel::Debug);
        assert_eq!(prefixed.level_for_target("cupeler::cli"), LogLevel::Debug);
        assert_eq!(
            prefixed.level_for_target("cupeler_controller::runtime"),
            LogLevel::Debug
        );
        assert_eq!(
            prefixed.level_for_target("cupeler_controller::leader"),
            LogLevel::Info
        );
        assert_eq!(
            prefixed.level_for_target("cupeler_controller::leadership"),
            LogLevel::Debug
        );
        assert_eq!(LogFilter::default(), LogFilter::uniform(LogLevel::Info));
    }

    #[test]
    fn subscriber_formats_json_and_text_and_filters_targets() {
        let buf = SharedBuf::default();
        let filter = LogFilter::from_rust_log_for_prefix("warn,cupeler=debug", "cupeler");
        let sub = StructuredSubscriber::with_filter(
            LogFormat::Json,
            filter,
            Arc::new(Mutex::new(buf.clone())),
        );

        tracing::subscriber::with_default(sub, || {
            tracing::debug!(target: "hyper::proto", "hidden");
            tracing::warn!(target: "hyper::proto", "visible warn");
            let span = tracing::info_span!("reconcile");
            let _enter = span.enter();
            let dbg = vec![1, 2];
            tracing::info!(
                target: "cupeler_controller::runtime",
                count = -4_i64,
                attempts = 7_u64,
                leader = true,
                detail = "line1\n\"q\"",
                items = ?dbg,
                "ok"
            );
            tracing::debug!(target: "cupeler_sandbox", "dbg");
        });

        let output = buf.contents();
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 3, "got: {output}");
        let second: serde_json::Value = serde_json::from_str(lines[1]).expect("json");
        assert_eq!(second["count"], -4);
        assert_eq!(second["attempts"], 7);
        assert_eq!(second["leader"], true);
        assert_eq!(second["detail"], "line1\n\"q\"");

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
        assert!(text_out.contains("delta=-1"));
        assert!(text_out.contains("code=500"));
        assert!(text_out.contains("ok=false"));
        assert!(text_out.contains("note=\"has space\""));
        assert!(text_out.contains("tag=plain"));

        let mut esc = String::new();
        write_json_escaped(&mut esc, "a\"b\\c\n\r\t\x08\x0c\x01ok");
        assert_eq!(esc, r#"a\"b\\c\n\r\t\b\f\u0001ok"#);
    }
}
