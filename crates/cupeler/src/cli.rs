//! Command-line interface for `cupeler`.

use std::fmt;
use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;

use cupeler_controller::leader::{LeaderConfig, default_lease_identity_from_env};
use cupeler_controller::logging::{LogFilter, LogFormat, LogLevel};
use cupeler_controller::runtime::RuntimeConfig;
use cupeler_sandbox::kube_backend::EgressCanaryConfig;
use cupeler_types::Cupel;
use kube::CustomResourceExt;
use serde::Deserialize;
use serde::de::{
    DeserializeSeed, Deserializer, EnumAccess, IntoDeserializer, MapAccess, SeqAccess,
    VariantAccess, Visitor,
};

enum PathSeg<'a> {
    Key(&'a str),
    Index(usize),
}

fn format_path(path: &[PathSeg<'_>]) -> String {
    let mut out = String::new();
    for seg in path {
        match seg {
            PathSeg::Key(k) => {
                if !out.is_empty() {
                    out.push('.');
                }
                out.push_str(k);
            }
            PathSeg::Index(idx) => {
                use std::fmt::Write as _;
                let _ = write!(out, "[{idx}]");
            }
        }
    }
    out
}

/// Serde [`Deserializer`] wrapper over `&serde_json::Value` that records the
/// dotted path of every field skipped via `deserialize_ignored_any`, as well as
/// the path of the first deserialization error, tracking unknown fields and
/// type errors with exact fidelity to `Cupel`'s `Deserialize` impls (including
/// `ObjectMeta`, nested structs, enums, maps, and `FieldsV1`).
struct TrackingDeserializer<'de, 'a> {
    value: &'de serde_json::Value,
    path: &'a mut Vec<PathSeg<'de>>,
    ignored: &'a mut Vec<String>,
    error_path: &'a mut Option<String>,
}

impl<'de> Deserializer<'de> for TrackingDeserializer<'de, '_> {
    type Error = serde_json::Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self.value {
            serde_json::Value::Null => visitor.visit_unit(),
            serde_json::Value::Bool(b) => visitor.visit_bool(*b),
            serde_json::Value::Number(n) => {
                if let Some(u) = n.as_u64() {
                    visitor.visit_u64(u)
                } else if let Some(i) = n.as_i64() {
                    visitor.visit_i64(i)
                } else if let Some(f) = n.as_f64() {
                    visitor.visit_f64(f)
                } else {
                    Err(serde::de::Error::custom("unsupported JSON number"))
                }
            }
            serde_json::Value::String(s) => visitor.visit_borrowed_str(s),
            serde_json::Value::Array(items) => visitor.visit_seq(TrackingSeqAccess {
                items,
                idx: 0,
                path: self.path,
                ignored: self.ignored,
                error_path: self.error_path,
            }),
            serde_json::Value::Object(map) => visitor.visit_map(TrackingMapAccess {
                iter: map.iter(),
                pending: None,
                path: self.path,
                ignored: self.ignored,
                error_path: self.error_path,
            }),
        }
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        if self.value.is_null() {
            visitor.visit_none()
        } else {
            visitor.visit_some(self)
        }
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        match self.value {
            serde_json::Value::String(s) => visitor.visit_enum(s.as_str().into_deserializer()),
            serde_json::Value::Object(map) if map.len() == 1 => {
                let (variant, value) = map.iter().next().expect("single-entry map");
                visitor.visit_enum(TrackingEnumAccess {
                    variant: variant.as_str(),
                    value,
                    path: self.path,
                    ignored: self.ignored,
                    error_path: self.error_path,
                })
            }
            _ => self.value.deserialize_enum(name, variants, visitor),
        }
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.ignored.push(format_path(self.path));
        visitor.visit_unit()
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf unit unit_struct seq tuple tuple_struct map struct identifier
    }
}

fn with_tracked_seg<'de, R, E>(
    path: &mut Vec<PathSeg<'de>>,
    error_path: &mut Option<String>,
    seg: PathSeg<'de>,
    f: impl FnOnce(&mut Vec<PathSeg<'de>>, &mut Option<String>) -> Result<R, E>,
) -> Result<R, E> {
    path.push(seg);
    let res = f(path, error_path);
    if res.is_err() && error_path.is_none() {
        *error_path = Some(format_path(path));
    }
    path.pop();
    res
}

struct TrackingSeqAccess<'de, 'a> {
    items: &'de [serde_json::Value],
    idx: usize,
    path: &'a mut Vec<PathSeg<'de>>,
    ignored: &'a mut Vec<String>,
    error_path: &'a mut Option<String>,
}

impl<'de> SeqAccess<'de> for TrackingSeqAccess<'de, '_> {
    type Error = serde_json::Error;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Self::Error> {
        let Some(item) = self.items.get(self.idx) else {
            return Ok(None);
        };
        let idx = self.idx;
        self.idx += 1;
        with_tracked_seg(
            self.path,
            self.error_path,
            PathSeg::Index(idx),
            |path, error_path| {
                seed.deserialize(TrackingDeserializer {
                    value: item,
                    path,
                    ignored: self.ignored,
                    error_path,
                })
            },
        )
        .map(Some)
    }
}

struct TrackingMapAccess<'de, 'a> {
    iter: serde_json::map::Iter<'de>,
    pending: Option<(&'de str, &'de serde_json::Value)>,
    path: &'a mut Vec<PathSeg<'de>>,
    ignored: &'a mut Vec<String>,
    error_path: &'a mut Option<String>,
}

impl<'de> MapAccess<'de> for TrackingMapAccess<'de, '_> {
    type Error = serde_json::Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        let Some((k, v)) = self.iter.next() else {
            return Ok(None);
        };
        self.pending = Some((k.as_str(), v));
        with_tracked_seg(
            self.path,
            self.error_path,
            PathSeg::Key(k.as_str()),
            |_, _| seed.deserialize(k.as_str().into_deserializer()),
        )
        .map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, Self::Error> {
        let (k, v) = self
            .pending
            .take()
            .ok_or_else(|| serde::de::Error::custom("value requested before key"))?;
        with_tracked_seg(
            self.path,
            self.error_path,
            PathSeg::Key(k),
            |path, error_path| {
                seed.deserialize(TrackingDeserializer {
                    value: v,
                    path,
                    ignored: self.ignored,
                    error_path,
                })
            },
        )
    }
}

struct TrackingEnumAccess<'de, 'a> {
    variant: &'de str,
    value: &'de serde_json::Value,
    path: &'a mut Vec<PathSeg<'de>>,
    ignored: &'a mut Vec<String>,
    error_path: &'a mut Option<String>,
}

impl<'de, 'a> EnumAccess<'de> for TrackingEnumAccess<'de, 'a> {
    type Error = serde_json::Error;
    type Variant = TrackingVariantAccess<'de, 'a>;

    fn variant_seed<V: DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, Self::Variant), Self::Error> {
        let variant = seed.deserialize(self.variant.into_deserializer())?;
        Ok((
            variant,
            TrackingVariantAccess {
                variant: self.variant,
                value: self.value,
                path: self.path,
                ignored: self.ignored,
                error_path: self.error_path,
            },
        ))
    }
}

struct TrackingVariantAccess<'de, 'a> {
    variant: &'de str,
    value: &'de serde_json::Value,
    path: &'a mut Vec<PathSeg<'de>>,
    ignored: &'a mut Vec<String>,
    error_path: &'a mut Option<String>,
}

impl<'de> VariantAccess<'de> for TrackingVariantAccess<'de, '_> {
    type Error = serde_json::Error;

    fn unit_variant(self) -> Result<(), Self::Error> {
        Deserialize::deserialize(self.value)
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(
        self,
        seed: T,
    ) -> Result<T::Value, Self::Error> {
        with_tracked_seg(
            self.path,
            self.error_path,
            PathSeg::Key(self.variant),
            |path, error_path| {
                seed.deserialize(TrackingDeserializer {
                    value: self.value,
                    path,
                    ignored: self.ignored,
                    error_path,
                })
            },
        )
    }

    fn tuple_variant<V: Visitor<'de>>(
        self,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        with_tracked_seg(
            self.path,
            self.error_path,
            PathSeg::Key(self.variant),
            |path, error_path| {
                TrackingDeserializer {
                    value: self.value,
                    path,
                    ignored: self.ignored,
                    error_path,
                }
                .deserialize_seq(visitor)
            },
        )
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        with_tracked_seg(
            self.path,
            self.error_path,
            PathSeg::Key(self.variant),
            |path, error_path| {
                TrackingDeserializer {
                    value: self.value,
                    path,
                    ignored: self.ignored,
                    error_path,
                }
                .deserialize_map(visitor)
            },
        )
    }
}

fn deserialize_tracking_unknown_fields<'de, T: Deserialize<'de>>(
    value: &'de serde_json::Value,
) -> (Result<T, serde_json::Error>, Vec<String>, Option<String>) {
    let mut path = Vec::new();
    let mut ignored = Vec::new();
    let mut error_path = None;
    let result = T::deserialize(TrackingDeserializer {
        value,
        path: &mut path,
        ignored: &mut ignored,
        error_path: &mut error_path,
    });
    (result, ignored, error_path)
}

/// Parsed arguments for `cupeler run`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunArgs {
    /// Optional namespace to watch (`None` = all namespaces).
    pub namespace: Option<String>,
    /// Namespace hosting the `cupeler` controller pod.
    pub controller_namespace: String,
    /// Enable `coordination.k8s.io/v1` `Lease` leader election.
    pub leader_elect: bool,
    /// Name of the leader election `Lease`.
    pub lease_name: String,
    /// Namespace containing the leader election `Lease`.
    pub lease_namespace: String,
    /// Unique holder identity for leader election.
    pub lease_identity: String,
    /// Leader lease duration in seconds.
    pub lease_duration_seconds: u64,
    /// Leader renew deadline in seconds.
    pub renew_deadline_seconds: u64,
    /// Leader retry period in seconds.
    pub retry_period_seconds: u64,
    /// Bind address for `/healthz`, `/readyz`, and `/metrics`.
    pub metrics_bind_addr: SocketAddr,
    /// Maximum concurrent reconciliations (`>= 1`).
    pub concurrency: u16,
    /// Structured log format (`json` or `text`).
    pub log_format: LogFormat,
    /// Minimum structured log severity (effective level for `cupeler*` targets).
    pub log_level: LogLevel,
    /// Target-aware log filter derived from `RUST_LOG` or `--log-level`.
    pub log_filter: LogFilter,
    /// Optional paired egress canary verification target.
    pub egress_canary: Option<EgressCanaryConfig>,
    /// Maximum retained observation frames per scope.
    pub max_observation_frames: usize,
    /// Maximum retained observation scopes.
    pub max_observation_scopes: usize,
    /// Requeue backoff after reconciliation error in seconds (`>= 1`).
    pub error_requeue_seconds: u64,
}

impl RunArgs {
    /// Converts parsed CLI arguments into a [`RuntimeConfig`].
    #[must_use]
    pub fn to_runtime_config(&self) -> RuntimeConfig {
        RuntimeConfig {
            namespace: self.namespace.clone(),
            controller_namespace: self.controller_namespace.clone(),
            leader_elect: self.leader_elect,
            leader: LeaderConfig {
                lease_name: self.lease_name.clone(),
                lease_namespace: self.lease_namespace.clone(),
                identity: self.lease_identity.clone(),
                lease_duration_secs: self.lease_duration_seconds,
                renew_deadline_secs: self.renew_deadline_seconds,
                retry_period_secs: self.retry_period_seconds,
            },
            metrics_bind_addr: self.metrics_bind_addr,
            concurrency: self.concurrency,
            egress_canary: self.egress_canary.clone(),
            max_observation_frames: self.max_observation_frames,
            max_observation_scopes: self.max_observation_scopes,
            error_requeue_secs: self.error_requeue_seconds,
            log_format: self.log_format,
            log_level: self.log_level,
        }
    }
}

/// Parsed CLI subcommand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Run the live Kubernetes `Cupel` controller runtime.
    Run(Box<RunArgs>),
    /// Emit the `Cupel` (`cupeler.org/v1alpha1`) CustomResourceDefinition YAML.
    Crd,
    /// Parse and validate a `Cupel` YAML manifest file.
    Validate {
        /// Path to the YAML file.
        file: PathBuf,
    },
    /// Print crate version information.
    Version,
    /// Print CLI usage help.
    Help,
}

/// Errors produced by CLI parsing or execution.
#[derive(Debug, PartialEq, Eq)]
pub enum CliError {
    /// Invalid or incomplete command-line arguments.
    Usage(String),
    /// Failed to read input file.
    Io(String),
    /// Invalid `Cupel` manifest YAML.
    Validation(String),
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(msg) => write!(f, "usage error: {msg}"),
            Self::Io(msg) => write!(f, "io error: {msg}"),
            Self::Validation(msg) => write!(f, "validation error: {msg}"),
        }
    }
}

impl std::error::Error for CliError {}

const HELP_TEXT: &str = "\
cupeler — clean-start reconciliation oracle for Kubernetes operators

USAGE:
    cupeler <COMMAND>

COMMANDS:
    run [OPTIONS]    Run the live Cupel controller runtime
    crd              Print the cupeler.org/v1alpha1 Cupel CRD YAML
    validate <FILE>  Validate a Cupel manifest file
    version          Print version information
    help             Print this help message

RUN OPTIONS:
    --namespace <NS>                Watch a single namespace (env: WATCH_NAMESPACE; default: all)
    --controller-namespace <NS>     Controller pod namespace (env: POD_NAMESPACE; default: cupeler-system)
    --leader-elect[=<BOOL>]         Enable Lease leader election (env: LEADER_ELECT; default: true)
    --no-leader-elect               Disable Lease leader election
    --lease-name <NAME>             Leader Lease name (default: cupeler-controller-leader)
    --lease-namespace <NS>          Leader Lease namespace (default: same as --controller-namespace)
    --lease-identity <ID>           Leader holder identity (env: POD_NAME, HOSTNAME, OS hostname; unique suffix added when unset)
    --lease-duration-seconds <N>    Lease duration in seconds (default: 15)
    --renew-deadline-seconds <N>    Renew deadline in seconds (default: 10)
    --retry-period-seconds <N>      Retry period in seconds (default: 2)
    --metrics-bind-addr <ADDR>      HTTP probe/metrics bind address (default: 0.0.0.0:8080)
    --concurrency <N>               Max concurrent reconciliations (default: 1)
    --log-format <json|text>        Log output format (default: json)
    --log-level <LEVEL>             Log level: error|warn|info|debug|trace (env: RUST_LOG; default: info)
    --egress-canary-host <HOST>     Optional paired egress canary probe host
    --egress-canary-port <PORT>     Optional paired egress canary probe TCP port
    --max-observation-frames <N>    Max retained observation frames per scope (default: 64)
    --max-observation-scopes <N>    Max retained observation scopes (default: 256)
    --error-requeue-seconds <N>     Requeue backoff on reconcile error in seconds (default: 15)
";

fn parse_bool_str(flag: &str, raw: &str) -> Result<bool, CliError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        other => Err(CliError::Usage(format!(
            "invalid boolean `{other}` for `{flag}` (expected `true` or `false`)"
        ))),
    }
}

fn take_value<'a>(
    flag: &str,
    inline: Option<&'a str>,
    iter: &mut std::iter::Peekable<std::slice::Iter<'a, String>>,
) -> Result<&'a str, CliError> {
    if let Some(val) = inline {
        return Ok(val);
    }
    iter.next()
        .map(String::as_str)
        .ok_or_else(|| CliError::Usage(format!("`{flag}` requires a value")))
}

fn parse_num<T: std::str::FromStr>(flag: &str, raw: &str) -> Result<T, CliError> {
    raw.parse::<T>()
        .map_err(|_| CliError::Usage(format!("invalid value `{raw}` for `{flag}`")))
}

fn parse_run_args<F>(items: &[String], env: F) -> Result<RunArgs, CliError>
where
    F: Fn(&str) -> Option<String>,
{
    let non_empty_env = |key: &str| env(key).filter(|v| !v.trim().is_empty());

    let mut namespace: Option<String> = non_empty_env("WATCH_NAMESPACE");
    let mut controller_namespace: String =
        non_empty_env("POD_NAMESPACE").unwrap_or_else(|| "cupeler-system".into());
    let mut leader_elect: bool = match non_empty_env("LEADER_ELECT") {
        Some(v) => parse_bool_str("LEADER_ELECT", &v)?,
        None => true,
    };
    let mut lease_name: String = "cupeler-controller-leader".into();
    let mut lease_namespace: Option<String> = None;
    let mut lease_identity: Option<String> = None;
    let mut lease_duration_seconds: u64 = 15;
    let mut renew_deadline_seconds: u64 = 10;
    let mut retry_period_seconds: u64 = 2;
    let mut metrics_bind_addr: SocketAddr = "0.0.0.0:8080".parse().expect("valid default addr");
    let mut concurrency: u16 = 1;
    let mut log_format: LogFormat = LogFormat::Json;
    let mut log_filter: LogFilter = non_empty_env("RUST_LOG")
        .map(|s| LogFilter::from_rust_log(&s))
        .unwrap_or_default();
    let mut log_level: LogLevel = log_filter.cupeler_level.unwrap_or(log_filter.default_level);
    let mut egress_canary_host: Option<String> = None;
    let mut egress_canary_port: Option<u16> = None;
    let mut max_observation_frames: usize = 64;
    let mut max_observation_scopes: usize = 256;
    let mut error_requeue_seconds: u64 = 15;

    let mut iter = items.iter().peekable();
    while let Some(arg) = iter.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) => (f, Some(v)),
            None => (arg.as_str(), None),
        };
        match flag {
            "--namespace" => {
                let val = take_value(flag, inline, &mut iter)?;
                if val.trim().is_empty() {
                    namespace = None;
                } else {
                    namespace = Some(val.to_string());
                }
            }
            "--controller-namespace" => {
                controller_namespace = take_value(flag, inline, &mut iter)?.to_string();
            }
            "--leader-elect" => {
                if let Some(val) = inline {
                    leader_elect = parse_bool_str(flag, val)?;
                } else if let Some(next) = iter.peek()
                    && !next.starts_with('-')
                {
                    let next = iter.next().expect("peeked");
                    leader_elect = parse_bool_str(flag, next)?;
                } else {
                    leader_elect = true;
                }
            }
            "--no-leader-elect" => {
                if inline.is_some() {
                    return Err(CliError::Usage(
                        "`--no-leader-elect` does not accept a value".into(),
                    ));
                }
                leader_elect = false;
            }
            "--lease-name" => {
                lease_name = take_value(flag, inline, &mut iter)?.to_string();
            }
            "--lease-namespace" => {
                lease_namespace = Some(take_value(flag, inline, &mut iter)?.to_string());
            }
            "--lease-identity" => {
                lease_identity = Some(take_value(flag, inline, &mut iter)?.to_string());
            }
            "--lease-duration-seconds" => {
                lease_duration_seconds = parse_num(flag, take_value(flag, inline, &mut iter)?)?;
            }
            "--renew-deadline-seconds" => {
                renew_deadline_seconds = parse_num(flag, take_value(flag, inline, &mut iter)?)?;
            }
            "--retry-period-seconds" => {
                retry_period_seconds = parse_num(flag, take_value(flag, inline, &mut iter)?)?;
            }
            "--metrics-bind-addr" => {
                let raw = take_value(flag, inline, &mut iter)?;
                metrics_bind_addr = raw.parse::<SocketAddr>().map_err(|err| {
                    CliError::Usage(format!(
                        "invalid socket address `{raw}` for `{flag}`: {err}"
                    ))
                })?;
            }
            "--concurrency" => {
                concurrency = parse_num(flag, take_value(flag, inline, &mut iter)?)?;
            }
            "--log-format" => {
                let raw = take_value(flag, inline, &mut iter)?;
                log_format = raw.parse::<LogFormat>().map_err(CliError::Usage)?;
            }
            "--log-level" => {
                let raw = take_value(flag, inline, &mut iter)?;
                let parsed = raw.parse::<LogLevel>().map_err(CliError::Usage)?;
                log_level = parsed;
                log_filter = LogFilter::uniform(parsed);
            }
            "--egress-canary-host" => {
                egress_canary_host = Some(take_value(flag, inline, &mut iter)?.to_string());
            }
            "--egress-canary-port" => {
                egress_canary_port = Some(parse_num(flag, take_value(flag, inline, &mut iter)?)?);
            }
            "--max-observation-frames" => {
                max_observation_frames = parse_num(flag, take_value(flag, inline, &mut iter)?)?;
            }
            "--max-observation-scopes" => {
                max_observation_scopes = parse_num(flag, take_value(flag, inline, &mut iter)?)?;
            }
            "--error-requeue-seconds" => {
                error_requeue_seconds = parse_num(flag, take_value(flag, inline, &mut iter)?)?;
            }
            other => {
                return Err(CliError::Usage(format!(
                    "unrecognized `run` argument: {other}"
                )));
            }
        }
    }

    let egress_canary = match (egress_canary_host, egress_canary_port) {
        (Some(host), Some(port)) => {
            if host.trim().is_empty() || host.trim().starts_with('-') {
                return Err(CliError::Usage(
                    "`--egress-canary-host` must be non-empty and must not start with `-`".into(),
                ));
            }
            if port == 0 {
                return Err(CliError::Usage(
                    "`--egress-canary-port` must be non-zero".into(),
                ));
            }
            Some(EgressCanaryConfig {
                probe_host: host,
                probe_port: port,
            })
        }
        (Some(_), None) | (None, Some(_)) => {
            return Err(CliError::Usage(
                "`--egress-canary-host` and `--egress-canary-port` must be specified together"
                    .into(),
            ));
        }
        (None, None) => None,
    };

    let resolved_lease_namespace = lease_namespace.unwrap_or_else(|| controller_namespace.clone());
    let resolved_identity = lease_identity.unwrap_or_else(|| default_lease_identity_from_env(&env));

    let args = RunArgs {
        namespace,
        controller_namespace,
        leader_elect,
        lease_name,
        lease_namespace: resolved_lease_namespace,
        lease_identity: resolved_identity,
        lease_duration_seconds,
        renew_deadline_seconds,
        retry_period_seconds,
        metrics_bind_addr,
        concurrency,
        log_format,
        log_level,
        log_filter,
        egress_canary,
        max_observation_frames,
        max_observation_scopes,
        error_requeue_seconds,
    };

    args.to_runtime_config()
        .validate()
        .map_err(|err| CliError::Usage(err.to_string()))?;

    Ok(args)
}

/// Parses command-line arguments (excluding `argv[0]`) using an explicit
/// environment lookup function (avoids mutating process env in tests).
pub fn parse_args_with_env<I, S, F>(args: I, env: F) -> Result<Command, CliError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
    F: Fn(&str) -> Option<String>,
{
    let items: Vec<String> = args.into_iter().map(|s| s.as_ref().to_string()).collect();
    match items.as_slice() {
        [] => Ok(Command::Help),
        [cmd] if cmd == "help" || cmd == "--help" || cmd == "-h" => Ok(Command::Help),
        [cmd, rest @ ..] if cmd == "run" && rest.iter().any(|a| a == "--help" || a == "-h") => {
            Ok(Command::Help)
        }
        [cmd, rest @ ..] if cmd == "run" => {
            parse_run_args(rest, env).map(|args| Command::Run(Box::new(args)))
        }
        [cmd] if cmd == "crd" => Ok(Command::Crd),
        [cmd] if cmd == "version" || cmd == "--version" || cmd == "-V" => Ok(Command::Version),
        [cmd, file] if cmd == "validate" => Ok(Command::Validate {
            file: PathBuf::from(file),
        }),
        [cmd] if cmd == "validate" => Err(CliError::Usage(
            "`validate` requires a <FILE> argument".into(),
        )),
        other => Err(CliError::Usage(format!(
            "unrecognized arguments: {}",
            other.join(" ")
        ))),
    }
}

/// Parses command-line arguments (excluding `argv[0]`) using process environment variables.
pub fn parse_args<I, S>(args: I) -> Result<Command, CliError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    parse_args_with_env(args, |key| std::env::var(key).ok())
}

fn validate_cupel_document(raw: serde_yaml_ng::Value) -> Result<Cupel, CliError> {
    let map = raw
        .as_mapping()
        .ok_or_else(|| CliError::Validation("Cupel manifest must be a YAML mapping".into()))?;
    for key in map.keys() {
        if key.as_str().is_none() {
            return Err(CliError::Validation("non-string top-level key".into()));
        }
    }
    if raw.get("apiVersion").and_then(|v| v.as_str()) != Some("cupeler.org/v1alpha1") {
        return Err(CliError::Validation(
            "apiVersion must be `cupeler.org/v1alpha1`".into(),
        ));
    }
    if raw.get("kind").and_then(|v| v.as_str()) != Some("Cupel") {
        return Err(CliError::Validation("kind must be `Cupel`".into()));
    }
    let raw_json: serde_json::Value =
        serde_yaml_ng::from_value(raw).map_err(|e| CliError::Validation(e.to_string()))?;
    let (parsed, ignored, error_path) = deserialize_tracking_unknown_fields::<Cupel>(&raw_json);
    if let Some(unknown) = ignored
        .into_iter()
        .find(|path| !matches!(path.as_str(), "apiVersion" | "kind"))
    {
        return Err(CliError::Validation(format!("unknown field `{unknown}`")));
    }
    let cupel = parsed.map_err(|e| match error_path.filter(|p| !p.is_empty()) {
        Some(path) => CliError::Validation(format!("{path}: {e}")),
        None => CliError::Validation(e.to_string()),
    })?;
    cupel
        .validate()
        .map_err(|errs| CliError::Validation(errs.join("; ")))?;
    Ok(cupel)
}

/// Executes a parsed [`Command`], writing output to `out`.
pub fn execute(cmd: Command, out: &mut impl Write) -> Result<(), CliError> {
    match cmd {
        Command::Run(_) => Err(CliError::Usage(
            "`run` must be invoked through the cupeler binary runtime entrypoint".into(),
        )),
        Command::Crd => {
            let yaml = serde_yaml_ng::to_string(&Cupel::crd())
                .map_err(|e| CliError::Validation(e.to_string()))?;
            out.write_all(yaml.as_bytes())
                .map_err(|e| CliError::Io(e.to_string()))?;
            Ok(())
        }
        Command::Validate { file } => {
            let content = fs::read_to_string(&file).map_err(|e| CliError::Io(e.to_string()))?;
            let mut lines = Vec::new();
            let mut non_empty_count = 0usize;
            let mut first_err: Option<(usize, CliError)> = None;
            for doc in serde_yaml_ng::Deserializer::from_str(&content) {
                if first_err.is_some() {
                    // Already failed on an earlier document; peek just far enough to
                    // tell single-document files apart from multi-document bundles.
                    let is_null = serde_yaml_ng::Value::deserialize(doc).is_ok_and(|v| v.is_null());
                    if !is_null {
                        non_empty_count += 1;
                        break;
                    }
                    continue;
                }
                let raw = serde_yaml_ng::Value::deserialize(doc)
                    .map_err(|e| CliError::Validation(e.to_string()))?;
                if raw.is_null() {
                    continue;
                }
                non_empty_count += 1;
                match validate_cupel_document(raw) {
                    Ok(cupel) => {
                        let name = cupel.metadata.name.as_deref().unwrap_or("<unnamed>");
                        lines.push(format!(
                            "valid Cupel {name} targeting {}/{}",
                            cupel.spec.target_ref.kind, cupel.spec.target_ref.name
                        ));
                    }
                    Err(err) => {
                        first_err = Some((non_empty_count, err));
                    }
                }
            }
            if let Some((idx, err)) = first_err {
                return Err(if non_empty_count == 1 {
                    err
                } else {
                    match err {
                        CliError::Validation(msg) => {
                            CliError::Validation(format!("document {idx}: {msg}"))
                        }
                        other => other,
                    }
                });
            }
            if lines.is_empty() {
                return Err(CliError::Validation(
                    "Cupel manifest must contain at least one YAML document".into(),
                ));
            }
            for line in lines {
                writeln!(out, "{line}").map_err(|e| CliError::Io(e.to_string()))?;
            }
            Ok(())
        }
        Command::Version => {
            writeln!(out, "cupeler {}", env!("CARGO_PKG_VERSION"))
                .map_err(|e| CliError::Io(e.to_string()))?;
            Ok(())
        }
        Command::Help => {
            out.write_all(HELP_TEXT.as_bytes())
                .map_err(|e| CliError::Io(e.to_string()))?;
            Ok(())
        }
    }
}

/// Parses and runs the CLI, returning a process exit code.
pub fn run_cli<I, S>(args: I, out: &mut impl Write, err: &mut impl Write) -> i32
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    match parse_args(args).and_then(|cmd| execute(cmd, out)) {
        Ok(()) => 0,
        Err(e) => {
            let _ = writeln!(err, "{e}");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    #[test]
    fn parses_known_subcommands_and_rejects_bad_usage() {
        assert_eq!(parse_args::<_, &str>([]), Ok(Command::Help));
        assert_eq!(parse_args(["--help"]), Ok(Command::Help));
        assert_eq!(parse_args(["crd"]), Ok(Command::Crd));
        assert_eq!(parse_args(["--version"]), Ok(Command::Version));
        assert_eq!(
            parse_args(["validate", "foo.yaml"]),
            Ok(Command::Validate {
                file: PathBuf::from("foo.yaml")
            })
        );
        assert!(matches!(parse_args(["validate"]), Err(CliError::Usage(_))));
        assert!(matches!(parse_args(["unknown"]), Err(CliError::Usage(_))));
    }

    #[test]
    fn executes_crd_version_help_and_validate() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run_cli(["crd"], &mut out, &mut err), 0);
        let crd_yaml = String::from_utf8(out).expect("utf8");
        assert!(crd_yaml.contains("cupels.cupeler.org"));

        let mut out = Vec::new();
        assert_eq!(run_cli(["version"], &mut out, &mut err), 0);
        assert!(String::from_utf8(out).expect("utf8").contains("cupeler"));

        let mut out = Vec::new();
        assert_eq!(run_cli(["help"], &mut out, &mut err), 0);
        assert!(String::from_utf8(out).expect("utf8").contains("USAGE:"));

        let mut tmp = NamedTempFile::new().expect("tmp");
        writeln!(
            tmp,
            "apiVersion: cupeler.org/v1alpha1\nkind: Cupel\nmetadata:\n  name: demo\nspec:\n  targetRef:\n    name: op"
        )
        .expect("write");

        let mut out = Vec::new();
        let path_str = tmp.path().to_str().expect("path").to_string();
        assert_eq!(run_cli(["validate", &path_str], &mut out, &mut err), 0);
        assert!(
            String::from_utf8(out)
                .expect("utf8")
                .contains("valid Cupel demo targeting Deployment/op")
        );

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_cli(["validate", "/nonexistent/cupel.yaml"], &mut out, &mut err),
            2
        );
        assert!(String::from_utf8(err).expect("utf8").contains("io error"));

        let mut bad_tmp = NamedTempFile::new().expect("tmp");
        writeln!(bad_tmp, "not: [valid").expect("write");
        let bad_path = bad_tmp.path().to_str().expect("path").to_string();
        let mut err = Vec::new();
        assert_eq!(run_cli(["validate", &bad_path], &mut out, &mut err), 2);
        assert!(
            String::from_utf8(err)
                .expect("utf8")
                .contains("validation error")
        );

        let mut err = Vec::new();
        assert_eq!(run_cli(["validate"], &mut out, &mut err), 2);
        assert!(
            String::from_utf8(err)
                .expect("utf8")
                .contains("usage error")
        );
    }

    #[test]
    fn validate_rejects_unknown_fields_and_semantic_errors() {
        let invalid_cases = [
            (
                "apiVersion: cupeler.org/v1alpha1\nkind: Cupel\nmetadata:\n  name: x\nspec:\n  targetRef:\n    name: op\n  statusStrips: []\n",
                "unknown field",
            ),
            (
                "apiVersion: cupeler.org/v1alpha1\nkind: Cupel\nmetadata:\n  name: x\nspec:\n  targetRef:\n    name: op\n  remediation:\n    cooldownSeconds: 5\n",
                "spec.remediation.cooldownSeconds",
            ),
            (
                "apiVersion: cupeler.org/v1alpha1\nkind: Cupel\nmetadata:\n  name: x\nspec:\n  targetRef:\n    name: op\n  statusStrip:\n    - kind: WholeStatus\n      gvr:\n        version: v1\n        resource: services\n      bogus: 1\n",
                "spec.statusStrip[0].bogus",
            ),
            (
                "apiVersion: cupeler.org/v1alpha1\nkind: Cupel\nmetadata:\n  name: x\nspec:\n  targetRef:\n    name: op\n  statusStrip:\n    - kind: SharedSliceByField\n      gvr:\n        group: \"\"\n        version: v1\n        resource: services\n      slicePath: [\"spec\", \"ports\"]\n      field: name\n      value: http\n",
                "must start with `status`",
            ),
            (
                "apiVersion: cupeler.org/v1alpha1\nkind: Cupel\nmetadata:\n  name: x\nspec:\n  targetRef:\n    name: op\n  statusStrip:\n    - kind: SharedSliceByField\n      gvr:\n        group: \"\"\n        version: v1\n        resource: services\n      slicePath: [\"status\", \"ports\"]\n",
                "field",
            ),
            (
                "apiVersion: cupeler.org/v1alpha1\nkind: Cupel\nmetadata:\n  name: x\n  namespace: tenant\nspec:\n  targetRef:\n    kind: StatefulSet\n    name: op\n    namespace: kube-system\n  prodQuietPeriodSeconds: 0\n",
                "Deployment",
            ),
            (
                "apiVersion: cupeler.org/v1alpha1\nkind: Cupel\nmetadata:\n  name: x\n  namesapce: tenant\nspec:\n  targetRef:\n    name: op\n    namespace: kube-system\n",
                "metadata.namesapce",
            ),
            (
                "apiVersion: cupeler.org/v1alpha1\nkind: Cupel\nmetadata:\n  name: x\n  ownerReferences:\n    - apiVersion: v1\n      kind: ConfigMap\n      name: parent\n      uid: u-1\n      bogusRef: true\nspec:\n  targetRef:\n    name: op\n",
                "metadata.ownerReferences[0].bogusRef",
            ),
            (
                "apiVersion: cupeler.org/v1alpha1\nkind: Cupel\nmetadata:\n  name: x\nspec:\n  targetRef:\n    name: op\nstatus:\n  phase: Converged\n  bogusStatus: 1\n",
                "status.bogusStatus",
            ),
            (
                "apiVersion: cupeler.org/v1alpha1\nkind: Cupel\nmetadata:\n  name: x\nspec:\n  targetRef:\n    name: op\nbogusRoot: 1\n",
                "unknown field `bogusRoot`",
            ),
            ("123: bad\n", "non-string top-level key"),
            (
                "apiVersion: v1\nkind: Cupel\nmetadata:\n  name: x\nspec:\n  targetRef:\n    name: op\n",
                "apiVersion must be `cupeler.org/v1alpha1`",
            ),
            (
                "apiVersion: cupeler.org/v1alpha1\nkind: ConfigMap\nmetadata:\n  name: x\nspec:\n  targetRef:\n    name: op\n",
                "kind must be `Cupel`",
            ),
            ("- list-not-mapping\n", "must be a YAML mapping"),
        ];

        for (yaml, needle) in invalid_cases {
            let mut tmp = NamedTempFile::new().expect("tmp");
            write!(tmp, "{yaml}").expect("write");
            let mut out = Vec::new();
            let mut err = Vec::new();
            let path = tmp.path().to_str().expect("path").to_string();
            assert_eq!(run_cli(["validate", &path], &mut out, &mut err), 2);
            let msg = String::from_utf8(err).expect("utf8");
            assert!(
                msg.contains(needle),
                "expected `{needle}` in validation error `{msg}`"
            );
        }
    }

    #[test]
    fn validate_accepts_full_metadata_maps_fields_v1_status_and_explicit_nulls() {
        let mut tmp = NamedTempFile::new().expect("tmp");
        write!(
            tmp,
            "\
apiVersion: cupeler.org/v1alpha1
kind: Cupel
metadata:
  name: demo
  namespace: apps
  generation: 2
  labels:
    custom.example.org/key: val
  annotations:
    note: hello
  ownerReferences:
    - apiVersion: apps/v1
      kind: Deployment
      name: parent
      uid: p-1
      controller: true
  managedFields:
    - manager: kubectl
      operation: Apply
      fieldsV1:
        f:spec:
          f:mode: {{}}
spec:
  mode: Audit
  targetRef:
    name: op
    namespace: null
  podOverrides:
    env:
      LOG_LEVEL: debug
status:
  observedGeneration: 2
  phase: Converged
  conditions:
    - type: Ready
      status: \"True\"
      reason: Converged
      message: ok
      lastTransitionTime: \"2026-01-01T00:00:00Z\"
"
        )
        .expect("write");
        let path = tmp.path().to_str().expect("path").to_string();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_cli(["validate", &path], &mut out, &mut err);
        assert_eq!(
            code,
            0,
            "unexpected validation error: {}",
            String::from_utf8_lossy(&err)
        );
        assert!(
            String::from_utf8(out)
                .expect("utf8")
                .contains("valid Cupel demo targeting Deployment/op")
        );
    }

    #[test]
    fn validate_handles_multi_document_yaml_streams() {
        let mut ok_tmp = NamedTempFile::new().expect("tmp");
        write!(
            ok_tmp,
            "---\napiVersion: cupeler.org/v1alpha1\nkind: Cupel\nmetadata:\n  name: first\nspec:\n  targetRef:\n    name: op-a\n---\napiVersion: cupeler.org/v1alpha1\nkind: Cupel\nmetadata:\n  name: second\nspec:\n  targetRef:\n    name: op-b\n---\n"
        )
        .expect("write");
        let ok_path = ok_tmp.path().to_str().expect("path").to_string();
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run_cli(["validate", &ok_path], &mut out, &mut err), 0);
        let stdout = String::from_utf8(out).expect("utf8");
        assert!(stdout.contains("valid Cupel first targeting Deployment/op-a"));
        assert!(stdout.contains("valid Cupel second targeting Deployment/op-b"));

        let mut bad_tmp = NamedTempFile::new().expect("tmp");
        write!(
            bad_tmp,
            "apiVersion: cupeler.org/v1alpha1\nkind: Cupel\nmetadata:\n  name: first\nspec:\n  targetRef:\n    name: op-a\n---\napiVersion: cupeler.org/v1alpha1\nkind: Cupel\nmetadata:\n  name: second\nspec:\n  targetRef:\n    name: op-b\n  bogusField: true\n"
        )
        .expect("write");
        let bad_path = bad_tmp.path().to_str().expect("path").to_string();
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run_cli(["validate", &bad_path], &mut out, &mut err), 2);
        assert!(out.is_empty());
        let stderr = String::from_utf8(err).expect("utf8");
        assert!(stderr.contains("document 2"));
        assert!(stderr.contains("spec.bogusField"));

        let mut doc1_bad_tmp = NamedTempFile::new().expect("tmp");
        write!(
            doc1_bad_tmp,
            "apiVersion: cupeler.org/v1alpha1\nkind: Cupel\nmetadata:\n  name: first\nspec:\n  targetRef:\n    name: op-a\n  firstDocBogus: true\n---\napiVersion: cupeler.org/v1alpha1\nkind: Cupel\nmetadata:\n  name: second\nspec:\n  targetRef:\n    name: op-b\n"
        )
        .expect("write");
        let doc1_bad_path = doc1_bad_tmp.path().to_str().expect("path").to_string();
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run_cli(["validate", &doc1_bad_path], &mut out, &mut err), 2);
        assert!(out.is_empty());
        let stderr = String::from_utf8(err).expect("utf8");
        assert!(stderr.contains("document 1:"));
        assert!(stderr.contains("spec.firstDocBogus"));

        let mut empty_tmp = NamedTempFile::new().expect("tmp");
        write!(empty_tmp, "---\n# comment only\n---\n").expect("write");
        let empty_path = empty_tmp.path().to_str().expect("path").to_string();
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run_cli(["validate", &empty_path], &mut out, &mut err), 2);
        assert!(
            String::from_utf8(err)
                .expect("utf8")
                .contains("at least one YAML document")
        );
    }

    #[test]
    fn tracking_deserializer_tracks_unknown_fields_across_scalars_and_enum_variants() {
        #[derive(Debug, Deserialize, PartialEq)]
        struct Inner {
            signed: i64,
            ratio: f64,
        }

        #[derive(Debug, Deserialize, PartialEq)]
        enum SampleEnum {
            Unit,
            Newtype(Inner),
            Tuple(Inner, bool),
            Struct { inner: Inner },
        }

        let (res, ignored, err_path) =
            deserialize_tracking_unknown_fields::<SampleEnum>(&serde_json::json!("Unit"));
        assert_eq!(res.expect("unit"), SampleEnum::Unit);
        assert!(ignored.is_empty());
        assert_eq!(err_path, None);

        let (res, ignored, err_path) =
            deserialize_tracking_unknown_fields::<SampleEnum>(&serde_json::json!({"Unit": null}));
        assert_eq!(res.expect("unit map"), SampleEnum::Unit);
        assert!(ignored.is_empty());
        assert_eq!(err_path, None);

        let (res, ignored, err_path) =
            deserialize_tracking_unknown_fields::<SampleEnum>(&serde_json::json!({
                "Newtype": { "signed": -4, "ratio": 1.5, "typo": true }
            }));
        assert_eq!(
            res.expect("newtype"),
            SampleEnum::Newtype(Inner {
                signed: -4,
                ratio: 1.5,
            })
        );
        assert_eq!(ignored, vec!["Newtype.typo".to_string()]);
        assert_eq!(err_path, None);

        let (res, ignored, err_path) =
            deserialize_tracking_unknown_fields::<SampleEnum>(&serde_json::json!({
                "Tuple": [{ "signed": -1, "ratio": 0.5, "extra": 9 }, true]
            }));
        assert_eq!(
            res.expect("tuple"),
            SampleEnum::Tuple(
                Inner {
                    signed: -1,
                    ratio: 0.5,
                },
                true,
            )
        );
        assert_eq!(ignored, vec!["Tuple[0].extra".to_string()]);
        assert_eq!(err_path, None);

        let (res, ignored, err_path) =
            deserialize_tracking_unknown_fields::<SampleEnum>(&serde_json::json!({
                "Struct": { "inner": { "signed": -2, "ratio": 2.25 }, "rogue": "x" }
            }));
        assert_eq!(
            res.expect("struct"),
            SampleEnum::Struct {
                inner: Inner {
                    signed: -2,
                    ratio: 2.25,
                }
            }
        );
        assert_eq!(ignored, vec!["Struct.rogue".to_string()]);
        assert_eq!(err_path, None);

        // Type errors report the exact failing field path inside structs, arrays, and enums.
        let (res, _, err_path) =
            deserialize_tracking_unknown_fields::<SampleEnum>(&serde_json::json!({
                "Struct": { "inner": { "signed": "bad", "ratio": 2.25 } }
            }));
        assert!(res.is_err());
        assert_eq!(err_path.as_deref(), Some("Struct.inner.signed"));

        // Non-string/non-single-key values fall through to serde_json error reporting.
        let (res, _, _) = deserialize_tracking_unknown_fields::<SampleEnum>(&serde_json::json!(42));
        assert!(res.is_err());

        // End-to-end CLI validate reports exact field path for type and enum variant errors.
        let mut type_err_tmp = NamedTempFile::new().expect("tmp");
        write!(
            type_err_tmp,
            "apiVersion: cupeler.org/v1alpha1\nkind: Cupel\nmetadata:\n  name: bad-type\nspec:\n  targetRef:\n    name: op\n  scheduleIntervalSeconds: \"abc\"\n"
        )
        .expect("write");
        let type_err_path = type_err_tmp.path().to_str().expect("path").to_string();
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run_cli(["validate", &type_err_path], &mut out, &mut err), 2);
        let stderr = String::from_utf8(err).expect("utf8");
        assert!(
            stderr.contains("spec.scheduleIntervalSeconds: invalid type"),
            "expected field path prefix in type error, got: {stderr}"
        );

        let mut variant_err_tmp = NamedTempFile::new().expect("tmp");
        write!(
            variant_err_tmp,
            "apiVersion: cupeler.org/v1alpha1\nkind: Cupel\nmetadata:\n  name: bad-variant\nspec:\n  targetRef:\n    name: op\n  statusStrip:\n    - gvr:\n        group: gateway.networking.k8s.io\n        version: v1\n        resource: httproutes\n      kind: BogusKind\n"
        )
        .expect("write");
        let variant_err_path = variant_err_tmp.path().to_str().expect("path").to_string();
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_cli(["validate", &variant_err_path], &mut out, &mut err),
            2
        );
        let stderr = String::from_utf8(err).expect("utf8");
        assert!(
            stderr.contains("spec.statusStrip[0].kind:"),
            "expected indexed field path prefix in variant error, got: {stderr}"
        );
    }

    fn no_env(_key: &str) -> Option<String> {
        None
    }

    #[test]
    fn parses_run_defaults_and_env_fallbacks() {
        assert_eq!(
            parse_args_with_env(["run", "--help"], no_env),
            Ok(Command::Help)
        );
        assert_eq!(
            parse_args_with_env(["run", "--namespace", "team-a", "--help"], no_env),
            Ok(Command::Help)
        );
        assert_eq!(
            parse_args_with_env(["run", "--concurrency", "2", "-h"], no_env),
            Ok(Command::Help)
        );

        let cmd = parse_args_with_env(["run"], no_env).expect("default run");
        let Command::Run(args) = cmd else {
            panic!("expected Command::Run");
        };
        assert_eq!(args.namespace, None);
        assert_eq!(args.controller_namespace, "cupeler-system");
        assert!(args.leader_elect);
        assert_eq!(args.lease_name, "cupeler-controller-leader");
        assert_eq!(args.lease_namespace, "cupeler-system");
        assert!(!args.lease_identity.is_empty());
        assert_eq!(args.lease_duration_seconds, 15);
        assert_eq!(args.renew_deadline_seconds, 10);
        assert_eq!(args.retry_period_seconds, 2);
        assert_eq!(
            args.metrics_bind_addr,
            "0.0.0.0:8080".parse().expect("addr")
        );
        assert_eq!(args.concurrency, 1);
        assert_eq!(args.log_format, LogFormat::Json);
        assert_eq!(args.log_level, LogLevel::Info);
        assert_eq!(args.log_filter, LogFilter::uniform(LogLevel::Info));
        assert_eq!(args.egress_canary, None);
        assert_eq!(args.max_observation_frames, 64);
        assert_eq!(args.max_observation_scopes, 256);
        assert_eq!(args.error_requeue_seconds, 15);

        // execute() rejects Command::Run directly
        let mut out = Vec::new();
        assert!(matches!(
            execute(Command::Run(args), &mut out),
            Err(CliError::Usage(_))
        ));

        // Env fallbacks
        let cmd = parse_args_with_env(["run"], |key| match key {
            "WATCH_NAMESPACE" => Some("team-a".into()),
            "POD_NAMESPACE" => Some("ops-system".into()),
            "LEADER_ELECT" => Some("false".into()),
            "POD_NAME" => Some("cupeler-0".into()),
            "HOSTNAME" => Some("ignored-host".into()),
            "RUST_LOG" => Some("warn,cupeler=debug".into()),
            _ => None,
        })
        .expect("env run");
        let Command::Run(args) = cmd else {
            panic!("expected Command::Run");
        };
        assert_eq!(args.namespace.as_deref(), Some("team-a"));
        assert_eq!(args.controller_namespace, "ops-system");
        assert_eq!(args.lease_namespace, "ops-system");
        assert!(!args.leader_elect);
        assert!(
            args.lease_identity.starts_with("cupeler-0-"),
            "expected POD_NAME prefix with unique suffix, got {}",
            args.lease_identity
        );
        let cmd2 = parse_args_with_env(["run"], |key| match key {
            "POD_NAME" => Some("cupeler-0".into()),
            "HOSTNAME" => Some("ignored-host".into()),
            _ => None,
        })
        .expect("second env run");
        let Command::Run(args2) = cmd2 else {
            panic!("expected Command::Run");
        };
        assert!(args2.lease_identity.starts_with("cupeler-0-"));
        assert_ne!(
            args.lease_identity, args2.lease_identity,
            "two invocations with same POD_NAME must get distinct lease identities"
        );
        assert_eq!(args.log_level, LogLevel::Debug);
        assert_eq!(
            args.log_filter,
            LogFilter {
                default_level: LogLevel::Warn,
                cupeler_level: Some(LogLevel::Debug),
            }
        );

        // Explicit --log-level overrides RUST_LOG uniformly
        let cmd = parse_args_with_env(["run", "--log-level", "error"], |key| match key {
            "RUST_LOG" => Some("warn,cupeler=debug".into()),
            _ => None,
        })
        .expect("override log-level");
        let Command::Run(args) = cmd else {
            panic!("expected Command::Run");
        };
        assert_eq!(args.log_level, LogLevel::Error);
        assert_eq!(args.log_filter, LogFilter::uniform(LogLevel::Error));

        // HOSTNAME fallback when POD_NAME unset
        let cmd = parse_args_with_env(["run"], |key| match key {
            "HOSTNAME" => Some("node-pod-1".into()),
            _ => None,
        })
        .expect("hostname run");
        let Command::Run(args) = cmd else {
            panic!("expected Command::Run");
        };
        assert!(
            args.lease_identity.starts_with("node-pod-1-"),
            "expected HOSTNAME prefix with unique suffix, got {}",
            args.lease_identity
        );
        let cmd_b = parse_args_with_env(["run"], |key| match key {
            "HOSTNAME" => Some("node-pod-1".into()),
            _ => None,
        })
        .expect("second hostname run");
        let Command::Run(args_b) = cmd_b else {
            panic!("expected Command::Run");
        };
        assert!(args_b.lease_identity.starts_with("node-pod-1-"));
        assert_ne!(args.lease_identity, args_b.lease_identity);
    }

    #[test]
    fn parses_run_flags_in_space_and_equals_forms() {
        let cmd = parse_args_with_env(
            [
                "run",
                "--namespace",
                "app-ns",
                "--controller-namespace=ctrl-ns",
                "--leader-elect=false",
                "--leader-elect",
                "true",
                "--lease-name=custom-lease",
                "--lease-namespace",
                "lease-ns",
                "--lease-identity=id-1",
                "--lease-duration-seconds=30",
                "--renew-deadline-seconds",
                "20",
                "--retry-period-seconds=5",
                "--metrics-bind-addr=127.0.0.1:9090",
                "--concurrency",
                "8",
                "--log-format=text",
                "--log-level",
                "trace",
                "--egress-canary-host",
                "1.1.1.1",
                "--egress-canary-port=443",
                "--max-observation-frames=128",
                "--max-observation-scopes",
                "512",
                "--error-requeue-seconds=45",
            ],
            no_env,
        )
        .expect("full run flags");
        let Command::Run(args) = cmd else {
            panic!("expected Command::Run");
        };
        let rt_cfg = args.to_runtime_config();
        assert!(rt_cfg.validate().is_ok());
        assert_eq!(rt_cfg.namespace.as_deref(), Some("app-ns"));
        assert_eq!(rt_cfg.controller_namespace, "ctrl-ns");
        assert!(rt_cfg.leader_elect);
        assert_eq!(rt_cfg.leader.lease_name, "custom-lease");
        assert_eq!(rt_cfg.leader.lease_namespace, "lease-ns");
        assert_eq!(rt_cfg.leader.identity, "id-1");
        assert_eq!(rt_cfg.leader.lease_duration_secs, 30);
        assert_eq!(rt_cfg.leader.renew_deadline_secs, 20);
        assert_eq!(rt_cfg.leader.retry_period_secs, 5);
        assert_eq!(
            rt_cfg.metrics_bind_addr,
            "127.0.0.1:9090".parse().expect("addr")
        );
        assert_eq!(rt_cfg.concurrency, 8);
        assert_eq!(rt_cfg.log_format, LogFormat::Text);
        assert_eq!(rt_cfg.log_level, LogLevel::Trace);
        assert_eq!(
            rt_cfg.egress_canary,
            Some(EgressCanaryConfig {
                probe_host: "1.1.1.1".into(),
                probe_port: 443,
            })
        );
        assert_eq!(rt_cfg.max_observation_frames, 128);
        assert_eq!(rt_cfg.max_observation_scopes, 512);
        assert_eq!(rt_cfg.error_requeue_secs, 45);

        // --no-leader-elect and bare --leader-elect
        let Command::Run(a) =
            parse_args_with_env(["run", "--no-leader-elect", "--namespace="], no_env)
                .expect("no leader elect")
        else {
            panic!("expected Run");
        };
        assert!(!a.leader_elect);
        assert_eq!(a.namespace, None);

        let Command::Run(b) =
            parse_args_with_env(["run", "--no-leader-elect", "--leader-elect"], no_env)
                .expect("bare leader elect")
        else {
            panic!("expected Run");
        };
        assert!(b.leader_elect);
    }

    #[test]
    fn rejects_invalid_run_flags_and_combinations() {
        let cases: &[&[&str]] = &[
            &["run", "--unknown"],
            &["run", "--namespace"],
            &["run", "--no-leader-elect=true"],
            &["run", "--leader-elect=maybe"],
            &["run", "--metrics-bind-addr=not-an-addr"],
            &["run", "--concurrency=0"],
            &["run", "--concurrency=abc"],
            &["run", "--log-format=yaml"],
            &["run", "--log-level=noisy"],
            &[
                "run",
                "--lease-duration-seconds=10",
                "--renew-deadline-seconds=10",
            ],
            &[
                "run",
                "--renew-deadline-seconds=2",
                "--retry-period-seconds=2",
            ],
            &["run", "--retry-period-seconds=0"],
            &["run", "--egress-canary-host=example.com"],
            &["run", "--egress-canary-port=443"],
            &[
                "run",
                "--egress-canary-host=-flag",
                "--egress-canary-port=443",
            ],
            &[
                "run",
                "--egress-canary-host=example.com",
                "--egress-canary-port=0",
            ],
            &["run", "--max-observation-frames=0"],
            &["run", "--max-observation-scopes=0"],
            &["run", "--error-requeue-seconds=0"],
        ];
        for args in cases {
            assert!(
                matches!(parse_args_with_env(*args, no_env), Err(CliError::Usage(_))),
                "expected Usage error for {args:?}"
            );
        }
        assert!(matches!(
            parse_args_with_env(["run"], |k| (k == "LEADER_ELECT").then(|| "nope".into())),
            Err(CliError::Usage(_))
        ));
    }
}
