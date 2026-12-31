//! Logging: flags, and JSON layouts for log systems.
//!
//! All logs go to stderr, leaving stdout for program output. In a terminal they are
//! human-readable; anywhere else they are JSON laid out for the log system named by
//! `--log-target`. Every flag has an environment variable so deployments can set it once.

use std::fmt;

use clap::{Args, ValueEnum};
use serde_json::{Map, Value};
use tracing::field::{Field, Visit};
use tracing::{Dispatch, Event, Level, Subscriber};
use tracing_log::NormalizeEvent;
use tracing_subscriber::fmt::format::{JsonFields, Writer};
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields, FormattedFields};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::{EnvFilter, Layer, Registry};

use crate::io::Output;

/// Logging flags shared by every program built from this template.
///
/// Doc comments here are `--help` text, so they are written for users, not rustdoc.
#[allow(clippy::doc_markdown)]
#[derive(Debug, Clone, Args)]
#[command(next_help_heading = "Logging")]
pub struct LoggingArgs {
    /// Minimum level to log: trace, debug, info, warn or error. Also accepts tracing
    /// directives such as info,my_crate::db=debug. Default: $RUST_LOG, then info.
    #[arg(long, env = "LOG_LEVEL", global = true, value_name = "LEVEL")]
    pub log_level: Option<String>,

    /// Shorthand for --log-level=debug.
    #[arg(short, long, global = true, conflicts_with = "quiet")]
    pub debug: bool,

    /// Shorthand for --log-level=warn.
    #[arg(short, long, global = true)]
    pub quiet: bool,

    /// Log format. auto is console when stderr is a terminal, json otherwise.
    #[arg(long, env = "LOG_FORMAT", global = true, value_enum, default_value_t = LogFormat::Auto)]
    pub log_format: LogFormat,

    /// JSON field layout for a log system. generic works with systems that detect fields.
    #[arg(long, env = "LOG_TARGET", global = true, value_enum, default_value_t = LogTarget::Generic)]
    pub log_target: LogTarget,
}

/// `--log-format` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LogFormat {
    Auto,
    Console,
    Json,
}

/// `--log-target` values: which log system the JSON is laid out for.
/// Variant doc comments are `--help` text.
#[allow(clippy::doc_markdown)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LogTarget {
    /// timestamp+time, level+severity: Datadog, Google Cloud, Loki/Grafana, CloudWatch.
    Generic,
    /// Datadog reserved attributes: timestamp, status, message, error.message.
    Datadog,
    /// Elastic Common Schema: @timestamp, log.level, message, ecs.version.
    Ecs,
    /// Google Cloud Logging: time, severity, message.
    Gcp,
    /// Minimal layout for Loki/Grafana: timestamp, level, message.
    Loki,
    /// OpenTelemetry log data model: timestamp, severity_text, severity_number, body.
    Otel,
    /// VictoriaLogs native fields: _time, _msg.
    Victoria,
}

impl LoggingArgs {
    /// The level filter: --debug/--quiet, then --log-level/$`LOG_LEVEL`, then $`RUST_LOG`, then info.
    #[must_use]
    pub fn directive(&self) -> String {
        if self.debug {
            return "debug".into();
        }
        if self.quiet {
            return "warn".into();
        }
        self.log_level
            .clone()
            .or_else(|| std::env::var("RUST_LOG").ok())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "info".into())
    }

    /// Whether logs should be human-readable rather than JSON.
    #[must_use]
    pub fn use_console(&self, terminal: bool) -> bool {
        match self.log_format {
            LogFormat::Console => true,
            LogFormat::Json => false,
            LogFormat::Auto => terminal,
        }
    }

    /// Builds the logger, writing to `stderr`.
    ///
    /// # Errors
    ///
    /// Returns a message when the level is not a valid filter.
    pub fn dispatch(&self, stderr: Output) -> Result<Dispatch, String> {
        let directive = self.directive();
        let filter = EnvFilter::builder()
            .parse(&directive)
            .map_err(|e| format!("invalid log level {directive:?}: {e}"))?;

        let terminal = stderr.is_terminal();
        let layer = if self.use_console(terminal) {
            tracing_subscriber::fmt::layer()
                .with_writer(stderr)
                .with_ansi(terminal)
                .with_target(false)
                .boxed()
        } else {
            tracing_subscriber::fmt::layer()
                .with_writer(stderr)
                .fmt_fields(JsonFields::new())
                .event_format(JsonFormat {
                    schema: self.log_target.schema(),
                })
                .boxed()
        };
        Ok(Dispatch::new(
            Registry::default().with(layer.with_filter(filter)),
        ))
    }
}

/// JSON field layout for one log system.
pub struct Schema {
    /// The timestamp is written under each name (RFC 3339, UTC, milliseconds).
    pub time_fields: &'static [&'static str],
    pub level_field: &'static str,
    pub level_value: fn(Level) -> &'static str,
    pub message_field: &'static str,
    /// Fields named `error` are renamed to this.
    pub error_field: &'static str,
    /// Where the event's target (module path) goes.
    pub target_field: &'static str,
    /// Adds fields to every event.
    pub extra: fn(Level, &mut Map<String, Value>),
}

impl LogTarget {
    /// This target's JSON layout.
    #[must_use]
    pub fn schema(self) -> &'static Schema {
        match self {
            LogTarget::Generic => &GENERIC,
            LogTarget::Datadog => &DATADOG,
            LogTarget::Ecs => &ECS,
            LogTarget::Gcp => &GCP,
            LogTarget::Loki => &LOKI,
            LogTarget::Otel => &OTEL,
            LogTarget::Victoria => &VICTORIA,
        }
    }
}

fn no_extra(_: Level, _: &mut Map<String, Value>) {}

static GENERIC: Schema = Schema {
    time_fields: &["timestamp", "time"],
    level_field: "level",
    level_value: lower_level,
    message_field: "message",
    error_field: "error",
    target_field: "target",
    extra: |level, out| {
        out.insert("severity".into(), gcp_severity(level).into());
    },
};

static DATADOG: Schema = Schema {
    time_fields: &["timestamp"],
    level_field: "status",
    level_value: datadog_status,
    message_field: "message",
    error_field: "error.message",
    target_field: "logger.name",
    extra: no_extra,
};

static ECS: Schema = Schema {
    time_fields: &["@timestamp"],
    level_field: "log.level",
    level_value: lower_level,
    message_field: "message",
    error_field: "error.message",
    target_field: "log.logger",
    extra: |_, out| {
        out.insert("ecs.version".into(), "1.6.0".into());
    },
};

static GCP: Schema = Schema {
    time_fields: &["time"],
    level_field: "severity",
    level_value: gcp_severity,
    message_field: "message",
    error_field: "error",
    target_field: "target",
    extra: no_extra,
};

static LOKI: Schema = Schema {
    time_fields: &["timestamp"],
    level_field: "level",
    level_value: lower_level,
    message_field: "message",
    error_field: "error",
    target_field: "target",
    extra: no_extra,
};

static OTEL: Schema = Schema {
    time_fields: &["timestamp"],
    level_field: "severity_text",
    level_value: otel_severity_text,
    message_field: "body",
    error_field: "exception.message",
    target_field: "scope.name",
    extra: |level, out| {
        out.insert("severity_number".into(), otel_severity_number(level).into());
    },
};

static VICTORIA: Schema = Schema {
    time_fields: &["_time"],
    level_field: "level",
    level_value: lower_level,
    message_field: "_msg",
    error_field: "error",
    target_field: "target",
    extra: no_extra,
};

/// trace, debug, info, warn, error.
#[must_use]
pub fn lower_level(level: Level) -> &'static str {
    match level {
        Level::TRACE => "trace",
        Level::DEBUG => "debug",
        Level::INFO => "info",
        Level::WARN => "warn",
        Level::ERROR => "error",
    }
}

/// Cloud Logging `LogSeverity` names.
#[must_use]
pub fn gcp_severity(level: Level) -> &'static str {
    match level {
        Level::TRACE | Level::DEBUG => "DEBUG",
        Level::INFO => "INFO",
        Level::WARN => "WARNING",
        Level::ERROR => "ERROR",
    }
}

/// Values Datadog's status remapper recognizes.
#[must_use]
pub fn datadog_status(level: Level) -> &'static str {
    match level {
        Level::TRACE | Level::DEBUG => "debug",
        Level::INFO => "info",
        Level::WARN => "warning",
        Level::ERROR => "error",
    }
}

/// `OpenTelemetry` short severity names.
#[must_use]
pub fn otel_severity_text(level: Level) -> &'static str {
    match level {
        Level::TRACE => "TRACE",
        Level::DEBUG => "DEBUG",
        Level::INFO => "INFO",
        Level::WARN => "WARN",
        Level::ERROR => "ERROR",
    }
}

/// The first `OpenTelemetry` `SeverityNumber` of each range.
#[must_use]
pub fn otel_severity_number(level: Level) -> u8 {
    match level {
        Level::TRACE => 1,
        Level::DEBUG => 5,
        Level::INFO => 9,
        Level::WARN => 13,
        Level::ERROR => 17,
    }
}

/// Writes each event as one flat JSON object laid out by a [`Schema`].
///
/// Span fields are included, innermost span winning on name clashes, then the
/// event's own fields.
struct JsonFormat {
    schema: &'static Schema,
}

impl<S, N> FormatEvent<S, N> for JsonFormat
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let schema = self.schema;
        let normalized = event.normalized_metadata();
        let metadata = normalized.as_ref().unwrap_or_else(|| event.metadata());
        let level = *metadata.level();

        let mut fields = FieldVisitor::default();
        event.record(&mut fields);

        let mut out = Map::new();
        let now = format!("{:.3}", jiff::Timestamp::now()); // RFC 3339, UTC, milliseconds
        for name in schema.time_fields {
            out.insert((*name).into(), now.clone().into());
        }
        out.insert(
            schema.level_field.into(),
            (schema.level_value)(level).into(),
        );
        if let Some(message) = fields.message {
            out.insert(schema.message_field.into(), message.into());
        }
        out.insert(schema.target_field.into(), metadata.target().into());

        if let Some(scope) = ctx.event_scope() {
            for span in scope.from_root() {
                let extensions = span.extensions();
                let Some(formatted) = extensions.get::<FormattedFields<N>>() else {
                    continue;
                };
                if let Ok(Value::Object(span_fields)) = serde_json::from_str(&formatted.fields) {
                    for (name, value) in span_fields {
                        out.insert(schema.rename(name), value);
                    }
                }
            }
        }
        for (name, value) in fields.fields {
            out.insert(schema.rename(name), value);
        }
        (schema.extra)(level, &mut out);

        writeln!(writer, "{}", Value::Object(out))
    }
}

impl Schema {
    fn rename(&self, name: String) -> String {
        if name == "error" {
            self.error_field.into()
        } else {
            name
        }
    }
}

/// Collects an event's fields as JSON values.
#[derive(Default)]
struct FieldVisitor {
    message: Option<String>,
    fields: Vec<(String, Value)>,
}

impl FieldVisitor {
    fn put(&mut self, field: &Field, value: Value) {
        match field.name() {
            "message" => {
                self.message = Some(match value {
                    Value::String(s) => s,
                    other => other.to_string(),
                });
            }
            // Added by tracing-log for records from the `log` crate; already in the metadata.
            "log.target" | "log.module_path" | "log.file" | "log.line" => {}
            name => self.fields.push((name.to_string(), value)),
        }
    }
}

impl Visit for FieldVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.put(field, Value::String(format!("{value:?}")));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.put(field, Value::String(value.to_string()));
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.put(field, value.into());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.put(field, value.into());
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        self.put(field, value.into());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.put(field, value.into());
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.put(field, Value::String(value.to_string()));
    }
}
