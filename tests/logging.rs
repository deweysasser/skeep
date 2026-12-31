//! JSON layout of each log target.

mod common;

use clap::ValueEnum;
use rust_program::io::Output;
use rust_program::logging::{
    LogFormat, LogTarget, LoggingArgs, datadog_status, gcp_severity, otel_severity_number,
    otel_severity_text,
};
use serde_json::{Map, Value, json};
use tracing::Level;

fn args(target: LogTarget) -> LoggingArgs {
    LoggingArgs {
        log_level: Some("info".into()),
        debug: false,
        quiet: false,
        log_format: LogFormat::Json,
        log_target: target,
    }
}

/// Logs with `target`'s layout and returns the parsed lines.
fn capture(target: LogTarget, emit: impl FnOnce()) -> Vec<Map<String, Value>> {
    let (stderr, captured) = Output::capture();
    let dispatch = args(target).dispatch(stderr).expect("dispatch");
    tracing::dispatcher::with_default(&dispatch, emit);
    common::json_lines(&captured.contents())
}

fn emit_info_and_warn() {
    tracing::info!(error = "boom", key = "value", "hello");
    tracing::warn!("careful");
}

/// Checks the time fields are RFC 3339 UTC with milliseconds, then removes them.
fn strip_time(event: &mut Map<String, Value>, fields: &[&str]) {
    for name in fields {
        let value = event
            .remove(*name)
            .unwrap_or_else(|| panic!("missing time field {name} in {event:?}"));
        let s = value.as_str().expect("time is a string");
        s.parse::<jiff::Timestamp>()
            .unwrap_or_else(|e| panic!("{name}={s}: {e}"));
        assert!(s.ends_with('Z'), "{name}={s} is not UTC");
        assert_eq!(
            s.len(),
            "2026-01-02T15:04:05.000Z".len(),
            "{name}={s}: millisecond precision"
        );
    }
}

fn as_map(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        _ => unreachable!(),
    }
}

#[test]
fn every_target_has_a_pinned_layout() {
    let cases = [
        (
            LogTarget::Generic,
            &["timestamp", "time"][..],
            json!({"level": "info", "message": "hello", "target": "logging", "error": "boom", "key": "value", "severity": "INFO"}),
            json!({"level": "warn", "message": "careful", "target": "logging", "severity": "WARNING"}),
        ),
        (
            LogTarget::Datadog,
            &["timestamp"][..],
            json!({"status": "info", "message": "hello", "logger.name": "logging", "error.message": "boom", "key": "value"}),
            json!({"status": "warning", "message": "careful", "logger.name": "logging"}),
        ),
        (
            LogTarget::Ecs,
            &["@timestamp"][..],
            json!({"log.level": "info", "message": "hello", "log.logger": "logging", "error.message": "boom", "key": "value", "ecs.version": "1.6.0"}),
            json!({"log.level": "warn", "message": "careful", "log.logger": "logging", "ecs.version": "1.6.0"}),
        ),
        (
            LogTarget::Gcp,
            &["time"][..],
            json!({"severity": "INFO", "message": "hello", "target": "logging", "error": "boom", "key": "value"}),
            json!({"severity": "WARNING", "message": "careful", "target": "logging"}),
        ),
        (
            LogTarget::Loki,
            &["timestamp"][..],
            json!({"level": "info", "message": "hello", "target": "logging", "error": "boom", "key": "value"}),
            json!({"level": "warn", "message": "careful", "target": "logging"}),
        ),
        (
            LogTarget::Otel,
            &["timestamp"][..],
            json!({"severity_text": "INFO", "body": "hello", "scope.name": "logging", "exception.message": "boom", "key": "value", "severity_number": 9}),
            json!({"severity_text": "WARN", "body": "careful", "scope.name": "logging", "severity_number": 13}),
        ),
        (
            LogTarget::Victoria,
            &["_time"][..],
            json!({"level": "info", "_msg": "hello", "target": "logging", "error": "boom", "key": "value"}),
            json!({"level": "warn", "_msg": "careful", "target": "logging"}),
        ),
    ];

    let tested: Vec<LogTarget> = cases.iter().map(|c| c.0).collect();
    assert_eq!(
        tested,
        LogTarget::value_variants(),
        "every target needs a case"
    );

    for (target, time_fields, info, warn) in cases {
        let mut lines = capture(target, emit_info_and_warn);
        assert_eq!(lines.len(), 2, "{target:?}");
        for line in &mut lines {
            strip_time(line, time_fields);
        }
        assert_eq!(lines[0], as_map(info), "{target:?} info");
        assert_eq!(lines[1], as_map(warn), "{target:?} warn");
    }
}

#[test]
fn field_order_puts_time_level_and_message_first() {
    let lines = capture(LogTarget::Ecs, emit_info_and_warn);
    let keys: Vec<&str> = lines[0].keys().map(String::as_str).take(3).collect();
    assert_eq!(keys, ["@timestamp", "log.level", "message"]);
}

#[test]
fn span_fields_are_included_and_inner_spans_win() {
    let lines = capture(LogTarget::Generic, || {
        let outer = tracing::info_span!("request", id = 7, user = "outer");
        let _outer = outer.enter();
        let inner = tracing::info_span!("step", user = "inner");
        let _inner = inner.enter();
        tracing::info!("inside");
    });
    assert_eq!(lines[0]["id"], 7);
    assert_eq!(lines[0]["user"], "inner");
}

#[test]
fn error_values_use_the_error_field() {
    let lines = capture(LogTarget::Datadog, || {
        let e = std::io::Error::other("disk full");
        tracing::error!(error = &e as &dyn std::error::Error, "write failed");
    });
    assert_eq!(lines[0]["error.message"], "disk full");
    assert_eq!(lines[0]["status"], "error");
}

#[test]
fn records_from_the_log_crate_are_structured() {
    let _ = tracing_log::LogTracer::init();
    let lines = capture(
        LogTarget::Generic,
        || log::warn!(target: "some_dependency", "legacy"),
    );
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["message"], "legacy");
    assert_eq!(lines[0]["level"], "warn");
    assert_eq!(lines[0]["target"], "some_dependency");
    assert!(
        !lines[0].contains_key("log.target"),
        "tracing-log bookkeeping fields are dropped"
    );
}

#[test]
fn level_shorthands() {
    let mut a = args(LogTarget::Generic);
    a.log_level = Some("error".into());
    assert_eq!(a.directive(), "error");
    a.debug = true;
    assert_eq!(a.directive(), "debug", "--debug overrides --log-level");
    a.debug = false;
    a.quiet = true;
    assert_eq!(a.directive(), "warn", "--quiet overrides --log-level");
}

#[test]
fn format_selection() {
    let mut a = args(LogTarget::Generic);
    for (format, terminal, console) in [
        (LogFormat::Auto, true, true),
        (LogFormat::Auto, false, false),
        (LogFormat::Console, false, true),
        (LogFormat::Json, true, false),
    ] {
        a.log_format = format;
        assert_eq!(
            a.use_console(terminal),
            console,
            "{format:?} terminal={terminal}"
        );
    }
}

#[test]
fn level_mappings() {
    let levels = [
        Level::TRACE,
        Level::DEBUG,
        Level::INFO,
        Level::WARN,
        Level::ERROR,
    ];
    let map = |f: fn(Level) -> &'static str| levels.map(f);
    assert_eq!(
        map(gcp_severity),
        ["DEBUG", "DEBUG", "INFO", "WARNING", "ERROR"]
    );
    assert_eq!(
        map(datadog_status),
        ["debug", "debug", "info", "warning", "error"]
    );
    assert_eq!(
        map(otel_severity_text),
        ["TRACE", "DEBUG", "INFO", "WARN", "ERROR"]
    );
    assert_eq!(levels.map(otel_severity_number), [1, 5, 9, 13, 17]);
}
