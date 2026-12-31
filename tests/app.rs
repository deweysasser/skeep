//! Whole-program tests, run in-process.

mod common;

use common::{json_lines, run};
use rust_program::{EXIT_OK, EXIT_USAGE};

#[test]
fn version() {
    let r = run(&["--version"]);
    assert_eq!(r.code, EXIT_OK);
    assert_eq!(
        r.stdout,
        format!("rust-program {}\n", rust_program::VERSION)
    );
}

#[test]
fn help() {
    let r = run(&["--help"]);
    assert_eq!(r.code, EXIT_OK);
    assert!(r.stdout.contains("Usage:"), "{}", r.stdout);
    assert!(r.stdout.contains("--log-target"), "{}", r.stdout);
    assert_eq!(r.stderr, "");
}

#[test]
fn usage_errors_exit_2_on_stderr_only() {
    let cases: &[(&[&str], &str)] = &[
        (&["--bogus"], "unexpected argument '--bogus'"),
        (&["--log-format=xml"], "invalid value 'xml'"),
        (&["--debug", "--quiet"], "cannot be used with"),
        (&["--log-level=info,["], "invalid log level"),
    ];
    for (args, want) in cases {
        let r = run(args);
        assert_eq!(r.code, EXIT_USAGE, "{args:?}");
        assert!(r.stderr.contains(want), "{args:?}: {}", r.stderr);
        assert!(r.stderr.contains("--help"), "{args:?}: {}", r.stderr);
        assert_eq!(
            r.stdout, "",
            "{args:?}: stdout must stay clean: {}",
            r.stdout
        );
    }
}

#[test]
fn default_command() {
    let r = run(&[]);
    assert_eq!(r.code, EXIT_OK);
    assert_eq!(r.stdout, "Hello, world!\n");
    assert_eq!(
        r.stderr, "",
        "nothing is logged at the default level: {}",
        r.stderr
    );
}

#[test]
fn default_command_with_args() {
    let r = run(&["Dewey"]);
    assert_eq!(r.code, EXIT_OK);
    assert_eq!(r.stdout, "Hello, Dewey!\n");
}

#[test]
fn named_command_with_global_flags_after_it() {
    let r = run(&["hello", "you", "--debug"]);
    assert_eq!(r.code, EXIT_OK);
    assert_eq!(r.stdout, "Hello, you!\n");
    assert!(r.stderr.contains("Greeting"));
}

#[test]
fn logs_are_json_on_stderr() {
    let r = run(&["--debug", "hello", "you"]);
    assert_eq!(r.code, EXIT_OK);
    assert_eq!(
        r.stdout, "Hello, you!\n",
        "stdout carries only program output"
    );

    let lines = json_lines(&r.stderr);
    assert_eq!(lines.len(), 2, "{}", r.stderr);
    assert_eq!(lines[0]["message"], "Starting");
    assert_eq!(lines[0]["version"], rust_program::VERSION);
    assert_eq!(lines[0]["command"], "hello");
    assert_eq!(lines[0]["level"], "debug");
    assert_eq!(lines[0]["severity"], "DEBUG");
    assert_eq!(lines[1]["message"], "Greeting");
    assert_eq!(lines[1]["name"], "you");
}

#[test]
fn level_directives() {
    let r = run(&["--log-level=warn,rust_program::commands=debug"]);
    assert_eq!(r.code, EXIT_OK);
    let lines = json_lines(&r.stderr);
    assert_eq!(
        lines.len(),
        1,
        "only the command module logs at debug: {}",
        r.stderr
    );
    assert_eq!(lines[0]["message"], "Greeting");
}

#[test]
fn console_format() {
    let r = run(&["--debug", "--log-format=console"]);
    assert_eq!(r.code, EXIT_OK);
    assert!(r.stderr.contains("DEBUG"), "{}", r.stderr);
    assert!(r.stderr.contains("Starting"), "{}", r.stderr);
    assert!(
        !r.stderr.contains('\u{1b}'),
        "no color when stderr is not a terminal"
    );
    assert!(!r.stderr.contains('{'), "{}", r.stderr);
}
