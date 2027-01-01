//! Whole-program tests, run in-process.

mod common;

use common::{empty_config, json_lines, run};
use skeep::{EXIT_ERROR, EXIT_OK, EXIT_USAGE};

#[test]
fn version() {
    let r = run(&["--version"]);
    assert_eq!(r.code, EXIT_OK);
    assert_eq!(r.stdout, format!("skeep {}\n", skeep::VERSION));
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
fn default_command_is_serve() {
    let r = run(&["--config", "/nonexistent/skeep.toml"]);
    assert_eq!(r.code, EXIT_ERROR);
    assert_eq!(r.stdout, "");
    assert!(r.stderr.contains("cannot read"), "{}", r.stderr);
}

#[test]
fn check_reports_on_stdout() {
    let config = empty_config("check");
    let path = config.to_str().unwrap();
    let r = run(&["check", "--config", path]);
    assert_eq!(r.code, EXIT_OK);
    assert_eq!(
        r.stdout,
        format!("{path}: ok (0 agents, 0 rules, listening on 127.0.0.1:3128)\n")
    );
    assert_eq!(
        r.stderr, "",
        "nothing is logged at the default level: {}",
        r.stderr
    );
}

#[test]
fn check_refuses_a_bad_file() {
    let path = std::env::temp_dir().join(format!("skeep-bad-{}.toml", std::process::id()));
    std::fs::write(&path, "[[agent]]\nname = \"a\"\ntoken_sha256 = \"short\"\n").unwrap();
    let r = run(&["check", "--config", path.to_str().unwrap()]);
    assert_eq!(r.code, EXIT_ERROR);
    assert_eq!(r.stdout, "");
    assert!(r.stderr.contains("64 hex digits"), "{}", r.stderr);
}

#[test]
fn token_prints_a_token_and_its_hash() {
    use skeep::secret::{Secret, TokenHash};

    let r = run(&["token"]);
    assert_eq!(r.code, EXIT_OK);
    let mut lines = r.stdout.lines();
    let token = lines
        .next()
        .unwrap()
        .strip_prefix("token:        ")
        .unwrap();
    let hash = lines
        .next()
        .unwrap()
        .strip_prefix("token_sha256: ")
        .unwrap();
    assert!(token.starts_with("skeep_"), "{token}");
    assert!(
        TokenHash::from_hex(hash)
            .unwrap()
            .matches(&Secret::new(token.as_bytes().to_vec()))
    );
    assert_eq!(r.stderr, "", "the token must not be logged");
}

#[test]
fn named_command_with_global_flags_after_it() {
    let config = empty_config("flags-after");
    let r = run(&["check", "--config", config.to_str().unwrap(), "--debug"]);
    assert_eq!(r.code, EXIT_OK);
    assert!(r.stdout.contains(": ok"));
    assert!(r.stderr.contains("Checked the configuration"));
}

#[test]
fn logs_are_json_on_stderr() {
    let config = empty_config("json");
    let path = config.to_str().unwrap();
    let r = run(&["--debug", "check", "--config", path]);
    assert_eq!(r.code, EXIT_OK);
    assert!(
        r.stdout.ends_with("listening on 127.0.0.1:3128)\n"),
        "stdout carries only program output"
    );

    let lines = json_lines(&r.stderr);
    assert_eq!(lines.len(), 2, "{}", r.stderr);
    assert_eq!(lines[0]["message"], "Starting");
    assert_eq!(lines[0]["version"], skeep::VERSION);
    assert_eq!(lines[0]["command"], "check");
    assert_eq!(lines[0]["level"], "debug");
    assert_eq!(lines[0]["severity"], "DEBUG");
    assert_eq!(lines[1]["message"], "Checked the configuration");
    assert_eq!(lines[1]["path"], path);
}

#[test]
fn level_directives() {
    let config = empty_config("directives");
    let r = run(&[
        "--log-level=warn,skeep::commands=debug",
        "check",
        "--config",
        config.to_str().unwrap(),
    ]);
    assert_eq!(r.code, EXIT_OK);
    let lines = json_lines(&r.stderr);
    assert_eq!(
        lines.len(),
        1,
        "only the command module logs at debug: {}",
        r.stderr
    );
    assert_eq!(lines[0]["message"], "Checked the configuration");
}

#[test]
fn console_format() {
    let config = empty_config("console");
    let r = run(&[
        "--debug",
        "--log-format=console",
        "check",
        "--config",
        config.to_str().unwrap(),
    ]);
    assert_eq!(r.code, EXIT_OK);
    assert!(r.stderr.contains("DEBUG"), "{}", r.stderr);
    assert!(r.stderr.contains("Starting"), "{}", r.stderr);
    assert!(
        !r.stderr.contains('\u{1b}'),
        "no color when stderr is not a terminal"
    );
    assert!(!r.stderr.contains('{'), "{}", r.stderr);
}
