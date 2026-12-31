//! End-to-end tests of the built binary: process exit codes, real stdout/stderr, signals.

use std::process::Command;

use assert_cmd::assert::OutputAssertExt;
use predicates::prelude::*;

fn bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rust-program"));
    for var in ["LOG_LEVEL", "LOG_FORMAT", "LOG_TARGET", "RUST_LOG"] {
        cmd.env_remove(var);
    }
    cmd
}

#[test]
fn greets_on_stdout() {
    bin()
        .assert()
        .success()
        .stdout("Hello, world!\n")
        .stderr("");
}

#[test]
fn usage_error_exits_2() {
    bin()
        .arg("--bogus")
        .assert()
        .code(2)
        .stdout("")
        .stderr(predicate::str::contains("unexpected argument"));
}

#[test]
fn environment_configures_logging() {
    bin()
        .env("LOG_LEVEL", "debug")
        .env("LOG_TARGET", "ecs")
        .assert()
        .success()
        .stdout("Hello, world!\n")
        .stderr(predicate::str::contains(r#""log.level":"debug""#))
        .stderr(predicate::str::contains(r#""@timestamp":"#));
}

#[test]
fn version_comes_from_the_build() {
    bin()
        .arg("--version")
        .assert()
        .success()
        .stdout(format!("rust-program {}\n", rust_program::VERSION));
}

/// SIGINT cancels the command, which fails, so the exit status is 128+2.
#[cfg(unix)]
#[test]
fn interrupt_exits_130() {
    use std::time::Duration;

    let child = bin()
        .args(["--delay", "30s"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn");
    std::thread::sleep(Duration::from_millis(300));
    let status = Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .expect("kill");
    assert!(status.success());

    let output = child.wait_with_output().expect("wait");
    assert_eq!(output.status.code(), Some(130));
    assert_eq!(output.stdout, b"", "the greeting must not be printed");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("cancelled before greeting"), "{stderr}");
}
