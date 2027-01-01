//! End-to-end tests of the built binary: process exit codes, real stdout/stderr, signals.

use std::process::Command;

use assert_cmd::assert::OutputAssertExt;
use predicates::prelude::*;

fn bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_skeep"));
    for var in ["LOG_LEVEL", "LOG_FORMAT", "LOG_TARGET", "RUST_LOG"] {
        cmd.env_remove(var);
    }
    cmd
}

/// An empty configuration file: valid, and allows nothing.
fn empty_config(name: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("skeep-bin-{name}-{}.toml", std::process::id()));
    std::fs::write(&path, "[proxy]\nlisten = \"127.0.0.1:0\"\n").expect("write config");
    path
}

#[test]
fn check_reports_on_stdout() {
    bin()
        .arg("check")
        .arg("--config")
        .arg(empty_config("check"))
        .assert()
        .success()
        .stdout(predicate::str::contains(": ok (0 agents"))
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
fn environment_configures_everything() {
    bin()
        .arg("check")
        .env("SKEEP_CONFIG", empty_config("env"))
        .env("LOG_LEVEL", "debug")
        .env("LOG_TARGET", "ecs")
        .assert()
        .success()
        .stdout(predicate::str::contains(": ok"))
        .stderr(predicate::str::contains(r#""log.level":"debug""#))
        .stderr(predicate::str::contains(r#""@timestamp":"#));
}

#[test]
fn version_comes_from_the_build() {
    bin()
        .arg("--version")
        .assert()
        .success()
        .stdout(format!("skeep {}\n", skeep::VERSION));
}

/// SIGINT stops the proxy, which is the proxy doing its job: the exit status is 0.
#[cfg(unix)]
#[test]
fn interrupt_stops_the_proxy_cleanly() {
    use std::time::Duration;

    let dir = std::env::temp_dir().join(format!("skeep-bin-serve-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create dir");
    let config = dir.join("skeep.toml");
    std::fs::write(&config, "[proxy]\nlisten = \"127.0.0.1:0\"\n").expect("write config");

    let child = bin()
        .arg("--config")
        .arg(&config)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn");
    // The CA is written just before the listener opens.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !dir.join("ca.pem").exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_millis(300));
    let status = Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .expect("kill");
    assert!(status.success());

    let output = child.wait_with_output().expect("wait");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    assert!(stderr.contains("Listening"), "{stderr}");
    assert!(stderr.contains("Stopped"), "{stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}
