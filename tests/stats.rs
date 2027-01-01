//! Metrics flags and environment variables, through the built binary.

use std::net::{TcpListener, UdpSocket};
use std::process::Command;
use std::time::Duration;

use assert_cmd::assert::OutputAssertExt;
use predicates::prelude::*;

fn bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_skeep"));
    for var in [
        "LOG_LEVEL",
        "LOG_FORMAT",
        "LOG_TARGET",
        "RUST_LOG",
        "STATSD_ADDR",
        "PROMETHEUS_LISTEN",
        "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
        "STATS_PREFIX",
    ] {
        cmd.env_remove(var);
    }
    cmd
}

fn statsd_server() -> (UdpSocket, String) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let addr = socket.local_addr().unwrap().to_string();
    (socket, addr)
}

fn next(socket: &UdpSocket) -> String {
    let mut buf = vec![0u8; 65536];
    let n = socket.recv(&mut buf).expect("statsd packet");
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

#[test]
fn statsd_flag() {
    let (socket, addr) = statsd_server();
    bin()
        .args([&format!("--statsd={addr}"), "token"])
        .assert()
        .success()
        .stdout(predicate::str::contains("token_sha256: "));
    // The prefix defaults to the program name; the program flushes before exiting.
    assert_eq!(next(&socket), "skeep.tokens:1|c");
}

#[test]
fn statsd_environment() {
    let (socket, addr) = statsd_server();
    bin()
        .env("STATSD_ADDR", &addr)
        .env("STATS_PREFIX", "svc")
        .arg("token")
        .assert()
        .success();
    assert_eq!(next(&socket), "svc.tokens:1|c");
}

#[test]
fn start_failure_exits_1_before_the_command() {
    let busy = TcpListener::bind("127.0.0.1:0").unwrap();
    bin()
        .args([
            "--log-format",
            "json",
            &format!("--prometheus={}", busy.local_addr().unwrap()),
        ])
        .assert()
        .code(1)
        .stdout("")
        .stderr(predicate::str::contains("Starting metrics failed"));

    bin()
        .args(["--otlp-metrics=localhost:4318"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("not an http(s) URL"));
}

#[test]
fn bare_switches_use_conventional_addresses() {
    // A free port for Prometheus via the env var; --statsd bare goes to localhost:8125,
    // where nothing may listen: UDP sends never fail.
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    bin()
        .args(["--statsd", "-d", "--log-format", "json", "token"])
        .env("PROMETHEUS_LISTEN", port.to_string())
        .assert()
        .success()
        .stderr(predicate::str::contains(format!(":{port}\"")));

    bin()
        .args(["--prometheus", "token"]) // bare: then "token" is still the command
        .env("STATSD_ADDR", "false")
        .args(["--stats-prefix=x"])
        .assert()
        .success()
        .stdout(predicate::str::contains("token_sha256: "));
}
