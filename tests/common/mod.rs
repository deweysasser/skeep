//! Runs the program in-process with captured output.
#![allow(dead_code)] // each test crate uses a different subset

use skeep::App;
use skeep::io::Io;
use tokio_util::sync::CancellationToken;

/// The result of one run: exit code, stdout, stderr.
pub struct Run {
    pub code: u8,
    pub stdout: String,
    pub stderr: String,
}

/// Runs the program with `args` (without the program name).
///
/// The logger is installed for this thread only and the runtime is single-threaded,
/// so tests can run in parallel.
pub fn run(args: &[&str]) -> Run {
    let (io, stdout, stderr) = Io::captured();
    let command_line = std::iter::once("skeep").chain(args.iter().copied());
    let code = match App::new(command_line, io) {
        Err(code) => code,
        Ok(app) => {
            let dispatch = app.dispatch().clone();
            tracing::dispatcher::with_default(&dispatch, || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("runtime")
                    .block_on(app.run(CancellationToken::new()))
            })
        }
    };
    Run {
        code,
        stdout: stdout.contents(),
        stderr: stderr.contents(),
    }
}

/// Parses each stderr line as a JSON object.
pub fn json_lines(stderr: &str) -> Vec<serde_json::Map<String, serde_json::Value>> {
    stderr
        .lines()
        .map(|line| match serde_json::from_str(line) {
            Ok(serde_json::Value::Object(map)) => map,
            other => panic!("not a JSON object: {line:?} ({other:?})"),
        })
        .collect()
}

/// Writes an empty configuration file, which is valid: a proxy that allows nothing.
pub fn empty_config(name: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("skeep-{name}-{}.toml", std::process::id()));
    std::fs::write(&path, "").expect("write config");
    path
}
