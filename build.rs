//! Embeds the program version as `APP_VERSION`.
//!
//! In order of preference: the `VERSION` environment variable (set by the Dockerfile,
//! where there is no git checkout), `utils/version.sh` (a semver string derived from
//! `git describe`, the same script the Go template uses), then the Cargo.toml version.

use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=VERSION");
    println!("cargo:rerun-if-changed=.git/HEAD");
    println!("cargo:rerun-if-changed=.git/refs");
    println!("cargo:rerun-if-changed=.git/index");
    println!("cargo:rerun-if-changed=utils/version.sh");

    let version = std::env::var("VERSION")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(from_git)
        .unwrap_or_else(|| std::env::var("CARGO_PKG_VERSION").unwrap_or_default());

    println!("cargo:rustc-env=APP_VERSION={}", version.trim());
}

fn from_git() -> Option<String> {
    let output = Command::new("bash").arg("utils/version.sh").output().ok()?;
    if !output.status.success() {
        return None;
    }
    let version = String::from_utf8(output.stdout).ok()?;
    let version = version.trim();
    (!version.is_empty()).then(|| version.to_string())
}
