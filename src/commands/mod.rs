//! Commands. Each implements [`Run`].

pub mod admin;
pub mod check;
pub mod serve;
pub mod token;

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use tokio_util::sync::CancellationToken;

use crate::io::Output;

/// Parses a duration flag: `500ms`, `2s`, `1m30s`, `1h` or ISO 8601 (`PT2S`).
///
/// Use it as `#[arg(value_parser = parse_duration)]` on a `Duration` field.
///
/// # Errors
///
/// Returns a message for clap when the value is not a duration or is negative.
pub fn parse_duration(s: &str) -> Result<Duration, String> {
    let d: jiff::SignedDuration = s.parse().map_err(|e| format!("{e}"))?;
    Duration::try_from(d).map_err(|_| format!("{s:?} must not be negative"))
}

/// What a command gets to work with.
pub struct Context {
    /// Program output. Logs go to stderr through `tracing`.
    pub stdout: Output,
    /// Cancelled on SIGINT/SIGTERM. Long-running work should `select!` on
    /// `cancel.cancelled()` and stop promptly.
    pub cancel: CancellationToken,
}

/// The future a command's `run` returns.
pub type RunFuture<'a> = Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send + 'a>>;

/// A runnable command.
pub trait Run: Send + Sync {
    /// Name shown in logs.
    fn name(&self) -> &'static str;

    /// Runs the command.
    fn run<'a>(&'a self, ctx: &'a Context) -> RunFuture<'a>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_duration_accepts_friendly_and_iso_forms() {
        assert_eq!(parse_duration("500ms"), Ok(Duration::from_millis(500)));
        assert_eq!(parse_duration("2s"), Ok(Duration::from_secs(2)));
        assert_eq!(parse_duration("1m30s"), Ok(Duration::from_secs(90)));
        assert_eq!(parse_duration("1h"), Ok(Duration::from_secs(3600)));
        assert_eq!(parse_duration("PT2S"), Ok(Duration::from_secs(2)));
        assert_eq!(parse_duration("0s"), Ok(Duration::ZERO));
        assert!(parse_duration("-1s").is_err());
        assert!(parse_duration("soon").is_err());
    }
}
