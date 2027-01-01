//! SIGINT/SIGTERM handling and Unix exit statuses.

use std::sync::Arc;
use std::sync::atomic::{AtomicI32, Ordering};

use tokio_util::sync::CancellationToken;

/// Signal numbers. Windows only delivers Ctrl-C, reported as SIGINT.
pub const SIGINT: i32 = 2;
pub const SIGTERM: i32 = 15;

/// Records which signal, if any, interrupted the program.
#[derive(Clone, Default)]
pub struct Watcher {
    received: Arc<AtomicI32>,
}

impl Watcher {
    /// The first signal received, if any.
    #[must_use]
    pub fn received(&self) -> Option<i32> {
        match self.received.load(Ordering::SeqCst) {
            0 => None,
            n => Some(n),
        }
    }
}

/// Starts watching for signals. The first SIGINT/SIGTERM cancels `cancel` so
/// commands can clean up; a second exits immediately with 128+N.
///
/// Must be called from within a Tokio runtime.
#[must_use]
pub fn watch(cancel: CancellationToken) -> Watcher {
    let watcher = Watcher::default();
    let received = watcher.received.clone();
    tokio::spawn(async move {
        let mut signals = match Signals::new() {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "Cannot install signal handlers");
                return;
            }
        };
        let first = signals.next().await;
        received.store(first, Ordering::SeqCst);
        tracing::debug!(
            signal = first,
            "Stopping on signal; send it again to exit immediately"
        );
        cancel.cancel();

        let second = signals.next().await;
        std::process::exit(128 + second);
    });
    watcher
}

/// The exit status to report: 128+N when signal N interrupted a command that then
/// failed (130 for Ctrl-C, 143 for SIGTERM). A command that succeeded anyway keeps 0.
#[must_use]
pub fn exit_status(signal: Option<i32>, code: u8) -> u8 {
    match signal {
        Some(n) if code != crate::EXIT_OK => u8::try_from(128 + n).unwrap_or(code),
        _ => code,
    }
}

#[cfg(unix)]
struct Signals {
    interrupt: tokio::signal::unix::Signal,
    terminate: tokio::signal::unix::Signal,
}

#[cfg(unix)]
impl Signals {
    fn new() -> std::io::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self {
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
        })
    }

    async fn next(&mut self) -> i32 {
        tokio::select! {
            _ = self.interrupt.recv() => SIGINT,
            _ = self.terminate.recv() => SIGTERM,
        }
    }
}

#[cfg(not(unix))]
struct Signals {
    ctrl_c: tokio::signal::windows::CtrlC,
}

#[cfg(not(unix))]
impl Signals {
    fn new() -> std::io::Result<Self> {
        Ok(Self {
            ctrl_c: tokio::signal::windows::ctrl_c()?,
        })
    }

    async fn next(&mut self) -> i32 {
        self.ctrl_c.recv().await;
        SIGINT
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_status_follows_unix_conventions() {
        assert_eq!(exit_status(None, 0), 0);
        assert_eq!(exit_status(None, 1), 1);
        assert_eq!(exit_status(None, 2), 2);
        assert_eq!(exit_status(Some(SIGINT), 1), 130);
        assert_eq!(exit_status(Some(SIGTERM), 1), 143);
        assert_eq!(
            exit_status(Some(SIGTERM), 0),
            0,
            "finished despite the signal"
        );
    }
}
