//! Example command. Replace it with your own.

use std::io::Write;
use std::time::Duration;

use anyhow::bail;
use clap::Args;

use super::{Context, Run, RunFuture, parse_duration};

/// Greets someone on stdout.
#[derive(Debug, Clone, Args)]
pub struct HelloArgs {
    /// Who to greet.
    #[arg(default_value = "world")]
    pub name: String,

    /// Wait this long before greeting, e.g. 500ms or 2s. Ctrl-C cancels the wait.
    #[arg(long, value_parser = parse_duration, default_value = "0s")]
    pub delay: Duration,
}

impl HelloArgs {
    async fn greet(&self, ctx: &Context) -> anyhow::Result<()> {
        tracing::debug!(name = %self.name, "Greeting");

        // The pattern for cancellable work: race it against the cancellation token.
        tokio::select! {
            () = ctx.cancel.cancelled() => bail!("cancelled before greeting"),
            () = tokio::time::sleep(self.delay) => {}
        }

        writeln!(ctx.stdout.clone(), "Hello, {}!", self.name)?;
        // Metrics go to whichever backends are on (--statsd, --prometheus, --otlp-metrics).
        crate::stats::count("greetings", 1, &[]);
        Ok(())
    }
}

impl Run for HelloArgs {
    fn name(&self) -> &'static str {
        "hello"
    }

    fn run<'a>(&'a self, ctx: &'a Context) -> RunFuture<'a> {
        Box::pin(self.greet(ctx))
    }
}
