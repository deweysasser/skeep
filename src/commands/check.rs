//! Checks a configuration file without starting anything.

use std::io::Write;
use std::path::PathBuf;

use clap::Args;

use super::{Context, Run, RunFuture};
use crate::config::Config;

/// Checks the configuration file and says what it defines.
#[derive(Debug, Clone, Args)]
pub struct CheckArgs {
    /// Configuration file.
    #[arg(long, short, env = "SKEEP_CONFIG", default_value = "skeep.toml")]
    pub config: PathBuf,
}

impl CheckArgs {
    fn check(&self, ctx: &Context) -> anyhow::Result<()> {
        let config = Config::load(&self.config)?;
        tracing::debug!(path = %self.config.display(), "Checked the configuration");
        writeln!(
            ctx.stdout.clone(),
            "{}: ok ({} agents, {} rules, listening on {})",
            self.config.display(),
            config.policy.agent_count(),
            config.policy.rule_count(),
            config.listen
        )?;
        Ok(())
    }
}

impl Run for CheckArgs {
    fn name(&self) -> &'static str {
        "check"
    }

    fn run<'a>(&'a self, ctx: &'a Context) -> RunFuture<'a> {
        Box::pin(async move { self.check(ctx) })
    }
}
