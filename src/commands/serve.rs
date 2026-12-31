//! Runs the proxy.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context as _;
use clap::Args;
use tokio::net::TcpListener;

use super::{Context, Run, RunFuture};
use crate::ca::Authority;
use crate::config::Config;
use crate::proxy::Proxy;

/// Runs the proxy until interrupted.
#[derive(Debug, Clone, Args)]
pub struct ServeArgs {
    /// Configuration file.
    #[arg(long, short, env = "SIMP_CONFIG", default_value = "simp.toml")]
    pub config: PathBuf,
}

impl ServeArgs {
    async fn serve(&self, ctx: &Context) -> anyhow::Result<()> {
        let config = Config::load(&self.config)?;
        let ca = Authority::load_or_create(&config.ca_cert, &config.ca_key)?;
        let (agents, rules) = (config.policy.agent_count(), config.policy.rule_count());
        let proxy = Arc::new(Proxy::new(
            config.policy,
            ca,
            &config.extra_ca,
            config.max_connections,
        )?);
        let listener = TcpListener::bind(config.listen)
            .await
            .with_context(|| format!("cannot listen on {}", config.listen))?;
        tracing::info!(
            address = %listener.local_addr()?,
            ca = %config.ca_cert.display(),
            agents,
            rules,
            "Listening"
        );
        proxy.serve(listener, ctx.cancel.clone()).await;
        tracing::info!("Stopped");
        Ok(())
    }
}

impl Run for ServeArgs {
    fn name(&self) -> &'static str {
        "serve"
    }

    fn run<'a>(&'a self, ctx: &'a Context) -> RunFuture<'a> {
        Box::pin(self.serve(ctx))
    }
}
