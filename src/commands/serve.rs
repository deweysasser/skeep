//! Runs the proxy.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context as _;
use clap::Args;
use tokio::net::TcpListener;

use super::{Context, Run, RunFuture};
use crate::ca::Authority;
use crate::config::Config;
use crate::manage::Manage;
use crate::proxy::Proxy;
use crate::store::Store;

/// Runs the proxy until interrupted.
#[derive(Debug, Clone, Args)]
pub struct ServeArgs {
    /// Configuration file.
    #[arg(long, short, env = "SKEEP_CONFIG", default_value = "skeep.toml")]
    pub config: PathBuf,
}

impl ServeArgs {
    async fn serve(&self, ctx: &Context) -> anyhow::Result<()> {
        let config = Config::load(&self.config)?;
        let ca = Authority::load_or_create(&config.ca_cert, &config.ca_key)?;

        // With a store, the policy is what the store holds, and the API changes it.
        let store = config
            .store
            .as_ref()
            .map(|c| Store::open(&c.dir).map(|store| (store, c.listen, c.oidc.clone())))
            .transpose()?;
        let policy = match &store {
            Some((store, _, _)) => store
                .policy()
                .context("the store holds an invalid policy")?,
            None => config.policy,
        };
        let (agents, rules) = (policy.agent_count(), policy.rule_count());
        let mut proxy = Proxy::new(policy, ca, &config.extra_ca, config.max_connections)?;

        let listener = TcpListener::bind(config.listen)
            .await
            .with_context(|| format!("cannot listen on {}", config.listen))?;
        let address = listener.local_addr()?;

        let manage = match store {
            Some((mut store, listen, oidc)) => {
                let listener = TcpListener::bind(listen)
                    .await
                    .with_context(|| format!("cannot listen on {listen}"))?;
                let manage_address = listener.local_addr()?;
                proxy.refuse_management(manage_address);
                tracing::info!(
                    address = %manage_address,
                    token_file = %store.admin_token_path().display(),
                    "Managing"
                );
                let oidc = oidc.map(crate::oidc::Oidc::new).transpose()?;
                if let Some(oidc) = &oidc {
                    store.pin_issuer(&oidc.settings().issuer)?;
                    // Someone taken off the administrators' list keeps nothing only
                    // an administrator may set, whether or not they sign in again.
                    if let Some(policy) = store.demote_unless(&|u| oidc.still_admin(u))? {
                        proxy.shared().set_policy(policy);
                    }
                    tracing::info!(issuer = %oidc.settings().issuer, "People sign in with OIDC");
                }
                let manage = Arc::new(Manage::new(
                    store,
                    proxy.shared(),
                    address,
                    proxy.ca_pem(),
                    oidc,
                ));
                Some(tokio::spawn(manage.serve(listener, ctx.cancel.clone())))
            }
            None => None,
        };

        tracing::info!(
            address = %address,
            ca = %config.ca_cert.display(),
            agents,
            rules,
            "Listening"
        );
        Arc::new(proxy).serve(listener, ctx.cancel.clone()).await;
        if let Some(manage) = manage {
            let _ = manage.await;
        }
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
