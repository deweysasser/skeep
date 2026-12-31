//! Makes a token for an agent.

use std::io::Write;

use clap::Args;

use super::{Context, Run, RunFuture};
use crate::secret::{TokenHash, generate_token};

/// Prints a new agent token and the hash to put in the configuration file.
///
/// The token is shown this once and stored nowhere. Give it to the agent, and put the
/// hash in the agent's `token_sha256`.
#[derive(Debug, Clone, Args)]
pub struct TokenArgs {}

impl TokenArgs {
    fn generate(ctx: &Context) -> anyhow::Result<()> {
        let token = generate_token()?;
        let hash = TokenHash::of(&token);
        let mut out = ctx.stdout.clone();
        // This is the one place a token is meant to be shown.
        out.write_all(b"token:        ")?;
        out.write_all(token.expose())?;
        writeln!(out, "\ntoken_sha256: {}", hash.to_hex())?;
        crate::stats::count("tokens", 1, &[]);
        Ok(())
    }
}

impl Run for TokenArgs {
    fn name(&self) -> &'static str {
        "token"
    }

    fn run<'a>(&'a self, ctx: &'a Context) -> RunFuture<'a> {
        Box::pin(async move { Self::generate(ctx) })
    }
}
