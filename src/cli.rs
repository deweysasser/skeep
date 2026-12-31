//! The command line.

use clap::{Parser, Subcommand};

use crate::commands::check::CheckArgs;
use crate::commands::serve::ServeArgs;
use crate::commands::token::TokenArgs;
use crate::logging::LoggingArgs;
use crate::stats::StatsArgs;

/// Root of the command line.
///
/// The arguments flattened here are the default command, `serve`, run when no command
/// is named. A word matching a command name selects that command.
#[derive(Debug, Parser)]
#[command(
    version = crate::VERSION,
    bin_name = env!("CARGO_PKG_NAME"),
    about = env!("CARGO_PKG_DESCRIPTION"),
    long_about = None
)]
pub struct Cli {
    #[command(flatten)]
    pub logging: LoggingArgs,

    #[command(flatten)]
    pub stats: StatsArgs,

    #[command(subcommand)]
    pub command: Option<Command>,

    #[command(flatten)]
    pub default: ServeArgs,
}

/// Commands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the proxy (the default).
    Serve(ServeArgs),
    /// Check the configuration file.
    Check(CheckArgs),
    /// Make a token for an agent.
    Token(TokenArgs),
}

impl Cli {
    /// The command to run: the one named, or the default.
    #[must_use]
    pub fn command(&self) -> &dyn crate::commands::Run {
        match &self.command {
            Some(Command::Serve(args)) => args,
            Some(Command::Check(args)) => args,
            Some(Command::Token(args)) => args,
            None => &self.default,
        }
    }
}
