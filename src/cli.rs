//! The command line.

use clap::{Parser, Subcommand};

use crate::commands::hello::HelloArgs;
use crate::logging::LoggingArgs;
use crate::stats::StatsArgs;

/// Root of the command line.
///
/// Add commands to [`Command`]. The arguments flattened here are the default command,
/// run when no command is named; remove them once a program has several commands and
/// none is the obvious default. A word matching a command name selects that command.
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
    pub default: HelloArgs,
}

/// Commands. Replace `Hello` with your own.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Say hello (example command: replace with your own).
    Hello(HelloArgs),
}

impl Cli {
    /// The command to run: the one named, or the default.
    #[must_use]
    pub fn command(&self) -> &dyn crate::commands::Run {
        match &self.command {
            Some(Command::Hello(args)) => args,
            None => &self.default,
        }
    }
}
