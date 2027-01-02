//! The command line.

use clap::{Parser, Subcommand};

use crate::commands::admin::{
    AgentArgs, AuditArgs, LogArgs, ProvisionerArgs, ProxyAddressArgs, RuleArgs, SecretArgs,
    StatusArgs, UiArgs, UserArgs,
};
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
    /// Make a token for an agent defined in the configuration file.
    Token(TokenArgs),
    /// Show what the running proxy is and holds.
    Status(StatusArgs),
    /// Show or set the address agents are told to reach the proxy at.
    ProxyAddress(ProxyAddressArgs),
    /// Print a link that opens the web UI already signed in.
    Ui(UiArgs),
    /// Manage agents through the API.
    Agent(AgentArgs),
    /// Manage provisioner tokens, which make clones of agents, through the API.
    Provisioner(ProvisionerArgs),
    /// Manage secrets through the API.
    Secret(SecretArgs),
    /// Manage network rules through the API.
    Rule(RuleArgs),
    /// Manage the people who sign in, through the API.
    User(UserArgs),
    /// Show what the proxy has just done.
    Log(LogArgs),
    /// Show management changes.
    Audit(AuditArgs),
}

impl Cli {
    /// The command to run: the one named, or the default.
    #[must_use]
    pub fn command(&self) -> &dyn crate::commands::Run {
        match &self.command {
            Some(Command::Serve(args)) => args,
            Some(Command::Check(args)) => args,
            Some(Command::Token(args)) => args,
            Some(Command::Status(args)) => args,
            Some(Command::ProxyAddress(args)) => args,
            Some(Command::Ui(args)) => args,
            Some(Command::Agent(args)) => args,
            Some(Command::Provisioner(args)) => args,
            Some(Command::Secret(args)) => args,
            Some(Command::Rule(args)) => args,
            Some(Command::User(args)) => args,
            Some(Command::Log(args)) => args,
            Some(Command::Audit(args)) => args,
            None => &self.default,
        }
    }
}
