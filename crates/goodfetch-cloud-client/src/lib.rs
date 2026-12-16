#![forbid(unsafe_code)]

use clap::Subcommand;
use goodfetch_core::output::print_error;
use goodfetch_core::{CliContext, CommandOutcome, ExitCode};

/// Goodfetch Cloud subcommands (`login`, `logout`, `whoami`, `auth`, `secret`, `push`, `pull`, `versions`, `api`).
#[derive(Debug, Subcommand)]
pub enum CloudCommand {
    /// Sign in to Goodfetch Cloud.
    Login,
    /// Revoke the active session and remove the local profile.
    Logout,
    /// Print the active Goodfetch Cloud identity and token details.
    Whoami,
    /// Manage saved authentication profiles.
    Auth,
    /// Manage local Secrets in the encrypted vault.
    Secret,
    /// Push a Recipe package to Goodfetch Cloud.
    Push,
    /// Pull a Recipe version from Goodfetch Cloud.
    Pull,
    /// List Recipe versions on Goodfetch Cloud.
    Versions,
    /// Perform an authenticated request against the Goodfetch Cloud API.
    Api,
}

impl CloudCommand {
    /// Returns a stable allow-listed subcommand label for telemetry (never arguments or values).
    pub const fn command_label(&self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::Logout => "logout",
            Self::Whoami => "whoami",
            Self::Auth => "auth",
            Self::Secret => "secret",
            Self::Push => "push",
            Self::Pull => "pull",
            Self::Versions => "versions",
            Self::Api => "api",
        }
    }
}

/// Dispatches a Goodfetch Cloud subcommand.
pub async fn dispatch(command: CloudCommand, ctx: &CliContext) -> CommandOutcome {
    let name = command.command_label();
    let msg = format!("`goodfetch {name}` is not yet implemented in this bootstrap build.");
    print_error(ctx.output, "not_implemented", &msg, ExitCode::General);
    let _ = serde_json::Value::Null;
    CommandOutcome::with_exit(ExitCode::General)
}
