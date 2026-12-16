#![forbid(unsafe_code)]

pub mod api;
pub mod auth;
pub mod dpop;
pub mod http;
pub mod profiles;
pub mod registry;
pub mod secret;
pub mod token;

use clap::Subcommand;
use goodfetch_core::{CliContext, CommandOutcome};

/// Goodfetch Cloud subcommands (`login`, `logout`, `whoami`, `auth`, `secret`, `push`, `pull`, `versions`, `api`).
#[derive(Debug, Subcommand)]
pub enum CloudCommand {
    /// Sign in to Goodfetch Cloud.
    Login(auth::LoginArgs),
    /// Revoke the active session and remove the local profile.
    Logout(auth::LogoutArgs),
    /// Print the active Goodfetch Cloud identity and token details.
    Whoami(auth::WhoamiArgs),
    /// Manage saved authentication profiles.
    Auth(profiles::AuthArgs),
    /// Manage local Secrets in the encrypted vault.
    Secret(secret::SecretArgs),
    /// Push a Recipe package to Goodfetch Cloud.
    Push(registry::PushArgs),
    /// Pull a Recipe version from Goodfetch Cloud.
    Pull(registry::PullArgs),
    /// List Recipe versions on Goodfetch Cloud.
    Versions(registry::VersionsArgs),
    /// Perform an authenticated request against the Goodfetch Cloud API.
    Api(api::ApiArgs),
}

impl CloudCommand {
    /// Returns a stable allow-listed subcommand label for telemetry (never arguments or values).
    pub const fn command_label(&self) -> &'static str {
        match self {
            Self::Login(_) => "login",
            Self::Logout(_) => "logout",
            Self::Whoami(_) => "whoami",
            Self::Auth(_) => "auth",
            Self::Secret(_) => "secret",
            Self::Push(_) => "push",
            Self::Pull(_) => "pull",
            Self::Versions(_) => "versions",
            Self::Api(_) => "api",
        }
    }
}

/// Dispatches a Goodfetch Cloud subcommand.
pub async fn dispatch(command: CloudCommand, ctx: &CliContext) -> CommandOutcome {
    match command {
        CloudCommand::Login(args) => auth::dispatch_login(args, ctx).await,
        CloudCommand::Logout(args) => auth::dispatch_logout(args, ctx).await,
        CloudCommand::Whoami(args) => auth::dispatch_whoami(args, ctx).await,
        CloudCommand::Auth(args) => profiles::dispatch_auth(args, ctx),
        CloudCommand::Secret(args) => secret::dispatch_secret(args, ctx),
        CloudCommand::Push(args) => registry::dispatch_push(args, ctx).await,
        CloudCommand::Pull(args) => registry::dispatch_pull(args, ctx).await,
        CloudCommand::Versions(args) => registry::dispatch_versions(args, ctx).await,
        CloudCommand::Api(args) => api::dispatch_api(args, ctx).await,
    }
}
