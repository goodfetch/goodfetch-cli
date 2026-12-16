#![forbid(unsafe_code)]

use clap::{Args, Subcommand};
use goodfetch_core::output::print_error;
use goodfetch_core::{CliContext, CommandOutcome, ExitCode};

/// Local Recipe workflow subcommands (`run`, `actor`, `init`, `validate`, `doctor`, `help`).
#[derive(Debug, Subcommand)]
pub enum LocalCommand {
    /// Run a Recipe locally on the host or inside a container.
    Run,
    /// Interact with local `--cloud-sim` Actor storage helpers.
    Actor,
    /// Scaffold a new Recipe from a starter template.
    Init,
    /// Validate Recipe manifests, schemas, ignore rules, and tree digest offline.
    Validate,
    /// Inspect local toolchain, runtime, and credential-store health.
    Doctor,
    /// Show CLI usage help or print the offline agent skill (`--skill`).
    Help(HelpArgs),
}

/// Arguments for `goodfetch help`.
#[derive(Debug, Args)]
pub struct HelpArgs {
    /// Print the bundled offline agent skill document.
    #[arg(long)]
    pub skill: bool,
}

impl LocalCommand {
    /// Returns a stable allow-listed subcommand label for telemetry (never arguments or values).
    pub const fn command_label(&self) -> &'static str {
        match self {
            Self::Run => "run",
            Self::Actor => "actor",
            Self::Init => "init",
            Self::Validate => "validate",
            Self::Doctor => "doctor",
            Self::Help(_) => "help",
        }
    }
}

/// Dispatches a local Goodfetch CLI subcommand.
pub async fn dispatch(command: LocalCommand, ctx: &CliContext) -> CommandOutcome {
    let name = command.command_label();
    let msg = format!("`goodfetch {name}` is not yet implemented in this bootstrap build.");
    print_error(ctx.output, "not_implemented", &msg, ExitCode::General);
    let mut outcome = CommandOutcome::with_exit(ExitCode::General);
    if matches!(command, LocalCommand::Help(HelpArgs { skill: true })) {
        outcome = outcome.with_flag("--skill");
    }
    outcome
}
