#![forbid(unsafe_code)]

pub mod actor;
pub mod cloud_sim;
pub mod container;
pub mod doctor;
pub mod field_rules;
pub mod init;
pub mod manifest;
pub mod proxy;
pub mod run;
pub mod secrets;
pub mod skill;
pub mod step_list;
pub mod storage;
pub mod validate;

use clap::Subcommand;
use goodfetch_core::{CliContext, CommandOutcome};

pub use actor::ActorArgs;
pub use doctor::DoctorArgs;
pub use init::InitArgs;
pub use run::RunArgs;
pub use skill::HelpArgs;
pub use validate::ValidateArgs;

/// Local Recipe workflow subcommands (`run`, `actor`, `init`, `validate`, `doctor`, `help`).
#[derive(Debug, Subcommand)]
pub enum LocalCommand {
    /// Run a Recipe locally on the host or inside a container.
    Run(RunArgs),
    /// Interact with local `./storage/` or live `--cloud-sim` Actor storage helpers.
    Actor(ActorArgs),
    /// Scaffold a new Recipe from an offline Starter template.
    Init(InitArgs),
    /// Validate Recipe manifests, schemas, ignore rules, and tree digest offline.
    Validate(ValidateArgs),
    /// Inspect local toolchain, runtime, engine-binary, and credential-store health.
    Doctor(DoctorArgs),
    /// Show CLI usage help or print the bundled offline agent skill (`--skill`).
    Help(HelpArgs),
}

impl LocalCommand {
    /// Returns a stable allow-listed subcommand label for telemetry (never arguments or values).
    pub const fn command_label(&self) -> &'static str {
        match self {
            Self::Run(_) => "run",
            Self::Actor(_) => "actor",
            Self::Init(_) => "init",
            Self::Validate(_) => "validate",
            Self::Doctor(_) => "doctor",
            Self::Help(_) => "help",
        }
    }
}

/// Dispatches a local Goodfetch CLI subcommand.
pub async fn dispatch(command: LocalCommand, ctx: &CliContext) -> CommandOutcome {
    match command {
        LocalCommand::Run(args) => run::dispatch_run(args, ctx).await,
        LocalCommand::Actor(args) => actor::dispatch_actor(args, ctx).await,
        LocalCommand::Init(args) => init::dispatch_init(args, ctx),
        LocalCommand::Validate(args) => validate::dispatch_validate(args, ctx),
        LocalCommand::Doctor(args) => doctor::dispatch_doctor(args, ctx),
        LocalCommand::Help(args) => skill::dispatch_help(args, ctx),
    }
}
