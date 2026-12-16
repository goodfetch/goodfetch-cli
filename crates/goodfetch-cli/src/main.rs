#![forbid(unsafe_code)]

mod upgrade;

use std::env;
use std::ffi::OsString;
use std::path::PathBuf;
use std::process;
use std::time::Instant;

use clap::error::ErrorKind;
use clap::{Parser, Subcommand, ValueEnum};
use goodfetch_core::output::print_error;
use goodfetch_core::{
    CliContext, CommandOutcome, ConfigPaths, CredentialStoreMode, ExitCode, OutputMode,
};
use goodfetch_telemetry::{
    CommandMetrics, EffectivePolicy, TelemetryArgs, TelemetryEnv, TelemetryEvent,
    dispatch_event_nonblocking, dispatch_telemetry, prepare_stdio_session,
    run_detached_sender_from_stdin,
};
use secrecy::SecretString;

const CLI_VERSION: &str = env!("CARGO_PKG_VERSION");
const INTERNAL_TELEMETRY_SEND_SUBCOMMAND: &str = "__telemetry-send";

/// Top-level Goodfetch CLI arguments.
#[derive(Debug, Parser)]
#[command(
    name = "goodfetch",
    version = CLI_VERSION,
    about = "Standalone command-line interface for Goodfetch",
    disable_help_subcommand = true
)]
struct Cli {
    /// Emit strictly valid JSON on stdout; route all human text, notices, and logs to stderr.
    #[arg(long, global = true)]
    json: bool,

    /// Credential store backend for the encrypted local vault.
    #[arg(long, global = true, value_enum, default_value_t = CredentialStoreArg::Auto)]
    credential_store: CredentialStoreArg,

    /// Path to an age identity keyfile used when `--credential-store age` (or auto fallback) is active.
    #[arg(long, global = true)]
    age_identity: Option<PathBuf>,

    /// Named Cloud profile to target for Cloud commands.
    #[arg(long, global = true)]
    profile: Option<String>,

    /// Direct Goodfetch Cloud token (`gft_...`) for non-interactive use.
    #[arg(long, global = true)]
    token: Option<String>,

    #[command(subcommand)]
    command: TopCommand,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CredentialStoreArg {
    Auto,
    Keychain,
    Age,
    File,
}

impl From<CredentialStoreArg> for CredentialStoreMode {
    fn from(arg: CredentialStoreArg) -> Self {
        match arg {
            CredentialStoreArg::Auto => Self::Auto,
            CredentialStoreArg::Keychain => Self::Keychain,
            CredentialStoreArg::Age => Self::Age,
            CredentialStoreArg::File => Self::File,
        }
    }
}

#[derive(Debug, Subcommand)]
enum TopCommand {
    #[command(flatten)]
    Cloud(goodfetch_cloud_client::CloudCommand),
    #[command(flatten)]
    Local(goodfetch_local::LocalCommand),
    /// Inspect or configure anonymous CLI telemetry.
    Telemetry(TelemetryArgs),
    /// Upgrade the standalone `goodfetch` binary with SHA-256 verification.
    Upgrade(upgrade::UpgradeArgs),
    /// Internal detached telemetry event sender invoked by the parent CLI process.
    #[command(name = INTERNAL_TELEMETRY_SEND_SUBCOMMAND, hide = true)]
    TelemetrySend,
}

impl TopCommand {
    fn command_label(&self) -> &'static str {
        match self {
            Self::Cloud(cmd) => cmd.command_label(),
            Self::Local(cmd) => cmd.command_label(),
            Self::Telemetry(args) => args.action.command_label(),
            Self::Upgrade(_) => "upgrade",
            Self::TelemetrySend => INTERNAL_TELEMETRY_SEND_SUBCOMMAND,
        }
    }

    fn skips_telemetry(&self) -> bool {
        matches!(self, Self::Telemetry(_) | Self::TelemetrySend)
    }
}

fn main() -> process::ExitCode {
    let raw_args: Vec<OsString> = env::args_os().collect();

    // Synchronous `< 5 ms` cold fast path for `--version` / `-V` (optionally with `--json`).
    // Executes before Tokio runtime startup, clap parsing, config I/O, or keychain access.
    if let Some(code) = try_fast_version(&raw_args) {
        return code.into();
    }

    let started = Instant::now();
    let json_requested = has_json_flag(&raw_args);

    let cli = match Cli::try_parse_from(&raw_args) {
        Ok(parsed) => parsed,
        Err(err) => {
            return match err.kind() {
                ErrorKind::DisplayVersion => {
                    if json_requested {
                        println!("{{\"version\":\"{CLI_VERSION}\"}}");
                    } else {
                        let _ = err.print();
                    }
                    ExitCode::Success.into()
                }
                ErrorKind::DisplayHelp => {
                    let _ = err.print();
                    ExitCode::Success.into()
                }
                _ => {
                    if json_requested {
                        print_error(
                            OutputMode::Json,
                            "invalid_arguments",
                            err.to_string().trim(),
                            ExitCode::InvalidInput,
                        );
                    } else {
                        let _ = err.print();
                    }
                    ExitCode::InvalidInput.into()
                }
            };
        }
    };

    if matches!(cli.command, TopCommand::TelemetrySend) {
        if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            rt.block_on(run_detached_sender_from_stdin());
        }
        return ExitCode::Success.into();
    }

    let output = if cli.json {
        OutputMode::Json
    } else {
        OutputMode::Human
    };

    let paths = match ConfigPaths::resolve() {
        Ok(paths) => paths,
        Err(err) => {
            print_error(
                output,
                "config_path_error",
                &err.to_string(),
                ExitCode::General,
            );
            return ExitCode::General.into();
        }
    };

    let age_identity = cli.age_identity.or_else(|| {
        env::var_os(goodfetch_vault::AGE_IDENTITY_ENV)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });

    let ctx = CliContext::new(
        paths,
        output,
        cli.credential_store.into(),
        age_identity,
        cli.profile,
        cli.token.map(SecretString::from),
        CLI_VERSION,
    );

    let command_label = cli.command.command_label();
    let skips_telemetry = cli.command.skips_telemetry();

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            print_error(
                ctx.output,
                "runtime_error",
                &format!("failed to start async runtime: {err}"),
                ExitCode::General,
            );
            return ExitCode::General.into();
        }
    };

    let outcome: CommandOutcome = runtime.block_on(async {
        match cli.command {
            TopCommand::Cloud(cmd) => goodfetch_cloud_client::dispatch(cmd, &ctx).await,
            TopCommand::Local(cmd) => goodfetch_local::dispatch(cmd, &ctx).await,
            TopCommand::Telemetry(args) => dispatch_telemetry(args, &ctx),
            TopCommand::Upgrade(args) => upgrade::dispatch_upgrade(args, &ctx).await,
            TopCommand::TelemetrySend => CommandOutcome::ok(),
        }
    });

    // Resolve telemetry consent AFTER subcommand dispatch so user-initiated HTTP calls
    // (such as login or upgrade) can organically record `X-Goodfetch-Telemetry-Mode` first
    // and subcommands never contend with telemetry for stdin. Never prompt or emit on `telemetry *`.
    if !skips_telemetry {
        let telemetry_env = TelemetryEnv::from_process();
        if let Ok(decision) = prepare_stdio_session(&ctx.paths, &telemetry_env, ctx.output)
            && decision.policy != EffectivePolicy::Disabled
        {
            let mut flags = Vec::new();
            if cli.json {
                flags.push("--json".to_owned());
            }
            flags.extend(outcome.flags.iter().cloned());
            let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            let event = TelemetryEvent::from_metrics(
                CLI_VERSION,
                CommandMetrics {
                    command: command_label.to_owned(),
                    flags,
                    runtime_kind: outcome.runtime_kind.clone(),
                    exit_code: outcome.exit_code.as_i32(),
                    duration_ms,
                },
                &telemetry_env,
                decision.install_id,
            );
            runtime.block_on(dispatch_event_nonblocking(
                decision.policy,
                &event,
                telemetry_env.collector_endpoint(),
                INTERNAL_TELEMETRY_SEND_SUBCOMMAND,
            ));
        }
    }

    runtime.shutdown_background();
    outcome.exit_code.into()
}

/// Handles `--version` / `-V` (with optional `--json`) synchronously before Tokio or clap init.
fn try_fast_version(args: &[OsString]) -> Option<ExitCode> {
    let tail = args.get(1..)?;
    let mut saw_version = false;
    let mut saw_json = false;
    for arg in tail {
        let text = arg.to_str()?;
        match text {
            "--version" | "-V" => saw_version = true,
            "--json" => saw_json = true,
            _ => return None,
        }
    }
    if !saw_version {
        return None;
    }
    if saw_json {
        println!("{{\"version\":\"{CLI_VERSION}\"}}");
    } else {
        println!("goodfetch {CLI_VERSION}");
    }
    Some(ExitCode::Success)
}

/// Checks whether `--json` appears before `--` for formatting pre-clap parse/version output.
fn has_json_flag(args: &[OsString]) -> bool {
    for arg in args.iter().skip(1) {
        let Some(text) = arg.to_str() else {
            continue;
        };
        if text == "--" {
            break;
        }
        if text == "--json" {
            return true;
        }
    }
    false
}
