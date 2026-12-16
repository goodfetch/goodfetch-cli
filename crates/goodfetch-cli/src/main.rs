#![forbid(unsafe_code)]

mod upgrade;

use std::env;
use std::ffi::OsString;
use std::io;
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
    CommandMetrics, EffectivePolicy, TelemetryAction, TelemetryArgs, TelemetryEnv, TelemetryEvent,
    dispatch_telemetry, emit_event, prepare_stdio_session,
};
use secrecy::SecretString;

const CLI_VERSION: &str = env!("CARGO_PKG_VERSION");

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
}

impl TopCommand {
    fn command_label(&self) -> &'static str {
        match self {
            Self::Cloud(cmd) => cmd.command_label(),
            Self::Local(cmd) => cmd.command_label(),
            Self::Telemetry(args) => args.action.command_label(),
            Self::Upgrade(_) => "upgrade",
        }
    }

    fn skips_post_telemetry(&self) -> bool {
        matches!(
            self,
            Self::Telemetry(TelemetryArgs {
                action: TelemetryAction::Disable | TelemetryAction::Log,
            })
        )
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
    let flag_names = extract_flag_names(&raw_args);
    let json_requested = flag_names.iter().any(|f| f == "--json");

    let cli = match Cli::try_parse_from(&raw_args) {
        Ok(parsed) => parsed,
        Err(err) => {
            return match err.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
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
    let skips_post_telemetry = cli.command.skips_post_telemetry();
    let telemetry_env = TelemetryEnv::from_process();

    // Never prompt or send telemetry when running `telemetry disable|log|enable|status`;
    // only prepare interactive prompt / first-run notice for normal commands.
    let session_decision = if matches!(cli.command, TopCommand::Telemetry(_)) {
        prepare_stdio_session(&ctx.paths, &telemetry_env, OutputMode::Json).ok()
    } else {
        prepare_stdio_session(&ctx.paths, &telemetry_env, ctx.output).ok()
    };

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
        let outcome = match cli.command {
            TopCommand::Cloud(cmd) => goodfetch_cloud_client::dispatch(cmd, &ctx).await,
            TopCommand::Local(cmd) => goodfetch_local::dispatch(cmd, &ctx).await,
            TopCommand::Telemetry(args) => dispatch_telemetry(args, &ctx),
            TopCommand::Upgrade(args) => upgrade::dispatch_upgrade(args, &ctx).await,
        };

        if !skips_post_telemetry
            && let Some(decision) = session_decision
            && decision.policy != EffectivePolicy::Disabled
        {
            let mut flags = flag_names;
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
            let stderr = io::stderr();
            let mut err_lock = stderr.lock();
            emit_event(
                decision.policy,
                &event,
                telemetry_env.collector_endpoint(),
                &mut err_lock,
            )
            .await;
        }

        outcome
    });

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

/// Extracts strictly flag names (`--json`, `-V`, etc.) without flag values or positional args.
fn extract_flag_names(args: &[OsString]) -> Vec<String> {
    let mut flags = Vec::new();
    for arg in args.iter().skip(1) {
        let Some(text) = arg.to_str() else {
            continue;
        };
        if text == "--" {
            break;
        }
        if text.starts_with("--") && text.len() > 2 {
            let name = text.split_once('=').map_or(text, |(k, _)| k);
            flags.push(name.to_owned());
        } else if text.starts_with('-') && text.len() == 2 {
            flags.push(text.to_owned());
        }
    }
    flags.sort();
    flags.dedup();
    flags
}
