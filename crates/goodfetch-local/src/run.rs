use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::{self, BufRead, BufReader, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use clap::{ArgAction, Args};
use goodfetch_core::output::{print_error, print_json};
use goodfetch_core::paths::write_atomic;
use goodfetch_core::{CliContext, CommandOutcome, ExitCode, OutputMode};
use goodfetch_vault::VaultError;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use tempfile::{NamedTempFile, TempDir};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader as TokioBufReader};
use tokio::process::{Child, Command};
use tokio::sync::mpsc;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::cloud_sim::{CloudSimError, CloudSimServer};
use crate::container::{
    CloudCostEstimate, ContainerEngine, ContainerError, ContainerRunSpec,
    DEFAULT_CONTAINER_MEMORY_MIB, PreparedContainerBuild, build_container_run_args,
    derive_local_image_tag, estimate_cloud_cost, prepare_container_build,
    rewrite_loopback_url_for_container, validate_container_limits,
};
use crate::field_rules::{DataQualitySummary, QualityCompileError, QualityEvaluator};
use crate::manifest::{
    INPUT_SCHEMA_FILE, OutputLayout, Product, RECIPE_MANIFEST_FILE, RuntimeLanguage,
    SplitManifests, StopSignal, format_manifest_issues, load_manifest_files,
    validate_recipe_manifests,
};
use crate::proxy::{LocalProxyBridge, ProxyError, ResolvedProxyConfig, resolve_proxy_config};
use crate::secrets::{
    GOODFETCH_CLOUD_TOKEN_ENV, SecretMasker, SecretResolutionError, SecretResolutionOptions,
    build_child_env, get_env_var, is_stripped_env_key, resolve_secrets, sanitize_host_env,
};
use crate::step_list::{
    STEPS_ENTRY_FILE, StepListDriftFailure, StepListError, StepListRunContext,
    check_raw_format_major, is_step_list, run_step_list, validate_step_list,
};
use crate::storage::{CRAWLEE_METADATA_FILE, prepare_storage as storage_prepare_storage};

/// Maximum bytes retained in memory when `StreamTarget::CaptureOnly` is active (10 MiB).
const MAX_CAPTURED_LOG_BYTES: usize = 10 * 1024 * 1024;

/// Maximum bytes accepted from implicit piped stdin (16 MiB).
const MAX_PIPED_STDIN_BYTES: usize = 16 * 1024 * 1024;

/// Default bounded probe duration for implicit non-blocking piped stdin.
const DEFAULT_STDIN_PROBE_TIMEOUT: Duration = Duration::from_millis(50);

/// Default grace period after `--timeout` before force-killing child process groups.
const DEFAULT_TIMEOUT_GRACE: Duration = Duration::from_secs(2);

/// Default grace period on interactive `SIGINT`/`SIGTERM` (including `--cloud-sim` `persistState` rehearsal).
const DEFAULT_INTERRUPT_GRACE: Duration = Duration::from_secs(30);

/// Bound on awaiting piped stdout/stderr drain tasks after process termination.
const PIPE_DRAIN_BOUND: Duration = Duration::from_millis(500);

/// Default startup timeout for an ephemeral loopback Collie/Foxhound daemon.
const EPHEMERAL_DAEMON_READY_TIMEOUT: Duration = Duration::from_secs(5);

/// CLI arguments for `goodfetch run`.
#[derive(Debug, Clone, Args)]
pub struct RunArgs {
    /// Recipe directory to execute (defaults to current working directory).
    pub dir: Option<PathBuf>,

    /// Build and run the Recipe inside Docker from the host CLI (never mounts docker.sock).
    #[arg(long, conflicts_with = "podman")]
    pub docker: bool,

    /// Build and run the Recipe inside Podman from the host CLI (never mounts podman.sock).
    #[arg(long, conflicts_with = "docker")]
    pub podman: bool,

    /// Bind-mount the Recipe directory into the container working directory for iterative development.
    #[arg(long)]
    pub dev: bool,

    /// Expose a debug port bound strictly to `127.0.0.1` (defaults to port 9229).
    #[arg(long, num_args = 0..=1, default_missing_value = "9229", value_name = "PORT")]
    pub debug: Option<u16>,

    /// Container memory limit in MiB (overrides `[run].memory_mib`).
    #[arg(long, value_name = "MIB")]
    pub memory: Option<u32>,

    /// Container CPU limit (e.g. `1.5`).
    #[arg(long, value_name = "CPUS")]
    pub cpus: Option<f64>,

    /// Maximum run duration in seconds (overrides `[run].max_duration_seconds`).
    #[arg(long, value_name = "SECONDS")]
    pub timeout: Option<u64>,

    /// Opt-in local BYO proxy profile name (starts a loopback zero-TLS-termination proxy bridge).
    #[arg(long, value_name = "PROFILE")]
    pub proxy: Option<String>,

    /// Run browser automation headed instead of headless.
    #[arg(long)]
    pub headed: bool,

    /// Start a local loopback Cloud storage simulator (`127.0.0.1`) with an ephemeral Run token.
    #[arg(long)]
    pub cloud_sim: bool,

    /// Inline JSON input payload (passed via temporary file without overwriting `INPUT.json`).
    #[arg(long, value_name = "JSON", conflicts_with = "input_file")]
    pub input: Option<String>,

    /// Path to a JSON input file, or `-` to read JSON input from stdin (non-clobbering).
    #[arg(long, value_name = "PATH", conflicts_with = "input")]
    pub input_file: Option<PathBuf>,

    /// Path to a `.env` file providing additional variables and Secrets.
    #[arg(long, value_name = "PATH")]
    pub env_file: Option<PathBuf>,

    /// Purge `./storage` (datasets, queues, non-input KVS) before running (default: true, preserves `INPUT.json`).
    #[arg(long, action = ArgAction::SetTrue, overrides_with = "no_purge")]
    pub purge: bool,

    /// Retain prior `./storage` state across runs instead of purging before execution.
    #[arg(long = "no-purge", action = ArgAction::SetTrue, overrides_with = "purge")]
    pub no_purge: bool,

    /// Forward `GOODFETCH_CLOUD_TOKEN` into the child process environment (stripped by default).
    #[arg(long)]
    pub pass_token: bool,

    /// Continue running even if one or more declared Secrets are missing locally.
    #[arg(long)]
    pub allow_missing_secrets: bool,

    /// Additional arguments forwarded to the Recipe program after `--`.
    #[arg(last = true)]
    pub extra_args: Vec<String>,
}

impl RunArgs {
    /// Effective purge setting (`true` by default unless `--no-purge` was passed).
    pub const fn should_purge(&self) -> bool {
        !self.no_purge
    }

    pub const fn container_engine(&self) -> Option<ContainerEngine> {
        if self.docker {
            Some(ContainerEngine::Docker)
        } else if self.podman {
            Some(ContainerEngine::Podman)
        } else {
            None
        }
    }
}

/// Structured errors returned by `goodfetch run`.
#[derive(Debug, Error)]
pub enum RunError {
    #[error("recipe directory `{0}` does not exist")]
    DirectoryNotFound(PathBuf),
    #[error("manifest validation failed: {0}")]
    InvalidManifest(String),
    #[error(transparent)]
    StepList(#[from] StepListError),
    #[error("invalid run input: {0}")]
    InvalidInput(String),
    #[error("failed to read input file `{path}`: {source}")]
    InputFileIo {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error(transparent)]
    Secrets(#[from] SecretResolutionError),
    #[error(transparent)]
    Proxy(#[from] ProxyError),
    #[error(transparent)]
    Container(#[from] ContainerError),
    #[error(transparent)]
    CloudSim(#[from] CloudSimError),
    #[error(transparent)]
    QualityCompile(#[from] QualityCompileError),
    #[error(
        "recipe declares `product = \"{product}\"`, but no local `{product}` binary or running daemon (`GOODFETCH_URL` + `GOODFETCH_TOKEN`) was found (set `{env_var}` or install `{product}` on PATH; Goodfetch CLI never auto-downloads engine binaries)"
    )]
    EngineBinaryNotFound {
        product: &'static str,
        env_var: &'static str,
    },
    #[error("failed to start ephemeral local engine daemon: {0}")]
    EngineDaemonFailed(String),
    #[error(
        "could not determine how to run `{0}`: add `command` or `main` to goodfetch-cloud.toml"
    )]
    CommandNotDetected(PathBuf),
    #[error("failed to execute `{program}`: {source}")]
    SpawnFailed {
        program: String,
        #[source]
        source: io::Error,
    },
    #[error("container build failed with exit code {0}")]
    ContainerBuildFailed(i32),
    #[error("run timed out after {0}s")]
    TimedOut(u64),
    #[error("run interrupted by signal")]
    Interrupted,
    #[error("emitted dataset file `{path}` contains malformed JSON: {reason}")]
    CorruptDataset { path: PathBuf, reason: String },
    #[error("storage error: {0}")]
    StorageIo(#[from] io::Error),
}

impl RunError {
    pub fn exit_code(&self) -> ExitCode {
        match self {
            Self::DirectoryNotFound(_) | Self::EngineBinaryNotFound { .. } => ExitCode::NotFound,
            Self::InputFileIo { source, .. } => match source.kind() {
                io::ErrorKind::NotFound => ExitCode::NotFound,
                io::ErrorKind::PermissionDenied => ExitCode::Auth,
                _ => ExitCode::InvalidInput,
            },
            Self::Secrets(err) => match err {
                SecretResolutionError::EnvFileIo { source, .. } => match source.kind() {
                    io::ErrorKind::NotFound => ExitCode::NotFound,
                    io::ErrorKind::PermissionDenied => ExitCode::Auth,
                    _ => ExitCode::InvalidInput,
                },
                SecretResolutionError::VaultOpen { source, .. }
                | SecretResolutionError::VaultRead { source, .. } => match source {
                    VaultError::NoSecureStore(_)
                    | VaultError::DecryptionFailed
                    | VaultError::KeyStore(_) => ExitCode::Auth,
                    VaultError::Io { source: io_err, .. }
                        if io_err.kind() == io::ErrorKind::PermissionDenied =>
                    {
                        ExitCode::Auth
                    }
                    _ => ExitCode::InvalidInput,
                },
                SecretResolutionError::EnvFileSyntax { .. }
                | SecretResolutionError::InvalidUtf8 { .. }
                | SecretResolutionError::MissingSecrets { .. } => ExitCode::InvalidInput,
            },
            Self::Proxy(err) => err.exit_code(),
            Self::InvalidManifest(_)
            | Self::InvalidInput(_)
            | Self::Container(_)
            | Self::QualityCompile(_)
            | Self::CommandNotDetected(_) => ExitCode::InvalidInput,
            Self::StepList(err) => err.exit_code(),
            Self::TimedOut(_) | Self::Interrupted => ExitCode::Timeout,
            Self::StorageIo(err) if err.kind() == io::ErrorKind::PermissionDenied => ExitCode::Auth,
            Self::SpawnFailed { source, .. }
                if source.kind() == io::ErrorKind::PermissionDenied =>
            {
                ExitCode::Auth
            }
            Self::CloudSim(_)
            | Self::EngineDaemonFailed(_)
            | Self::SpawnFailed { .. }
            | Self::ContainerBuildFailed(_)
            | Self::CorruptDataset { .. }
            | Self::StorageIo(_) => ExitCode::General,
        }
    }

    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::DirectoryNotFound(_) => "directory_not_found",
            Self::InvalidManifest(_) => "invalid_manifest",
            Self::StepList(err) => err.error_code(),
            Self::InvalidInput(_) => "invalid_input",
            Self::InputFileIo { .. } => "input_file_error",
            Self::Secrets(_) => "secret_resolution_failed",
            Self::Proxy(err) => err.error_code(),
            Self::Container(_) => "invalid_container_options",
            Self::CloudSim(_) => "cloud_sim_failed",
            Self::QualityCompile(_) => "quality_schema_error",
            Self::EngineBinaryNotFound { .. } => "engine_binary_not_found",
            Self::EngineDaemonFailed(_) => "engine_daemon_failed",
            Self::CommandNotDetected(_) => "command_not_detected",
            Self::SpawnFailed { .. } => "spawn_failed",
            Self::ContainerBuildFailed(_) => "container_build_failed",
            Self::TimedOut(_) => "run_timed_out",
            Self::Interrupted => "run_interrupted",
            Self::CorruptDataset { .. } => "corrupt_dataset",
            Self::StorageIo(_) => "storage_error",
        }
    }
}

/// Complete structured report of one local `goodfetch run`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunReport {
    pub exit_code: u8,
    pub child_exit_code: i32,
    pub runtime_kind: String,
    pub duration_ms: u64,
    pub purged: bool,
    pub storage_dir: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product: Option<Product>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cloud_sim_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quality: Option<DataQualitySummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cost_estimate: Option<CloudCostEstimate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step_runner_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drift: Option<StepListDriftFailure>,
    #[serde(skip_serializing)]
    pub captured_logs: String,
}

/// Optional execution controls used by CLI dispatch and lifecycle tests.
#[derive(Default)]
pub struct RunExecutionControls {
    /// Whether to probe process stdin non-blockingly for implicit piped JSON input.
    pub probe_stdin: bool,
    /// Whether to install OS `SIGINT` / `SIGTERM` handlers forwarding into the graceful-stop path.
    pub enable_os_signals: bool,
    /// Optional external stop-signal channel (e.g. for deterministic graceful-stop tests).
    pub stop_trigger: Option<mpsc::Receiver<()>>,
    /// Optional override for the graceful-stop grace window (defaults to 2 s timeout / 30 s interrupt).
    pub grace_override: Option<Duration>,
}

/// Result of locating a local Collie or Foxhound engine binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredEngineBinary {
    pub path: PathBuf,
    pub source: String,
}

/// Drop guard deleting temporary KVS input copy on exit without touching saved `INPUT.json`.
struct EphemeralKvsGuard {
    path: Option<PathBuf>,
}

impl Drop for EphemeralKvsGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = fs::remove_file(p);
        }
    }
}

/// Holds temporary input files/KVS records cleaned up automatically on drop.
struct EphemeralInputHandles {
    temp_input_path: Option<PathBuf>,
    actor_input_key: String,
    ephemeral_input_bytes: Option<Zeroizing<Vec<u8>>>,
    _temp_input_file_guard: Option<NamedTempFile>,
    _ephemeral_kvs_guard: EphemeralKvsGuard,
}

/// Engine execution resolution for host mode when `product` is declared.
enum HostEnginePlan {
    None,
    ExistingDaemon {
        url: String,
        token: SecretString,
    },
    SpawnEphemeralDaemon {
        binary: PathBuf,
    },
    CrawlCommand {
        binary: PathBuf,
        existing_url: Option<String>,
        existing_token: Option<SecretString>,
    },
}

/// Running ephemeral loopback Collie/Foxhound daemon cleanly stopped on drop/shutdown.
struct EphemeralEngineGuard {
    url: String,
    token: SecretString,
    child: Option<Child>,
    _home_dir: TempDir,
}

impl EphemeralEngineGuard {
    async fn start(binary: &Path, parent_env: &BTreeMap<String, String>) -> Result<Self, RunError> {
        let home_dir = TempDir::new()?;
        let minted_token = mint_ephemeral_engine_token()?;

        let mut env = sanitize_host_env(parent_env, false);
        env.insert(
            "GOODFETCH_HOME".to_owned(),
            home_dir.path().display().to_string(),
        );
        env.insert(
            "GOODFETCH_DAEMON_ADDRESS".to_owned(),
            "127.0.0.1:0".to_owned(),
        );
        env.insert(
            "GOODFETCH_TOKEN".to_owned(),
            minted_token.expose_secret().to_owned(),
        );

        let mut cmd = Command::new(binary);
        cmd.args(["daemon", "run", "--json"])
            .env_clear()
            .envs(&env)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        cmd.process_group(0);

        let mut child = cmd.spawn().map_err(|source| RunError::SpawnFailed {
            program: binary.display().to_string(),
            source,
        })?;

        let Some(stdout) = child.stdout.take() else {
            force_kill_child(&mut child).await;
            return Err(RunError::EngineDaemonFailed(
                "ephemeral engine daemon did not expose stdout".to_owned(),
            ));
        };
        if let Some(stderr) = child.stderr.take() {
            tokio::spawn(async move {
                let mut reader = stderr;
                let mut sink = [0u8; 1024];
                while let Ok(n) = reader.read(&mut sink).await {
                    if n == 0 {
                        break;
                    }
                }
            });
        }

        let mut lines = TokioBufReader::new(stdout).lines();
        let ready = tokio::time::timeout(EPHEMERAL_DAEMON_READY_TIMEOUT, async {
            while let Ok(Some(line)) = lines.next_line().await {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
                    && let Some(raw_url) = val
                        .get("url")
                        .or_else(|| val.get("daemon_url"))
                        .or_else(|| val.get("address"))
                        .and_then(serde_json::Value::as_str)
                {
                    let url = if raw_url.starts_with("http://") || raw_url.starts_with("https://") {
                        raw_url.to_owned()
                    } else {
                        format!("http://{raw_url}")
                    };
                    let token = val
                        .get("token")
                        .and_then(serde_json::Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(|s| SecretString::from(s.to_owned()))
                        .unwrap_or_else(|| minted_token.clone());
                    return Ok((url, token));
                }
            }
            Err(RunError::EngineDaemonFailed(
                "ephemeral engine daemon exited before reporting a loopback address".to_owned(),
            ))
        })
        .await;

        let (url, token) = match ready {
            Ok(Ok(pair)) => pair,
            Ok(Err(err)) => {
                force_kill_child(&mut child).await;
                return Err(err);
            }
            Err(_) => {
                force_kill_child(&mut child).await;
                return Err(RunError::EngineDaemonFailed(
                    "timed out waiting for ephemeral engine daemon readiness".to_owned(),
                ));
            }
        };

        // Keep draining stdout in the background so the daemon never blocks on a full pipe.
        tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });

        Ok(Self {
            url,
            token,
            child: Some(child),
            _home_dir: home_dir,
        })
    }

    async fn shutdown(mut self) {
        if let Some(mut child) = self.child.take() {
            send_graceful_stop_to_child(&child, StopSignal::SigTerm).await;
            let exited = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            if exited.is_err() {
                force_kill_child(&mut child).await;
            }
        }
    }
}

impl Drop for EphemeralEngineGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            #[cfg(unix)]
            if let Some(pid) = child.id() {
                let _ = std::process::Command::new("/bin/kill")
                    .args(["-s", "KILL", "--", &format!("-{pid}")])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            let _ = child.start_kill();
        }
    }
}

fn mint_ephemeral_engine_token() -> Result<SecretString, RunError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|err| RunError::EngineDaemonFailed(format!("entropy failure: {err}")))?;
    let mut token = String::with_capacity(4 + 32);
    token.push_str("gfe_");
    for byte in bytes {
        let _ = write!(&mut token, "{byte:02x}");
    }
    Ok(SecretString::from(token))
}

/// Dispatches `goodfetch run` from the CLI entry point.
pub async fn dispatch_run(args: RunArgs, ctx: &CliContext) -> CommandOutcome {
    let parent_env: BTreeMap<String, String> = std::env::vars().collect();
    let mut flags = Vec::new();
    if args.docker {
        flags.push("--docker".to_owned());
    }
    if args.podman {
        flags.push("--podman".to_owned());
    }
    if args.dev {
        flags.push("--dev".to_owned());
    }
    if args.debug.is_some() {
        flags.push("--debug".to_owned());
    }
    if args.proxy.is_some() {
        flags.push("--proxy".to_owned());
    }
    if args.cloud_sim {
        flags.push("--cloud-sim".to_owned());
    }
    if args.no_purge {
        flags.push("--no-purge".to_owned());
    }
    if args.headed {
        flags.push("--headed".to_owned());
    }
    if args.pass_token {
        flags.push("--pass-token".to_owned());
    }

    let controls = RunExecutionControls {
        probe_stdin: true,
        enable_os_signals: true,
        stop_trigger: None,
        grace_override: None,
    };

    match execute_run_with_controls(&args, ctx, &parent_env, Some(ctx.output), controls).await {
        Ok(report) => {
            let exit = if report.exit_code == 0 {
                ExitCode::Success
            } else {
                ExitCode::General
            };
            match ctx.output {
                OutputMode::Json => {
                    let _ = print_json(&report);
                }
                OutputMode::Human => {
                    if let Some(ref quality) = report.quality {
                        eprintln!(
                            "quality verdict: {} ({} rows, {} rejected)",
                            quality.verdict.as_str(),
                            quality.row_count,
                            quality.rejected_count
                        );
                    }
                    if let Some(ref est) = report.cost_estimate {
                        eprintln!(
                            "estimated Cloud compute: {:.6} CU (~${:.4} USD at {} MiB for {} ms; {})",
                            est.compute_units,
                            est.estimated_usd,
                            est.memory_mib,
                            est.duration_ms,
                            est.note
                        );
                    }
                }
            }
            CommandOutcome::with_exit(exit)
                .with_runtime_kind(report.runtime_kind)
                .with_flags(flags)
        }
        Err(err) => {
            let code = err.exit_code();
            print_error(ctx.output, err.error_code(), &err.to_string(), code);
            CommandOutcome::with_exit(code).with_flags(flags)
        }
    }
}

/// Core local execution engine shared by CLI dispatch and integration tests.
pub async fn execute_run(
    args: &RunArgs,
    ctx: &CliContext,
    parent_env: &BTreeMap<String, String>,
    stream_output: Option<OutputMode>,
) -> Result<RunReport, RunError> {
    let controls = RunExecutionControls {
        probe_stdin: stream_output.is_some(),
        enable_os_signals: false,
        stop_trigger: None,
        grace_override: None,
    };
    execute_run_with_controls(args, ctx, parent_env, stream_output, controls).await
}

/// Core local execution engine with explicit stdin-probe and graceful-stop controls.
pub async fn execute_run_with_controls(
    args: &RunArgs,
    ctx: &CliContext,
    parent_env: &BTreeMap<String, String>,
    stream_output: Option<OutputMode>,
    controls: RunExecutionControls,
) -> Result<RunReport, RunError> {
    let started = Instant::now();
    let dir = match &args.dir {
        Some(p) => p.clone(),
        None => std::env::current_dir()?,
    };
    if !dir.is_dir() {
        return Err(RunError::DirectoryNotFound(dir));
    }

    // 1. Load & validate manifests (checking step-list format major up front BEFORE schema errors).
    let loaded = load_manifest_files(&dir)?;
    if let Some(ref raw_format) = loaded.step_list_header {
        check_raw_format_major(raw_format)?;
    }
    let manifests: Option<SplitManifests> = if loaded.has_recipe || loaded.has_cloud {
        let validated = validate_recipe_manifests(&loaded.files)
            .map_err(|issues| RunError::InvalidManifest(format_manifest_issues(&issues)))?;
        Some(validated)
    } else {
        None
    };

    let storage_dir = dir.join("storage");
    let secret_opts = SecretResolutionOptions {
        env_file: args.env_file.clone(),
        allow_missing: args.allow_missing_secrets,
        config_paths: ctx.paths.clone(),
        credential_store: ctx.credential_store,
        age_identity: ctx.age_identity.clone(),
    };

    // 2. Fail-fast pre-flight checks BEFORE touching `./storage/` (`--purge` must NEVER destroy
    //    existing storage if input, schema, secrets, proxy, step-list, engine, or container validation fails).
    let resolved_proxy: Option<ResolvedProxyConfig> = match &args.proxy {
        Some(profile) => Some(resolve_proxy_config(profile, parent_env, &secret_opts)?),
        None => None,
    };

    let (ephemeral_input_json, effective_input_for_validation) =
        resolve_run_input(args, &storage_dir, controls.probe_stdin)?;
    if let Some(schema_src) = loaded.files.get(INPUT_SCHEMA_FILE) {
        let empty_obj = serde_json::json!({});
        let input_to_check = effective_input_for_validation
            .as_ref()
            .unwrap_or(&empty_obj);
        validate_input_against_schema(input_to_check, schema_src)?;
    }

    let declared_secrets = manifests
        .as_ref()
        .map(SplitManifests::declared_secret_names)
        .unwrap_or_default();
    let resolved_secrets = resolve_secrets(&declared_secrets, parent_env, &secret_opts)?;

    let (datasets_decl, primary_ds, rules_decl, output_layout, stop_signal) =
        match manifests.as_ref().and_then(|m| m.cloud.as_ref()) {
            Some(cloud) => (
                cloud.datasets.as_slice(),
                cloud.primary_dataset.as_deref(),
                cloud.field_rules.as_slice(),
                cloud
                    .run
                    .as_ref()
                    .and_then(|r| r.output_layout)
                    .unwrap_or(OutputLayout::Crawlee),
                cloud.run.as_ref().and_then(|r| r.stop_signal),
            ),
            None => (&[][..], None, &[][..], OutputLayout::Crawlee, None),
        };

    let timeout_secs = args.timeout.or_else(|| {
        manifests
            .as_ref()
            .and_then(|m| m.cloud.as_ref())
            .and_then(|c| c.run.as_ref())
            .and_then(|r| r.max_duration_seconds)
    });

    // 3. Step-list dispatch seam (`entry = "steps.json"`).
    if let Some(cloud) = manifests.as_ref().and_then(|m| m.cloud.as_ref())
        && is_step_list(cloud)
    {
        let steps_path = dir.join(STEPS_ENTRY_FILE);
        if !steps_path.is_file() {
            return Err(RunError::StepList(StepListError::MissingStepsFile {
                path: steps_path,
            }));
        }

        // Pre-validate step-list package & engine availability BEFORE purging `./storage/`.
        let validation = validate_step_list(&dir, cloud)?;

        let existing_url = get_env_var(parent_env, "GOODFETCH_URL")
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned);
        let existing_token = get_env_var(parent_env, "GOODFETCH_TOKEN")
            .filter(|s| !s.trim().is_empty())
            .map(|s| SecretString::from(s.to_owned()));
        let engine_bin = cloud
            .product
            .and_then(|p| discover_engine_binary(p, parent_env))
            .map(|d| d.path);
        if existing_url.is_none() && engine_bin.is_none() {
            return Err(RunError::StepList(StepListError::EngineRequired {
                product: validation.product,
            }));
        }

        // Honor `--purge` and start loopback `--proxy` bridge before launching step-list run.
        prepare_storage(&storage_dir, args.should_purge())?;
        let proxy_bridge = match resolved_proxy {
            Some(cfg) => Some(LocalProxyBridge::start(cfg).await?),
            None => None,
        };
        let proxy_server = proxy_bridge.as_ref().map(LocalProxyBridge::proxy_url);

        let outcome_res = run_step_list(StepListRunContext {
            dir: dir.clone(),
            manifest: cloud.clone(),
            input_json: effective_input_for_validation,
            storage_dir: storage_dir.clone(),
            secrets: resolved_secrets.secrets,
            parent_env: sanitize_host_env(parent_env, args.pass_token),
            engine_url: existing_url,
            engine_token: existing_token,
            engine_bin,
            headed: args.headed,
            proxy_server,
            timeout_seconds: timeout_secs,
        })
        .await;

        if let Some(bridge) = proxy_bridge {
            bridge.shutdown().await;
        }
        let outcome = outcome_res?;

        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        return Ok(RunReport {
            exit_code: outcome.exit_code,
            child_exit_code: i32::from(outcome.exit_code),
            runtime_kind: "step-list".to_owned(),
            duration_ms,
            purged: args.should_purge(),
            storage_dir: storage_dir.display().to_string(),
            product: Some(outcome.product),
            cloud_sim_url: None,
            quality: outcome.quality,
            cost_estimate: None,
            step_runner_version: outcome.step_runner_version,
            drift: outcome.drift,
            captured_logs: String::new(),
        });
    }

    // Compile Dataset JSON Schema & `field_rules` ONCE before code-recipe execution (`0` compiles
    // per row); deferred past the step-list return so step-list runs never compile schemas twice.
    let mut evaluator = QualityEvaluator::compile(datasets_decl, primary_ds, rules_decl)?;

    // 4. Pre-validate execution mode (container build/limits OR host engine/command) BEFORE purging.
    let declared_product = manifests.as_ref().and_then(|m| m.product);
    let container_prep = if args.container_engine().is_some() {
        let memory_mib = args
            .memory
            .or_else(|| {
                manifests
                    .as_ref()
                    .and_then(|m| m.cloud.as_ref())
                    .and_then(|c| c.run.as_ref())
                    .and_then(|r| r.memory_mib)
            })
            .unwrap_or(DEFAULT_CONTAINER_MEMORY_MIB);
        validate_container_limits(Some(memory_mib), args.cpus, args.debug)?;
        let image_tag =
            derive_local_image_tag(manifests.as_ref().and_then(|m| m.name.as_deref()), &dir);
        let prepared = prepare_container_build(&dir, &image_tag, manifests.as_ref())?;
        Some((memory_mib, image_tag, prepared))
    } else {
        None
    };

    let host_prep = if args.container_engine().is_none() {
        let engine_plan =
            resolve_host_engine_plan(declared_product, manifests.as_ref(), parent_env)?;
        let command = match &engine_plan {
            HostEnginePlan::CrawlCommand { binary, .. } => (
                binary.display().to_string(),
                vec![
                    "recipe".to_owned(),
                    "start".to_owned(),
                    "--recipe".to_owned(),
                    RECIPE_MANIFEST_FILE.to_owned(),
                ],
                declared_product
                    .map(Product::as_str)
                    .unwrap_or("crawl")
                    .to_owned(),
            ),
            _ => resolve_host_command(&dir, manifests.as_ref(), parent_env)?,
        };
        Some((engine_plan, command))
    } else {
        None
    };

    // 5. All fail-fast validation passed — now prepare `./storage/` and honor `--purge`.
    prepare_storage(&storage_dir, args.should_purge())?;

    // 6. Create non-clobbering temporary input file & `0600` ephemeral KVS record (auto-cleaned on drop).
    let mut ephemeral_handles =
        prepare_ephemeral_input(ephemeral_input_json.as_ref(), &storage_dir, args.cloud_sim)?;

    // 7. Optionally start `--cloud-sim` loopback server on `127.0.0.1:0` and/or `--proxy` loopback bridge.
    let cloud_sim_server = if args.cloud_sim {
        let srv = CloudSimServer::start(storage_dir.clone()).await?;
        if let Some(bytes) = ephemeral_handles.ephemeral_input_bytes.take() {
            srv.register_ephemeral_input(ephemeral_handles.actor_input_key.clone(), bytes.to_vec());
        }
        Some(srv)
    } else {
        None
    };

    let proxy_bridge = match resolved_proxy {
        Some(cfg) => Some(LocalProxyBridge::start(cfg).await?),
        None => None,
    };

    // 8. Collect all sensitive values to mask in captured Run logs (`>= 8` bytes).
    let mut secrets_to_mask = collect_secrets_to_mask(&MaskCollectionInputs {
        resolved_secrets: &resolved_secrets,
        parent_env,
        pass_token: args.pass_token,
        cloud_sim: cloud_sim_server.as_ref(),
        proxy_bridge: proxy_bridge.as_ref(),
        manifests: manifests.as_ref(),
        input_schema_src: loaded.files.get(INPUT_SCHEMA_FILE).map(String::as_str),
        effective_input: effective_input_for_validation.as_ref(),
    });

    let cloud_sim_url = cloud_sim_server.as_ref().map(CloudSimServer::base_url);

    // 9. Execute either inside container (`--docker`/`--podman`) or directly on the host.
    let exec_result = if let (Some(engine), Some((memory_mib, image_tag, prepared))) =
        (args.container_engine(), container_prep)
    {
        run_in_container(ContainerExecContext {
            engine,
            args,
            dir: &dir,
            storage_dir: &storage_dir,
            memory_mib,
            image_tag,
            prepared,
            parent_env,
            resolved_secrets: &resolved_secrets,
            ephemeral_handles: &ephemeral_handles,
            cloud_sim: cloud_sim_server.as_ref(),
            proxy_bridge: proxy_bridge.as_ref(),
            secrets_to_mask: &secrets_to_mask,
            timeout_secs,
            stop_signal,
            stream_output,
            controls,
        })
        .await
    } else if let Some((engine_plan, command)) = host_prep {
        run_on_host(HostExecContext {
            args,
            dir: &dir,
            storage_dir: &storage_dir,
            parent_env,
            resolved_secrets: &resolved_secrets,
            ephemeral_handles: &ephemeral_handles,
            engine_plan,
            command,
            cloud_sim: cloud_sim_server.as_ref(),
            proxy_bridge: proxy_bridge.as_ref(),
            secrets_to_mask: &mut secrets_to_mask,
            timeout_secs,
            stop_signal,
            stream_output,
            controls,
        })
        .await
    } else {
        Err(RunError::CommandNotDetected(dir.clone()))
    };

    // Shut down loopback services cleanly even when execution failed/timed out/interrupted.
    if let Some(bridge) = proxy_bridge {
        bridge.shutdown().await;
    }
    if let Some(srv) = cloud_sim_server {
        srv.shutdown().await;
    }

    let (child_exit_code, captured_logs, runtime_kind, cost_estimate) = exec_result?;

    // 10. Evaluate emitted dataset rows streaming in memory (`0` schema compiles per row!).
    evaluate_emitted_datasets(&storage_dir, output_layout, primary_ds, &mut evaluator)?;
    let quality = Some(evaluator.finish());

    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let exit_code = if child_exit_code == 0 {
        ExitCode::Success.as_u8()
    } else {
        ExitCode::General.as_u8()
    };

    Ok(RunReport {
        exit_code,
        child_exit_code,
        runtime_kind,
        duration_ms,
        purged: args.should_purge(),
        storage_dir: storage_dir.display().to_string(),
        product: declared_product,
        cloud_sim_url,
        quality,
        cost_estimate,
        step_runner_version: None,
        drift: None,
        captured_logs,
    })
}

fn prepare_ephemeral_input(
    ephemeral_input_json: Option<&serde_json::Value>,
    storage_dir: &Path,
    cloud_sim: bool,
) -> Result<EphemeralInputHandles, RunError> {
    let mut handles = EphemeralInputHandles {
        temp_input_path: None,
        actor_input_key: "INPUT".to_owned(),
        ephemeral_input_bytes: None,
        _temp_input_file_guard: None,
        _ephemeral_kvs_guard: EphemeralKvsGuard { path: None },
    };

    if let Some(input_val) = ephemeral_input_json {
        let bytes = Zeroizing::new(
            serde_json::to_vec(input_val).map_err(|err| RunError::InvalidInput(err.to_string()))?,
        );
        let mut tmp = NamedTempFile::new()?;
        tmp.write_all(&bytes)?;
        tmp.flush()?;
        handles.temp_input_path = Some(tmp.path().to_path_buf());
        handles._temp_input_file_guard = Some(tmp);

        let key = format!("INPUT_{}", &Uuid::new_v4().simple().to_string()[..12]);
        if !cloud_sim {
            let kvs_temp = storage_dir
                .join("key_value_stores/default")
                .join(format!("{key}.json"));
            // Write with restrictive 0600 permissions so sensitive inputs are never world-readable.
            write_atomic(&kvs_temp, &bytes, true)?;
            handles._ephemeral_kvs_guard.path = Some(kvs_temp);
        }
        handles.actor_input_key = key;
        handles.ephemeral_input_bytes = Some(bytes);
    }

    Ok(handles)
}

struct MaskCollectionInputs<'a> {
    resolved_secrets: &'a crate::secrets::ResolvedSecrets,
    parent_env: &'a BTreeMap<String, String>,
    pass_token: bool,
    cloud_sim: Option<&'a CloudSimServer>,
    proxy_bridge: Option<&'a LocalProxyBridge>,
    manifests: Option<&'a SplitManifests>,
    input_schema_src: Option<&'a str>,
    effective_input: Option<&'a serde_json::Value>,
}

fn collect_secrets_to_mask(inputs: &MaskCollectionInputs<'_>) -> Vec<SecretString> {
    let mut list: Vec<SecretString> = inputs.resolved_secrets.secrets.values().cloned().collect();

    // Always mask GOODFETCH_CLOUD_TOKEN in captured logs when `--pass-token` forwards it.
    if inputs.pass_token
        && let Some(tok) = get_env_var(inputs.parent_env, GOODFETCH_CLOUD_TOKEN_ENV).or_else(|| {
            get_env_var(
                &inputs.resolved_secrets.extra_env,
                GOODFETCH_CLOUD_TOKEN_ENV,
            )
        })
        && !tok.is_empty()
    {
        list.push(SecretString::from(tok.to_owned()));
    }

    if let Some(srv) = inputs.cloud_sim {
        list.push(srv.run_token().clone());
    }

    if let Some(bridge) = inputs.proxy_bridge {
        list.push(bridge.bridge_token().clone());
        if let Some(pass) = bridge.upstream_password() {
            list.push(pass.clone());
        }
    }

    // Mask every `secret_value` input field declared in `goodfetch-cloud.toml` or `input.schema.json`.
    if let Some(input_obj) = inputs
        .effective_input
        .and_then(serde_json::Value::as_object)
    {
        let mut secret_field_names: BTreeSet<String> = inputs
            .manifests
            .map(SplitManifests::secret_value_input_names)
            .unwrap_or_default()
            .into_iter()
            .collect();
        if let Some(src) = inputs.input_schema_src
            && let Ok(schema_val) = serde_json::from_str::<serde_json::Value>(src)
            && let Some(props) = schema_val
                .get("properties")
                .and_then(serde_json::Value::as_object)
        {
            for (field, def) in props {
                let is_secret_value = def
                    .get("x-goodfetch-type")
                    .and_then(serde_json::Value::as_str)
                    == Some("secret_value")
                    || def.get("writeOnly").and_then(serde_json::Value::as_bool) == Some(true);
                if is_secret_value {
                    secret_field_names.insert(field.clone());
                }
            }
        }
        for field in secret_field_names {
            if let Some(val) = input_obj.get(&field) {
                match val {
                    serde_json::Value::String(s) if !s.is_empty() => {
                        list.push(SecretString::from(s.clone()));
                    }
                    serde_json::Value::Array(items) => {
                        for item in items {
                            if let Some(s) = item.as_str()
                                && !s.is_empty()
                            {
                                list.push(SecretString::from(s.to_owned()));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    list
}

fn resolve_host_engine_plan(
    declared_product: Option<Product>,
    manifests: Option<&SplitManifests>,
    parent_env: &BTreeMap<String, String>,
) -> Result<HostEnginePlan, RunError> {
    let Some(product) = declared_product else {
        return Ok(HostEnginePlan::None);
    };

    let existing_url = get_env_var(parent_env, "GOODFETCH_URL")
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned);
    let existing_token = get_env_var(parent_env, "GOODFETCH_TOKEN")
        .filter(|s| !s.trim().is_empty())
        .map(|s| SecretString::from(s.to_owned()));

    let is_crawl_entry = manifests
        .and_then(|m| m.recipe.as_ref())
        .is_some_and(|r| r.entry_crawl.is_some());

    if is_crawl_entry {
        let Some(found) = discover_engine_binary(product, parent_env) else {
            return Err(missing_engine_error(product));
        };
        return Ok(HostEnginePlan::CrawlCommand {
            binary: found.path,
            existing_url,
            existing_token,
        });
    }

    // Honor an already-configured local Collie/Foxhound daemon (`GOODFETCH_URL` + `GOODFETCH_TOKEN`).
    if let (Some(url), Some(token)) = (existing_url, existing_token) {
        return Ok(HostEnginePlan::ExistingDaemon { url, token });
    }

    let Some(found) = discover_engine_binary(product, parent_env) else {
        return Err(missing_engine_error(product));
    };
    Ok(HostEnginePlan::SpawnEphemeralDaemon { binary: found.path })
}

fn missing_engine_error(product: Product) -> RunError {
    let env_var = match product {
        Product::Collie => "GOODFETCH_COLLIE_BIN",
        Product::Foxhound => "GOODFETCH_FOXHOUND_BIN",
    };
    RunError::EngineBinaryNotFound {
        product: product.as_str(),
        env_var,
    }
}

struct ContainerExecContext<'a> {
    engine: ContainerEngine,
    args: &'a RunArgs,
    dir: &'a Path,
    storage_dir: &'a Path,
    memory_mib: u32,
    image_tag: String,
    prepared: PreparedContainerBuild,
    parent_env: &'a BTreeMap<String, String>,
    resolved_secrets: &'a crate::secrets::ResolvedSecrets,
    ephemeral_handles: &'a EphemeralInputHandles,
    cloud_sim: Option<&'a CloudSimServer>,
    proxy_bridge: Option<&'a LocalProxyBridge>,
    secrets_to_mask: &'a [SecretString],
    timeout_secs: Option<u64>,
    stop_signal: Option<StopSignal>,
    stream_output: Option<OutputMode>,
    controls: RunExecutionControls,
}

async fn run_in_container(
    ctx: ContainerExecContext<'_>,
) -> Result<(i32, String, String, Option<CloudCostEstimate>), RunError> {
    // Sanitized host env for `docker build` (never leaks GOODFETCH_CLOUD_TOKEN or GOODFETCH_AGE_*).
    let build_env = sanitize_host_env(ctx.parent_env, false);

    let (build_code, _build_logs) = spawn_and_mask(SpawnOptions {
        program: ctx.engine.binary_name(),
        args: &ctx.prepared.build_args,
        cwd: ctx.dir,
        env: &build_env,
        secrets: ctx.secrets_to_mask,
        timeout_secs: ctx.timeout_secs,
        stop_signal: None,
        stream_output: ctx.stream_output,
        cloud_sim: None,
        container_cleanup: None,
        enable_os_signals: ctx.controls.enable_os_signals,
        stop_trigger: None,
        grace_override: ctx.controls.grace_override,
    })
    .await?;
    if build_code != 0 {
        return Err(RunError::ContainerBuildFailed(build_code));
    }

    // Build sanitized container env (strictly stripping GOODFETCH_CLOUD_TOKEN unless `--pass-token`
    // and always stripping GOODFETCH_AGE_* across both parent_env and extra_env).
    let mut container_env = BTreeMap::new();
    for (k, v) in &ctx.resolved_secrets.extra_env {
        if is_stripped_env_key(k, ctx.args.pass_token) {
            continue;
        }
        container_env.insert(k.clone(), v.clone());
    }
    for (k, s) in &ctx.resolved_secrets.secrets {
        container_env.insert(k.clone(), s.expose_secret().to_owned());
    }
    if ctx.args.pass_token
        && let Some(tok) = get_env_var(ctx.parent_env, GOODFETCH_CLOUD_TOKEN_ENV)
    {
        container_env.insert(GOODFETCH_CLOUD_TOKEN_ENV.to_owned(), tok.to_owned());
    }
    if ctx.args.headed
        && let Some(display) = get_env_var(ctx.parent_env, "DISPLAY")
    {
        container_env.insert("DISPLAY".to_owned(), display.to_owned());
    }
    container_env.insert(
        "ACTOR_INPUT_KEY".to_owned(),
        ctx.ephemeral_handles.actor_input_key.clone(),
    );

    if let Some(srv) = ctx.cloud_sim {
        let base_url = rewrite_loopback_url_for_container(&srv.base_url(), ctx.engine);
        let ws_url = rewrite_loopback_url_for_container(&srv.events_ws_url(), ctx.engine);
        container_env.insert("APIFY_IS_AT_HOME".to_owned(), "1".to_owned());
        container_env.insert("APIFY_API_BASE_URL".to_owned(), base_url);
        container_env.insert(
            "APIFY_TOKEN".to_owned(),
            srv.run_token().expose_secret().to_owned(),
        );
        container_env.insert("APIFY_DEFAULT_DATASET_ID".to_owned(), "default".to_owned());
        container_env.insert(
            "APIFY_DEFAULT_KEY_VALUE_STORE_ID".to_owned(),
            "default".to_owned(),
        );
        container_env.insert(
            "APIFY_DEFAULT_REQUEST_QUEUE_ID".to_owned(),
            "default".to_owned(),
        );
        container_env.insert("APIFY_ACTOR_EVENTS_WS_URL".to_owned(), ws_url);
    }

    if let Some(bridge) = ctx.proxy_bridge {
        let alias = ctx.engine.host_loopback_alias();
        let proxy_url = bridge.proxy_url_for_host(alias);
        container_env.insert("HTTP_PROXY".to_owned(), proxy_url.clone());
        container_env.insert("HTTPS_PROXY".to_owned(), proxy_url.clone());
        container_env.insert("GOODFETCH_PROXY_URL".to_owned(), proxy_url);
        if let Some(bypass) = bridge.bypass() {
            container_env.insert("NO_PROXY".to_owned(), bypass.to_owned());
        }
    }

    // Supply secret/env values exclusively via the sanitized `docker`/`podman` child env so `-e KEY`
    // forwards them into the container without placing a single secret value on process argv.
    let mut tool_run_env = sanitize_host_env(ctx.parent_env, ctx.args.pass_token);
    for (k, v) in &container_env {
        tool_run_env.insert(k.clone(), v.clone());
    }

    let container_name = format!(
        "goodfetch-local-{}",
        &Uuid::new_v4().simple().to_string()[..12]
    );
    let saved_input_in_storage = ctx.ephemeral_handles.temp_input_path.is_none()
        && ctx
            .storage_dir
            .join("key_value_stores/default/INPUT.json")
            .is_file();

    let run_spec = ContainerRunSpec {
        engine: ctx.engine,
        recipe_dir: ctx.dir.to_path_buf(),
        storage_dir: ctx.storage_dir.to_path_buf(),
        image_tag: ctx.image_tag,
        container_name: Some(container_name.clone()),
        workdir: Some(ctx.prepared.workdir),
        dev: ctx.args.dev,
        memory_mib: Some(ctx.memory_mib),
        cpus: ctx.args.cpus,
        debug_port: ctx.args.debug,
        proxy_profile: ctx.args.proxy.clone(),
        headed: ctx.args.headed,
        host_loopback_access: ctx.cloud_sim.is_some() || ctx.proxy_bridge.is_some(),
        saved_input_in_storage,
        env: container_env,
        temp_input_file: ctx.ephemeral_handles.temp_input_path.clone(),
        command_override: ctx.prepared.command_override,
        extra_args: ctx.args.extra_args.clone(),
    };
    let run_args = build_container_run_args(&run_spec)?;
    let run_started = Instant::now();
    let (code, logs) = spawn_and_mask(SpawnOptions {
        program: ctx.engine.binary_name(),
        args: &run_args,
        cwd: ctx.dir,
        env: &tool_run_env,
        secrets: ctx.secrets_to_mask,
        timeout_secs: ctx.timeout_secs,
        stop_signal: ctx.stop_signal,
        stream_output: ctx.stream_output,
        cloud_sim: ctx.cloud_sim,
        container_cleanup: Some(ContainerCleanup {
            engine: ctx.engine,
            container_name,
            tool_env: build_env,
        }),
        enable_os_signals: ctx.controls.enable_os_signals,
        stop_trigger: ctx.controls.stop_trigger,
        grace_override: ctx.controls.grace_override,
    })
    .await?;
    let container_ms = u64::try_from(run_started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let estimate = estimate_cloud_cost(ctx.memory_mib, container_ms);
    Ok((
        code,
        logs,
        ctx.engine.binary_name().to_owned(),
        Some(estimate),
    ))
}

struct HostExecContext<'a> {
    args: &'a RunArgs,
    dir: &'a Path,
    storage_dir: &'a Path,
    parent_env: &'a BTreeMap<String, String>,
    resolved_secrets: &'a crate::secrets::ResolvedSecrets,
    ephemeral_handles: &'a EphemeralInputHandles,
    engine_plan: HostEnginePlan,
    command: (String, Vec<String>, String),
    cloud_sim: Option<&'a CloudSimServer>,
    proxy_bridge: Option<&'a LocalProxyBridge>,
    secrets_to_mask: &'a mut Vec<SecretString>,
    timeout_secs: Option<u64>,
    stop_signal: Option<StopSignal>,
    stream_output: Option<OutputMode>,
    controls: RunExecutionControls,
}

async fn run_on_host(
    ctx: HostExecContext<'_>,
) -> Result<(i32, String, String, Option<CloudCostEstimate>), RunError> {
    let mut child_env = build_child_env(
        ctx.parent_env,
        &ctx.resolved_secrets.extra_env,
        &ctx.resolved_secrets.secrets,
        ctx.args.pass_token,
    );

    child_env.insert(
        "GOODFETCH_OUTPUT_DIR".to_owned(),
        ctx.storage_dir.display().to_string(),
    );
    child_env.insert(
        "CRAWLEE_STORAGE_DIR".to_owned(),
        ctx.storage_dir.display().to_string(),
    );
    child_env.insert(
        "APIFY_LOCAL_STORAGE_DIR".to_owned(),
        ctx.storage_dir.display().to_string(),
    );
    child_env.insert(
        "ACTOR_INPUT_KEY".to_owned(),
        ctx.ephemeral_handles.actor_input_key.clone(),
    );

    if let Some(ref input_path) = ctx.ephemeral_handles.temp_input_path {
        child_env.insert(
            "GOODFETCH_INPUT_FILE".to_owned(),
            input_path.display().to_string(),
        );
    } else {
        let saved_input = ctx.storage_dir.join("key_value_stores/default/INPUT.json");
        if saved_input.is_file() {
            child_env.insert(
                "GOODFETCH_INPUT_FILE".to_owned(),
                saved_input.display().to_string(),
            );
        }
    }

    if ctx.args.headed {
        child_env.insert("GOODFETCH_HEADED".to_owned(), "1".to_owned());
        child_env.insert("HEADLESS".to_owned(), "false".to_owned());
    }

    if let Some(bridge) = ctx.proxy_bridge {
        let proxy_url = bridge.proxy_url();
        child_env.insert(
            "GOODFETCH_PROXY_PROFILE".to_owned(),
            bridge.profile().to_owned(),
        );
        child_env.insert("HTTP_PROXY".to_owned(), proxy_url.clone());
        child_env.insert("HTTPS_PROXY".to_owned(), proxy_url.clone());
        child_env.insert("GOODFETCH_PROXY_URL".to_owned(), proxy_url);
        if let Some(bypass) = bridge.bypass() {
            child_env.insert("NO_PROXY".to_owned(), bypass.to_owned());
        }
    }

    let mut ephemeral_engine: Option<EphemeralEngineGuard> = None;
    match ctx.engine_plan {
        HostEnginePlan::None => {}
        HostEnginePlan::ExistingDaemon { url, token } => {
            child_env.insert("GOODFETCH_URL".to_owned(), url);
            child_env.insert(
                "GOODFETCH_TOKEN".to_owned(),
                token.expose_secret().to_owned(),
            );
            ctx.secrets_to_mask.push(token);
        }
        HostEnginePlan::SpawnEphemeralDaemon { binary } => {
            let guard = EphemeralEngineGuard::start(&binary, ctx.parent_env).await?;
            child_env.insert("GOODFETCH_URL".to_owned(), guard.url.clone());
            child_env.insert(
                "GOODFETCH_TOKEN".to_owned(),
                guard.token.expose_secret().to_owned(),
            );
            ctx.secrets_to_mask.push(guard.token.clone());
            ephemeral_engine = Some(guard);
        }
        HostEnginePlan::CrawlCommand {
            existing_url,
            existing_token,
            ..
        } => {
            if let Some(url) = existing_url {
                child_env.insert("GOODFETCH_URL".to_owned(), url);
            }
            if let Some(token) = existing_token {
                child_env.insert(
                    "GOODFETCH_TOKEN".to_owned(),
                    token.expose_secret().to_owned(),
                );
                ctx.secrets_to_mask.push(token);
            }
        }
    }

    if let Some(srv) = ctx.cloud_sim {
        child_env.insert("APIFY_IS_AT_HOME".to_owned(), "1".to_owned());
        child_env.insert("APIFY_API_BASE_URL".to_owned(), srv.base_url());
        child_env.insert(
            "APIFY_TOKEN".to_owned(),
            srv.run_token().expose_secret().to_owned(),
        );
        child_env.insert("APIFY_DEFAULT_DATASET_ID".to_owned(), "default".to_owned());
        child_env.insert(
            "APIFY_DEFAULT_KEY_VALUE_STORE_ID".to_owned(),
            "default".to_owned(),
        );
        child_env.insert(
            "APIFY_DEFAULT_REQUEST_QUEUE_ID".to_owned(),
            "default".to_owned(),
        );
        child_env.insert("APIFY_ACTOR_EVENTS_WS_URL".to_owned(), srv.events_ws_url());
    } else {
        // Strictly omit `APIFY_IS_AT_HOME` when `--cloud-sim` is NOT active.
        child_env.remove("APIFY_IS_AT_HOME");
    }

    let (program, mut argv, detected_kind) = ctx.command;
    argv.extend(ctx.args.extra_args.iter().cloned());

    let run_res = spawn_and_mask(SpawnOptions {
        program: &program,
        args: &argv,
        cwd: ctx.dir,
        env: &child_env,
        secrets: ctx.secrets_to_mask,
        timeout_secs: ctx.timeout_secs,
        stop_signal: ctx.stop_signal,
        stream_output: ctx.stream_output,
        cloud_sim: ctx.cloud_sim,
        container_cleanup: None,
        enable_os_signals: ctx.controls.enable_os_signals,
        stop_trigger: ctx.controls.stop_trigger,
        grace_override: ctx.controls.grace_override,
    })
    .await;

    if let Some(engine) = ephemeral_engine {
        engine.shutdown().await;
    }

    let (code, logs) = run_res?;
    Ok((code, logs, detected_kind, None))
}

/// Clears `./storage/datasets`, `./storage/request_queues`, and non-input KVS entries when
/// `purge` is true while strictly preserving `./storage/key_value_stores/default/INPUT.json`
/// and never descending into symbolic links.
pub fn prepare_storage(storage_dir: &Path, purge: bool) -> io::Result<()> {
    storage_prepare_storage(storage_dir, purge)
}

fn resolve_run_input(
    args: &RunArgs,
    storage_dir: &Path,
    probe_stdin: bool,
) -> Result<(Option<serde_json::Value>, Option<serde_json::Value>), RunError> {
    if let Some(ref raw) = args.input {
        let parsed: serde_json::Value = serde_json::from_str(raw)
            .map_err(|err| RunError::InvalidInput(format!("`--input` is not valid JSON: {err}")))?;
        return Ok((Some(parsed.clone()), Some(parsed)));
    }

    if let Some(ref path) = args.input_file {
        let raw = if path == Path::new("-") {
            let mut buf = String::new();
            io::stdin()
                .read_to_string(&mut buf)
                .map_err(|err| RunError::InvalidInput(format!("failed to read stdin: {err}")))?;
            buf
        } else {
            fs::read_to_string(path).map_err(|source| RunError::InputFileIo {
                path: path.clone(),
                source,
            })?
        };
        let parsed: serde_json::Value = serde_json::from_str(&raw).map_err(|err| {
            RunError::InvalidInput(format!("input file is not valid JSON: {err}"))
        })?;
        return Ok((Some(parsed.clone()), Some(parsed)));
    }

    // Non-blocking piped stdin probe (handles regular files, Unix FIFOs, and Windows pipes).
    if probe_stdin
        && !io::stdin().is_terminal()
        && !is_empty_regular_stdin_file()
        && let Some(buf) = read_piped_input_with_timeout(io::stdin(), DEFAULT_STDIN_PROBE_TIMEOUT)?
    {
        let parsed: serde_json::Value = serde_json::from_str(&buf).map_err(|err| {
            RunError::InvalidInput(format!("stdin input is not valid JSON: {err}"))
        })?;
        return Ok((Some(parsed.clone()), Some(parsed)));
    }

    // Fall back to saved `INPUT.json` (read-only) for validation without creating a temp copy.
    let saved_input = storage_dir.join("key_value_stores/default/INPUT.json");
    if saved_input.is_file() {
        let raw = fs::read_to_string(&saved_input)?;
        let parsed: serde_json::Value = serde_json::from_str(&raw).map_err(|err| {
            RunError::InvalidInput(format!("saved `INPUT.json` is not valid JSON: {err}"))
        })?;
        return Ok((None, Some(parsed)));
    }

    Ok((None, None))
}

fn is_empty_regular_stdin_file() -> bool {
    #[cfg(unix)]
    {
        fs::metadata("/dev/stdin").is_ok_and(|meta| meta.file_type().is_file() && meta.len() == 0)
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Probes a `Read` stream (such as process stdin, a Unix FIFO, or a Windows pipe) non-blockingly
/// up to `probe_timeout` for its first byte; if data arrives, reads to EOF (bounded) and returns
/// `Ok(Some(text))`, or `Ok(None)` if the stream is empty or idle.
pub fn read_piped_input_with_timeout<R: Read + Send + 'static>(
    mut reader: R,
    probe_timeout: Duration,
) -> Result<Option<String>, RunError> {
    let (first_tx, first_rx) = std::sync::mpsc::sync_channel::<io::Result<Option<u8>>>(1);
    let (rest_tx, rest_rx) = std::sync::mpsc::sync_channel::<io::Result<Vec<u8>>>(1);

    std::thread::spawn(move || {
        let mut first_byte = [0u8; 1];
        match reader.read(&mut first_byte) {
            Ok(0) => {
                let _ = first_tx.send(Ok(None));
            }
            Ok(_) => {
                if first_tx.send(Ok(Some(first_byte[0]))).is_err() {
                    return;
                }
                let mut rest = Vec::new();
                let mut limited = reader.take(MAX_PIPED_STDIN_BYTES as u64);
                let res = limited.read_to_end(&mut rest).map(|_| rest);
                let _ = rest_tx.send(res);
            }
            Err(err) => {
                let _ = first_tx.send(Err(err));
            }
        }
    });

    match first_rx.recv_timeout(probe_timeout) {
        Ok(Ok(Some(first_byte))) => {
            let rest = rest_rx
                .recv_timeout(Duration::from_secs(5))
                .map_err(|_| {
                    RunError::InvalidInput("timed out waiting for EOF on piped stdin".to_owned())
                })?
                .map_err(|err| RunError::InvalidInput(format!("failed to read stdin: {err}")))?;
            let mut full = Vec::with_capacity(1 + rest.len());
            full.push(first_byte);
            full.extend_from_slice(&rest);
            let text = String::from_utf8(full).map_err(|_| {
                RunError::InvalidInput("piped stdin input is not valid UTF-8".to_owned())
            })?;
            if text.trim().is_empty() {
                Ok(None)
            } else {
                Ok(Some(text))
            }
        }
        Ok(Ok(None))
        | Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Ok(None),
        Ok(Err(err)) => Err(RunError::InvalidInput(format!(
            "failed to read stdin: {err}"
        ))),
    }
}

fn validate_input_against_schema(
    input: &serde_json::Value,
    schema_source: &str,
) -> Result<(), RunError> {
    let schema: serde_json::Value = serde_json::from_str(schema_source)
        .map_err(|err| RunError::InvalidManifest(format!("input.schema.json: {err}")))?;
    let validator = jsonschema::draft202012::new(&schema)
        .map_err(|err| RunError::InvalidManifest(format!("input.schema.json: {err}")))?;
    let errors: Vec<String> = validator
        .iter_errors(input)
        .map(|err| format!("{}: {err}", err.instance_path()))
        .collect();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(RunError::InvalidInput(format!(
            "input failed `input.schema.json` validation: {}",
            errors.join("; ")
        )))
    }
}

/// Discovers an optional local Collie or Foxhound engine binary from its override env var
/// (`GOODFETCH_COLLIE_BIN` / `GOODFETCH_FOXHOUND_BIN`) or `PATH` (`goodfetch-<product>`, `<product>`).
/// Shared across `run.rs` and `doctor.rs`.
pub fn discover_engine_binary(
    product: Product,
    env: &BTreeMap<String, String>,
) -> Option<DiscoveredEngineBinary> {
    let (env_var, prefixed_bin, short_bin) = match product {
        Product::Collie => ("GOODFETCH_COLLIE_BIN", "goodfetch-collie", "collie"),
        Product::Foxhound => ("GOODFETCH_FOXHOUND_BIN", "goodfetch-foxhound", "foxhound"),
    };
    if let Some(configured) = get_env_var(env, env_var)
        && !configured.trim().is_empty()
    {
        let p = PathBuf::from(configured);
        if is_executable_file(&p) {
            return Some(DiscoveredEngineBinary {
                path: p,
                source: format!("env:{env_var}"),
            });
        }
    }
    let path_env = get_env_var(env, "PATH");
    let pathext_env = get_env_var(env, "PATHEXT");
    for bin_name in [prefixed_bin, short_bin] {
        if let Some(found) = find_in_path_with_pathext(bin_name, path_env, pathext_env) {
            return Some(DiscoveredEngineBinary {
                path: found,
                source: "path".to_owned(),
            });
        }
    }
    None
}

/// Returns `true` if `path` is a regular file executable on the current host OS (checks Unix
/// execute bits `mode & 0o111 != 0`).
pub fn is_executable_file(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path)
            .is_ok_and(|meta| meta.is_file() && (meta.permissions().mode() & 0o111 != 0))
    }
    #[cfg(not(unix))]
    {
        path.is_file()
    }
}

/// Locates an executable binary on `PATH` using current host OS semantics.
pub fn find_in_path(binary: &str, path_env: Option<&str>) -> Option<PathBuf> {
    let pathext = std::env::var("PATHEXT").ok();
    find_in_path_with_pathext(binary, path_env, pathext.as_deref())
}

/// Locates an executable binary on `PATH` with an explicit `PATHEXT` value.
pub fn find_in_path_with_pathext(
    binary: &str,
    path_env: Option<&str>,
    pathext_env: Option<&str>,
) -> Option<PathBuf> {
    find_in_path_impl(binary, path_env, pathext_env, cfg!(windows))
}

/// Cross-OS PATH lookup core (parameterized on `windows_mode` so Windows `.cmd`/`.exe`
/// precedence is also directly unit-testable on non-Windows hosts).
pub fn find_in_path_impl(
    binary: &str,
    path_env: Option<&str>,
    pathext_env: Option<&str>,
    windows_mode: bool,
) -> Option<PathBuf> {
    let path_str = path_env?;
    if windows_mode {
        let has_extension = Path::new(binary).extension().is_some();
        let exts: Vec<String> = pathext_env
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(".EXE;.CMD;.BAT;.COM")
            .split(';')
            .map(str::trim)
            .filter(|e| !e.is_empty())
            .map(|e| {
                let lower = e.to_ascii_lowercase();
                if lower.starts_with('.') {
                    lower
                } else {
                    format!(".{lower}")
                }
            })
            .collect();

        for dir in std::env::split_paths(path_str) {
            if has_extension {
                let candidate = dir.join(binary);
                if candidate.is_file() {
                    return Some(candidate);
                }
                continue;
            }
            for ext in &exts {
                let with_ext = dir.join(format!("{binary}{ext}"));
                if with_ext.is_file() {
                    return Some(with_ext);
                }
                let upper_ext = dir.join(format!("{binary}{}", ext.to_ascii_uppercase()));
                if upper_ext.is_file() {
                    return Some(upper_ext);
                }
            }
        }
        // Only fall back to extensionless path after all PATHEXT candidates have been checked.
        for dir in std::env::split_paths(path_str) {
            let candidate = dir.join(binary);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    } else {
        for dir in std::env::split_paths(path_str) {
            let candidate = dir.join(binary);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
        None
    }
}

/// Resolves the host command `(program, args, runtime_kind)` from manifests or project files.
pub fn resolve_host_command(
    dir: &Path,
    manifests: Option<&SplitManifests>,
    env: &BTreeMap<String, String>,
) -> Result<(String, Vec<String>, String), RunError> {
    let path_env = get_env_var(env, "PATH");
    let pathext_env = get_env_var(env, "PATHEXT");

    // 1. Explicit `command = [...]` in `goodfetch-cloud.toml`.
    if let Some(cmd) = manifests
        .and_then(|m| m.cloud.as_ref())
        .and_then(|c| c.command.as_ref())
        && let Some((program, rest)) = cmd.split_first()
    {
        let kind = classify_program_runtime(program);
        return Ok((program.clone(), rest.to_vec(), kind));
    }

    // 2. Explicit `main` + optional `runtime` in `goodfetch-cloud.toml` or `entry.program` in `goodfetch-recipe.toml`.
    let explicit_entry = manifests
        .and_then(|m| m.cloud.as_ref())
        .and_then(|c| {
            c.main
                .as_deref()
                .map(|m| (m, c.runtime.as_ref().map(|r| r.language)))
        })
        .or_else(|| {
            manifests
                .and_then(|m| m.recipe.as_ref())
                .and_then(|r| r.entry_program.as_deref().map(|p| (p, r.runtime_language)))
        });

    if let Some((entry_path, lang_opt)) = explicit_entry {
        let lang = lang_opt.or_else(|| infer_language_from_extension(entry_path));
        match lang {
            Some(RuntimeLanguage::Node) => {
                if entry_path.ends_with(".ts") || entry_path.ends_with(".mts") {
                    if find_in_path_with_pathext("tsx", path_env, pathext_env).is_some() {
                        return Ok((
                            "tsx".to_owned(),
                            vec![entry_path.to_owned()],
                            "node".to_owned(),
                        ));
                    }
                    return Ok((
                        "node".to_owned(),
                        vec![
                            "--experimental-strip-types".to_owned(),
                            entry_path.to_owned(),
                        ],
                        "node".to_owned(),
                    ));
                }
                return Ok((
                    "node".to_owned(),
                    vec![entry_path.to_owned()],
                    "node".to_owned(),
                ));
            }
            Some(RuntimeLanguage::Python) => {
                let (prog, mut args) = resolve_python_launcher(dir, path_env, pathext_env);
                args.push(entry_path.to_owned());
                return Ok((prog, args, "python".to_owned()));
            }
            Some(RuntimeLanguage::Rust) => {
                return Ok((
                    "cargo".to_owned(),
                    vec!["run".to_owned()],
                    "rust".to_owned(),
                ));
            }
            None => {
                if entry_path.ends_with(".sh") {
                    return Ok((
                        "sh".to_owned(),
                        vec![entry_path.to_owned()],
                        "shell".to_owned(),
                    ));
                }
                if entry_path.ends_with(".go") {
                    return Ok((
                        "go".to_owned(),
                        vec!["run".to_owned(), entry_path.to_owned()],
                        "go".to_owned(),
                    ));
                }
            }
        }
    }

    // 3. Auto-detect runtime from project files in `dir`.
    if dir.join("package.json").is_file() {
        let pkg = fs::read_to_string(dir.join("package.json"))
            .ok()
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok());
        let has_start_script = pkg.as_ref().is_some_and(|p| {
            p.get("scripts")
                .and_then(|s| s.get("start"))
                .and_then(serde_json::Value::as_str)
                .is_some_and(|s| !s.trim().is_empty())
        });

        if has_start_script {
            if dir.join("pnpm-lock.yaml").is_file()
                && find_in_path_with_pathext("pnpm", path_env, pathext_env).is_some()
            {
                return Ok((
                    "pnpm".to_owned(),
                    vec!["start".to_owned()],
                    "node".to_owned(),
                ));
            }
            if dir.join("yarn.lock").is_file()
                && find_in_path_with_pathext("yarn", path_env, pathext_env).is_some()
            {
                return Ok((
                    "yarn".to_owned(),
                    vec!["start".to_owned()],
                    "node".to_owned(),
                ));
            }
            if (dir.join("bun.lock").is_file() || dir.join("bun.lockb").is_file())
                && find_in_path_with_pathext("bun", path_env, pathext_env).is_some()
            {
                return Ok((
                    "bun".to_owned(),
                    vec!["run".to_owned(), "start".to_owned()],
                    "node".to_owned(),
                ));
            }
            return Ok((
                "npm".to_owned(),
                vec!["start".to_owned()],
                "node".to_owned(),
            ));
        }

        if let Some(main_js) = pkg
            .as_ref()
            .and_then(|p| p.get("main"))
            .and_then(serde_json::Value::as_str)
        {
            if main_js.ends_with(".ts") || main_js.ends_with(".mts") {
                if find_in_path_with_pathext("tsx", path_env, pathext_env).is_some() {
                    return Ok((
                        "tsx".to_owned(),
                        vec![main_js.to_owned()],
                        "node".to_owned(),
                    ));
                }
                return Ok((
                    "node".to_owned(),
                    vec!["--experimental-strip-types".to_owned(), main_js.to_owned()],
                    "node".to_owned(),
                ));
            }
            return Ok((
                "node".to_owned(),
                vec![main_js.to_owned()],
                "node".to_owned(),
            ));
        }
        if dir.join("index.js").is_file() {
            return Ok((
                "node".to_owned(),
                vec!["index.js".to_owned()],
                "node".to_owned(),
            ));
        }
    }

    if (dir.join("deno.json").is_file() || dir.join("deno.jsonc").is_file())
        && find_in_path_with_pathext("deno", path_env, pathext_env).is_some()
    {
        return Ok((
            "deno".to_owned(),
            vec!["task".to_owned(), "start".to_owned()],
            "deno".to_owned(),
        ));
    }

    if dir.join("main.py").is_file() {
        let (prog, mut args) = resolve_python_launcher(dir, path_env, pathext_env);
        args.push("main.py".to_owned());
        return Ok((prog, args, "python".to_owned()));
    }

    if dir.join("go.mod").is_file() {
        return Ok((
            "go".to_owned(),
            vec!["run".to_owned(), ".".to_owned()],
            "go".to_owned(),
        ));
    }

    if dir.join("Cargo.toml").is_file() {
        return Ok((
            "cargo".to_owned(),
            vec!["run".to_owned()],
            "rust".to_owned(),
        ));
    }

    for script in ["run.sh", "main.sh"] {
        if dir.join(script).is_file() {
            return Ok(("sh".to_owned(), vec![script.to_owned()], "shell".to_owned()));
        }
    }

    Err(RunError::CommandNotDetected(dir.to_path_buf()))
}

fn infer_language_from_extension(path: &str) -> Option<RuntimeLanguage> {
    if path.ends_with(".js")
        || path.ends_with(".mjs")
        || path.ends_with(".cjs")
        || path.ends_with(".ts")
        || path.ends_with(".mts")
    {
        Some(RuntimeLanguage::Node)
    } else if path.ends_with(".py") {
        Some(RuntimeLanguage::Python)
    } else if path.ends_with(".rs") {
        Some(RuntimeLanguage::Rust)
    } else {
        None
    }
}

fn resolve_python_launcher(
    dir: &Path,
    path_env: Option<&str>,
    pathext_env: Option<&str>,
) -> (String, Vec<String>) {
    let venv_unix = dir.join(".venv/bin/python");
    if venv_unix.is_file() {
        return (venv_unix.display().to_string(), Vec::new());
    }
    let venv_win = dir.join(".venv/Scripts/python.exe");
    if venv_win.is_file() {
        return (venv_win.display().to_string(), Vec::new());
    }
    if (dir.join("uv.lock").is_file() || dir.join("pyproject.toml").is_file())
        && find_in_path_with_pathext("uv", path_env, pathext_env).is_some()
    {
        return ("uv".to_owned(), vec!["run".to_owned()]);
    }
    if find_in_path_with_pathext("python3", path_env, pathext_env).is_some() {
        ("python3".to_owned(), Vec::new())
    } else {
        ("python".to_owned(), Vec::new())
    }
}

/// Classifies a program binary path into a normalized runtime label (stripping `.exe`/`.cmd`/`.bat`/`.com`).
pub fn classify_program_runtime(program: &str) -> String {
    let raw_base = program
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(program)
        .to_ascii_lowercase();
    let base = raw_base
        .strip_suffix(".exe")
        .or_else(|| raw_base.strip_suffix(".cmd"))
        .or_else(|| raw_base.strip_suffix(".bat"))
        .or_else(|| raw_base.strip_suffix(".com"))
        .unwrap_or(raw_base.as_str());

    if base.starts_with("node") || matches!(base, "npm" | "pnpm" | "yarn" | "bun" | "tsx") {
        "node".to_owned()
    } else if base == "deno" {
        "deno".to_owned()
    } else if base.starts_with("python") || base == "uv" {
        "python".to_owned()
    } else if base == "go" {
        "go".to_owned()
    } else if base == "cargo" {
        "rust".to_owned()
    } else if matches!(base, "sh" | "bash" | "zsh" | "cmd" | "pwsh" | "powershell") {
        "shell".to_owned()
    } else {
        "custom".to_owned()
    }
}

struct ContainerCleanup {
    engine: ContainerEngine,
    container_name: String,
    tool_env: BTreeMap<String, String>,
}

struct SpawnOptions<'a> {
    program: &'a str,
    args: &'a [String],
    cwd: &'a Path,
    env: &'a BTreeMap<String, String>,
    secrets: &'a [SecretString],
    timeout_secs: Option<u64>,
    stop_signal: Option<StopSignal>,
    stream_output: Option<OutputMode>,
    cloud_sim: Option<&'a CloudSimServer>,
    container_cleanup: Option<ContainerCleanup>,
    enable_os_signals: bool,
    stop_trigger: Option<mpsc::Receiver<()>>,
    grace_override: Option<Duration>,
}

async fn spawn_and_mask(mut opts: SpawnOptions<'_>) -> Result<(i32, String), RunError> {
    let mut cmd = Command::new(opts.program);
    cmd.args(opts.args)
        .current_dir(opts.cwd)
        .env_clear()
        .envs(opts.env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    // Isolate host child into its own process group so timeouts and interrupts terminate the
    // entire process tree (preventing surviving grandchildren from holding stdout/stderr pipes open).
    #[cfg(unix)]
    cmd.process_group(0);

    let mut child = cmd.spawn().map_err(|source| RunError::SpawnFailed {
        program: opts.program.to_owned(),
        source,
    })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let out_secrets = opts.secrets.to_vec();
    let err_secrets = opts.secrets.to_vec();

    let mut stdout_task = tokio::spawn(async move {
        drain_masked_stream(
            stdout_pipe,
            &out_secrets,
            match opts.stream_output {
                Some(OutputMode::Human) => StreamTarget::Stdout,
                Some(OutputMode::Json) => StreamTarget::Stderr,
                None => StreamTarget::CaptureOnly,
            },
        )
        .await
    });

    let mut stderr_task = tokio::spawn(async move {
        drain_masked_stream(
            stderr_pipe,
            &err_secrets,
            match opts.stream_output {
                Some(OutputMode::Human | OutputMode::Json) => StreamTarget::Stderr,
                None => StreamTarget::CaptureOnly,
            },
        )
        .await
    });

    let (mut stop_rx, os_signal_task) =
        setup_stop_channel(opts.enable_os_signals, opts.stop_trigger.take());

    let effective_stop_signal = opts.stop_signal.unwrap_or(StopSignal::SigTerm);
    let timeout_grace = opts.grace_override.unwrap_or(DEFAULT_TIMEOUT_GRACE);
    let interrupt_grace = opts.grace_override.unwrap_or(DEFAULT_INTERRUPT_GRACE);

    let wait_outcome = wait_child_with_lifecycle(
        &mut child,
        &ChildWaitConfig {
            program: opts.program,
            timeout_secs: opts.timeout_secs,
            stop_signal: effective_stop_signal,
            timeout_grace,
            interrupt_grace,
            cloud_sim: opts.cloud_sim,
            container_cleanup: opts.container_cleanup.as_ref(),
        },
        &mut stop_rx,
    )
    .await;

    if let Some(handle) = os_signal_task {
        handle.abort();
    }

    match wait_outcome {
        Ok(status) => {
            let out_bytes = await_pipe_bounded(&mut stdout_task).await;
            let err_bytes = await_pipe_bounded(&mut stderr_task).await;

            let mut combined = String::from_utf8_lossy(&out_bytes).into_owned();
            if !err_bytes.is_empty() {
                combined.push_str(&String::from_utf8_lossy(&err_bytes));
            }
            Ok((status.code().unwrap_or(1), combined))
        }
        Err(err) => {
            let _ = await_pipe_bounded(&mut stdout_task).await;
            let _ = await_pipe_bounded(&mut stderr_task).await;
            Err(err)
        }
    }
}

fn setup_stop_channel(
    enable_os_signals: bool,
    external_rx: Option<mpsc::Receiver<()>>,
) -> (
    Option<mpsc::Receiver<()>>,
    Option<tokio::task::JoinHandle<()>>,
) {
    if !enable_os_signals {
        return (external_rx, None);
    }

    let (tx, rx) = mpsc::channel::<()>(4);
    let handle = tokio::spawn(async move {
        let mut ext = external_rx;
        #[cfg(unix)]
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();

        loop {
            #[cfg(unix)]
            {
                tokio::select! {
                    res = tokio::signal::ctrl_c() => {
                        if res.is_ok() && tx.send(()).await.is_err() {
                            break;
                        }
                    }
                    _ = async {
                        match sigterm.as_mut() {
                            Some(s) => { s.recv().await; }
                            None => std::future::pending::<()>().await,
                        }
                    } => {
                        if tx.send(()).await.is_err() {
                            break;
                        }
                    }
                    msg = async {
                        match ext.as_mut() {
                            Some(r) => r.recv().await,
                            None => std::future::pending::<Option<()>>().await,
                        }
                    } => {
                        match msg {
                            Some(()) => {
                                if tx.send(()).await.is_err() {
                                    break;
                                }
                            }
                            None => { ext = None; }
                        }
                    }
                }
            }
            #[cfg(not(unix))]
            {
                tokio::select! {
                    res = tokio::signal::ctrl_c() => {
                        if res.is_ok() && tx.send(()).await.is_err() {
                            break;
                        }
                    }
                    msg = async {
                        match ext.as_mut() {
                            Some(r) => r.recv().await,
                            None => std::future::pending::<Option<()>>().await,
                        }
                    } => {
                        match msg {
                            Some(()) => {
                                if tx.send(()).await.is_err() {
                                    break;
                                }
                            }
                            None => { ext = None; }
                        }
                    }
                }
            }
        }
    });

    (Some(rx), Some(handle))
}

struct ChildWaitConfig<'a> {
    program: &'a str,
    timeout_secs: Option<u64>,
    stop_signal: StopSignal,
    timeout_grace: Duration,
    interrupt_grace: Duration,
    cloud_sim: Option<&'a CloudSimServer>,
    container_cleanup: Option<&'a ContainerCleanup>,
}

async fn wait_child_with_lifecycle(
    child: &mut Child,
    cfg: &ChildWaitConfig<'_>,
    stop_rx: &mut Option<mpsc::Receiver<()>>,
) -> Result<std::process::ExitStatus, RunError> {
    let deadline = cfg
        .timeout_secs
        .map(|s| tokio::time::Instant::now() + Duration::from_secs(s));

    tokio::select! {
        res = child.wait() => {
            res.map_err(|source| RunError::SpawnFailed {
                program: cfg.program.to_owned(),
                source,
            })
        }
        _ = async {
            match deadline {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending::<()>().await,
            }
        } => {
            if let Some(sim) = cfg.cloud_sim {
                sim.trigger_persist_state(false);
            }
            graceful_then_force_kill(
                child,
                cfg.stop_signal,
                cfg.timeout_grace,
                cfg.container_cleanup,
                stop_rx,
            )
            .await;
            Err(RunError::TimedOut(cfg.timeout_secs.unwrap_or(0)))
        }
        Some(()) = async {
            match stop_rx.as_mut() {
                Some(rx) => rx.recv().await,
                None => std::future::pending::<Option<()>>().await,
            }
        } => {
            // First SIGINT/SIGTERM: broadcast `migrating` + `persistState { isMigrating: true }`,
            // deliver `[run].stop_signal` (or `docker`/`podman stop`), and allow up to the 30 s
            // rehearsal grace window unless a second signal requests immediate termination.
            if let Some(sim) = cfg.cloud_sim {
                sim.trigger_migrating();
                sim.trigger_persist_state(true);
            }
            graceful_then_force_kill(
                child,
                cfg.stop_signal,
                cfg.interrupt_grace,
                cfg.container_cleanup,
                stop_rx,
            )
            .await;
            Err(RunError::Interrupted)
        }
    }
}

async fn graceful_then_force_kill(
    child: &mut Child,
    stop_signal: StopSignal,
    grace: Duration,
    container_cleanup: Option<&ContainerCleanup>,
    stop_rx: &mut Option<mpsc::Receiver<()>>,
) {
    if let Some(cleanup) = container_cleanup {
        let grace_secs = grace.as_secs().max(1).to_string();
        let engine_bin = cleanup.engine.binary_name().to_owned();
        let name = cleanup.container_name.clone();
        let env = cleanup.tool_env.clone();
        tokio::spawn(async move {
            let _ = Command::new(engine_bin)
                .args(["stop", "-t", &grace_secs, &name])
                .env_clear()
                .envs(&env)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await;
        });
    } else {
        send_graceful_stop_to_child(child, stop_signal).await;
    }

    let exited_cleanly = tokio::select! {
        res = child.wait() => res.is_ok(),
        _ = tokio::time::sleep(grace) => false,
        Some(()) = async {
            match stop_rx.as_mut() {
                Some(rx) => rx.recv().await,
                None => std::future::pending::<Option<()>>().await,
            }
        } => false,
    };

    if !exited_cleanly {
        if let Some(cleanup) = container_cleanup {
            let _ = tokio::time::timeout(
                Duration::from_secs(5),
                Command::new(cleanup.engine.binary_name())
                    .args(["rm", "-f", &cleanup.container_name])
                    .env_clear()
                    .envs(&cleanup.tool_env)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status(),
            )
            .await;
        }
        force_kill_child(child).await;
    }
}

async fn send_graceful_stop_to_child(child: &Child, stop_signal: StopSignal) {
    #[cfg(unix)]
    if let Some(pid) = child.id() {
        let sig = stop_signal.kill_signal_name();
        let pgid_arg = format!("-{pid}");
        let _ = Command::new("/bin/kill")
            .args(["-s", sig, "--", &pgid_arg])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
    }
    #[cfg(windows)]
    {
        let _ = stop_signal;
        if let Some(pid) = child.id() {
            let _ = Command::new("taskkill")
                .args(["/PID", &pid.to_string(), "/T"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await;
        }
    }
    #[cfg(not(any(unix, windows)))]
    let _ = (child, stop_signal);
}

async fn force_kill_child(child: &mut Child) {
    #[cfg(unix)]
    if let Some(pid) = child.id() {
        let pgid_arg = format!("-{pid}");
        let _ = Command::new("/bin/kill")
            .args(["-s", "KILL", "--", &pgid_arg])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
    }
    #[cfg(windows)]
    if let Some(pid) = child.id() {
        let _ = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
    }
    let _ = child.kill().await;
    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
}

async fn await_pipe_bounded(task: &mut tokio::task::JoinHandle<Vec<u8>>) -> Vec<u8> {
    match tokio::time::timeout(PIPE_DRAIN_BOUND, &mut *task).await {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) => Vec::new(),
        Err(_) => {
            task.abort();
            Vec::new()
        }
    }
}

#[derive(Clone, Copy)]
enum StreamTarget {
    Stdout,
    Stderr,
    CaptureOnly,
}

async fn drain_masked_stream<R: tokio::io::AsyncRead + Unpin>(
    reader_opt: Option<R>,
    secrets: &[SecretString],
    target: StreamTarget,
) -> Vec<u8> {
    let Some(mut reader) = reader_opt else {
        return Vec::new();
    };
    let mut masker = SecretMasker::from_secrets(secrets.iter());
    let mut captured = Vec::new();
    let mut chunk = Zeroizing::new([0u8; 4096]);

    loop {
        match reader.read(chunk.as_mut()).await {
            Ok(0) => break,
            Ok(n) => {
                let safe = masker.push_chunk(&chunk[..n]);
                emit_and_capture(&safe, target, &mut captured).await;
            }
            Err(_) => break,
        }
    }
    let tail = masker.finish();
    emit_and_capture(&tail, target, &mut captured).await;
    captured
}

async fn emit_and_capture(bytes: &[u8], target: StreamTarget, captured: &mut Vec<u8>) {
    if bytes.is_empty() {
        return;
    }
    match target {
        StreamTarget::Stdout => {
            let mut stdout = tokio::io::stdout();
            let _ = stdout.write_all(bytes).await;
            let _ = stdout.flush().await;
        }
        StreamTarget::Stderr => {
            let mut stderr = tokio::io::stderr();
            let _ = stderr.write_all(bytes).await;
            let _ = stderr.flush().await;
        }
        StreamTarget::CaptureOnly => {
            if captured.len() < MAX_CAPTURED_LOG_BYTES {
                let remaining = MAX_CAPTURED_LOG_BYTES - captured.len();
                let take = bytes.len().min(remaining);
                captured.extend_from_slice(&bytes[..take]);
            }
        }
    }
}

/// Streams all emitted dataset JSON / JSONL rows under `<storage_dir>/datasets/<dataset>/`
/// (and top-level `<storage_dir>/*.{json,jsonl,ndjson}` when `output_layout == OutputLayout::Files`)
/// through the already-compiled `QualityEvaluator` (`0` compiles per emitted row).
fn evaluate_emitted_datasets(
    storage_dir: &Path,
    output_layout: OutputLayout,
    primary_dataset: Option<&str>,
    evaluator: &mut QualityEvaluator,
) -> Result<(), RunError> {
    let datasets_root = storage_dir.join("datasets");
    if datasets_root.is_dir() {
        let mut ds_dirs: Vec<(String, PathBuf)> = fs::read_dir(&datasets_root)?
            .flatten()
            .filter_map(|entry| {
                let ft = entry.file_type().ok()?;
                if ft.is_dir() {
                    let name = entry.file_name().to_str()?.to_owned();
                    Some((name, entry.path()))
                } else {
                    None
                }
            })
            .collect();
        ds_dirs.sort_by(|a, b| a.0.cmp(&b.0));

        for (ds_name, ds_path) in ds_dirs {
            let mut files: Vec<PathBuf> = fs::read_dir(&ds_path)?
                .flatten()
                .filter_map(|e| {
                    let ft = e.file_type().ok()?;
                    if ft.is_file() { Some(e.path()) } else { None }
                })
                .collect();
            files.sort();

            for file in files {
                evaluate_dataset_file(&ds_name, &file, evaluator)?;
            }
        }
    }

    if output_layout == OutputLayout::Files && storage_dir.is_dir() {
        let mut top_files: Vec<PathBuf> = fs::read_dir(storage_dir)?
            .flatten()
            .filter_map(|entry| {
                let ft = entry.file_type().ok()?;
                if !ft.is_file() {
                    return None;
                }
                let path = entry.path();
                let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
                if matches!(ext, "json" | "jsonl" | "ndjson") {
                    Some(path)
                } else {
                    None
                }
            })
            .collect();
        top_files.sort();

        for file in top_files {
            if file.file_name().and_then(|n| n.to_str()) == Some(CRAWLEE_METADATA_FILE) {
                continue;
            }
            let stem = file
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("default");
            let target_ds = if evaluator.has_dataset(stem) {
                stem
            } else if let Some(primary) = primary_dataset {
                primary
            } else {
                stem
            };
            evaluate_dataset_file(target_ds, &file, evaluator)?;
        }
    }

    Ok(())
}

fn evaluate_dataset_file(
    ds_name: &str,
    file: &Path,
    evaluator: &mut QualityEvaluator,
) -> Result<(), RunError> {
    if file.file_name().and_then(|n| n.to_str()) == Some(CRAWLEE_METADATA_FILE) {
        return Ok(());
    }
    let ext = file.extension().and_then(|e| e.to_str()).unwrap_or("");
    if ext == "json" {
        let raw = fs::read(file)?;
        let val: serde_json::Value =
            serde_json::from_slice(&raw).map_err(|err| RunError::CorruptDataset {
                path: file.to_path_buf(),
                reason: err.to_string(),
            })?;
        match val {
            serde_json::Value::Array(rows) => {
                for row in &rows {
                    evaluator.observe_row(ds_name, row);
                }
            }
            other => evaluator.observe_row(ds_name, &other),
        }
    } else if matches!(ext, "jsonl" | "ndjson") {
        let handle = fs::File::open(file)?;
        let reader = BufReader::new(handle);
        for (idx, line_res) in reader.lines().enumerate() {
            let line = line_res?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let row: serde_json::Value =
                serde_json::from_str(trimmed).map_err(|err| RunError::CorruptDataset {
                    path: file.to_path_buf(),
                    reason: format!("line {}: {err}", idx + 1),
                })?;
            evaluator.observe_row(ds_name, &row);
        }
    }
    Ok(())
}
