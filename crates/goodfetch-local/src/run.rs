use std::collections::BTreeMap;
use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use clap::{ArgAction, Args};
use goodfetch_core::output::{print_error, print_json};
use goodfetch_core::{CliContext, CommandOutcome, ExitCode, OutputMode};
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use thiserror::Error;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use uuid::Uuid;

use crate::cloud_sim::{CloudSimError, CloudSimServer};
use crate::container::{
    CloudCostEstimate, ContainerEngine, ContainerError, ContainerRunSpec,
    DEFAULT_CONTAINER_MEMORY_MIB, build_container_build_args, build_container_run_args,
    derive_local_image_tag, estimate_cloud_cost,
};
use crate::field_rules::{DataQualitySummary, QualityCompileError, QualityEvaluator};
use crate::manifest::{
    CLOUD_MANIFEST_FILE, INPUT_SCHEMA_FILE, Product, RECIPE_MANIFEST_FILE, RuntimeLanguage,
    SplitManifests, inspect_raw_step_list_header, validate_recipe_manifests,
};
use crate::secrets::{
    SecretMasker, SecretResolutionError, SecretResolutionOptions, build_child_env, resolve_secrets,
};
use crate::step_list::{
    StepListError, StepListRunContext, check_format_major, is_step_list, run_step_list,
};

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

    /// Bind-mount the Recipe directory into `/app` inside the container for iterative development.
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

    /// Opt-in proxy profile name forwarded to the run environment.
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
    #[arg(long = "no-purge", action = ArgAction::SetTrue)]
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
    #[error(transparent)]
    Secrets(#[from] SecretResolutionError),
    #[error(transparent)]
    Container(#[from] ContainerError),
    #[error(transparent)]
    CloudSim(#[from] CloudSimError),
    #[error(transparent)]
    QualityCompile(#[from] QualityCompileError),
    #[error(
        "recipe declares `product = \"{product}\"`, but no local `{product}` binary was found (set `{env_var}` or install `{product}` on PATH; Goodfetch CLI never auto-downloads engine binaries)"
    )]
    EngineBinaryNotFound {
        product: &'static str,
        env_var: &'static str,
    },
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
    #[error("storage error: {0}")]
    StorageIo(#[from] io::Error),
}

impl RunError {
    pub const fn exit_code(&self) -> ExitCode {
        match self {
            Self::DirectoryNotFound(_) | Self::EngineBinaryNotFound { .. } => ExitCode::NotFound,
            Self::InvalidManifest(_)
            | Self::InvalidInput(_)
            | Self::Secrets(_)
            | Self::Container(_)
            | Self::QualityCompile(_)
            | Self::CommandNotDetected(_) => ExitCode::InvalidInput,
            Self::StepList(err) => err.exit_code(),
            Self::TimedOut(_) => ExitCode::Timeout,
            Self::CloudSim(_)
            | Self::SpawnFailed { .. }
            | Self::ContainerBuildFailed(_)
            | Self::StorageIo(_) => ExitCode::General,
        }
    }

    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::DirectoryNotFound(_) => "directory_not_found",
            Self::InvalidManifest(_) => "invalid_manifest",
            Self::StepList(err) => err.error_code(),
            Self::InvalidInput(_) => "invalid_input",
            Self::Secrets(_) => "secret_resolution_failed",
            Self::Container(_) => "invalid_container_options",
            Self::CloudSim(_) => "cloud_sim_failed",
            Self::QualityCompile(_) => "quality_schema_error",
            Self::EngineBinaryNotFound { .. } => "engine_binary_not_found",
            Self::CommandNotDetected(_) => "command_not_detected",
            Self::SpawnFailed { .. } => "spawn_failed",
            Self::ContainerBuildFailed(_) => "container_build_failed",
            Self::TimedOut(_) => "run_timed_out",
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
    #[serde(skip_serializing)]
    pub captured_logs: String,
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

    match execute_run(&args, ctx, &parent_env, Some(ctx.output)).await {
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
    let started = Instant::now();
    let dir = match &args.dir {
        Some(p) => p.clone(),
        None => std::env::current_dir()?,
    };
    if !dir.is_dir() {
        return Err(RunError::DirectoryNotFound(dir));
    }

    // 1. Read manifests if present. Check step-list format major BEFORE strict schema rejection
    //    so unknown newer format majors ALWAYS emit the explicit `goodfetch upgrade` error!
    let mut manifest_files = BTreeMap::new();
    let recipe_toml_path = dir.join(RECIPE_MANIFEST_FILE);
    let cloud_toml_path = dir.join(CLOUD_MANIFEST_FILE);
    let input_schema_path = dir.join(INPUT_SCHEMA_FILE);

    if recipe_toml_path.is_file() {
        manifest_files.insert(
            RECIPE_MANIFEST_FILE.to_owned(),
            fs::read_to_string(&recipe_toml_path)?,
        );
    }
    if cloud_toml_path.is_file() {
        let raw_cloud = fs::read_to_string(&cloud_toml_path)?;
        if let Some(raw_format) = inspect_raw_step_list_header(&raw_cloud) {
            check_format_major(raw_format.as_deref())?;
        }
        manifest_files.insert(CLOUD_MANIFEST_FILE.to_owned(), raw_cloud);
    }
    if input_schema_path.is_file() {
        manifest_files.insert(
            INPUT_SCHEMA_FILE.to_owned(),
            fs::read_to_string(&input_schema_path)?,
        );
    }

    let manifests: Option<SplitManifests> = if manifest_files.contains_key(RECIPE_MANIFEST_FILE)
        || manifest_files.contains_key(CLOUD_MANIFEST_FILE)
    {
        let validated = validate_recipe_manifests(&manifest_files).map_err(|issues| {
            let joined = issues
                .iter()
                .map(|i| {
                    if i.path.is_empty() {
                        format!("{}: {}", i.file, i.message)
                    } else {
                        format!("{}:{}: {}", i.file, i.path, i.message)
                    }
                })
                .collect::<Vec<_>>()
                .join("; ");
            RunError::InvalidManifest(joined)
        })?;
        Some(validated)
    } else {
        None
    };

    // 2. Prepare `./storage/` and honor `--purge` (default true, preserving `INPUT.json`).
    let storage_dir = dir.join("storage");
    prepare_storage(&storage_dir, args.should_purge())?;

    // 3. Resolve & validate non-clobbering run input (`--input`, `--input-file <path|->`, or non-blocking stdin).
    let (ephemeral_input_json, effective_input_for_validation) =
        resolve_run_input(args, &storage_dir)?;
    if let Some(ref input_val) = effective_input_for_validation
        && let Some(schema_src) = manifest_files.get(INPUT_SCHEMA_FILE)
    {
        validate_input_against_schema(input_val, schema_src)?;
    }

    // 4. Resolve declared Secrets offline (env -> --env-file -> goodfetch-vault `Secrets`).
    let declared_secrets = manifests
        .as_ref()
        .map(SplitManifests::declared_secret_names)
        .unwrap_or_default();
    let resolved_secrets = resolve_secrets(
        &declared_secrets,
        parent_env,
        &SecretResolutionOptions {
            env_file: args.env_file.clone(),
            allow_missing: args.allow_missing_secrets,
            config_paths: ctx.paths.clone(),
            credential_store: ctx.credential_store,
            age_identity: ctx.age_identity.clone(),
        },
    )?;

    // 5. Wave 3 Step-List dispatch seam (`entry = "steps.json"`).
    if let Some(cloud) = manifests.as_ref().and_then(|m| m.cloud.as_ref())
        && is_step_list(cloud)
    {
        let timeout_secs = args
            .timeout
            .or_else(|| cloud.run.as_ref().and_then(|r| r.max_duration_seconds));
        let outcome = run_step_list(StepListRunContext {
            dir: dir.clone(),
            manifest: cloud.clone(),
            input_json: effective_input_for_validation,
            storage_dir: storage_dir.clone(),
            secrets: resolved_secrets.secrets,
            output_mode: ctx.output,
            timeout_seconds: timeout_secs,
        })
        .await?;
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
            quality: None,
            cost_estimate: None,
            captured_logs: String::new(),
        });
    }

    // 6. Enforce `product` discriminator: ONLY check/wire Collie or Foxhound when `product` is
    //    declared in EITHER manifest! For third-party code Recipes (`needs_engine == false`),
    //    NEVER check, download, or spawn Collie/Foxhound!
    let declared_product = manifests.as_ref().and_then(|m| m.product);
    let engine_bin = if let Some(product) = declared_product {
        Some(resolve_local_engine_binary(product, parent_env)?)
    } else {
        None
    };

    // 7. Create non-clobbering temporary input file (auto-cleaned on drop) if caller supplied input.
    let mut _temp_input_file_guard: Option<NamedTempFile> = None;
    let mut _ephemeral_kvs_guard = EphemeralKvsGuard { path: None };
    let mut temp_input_path: Option<PathBuf> = None;
    let mut actor_input_key = "INPUT".to_owned();
    let mut ephemeral_input_bytes: Option<Vec<u8>> = None;

    if let Some(ref input_val) = ephemeral_input_json {
        let bytes =
            serde_json::to_vec(input_val).map_err(|err| RunError::InvalidInput(err.to_string()))?;
        let mut tmp = NamedTempFile::new()?;
        tmp.write_all(&bytes)?;
        tmp.flush()?;
        temp_input_path = Some(tmp.path().to_path_buf());
        _temp_input_file_guard = Some(tmp);

        let key = format!("INPUT_{}", &Uuid::new_v4().simple().to_string()[..12]);
        if !args.cloud_sim {
            let kvs_temp = storage_dir
                .join("key_value_stores/default")
                .join(format!("{key}.json"));
            fs::write(&kvs_temp, &bytes)?;
            _ephemeral_kvs_guard.path = Some(kvs_temp);
        }
        actor_input_key = key;
        ephemeral_input_bytes = Some(bytes);
    }

    // 8. Optionally start `--cloud-sim` loopback server on `127.0.0.1:0`.
    let cloud_sim_server = if args.cloud_sim {
        let srv = CloudSimServer::start(storage_dir.clone()).await?;
        if let Some(bytes) = ephemeral_input_bytes.take() {
            srv.register_ephemeral_input(actor_input_key.clone(), bytes);
        }
        Some(srv)
    } else {
        None
    };

    // 9. Compile Dataset JSON Schema & `field_rules` ONCE before execution (`0` compiles per row).
    let (datasets_decl, primary_ds, rules_decl) =
        match manifests.as_ref().and_then(|m| m.cloud.as_ref()) {
            Some(cloud) => (
                cloud.datasets.as_slice(),
                cloud.primary_dataset.as_deref(),
                cloud.field_rules.as_slice(),
            ),
            None => (&[][..], None, &[][..]),
        };
    let mut evaluator = QualityEvaluator::compile(datasets_decl, primary_ds, rules_decl)?;

    // 10. Build sanitized child environment.
    let mut child_env = build_child_env(
        parent_env,
        &resolved_secrets.extra_env,
        &resolved_secrets.secrets,
        args.pass_token,
    );

    child_env.insert(
        "GOODFETCH_OUTPUT_DIR".to_owned(),
        storage_dir.display().to_string(),
    );
    child_env.insert(
        "CRAWLEE_STORAGE_DIR".to_owned(),
        storage_dir.display().to_string(),
    );
    child_env.insert(
        "APIFY_LOCAL_STORAGE_DIR".to_owned(),
        storage_dir.display().to_string(),
    );
    child_env.insert("ACTOR_INPUT_KEY".to_owned(), actor_input_key.clone());

    if let Some(ref input_path) = temp_input_path {
        child_env.insert(
            "GOODFETCH_INPUT_FILE".to_owned(),
            input_path.display().to_string(),
        );
    } else {
        let saved_input = storage_dir.join("key_value_stores/default/INPUT.json");
        if saved_input.is_file() {
            child_env.insert(
                "GOODFETCH_INPUT_FILE".to_owned(),
                saved_input.display().to_string(),
            );
        }
    }

    if let Some(ref proxy) = args.proxy {
        child_env.insert("GOODFETCH_PROXY_PROFILE".to_owned(), proxy.clone());
    }
    if args.headed {
        child_env.insert("GOODFETCH_HEADED".to_owned(), "1".to_owned());
        child_env.insert("HEADLESS".to_owned(), "false".to_owned());
    }

    if let (Some(product), Some(bin)) = (declared_product, engine_bin.as_ref()) {
        child_env.insert(
            "GOODFETCH_ENGINE_PRODUCT".to_owned(),
            product.as_str().to_owned(),
        );
        child_env.insert("GOODFETCH_ENGINE_BIN".to_owned(), bin.display().to_string());
    }

    let cloud_sim_url = if let Some(ref srv) = cloud_sim_server {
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
        Some(srv.base_url())
    } else {
        // Strictly omit `APIFY_IS_AT_HOME` when `--cloud-sim` is NOT active.
        child_env.remove("APIFY_IS_AT_HOME");
        None
    };

    // Prepare secret masker from resolved Secrets (plus ephemeral run token if `--cloud-sim`).
    let mut secrets_to_mask: Vec<secrecy::SecretString> =
        resolved_secrets.secrets.values().cloned().collect();
    if let Some(ref srv) = cloud_sim_server {
        secrets_to_mask.push(srv.run_token().clone());
    }

    let timeout_secs = args.timeout.or_else(|| {
        manifests
            .as_ref()
            .and_then(|m| m.cloud.as_ref())
            .and_then(|c| c.run.as_ref())
            .and_then(|r| r.max_duration_seconds)
    });

    // 11. Execute either inside container (`--docker`/`--podman`) or directly on the host.
    let (child_exit_code, captured_logs, runtime_kind, cost_estimate) =
        if let Some(engine) = args.container_engine() {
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

            let image_tag =
                derive_local_image_tag(manifests.as_ref().and_then(|m| m.name.as_deref()), &dir);
            let build_args = build_container_build_args(&dir, &image_tag)?;
            let (build_code, _build_logs) = spawn_and_mask(SpawnOptions {
                program: engine.binary_name(),
                args: &build_args,
                cwd: &dir,
                env: parent_env,
                secrets: &secrets_to_mask,
                timeout_secs,
                stream_output,
                cloud_sim: cloud_sim_server.as_ref(),
            })
            .await?;
            if build_code != 0 {
                if let Some(srv) = cloud_sim_server {
                    srv.shutdown().await;
                }
                return Err(RunError::ContainerBuildFailed(build_code));
            }

            // Container env carries only explicit secrets + extra_env + proxy/sim vars.
            let mut container_env = BTreeMap::new();
            for (k, v) in &resolved_secrets.extra_env {
                container_env.insert(k.clone(), v.clone());
            }
            for (k, s) in &resolved_secrets.secrets {
                container_env.insert(k.clone(), s.expose_secret().to_owned());
            }
            if args.pass_token
                && let Some(tok) = parent_env.get(crate::secrets::GOODFETCH_CLOUD_TOKEN_ENV)
            {
                container_env.insert(
                    crate::secrets::GOODFETCH_CLOUD_TOKEN_ENV.to_owned(),
                    tok.clone(),
                );
            }
            if let Some(display) = parent_env.get("DISPLAY") {
                container_env.insert("DISPLAY".to_owned(), display.clone());
            }
            container_env.insert("ACTOR_INPUT_KEY".to_owned(), actor_input_key);

            let run_spec = ContainerRunSpec {
                engine,
                recipe_dir: dir.clone(),
                storage_dir: storage_dir.clone(),
                image_tag,
                dev: args.dev,
                memory_mib: Some(memory_mib),
                cpus: args.cpus,
                debug_port: args.debug,
                proxy_profile: args.proxy.clone(),
                headed: args.headed,
                env: container_env,
                temp_input_file: temp_input_path.clone(),
                command_override: None,
                extra_args: args.extra_args.clone(),
            };
            let run_args = build_container_run_args(&run_spec)?;
            let run_started = Instant::now();
            let (code, logs) = spawn_and_mask(SpawnOptions {
                program: engine.binary_name(),
                args: &run_args,
                cwd: &dir,
                env: parent_env,
                secrets: &secrets_to_mask,
                timeout_secs,
                stream_output,
                cloud_sim: cloud_sim_server.as_ref(),
            })
            .await?;
            let container_ms = u64::try_from(run_started.elapsed().as_millis()).unwrap_or(u64::MAX);
            let estimate = estimate_cloud_cost(memory_mib, container_ms);
            (code, logs, engine.binary_name().to_owned(), Some(estimate))
        } else {
            let (program, mut argv, detected_kind) =
                resolve_host_command(&dir, manifests.as_ref(), parent_env)?;
            argv.extend(args.extra_args.iter().cloned());
            let (code, logs) = spawn_and_mask(SpawnOptions {
                program: &program,
                args: &argv,
                cwd: &dir,
                env: &child_env,
                secrets: &secrets_to_mask,
                timeout_secs,
                stream_output,
                cloud_sim: cloud_sim_server.as_ref(),
            })
            .await?;
            (code, logs, detected_kind, None)
        };

    if let Some(srv) = cloud_sim_server {
        srv.shutdown().await;
    }

    // 12. Evaluate emitted dataset rows streaming in memory (`0` schema compiles per row!).
    evaluate_emitted_datasets(&storage_dir, &mut evaluator)?;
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
        captured_logs,
    })
}

/// Clears `./storage/datasets`, `./storage/request_queues`, and non-input KVS entries when
/// `purge` is true while strictly preserving `./storage/key_value_stores/default/INPUT.json`.
pub fn prepare_storage(storage_dir: &Path, purge: bool) -> io::Result<()> {
    let datasets_dir = storage_dir.join("datasets");
    let queues_dir = storage_dir.join("request_queues");
    let kvs_dir = storage_dir.join("key_value_stores");

    if purge {
        if datasets_dir.exists() {
            fs::remove_dir_all(&datasets_dir)?;
        }
        if queues_dir.exists() {
            fs::remove_dir_all(&queues_dir)?;
        }
        if kvs_dir.exists() {
            purge_kvs_preserving_input(&kvs_dir)?;
        }
    }

    fs::create_dir_all(datasets_dir.join("default"))?;
    fs::create_dir_all(queues_dir.join("default"))?;
    fs::create_dir_all(kvs_dir.join("default"))?;
    Ok(())
}

fn purge_kvs_preserving_input(kvs_dir: &Path) -> io::Result<()> {
    for store_entry in fs::read_dir(kvs_dir)? {
        let store_entry = store_entry?;
        let store_path = store_entry.path();
        let store_name = store_entry.file_name();
        if store_name == "default" && store_path.is_dir() {
            for item in fs::read_dir(&store_path)? {
                let item = item?;
                if item.file_name() == "INPUT.json" {
                    continue;
                }
                let item_path = item.path();
                if item_path.is_dir() {
                    fs::remove_dir_all(&item_path)?;
                } else {
                    fs::remove_file(&item_path)?;
                }
            }
        } else if store_path.is_dir() {
            fs::remove_dir_all(&store_path)?;
        } else {
            fs::remove_file(&store_path)?;
        }
    }
    Ok(())
}

fn resolve_run_input(
    args: &RunArgs,
    storage_dir: &Path,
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
            fs::read_to_string(path).map_err(|err| {
                RunError::InvalidInput(format!(
                    "failed to read input file `{}`: {err}",
                    path.display()
                ))
            })?
        };
        let parsed: serde_json::Value = serde_json::from_str(&raw).map_err(|err| {
            RunError::InvalidInput(format!("input file is not valid JSON: {err}"))
        })?;
        return Ok((Some(parsed.clone()), Some(parsed)));
    }

    // Non-blocking stdin check: if stdin is piped and already carries data, read it.
    if !io::stdin().is_terminal() && stdin_has_data_nonblocking() {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .map_err(|err| RunError::InvalidInput(format!("failed to read stdin: {err}")))?;
        if !buf.trim().is_empty() {
            let parsed: serde_json::Value = serde_json::from_str(&buf).map_err(|err| {
                RunError::InvalidInput(format!("stdin input is not valid JSON: {err}"))
            })?;
            return Ok((Some(parsed.clone()), Some(parsed)));
        }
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

#[cfg(unix)]
fn stdin_has_data_nonblocking() -> bool {
    // Only read stdin when redirected from a regular file (never block on an open idle pipe
    // such as a parent test harness that leaves stdin open without closing EOF).
    use std::os::unix::fs::FileTypeExt;
    fs::metadata("/dev/stdin").is_ok_and(|meta| {
        let ft = meta.file_type();
        ft.is_file() && !ft.is_fifo() && meta.len() > 0
    })
}

#[cfg(not(unix))]
fn stdin_has_data_nonblocking() -> bool {
    false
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

/// Resolves a local Collie or Foxhound binary ONLY when declared by the Recipe's `product` field.
fn resolve_local_engine_binary(
    product: Product,
    env: &BTreeMap<String, String>,
) -> Result<PathBuf, RunError> {
    let (env_var, bin_name) = match product {
        Product::Collie => ("GOODFETCH_COLLIE_BIN", "collie"),
        Product::Foxhound => ("GOODFETCH_FOXHOUND_BIN", "foxhound"),
    };
    if let Some(configured) = env.get(env_var)
        && !configured.trim().is_empty()
    {
        let p = PathBuf::from(configured);
        if p.is_file() {
            return Ok(p);
        }
    }
    if let Some(found) = find_in_path(bin_name, env.get("PATH").map(String::as_str)) {
        return Ok(found);
    }
    Err(RunError::EngineBinaryNotFound {
        product: product.as_str(),
        env_var,
    })
}

/// Locates an executable binary on `PATH`.
pub fn find_in_path(binary: &str, path_env: Option<&str>) -> Option<PathBuf> {
    let path_str = path_env?;
    for dir in std::env::split_paths(path_str) {
        let candidate = dir.join(binary);
        if candidate.is_file() {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            let exe = dir.join(format!("{binary}.exe"));
            if exe.is_file() {
                return Some(exe);
            }
        }
    }
    None
}

/// Resolves the host command `(program, args, runtime_kind)` from manifests or project files.
pub fn resolve_host_command(
    dir: &Path,
    manifests: Option<&SplitManifests>,
    env: &BTreeMap<String, String>,
) -> Result<(String, Vec<String>, String), RunError> {
    let path_env = env.get("PATH").map(String::as_str);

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
                    if find_in_path("tsx", path_env).is_some() {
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
                let (prog, mut args) = resolve_python_launcher(dir, path_env);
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
        if dir.join("pnpm-lock.yaml").is_file() && find_in_path("pnpm", path_env).is_some() {
            return Ok((
                "pnpm".to_owned(),
                vec!["start".to_owned()],
                "node".to_owned(),
            ));
        }
        if dir.join("yarn.lock").is_file() && find_in_path("yarn", path_env).is_some() {
            return Ok((
                "yarn".to_owned(),
                vec!["start".to_owned()],
                "node".to_owned(),
            ));
        }
        if (dir.join("bun.lock").is_file() || dir.join("bun.lockb").is_file())
            && find_in_path("bun", path_env).is_some()
        {
            return Ok((
                "bun".to_owned(),
                vec!["run".to_owned(), "start".to_owned()],
                "node".to_owned(),
            ));
        }
        if let Ok(pkg_raw) = fs::read_to_string(dir.join("package.json"))
            && let Ok(pkg) = serde_json::from_str::<serde_json::Value>(&pkg_raw)
        {
            if pkg
                .get("scripts")
                .and_then(|s| s.get("start"))
                .and_then(serde_json::Value::as_str)
                .is_some()
            {
                return Ok((
                    "npm".to_owned(),
                    vec!["start".to_owned()],
                    "node".to_owned(),
                ));
            }
            if let Some(main_js) = pkg.get("main").and_then(serde_json::Value::as_str) {
                return Ok((
                    "node".to_owned(),
                    vec![main_js.to_owned()],
                    "node".to_owned(),
                ));
            }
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
        && find_in_path("deno", path_env).is_some()
    {
        return Ok((
            "deno".to_owned(),
            vec!["task".to_owned(), "start".to_owned()],
            "deno".to_owned(),
        ));
    }

    if dir.join("main.py").is_file() {
        let (prog, mut args) = resolve_python_launcher(dir, path_env);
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

fn resolve_python_launcher(dir: &Path, path_env: Option<&str>) -> (String, Vec<String>) {
    let venv_unix = dir.join(".venv/bin/python");
    if venv_unix.is_file() {
        return (venv_unix.display().to_string(), Vec::new());
    }
    let venv_win = dir.join(".venv/Scripts/python.exe");
    if venv_win.is_file() {
        return (venv_win.display().to_string(), Vec::new());
    }
    if (dir.join("uv.lock").is_file() || dir.join("pyproject.toml").is_file())
        && find_in_path("uv", path_env).is_some()
    {
        return ("uv".to_owned(), vec!["run".to_owned()]);
    }
    if find_in_path("python3", path_env).is_some() {
        ("python3".to_owned(), Vec::new())
    } else {
        ("python".to_owned(), Vec::new())
    }
}

fn classify_program_runtime(program: &str) -> String {
    let base = Path::new(program)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(program)
        .to_ascii_lowercase();
    if base.starts_with("node") || matches!(base.as_str(), "npm" | "pnpm" | "yarn" | "bun" | "tsx")
    {
        "node".to_owned()
    } else if base == "deno" {
        "deno".to_owned()
    } else if base.starts_with("python") || base == "uv" {
        "python".to_owned()
    } else if base == "go" {
        "go".to_owned()
    } else if base == "cargo" {
        "rust".to_owned()
    } else if matches!(base.as_str(), "sh" | "bash" | "zsh") {
        "shell".to_owned()
    } else {
        "custom".to_owned()
    }
}

struct SpawnOptions<'a> {
    program: &'a str,
    args: &'a [String],
    cwd: &'a Path,
    env: &'a BTreeMap<String, String>,
    secrets: &'a [secrecy::SecretString],
    timeout_secs: Option<u64>,
    stream_output: Option<OutputMode>,
    cloud_sim: Option<&'a CloudSimServer>,
}

async fn spawn_and_mask(opts: SpawnOptions<'_>) -> Result<(i32, String), RunError> {
    let mut cmd = Command::new(opts.program);
    cmd.args(opts.args)
        .current_dir(opts.cwd)
        .env_clear()
        .envs(opts.env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|source| RunError::SpawnFailed {
        program: opts.program.to_owned(),
        source,
    })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let out_secrets = opts.secrets.to_vec();
    let err_secrets = opts.secrets.to_vec();

    let stdout_task = tokio::spawn(async move {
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

    let stderr_task = tokio::spawn(async move {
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

    let status = match opts.timeout_secs {
        Some(secs) => match tokio::time::timeout(Duration::from_secs(secs), child.wait()).await {
            Ok(res) => res.map_err(|source| RunError::SpawnFailed {
                program: opts.program.to_owned(),
                source,
            })?,
            Err(_) => {
                if let Some(sim) = opts.cloud_sim {
                    sim.trigger_persist_state(false);
                }
                let _ = child.kill().await;
                let _ = child.wait().await;
                let _ = stdout_task.await;
                let _ = stderr_task.await;
                return Err(RunError::TimedOut(secs));
            }
        },
        None => child.wait().await.map_err(|source| RunError::SpawnFailed {
            program: opts.program.to_owned(),
            source,
        })?,
    };

    let out_bytes = stdout_task.await.unwrap_or_default();
    let err_bytes = stderr_task.await.unwrap_or_default();

    let mut combined = String::from_utf8_lossy(&out_bytes).into_owned();
    if !err_bytes.is_empty() {
        combined.push_str(&String::from_utf8_lossy(&err_bytes));
    }

    Ok((status.code().unwrap_or(1), combined))
}

#[derive(Clone, Copy)]
enum StreamTarget {
    Stdout,
    Stderr,
    CaptureOnly,
}

async fn drain_masked_stream<R: tokio::io::AsyncRead + Unpin>(
    reader_opt: Option<R>,
    secrets: &[secrecy::SecretString],
    target: StreamTarget,
) -> Vec<u8> {
    let Some(mut reader) = reader_opt else {
        return Vec::new();
    };
    let mut masker = SecretMasker::from_secrets(secrets.iter());
    let mut captured = Vec::new();
    let mut chunk = [0u8; 4096];

    loop {
        match reader.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => {
                let safe = masker.push_chunk(&chunk[..n]);
                emit_and_capture(&safe, target, &mut captured);
            }
            Err(_) => break,
        }
    }
    let tail = masker.finish();
    emit_and_capture(&tail, target, &mut captured);
    captured
}

fn emit_and_capture(bytes: &[u8], target: StreamTarget, captured: &mut Vec<u8>) {
    if bytes.is_empty() {
        return;
    }
    captured.extend_from_slice(bytes);
    match target {
        StreamTarget::Stdout => {
            let stdout = io::stdout();
            let mut lock = stdout.lock();
            let _ = lock.write_all(bytes);
            let _ = lock.flush();
        }
        StreamTarget::Stderr => {
            let stderr = io::stderr();
            let mut lock = stderr.lock();
            let _ = lock.write_all(bytes);
            let _ = lock.flush();
        }
        StreamTarget::CaptureOnly => {}
    }
}

/// Streams all emitted dataset JSON / JSONL rows under `<storage_dir>/datasets/<dataset>/`
/// through the already-compiled `QualityEvaluator` (`0` compiles per emitted row).
fn evaluate_emitted_datasets(
    storage_dir: &Path,
    evaluator: &mut QualityEvaluator,
) -> io::Result<()> {
    let datasets_root = storage_dir.join("datasets");
    if !datasets_root.is_dir() {
        return Ok(());
    }

    let mut ds_dirs: Vec<(String, PathBuf)> = fs::read_dir(&datasets_root)?
        .flatten()
        .filter_map(|entry| {
            let path = entry.path();
            if path.is_dir() {
                let name = entry.file_name().to_str()?.to_owned();
                Some((name, path))
            } else {
                None
            }
        })
        .collect();
    ds_dirs.sort_by(|a, b| a.0.cmp(&b.0));

    for (ds_name, ds_path) in ds_dirs {
        let mut files: Vec<PathBuf> = fs::read_dir(&ds_path)?
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        files.sort();

        for file in files {
            let ext = file.extension().and_then(|e| e.to_str()).unwrap_or("");
            if ext == "json" {
                let raw = fs::read(&file)?;
                if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw) {
                    match val {
                        serde_json::Value::Array(rows) => {
                            for row in &rows {
                                evaluator.observe_row(&ds_name, row);
                            }
                        }
                        other => evaluator.observe_row(&ds_name, &other),
                    }
                }
            } else if matches!(ext, "jsonl" | "ndjson") {
                let raw = fs::read_to_string(&file)?;
                for line in raw.lines() {
                    let trimmed = line.trim();
                    if !trimmed.is_empty()
                        && let Ok(row) = serde_json::from_str::<serde_json::Value>(trimmed)
                    {
                        evaluator.observe_row(&ds_name, &row);
                    }
                }
            }
        }
    }

    Ok(())
}
