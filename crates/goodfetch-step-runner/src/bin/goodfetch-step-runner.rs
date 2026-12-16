#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

use clap::Parser;
use goodfetch_step_format::StepListCaps;
use goodfetch_step_runner::{
    ATTACHED_ENGINE_SUBCOMMAND, CompiledStepList, ENGINE_TOKEN_ENV, ENGINE_URL_ENV,
    STEP_RUNNER_VERSION, StdioTransport, StepRunInput, StepRunner, StepRunnerError,
    WebSocketTransport, protocol_product_of,
};
use secrecy::SecretString;
use serde_json::{Map, Value, json};

#[derive(Debug, Parser)]
#[command(
    name = "goodfetch-step-runner",
    version = STEP_RUNNER_VERSION,
    about = "Read-only strict native-ops executor for Goodfetch step-list packages over goodfetch-protocol."
)]
struct Args {
    /// Read-only path to the step-list package directory (`goodfetch-cloud.toml` + `steps.json`).
    #[arg(long, value_name = "DIR")]
    package: PathBuf,

    /// Inline JSON object of run inputs.
    #[arg(long, value_name = "JSON", conflicts_with = "input_file")]
    input: Option<String>,

    /// Path to a JSON file containing run inputs.
    #[arg(long, value_name = "PATH", conflicts_with = "input")]
    input_file: Option<PathBuf>,

    /// Engine WebSocket/HTTP daemon URL (falls back to `GOODFETCH_URL`).
    #[arg(long, value_name = "URL")]
    engine_url: Option<String>,

    /// Bearer token for the engine endpoint (falls back to `GOODFETCH_TOKEN`).
    #[arg(long, value_name = "TOKEN")]
    engine_token: Option<String>,

    /// Path to a local engine executable (`collie` or `foxhound`) communicating over stdio JSON-RPC.
    #[arg(long, value_name = "PATH")]
    engine_bin: Option<PathBuf>,

    /// Writable output directory for emitted datasets and downloads (never writes inside `--package`).
    #[arg(long, value_name = "DIR")]
    storage_dir: Option<PathBuf>,

    /// Optional Run ID for deterministic resume/restart.
    #[arg(long, value_name = "ID")]
    run_id: Option<String>,

    /// Optional run timeout in milliseconds.
    #[arg(long, value_name = "MS")]
    timeout_ms: Option<u64>,

    /// Validate and compile the package without connecting to an engine, emitting the compiled plan JSON.
    #[arg(long)]
    dry_run: bool,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    match run_cli(args).await {
        Ok(report_json) => {
            println!("{report_json}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            let code = exit_code_for(&err);
            let payload = format_error_json(&err);
            eprintln!("{payload}");
            ExitCode::from(code)
        }
    }
}

async fn run_cli(args: Args) -> Result<String, StepRunnerError> {
    if let Some(ref storage_dir) = args.storage_dir {
        ensure_storage_outside_package(&args.package, storage_dir)?;
    }

    let caps = StepListCaps::default();
    let compiled = CompiledStepList::load_package_readonly(&args.package, &caps)?;

    if args.dry_run {
        let plan = json!({
            "step_runner_version": STEP_RUNNER_VERSION,
            "product": compiled.product,
            "allowed_domains": compiled.allowed_domains,
            "derived_secrets": compiled.derived_secrets,
            "primary_dataset": compiled.primary_dataset,
            "compile_metrics": compiled.compile_metrics,
            "steps": compiled.document.steps.len(),
        });
        return serde_json::to_string_pretty(&plan)
            .map_err(|err| StepRunnerError::Io(err.to_string()));
    }

    let inputs = load_inputs_map(&args)?;
    let run_input = StepRunInput {
        inputs,
        secrets: BTreeMap::new(),
        storage_dir: args.storage_dir,
        run_id: args.run_id,
        timeout_ms: args.timeout_ms,
        skip_retry_sleep: false,
    };

    let engine_url = args
        .engine_url
        .or_else(|| std::env::var(ENGINE_URL_ENV).ok())
        .filter(|s| !s.trim().is_empty());
    let engine_token = args
        .engine_token
        .or_else(|| std::env::var(ENGINE_TOKEN_ENV).ok())
        .filter(|s| !s.trim().is_empty())
        .map(SecretString::from);

    let proto_product = protocol_product_of(compiled.product);

    let report = if let Some(url) = engine_url {
        let transport =
            WebSocketTransport::connect(&url, engine_token.as_ref(), proto_product).await?;
        StepRunner::execute(&compiled, run_input, &transport).await?
    } else if let Some(bin) = args.engine_bin {
        let transport =
            StdioTransport::spawn(&bin, &[ATTACHED_ENGINE_SUBCOMMAND], proto_product).await?;
        let res = StepRunner::execute(&compiled, run_input, &transport).await;
        transport.shutdown().await;
        res?
    } else {
        return Err(StepRunnerError::InvalidInput {
            name: "engine".to_owned(),
            message: format!(
                "provide `--engine-url` (or `{ENGINE_URL_ENV}`), `--engine-bin`, or `--dry-run`"
            ),
        });
    };

    serde_json::to_string_pretty(&report).map_err(|err| StepRunnerError::Io(err.to_string()))
}

/// Ensures `--storage-dir` does not equal or reside inside the read-only `--package` directory
/// (even when `--storage-dir` does not exist yet on disk).
fn ensure_storage_outside_package(
    package_dir: &Path,
    storage_dir: &Path,
) -> Result<(), StepRunnerError> {
    let canonical_pkg = fs::canonicalize(package_dir).map_err(|err| {
        StepRunnerError::Io(format!(
            "failed to resolve `--package` `{}`: {err}",
            package_dir.display()
        ))
    })?;
    let resolved_storage = resolve_path_best_effort(storage_dir)?;
    if resolved_storage == canonical_pkg || resolved_storage.starts_with(&canonical_pkg) {
        return Err(StepRunnerError::InvalidInput {
            name: "storage_dir".to_owned(),
            message: format!(
                "`--storage-dir` (`{}`) cannot be inside read-only `--package` (`{}`)",
                storage_dir.display(),
                package_dir.display()
            ),
        });
    }
    Ok(())
}

fn resolve_path_best_effort(path: &Path) -> Result<PathBuf, StepRunnerError> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|err| StepRunnerError::Io(err.to_string()))?
            .join(path)
    };
    let normalized = normalize_lexical(&abs);
    if let Ok(canon) = fs::canonicalize(&normalized) {
        return Ok(canon);
    }
    // Canonicalize the nearest existing ancestor and re-append the non-existent suffix.
    let mut existing = normalized.as_path();
    let mut tail = Vec::new();
    while !existing.exists() {
        if let Some(name) = existing.file_name() {
            tail.push(name.to_os_string());
        }
        match existing.parent() {
            Some(parent) => existing = parent,
            None => return Ok(normalized),
        }
    }
    let mut base = fs::canonicalize(existing).unwrap_or_else(|_| existing.to_path_buf());
    for part in tail.into_iter().rev() {
        base.push(part);
    }
    Ok(base)
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn load_inputs_map(args: &Args) -> Result<Map<String, Value>, StepRunnerError> {
    let raw = if let Some(inline) = &args.input {
        inline.clone()
    } else if let Some(path) = &args.input_file {
        fs::read_to_string(path).map_err(|err| {
            StepRunnerError::Io(format!("failed to read `{}`: {err}", path.display()))
        })?
    } else {
        return Ok(Map::new());
    };

    let parsed: Value =
        serde_json::from_str(&raw).map_err(|err| StepRunnerError::InvalidInput {
            name: "input".to_owned(),
            message: format!("invalid JSON input: {err}"),
        })?;
    match parsed {
        Value::Object(map) => Ok(map),
        _ => Err(StepRunnerError::InvalidInput {
            name: "input".to_owned(),
            message: "run input must be a JSON object".to_owned(),
        }),
    }
}

fn exit_code_for(err: &StepRunnerError) -> u8 {
    match err {
        StepRunnerError::Validation(_)
        | StepRunnerError::UnmappedV1Constructs(_)
        | StepRunnerError::MissingInput { .. }
        | StepRunnerError::InvalidInput { .. }
        | StepRunnerError::SchemaCompile { .. }
        | StepRunnerError::RegexCompile { .. } => 3,
        StepRunnerError::EgressRefused { .. }
        | StepRunnerError::ForbiddenMethod { .. }
        | StepRunnerError::Drift(_)
        | StepRunnerError::MultipleMatches { .. }
        | StepRunnerError::EffectUncertain { .. }
        | StepRunnerError::Transport(_)
        | StepRunnerError::Io(_) => 1,
    }
}

fn format_error_json(err: &StepRunnerError) -> String {
    let envelope = match err {
        StepRunnerError::Drift(drift) => json!({
            "error": "target_drift",
            "message": err.to_string(),
            "step_runner_version": STEP_RUNNER_VERSION,
            "drift": drift,
        }),
        StepRunnerError::UnmappedV1Constructs(findings) => json!({
            "error": "unmapped_v1_constructs",
            "message": err.to_string(),
            "step_runner_version": STEP_RUNNER_VERSION,
            "unmapped": findings,
        }),
        StepRunnerError::EgressRefused {
            url,
            allowed_domains,
        } => json!({
            "error": "egress_refused",
            "message": err.to_string(),
            "step_runner_version": STEP_RUNNER_VERSION,
            "url": url,
            "allowed_domains": allowed_domains,
        }),
        _ => json!({
            "error": "step_runner_error",
            "message": err.to_string(),
            "step_runner_version": STEP_RUNNER_VERSION,
        }),
    };
    serde_json::to_string_pretty(&envelope).unwrap_or_else(|_| err.to_string())
}
