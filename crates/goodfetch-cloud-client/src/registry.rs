use std::env;
use std::fs;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

use clap::Args;
use goodfetch_core::archive::{
    ExtractedArchiveFile, MAX_COMPRESSED_ARCHIVE_BYTES, MAX_UNPACKED_ARCHIVE_BYTES,
    read_version_archive, write_version_archive,
};
use goodfetch_core::digest::{
    DigestInputFile, SelectedPackageFile, prepare_recipe_package_files, recipe_tree_digest_prepared,
};
use goodfetch_core::ignore::{collect_directory_files, is_git_metadata_path};
use goodfetch_core::output::{write_error, write_json};
use goodfetch_core::{CliContext, CommandOutcome, OutputMode};
use reqwest::header::HeaderValue;
use serde::{Deserialize, Serialize};
use toml_edit::Document;

use crate::http::{
    CloudClientError, DEFAULT_HTTP_TIMEOUT, MAX_API_JSON_RESPONSE_BYTES, ResolvedAuth,
    build_http_client, generate_traceparent, map_transport_error, parse_gateway_http_error,
    read_bounded_bytes, read_bounded_text, resolve_auth,
};

pub const HEADER_DIGEST: &str = "X-Goodfetch-Digest";
pub const HEADER_COMMIT: &str = "X-Goodfetch-Commit";
pub const HEADER_PARENT: &str = "X-Goodfetch-Parent";
pub const HEADER_HOLD_BACK: &str = "X-Goodfetch-Hold-Back";
pub const HEADER_LABELS: &str = "X-Goodfetch-Labels";
pub const HEADER_BASE_COMMIT: &str = "X-Goodfetch-Base-Commit";
pub const HEADER_TRIAL: &str = "X-Goodfetch-Trial";

const RECIPE_MANIFEST_FILE: &str = "goodfetch-recipe.toml";
const CLOUD_MANIFEST_FILE: &str = "goodfetch-cloud.toml";
const MAX_PUSH_LABELS: usize = 10;
const MAX_PUSH_LABEL_LEN: usize = 100;

/// Build state reported by the Goodfetch Cloud HTTP ZIP registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryBuildState {
    NotRequired,
    NotBuilt,
    Queued,
    Building,
    Built,
    Failed,
}

impl RegistryBuildState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotRequired => "not_required",
            Self::NotBuilt => "not_built",
            Self::Queued => "queued",
            Self::Building => "building",
            Self::Built => "built",
            Self::Failed => "failed",
        }
    }
}

/// Build status object embedded in push and version-list responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryBuildStatus {
    pub state: RegistryBuildState,
}

/// Reason a version is waiting for operator action instead of becoming `current`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryWaitReason {
    Rule,
    Diverged,
    Approval,
}

impl RegistryWaitReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rule => "rule",
            Self::Diverged => "diverged",
            Self::Approval => "approval",
        }
    }
}

/// Exact 7-key JSON response returned by `POST /v1/recipes/{recipe}/versions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryPushResponse {
    pub recipe: String,
    pub digest: String,
    pub current: bool,
    pub waits: Option<RegistryWaitReason>,
    pub build: RegistryBuildStatus,
    pub warnings: Vec<String>,
    pub again: bool,
}

/// Single version entry returned by `GET /v1/recipes/{recipe}/versions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryVersionItem {
    pub digest: String,
    pub labels: Vec<String>,
    pub current: bool,
    pub trial: bool,
    pub added_at: String,
    pub pushed_from: Option<String>,
    pub build: RegistryBuildStatus,
    pub waits: Option<RegistryWaitReason>,
}

/// JSON response returned by `GET /v1/recipes/{recipe}/versions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryVersionListResponse {
    pub recipe: String,
    pub versions: Vec<RegistryVersionItem>,
}

#[derive(Debug, Serialize)]
struct PullNotInRepoNoChange {
    changed: bool,
}

#[derive(Debug, Serialize)]
struct PullNotInRepoChanged {
    changed: bool,
    digest: String,
    base_commit: Option<String>,
}

/// CLI arguments for `goodfetch push`.
#[derive(Debug, Args)]
pub struct PushArgs {
    /// Recipe name/slug (inferred from manifest `name` or directory name when omitted).
    pub recipe: Option<String>,

    /// Path to the Recipe directory (or monorepo root when combined with `--all`).
    #[arg(long, default_value = ".")]
    pub dir: PathBuf,

    /// Discover and push every Recipe directory under `--dir`.
    #[arg(long)]
    pub all: bool,

    /// 40-character lowercase hex Git commit SHA sent in `X-Goodfetch-Commit`.
    #[arg(long)]
    pub commit: Option<String>,

    /// Version label to attach (repeatable; sent in `X-Goodfetch-Labels`).
    #[arg(long = "label")]
    pub labels: Vec<String>,

    /// Upload the version without promoting it to `current` (`X-Goodfetch-Hold-Back: true`).
    #[arg(long)]
    pub hold_back: bool,

    /// Omit `X-Goodfetch-Parent` so the upload does not check for a diverged parent version.
    #[arg(long)]
    pub force: bool,

    /// Expected parent version digest (`sha256:...`) sent in `X-Goodfetch-Parent` unless `--force` is set.
    #[arg(long)]
    pub parent: Option<String>,

    /// Return immediately after the version arrives without waiting for remote builds.
    #[arg(long)]
    pub no_wait: bool,

    /// Override the Goodfetch Cloud gateway URL.
    #[arg(long = "url", alias = "gateway-url")]
    pub gateway_url: Option<String>,
}

/// CLI arguments for `goodfetch pull`.
#[derive(Debug, Args)]
pub struct PullArgs {
    /// Recipe name/slug to pull.
    pub recipe: String,

    /// Version reference (`current` or `sha256:<64 hex>`, including live Trial versions).
    pub version_ref: Option<String>,

    /// Version reference (`current` or `sha256:<64 hex>`, including live Trial versions).
    #[arg(long = "version", value_name = "REF")]
    pub version: Option<String>,

    /// Pull the newest version not yet in the repository (`GET /v1/recipes/{recipe}/versions?not_in_repository=true`).
    #[arg(long)]
    pub not_in_repository: bool,

    /// Destination directory to write the verified Recipe files into (defaults to `./<recipe>`).
    #[arg(long)]
    pub into: Option<PathBuf>,

    /// Allow replacing a non-empty destination directory.
    #[arg(long)]
    pub force: bool,

    /// Override the Goodfetch Cloud gateway URL.
    #[arg(long = "url", alias = "gateway-url")]
    pub gateway_url: Option<String>,
}

/// CLI arguments for `goodfetch versions`.
#[derive(Debug, Args)]
pub struct VersionsArgs {
    /// Recipe name/slug (inferred from `--dir` manifest or directory name when omitted).
    pub recipe: Option<String>,

    /// Local Recipe directory used to infer Recipe name when omitted.
    #[arg(long, default_value = ".")]
    pub dir: PathBuf,

    /// Override the Goodfetch Cloud gateway URL.
    #[arg(long = "url", alias = "gateway-url")]
    pub gateway_url: Option<String>,
}

/// Validates a Recipe name/slug matching the gateway's exact rules.
pub fn is_valid_recipe_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 100 {
        return false;
    }
    let first = bytes[0];
    let last = bytes[bytes.len() - 1];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    if !(last.is_ascii_lowercase() || last.is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validates a 40-character lowercase hexadecimal Git commit SHA.
pub fn is_valid_commit_sha(raw: &str) -> bool {
    raw.len() == 40 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validates a canonical `#1664` digest (`sha256:` + 64 lowercase hexadecimal chars).
pub fn is_valid_digest(raw: &str) -> bool {
    let Some(hex) = raw.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_recipe_name(name: &str) -> Result<(), CloudClientError> {
    if is_valid_recipe_name(name) {
        Ok(())
    } else {
        Err(CloudClientError::invalid_input(
            "invalid_recipe_name",
            format!(
                "invalid recipe name `{name}`: use 1-100 lowercase letters, digits, `.`, `_`, or `-`"
            ),
        ))
    }
}

fn validate_and_join_labels(labels: &[String]) -> Result<Option<HeaderValue>, CloudClientError> {
    if labels.is_empty() {
        return Ok(None);
    }
    if labels.len() > MAX_PUSH_LABELS {
        return Err(CloudClientError::invalid_input(
            "invalid_label",
            format!("at most {MAX_PUSH_LABELS} `--label` values may be provided"),
        ));
    }
    let mut cleaned = Vec::with_capacity(labels.len());
    for raw in labels {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_PUSH_LABEL_LEN {
            return Err(CloudClientError::invalid_input(
                "invalid_label",
                format!("each `--label` must be 1-{MAX_PUSH_LABEL_LEN} characters"),
            ));
        }
        if trimmed.contains(',') {
            return Err(CloudClientError::invalid_input(
                "invalid_label",
                format!(
                    "label `{trimmed}` must not contain commas; pass `--label` multiple times instead"
                ),
            ));
        }
        if !trimmed.is_ascii() || HeaderValue::from_str(trimmed).is_err() {
            return Err(CloudClientError::invalid_input(
                "invalid_label",
                format!("label `{trimmed}` must contain only valid ASCII header characters"),
            ));
        }
        cleaned.push(trimmed);
    }
    let joined = cleaned.join(",");
    let header_val = HeaderValue::from_str(&joined).map_err(|_| {
        CloudClientError::invalid_input(
            "invalid_label",
            "labels could not be encoded as a valid HTTP header value",
        )
    })?;
    Ok(Some(header_val))
}

/// Executes `goodfetch push`.
pub async fn dispatch_push(args: PushArgs, ctx: &CliContext) -> CommandOutcome {
    let is_tty = io::stdin().is_terminal() && io::stderr().is_terminal();
    let stdin = io::BufReader::new(io::stdin());
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    dispatch_push_with_stdio(args, ctx, stdin, is_tty, &mut stdout, &mut stderr).await
}

/// Executes `goodfetch push`, capturing stdout/stderr into caller buffers (non-interactive stdin).
pub async fn dispatch_push_with_io<WOut: Write, WErr: Write>(
    args: PushArgs,
    ctx: &CliContext,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> CommandOutcome {
    dispatch_push_with_stdio(args, ctx, io::empty(), false, stdout, stderr).await
}

/// Executes `goodfetch push` with explicit `stdin`/`is_tty`/`stdout`/`stderr` streams (used for
/// both live terminal interactive monorepo selection and deterministic contract tests).
pub async fn dispatch_push_with_stdio<RIn: BufRead, WOut: Write, WErr: Write>(
    args: PushArgs,
    ctx: &CliContext,
    stdin: RIn,
    is_tty: bool,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> CommandOutcome {
    let mut flags = Vec::new();
    if args.all {
        flags.push("--all".to_owned());
    }
    if args.hold_back {
        flags.push("--hold-back".to_owned());
    }
    if args.force {
        flags.push("--force".to_owned());
    }
    if args.no_wait {
        flags.push("--no-wait".to_owned());
    }

    match run_push(args, ctx, stdin, is_tty, stdout, stderr).await {
        Ok(outcome) => outcome.with_flags(flags),
        Err(err) => {
            let code = err.exit_code();
            let _ = write_error(
                ctx.output,
                stdout,
                stderr,
                err.error_code(),
                &err.to_string(),
                code,
            );
            CommandOutcome::with_exit(code).with_flags(flags)
        }
    }
}

async fn run_push<RIn: BufRead, WOut: Write, WErr: Write>(
    args: PushArgs,
    ctx: &CliContext,
    stdin: RIn,
    is_tty: bool,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> Result<CommandOutcome, CloudClientError> {
    if args.all && args.recipe.is_some() {
        return Err(CloudClientError::invalid_input(
            "conflicting_arguments",
            "cannot pass a positional `<recipe>` name together with `--all`",
        ));
    }
    if let Some(ref commit) = args.commit
        && !is_valid_commit_sha(commit)
    {
        return Err(CloudClientError::invalid_input(
            "invalid_commit_sha",
            "`--commit` must be a 40-character lowercase hexadecimal SHA",
        ));
    }
    if let Some(ref parent) = args.parent
        && !args.force
        && !is_valid_digest(parent)
    {
        return Err(CloudClientError::invalid_input(
            "invalid_parent_digest",
            "`--parent` must be formatted as `sha256:<64 lowercase hex>`",
        ));
    }
    let validated_labels = validate_and_join_labels(&args.labels)?;

    // Resolve target Recipe directories up-front (supporting `--all`, monorepo interactive
    // multi-select, and non-TTY fail-fast when `--dir` is a monorepo root without a root manifest).
    let multi_dirs: Option<Vec<PathBuf>> = if args.all {
        let dirs = discover_recipe_dirs(&args.dir)?;
        if dirs.is_empty() {
            return Err(CloudClientError::not_found(
                "no_recipes_found",
                format!(
                    "no Recipe directories containing `{RECIPE_MANIFEST_FILE}` or `{CLOUD_MANIFEST_FILE}` were found under `{}`",
                    args.dir.display()
                ),
            ));
        }
        Some(dirs)
    } else if args.recipe.is_none() && args.dir.is_dir() && !has_recipe_manifest(&args.dir) {
        let discovered = discover_recipe_dirs(&args.dir)?;
        if discovered.is_empty() {
            None
        } else if ctx.output.is_json() || !is_tty {
            let listed = discovered
                .iter()
                .map(|dir| format_relative_recipe_path(&args.dir, dir))
                .collect::<Vec<_>>()
                .join(", ");
            return Err(CloudClientError::invalid_input(
                "monorepo_selection_required",
                format!(
                    "multiple Recipes found under `{}` ({listed}); pass `--all` to push every Recipe or `--dir <path>` to push one",
                    args.dir.display()
                ),
            ));
        } else {
            let selected = prompt_monorepo_selection(&args.dir, &discovered, stdin, stderr)?;
            Some(selected)
        }
    } else {
        None
    };

    let client = build_http_client(ctx.cli_version, DEFAULT_HTTP_TIMEOUT)?;
    let auth = resolve_auth(ctx, None, args.gateway_url.as_deref(), true, &client).await?;

    if let Some(dirs) = multi_dirs {
        let mut results = Vec::with_capacity(dirs.len());
        for dir in dirs {
            let recipe_name = infer_recipe_name(&dir)?;
            let pushed = push_one_recipe(
                &client,
                &auth,
                &recipe_name,
                &dir,
                &args,
                validated_labels.as_ref(),
                stderr,
            )
            .await?;
            if !ctx.output.is_json() {
                write_push_human(&pushed, args.hold_back, stdout, stderr);
            }
            results.push(pushed);
        }
        if ctx.output.is_json() {
            let _ = write_json(stdout, &serde_json::json!({ "results": results }));
        }
        return Ok(CommandOutcome::ok());
    }

    let recipe_name = match &args.recipe {
        Some(explicit) => {
            validate_recipe_name(explicit)?;
            explicit.clone()
        }
        None => infer_recipe_name(&args.dir)?,
    };

    let pushed = push_one_recipe(
        &client,
        &auth,
        &recipe_name,
        &args.dir,
        &args,
        validated_labels.as_ref(),
        stderr,
    )
    .await?;

    match ctx.output {
        OutputMode::Json => {
            let _ = write_json(stdout, &pushed);
        }
        OutputMode::Human => {
            write_push_human(&pushed, args.hold_back, stdout, stderr);
        }
    }
    Ok(CommandOutcome::ok())
}

async fn push_one_recipe<WErr: Write>(
    client: &reqwest::Client,
    auth: &ResolvedAuth,
    recipe: &str,
    recipe_dir: &Path,
    args: &PushArgs,
    validated_labels: Option<&HeaderValue>,
    stderr: &mut WErr,
) -> Result<RegistryPushResponse, CloudClientError> {
    let gateway_url = auth.gateway_url.as_str();
    let bearer_token = auth.expose_token();
    if !recipe_dir.is_dir() {
        return Err(CloudClientError::not_found(
            "directory_not_found",
            format!("recipe directory `{}` does not exist", recipe_dir.display()),
        ));
    }

    // Scope unpacked file buffers (up to 250 MiB) so they are released before the async HTTP upload.
    let (tree_digest, zip_bytes) = {
        let collected = collect_directory_files(recipe_dir)
            .map_err(|err| CloudClientError::invalid_input("recipe_walk_error", err.to_string()))?;
        if collected.is_empty() {
            return Err(CloudClientError::invalid_input(
                "empty_recipe",
                format!(
                    "recipe directory `{}` contains no packable files after applying ignore rules",
                    recipe_dir.display()
                ),
            ));
        }

        if collected
            .iter()
            .any(|file| file.path == "storage" || file.path.starts_with("storage/"))
        {
            let _ = writeln!(
                stderr,
                "warning: `storage/` is present in `{}` and not ignored by `.goodfetchignore`; add `storage/` to `.goodfetchignore` to exclude local run data",
                recipe_dir.display()
            );
            let _ = stderr.flush();
        }

        let inputs: Vec<DigestInputFile<'_>> = collected
            .iter()
            .map(|entry| DigestInputFile {
                path: entry.path.as_str(),
                bytes: entry.bytes.as_slice(),
            })
            .collect();

        let prepared = prepare_recipe_package_files(&inputs, false)
            .map_err(|err| CloudClientError::invalid_input("recipe_invalid", err.to_string()))?;
        let tree_digest = recipe_tree_digest_prepared(&prepared);

        let zip_bytes =
            write_version_archive(&inputs, MAX_COMPRESSED_ARCHIVE_BYTES).map_err(|err| {
                CloudClientError::invalid_input("archive_pack_error", err.to_string())
            })?;
        (tree_digest, zip_bytes)
    };

    let url = format!("{gateway_url}/v1/recipes/{recipe}/versions");
    let mut req = client
        .post(&url)
        .header("Authorization", format!("Bearer {bearer_token}"))
        .header("traceparent", generate_traceparent())
        .header("Content-Type", "application/zip")
        .header(HEADER_DIGEST, &tree_digest.digest);

    if let Some(ref commit) = args.commit {
        req = req.header(HEADER_COMMIT, commit);
    }
    if !args.force
        && let Some(ref parent) = args.parent
    {
        req = req.header(HEADER_PARENT, parent);
    }
    if args.hold_back {
        req = req.header(HEADER_HOLD_BACK, "true");
    }
    if let Some(labels_header) = validated_labels {
        req = req.header(HEADER_LABELS, labels_header.clone());
    }

    let resp = req
        .body(zip_bytes)
        .send()
        .await
        .map_err(|err| map_transport_error(&err, &[bearer_token]))?;

    let status = resp.status();
    let text = read_bounded_text(
        resp,
        MAX_API_JSON_RESPONSE_BYTES,
        "response_too_large",
        &[bearer_token],
    )
    .await?;

    if !status.is_success() {
        return Err(parse_gateway_http_error(status, &text, &[bearer_token]));
    }

    let parsed: RegistryPushResponse = serde_json::from_str(&text).map_err(|err| {
        CloudClientError::general(
            "invalid_server_response",
            format!("invalid push response JSON: {err}"),
        )
    })?;
    Ok(parsed)
}

fn write_push_human<WOut: Write, WErr: Write>(
    pushed: &RegistryPushResponse,
    held_back: bool,
    stdout: &mut WOut,
    stderr: &mut WErr,
) {
    let status_note = if pushed.again {
        "unchanged (already stored)"
    } else if pushed.current {
        "current"
    } else if let Some(wait) = pushed.waits {
        match wait {
            RegistryWaitReason::Rule => "waiting (arrival rule)",
            RegistryWaitReason::Diverged => "waiting (diverged parent)",
            RegistryWaitReason::Approval => "waiting (access approval)",
        }
    } else if held_back {
        "stored (held back)"
    } else {
        match pushed.build.state {
            RegistryBuildState::NotBuilt
            | RegistryBuildState::Queued
            | RegistryBuildState::Building => "stored (awaiting build)",
            RegistryBuildState::Failed => "stored (build failed)",
            RegistryBuildState::NotRequired | RegistryBuildState::Built => "stored",
        }
    };
    let _ = writeln!(
        stdout,
        "Pushed `{}` {} [status={}, build={}]",
        pushed.recipe,
        pushed.digest,
        status_note,
        pushed.build.state.as_str()
    );
    if !pushed.warnings.is_empty() {
        for warning in &pushed.warnings {
            let _ = writeln!(stderr, "warning: {warning}");
        }
        let _ = stderr.flush();
    }
}

/// Executes `goodfetch pull`.
pub async fn dispatch_pull(args: PullArgs, ctx: &CliContext) -> CommandOutcome {
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    dispatch_pull_with_io(args, ctx, &mut stdout, &mut stderr).await
}

/// Executes `goodfetch pull`, writing output into caller-provided `stdout`/`stderr` writers.
pub async fn dispatch_pull_with_io<WOut: Write, WErr: Write>(
    args: PullArgs,
    ctx: &CliContext,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> CommandOutcome {
    let mut flags = Vec::new();
    if args.version.is_some() {
        flags.push("--version".to_owned());
    }
    if args.not_in_repository {
        flags.push("--not-in-repository".to_owned());
    }
    if args.force {
        flags.push("--force".to_owned());
    }

    match run_pull(args, ctx, stdout).await {
        Ok(outcome) => outcome.with_flags(flags),
        Err(err) => {
            let code = err.exit_code();
            let _ = write_error(
                ctx.output,
                stdout,
                stderr,
                err.error_code(),
                &err.to_string(),
                code,
            );
            CommandOutcome::with_exit(code).with_flags(flags)
        }
    }
}

async fn run_pull<WOut: Write>(
    args: PullArgs,
    ctx: &CliContext,
    stdout: &mut WOut,
) -> Result<CommandOutcome, CloudClientError> {
    validate_recipe_name(&args.recipe)?;
    if args.version.is_some() && args.version_ref.is_some() {
        return Err(CloudClientError::invalid_input(
            "conflicting_arguments",
            "specify the version reference either positionally or with `--version`, not both",
        ));
    }
    if args.not_in_repository && (args.version.is_some() || args.version_ref.is_some()) {
        return Err(CloudClientError::invalid_input(
            "conflicting_arguments",
            "cannot pass a version reference together with `--not-in-repository`",
        ));
    }

    let requested_ref = if args.not_in_repository {
        None
    } else {
        let r = args
            .version
            .as_deref()
            .or(args.version_ref.as_deref())
            .unwrap_or("current");
        if r != "current" && !is_valid_digest(r) {
            return Err(CloudClientError::invalid_input(
                "invalid_version_ref",
                format!("version ref `{r}` must be `current` or `sha256:<64 lowercase hex>`"),
            ));
        }
        Some(r.to_owned())
    };

    let dest = args
        .into
        .clone()
        .unwrap_or_else(|| PathBuf::from(&args.recipe));
    validate_pull_destination(&dest, args.force)?;

    let client = build_http_client(ctx.cli_version, DEFAULT_HTTP_TIMEOUT)?;
    let auth = resolve_auth(ctx, None, args.gateway_url.as_deref(), true, &client).await?;
    let bearer_token = auth.expose_token();

    let url = if args.not_in_repository {
        format!(
            "{}/v1/recipes/{}/versions?not_in_repository=true",
            auth.gateway_url, args.recipe
        )
    } else {
        let ref_seg = requested_ref.as_deref().unwrap_or("current");
        format!(
            "{}/v1/recipes/{}/versions/{ref_seg}",
            auth.gateway_url, args.recipe
        )
    };

    let resp = client
        .get(&url)
        .header("Authorization", format!("Bearer {bearer_token}"))
        .header("traceparent", generate_traceparent())
        .send()
        .await
        .map_err(|err| map_transport_error(&err, &[bearer_token]))?;

    let status = resp.status();
    if args.not_in_repository && status.as_u16() == 204 {
        match ctx.output {
            OutputMode::Json => {
                // Exact `{ "changed": false }` with zero extra keys for CI workflow scripts.
                let _ = write_json(stdout, &PullNotInRepoNoChange { changed: false });
            }
            OutputMode::Human => {
                let _ = writeln!(
                    stdout,
                    "No newer version for `{}` outside the repository.",
                    args.recipe
                );
            }
        }
        return Ok(CommandOutcome::ok());
    }

    if !status.is_success() {
        let text = read_bounded_text(
            resp,
            MAX_API_JSON_RESPONSE_BYTES,
            "response_too_large",
            &[bearer_token],
        )
        .await?;
        return Err(parse_gateway_http_error(status, &text, &[bearer_token]));
    }

    let header_digest = resp
        .headers()
        .get(HEADER_DIGEST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| is_valid_digest(v))
        .map(str::to_owned)
        .ok_or_else(|| {
            CloudClientError::general(
                "missing_digest_header",
                format!("server response is missing a valid `{HEADER_DIGEST}` header"),
            )
        })?;

    if let Some(ref req_ref) = requested_ref
        && req_ref != "current"
        && req_ref != &header_digest
    {
        return Err(CloudClientError::general(
            "digest_mismatch",
            format!("server returned digest `{header_digest}` for requested version `{req_ref}`"),
        ));
    }

    let base_commit = match resp
        .headers()
        .get(HEADER_BASE_COMMIT)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        Some(commit) => {
            if !is_valid_commit_sha(commit) {
                return Err(CloudClientError::general(
                    "invalid_base_commit_header",
                    format!("server returned invalid `{HEADER_BASE_COMMIT}` header `{commit}`"),
                ));
            }
            Some(commit.to_owned())
        }
        None => None,
    };

    let is_trial = resp
        .headers()
        .get(HEADER_TRIAL)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));

    // Read response body with strict compressed size limit before decoding.
    let zip_bytes = read_bounded_bytes(
        resp,
        MAX_COMPRESSED_ARCHIVE_BYTES,
        "archive_too_large",
        &[bearer_token],
    )
    .await?;

    // Pre-validate every ZIP entry in memory BEFORE creating any staging directory or writing bytes.
    // Blocks traversal (`..`), absolute paths, backslashes, colons, symlinks, `.git/`, collisions, and bad CRCs.
    let extracted = read_version_archive(
        &zip_bytes,
        MAX_COMPRESSED_ARCHIVE_BYTES,
        MAX_UNPACKED_ARCHIVE_BYTES,
    )
    .map_err(|err| CloudClientError::general("unsafe_archive", err.to_string()))?;
    drop(zip_bytes);

    // Compute and verify `#1664` tree digest directly over the validated, NFC-normalized,
    // UTF-8 byte-ordered entries returned by `read_version_archive` before touching the filesystem.
    let prepared: Vec<SelectedPackageFile<'_>> = extracted
        .iter()
        .map(|entry| SelectedPackageFile {
            path: entry.path.clone(),
            bytes: entry.bytes.as_slice(),
        })
        .collect();
    let computed = recipe_tree_digest_prepared(&prepared);
    if computed.digest != header_digest {
        return Err(CloudClientError::general(
            "digest_mismatch",
            format!(
                "downloaded archive digest `{}` does not match `{HEADER_DIGEST}` `{header_digest}`; aborted with zero files written",
                computed.digest
            ),
        ));
    }

    // Stage into a sibling temporary directory and swap atomically into `dest`.
    let file_count = extracted.len();
    atomic_write_extracted_tree(&dest, &extracted, args.force)?;

    if args.not_in_repository {
        match ctx.output {
            OutputMode::Json => {
                // Exact `{ "changed": true, "digest": ..., "base_commit": ... }` for CI workflow scripts.
                let _ = write_json(
                    stdout,
                    &PullNotInRepoChanged {
                        changed: true,
                        digest: header_digest,
                        base_commit,
                    },
                );
            }
            OutputMode::Human => {
                if let Some(ref commit) = base_commit {
                    let _ = writeln!(
                        stdout,
                        "Pulled `{}` {} ({file_count} files, base commit {commit}) into `{}`.",
                        args.recipe,
                        header_digest,
                        dest.display()
                    );
                } else {
                    let _ = writeln!(
                        stdout,
                        "Pulled `{}` {} ({file_count} files) into `{}`.",
                        args.recipe,
                        header_digest,
                        dest.display()
                    );
                }
            }
        }
    } else {
        match ctx.output {
            OutputMode::Json => {
                let _ = write_json(
                    stdout,
                    &serde_json::json!({
                        "recipe": args.recipe,
                        "digest": header_digest,
                        "into": dest.display().to_string(),
                        "files": file_count,
                        "trial": is_trial,
                        "base_commit": base_commit,
                    }),
                );
            }
            OutputMode::Human => {
                let trial_tag = if is_trial { " (Trial version)" } else { "" };
                let _ = writeln!(
                    stdout,
                    "Pulled `{}` {}{trial_tag} ({file_count} files) into `{}`.",
                    args.recipe,
                    header_digest,
                    dest.display()
                );
            }
        }
    }

    Ok(CommandOutcome::ok())
}

/// Executes `goodfetch versions`.
pub async fn dispatch_versions(args: VersionsArgs, ctx: &CliContext) -> CommandOutcome {
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    dispatch_versions_with_io(args, ctx, &mut stdout, &mut stderr).await
}

/// Executes `goodfetch versions`, writing output into caller-provided `stdout`/`stderr` writers.
pub async fn dispatch_versions_with_io<WOut: Write, WErr: Write>(
    args: VersionsArgs,
    ctx: &CliContext,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> CommandOutcome {
    match run_versions(args, ctx, stdout).await {
        Ok(outcome) => outcome,
        Err(err) => {
            let code = err.exit_code();
            let _ = write_error(
                ctx.output,
                stdout,
                stderr,
                err.error_code(),
                &err.to_string(),
                code,
            );
            CommandOutcome::with_exit(code)
        }
    }
}

async fn run_versions<WOut: Write>(
    args: VersionsArgs,
    ctx: &CliContext,
    stdout: &mut WOut,
) -> Result<CommandOutcome, CloudClientError> {
    let recipe = match args.recipe {
        Some(explicit) => {
            validate_recipe_name(&explicit)?;
            explicit
        }
        None => infer_recipe_name(&args.dir)?,
    };

    let client = build_http_client(ctx.cli_version, DEFAULT_HTTP_TIMEOUT)?;
    let auth = resolve_auth(ctx, None, args.gateway_url.as_deref(), true, &client).await?;
    let bearer_token = auth.expose_token();

    let url = format!("{}/v1/recipes/{recipe}/versions", auth.gateway_url);
    let resp = client
        .get(&url)
        .header("Authorization", format!("Bearer {bearer_token}"))
        .header("traceparent", generate_traceparent())
        .send()
        .await
        .map_err(|err| map_transport_error(&err, &[bearer_token]))?;

    let status = resp.status();
    let text = read_bounded_text(
        resp,
        MAX_API_JSON_RESPONSE_BYTES,
        "response_too_large",
        &[bearer_token],
    )
    .await?;

    if !status.is_success() {
        return Err(parse_gateway_http_error(status, &text, &[bearer_token]));
    }

    let list: RegistryVersionListResponse = serde_json::from_str(&text).map_err(|err| {
        CloudClientError::general(
            "invalid_server_response",
            format!("invalid versions response JSON: {err}"),
        )
    })?;

    match ctx.output {
        OutputMode::Json => {
            let _ = write_json(stdout, &list);
        }
        OutputMode::Human => {
            if list.versions.is_empty() {
                let _ = writeln!(stdout, "No versions found for `{}`.", list.recipe);
            } else {
                let _ = writeln!(
                    stdout,
                    "DIGEST\tCURRENT\tTRIAL\tBUILD\tWAITS\tLABELS\tSOURCE\tADDED"
                );
                for item in &list.versions {
                    let cur = if item.current { "*" } else { "-" };
                    let trial = if item.trial { "trial" } else { "-" };
                    let waits = item.waits.map_or("-", RegistryWaitReason::as_str);
                    let labels = if item.labels.is_empty() {
                        "-".to_owned()
                    } else {
                        item.labels.join(",")
                    };
                    let source = item.pushed_from.as_deref().unwrap_or("-");
                    let _ = writeln!(
                        stdout,
                        "{}\t{cur}\t{trial}\t{}\t{waits}\t{labels}\t{source}\t{}",
                        item.digest,
                        item.build.state.as_str(),
                        item.added_at
                    );
                }
            }
        }
    }

    Ok(CommandOutcome::ok())
}

fn validate_pull_destination(dest: &Path, force: bool) -> Result<(), CloudClientError> {
    if dest.as_os_str().is_empty() {
        return Err(CloudClientError::invalid_input(
            "invalid_destination",
            "destination `--into` path must not be empty",
        ));
    }

    let dest_abs = resolve_target_path(dest)?;
    let cwd = env::current_dir().map_err(|err| {
        CloudClientError::general(
            "cwd_error",
            format!("failed to resolve current directory: {err}"),
        )
    })?;
    let cwd_norm = normalize_lexical_path(&cwd);
    if cwd_norm.starts_with(&dest_abs) {
        return Err(CloudClientError::invalid_input(
            "invalid_destination",
            format!(
                "destination `{}` resolves to the current working directory or an ancestor directory, which cannot be replaced",
                dest.display()
            ),
        ));
    }
    if let (Ok(cwd_canon), Ok(dest_canon)) = (fs::canonicalize(&cwd), fs::canonicalize(&dest_abs))
        && cwd_canon.starts_with(&dest_canon)
    {
        return Err(CloudClientError::invalid_input(
            "invalid_destination",
            format!(
                "destination `{}` resolves to the current working directory or an ancestor directory, which cannot be replaced",
                dest.display()
            ),
        ));
    }

    match fs::symlink_metadata(dest) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CloudClientError::invalid_input(
                    "unsafe_destination",
                    format!(
                        "destination `{}` is a symbolic link, which is refused",
                        dest.display()
                    ),
                ));
            }
            if !meta.file_type().is_dir() {
                return Err(CloudClientError::invalid_input(
                    "destination_not_directory",
                    format!(
                        "destination `{}` exists and is not a directory",
                        dest.display()
                    ),
                ));
            }
            if !force {
                let mut entries = fs::read_dir(dest).map_err(|err| {
                    CloudClientError::general(
                        "destination_io_error",
                        format!("failed to inspect `{}`: {err}", dest.display()),
                    )
                })?;
                if entries.next().is_some() {
                    return Err(CloudClientError::invalid_input(
                        "destination_not_empty",
                        format!(
                            "destination `{}` is not empty; pass `--force` to replace its contents",
                            dest.display()
                        ),
                    ));
                }
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(CloudClientError::general(
            "destination_io_error",
            format!("failed to inspect `{}`: {err}", dest.display()),
        )),
    }
}

struct DirCleanupGuard {
    path: PathBuf,
    armed: bool,
}

impl DirCleanupGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for DirCleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

fn random_hex_suffix() -> Result<String, CloudClientError> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|err| {
        CloudClientError::general("entropy_error", format!("failed to draw OS entropy: {err}"))
    })?;
    Ok(format!("{:016x}", u64::from_le_bytes(bytes)))
}

fn rename_dir_with_retry(src: &Path, dst: &Path) -> io::Result<()> {
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        #[cfg(windows)]
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::AlreadyExists | io::ErrorKind::PermissionDenied
            ) =>
        {
            const RETRY_DELAYS_MS: [u64; 4] = [10, 25, 50, 100];
            let mut last_err = err;
            for delay_ms in RETRY_DELAYS_MS {
                std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                match fs::rename(src, dst) {
                    Ok(()) => return Ok(()),
                    Err(retry_err)
                        if matches!(
                            retry_err.kind(),
                            io::ErrorKind::AlreadyExists | io::ErrorKind::PermissionDenied
                        ) =>
                    {
                        last_err = retry_err;
                    }
                    Err(retry_err) => return Err(retry_err),
                }
            }
            Err(last_err)
        }
        Err(err) => Err(err),
    }
}

fn create_unique_staging_dir(parent: &Path, base_name: &str) -> Result<PathBuf, CloudClientError> {
    for attempt in 0..64u32 {
        let suffix = random_hex_suffix()?;
        let candidate = parent.join(format!(".{base_name}.goodfetch-stage.{suffix}"));
        match fs::create_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists && attempt < 63 => continue,
            Err(err) => {
                return Err(CloudClientError::general(
                    "staging_io_error",
                    format!(
                        "failed to create staging directory `{}`: {err}",
                        candidate.display()
                    ),
                ));
            }
        }
    }
    Err(CloudClientError::general(
        "staging_io_error",
        format!(
            "failed to allocate a unique staging directory under `{}`",
            parent.display()
        ),
    ))
}

fn move_existing_dest_to_unique_backup<F>(
    dest_display: &Path,
    dest_abs: &Path,
    parent: &Path,
    base_name: &str,
    mut rename_fn: F,
) -> Result<PathBuf, CloudClientError>
where
    F: FnMut(&Path, &Path) -> io::Result<()>,
{
    for attempt in 0..64u32 {
        let suffix = random_hex_suffix()?;
        let candidate = parent.join(format!(".{base_name}.goodfetch-bak.{suffix}"));
        if candidate.symlink_metadata().is_ok() {
            continue;
        }
        match rename_fn(dest_abs, &candidate) {
            Ok(()) => return Ok(candidate),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists && attempt < 63 => continue,
            Err(err) => {
                return Err(CloudClientError::general(
                    "atomic_swap_error",
                    format!(
                        "failed to prepare destination swap for `{}`: {err}",
                        dest_display.display()
                    ),
                ));
            }
        }
    }
    Err(CloudClientError::general(
        "atomic_swap_error",
        format!(
            "failed to allocate a unique backup path for `{}`",
            dest_display.display()
        ),
    ))
}

fn finish_swap_with_backup<F>(
    dest_display: &Path,
    dest_abs: &Path,
    staging_path: &Path,
    backup_path: &Path,
    mut rename_fn: F,
) -> Result<(), CloudClientError>
where
    F: FnMut(&Path, &Path) -> io::Result<()>,
{
    if let Err(swap_err) = rename_fn(staging_path, dest_abs) {
        return match rename_fn(backup_path, dest_abs) {
            Ok(()) => Err(CloudClientError::general(
                "atomic_swap_error",
                format!(
                    "failed to move verified pull into `{}`: {swap_err}",
                    dest_display.display()
                ),
            )),
            Err(rollback_err) => Err(CloudClientError::general(
                "atomic_swap_rollback_failed",
                format!(
                    "failed to move verified pull into `{}` ({swap_err}) and failed to restore previous directory ({rollback_err}); your previous directory is preserved at `{}`",
                    dest_display.display(),
                    backup_path.display()
                ),
            )),
        };
    }
    Ok(())
}

fn atomic_write_extracted_tree(
    dest: &Path,
    files: &[ExtractedArchiveFile],
    force: bool,
) -> Result<(), CloudClientError> {
    let dest_abs = resolve_target_path(dest)?;
    let parent = dest_abs.parent().ok_or_else(|| {
        CloudClientError::invalid_input(
            "invalid_destination",
            format!("destination `{}` has no parent directory", dest.display()),
        )
    })?;
    let base_name = dest_abs
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            CloudClientError::invalid_input(
                "invalid_destination",
                format!(
                    "destination `{}` must name a directory inside a parent folder",
                    dest.display()
                ),
            )
        })?;

    fs::create_dir_all(parent).map_err(|err| {
        CloudClientError::general(
            "destination_io_error",
            format!(
                "failed to create parent directory `{}`: {err}",
                parent.display()
            ),
        )
    })?;

    let staging_path = create_unique_staging_dir(parent, base_name)?;
    let mut staging_guard = DirCleanupGuard::new(staging_path.clone());

    for file in files {
        let mut target = staging_path.clone();
        let segments: Vec<&str> = file.path.split('/').collect();
        for &dir_seg in &segments[..segments.len().saturating_sub(1)] {
            target.push(dir_seg);
            if !target.exists() {
                fs::create_dir(&target).map_err(|err| {
                    CloudClientError::general(
                        "staging_io_error",
                        format!("failed to create directory for `{}`: {err}", file.path),
                    )
                })?;
            }
        }
        if let Some(&file_seg) = segments.last() {
            target.push(file_seg);
        }
        fs::write(&target, &file.bytes).map_err(|err| {
            CloudClientError::general(
                "staging_io_error",
                format!("failed to write staged file `{}`: {err}", file.path),
            )
        })?;
    }

    // Re-check destination immediately prior to atomic swap.
    validate_pull_destination(&dest_abs, force)?;

    if dest_abs.exists() {
        let backup_path = move_existing_dest_to_unique_backup(
            dest,
            &dest_abs,
            parent,
            base_name,
            rename_dir_with_retry,
        )?;
        finish_swap_with_backup(
            dest,
            &dest_abs,
            &staging_path,
            &backup_path,
            rename_dir_with_retry,
        )?;
        staging_guard.disarm();
        let _ = fs::remove_dir_all(&backup_path);
    } else {
        rename_dir_with_retry(&staging_path, &dest_abs).map_err(|err| {
            CloudClientError::general(
                "atomic_swap_error",
                format!(
                    "failed to move verified pull into `{}`: {err}",
                    dest.display()
                ),
            )
        })?;
        staging_guard.disarm();
    }

    Ok(())
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other),
        }
    }
    normalized
}

fn resolve_target_path(path: &Path) -> Result<PathBuf, CloudClientError> {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()
            .map_err(|err| {
                CloudClientError::general(
                    "cwd_error",
                    format!("failed to resolve current directory: {err}"),
                )
            })?
            .join(path)
    };
    Ok(normalize_lexical_path(&joined))
}

fn has_recipe_manifest(dir: &Path) -> bool {
    dir.join(RECIPE_MANIFEST_FILE).is_file() || dir.join(CLOUD_MANIFEST_FILE).is_file()
}

fn format_relative_recipe_path(root: &Path, dir: &Path) -> String {
    let rel = dir.strip_prefix(root).unwrap_or(dir);
    let text = rel.display().to_string();
    if text.is_empty() {
        ".".to_owned()
    } else {
        text
    }
}

fn prompt_monorepo_selection<RIn: BufRead, WErr: Write>(
    root: &Path,
    discovered: &[PathBuf],
    mut stdin: RIn,
    stderr: &mut WErr,
) -> Result<Vec<PathBuf>, CloudClientError> {
    let _ = writeln!(stderr, "Multiple Recipes found under `{}`:", root.display());
    for (idx, dir) in discovered.iter().enumerate() {
        let rel = format_relative_recipe_path(root, dir);
        let _ = writeln!(stderr, "  {}. {rel}", idx + 1);
    }
    let _ = write!(
        stderr,
        "Select Recipes to push (comma-separated numbers, `all`, or empty to cancel): "
    );
    let _ = stderr.flush();

    let mut line = String::new();
    stdin.read_line(&mut line).map_err(|err| {
        CloudClientError::general(
            "selection_read_error",
            format!("failed to read Recipe selection from stdin: {err}"),
        )
    })?;
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err(CloudClientError::timeout(
            "push_cancelled",
            "push cancelled: no Recipes selected",
        ));
    }
    if trimmed.eq_ignore_ascii_case("all") {
        return Ok(discovered.to_vec());
    }

    let mut chosen = Vec::new();
    let mut seen = Vec::new();
    for token in trimmed.split(',') {
        let item = token.trim();
        let Ok(number) = item.parse::<usize>() else {
            return Err(CloudClientError::invalid_input(
                "invalid_selection",
                format!(
                    "invalid Recipe selection `{item}`; enter comma-separated numbers between 1 and {} or `all`",
                    discovered.len()
                ),
            ));
        };
        if number == 0 || number > discovered.len() {
            return Err(CloudClientError::invalid_input(
                "invalid_selection",
                format!(
                    "selection `{number}` is out of range; enter numbers between 1 and {} or `all`",
                    discovered.len()
                ),
            ));
        }
        let idx = number - 1;
        if !seen.contains(&idx) {
            seen.push(idx);
            chosen.push(discovered[idx].clone());
        }
    }
    if chosen.is_empty() {
        return Err(CloudClientError::timeout(
            "push_cancelled",
            "push cancelled: no Recipes selected",
        ));
    }
    Ok(chosen)
}

fn infer_recipe_name(dir: &Path) -> Result<String, CloudClientError> {
    for manifest_name in [RECIPE_MANIFEST_FILE, CLOUD_MANIFEST_FILE] {
        let path = dir.join(manifest_name);
        let raw = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) if err.kind() == io::ErrorKind::InvalidData => {
                return Err(CloudClientError::invalid_input(
                    "invalid_manifest",
                    format!(
                        "manifest `{manifest_name}` in `{}` is not valid UTF-8: {err}",
                        dir.display()
                    ),
                ));
            }
            Err(err) => {
                return Err(CloudClientError::general(
                    "manifest_read_error",
                    format!("failed to read manifest `{}`: {err}", path.display()),
                ));
            }
        };
        let stripped = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
        let doc = Document::parse(stripped).map_err(|err| {
            CloudClientError::invalid_input(
                "invalid_manifest",
                format!(
                    "failed to parse `{manifest_name}` in `{}`: {err}",
                    dir.display()
                ),
            )
        })?;
        if let Some(name_item) = doc.get("name") {
            let Some(name) = name_item.as_str() else {
                return Err(CloudClientError::invalid_input(
                    "invalid_manifest",
                    format!(
                        "manifest `{manifest_name}` declares a non-string `name` field; set `name = \"...\"`"
                    ),
                ));
            };
            let trimmed = name.trim();
            validate_recipe_name(trimmed).map_err(|_| {
                CloudClientError::invalid_input(
                    "invalid_recipe_name",
                    format!("manifest `{manifest_name}` declares invalid recipe name `{trimmed}`"),
                )
            })?;
            return Ok(trimmed.to_owned());
        }
    }

    let resolved = resolve_target_path(dir)?;
    let fallback = resolved
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::trim)
        .filter(|n| is_valid_recipe_name(n))
        .map(str::to_owned);

    fallback.ok_or_else(|| {
        CloudClientError::invalid_input(
            "missing_recipe_name",
            format!(
                "could not infer a valid recipe name from `{}`; pass `<recipe>` explicitly or set `name = \"...\"` in `{RECIPE_MANIFEST_FILE}`",
                dir.display()
            ),
        )
    })
}

fn discover_recipe_dirs(root: &Path) -> Result<Vec<PathBuf>, CloudClientError> {
    if !root.is_dir() {
        return Err(CloudClientError::not_found(
            "directory_not_found",
            format!("directory `{}` does not exist", root.display()),
        ));
    }
    let mut found = Vec::new();
    discover_recipe_dirs_recursive(root, &mut found)?;
    found.sort();
    Ok(found)
}

fn discover_recipe_dirs_recursive(
    dir: &Path,
    found: &mut Vec<PathBuf>,
) -> Result<(), CloudClientError> {
    if has_recipe_manifest(dir) {
        found.push(dir.to_path_buf());
        return Ok(());
    }

    let read_dir = fs::read_dir(dir).map_err(|err| {
        CloudClientError::general(
            "directory_io_error",
            format!("failed to scan `{}`: {err}", dir.display()),
        )
    })?;
    let mut subdirs = Vec::new();
    for entry in read_dir {
        let entry = entry.map_err(|err| {
            CloudClientError::general(
                "directory_io_error",
                format!("failed to read entry in `{}`: {err}", dir.display()),
            )
        })?;
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_dir() || file_type.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if is_git_metadata_path(name_str)
            || matches!(
                name_str,
                "node_modules"
                    | ".venv"
                    | "venv"
                    | "__pycache__"
                    | "target"
                    | "dist"
                    | "build"
                    | "storage"
            )
        {
            continue;
        }
        subdirs.push(entry.path());
    }
    subdirs.sort();
    for sub in subdirs {
        discover_recipe_dirs_recursive(&sub, found)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finish_swap_with_backup_surfaces_backup_path_when_rollback_also_fails() {
        let dest = Path::new("/tmp/my-recipe");
        let staging = Path::new("/tmp/.my-recipe.goodfetch-stage.1234");
        let backup = Path::new("/tmp/.my-recipe.goodfetch-bak.5678");
        let err = finish_swap_with_backup(dest, dest, staging, backup, |_src, _dst| {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "simulated rename failure",
            ))
        })
        .expect_err("both swap and rollback fail");
        assert_eq!(err.error_code(), "atomic_swap_rollback_failed");
        let msg = err.to_string();
        assert!(
            msg.contains(&backup.display().to_string()),
            "rollback failure must report preserved backup path: {msg}"
        );
    }

    #[test]
    fn finish_swap_with_backup_restores_backup_when_staging_rename_fails() {
        let dest = Path::new("/tmp/my-recipe");
        let staging = Path::new("/tmp/.my-recipe.goodfetch-stage.1234");
        let backup = Path::new("/tmp/.my-recipe.goodfetch-bak.5678");
        let mut calls = Vec::new();
        let err = finish_swap_with_backup(dest, dest, staging, backup, |src, dst| {
            calls.push((src.to_path_buf(), dst.to_path_buf()));
            if src == staging {
                Err(io::Error::other("swap failed"))
            } else {
                Ok(())
            }
        })
        .expect_err("swap failed");
        assert_eq!(err.error_code(), "atomic_swap_error");
        assert_eq!(
            calls,
            vec![
                (staging.to_path_buf(), dest.to_path_buf()),
                (backup.to_path_buf(), dest.to_path_buf()),
            ]
        );
    }
}
