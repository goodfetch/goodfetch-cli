use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use clap::Args;
use goodfetch_core::archive::{
    ExtractedArchiveFile, MAX_COMPRESSED_ARCHIVE_BYTES, MAX_UNPACKED_ARCHIVE_BYTES,
    read_version_archive, write_version_archive,
};
use goodfetch_core::digest::{
    DigestInputFile, prepare_recipe_package_files, recipe_tree_digest, recipe_tree_digest_prepared,
};
use goodfetch_core::ignore::{collect_directory_files, has_unignored_storage};
use goodfetch_core::output::{write_error, write_json};
use goodfetch_core::{CliContext, CommandOutcome, OutputMode};
use serde::{Deserialize, Serialize};
use toml_edit::Document;

use crate::http::{
    CloudClientError, DEFAULT_HTTP_TIMEOUT, build_http_client, exit_code_for_http_status,
    generate_traceparent, map_transport_error, resolve_auth,
};
use crate::token::redact_secrets;

pub const HEADER_DIGEST: &str = "X-Goodfetch-Digest";
pub const HEADER_COMMIT: &str = "X-Goodfetch-Commit";
pub const HEADER_PARENT: &str = "X-Goodfetch-Parent";
pub const HEADER_HOLD_BACK: &str = "X-Goodfetch-Hold-Back";
pub const HEADER_LABELS: &str = "X-Goodfetch-Labels";
pub const HEADER_BASE_COMMIT: &str = "X-Goodfetch-Base-Commit";
pub const HEADER_TRIAL: &str = "X-Goodfetch-Trial";

const RECIPE_MANIFEST_FILE: &str = "goodfetch-recipe.toml";
const CLOUD_MANIFEST_FILE: &str = "goodfetch-cloud.toml";

static STAGE_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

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

#[derive(Debug, Deserialize)]
struct GatewayArrivalIssue {
    #[serde(default)]
    file: Option<String>,
    #[serde(default)]
    path: Option<String>,
    message: String,
}

#[derive(Debug, Deserialize)]
struct GatewayErrorEnvelope {
    error: String,
    message: String,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    paths: Option<Vec<String>>,
    #[serde(default)]
    expected: Option<String>,
    #[serde(default)]
    computed: Option<String>,
    #[serde(default)]
    most: Option<u64>,
    #[serde(default)]
    size_bytes: Option<u64>,
    #[serde(default)]
    issues: Option<Vec<GatewayArrivalIssue>>,
    #[serde(default)]
    retry_after_ms: Option<u64>,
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

/// Executes `goodfetch push`.
pub async fn dispatch_push(args: PushArgs, ctx: &CliContext) -> CommandOutcome {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let outcome = dispatch_push_with_io(args, ctx, &mut out, &mut err).await;
    flush_buffers(&out, &err);
    outcome
}

/// Executes `goodfetch push`, capturing stdout/stderr into caller buffers (never holding stdio
/// locks across `.await`).
pub async fn dispatch_push_with_io<WOut: Write, WErr: Write>(
    args: PushArgs,
    ctx: &CliContext,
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

    match run_push(args, ctx, stdout, stderr).await {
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

async fn run_push<WOut: Write, WErr: Write>(
    args: PushArgs,
    ctx: &CliContext,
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

    let client = build_http_client(ctx.cli_version, DEFAULT_HTTP_TIMEOUT)?;
    let auth = resolve_auth(ctx, None, args.gateway_url.as_deref(), true, &client).await?;

    if args.all {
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
        let mut results = Vec::with_capacity(dirs.len());
        for dir in dirs {
            let recipe_name = infer_recipe_name(&dir)?;
            let pushed = push_one_recipe(
                &client,
                &auth.gateway_url,
                auth.expose_token(),
                &recipe_name,
                &dir,
                &args,
                stderr,
            )
            .await?;
            if !ctx.output.is_json() {
                write_push_human(&pushed, stdout, stderr);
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
            if !is_valid_recipe_name(explicit) {
                return Err(CloudClientError::invalid_input(
                    "invalid_recipe_name",
                    format!(
                        "invalid recipe name `{explicit}`: use 1-100 lowercase letters, digits, `.`, `_`, or `-`"
                    ),
                ));
            }
            explicit.clone()
        }
        None => infer_recipe_name(&args.dir)?,
    };

    let pushed = push_one_recipe(
        &client,
        &auth.gateway_url,
        auth.expose_token(),
        &recipe_name,
        &args.dir,
        &args,
        stderr,
    )
    .await?;

    match ctx.output {
        OutputMode::Json => {
            let _ = write_json(stdout, &pushed);
        }
        OutputMode::Human => {
            write_push_human(&pushed, stdout, stderr);
        }
    }
    Ok(CommandOutcome::ok())
}

async fn push_one_recipe<WErr: Write>(
    client: &reqwest::Client,
    gateway_url: &str,
    bearer_token: &str,
    recipe: &str,
    recipe_dir: &Path,
    args: &PushArgs,
    stderr: &mut WErr,
) -> Result<RegistryPushResponse, CloudClientError> {
    if !recipe_dir.is_dir() {
        return Err(CloudClientError::not_found(
            "directory_not_found",
            format!("recipe directory `{}` does not exist", recipe_dir.display()),
        ));
    }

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

    let inputs: Vec<DigestInputFile<'_>> = collected
        .iter()
        .map(|entry| DigestInputFile {
            path: entry.path.as_str(),
            bytes: entry.bytes.as_slice(),
        })
        .collect();

    if has_unignored_storage(&inputs) {
        let _ = writeln!(
            stderr,
            "warning: `storage/` is present in `{}` and not ignored by `.goodfetchignore`; add `storage/` to `.goodfetchignore` to exclude local run data",
            recipe_dir.display()
        );
        let _ = stderr.flush();
    }

    let prepared = prepare_recipe_package_files(&inputs, false)
        .map_err(|err| CloudClientError::invalid_input("recipe_invalid", err.to_string()))?;
    let tree_digest = recipe_tree_digest_prepared(&prepared);

    let zip_bytes = write_version_archive(&inputs, MAX_COMPRESSED_ARCHIVE_BYTES)
        .map_err(|err| CloudClientError::invalid_input("archive_pack_error", err.to_string()))?;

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
    if !args.labels.is_empty() {
        let joined = args
            .labels
            .iter()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty())
            .collect::<Vec<_>>()
            .join(",");
        if !joined.is_empty() {
            req = req.header(HEADER_LABELS, joined);
        }
    }

    let resp = req
        .body(zip_bytes)
        .send()
        .await
        .map_err(|err| map_transport_error(&err, &[bearer_token]))?;

    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|err| map_transport_error(&err, &[bearer_token]))?;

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
    } else {
        "stored (held back)"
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
    let mut out = Vec::new();
    let mut err = Vec::new();
    let outcome = dispatch_pull_with_io(args, ctx, &mut out, &mut err).await;
    flush_buffers(&out, &err);
    outcome
}

/// Executes `goodfetch pull`, writing output into caller-provided `stdout`/`stderr` writers.
pub async fn dispatch_pull_with_io<WOut: Write, WErr: Write>(
    args: PullArgs,
    ctx: &CliContext,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> CommandOutcome {
    let mut flags = Vec::new();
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
    if !is_valid_recipe_name(&args.recipe) {
        return Err(CloudClientError::invalid_input(
            "invalid_recipe_name",
            format!(
                "invalid recipe name `{}`: use 1-100 lowercase letters, digits, `.`, `_`, or `-`",
                args.recipe
            ),
        ));
    }
    if args.not_in_repository && args.version_ref.is_some() {
        return Err(CloudClientError::invalid_input(
            "conflicting_arguments",
            "cannot pass a version `[ref]` together with `--not-in-repository`",
        ));
    }

    let requested_ref = if args.not_in_repository {
        None
    } else {
        let r = args.version_ref.as_deref().unwrap_or("current");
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

    let mut resp = client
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
        let text = resp
            .text()
            .await
            .map_err(|err| map_transport_error(&err, &[bearer_token]))?;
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
    let mut zip_bytes = Vec::new();
    let max_bytes = usize::try_from(MAX_COMPRESSED_ARCHIVE_BYTES).unwrap_or(usize::MAX);
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|err| map_transport_error(&err, &[bearer_token]))?
    {
        if zip_bytes.len().saturating_add(chunk.len()) > max_bytes {
            return Err(CloudClientError::general(
                "archive_too_large",
                format!(
                    "downloaded archive exceeds maximum compressed size of {MAX_COMPRESSED_ARCHIVE_BYTES} bytes"
                ),
            ));
        }
        zip_bytes.extend_from_slice(&chunk);
    }

    // Pre-validate every ZIP entry in memory BEFORE creating any staging directory or writing bytes.
    // Blocks traversal (`..`), absolute paths, backslashes, colons, symlinks, `.git/`, collisions, and bad CRCs.
    let extracted = read_version_archive(
        &zip_bytes,
        MAX_COMPRESSED_ARCHIVE_BYTES,
        MAX_UNPACKED_ARCHIVE_BYTES,
    )
    .map_err(|err| CloudClientError::general("unsafe_archive", err.to_string()))?;

    // Compute and verify `#1664` tree digest before touching the filesystem.
    let digest_inputs: Vec<DigestInputFile<'_>> = extracted
        .iter()
        .map(|entry| DigestInputFile {
            path: entry.path.as_str(),
            bytes: entry.bytes.as_slice(),
        })
        .collect();
    let computed = recipe_tree_digest(&digest_inputs, false)
        .map_err(|err| CloudClientError::general("recipe_invalid", err.to_string()))?;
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
    let mut out = Vec::new();
    let mut err = Vec::new();
    let outcome = dispatch_versions_with_io(args, ctx, &mut out, &mut err).await;
    flush_buffers(&out, &err);
    outcome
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
            if !is_valid_recipe_name(&explicit) {
                return Err(CloudClientError::invalid_input(
                    "invalid_recipe_name",
                    format!(
                        "invalid recipe name `{explicit}`: use 1-100 lowercase letters, digits, `.`, `_`, or `-`"
                    ),
                ));
            }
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
    let text = resp
        .text()
        .await
        .map_err(|err| map_transport_error(&err, &[bearer_token]))?;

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

fn flush_buffers(stdout_bytes: &[u8], stderr_bytes: &[u8]) {
    if !stdout_bytes.is_empty() {
        let stdout = io::stdout();
        let mut handle = stdout.lock();
        let _ = handle.write_all(stdout_bytes);
        let _ = handle.flush();
    }
    if !stderr_bytes.is_empty() {
        let stderr = io::stderr();
        let mut handle = stderr.lock();
        let _ = handle.write_all(stderr_bytes);
        let _ = handle.flush();
    }
}

fn validate_pull_destination(dest: &Path, force: bool) -> Result<(), CloudClientError> {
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

    let pid = std::process::id();
    let seq = STAGE_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let staging_path = parent.join(format!(".{base_name}.goodfetch-stage.{pid}.{seq}"));
    fs::create_dir(&staging_path).map_err(|err| {
        CloudClientError::general(
            "staging_io_error",
            format!(
                "failed to create staging directory `{}`: {err}",
                staging_path.display()
            ),
        )
    })?;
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
        let backup_path = parent.join(format!(".{base_name}.goodfetch-bak.{pid}.{seq}"));
        let _ = fs::remove_dir_all(&backup_path);
        fs::rename(&dest_abs, &backup_path).map_err(|err| {
            CloudClientError::general(
                "atomic_swap_error",
                format!(
                    "failed to prepare destination swap for `{}`: {err}",
                    dest.display()
                ),
            )
        })?;
        if let Err(swap_err) = fs::rename(&staging_path, &dest_abs) {
            let _ = fs::rename(&backup_path, &dest_abs);
            return Err(CloudClientError::general(
                "atomic_swap_error",
                format!(
                    "failed to move verified pull into `{}`: {swap_err}",
                    dest.display()
                ),
            ));
        }
        staging_guard.disarm();
        let _ = fs::remove_dir_all(&backup_path);
    } else {
        fs::rename(&staging_path, &dest_abs).map_err(|err| {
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
    let mut normalized = PathBuf::new();
    for comp in joined.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other),
        }
    }
    Ok(normalized)
}

fn infer_recipe_name(dir: &Path) -> Result<String, CloudClientError> {
    for manifest_name in [RECIPE_MANIFEST_FILE, CLOUD_MANIFEST_FILE] {
        let path = dir.join(manifest_name);
        if let Ok(text) = fs::read_to_string(&path)
            && let Ok(doc) = Document::parse(text)
            && let Some(name) = doc.get("name").and_then(|item| item.as_str())
        {
            let trimmed = name.trim();
            if is_valid_recipe_name(trimmed) {
                return Ok(trimmed.to_owned());
            }
            return Err(CloudClientError::invalid_input(
                "invalid_recipe_name",
                format!("manifest `{manifest_name}` declares invalid recipe name `{trimmed}`"),
            ));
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
    if dir.join(RECIPE_MANIFEST_FILE).is_file() || dir.join(CLOUD_MANIFEST_FILE).is_file() {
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
        if matches!(
            name_str,
            ".git"
                | "node_modules"
                | ".venv"
                | "venv"
                | "__pycache__"
                | "target"
                | "dist"
                | "build"
                | "storage"
        ) {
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

/// Parses a structured Gateway HTTP error JSON envelope into a redacted [`CloudClientError`].
pub fn parse_gateway_http_error(
    status: reqwest::StatusCode,
    body: &str,
    secrets: &[&str],
) -> CloudClientError {
    let exit_code = exit_code_for_http_status(status);
    if let Ok(env) = serde_json::from_str::<GatewayErrorEnvelope>(body) {
        let mut msg = env.message;
        if let Some(reason) = env.reason {
            msg.push_str(&format!(" (reason: {reason})"));
        }
        if let Some(paths) = env.paths
            && !paths.is_empty()
        {
            msg.push_str(&format!(" [paths: {}]", paths.join(", ")));
        }
        if let (Some(expected), Some(computed)) = (env.expected, env.computed) {
            msg.push_str(&format!(" [expected: {expected}, computed: {computed}]"));
        }
        if let (Some(size_bytes), Some(most)) = (env.size_bytes, env.most) {
            msg.push_str(&format!(" [{size_bytes} bytes > {most} bytes]"));
        }
        if let Some(issues) = env.issues
            && !issues.is_empty()
        {
            let formatted: Vec<String> = issues
                .into_iter()
                .map(|issue| {
                    let loc = issue
                        .file
                        .or(issue.path)
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "package".to_owned());
                    format!("{loc}: {}", issue.message)
                })
                .collect();
            msg.push_str(&format!(" [{}]", formatted.join("; ")));
        }
        if let Some(retry_ms) = env.retry_after_ms {
            msg.push_str(&format!(" (retry after {retry_ms} ms)"));
        }

        let code = match env.error.as_str() {
            "unauthorized" | "token_refused" => "unauthorized",
            "forbidden" => "forbidden",
            "version_not_found" => "version_not_found",
            "parent_conflict" => "parent_conflict",
            "archive_too_large" => "archive_too_large",
            "ignored_files_refused" => "ignored_files_refused",
            "digest_mismatch" => "digest_mismatch",
            "arrival_refused" => "arrival_refused",
            "rate_limited" => "rate_limited",
            _ => "gateway_error",
        };
        return CloudClientError::new(code, redact_secrets(&msg, secrets), exit_code);
    }

    CloudClientError::new(
        "gateway_error",
        format!(
            "gateway request failed (HTTP {}): {}",
            status.as_u16(),
            redact_secrets(body.trim(), secrets)
        ),
        exit_code,
    )
}
