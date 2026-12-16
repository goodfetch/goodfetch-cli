#![forbid(unsafe_code)]

pub mod regions;

use std::env;
use std::fs;
use std::io::{self, BufRead, IsTerminal, Read, Write};
#[cfg(unix)]
use std::process;
use std::time::Duration;

use clap::{Args, Subcommand};
use goodfetch_core::output::{print_error, print_json};
use goodfetch_core::paths::write_atomic;
use goodfetch_core::{CliContext, CommandOutcome, ConfigPaths, ExitCode, OutputMode};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use time::OffsetDateTime;
use uuid::Uuid;

pub use regions::{
    OPT_IN_COUNTRY_CODES, TELEMETRY_MODE_HEADER, TelemetryMode, parse_telemetry_mode_header,
    telemetry_mode_for_country,
};

/// Default Goodfetch EU telemetry collector endpoint.
pub const DEFAULT_EU_COLLECTOR_ENDPOINT: &str = "https://telemetry.goodfetch.dev/v1/cli/events";

/// Environment variable overriding the EU telemetry collector URL (used in local tests).
pub const TELEMETRY_ENDPOINT_ENV: &str = "GOODFETCH_TELEMETRY_ENDPOINT";

/// Environment variable controlling telemetry (`0`, `false`, `log`).
pub const TELEMETRY_CONTROL_ENV: &str = "GOODFETCH_TELEMETRY";

/// Standard Do Not Track environment variable (`1` disables telemetry unconditionally).
pub const DO_NOT_TRACK_ENV: &str = "DO_NOT_TRACK";

/// Optional installer-supplied telemetry mode hint (`opt-in` or `opt-out`).
pub const TELEMETRY_MODE_ENV: &str = "GOODFETCH_TELEMETRY_MODE";

const INSTALL_ID_ROTATION_DAYS: i64 = 30;
const COLLECTOR_TIMEOUT: Duration = Duration::from_millis(750);
#[cfg(not(unix))]
const WINDOWS_COLLECTOR_TIMEOUT: Duration = Duration::from_millis(120);
const PLACEHOLDER_INSTALL_ID: &str = "00000000-0000-4000-8000-000000000000";

/// Strict list of event field names allowed to leave the machine.
pub const ALLOW_LISTED_FIELDS: [&str; 11] = [
    "cli_version",
    "os",
    "arch",
    "command",
    "flags",
    "runtime_kind",
    "exit_code",
    "duration_ms",
    "is_ci",
    "coding_agent",
    "install_id",
];

/// Errors encountered while reading or writing persisted telemetry state.
#[derive(Debug, Error)]
pub enum TelemetryError {
    #[error("telemetry I/O error on `{path}`: {source}")]
    Io {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("telemetry state JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Persisted user consent decision.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConsentState {
    #[default]
    Unset,
    Enabled,
    Disabled,
}

impl ConsentState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unset => "unset",
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
        }
    }
}

/// Effective telemetry policy for the current CLI invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EffectivePolicy {
    Enabled,
    Disabled,
    LogOnly,
}

impl EffectivePolicy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
            Self::LogOnly => "log-only",
        }
    }
}

/// Coarse coding-agent classification detected strictly from presence of standard marker env vars.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CodingAgent {
    #[default]
    None,
    ClaudeCode,
    Codex,
    Cursor,
    Antigravity,
    Generic,
}

/// Persisted state stored in `~/.config/goodfetch/telemetry.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryState {
    pub install_id: String,
    #[serde(with = "time::serde::rfc3339")]
    pub install_id_rotated_at: OffsetDateTime,
    #[serde(default)]
    pub region_mode: Option<TelemetryMode>,
    #[serde(default)]
    pub consent: ConsentState,
    #[serde(default)]
    pub notice_shown: bool,
}

impl TelemetryState {
    /// Creates a fresh default state (unknown region, unset consent, fresh anonymous install ID).
    pub fn fresh(now: OffsetDateTime) -> Self {
        Self {
            install_id: Uuid::new_v4().to_string(),
            install_id_rotated_at: now,
            region_mode: None,
            consent: ConsentState::Unset,
            notice_shown: false,
        }
    }

    /// Loads `~/.config/goodfetch/telemetry.json` if present (rotating `install_id` every 30 days)
    /// or returns a fresh in-memory state without touching disk yet.
    pub fn load_or_init(paths: &ConfigPaths) -> Result<Self, TelemetryError> {
        let now = OffsetDateTime::now_utc();
        let file = paths.telemetry_file();
        let raw = match fs::read(&file) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Self::fresh(now)),
            Err(err) => {
                return Err(TelemetryError::Io {
                    path: file.display().to_string(),
                    source: err,
                });
            }
        };

        let trimmed = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&raw);
        let mut state: Self = match serde_json::from_slice(trimmed) {
            Ok(parsed) => parsed,
            Err(_) => {
                // Fail closed on corrupt telemetry.json without overwriting user files.
                return Ok(Self {
                    consent: ConsentState::Disabled,
                    ..Self::fresh(now)
                });
            }
        };

        if needs_install_id_rotation(&state, now) {
            state.install_id = Uuid::new_v4().to_string();
            state.install_id_rotated_at = now;
            let _ = state.save(paths);
        }
        Ok(state)
    }

    /// Persists state atomically to `~/.config/goodfetch/telemetry.json`.
    pub fn save(&self, paths: &ConfigPaths) -> Result<(), TelemetryError> {
        let file = paths.telemetry_file();
        let encoded = serde_json::to_vec_pretty(self)?;
        write_atomic(&file, &encoded, false).map_err(|source| TelemetryError::Io {
            path: file.display().to_string(),
            source,
        })
    }
}

/// Environment snapshot controlling telemetry without reading global env inside pure logic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelemetryEnv {
    pub do_not_track: bool,
    pub goodfetch_telemetry: Option<String>,
    pub region_mode_hint: Option<TelemetryMode>,
    pub endpoint_override: Option<String>,
    pub is_ci: bool,
    pub coding_agent: CodingAgent,
}

impl TelemetryEnv {
    /// Clean empty environment snapshot (used in deterministic tests).
    pub const fn empty() -> Self {
        Self {
            do_not_track: false,
            goodfetch_telemetry: None,
            region_mode_hint: None,
            endpoint_override: None,
            is_ci: false,
            coding_agent: CodingAgent::None,
        }
    }

    /// Captures telemetry-relevant environment flags from the current process.
    pub fn from_process() -> Self {
        let do_not_track = env::var(DO_NOT_TRACK_ENV)
            .ok()
            .is_some_and(|val| is_truthy_dnt(&val));
        let goodfetch_telemetry = env::var(TELEMETRY_CONTROL_ENV)
            .ok()
            .filter(|v| !v.trim().is_empty());
        let region_mode_hint =
            parse_telemetry_mode_header(env::var(TELEMETRY_MODE_ENV).ok().as_deref());
        let endpoint_override = env::var(TELEMETRY_ENDPOINT_ENV)
            .ok()
            .filter(|v| !v.trim().is_empty());
        let is_ci = detect_ci();
        let coding_agent = detect_coding_agent();

        Self {
            do_not_track,
            goodfetch_telemetry,
            region_mode_hint,
            endpoint_override,
            is_ci,
            coding_agent,
        }
    }

    /// Collector URL taking `GOODFETCH_TELEMETRY_ENDPOINT` when set, otherwise Goodfetch's EU collector.
    pub fn collector_endpoint(&self) -> &str {
        self.endpoint_override
            .as_deref()
            .unwrap_or(DEFAULT_EU_COLLECTOR_ENDPOINT)
    }

    fn env_override(&self) -> Option<EffectivePolicy> {
        if self.do_not_track {
            return Some(EffectivePolicy::Disabled);
        }
        let val = self.goodfetch_telemetry.as_deref()?.trim();
        if val == "0" || val.eq_ignore_ascii_case("false") || val.eq_ignore_ascii_case("off") {
            return Some(EffectivePolicy::Disabled);
        }
        if val.eq_ignore_ascii_case("log") {
            return Some(EffectivePolicy::LogOnly);
        }
        None
    }
}

fn needs_install_id_rotation(state: &TelemetryState, now: OffsetDateTime) -> bool {
    if state.install_id == PLACEHOLDER_INSTALL_ID {
        return true;
    }
    match Uuid::parse_str(&state.install_id) {
        Ok(parsed) if !parsed.is_nil() => {
            (now - state.install_id_rotated_at).whole_days() >= INSTALL_ID_ROTATION_DAYS
        }
        _ => true,
    }
}

fn is_truthy_dnt(val: &str) -> bool {
    let trimmed = val.trim();
    !trimmed.is_empty() && trimmed != "0" && !trimmed.eq_ignore_ascii_case("false")
}

fn has_nonempty_env(name: &str) -> bool {
    env::var_os(name).is_some_and(|v| !v.is_empty() && v != "0" && v != "false")
}

fn detect_ci() -> bool {
    [
        "CI",
        "GITHUB_ACTIONS",
        "GITLAB_CI",
        "BUILDKITE",
        "CIRCLECI",
        "JENKINS_URL",
        "BITBUCKET_BUILD_NUMBER",
        "TF_BUILD",
    ]
    .iter()
    .any(|name| has_nonempty_env(name))
}

fn detect_coding_agent() -> CodingAgent {
    if has_nonempty_env("CLAUDECODE") || has_nonempty_env("CLAUDE_CODE") {
        CodingAgent::ClaudeCode
    } else if has_nonempty_env("CODEX_CI") || has_nonempty_env("OPENAI_CODEX") {
        CodingAgent::Codex
    } else if has_nonempty_env("CURSOR_AGENT") || has_nonempty_env("CURSOR_TRACE_ID") {
        CodingAgent::Cursor
    } else if has_nonempty_env("ANTIGRAVITY_AGENT") || has_nonempty_env("AGY_SESSION_ID") {
        CodingAgent::Antigravity
    } else if has_nonempty_env("CODING_AGENT") || has_nonempty_env("AI_AGENT") {
        CodingAgent::Generic
    } else {
        CodingAgent::None
    }
}

/// Organically persists `X-Goodfetch-Telemetry-Mode` learned from a user-initiated HTTP response
/// without overriding an explicit user consent choice or performing any background IP request.
pub fn record_telemetry_mode_header(
    paths: &ConfigPaths,
    header_value: Option<&str>,
) -> Result<Option<TelemetryMode>, TelemetryError> {
    let Some(mode) = parse_telemetry_mode_header(header_value) else {
        return Ok(None);
    };
    let mut state = TelemetryState::load_or_init(paths)?;
    if state.region_mode != Some(mode) {
        state.region_mode = Some(mode);
        state.save(paths)?;
    }
    Ok(Some(mode))
}

/// Result of resolving consent and notice/prompt state for a single CLI invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionDecision {
    pub policy: EffectivePolicy,
    pub install_id: String,
    pub region_mode: Option<TelemetryMode>,
    pub consent: ConsentState,
}

/// Terminal interactivity flags for consent prompts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TtyContext {
    pub stdin_is_tty: bool,
    pub stderr_is_tty: bool,
}

/// Resolves telemetry consent for the current CLI run using real process `stdin`/`stderr` TTY detection.
pub fn prepare_stdio_session(
    paths: &ConfigPaths,
    env: &TelemetryEnv,
    output: OutputMode,
) -> Result<SessionDecision, TelemetryError> {
    let stdin = io::stdin();
    let stderr = io::stderr();
    let tty = TtyContext {
        stdin_is_tty: stdin.is_terminal(),
        stderr_is_tty: stderr.is_terminal(),
    };
    let mut stdin_lock = stdin.lock();
    let mut stderr_lock = stderr.lock();
    prepare_session(paths, env, output, tty, &mut stdin_lock, &mut stderr_lock)
}

/// Resolves telemetry consent for a single CLI run with injectable I/O streams and TTY flags.
///
/// Guarantees:
/// - Zero pre-consent IP pings.
/// - `DO_NOT_TRACK=1` and `GOODFETCH_TELEMETRY=0|false` ALWAYS disable.
/// - `GOODFETCH_TELEMETRY=log` logs exact JSON to `stderr` without sending.
/// - `opt-out` region enables by default and prints a concise one-line first-run notice to `stderr`.
/// - `opt-in` or unknown/offline stays OFF until an interactive TTY (non-CI, non-`--json`) `[y/N]`
///   prompt on `stderr` records the user's answer.
pub fn prepare_session<R: BufRead, W: Write>(
    paths: &ConfigPaths,
    env: &TelemetryEnv,
    output: OutputMode,
    tty: TtyContext,
    stdin: &mut R,
    stderr: &mut W,
) -> Result<SessionDecision, TelemetryError> {
    let mut state = TelemetryState::load_or_init(paths)?;
    let resolved_region = resolve_region_mode(&state, env);

    if let Some(overridden) = env.env_override() {
        return Ok(SessionDecision {
            policy: overridden,
            install_id: state.install_id,
            region_mode: resolved_region,
            consent: state.consent,
        });
    }

    if state.region_mode.is_none()
        && let Some(hint) = env.region_mode_hint
    {
        state.region_mode = Some(hint);
        state.save(paths)?;
    }

    let policy = match state.consent {
        ConsentState::Enabled => EffectivePolicy::Enabled,
        ConsentState::Disabled => EffectivePolicy::Disabled,
        ConsentState::Unset => match resolve_region_mode(&state, env) {
            Some(TelemetryMode::OptOut) => {
                if !state.notice_shown {
                    let _ = writeln!(
                        stderr,
                        "Goodfetch collects anonymous CLI usage telemetry. Disable anytime with `goodfetch telemetry disable` or `DO_NOT_TRACK=1`."
                    );
                    let _ = stderr.flush();
                    state.notice_shown = true;
                    state.save(paths)?;
                }
                EffectivePolicy::Enabled
            }
            Some(TelemetryMode::OptIn) | None => {
                if tty.stdin_is_tty && tty.stderr_is_tty && !env.is_ci && !output.is_json() {
                    let _ = write!(
                        stderr,
                        "Share anonymous Goodfetch CLI usage telemetry (no paths, URLs, or secrets)? [y/N] "
                    );
                    let _ = stderr.flush();
                    let mut answer = String::new();
                    let _ = stdin.read_line(&mut answer);
                    let trimmed = answer.trim();
                    if trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes") {
                        state.consent = ConsentState::Enabled;
                        state.save(paths)?;
                        EffectivePolicy::Enabled
                    } else {
                        state.consent = ConsentState::Disabled;
                        state.save(paths)?;
                        EffectivePolicy::Disabled
                    }
                } else {
                    EffectivePolicy::Disabled
                }
            }
        },
    };

    let region_mode = resolve_region_mode(&state, env);
    Ok(SessionDecision {
        policy,
        install_id: state.install_id,
        region_mode,
        consent: state.consent,
    })
}

/// Strictly allow-listed telemetry event payload. Never contains file paths, Recipe names,
/// URLs, arguments, inputs, code, logs, error messages, secrets, tokens, or stored IPs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryEvent {
    pub cli_version: String,
    pub os: String,
    pub arch: String,
    pub command: String,
    pub flags: Vec<String>,
    pub runtime_kind: Option<String>,
    pub exit_code: i32,
    pub duration_ms: u64,
    pub is_ci: bool,
    pub coding_agent: CodingAgent,
    pub install_id: String,
}

/// Per-command execution metrics combined with session identity and environment to build
/// a strictly allow-listed [`TelemetryEvent`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandMetrics {
    pub command: String,
    pub flags: Vec<String>,
    pub runtime_kind: Option<String>,
    pub exit_code: i32,
    pub duration_ms: u64,
}

fn is_valid_boolean_flag(flag: &str) -> bool {
    if let Some(long) = flag.strip_prefix("--") {
        let mut bytes = long.bytes();
        let Some(first) = bytes.next() else {
            return false;
        };
        if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
            return false;
        }
        return bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    }
    if let Some(short) = flag.strip_prefix('-') {
        let bytes = short.as_bytes();
        return bytes.len() == 1 && bytes[0].is_ascii_alphabetic();
    }
    false
}

impl TelemetryEvent {
    /// Builds a strictly allow-listed event normalizing flag names (sorted, deduplicated,
    /// allow-listed boolean flag syntax only: `^--[a-z0-9][a-z0-9-]*$` or `^-[A-Za-z]$`).
    pub fn from_metrics(
        cli_version: impl Into<String>,
        metrics: CommandMetrics,
        env: &TelemetryEnv,
        install_id: String,
    ) -> Self {
        let mut flags: Vec<String> = metrics
            .flags
            .into_iter()
            .filter_map(|flag| {
                let name = flag.split_once('=').map_or(flag.as_str(), |(k, _)| k);
                is_valid_boolean_flag(name).then(|| name.to_owned())
            })
            .collect();
        flags.sort();
        flags.dedup();

        Self {
            cli_version: cli_version.into(),
            os: env::consts::OS.to_owned(),
            arch: env::consts::ARCH.to_owned(),
            command: metrics.command,
            flags,
            runtime_kind: metrics.runtime_kind,
            exit_code: metrics.exit_code,
            duration_ms: metrics.duration_ms,
            is_ci: env.is_ci,
            coding_agent: env.coding_agent,
            install_id,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct DetachedTelemetryPayload {
    endpoint: String,
    event: TelemetryEvent,
}

/// Writes the exact allow-listed JSON event line synchronously to `stderr_sink`.
pub fn write_log_event<W: Write>(event: &TelemetryEvent, stderr_sink: &mut W) {
    if let Ok(line) = serde_json::to_string(event) {
        let _ = writeln!(stderr_sink, "{line}");
        let _ = stderr_sink.flush();
    }
}

async fn send_event_http_with_timeout(event: &TelemetryEvent, endpoint: &str, timeout: Duration) {
    let Ok(client) = reqwest::Client::builder()
        .connect_timeout(timeout)
        .timeout(timeout)
        .user_agent(format!("goodfetch-cli/{}", event.cli_version))
        .build()
    else {
        return;
    };
    let _ = tokio::time::timeout(timeout, client.post(endpoint).json(event).send()).await;
}

/// Sends a single telemetry event to `endpoint` with a bounded timeout, silently dropping errors.
pub async fn send_event_http(event: &TelemetryEvent, endpoint: &str) {
    send_event_http_with_timeout(event, endpoint, COLLECTOR_TIMEOUT).await;
}

#[cfg(unix)]
async fn dispatch_enabled_event(event: &TelemetryEvent, endpoint: &str, sender_subcommand: &str) {
    let Ok(exe) = env::current_exe() else {
        return;
    };
    let Ok(payload) = serde_json::to_vec(&DetachedTelemetryPayload {
        endpoint: endpoint.to_owned(),
        event: event.clone(),
    }) else {
        return;
    };
    let Ok(mut child) = process::Command::new(exe)
        .arg(sender_subcommand)
        .stdin(process::Stdio::piped())
        .stdout(process::Stdio::null())
        .stderr(process::Stdio::null())
        .spawn()
    else {
        return;
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(&payload);
    }
    // Drop `child` intentionally without waiting so CLI exit never stalls on network I/O.
}

#[cfg(not(unix))]
async fn dispatch_enabled_event(event: &TelemetryEvent, endpoint: &str, _sender_subcommand: &str) {
    send_event_http_with_timeout(event, endpoint, WINDOWS_COLLECTOR_TIMEOUT).await;
}

/// Dispatches a telemetry event without blocking CLI exit or holding stderr locks across `.await`.
/// - `Disabled`: no-op.
/// - `LogOnly`: writes the exact allow-listed JSON payload to `stderr` synchronously.
/// - `Enabled`:
///   - On Unix, spawns a detached `current_exe() <sender_subcommand>` process with a `stdin` pipe
///     and null `stdout`/`stderr`, writing the payload and returning immediately.
///   - On Windows and other non-Unix platforms, sends in-process with a short bounded timeout
///     (`WINDOWS_COLLECTOR_TIMEOUT`) so no grandchild inherits caller `stdout`/`stderr` pipes.
pub async fn dispatch_event_nonblocking(
    policy: EffectivePolicy,
    event: &TelemetryEvent,
    endpoint: &str,
    sender_subcommand: &str,
) {
    match policy {
        EffectivePolicy::Disabled => {}
        EffectivePolicy::LogOnly => {
            let stderr = io::stderr();
            let mut err_lock = stderr.lock();
            write_log_event(event, &mut err_lock);
        }
        EffectivePolicy::Enabled => {
            dispatch_enabled_event(event, endpoint, sender_subcommand).await;
        }
    }
}

/// Executes the detached background sender subcommand by reading a bounded JSON payload from
/// `stdin` and delivering it with [`send_event_http`].
pub async fn run_detached_sender_from_stdin() {
    const MAX_DETACHED_PAYLOAD_BYTES: u64 = 16 * 1024;
    let mut raw = Vec::new();
    if io::stdin()
        .take(MAX_DETACHED_PAYLOAD_BYTES)
        .read_to_end(&mut raw)
        .is_err()
    {
        return;
    }
    let Ok(payload) = serde_json::from_slice::<DetachedTelemetryPayload>(&raw) else {
        return;
    };
    send_event_http(&payload.event, &payload.endpoint).await;
}

/// Emits or logs a telemetry event according to `policy`.
/// - `Disabled`: no-op (zero I/O, zero network).
/// - `LogOnly`: writes the exact allow-listed JSON payload to `stderr_sink` without sending.
/// - `Enabled`: sends asynchronously to `endpoint` with a bounded timeout, silently dropping
///   network failures so telemetry never breaks or stalls a CLI command.
pub async fn emit_event<W: Write>(
    policy: EffectivePolicy,
    event: &TelemetryEvent,
    endpoint: &str,
    stderr_sink: &mut W,
) {
    match policy {
        EffectivePolicy::Disabled => {}
        EffectivePolicy::LogOnly => write_log_event(event, stderr_sink),
        EffectivePolicy::Enabled => send_event_http(event, endpoint).await,
    }
}

/// CLI arguments for `goodfetch telemetry`.
#[derive(Debug, Args)]
pub struct TelemetryArgs {
    #[command(subcommand)]
    pub action: TelemetryAction,
}

/// Subcommands under `goodfetch telemetry`.
#[derive(Debug, Subcommand)]
pub enum TelemetryAction {
    /// Show current telemetry status, region posture, and allow-listed fields.
    Status,
    /// Enable anonymous CLI telemetry.
    Enable,
    /// Disable CLI telemetry.
    Disable,
    /// Print an example allow-listed telemetry JSON event without sending anything.
    Log,
}

impl TelemetryAction {
    pub const fn command_label(&self) -> &'static str {
        match self {
            Self::Status => "telemetry status",
            Self::Enable => "telemetry enable",
            Self::Disable => "telemetry disable",
            Self::Log => "telemetry log",
        }
    }
}

#[derive(Debug, Serialize)]
struct TelemetryStatusOutput<'a> {
    effective: &'a str,
    consent: &'a str,
    region_mode: &'a str,
    do_not_track: bool,
    env_override: Option<&'a str>,
    install_id: &'a str,
    allow_listed_fields: &'static [&'static str],
}

/// Executes `goodfetch telemetry <status|enable|disable|log>` respecting `--json` and exit codes.
pub fn dispatch_telemetry(args: TelemetryArgs, ctx: &CliContext) -> CommandOutcome {
    let env = TelemetryEnv::from_process();
    let result = match args.action {
        TelemetryAction::Status => run_status(ctx, &env),
        TelemetryAction::Enable => set_consent(ctx, ConsentState::Enabled),
        TelemetryAction::Disable => set_consent(ctx, ConsentState::Disabled),
        TelemetryAction::Log => run_log_preview(ctx, &env),
    };

    match result {
        Ok(outcome) => outcome,
        Err(err) => {
            print_error(
                ctx.output,
                "telemetry_error",
                &err.to_string(),
                ExitCode::General,
            );
            CommandOutcome::with_exit(ExitCode::General)
        }
    }
}

fn resolve_region_mode(state: &TelemetryState, env: &TelemetryEnv) -> Option<TelemetryMode> {
    state.region_mode.or(env.region_mode_hint)
}

fn effective_without_prompt(state: &TelemetryState, env: &TelemetryEnv) -> EffectivePolicy {
    if let Some(overridden) = env.env_override() {
        return overridden;
    }
    match state.consent {
        ConsentState::Enabled => EffectivePolicy::Enabled,
        ConsentState::Disabled => EffectivePolicy::Disabled,
        ConsentState::Unset => match resolve_region_mode(state, env) {
            Some(TelemetryMode::OptOut) => EffectivePolicy::Enabled,
            Some(TelemetryMode::OptIn) | None => EffectivePolicy::Disabled,
        },
    }
}

fn run_status(ctx: &CliContext, env: &TelemetryEnv) -> Result<CommandOutcome, TelemetryError> {
    let state = TelemetryState::load_or_init(&ctx.paths)?;
    let region_mode = resolve_region_mode(&state, env);
    let effective = effective_without_prompt(&state, env);
    let region_label = region_mode.map_or("unknown (defaults to opt-in)", TelemetryMode::as_str);

    match ctx.output {
        OutputMode::Json => {
            let payload = TelemetryStatusOutput {
                effective: effective.as_str(),
                consent: state.consent.as_str(),
                region_mode: region_mode.map_or("unknown", TelemetryMode::as_str),
                do_not_track: env.do_not_track,
                env_override: env.goodfetch_telemetry.as_deref(),
                install_id: &state.install_id,
                allow_listed_fields: &ALLOW_LISTED_FIELDS,
            };
            let _ = print_json(&payload);
        }
        OutputMode::Human => {
            println!("Telemetry status: {}", effective.as_str());
            println!("Consent:          {}", state.consent.as_str());
            println!("Region mode:      {region_label}");
            println!("DO_NOT_TRACK:     {}", env.do_not_track);
            println!("Install ID:       {}", state.install_id);
            println!("Allow-listed:     {}", ALLOW_LISTED_FIELDS.join(", "));
            println!(
                "Inspect live payloads without sending: GOODFETCH_TELEMETRY=log goodfetch <command>"
            );
        }
    }
    Ok(CommandOutcome::ok())
}

fn set_consent(ctx: &CliContext, consent: ConsentState) -> Result<CommandOutcome, TelemetryError> {
    let mut state = TelemetryState::load_or_init(&ctx.paths)?;
    state.consent = consent;
    state.save(&ctx.paths)?;

    match ctx.output {
        OutputMode::Json => {
            let _ = print_json(&serde_json::json!({
                "consent": consent.as_str(),
                "enabled": matches!(consent, ConsentState::Enabled),
            }));
        }
        OutputMode::Human => match consent {
            ConsentState::Enabled => println!("Anonymous CLI telemetry enabled."),
            ConsentState::Disabled => println!("CLI telemetry disabled."),
            ConsentState::Unset => println!("CLI telemetry preference reset."),
        },
    }
    Ok(CommandOutcome::ok())
}

fn run_log_preview(ctx: &CliContext, env: &TelemetryEnv) -> Result<CommandOutcome, TelemetryError> {
    let state = TelemetryState::load_or_init(&ctx.paths)?;
    let flags = if ctx.output.is_json() {
        vec!["--json".to_owned()]
    } else {
        Vec::new()
    };
    let preview = TelemetryEvent::from_metrics(
        ctx.cli_version,
        CommandMetrics {
            command: "telemetry log".to_owned(),
            flags,
            runtime_kind: None,
            exit_code: 0,
            duration_ms: 0,
        },
        env,
        state.install_id,
    );

    match ctx.output {
        OutputMode::Json => {
            let _ = print_json(&preview);
        }
        OutputMode::Human => {
            if let Ok(pretty) = serde_json::to_string_pretty(&preview) {
                println!("{pretty}");
            }
            eprintln!(
                "Note: no event was sent. Run `GOODFETCH_TELEMETRY=log goodfetch <command>` to log any command's event to stderr without sending."
            );
        }
    }
    Ok(CommandOutcome::ok())
}
