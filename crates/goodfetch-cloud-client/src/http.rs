use std::fmt::{self, Write as _};
use std::time::Duration;

use goodfetch_core::archive::MAX_COMPRESSED_ARCHIVE_BYTES;
use goodfetch_core::{CliContext, ConfigPaths, ExitCode};
use goodfetch_telemetry::{TELEMETRY_MODE_HEADER, record_telemetry_mode_header};
use goodfetch_vault::{AgeCredentials, Namespace, Vault, VaultError, VaultOpenOptions};
use reqwest::header::HeaderMap;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::auth::{detect_ci_oidc_env, exchange_ci_oidc};
use crate::dpop::DpopError;
use crate::profiles::{
    ProfileError, ProfileRecord, ProfilesFile, resolve_dashboard_url, resolve_gateway_url,
    vault_token_key,
};
use crate::token::{
    CredentialKind, CredentialSource, TokenError, read_cloud_token_env, redact_secrets,
    resolve_direct_credential,
};

/// Default request timeout for standard Dashboard and Gateway HTTP requests.
pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(60);

/// Maximum response body size accepted for JSON, OAuth, OIDC, and error endpoints (1 MiB).
pub const MAX_API_JSON_RESPONSE_BYTES: u64 = 1024 * 1024;

/// Maximum response body size accepted for binary/API download endpoints (50 MB).
pub const MAX_API_RESPONSE_BYTES: u64 = MAX_COMPRESSED_ARCHIVE_BYTES;

const MAX_PREALLOC_RESPONSE_BYTES: usize = 256 * 1024;

/// Unified error type across Goodfetch Cloud client operations, mapped to semantic CLI exit codes.
#[derive(Debug, Error)]
pub enum CloudClientError {
    #[error("{message}")]
    Coded {
        code: &'static str,
        message: String,
        exit_code: ExitCode,
    },
    #[error(transparent)]
    Token(#[from] TokenError),
    #[error(transparent)]
    Profile(#[from] ProfileError),
    #[error(transparent)]
    Dpop(#[from] DpopError),
    #[error(transparent)]
    Vault(#[from] VaultError),
}

impl CloudClientError {
    pub fn new(code: &'static str, message: impl Into<String>, exit_code: ExitCode) -> Self {
        Self::Coded {
            code,
            message: message.into(),
            exit_code,
        }
    }

    pub fn auth(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(code, message, ExitCode::Auth)
    }

    pub fn invalid_input(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(code, message, ExitCode::InvalidInput)
    }

    pub fn not_found(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(code, message, ExitCode::NotFound)
    }

    pub fn timeout(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(code, message, ExitCode::Timeout)
    }

    pub fn general(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(code, message, ExitCode::General)
    }

    pub const fn exit_code(&self) -> ExitCode {
        match self {
            Self::Coded { exit_code, .. } => *exit_code,
            Self::Token(_) => ExitCode::Auth,
            Self::Profile(err) => err.exit_code(),
            Self::Dpop(_) => ExitCode::General,
            Self::Vault(err) => match err {
                VaultError::NoSecureStore(_) | VaultError::DecryptionFailed => ExitCode::Auth,
                VaultError::EmptyKey | VaultError::SecretTooLarge { .. } => ExitCode::InvalidInput,
                VaultError::KeyStore(_)
                | VaultError::CorruptVault(_)
                | VaultError::Crypto(_)
                | VaultError::Io { .. } => ExitCode::General,
            },
        }
    }

    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::Coded { code, .. } => code,
            Self::Token(err) => match err {
                TokenError::Placeholder { .. } => "placeholder_token",
                TokenError::InvalidFormat { .. } => "invalid_token",
                TokenError::ConflictWithProfile { .. } => "token_profile_conflict",
                TokenError::ConflictWithLogin { .. } => "token_login_conflict",
            },
            Self::Profile(err) => err.error_code(),
            Self::Dpop(_) => "dpop_error",
            Self::Vault(err) => match err {
                VaultError::NoSecureStore(_) => "no_secure_store",
                VaultError::SecretTooLarge { .. } => "secret_too_large",
                VaultError::EmptyKey => "invalid_secret_name",
                VaultError::DecryptionFailed => "vault_decryption_failed",
                VaultError::KeyStore(_) => "key_store_error",
                VaultError::CorruptVault(_) => "corrupt_vault",
                VaultError::Crypto(_) => "vault_crypto_error",
                VaultError::Io { .. } => "vault_io_error",
            },
        }
    }
}

/// Builds a hardened `reqwest::Client` that never follows cross-origin redirects automatically
/// (preventing accidental bearer token leaks) and sets a consistent `User-Agent`.
pub fn build_http_client(
    cli_version: &str,
    timeout: Duration,
) -> Result<reqwest::Client, CloudClientError> {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(format!("goodfetch-cli/{cli_version}"))
        .build()
        .map_err(|err| {
            CloudClientError::general(
                "http_client_error",
                format!("failed to build HTTP client: {err}"),
            )
        })
}

/// Maps a `reqwest::Error` into a redacted [`CloudClientError`] with semantic exit code.
pub fn map_transport_error(err: &reqwest::Error, secrets: &[&str]) -> CloudClientError {
    let scrubbed = redact_secrets(&err.to_string(), secrets);
    if err.is_timeout() {
        CloudClientError::timeout(
            "request_timeout",
            format!("HTTP request timed out: {scrubbed}"),
        )
    } else {
        CloudClientError::general("network_error", format!("HTTP request failed: {scrubbed}"))
    }
}

/// Streams an HTTP response body into memory while enforcing a strict byte ceiling.
///
/// Fails fast when `Content-Length` already exceeds `max_bytes` and caps pre-allocation so a
/// lying header cannot reserve excessive memory before the peer streams real bytes.
pub async fn read_bounded_bytes(
    mut resp: reqwest::Response,
    max_bytes: u64,
    error_code: &'static str,
    secrets: &[&str],
) -> Result<Vec<u8>, CloudClientError> {
    if let Some(declared) = resp.content_length()
        && declared > max_bytes
    {
        return Err(CloudClientError::general(
            error_code,
            format!("server response exceeds maximum allowed size of {max_bytes} bytes"),
        ));
    }
    let max_usize = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    let initial_cap = resp
        .content_length()
        .and_then(|n| usize::try_from(n).ok())
        .map_or(0, |n| n.min(max_usize).min(MAX_PREALLOC_RESPONSE_BYTES));
    let mut buf = Vec::with_capacity(initial_cap);
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|err| map_transport_error(&err, secrets))?
    {
        if buf.len().saturating_add(chunk.len()) > max_usize {
            return Err(CloudClientError::general(
                error_code,
                format!("server response exceeds maximum allowed size of {max_bytes} bytes"),
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Streams an HTTP response body as lossy UTF-8 text while enforcing a strict byte ceiling.
pub async fn read_bounded_text(
    resp: reqwest::Response,
    max_bytes: u64,
    error_code: &'static str,
    secrets: &[&str],
) -> Result<String, CloudClientError> {
    let bytes = read_bounded_bytes(resp, max_bytes, error_code, secrets).await?;
    Ok(match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
    })
}

/// Streams a secret-bearing HTTP response body (OAuth/OIDC token payloads) into a zeroizing buffer
/// while enforcing a strict byte ceiling.
pub async fn read_bounded_secret_text(
    mut resp: reqwest::Response,
    max_bytes: u64,
    error_code: &'static str,
    secrets: &[&str],
) -> Result<Zeroizing<String>, CloudClientError> {
    if let Some(declared) = resp.content_length()
        && declared > max_bytes
    {
        return Err(CloudClientError::general(
            error_code,
            format!("server response exceeds maximum allowed size of {max_bytes} bytes"),
        ));
    }
    let max_usize = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    let initial_cap = resp
        .content_length()
        .and_then(|n| usize::try_from(n).ok())
        .map_or(0, |n| n.min(max_usize).min(MAX_PREALLOC_RESPONSE_BYTES));
    let mut buf = Zeroizing::new(Vec::with_capacity(initial_cap));
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|err| map_transport_error(&err, secrets))?
    {
        if buf.len().saturating_add(chunk.len()) > max_usize {
            return Err(CloudClientError::general(
                error_code,
                format!("server response exceeds maximum allowed size of {max_bytes} bytes"),
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    let owned = std::mem::take(&mut *buf);
    Ok(match String::from_utf8(owned) {
        Ok(text) => Zeroizing::new(text),
        Err(err) => {
            let lossy = Zeroizing::new(String::from_utf8_lossy(err.as_bytes()).into_owned());
            let _zeroized_raw = Zeroizing::new(err.into_bytes());
            lossy
        }
    })
}

/// Generates a fresh W3C Trace Context `traceparent` header (`00-<32hex>-<16hex>-01`).
pub fn generate_traceparent() -> String {
    let mut trace_id = [0u8; 16];
    let mut span_id = [0u8; 8];
    let _ = getrandom::fill(&mut trace_id);
    let _ = getrandom::fill(&mut span_id);
    if trace_id.iter().all(|&b| b == 0) {
        trace_id[15] = 1;
    }
    if span_id.iter().all(|&b| b == 0) {
        span_id[7] = 1;
    }
    let mut out = String::with_capacity(55);
    out.push_str("00-");
    for byte in trace_id {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out.push('-');
    for byte in span_id {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out.push_str("-01");
    out
}

/// Organically propagates `X-Goodfetch-Telemetry-Mode` from any user-initiated Dashboard response
/// into `telemetry.json` without ever making background requests.
pub fn propagate_telemetry_mode(paths: &ConfigPaths, headers: &HeaderMap) {
    if let Some(value) = headers
        .get(TELEMETRY_MODE_HEADER)
        .and_then(|raw| raw.to_str().ok())
    {
        let _ = record_telemetry_mode_header(paths, Some(value));
    }
}

/// Opens the multi-OS encrypted vault configured by `ctx`.
pub fn open_vault(ctx: &CliContext) -> Result<Vault, VaultError> {
    let opts = VaultOpenOptions {
        mode: ctx.credential_store,
        age_credentials: ctx.age_identity.clone().map(AgeCredentials::IdentityFile),
    };
    Vault::open(&ctx.paths, opts)
}

/// Provenance of the active Goodfetch Cloud bearer credential.
#[derive(Debug, Clone)]
pub enum AuthSource {
    Flag,
    Env,
    Profile { name: String, record: ProfileRecord },
    CiOidc { pipeline: String },
}

impl AuthSource {
    pub fn label(&self) -> String {
        match self {
            Self::Flag => "--token".to_owned(),
            Self::Env => crate::token::CLOUD_TOKEN_ENV.to_owned(),
            Self::Profile { name, .. } => format!("profile:{name}"),
            Self::CiOidc { pipeline } => format!("ci-oidc:{pipeline}"),
        }
    }

    pub fn profile_name(&self) -> Option<&str> {
        match self {
            Self::Profile { name, .. } => Some(name.as_str()),
            Self::Flag | Self::Env | Self::CiOidc { .. } => None,
        }
    }
}

/// Resolved bearer credential and target service origins for a cloud command.
pub struct ResolvedAuth {
    token: SecretString,
    pub kind: CredentialKind,
    pub source: AuthSource,
    pub dashboard_url: String,
    pub gateway_url: String,
    vault: Option<Vault>,
}

impl ResolvedAuth {
    pub fn expose_token(&self) -> &str {
        self.token.expose_secret()
    }

    /// Returns the vault handle opened while resolving a saved profile, if any, so callers such as
    /// `logout` can reuse it without opening the vault twice.
    pub fn vault(&self) -> Option<&Vault> {
        self.vault.as_ref()
    }
}

impl fmt::Debug for ResolvedAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedAuth")
            .field("token", &"[REDACTED]")
            .field("kind", &self.kind)
            .field("source", &self.source)
            .field("dashboard_url", &self.dashboard_url)
            .field("gateway_url", &self.gateway_url)
            .field("has_vault", &self.vault.is_some())
            .finish()
    }
}

/// Resolves credentials for a Goodfetch Cloud command using strict precedence:
/// 1. Direct `--token` or `GOODFETCH_CLOUD_TOKEN` (enforcing placeholder and `--profile` conflict guards)
/// 2. Explicit `--profile` or active profile from `profiles.json` + encrypted `vault.enc`
/// 3. Automatic CI OIDC exchange (when `allow_ci_oidc` is true, no profile is selected, and
///    `GOODFETCH_PIPELINE` + CI OIDC provider variables are present in the environment)
pub async fn resolve_auth(
    ctx: &CliContext,
    dashboard_override: Option<&str>,
    gateway_override: Option<&str>,
    allow_ci_oidc: bool,
    client: &reqwest::Client,
) -> Result<ResolvedAuth, CloudClientError> {
    let env_token = read_cloud_token_env();
    if let Some(direct) = resolve_direct_credential(
        ctx.token.as_ref(),
        env_token.as_ref().map(ExposeSecret::expose_secret),
        ctx.profile.as_deref(),
        false,
    )? {
        let dashboard_url = resolve_dashboard_url(dashboard_override, None)?;
        let gateway_url = resolve_gateway_url(gateway_override, None)?;
        let source = match direct.source {
            CredentialSource::Flag => AuthSource::Flag,
            CredentialSource::Env => AuthSource::Env,
        };
        let kind = direct.kind;
        return Ok(ResolvedAuth {
            token: direct.into_secret(),
            kind,
            source,
            dashboard_url,
            gateway_url,
            vault: None,
        });
    }

    let profiles = ProfilesFile::load(&ctx.paths)?;
    match profiles.select_profile(ctx.profile.as_deref()) {
        Ok((name, rec)) => {
            let name_owned = name.to_owned();
            let rec_owned = rec.clone();
            let vault = open_vault(ctx)?;
            let vault_key = vault_token_key(&rec_owned.tenant_id, &rec_owned.token_id);
            let raw_bytes = vault.get(Namespace::Tokens, &vault_key)?.ok_or_else(|| {
                CloudClientError::auth(
                    "missing_vault_token",
                    format!(
                        "no token found in vault for profile `{name_owned}`; run `goodfetch login` again"
                    ),
                )
            })?;
            let token_str = std::str::from_utf8(&raw_bytes).map_err(|_| {
                CloudClientError::auth(
                    "corrupt_vault_token",
                    format!("stored token for profile `{name_owned}` is not valid UTF-8"),
                )
            })?;
            let token = SecretString::from(token_str);
            let dashboard_url = resolve_dashboard_url(dashboard_override, Some(&rec_owned))?;
            let gateway_url = resolve_gateway_url(gateway_override, Some(&rec_owned))?;
            Ok(ResolvedAuth {
                token,
                kind: CredentialKind::NamedToken,
                source: AuthSource::Profile {
                    name: name_owned,
                    record: rec_owned,
                },
                dashboard_url,
                gateway_url,
                vault: Some(vault),
            })
        }
        Err(ProfileError::NoActiveProfile) if allow_ci_oidc && ctx.profile.is_none() => {
            if let Some((pipeline_id, provider)) = detect_ci_oidc_env(None) {
                let dashboard_url = resolve_dashboard_url(dashboard_override, None)?;
                let gateway_url = resolve_gateway_url(gateway_override, None)?;
                let exchanged =
                    exchange_ci_oidc(client, &gateway_url, &pipeline_id, &provider).await?;
                return Ok(ResolvedAuth {
                    token: exchanged.into_secret(),
                    kind: CredentialKind::PipelinePass,
                    source: AuthSource::CiOidc {
                        pipeline: pipeline_id,
                    },
                    dashboard_url,
                    gateway_url,
                    vault: None,
                });
            }
            Err(CloudClientError::Profile(ProfileError::NoActiveProfile))
        }
        Err(err) => Err(CloudClientError::Profile(err)),
    }
}

/// Maps an HTTP error status from Gateway/Dashboard APIs to a semantic CLI exit code.
pub const fn exit_code_for_http_status(status: reqwest::StatusCode) -> ExitCode {
    match status.as_u16() {
        401 | 403 => ExitCode::Auth,
        404 => ExitCode::NotFound,
        400 | 422 => ExitCode::InvalidInput,
        408 | 504 => ExitCode::Timeout,
        _ => ExitCode::General,
    }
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
    path: Option<String>,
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
        if let Some(path) = env.path.filter(|s| !s.is_empty()) {
            msg.push_str(&format!(" [path: {path}]"));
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
                    let file = issue.file.as_deref().filter(|s| !s.is_empty());
                    let path = issue.path.as_deref().filter(|s| !s.is_empty());
                    let loc = match (file, path) {
                        (Some(f), Some(p)) => format!("{f}:{p}"),
                        (Some(f), None) => f.to_owned(),
                        (None, Some(p)) => p.to_owned(),
                        (None, None) => "package".to_owned(),
                    };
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
            "pass_refused" => "pass_refused",
            "pass_expired" => "pass_expired",
            "forbidden" => "forbidden",
            "access_removed" => "access_removed",
            "access_state_uncertain" => "access_state_uncertain",
            "invalid_request" => "invalid_request",
            "version_not_found" => "version_not_found",
            "archive_too_large" => "archive_too_large",
            "ignored_files_refused" => "ignored_files_refused",
            "digest_mismatch" => "digest_mismatch",
            "too_many_files" => "too_many_files",
            "archive_refused" => "archive_refused",
            "arrival_refused" => "arrival_refused",
            "rate_limited" => "rate_limited",
            "competing_delete_in_flight" => "competing_delete_in_flight",
            "internal_error" => "internal_error",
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
