use std::fmt::Write as _;
use std::time::Duration;

use goodfetch_core::{CliContext, ConfigPaths, ExitCode};
use goodfetch_telemetry::{TELEMETRY_MODE_HEADER, record_telemetry_mode_header};
use goodfetch_vault::{AgeCredentials, Namespace, Vault, VaultError, VaultOpenOptions};
use reqwest::header::HeaderMap;
use secrecy::{ExposeSecret, SecretString};
use thiserror::Error;

use crate::auth::{CiOidcProviderEnv, detect_ci_oidc_env, exchange_ci_oidc};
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
}

impl ResolvedAuth {
    pub fn expose_token(&self) -> &str {
        self.token.expose_secret()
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
        env_token.as_deref(),
        ctx.profile.as_deref(),
        false,
    )? {
        let dashboard_url = resolve_dashboard_url(dashboard_override, None)?;
        let gateway_url = resolve_gateway_url(gateway_override, None)?;
        let source = match direct.source {
            CredentialSource::Flag => AuthSource::Flag,
            CredentialSource::Env => AuthSource::Env,
        };
        return Ok(ResolvedAuth {
            token: SecretString::from(direct.expose().to_owned()),
            kind: direct.kind,
            source,
            dashboard_url,
            gateway_url,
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
            let token_str = String::from_utf8(raw_bytes.to_vec()).map_err(|_| {
                CloudClientError::auth(
                    "corrupt_vault_token",
                    format!("stored token for profile `{name_owned}` is not valid UTF-8"),
                )
            })?;
            let dashboard_url = resolve_dashboard_url(dashboard_override, Some(&rec_owned))?;
            let gateway_url = resolve_gateway_url(gateway_override, Some(&rec_owned))?;
            Ok(ResolvedAuth {
                token: SecretString::from(token_str),
                kind: CredentialKind::NamedToken,
                source: AuthSource::Profile {
                    name: name_owned,
                    record: rec_owned,
                },
                dashboard_url,
                gateway_url,
            })
        }
        Err(ProfileError::NoActiveProfile) if allow_ci_oidc && ctx.profile.is_none() => {
            if let Some((pipeline_id, provider)) = detect_ci_oidc_env(None) {
                let dashboard_url = resolve_dashboard_url(dashboard_override, None)?;
                let gateway_url = resolve_gateway_url(gateway_override, None)?;
                let exchanged =
                    exchange_ci_oidc(client, &gateway_url, &pipeline_id, &provider).await?;
                return Ok(ResolvedAuth {
                    token: SecretString::from(exchanged.credential_expose().to_owned()),
                    kind: CredentialKind::PipelinePass,
                    source: AuthSource::CiOidc {
                        pipeline: pipeline_id,
                    },
                    dashboard_url,
                    gateway_url,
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

/// Helper for tests or internal callers constructing a CI OIDC env directly.
pub fn provider_name(provider: &CiOidcProviderEnv) -> &'static str {
    provider.provider_name()
}
