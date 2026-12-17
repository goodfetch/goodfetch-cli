use std::collections::HashMap;
use std::env;
use std::fmt;
use std::io::{self, IsTerminal, Write};
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use clap::Args;
use goodfetch_core::output::{write_error, write_json};
use goodfetch_core::{CliContext, CommandOutcome, ExitCode, OutputMode};
use goodfetch_vault::{Namespace, Vault};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;
use uuid::Uuid;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::dpop::DpopSigner;
use crate::http::{
    AuthSource, CloudClientError, DEFAULT_HTTP_TIMEOUT, MAX_API_JSON_RESPONSE_BYTES,
    build_http_client, exit_code_for_http_status, generate_traceparent, map_transport_error,
    open_vault, propagate_telemetry_mode, read_bounded_secret_text, read_bounded_text,
    resolve_auth,
};
use crate::profiles::{
    ProfileRecord, ProfilesFile, normalize_origin_url, resolve_dashboard_url, resolve_gateway_url,
    validate_profile_name, vault_token_key,
};
use crate::token::{
    CredentialKind, is_valid_named_token, is_valid_pipeline_pass, read_cloud_token_env,
    redact_secrets, resolve_direct_credential,
};

/// OAuth 2.0 public client identifier pinned across Dashboard and CLI.
pub const CLI_CLIENT_ID: &str = "goodfetch-cli";

const DEVICE_CODE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const PIPELINE_ENV: &str = "GOODFETCH_PIPELINE";
const GITHUB_OIDC_URL_ENV: &str = "ACTIONS_ID_TOKEN_REQUEST_URL";
const GITHUB_OIDC_TOKEN_ENV: &str = "ACTIONS_ID_TOKEN_REQUEST_TOKEN";
const GITLAB_OIDC_TOKEN_ENV: &str = "GOODFETCH_ID_TOKEN";
const BITBUCKET_OIDC_TOKEN_ENV: &str = "BITBUCKET_STEP_OIDC_TOKEN";
const NO_BROWSER_ENV: &str = "GOODFETCH_NO_BROWSER";
const MAX_CALLBACK_REQUEST_BYTES: usize = 16 * 1024;
const RFC8628_SLOW_DOWN_INCREMENT: Duration = Duration::from_secs(5);

/// CLI arguments for `goodfetch login`.
#[derive(Debug, Args)]
pub struct LoginArgs {
    /// Use the SSH/headless OAuth 2.0 Device Code flow with ephemeral ES256 DPoP.
    #[arg(long)]
    pub device: bool,

    /// Exchange a CI OIDC identity token against the gateway (`POST /v1/pipelines/exchange`).
    #[arg(long)]
    pub oidc: bool,

    /// Trusted pipeline UUID for `--oidc` (defaults to `GOODFETCH_PIPELINE`).
    #[arg(long)]
    pub pipeline: Option<String>,

    /// Print the browser sign-in URL instead of launching a local browser.
    #[arg(long)]
    pub no_browser: bool,

    /// Override the Goodfetch Dashboard URL (defaults to `GOODFETCH_DASHBOARD_URL` or `https://app.goodfetch.dev`).
    #[arg(long)]
    pub dashboard_url: Option<String>,

    /// Override the Goodfetch Cloud gateway URL saved on the profile (defaults to `GOODFETCH_CLOUD_URL` or `https://eu.api.goodfetch.dev`).
    #[arg(long = "url", alias = "gateway-url")]
    pub gateway_url: Option<String>,

    /// Maximum seconds to wait for browser or device sign-in completion.
    #[arg(long, default_value_t = 300)]
    pub timeout: u64,
}

/// CLI arguments for `goodfetch whoami`.
#[derive(Debug, Args)]
pub struct WhoamiArgs {
    /// Override the Goodfetch Dashboard URL.
    #[arg(long)]
    pub dashboard_url: Option<String>,
}

/// CLI arguments for `goodfetch logout`.
#[derive(Debug, Args)]
pub struct LogoutArgs {
    /// Override the Goodfetch Dashboard URL.
    #[arg(long)]
    pub dashboard_url: Option<String>,
}

/// Tenant metadata returned by `/api/cli/token` and `/api/cli/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantSummary {
    pub id: String,
    pub slug: String,
    pub name: String,
}

/// OAuth token response returned by `POST /api/cli/token`.
#[derive(Deserialize, ZeroizeOnDrop)]
struct TokenEndpointResponse {
    access_token: String,
    #[zeroize(skip)]
    token_type: String,
    #[zeroize(skip)]
    expires_in: u64,
    #[zeroize(skip)]
    tenant: TenantSummary,
    #[zeroize(skip)]
    role: String,
    #[zeroize(skip)]
    token_id: String,
    #[zeroize(skip)]
    token_name: String,
}

impl fmt::Debug for TokenEndpointResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenEndpointResponse")
            .field("access_token", &"[REDACTED]")
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field("tenant", &self.tenant)
            .field("role", &self.role)
            .field("token_id", &self.token_id)
            .field("token_name", &self.token_name)
            .finish()
    }
}

/// OAuth error response returned by `/api/cli/*`.
#[derive(Debug, Clone, Deserialize)]
struct OAuthErrorBody {
    error: String,
    #[serde(default)]
    error_description: Option<String>,
}

/// Device authorization response returned by `POST /api/cli/device`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ZeroizeOnDrop)]
pub struct DeviceAuthorizationResponse {
    #[serde(skip_serializing)]
    pub device_code: String,
    #[zeroize(skip)]
    pub user_code: String,
    #[zeroize(skip)]
    pub verification_uri: String,
    #[zeroize(skip)]
    pub verification_uri_complete: String,
    #[zeroize(skip)]
    pub expires_in: u64,
    #[zeroize(skip)]
    pub interval: u64,
}

impl fmt::Debug for DeviceAuthorizationResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceAuthorizationResponse")
            .field("device_code", &"[REDACTED]")
            .field("user_code", &self.user_code)
            .field("verification_uri", &self.verification_uri)
            .field("verification_uri_complete", &self.verification_uri_complete)
            .field("expires_in", &self.expires_in)
            .field("interval", &self.interval)
            .finish()
    }
}

/// Non-secret summary returned after a successful interactive login.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LoginSuccess {
    pub profile_name: String,
    pub method: &'static str,
    pub tenant: TenantSummary,
    pub role: String,
    pub token_id: String,
    pub token_name: String,
    pub expires_in: u64,
    pub dashboard_url: String,
    pub gateway_url: String,
}

/// Person details returned by `GET /api/cli/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliStatusPerson {
    pub id: String,
    pub name: String,
    pub email: String,
}

/// Token details returned by `GET /api/cli/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliStatusToken {
    pub id: String,
    pub name: String,
    #[serde(rename = "expiresAt")]
    pub expires_at: Option<String>,
    pub restriction: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipes: Option<Vec<String>>,
}

/// Wire response returned by `GET /api/cli/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliStatusResponse {
    pub person: CliStatusPerson,
    pub tenant: TenantSummary,
    pub role: String,
    pub token: CliStatusToken,
}

/// Supported CI OIDC provider credentials read from CI runner environments.
#[derive(Debug, Clone)]
pub enum CiOidcProviderEnv {
    GitHubActions {
        request_url: String,
        request_token: SecretString,
    },
    GitLab {
        id_token: SecretString,
    },
    Bitbucket {
        id_token: SecretString,
    },
}

impl CiOidcProviderEnv {
    pub const fn provider_name(&self) -> &'static str {
        match self {
            Self::GitHubActions { .. } => "github",
            Self::GitLab { .. } => "gitlab",
            Self::Bitbucket { .. } => "bitbucket",
        }
    }
}

/// Short-lived Trusted pipeline credential returned by `POST /v1/pipelines/exchange`.
pub struct CiOidcCredential {
    credential: SecretString,
    pub expires_at: String,
    pub pipeline: String,
    pub provider: &'static str,
}

impl CiOidcCredential {
    pub fn credential_expose(&self) -> &str {
        self.credential.expose_secret()
    }

    pub fn into_secret(self) -> SecretString {
        self.credential
    }
}

impl fmt::Debug for CiOidcCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CiOidcCredential")
            .field("credential", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .field("pipeline", &self.pipeline)
            .field("provider", &self.provider)
            .finish()
    }
}

/// Detects CI OIDC environment variables and pipeline ID matching Goodfetch Trusted pipeline workflows.
pub fn detect_ci_oidc_env(pipeline_override: Option<&str>) -> Option<(String, CiOidcProviderEnv)> {
    let pipeline = pipeline_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            env::var(PIPELINE_ENV)
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        })?;

    if let (Ok(url), Ok(req_token_raw)) = (
        env::var(GITHUB_OIDC_URL_ENV),
        env::var(GITHUB_OIDC_TOKEN_ENV),
    ) {
        let req_token = Zeroizing::new(req_token_raw);
        if !url.trim().is_empty() && !req_token.trim().is_empty() {
            return Some((
                pipeline,
                CiOidcProviderEnv::GitHubActions {
                    request_url: url.trim().to_owned(),
                    request_token: SecretString::from(req_token.trim()),
                },
            ));
        }
    }

    if let Ok(token_raw) = env::var(GITLAB_OIDC_TOKEN_ENV) {
        let token = Zeroizing::new(token_raw);
        if !token.trim().is_empty() {
            return Some((
                pipeline,
                CiOidcProviderEnv::GitLab {
                    id_token: SecretString::from(token.trim()),
                },
            ));
        }
    }

    if let Ok(token_raw) = env::var(BITBUCKET_OIDC_TOKEN_ENV) {
        let token = Zeroizing::new(token_raw);
        if !token.trim().is_empty() {
            return Some((
                pipeline,
                CiOidcProviderEnv::Bitbucket {
                    id_token: SecretString::from(token.trim()),
                },
            ));
        }
    }

    None
}

/// Executes `goodfetch login`.
pub async fn dispatch_login(args: LoginArgs, ctx: &CliContext) -> CommandOutcome {
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    dispatch_login_with_io(args, ctx, &mut stdout, &mut stderr).await
}

/// Executes `goodfetch login`, writing output into caller-provided `stdout`/`stderr` writers.
pub async fn dispatch_login_with_io<WOut: Write, WErr: Write>(
    args: LoginArgs,
    ctx: &CliContext,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> CommandOutcome {
    let mut flags = Vec::new();
    if args.device {
        flags.push("--device".to_owned());
    }
    if args.oidc {
        flags.push("--oidc".to_owned());
    }
    if args.no_browser {
        flags.push("--no-browser".to_owned());
    }

    match run_login(args, ctx, stdout, stderr).await {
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

async fn run_login<WOut: Write, WErr: Write>(
    args: LoginArgs,
    ctx: &CliContext,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> Result<CommandOutcome, CloudClientError> {
    // Reject `--token` or `GOODFETCH_CLOUD_TOKEN` when running `goodfetch login`.
    let env_token = read_cloud_token_env();
    let _ = resolve_direct_credential(
        ctx.token.as_ref(),
        env_token.as_ref().map(ExposeSecret::expose_secret),
        None,
        true,
    )?;

    if args.device && args.oidc {
        return Err(CloudClientError::invalid_input(
            "conflicting_arguments",
            "cannot combine `--device` with `--oidc`",
        ));
    }
    if args.oidc && ctx.profile.is_some() {
        return Err(CloudClientError::invalid_input(
            "conflicting_arguments",
            "cannot combine `--profile` with `--oidc` (CI OIDC credentials are not saved as profiles)",
        ));
    }
    if args.pipeline.is_some() && !args.oidc {
        return Err(CloudClientError::invalid_input(
            "conflicting_arguments",
            "`--pipeline` can only be used with `--oidc`",
        ));
    }
    if let Some(ref profile_name) = ctx.profile {
        validate_profile_name(profile_name)?;
    }

    let client = build_http_client(ctx.cli_version, DEFAULT_HTTP_TIMEOUT)?;
    let dashboard_url = resolve_dashboard_url(args.dashboard_url.as_deref(), None)?;
    let gateway_url = resolve_gateway_url(args.gateway_url.as_deref(), None)?;

    if args.oidc {
        let (pipeline_id, provider) =
            detect_ci_oidc_env(args.pipeline.as_deref()).ok_or_else(|| {
                CloudClientError::auth(
                    "missing_oidc_environment",
                    format!(
                        "CI OIDC requires `{PIPELINE_ENV}` (or `--pipeline <uuid>`) plus GitHub Actions (`{GITHUB_OIDC_URL_ENV}` + `{GITHUB_OIDC_TOKEN_ENV}`), GitLab CI (`{GITLAB_OIDC_TOKEN_ENV}`), or Bitbucket Pipelines (`{BITBUCKET_OIDC_TOKEN_ENV}`)"
                    ),
                )
            })?;
        let exchanged = exchange_ci_oidc(&client, &gateway_url, &pipeline_id, &provider).await?;
        match ctx.output {
            OutputMode::Json => {
                let _ = write_json(
                    stdout,
                    &serde_json::json!({
                        "authenticated": true,
                        "method": "oidc",
                        "provider": exchanged.provider,
                        "pipeline": exchanged.pipeline,
                        "expires_at": exchanged.expires_at,
                        "gateway_url": gateway_url,
                    }),
                );
            }
            OutputMode::Human => {
                let _ = writeln!(
                    stdout,
                    "Exchanged {} OIDC token for pipeline `{}` (expires {}).",
                    exchanged.provider, exchanged.pipeline, exchanged.expires_at
                );
            }
        }
        return Ok(CommandOutcome::ok());
    }

    let timeout = Duration::from_secs(args.timeout.max(5));
    let use_device = args.device || (!args.no_browser && is_headless_environment());

    let success = if use_device {
        login_device_with_hook(
            &client,
            ctx,
            &dashboard_url,
            &gateway_url,
            timeout,
            None,
            |device| {
                let _ = writeln!(stderr, "Open this URL in your browser to sign in:");
                let _ = writeln!(stderr, "  {}", device.verification_uri_complete);
                let _ = writeln!(
                    stderr,
                    "Or visit {} and enter code: {}",
                    device.verification_uri, device.user_code
                );
                let _ = stderr.flush();
            },
        )
        .await?
    } else {
        let open_browser = !args.no_browser && !env_is_truthy(NO_BROWSER_ENV);
        login_pkce_with_hook(
            &client,
            ctx,
            &dashboard_url,
            &gateway_url,
            timeout,
            move |authorize_url| {
                if open_browser && try_open_browser(authorize_url) {
                    let _ = writeln!(stderr, "Opened browser for Goodfetch Cloud sign-in.");
                    let _ = writeln!(
                        stderr,
                        "If it did not open automatically, visit:\n  {authorize_url}"
                    );
                } else {
                    let _ = writeln!(stderr, "Open this URL in your browser to sign in:");
                    let _ = writeln!(stderr, "  {authorize_url}");
                }
                let _ = stderr.flush();
            },
        )
        .await?
    };

    match ctx.output {
        OutputMode::Json => {
            let _ = write_json(stdout, &success);
        }
        OutputMode::Human => {
            let _ = writeln!(
                stdout,
                "Signed in as profile `{}` (tenant `{}`, role `{}`).",
                success.profile_name, success.tenant.slug, success.role
            );
        }
    }
    Ok(CommandOutcome::ok())
}

/// Runs OAuth 2.0 Authorization Code + PKCE S256 over a literal loopback callback
/// (`http://127.0.0.1:<port>/callback` or `http://[::1]:<port>/callback`, never `localhost`),
/// verifies `state` and RFC 9207 `iss`, exchanges at `POST /api/cli/token`, propagates
/// `X-Goodfetch-Telemetry-Mode`, and persists the Named token in the vault + `profiles.json`.
pub async fn login_pkce_with_hook<F>(
    client: &reqwest::Client,
    ctx: &CliContext,
    dashboard_url: &str,
    gateway_url: &str,
    timeout: Duration,
    on_authorize_url: F,
) -> Result<LoginSuccess, CloudClientError>
where
    F: FnOnce(&str),
{
    let dashboard_origin = normalize_origin_url(dashboard_url)?;
    let gateway_origin = normalize_origin_url(gateway_url)?;
    if let Some(ref profile_name) = ctx.profile {
        validate_profile_name(profile_name)?;
    }

    // Pre-flight the encrypted vault BEFORE starting OAuth so headless/locked environments fail
    // closed without minting an orphaned live server-side token.
    let vault = open_vault(ctx)?;
    let deadline = Instant::now() + timeout;

    let (listener, redirect_uri) = bind_loopback_listener().await?;

    let mut verifier_bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *verifier_bytes).map_err(|err| {
        CloudClientError::general("entropy_error", format!("failed to draw OS entropy: {err}"))
    })?;
    let mut code_verifier = Zeroizing::new(String::with_capacity(43));
    URL_SAFE_NO_PAD.encode_string(verifier_bytes.as_slice(), &mut code_verifier);
    let code_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));

    let mut state_bytes = [0u8; 24];
    getrandom::fill(&mut state_bytes).map_err(|err| {
        CloudClientError::general("entropy_error", format!("failed to draw OS entropy: {err}"))
    })?;
    let state = URL_SAFE_NO_PAD.encode(state_bytes);

    let authorize_query = form_urlencoded::Serializer::new(String::new())
        .append_pair("client_id", CLI_CLIENT_ID)
        .append_pair("response_type", "code")
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("code_challenge", &code_challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("state", &state)
        .finish();
    let authorize_url = format!("{dashboard_origin}/cli/authorize?{authorize_query}");

    on_authorize_url(&authorize_url);

    let code = wait_for_loopback_callback(&listener, &state, &dashboard_origin, deadline).await?;

    let token_url = format!("{dashboard_origin}/api/cli/token");
    let form_body = Zeroizing::new(
        form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("client_id", CLI_CLIENT_ID)
            .append_pair("code", code.expose_secret())
            .append_pair("redirect_uri", &redirect_uri)
            .append_pair("code_verifier", code_verifier.as_str())
            .finish(),
    );

    let secrets = [code.expose_secret(), code_verifier.as_str()];
    let remaining_send =
        remaining_before_deadline(deadline, "timed out waiting for OAuth token exchange")?;
    let resp = tokio::time::timeout(
        remaining_send,
        client
            .post(&token_url)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(form_body.as_str().to_owned())
            .send(),
    )
    .await
    .map_err(|_| {
        CloudClientError::timeout(
            "login_timeout",
            "timed out waiting for OAuth token exchange",
        )
    })?
    .map_err(|err| map_transport_error(&err, &secrets))?;

    propagate_telemetry_mode(&ctx.paths, resp.headers());
    let remaining_body =
        remaining_before_deadline(deadline, "timed out reading OAuth token response")?;
    let issued = tokio::time::timeout(
        remaining_body,
        parse_token_endpoint_response(resp, &secrets),
    )
    .await
    .map_err(|_| {
        CloudClientError::timeout("login_timeout", "timed out reading OAuth token response")
    })??;

    persist_login_credentials(
        ctx,
        &vault,
        "pkce",
        issued,
        &dashboard_origin,
        &gateway_origin,
    )
}

/// Runs OAuth 2.0 Device Authorization Grant (RFC 8628) bound to an ephemeral in-memory ES256
/// DPoP keypair (RFC 9449), minting a fresh `jti` on every request and every poll and zeroizing
/// the keypair immediately once `gft_...` arrives.
pub async fn login_device_with_hook<F>(
    client: &reqwest::Client,
    ctx: &CliContext,
    dashboard_url: &str,
    gateway_url: &str,
    timeout: Duration,
    poll_interval_override: Option<Duration>,
    on_device_prompt: F,
) -> Result<LoginSuccess, CloudClientError>
where
    F: FnOnce(&DeviceAuthorizationResponse),
{
    let dashboard_origin = normalize_origin_url(dashboard_url)?;
    let gateway_origin = normalize_origin_url(gateway_url)?;
    if let Some(ref profile_name) = ctx.profile {
        validate_profile_name(profile_name)?;
    }

    // Pre-flight the encrypted vault BEFORE initiating the device grant so headless/locked
    // environments fail closed without minting an orphaned device code or live token.
    let vault = open_vault(ctx)?;
    let mut deadline = Instant::now() + timeout;

    let device_url = format!("{dashboard_origin}/api/cli/device");
    let token_url = format!("{dashboard_origin}/api/cli/token");

    // Ephemeral ES256 DPoP keypair lives strictly inside this lexical scope and is zeroized on drop.
    let issued = {
        let signer = DpopSigner::generate();
        let device_dpop = signer.proof("POST", &device_url)?;
        let device_form = form_urlencoded::Serializer::new(String::new())
            .append_pair("client_id", CLI_CLIENT_ID)
            .finish();

        let remaining_dev =
            remaining_before_deadline(deadline, "timed out starting device authorization")?;
        let device_resp = tokio::time::timeout(
            remaining_dev,
            client
                .post(&device_url)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .header("DPoP", device_dpop)
                .body(device_form)
                .send(),
        )
        .await
        .map_err(|_| {
            CloudClientError::timeout("login_timeout", "timed out starting device authorization")
        })?
        .map_err(|err| map_transport_error(&err, &[]))?;

        propagate_telemetry_mode(&ctx.paths, device_resp.headers());
        let status = device_resp.status();
        let remaining_dev_body =
            remaining_before_deadline(deadline, "timed out reading device authorization response")?;
        let text = tokio::time::timeout(
            remaining_dev_body,
            read_bounded_secret_text(
                device_resp,
                MAX_API_JSON_RESPONSE_BYTES,
                "response_too_large",
                &[],
            ),
        )
        .await
        .map_err(|_| {
            CloudClientError::timeout(
                "login_timeout",
                "timed out reading device authorization response",
            )
        })??;
        if !status.is_success() {
            return Err(oauth_error_from_body(status, &text, &[]));
        }
        let device_auth: DeviceAuthorizationResponse =
            serde_json::from_str(&text).map_err(|err| {
                CloudClientError::general(
                    "invalid_server_response",
                    format!("invalid device authorization response JSON: {err}"),
                )
            })?;

        on_device_prompt(&device_auth);

        let device_deadline = Instant::now() + Duration::from_secs(device_auth.expires_in.max(1));
        deadline = deadline.min(device_deadline);
        let mut poll_interval = poll_interval_override
            .unwrap_or_else(|| Duration::from_secs(device_auth.interval.max(1)));
        let slow_down_step = poll_interval_override.unwrap_or(RFC8628_SLOW_DOWN_INCREMENT);
        let poll_secrets = [device_auth.device_code.as_str()];

        loop {
            if Instant::now() >= deadline {
                return Err(CloudClientError::timeout(
                    "login_timeout",
                    "timed out waiting for device sign-in confirmation",
                ));
            }

            let sleep_for = poll_interval.min(deadline.saturating_duration_since(Instant::now()));
            if !sleep_for.is_zero() {
                tokio::time::sleep(sleep_for).await;
            }

            // Re-check immediately after sleeping so we never mint a DPoP proof or fire a
            // post-deadline poll request once the deadline has elapsed.
            let remaining_poll = remaining_before_deadline(
                deadline,
                "timed out waiting for device sign-in confirmation",
            )?;

            // Fresh UUID `jti` on EVERY poll using the same ephemeral ES256 keypair.
            let poll_dpop = signer.proof("POST", &token_url)?;
            let poll_form = Zeroizing::new(
                form_urlencoded::Serializer::new(String::new())
                    .append_pair("grant_type", DEVICE_CODE_GRANT)
                    .append_pair("client_id", CLI_CLIENT_ID)
                    .append_pair("device_code", &device_auth.device_code)
                    .finish(),
            );

            let resp = tokio::time::timeout(
                remaining_poll,
                client
                    .post(&token_url)
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .header("DPoP", poll_dpop)
                    .body(poll_form.as_str().to_owned())
                    .send(),
            )
            .await
            .map_err(|_| {
                CloudClientError::timeout(
                    "login_timeout",
                    "timed out waiting for device sign-in confirmation",
                )
            })?
            .map_err(|err| map_transport_error(&err, &poll_secrets))?;

            propagate_telemetry_mode(&ctx.paths, resp.headers());
            let status = resp.status();
            let remaining_poll_body = remaining_before_deadline(
                deadline,
                "timed out waiting for device sign-in confirmation",
            )?;
            let body = tokio::time::timeout(
                remaining_poll_body,
                read_bounded_secret_text(
                    resp,
                    MAX_API_JSON_RESPONSE_BYTES,
                    "response_too_large",
                    &poll_secrets,
                ),
            )
            .await
            .map_err(|_| {
                CloudClientError::timeout(
                    "login_timeout",
                    "timed out waiting for device sign-in confirmation",
                )
            })??;

            if status.is_success() {
                break decode_and_validate_token_response(&body)?;
            }

            if let Ok(oauth_err) = serde_json::from_str::<OAuthErrorBody>(&body) {
                match oauth_err.error.as_str() {
                    "authorization_pending" => continue,
                    "slow_down" => {
                        poll_interval = poll_interval.saturating_add(slow_down_step);
                        continue;
                    }
                    "access_denied" => {
                        let desc = oauth_err
                            .error_description
                            .unwrap_or_else(|| "sign-in was denied in the browser".to_owned());
                        return Err(CloudClientError::auth(
                            "access_denied",
                            redact_secrets(&desc, &poll_secrets),
                        ));
                    }
                    "expired_token" => {
                        let desc = oauth_err.error_description.unwrap_or_else(|| {
                            "device code expired; run `goodfetch login --device` again".to_owned()
                        });
                        return Err(CloudClientError::auth(
                            "expired_token",
                            redact_secrets(&desc, &poll_secrets),
                        ));
                    }
                    _ => return Err(oauth_error_from_body(status, &body, &poll_secrets)),
                }
            }

            return Err(oauth_error_from_body(status, &body, &poll_secrets));
        }
        // `signer` is dropped and zeroized here before writing any credentials to disk.
    };

    persist_login_credentials(
        ctx,
        &vault,
        "device_code",
        issued,
        &dashboard_origin,
        &gateway_origin,
    )
}

#[derive(Deserialize, ZeroizeOnDrop)]
struct GitHubOidcTokenResponse {
    value: String,
}

#[derive(Deserialize, ZeroizeOnDrop)]
struct PipelineExchangeResponse {
    credential: String,
    #[zeroize(skip)]
    expires_at: String,
}

#[derive(Deserialize)]
struct GatewaySimpleError {
    error: String,
    #[serde(default)]
    message: Option<String>,
}

/// Fetches the CI provider's OIDC JWT (when needed) and exchanges it via
/// `POST <gateway>/v1/pipelines/exchange` (`Authorization: Bearer <oidc_jwt>`, JSON body
/// `{"pipeline":"<uuid>"}`) for a short-lived `gf-pipeline-pass+jwt` credential.
pub async fn exchange_ci_oidc(
    client: &reqwest::Client,
    gateway_url: &str,
    pipeline_id: &str,
    provider: &CiOidcProviderEnv,
) -> Result<CiOidcCredential, CloudClientError> {
    let gateway_origin = normalize_origin_url(gateway_url)?;
    Uuid::parse_str(pipeline_id).map_err(|_| {
        CloudClientError::invalid_input(
            "invalid_pipeline_id",
            format!("pipeline identifier `{pipeline_id}` must be a valid UUID"),
        )
    })?;

    let oidc_jwt: SecretString = match provider {
        CiOidcProviderEnv::GitHubActions {
            request_url,
            request_token,
        } => {
            let mut target_url = Url::parse(request_url).map_err(|err| {
                CloudClientError::invalid_input(
                    "invalid_oidc_request_url",
                    format!("invalid `{GITHUB_OIDC_URL_ENV}` URL: {err}"),
                )
            })?;
            if !matches!(target_url.scheme(), "http" | "https") {
                return Err(CloudClientError::invalid_input(
                    "invalid_oidc_request_url",
                    format!("`{GITHUB_OIDC_URL_ENV}` URL scheme must be `http` or `https`"),
                ));
            }
            target_url
                .query_pairs_mut()
                .append_pair("audience", &gateway_origin);
            let req_tok = request_token.expose_secret();
            let resp = client
                .get(target_url)
                .header("Authorization", format!("Bearer {req_tok}"))
                .send()
                .await
                .map_err(|err| map_transport_error(&err, &[req_tok]))?;
            let status = resp.status();
            let text = read_bounded_secret_text(
                resp,
                MAX_API_JSON_RESPONSE_BYTES,
                "response_too_large",
                &[req_tok],
            )
            .await?;
            if !status.is_success() {
                return Err(CloudClientError::auth(
                    "oidc_token_fetch_failed",
                    format!(
                        "failed to fetch GitHub Actions OIDC token (HTTP {}): {}",
                        status.as_u16(),
                        redact_secrets(text.trim(), &[req_tok])
                    ),
                ));
            }
            let parsed: GitHubOidcTokenResponse = serde_json::from_str(&text).map_err(|err| {
                CloudClientError::auth(
                    "oidc_token_fetch_failed",
                    format!("invalid GitHub Actions OIDC response JSON: {err}"),
                )
            })?;
            if parsed.value.trim().is_empty() {
                return Err(CloudClientError::auth(
                    "oidc_token_fetch_failed",
                    "GitHub Actions OIDC response contained an empty token",
                ));
            }
            SecretString::from(parsed.value.as_str())
        }
        CiOidcProviderEnv::GitLab { id_token } | CiOidcProviderEnv::Bitbucket { id_token } => {
            id_token.clone()
        }
    };

    let exchange_url = format!("{gateway_origin}/v1/pipelines/exchange");
    let raw_oidc = oidc_jwt.expose_secret();
    let resp = client
        .post(&exchange_url)
        .header("Authorization", format!("Bearer {raw_oidc}"))
        .header("Content-Type", "application/json")
        .header("traceparent", generate_traceparent())
        .json(&serde_json::json!({ "pipeline": pipeline_id }))
        .send()
        .await
        .map_err(|err| map_transport_error(&err, &[raw_oidc]))?;

    let status = resp.status();
    let text = read_bounded_secret_text(
        resp,
        MAX_API_JSON_RESPONSE_BYTES,
        "response_too_large",
        &[raw_oidc],
    )
    .await?;

    if !status.is_success() {
        let parsed_err = serde_json::from_str::<GatewaySimpleError>(&text).ok();
        if status.as_u16() == 409
            && parsed_err
                .as_ref()
                .is_some_and(|e| e.error == "pipeline_unconfirmed")
        {
            return Err(CloudClientError::auth(
                "pipeline_unconfirmed",
                "this Trusted pipeline's first CI identity is waiting for operator confirmation in the Goodfetch Dashboard",
            ));
        }
        if status.as_u16() == 404 {
            return Err(CloudClientError::not_found(
                "pipeline_exchange_unavailable",
                "CI OIDC pipeline exchange (`POST /v1/pipelines/exchange`) is not enabled on this gateway",
            ));
        }
        let code = if status.as_u16() == 401 || status.as_u16() == 403 {
            "pipeline_refused"
        } else {
            "pipeline_exchange_failed"
        };
        let detail = parsed_err
            .and_then(|e| e.message.or(Some(e.error)))
            .unwrap_or_else(|| format!("HTTP {}", status.as_u16()));
        return Err(CloudClientError::auth(
            code,
            format!(
                "CI OIDC pipeline exchange failed: {}",
                redact_secrets(&detail, &[raw_oidc])
            ),
        ));
    }

    let exchanged: PipelineExchangeResponse = serde_json::from_str(&text).map_err(|err| {
        CloudClientError::general(
            "invalid_server_response",
            format!("invalid pipeline exchange response JSON: {err}"),
        )
    })?;
    if !is_valid_pipeline_pass(&exchanged.credential) {
        return Err(CloudClientError::auth(
            "invalid_pipeline_credential",
            "gateway returned a credential that is not a valid `gf-pipeline-pass+jwt`",
        ));
    }

    Ok(CiOidcCredential {
        credential: SecretString::from(exchanged.credential.as_str()),
        expires_at: exchanged.expires_at.clone(),
        pipeline: pipeline_id.to_owned(),
        provider: provider.provider_name(),
    })
}

/// Executes `goodfetch whoami` (`GET /api/cli/status` with `Authorization: Bearer <gft_...>`, no DPoP).
pub async fn dispatch_whoami(args: WhoamiArgs, ctx: &CliContext) -> CommandOutcome {
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    dispatch_whoami_with_io(args, ctx, &mut stdout, &mut stderr).await
}

/// Executes `goodfetch whoami`, writing output into caller-provided `stdout`/`stderr` writers.
pub async fn dispatch_whoami_with_io<WOut: Write, WErr: Write>(
    args: WhoamiArgs,
    ctx: &CliContext,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> CommandOutcome {
    match run_whoami(args, ctx, stdout).await {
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

async fn run_whoami<WOut: Write>(
    args: WhoamiArgs,
    ctx: &CliContext,
    stdout: &mut WOut,
) -> Result<CommandOutcome, CloudClientError> {
    let client = build_http_client(ctx.cli_version, DEFAULT_HTTP_TIMEOUT)?;
    let auth = resolve_auth(ctx, args.dashboard_url.as_deref(), None, false, &client).await?;
    if auth.kind != CredentialKind::NamedToken {
        return Err(CloudClientError::auth(
            "unsupported_credential_for_whoami",
            "`goodfetch whoami` requires a `gft_...` Named token",
        ));
    }

    let status_url = format!("{}/api/cli/status", auth.dashboard_url);
    let token = auth.expose_token();
    let resp = client
        .get(&status_url)
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await
        .map_err(|err| map_transport_error(&err, &[token]))?;

    propagate_telemetry_mode(&ctx.paths, resp.headers());
    let status = resp.status();
    let text = read_bounded_text(
        resp,
        MAX_API_JSON_RESPONSE_BYTES,
        "response_too_large",
        &[token],
    )
    .await?;

    if status.as_u16() == 401 || status.as_u16() == 403 {
        return Err(CloudClientError::auth(
            "unauthorized",
            "token was rejected or revoked; run `goodfetch login` to sign in again",
        ));
    }
    if !status.is_success() {
        return Err(CloudClientError::general(
            "status_request_failed",
            format!(
                "Dashboard status request failed (HTTP {}): {}",
                status.as_u16(),
                redact_secrets(text.trim(), &[token])
            ),
        ));
    }

    let parsed: CliStatusResponse = serde_json::from_str(&text).map_err(|err| {
        CloudClientError::general(
            "invalid_server_response",
            format!("invalid `/api/cli/status` JSON: {err}"),
        )
    })?;

    let source_label = auth.source.label();
    let profile_name = auth.source.profile_name();
    match ctx.output {
        OutputMode::Json => {
            let _ = write_json(
                stdout,
                &serde_json::json!({
                    "person": parsed.person,
                    "tenant": parsed.tenant,
                    "role": parsed.role,
                    "token": parsed.token,
                    "source": source_label,
                    "profile": profile_name,
                }),
            );
        }
        OutputMode::Human => {
            let _ = writeln!(
                stdout,
                "Person:      {} <{}>",
                parsed.person.name, parsed.person.email
            );
            let _ = writeln!(
                stdout,
                "Tenant:      {} ({})",
                parsed.tenant.name, parsed.tenant.slug
            );
            let _ = writeln!(stdout, "Role:        {}", parsed.role);
            let _ = writeln!(
                stdout,
                "Token:       {} ({})",
                parsed.token.name, parsed.token.restriction
            );
            if let Some(ref exp) = parsed.token.expires_at {
                let _ = writeln!(stdout, "Expires:     {exp}");
            }
            if let Some(ref recipes) = parsed.token.recipes {
                let _ = writeln!(stdout, "Recipes:     {}", recipes.join(", "));
            }
            let _ = writeln!(stdout, "Source:      {source_label}");
        }
    }

    Ok(CommandOutcome::ok())
}

/// Executes `goodfetch logout` (`POST /api/cli/revoke`).
///
/// Deletes the local profile and vault token STRICTLY on HTTP `200 OK`. On `503 Service
/// Unavailable` or any non-200 / network error, preserves both locally and returns a retryable error.
pub async fn dispatch_logout(args: LogoutArgs, ctx: &CliContext) -> CommandOutcome {
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    dispatch_logout_with_io(args, ctx, &mut stdout, &mut stderr).await
}

/// Executes `goodfetch logout`, writing output into caller-provided `stdout`/`stderr` writers.
pub async fn dispatch_logout_with_io<WOut: Write, WErr: Write>(
    args: LogoutArgs,
    ctx: &CliContext,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> CommandOutcome {
    match run_logout(args, ctx, stdout).await {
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

async fn run_logout<WOut: Write>(
    args: LogoutArgs,
    ctx: &CliContext,
    stdout: &mut WOut,
) -> Result<CommandOutcome, CloudClientError> {
    let client = build_http_client(ctx.cli_version, DEFAULT_HTTP_TIMEOUT)?;
    let auth = resolve_auth(ctx, args.dashboard_url.as_deref(), None, false, &client).await?;
    if auth.kind != CredentialKind::NamedToken {
        return Err(CloudClientError::auth(
            "unsupported_credential_for_logout",
            "`goodfetch logout` requires a `gft_...` Named token",
        ));
    }

    let revoke_url = format!("{}/api/cli/revoke", auth.dashboard_url);
    let token = auth.expose_token();
    let resp = client
        .post(&revoke_url)
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await
        .map_err(|err| map_transport_error(&err, &[token]))?;

    propagate_telemetry_mode(&ctx.paths, resp.headers());
    let status = resp.status();
    let body = read_bounded_text(
        resp,
        MAX_API_JSON_RESPONSE_BYTES,
        "response_too_large",
        &[token],
    )
    .await?;

    if status.as_u16() != 200 {
        let parsed_err = serde_json::from_str::<OAuthErrorBody>(&body).ok();
        let detail = parsed_err
            .and_then(|e| e.error_description.or(Some(e.error)))
            .unwrap_or_else(|| format!("HTTP {}", status.as_u16()));
        let code = if status.as_u16() == 503 {
            "revocation_unavailable"
        } else {
            "revocation_failed"
        };
        return Err(CloudClientError::new(
            code,
            format!(
                "server-side revocation was not confirmed ({}); local profile and vault token were kept so you can retry `goodfetch logout`",
                redact_secrets(&detail, &[token])
            ),
            exit_code_for_http_status(status),
        ));
    }

    // Confirmed 200 OK from server -> remove local vault entry and profile index entry.
    let removed_profile = if let AuthSource::Profile { name, record } = &auth.source {
        let key = vault_token_key(&record.tenant_id, &record.token_id);
        if let Some(vault) = auth.vault() {
            let _ = vault.remove(Namespace::Tokens, &key)?;
        } else {
            let vault = open_vault(ctx)?;
            let _ = vault.remove(Namespace::Tokens, &key)?;
        }
        let mut profiles = ProfilesFile::load(&ctx.paths)?;
        profiles.remove(name);
        profiles.save(&ctx.paths)?;
        Some(name.clone())
    } else {
        None
    };

    match ctx.output {
        OutputMode::Json => {
            let _ = write_json(
                stdout,
                &serde_json::json!({
                    "revoked": true,
                    "profile": removed_profile,
                }),
            );
        }
        OutputMode::Human => {
            if let Some(name) = removed_profile {
                let _ = writeln!(
                    stdout,
                    "Revoked server-side token and removed local profile `{name}`."
                );
            } else {
                let _ = writeln!(stdout, "Revoked server-side token.");
            }
        }
    }
    Ok(CommandOutcome::ok())
}

fn persist_login_credentials(
    ctx: &CliContext,
    vault: &Vault,
    method: &'static str,
    issued: TokenEndpointResponse,
    dashboard_origin: &str,
    gateway_origin: &str,
) -> Result<LoginSuccess, CloudClientError> {
    let profile_name = match &ctx.profile {
        Some(explicit) => explicit.clone(),
        None => issued.tenant.slug.clone(),
    };
    validate_profile_name(&profile_name)?;

    // Persist secret token in vault FIRST so a vault write error never leaves an orphaned
    // profile entry in profiles.json.
    let vault_key = vault_token_key(&issued.tenant.id, &issued.token_id);
    vault.set(
        Namespace::Tokens,
        &vault_key,
        issued.access_token.as_bytes(),
    )?;

    let mut profiles = ProfilesFile::load(&ctx.paths)?;
    let previous_vault_key = profiles
        .profiles
        .get(&profile_name)
        .map(|prev| vault_token_key(&prev.tenant_id, &prev.token_id));

    let record = ProfileRecord {
        tenant_id: issued.tenant.id.clone(),
        tenant_slug: issued.tenant.slug.clone(),
        tenant_name: issued.tenant.name.clone(),
        role: issued.role.clone(),
        token_id: issued.token_id.clone(),
        token_name: issued.token_name.clone(),
        dashboard_url: dashboard_origin.to_owned(),
        gateway_url: gateway_origin.to_owned(),
    };
    profiles.upsert_profile(&profile_name, record, true)?;
    profiles.save(&ctx.paths)?;

    // Prune a superseded vault token if this login overwrote an existing profile and no other
    // saved profile still references the old `(tenant_id, token_id)`.
    if let Some(old_key) = previous_vault_key
        && old_key != vault_key
        && !profiles
            .profiles
            .values()
            .any(|rec| vault_token_key(&rec.tenant_id, &rec.token_id) == old_key)
    {
        let _ = vault.remove(Namespace::Tokens, &old_key);
    }

    Ok(LoginSuccess {
        profile_name,
        method,
        tenant: issued.tenant.clone(),
        role: issued.role.clone(),
        token_id: issued.token_id.clone(),
        token_name: issued.token_name.clone(),
        expires_in: issued.expires_in,
        dashboard_url: dashboard_origin.to_owned(),
        gateway_url: gateway_origin.to_owned(),
    })
}

fn remaining_before_deadline(
    deadline: Instant,
    timeout_message: &'static str,
) -> Result<Duration, CloudClientError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        Err(CloudClientError::timeout("login_timeout", timeout_message))
    } else {
        Ok(remaining)
    }
}

async fn bind_loopback_listener() -> Result<(TcpListener, String), CloudClientError> {
    match TcpListener::bind("127.0.0.1:0").await {
        Ok(listener) => {
            let port = listener
                .local_addr()
                .map_err(|err| {
                    CloudClientError::general("loopback_bind_error", format!("local_addr: {err}"))
                })?
                .port();
            Ok((listener, format!("http://127.0.0.1:{port}/callback")))
        }
        Err(_) => {
            let listener = TcpListener::bind("[::1]:0").await.map_err(|err| {
                CloudClientError::general(
                    "loopback_bind_error",
                    format!(
                        "failed to bind loopback callback listener on 127.0.0.1 or [::1]: {err}"
                    ),
                )
            })?;
            let port = listener
                .local_addr()
                .map_err(|err| {
                    CloudClientError::general("loopback_bind_error", format!("local_addr: {err}"))
                })?
                .port();
            Ok((listener, format!("http://[::1]:{port}/callback")))
        }
    }
}

async fn wait_for_loopback_callback(
    listener: &TcpListener,
    expected_state: &str,
    expected_issuer: &str,
    deadline: Instant,
) -> Result<SecretString, CloudClientError> {
    loop {
        let remaining = remaining_before_deadline(
            deadline,
            "timed out waiting for OAuth callback on loopback listener",
        )?;
        let (mut stream, _) = tokio::time::timeout(remaining, listener.accept())
            .await
            .map_err(|_| {
                CloudClientError::timeout(
                    "login_timeout",
                    "timed out waiting for OAuth callback on loopback listener",
                )
            })?
            .map_err(|err| {
                CloudClientError::general("loopback_accept_error", format!("accept error: {err}"))
            })?;

        let read_budget = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_secs(5));
        let conn_deadline = Instant::now() + read_budget;
        let mut buf = Zeroizing::new(Vec::with_capacity(1024));
        let mut chunk = Zeroizing::new([0u8; 2048]);
        let header_end = loop {
            let read_rem = conn_deadline.saturating_duration_since(Instant::now());
            if read_rem.is_zero() {
                break None;
            }
            match tokio::time::timeout(read_rem, stream.read(&mut *chunk)).await {
                Ok(Ok(0)) => break None,
                Ok(Ok(n)) => {
                    if buf.len().saturating_add(n) > MAX_CALLBACK_REQUEST_BYTES {
                        let write_timeout = deadline
                            .saturating_duration_since(Instant::now())
                            .min(Duration::from_secs(2));
                        write_html_response(
                            &mut stream,
                            "400 Bad Request",
                            "Callback request headers too large.",
                            write_timeout,
                        )
                        .await;
                        break None;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break Some(pos);
                    }
                }
                _ => break None,
            }
        };
        let Some(header_end) = header_end else {
            continue;
        };

        let write_timeout = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_secs(2));
        let req = Zeroizing::new(String::from_utf8_lossy(&buf[..header_end]).into_owned());
        let Some(first_line) = req.lines().next() else {
            continue;
        };
        let mut parts = first_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let target = parts.next().unwrap_or("");
        if method != "GET" {
            write_html_response(
                &mut stream,
                "405 Method Not Allowed",
                "Method not allowed.",
                write_timeout,
            )
            .await;
            continue;
        }
        if !target.starts_with('/') || target.starts_with("//") {
            write_html_response(
                &mut stream,
                "400 Bad Request",
                "Invalid callback request.",
                write_timeout,
            )
            .await;
            continue;
        }
        let Ok(parsed) = Url::parse(&format!("http://127.0.0.1{target}")) else {
            write_html_response(
                &mut stream,
                "400 Bad Request",
                "Invalid callback request.",
                write_timeout,
            )
            .await;
            continue;
        };
        if parsed.host_str() != Some("127.0.0.1") {
            write_html_response(
                &mut stream,
                "400 Bad Request",
                "Invalid callback request.",
                write_timeout,
            )
            .await;
            continue;
        }
        if parsed.path() != "/callback" {
            write_html_response(&mut stream, "404 Not Found", "Not found.", write_timeout).await;
            continue;
        }

        let mut params: HashMap<String, Zeroizing<String>> = HashMap::new();
        for (k, v) in parsed.query_pairs() {
            if params
                .insert(k.into_owned(), Zeroizing::new(v.into_owned()))
                .is_some()
            {
                write_html_response(
                    &mut stream,
                    "400 Bad Request",
                    "Sign-in rejected: duplicate callback parameter.",
                    write_timeout,
                )
                .await;
                return Err(CloudClientError::auth(
                    "duplicate_oauth_parameter",
                    "OAuth callback contained duplicate query parameters",
                ));
            }
        }

        // Verify RFC 9207 `iss` against expected Dashboard origin.
        let received_iss = params
            .get("iss")
            .map(|s| s.trim_end_matches('/'))
            .unwrap_or("");
        if received_iss != expected_issuer.trim_end_matches('/') {
            write_html_response(
                &mut stream,
                "400 Bad Request",
                "Sign-in rejected: issuer mismatch.",
                write_timeout,
            )
            .await;
            return Err(CloudClientError::auth(
                "issuer_mismatch",
                "OAuth callback `iss` parameter did not match the Dashboard origin",
            ));
        }

        // Verify `state` matches our freshly generated nonce.
        if params.get("state").map(|s| s.as_str()) != Some(expected_state) {
            write_html_response(
                &mut stream,
                "400 Bad Request",
                "Sign-in rejected: state mismatch.",
                write_timeout,
            )
            .await;
            return Err(CloudClientError::auth(
                "state_mismatch",
                "OAuth callback `state` parameter did not match",
            ));
        }

        if let Some(oauth_error) = params.get("error") {
            let desc = params
                .get("error_description")
                .map(|s| s.as_str())
                .unwrap_or(oauth_error.as_str());
            write_html_response(
                &mut stream,
                "200 OK",
                "Sign-in was not completed. You may close this tab.",
                write_timeout,
            )
            .await;
            return Err(CloudClientError::auth(
                "oauth_callback_error",
                redact_secrets(desc, &[]),
            ));
        }

        let Some(code) = params
            .get("code")
            .filter(|c| !c.is_empty())
            .map(|c| SecretString::from(c.as_str()))
        else {
            write_html_response(
                &mut stream,
                "400 Bad Request",
                "Sign-in callback did not include an authorization code.",
                write_timeout,
            )
            .await;
            return Err(CloudClientError::auth(
                "missing_authorization_code",
                "OAuth callback did not include a `code` parameter",
            ));
        };

        write_html_response(
            &mut stream,
            "200 OK",
            "Goodfetch CLI sign-in received. You may close this tab and return to your terminal.",
            write_timeout,
        )
        .await;
        return Ok(code);
    }
}

async fn write_html_response(
    stream: &mut tokio::net::TcpStream,
    status: &str,
    message: &str,
    timeout: Duration,
) {
    let body = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>Goodfetch CLI</title></head><body><p>{message}</p></body></html>"
    );
    let resp = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Cache-Control: no-store\r\n\
         Content-Security-Policy: default-src 'none'\r\n\
         Referrer-Policy: no-referrer\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {body}",
        body.len()
    );
    if !timeout.is_zero() {
        let _ = tokio::time::timeout(timeout, async {
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        })
        .await;
    }
}

fn decode_and_validate_token_response(
    body: &str,
) -> Result<TokenEndpointResponse, CloudClientError> {
    let parsed: TokenEndpointResponse = serde_json::from_str(body).map_err(|err| {
        CloudClientError::general(
            "invalid_server_response",
            format!("invalid `/api/cli/token` response JSON: {err}"),
        )
    })?;
    if !parsed.token_type.eq_ignore_ascii_case("Bearer")
        || !is_valid_named_token(&parsed.access_token)
    {
        return Err(CloudClientError::auth(
            "invalid_token",
            "server returned an invalid Bearer Named token",
        ));
    }
    Ok(parsed)
}

async fn parse_token_endpoint_response(
    resp: reqwest::Response,
    secrets: &[&str],
) -> Result<TokenEndpointResponse, CloudClientError> {
    let status = resp.status();
    let text = read_bounded_secret_text(
        resp,
        MAX_API_JSON_RESPONSE_BYTES,
        "response_too_large",
        secrets,
    )
    .await?;
    if !status.is_success() {
        return Err(oauth_error_from_body(status, &text, secrets));
    }
    decode_and_validate_token_response(&text)
}

fn oauth_error_from_body(
    status: reqwest::StatusCode,
    body: &str,
    secrets: &[&str],
) -> CloudClientError {
    if let Ok(parsed) = serde_json::from_str::<OAuthErrorBody>(body) {
        let message = parsed
            .error_description
            .unwrap_or_else(|| parsed.error.clone());
        let exit_code = match parsed.error.as_str() {
            "access_denied" | "expired_token" | "invalid_client" | "invalid_grant"
            | "invalid_dpop_proof" => ExitCode::Auth,
            "invalid_request" | "unsupported_grant_type" => ExitCode::InvalidInput,
            _ => exit_code_for_http_status(status),
        };
        return CloudClientError::new("oauth_error", redact_secrets(&message, secrets), exit_code);
    }
    CloudClientError::new(
        "oauth_error",
        format!(
            "OAuth request failed (HTTP {}): {}",
            status.as_u16(),
            redact_secrets(body.trim(), secrets)
        ),
        exit_code_for_http_status(status),
    )
}

fn is_headless_environment() -> bool {
    if env::var_os("SSH_CONNECTION").is_some()
        || env::var_os("SSH_TTY").is_some()
        || env::var_os("SSH_CLIENT").is_some()
    {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        let has_display = env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
            || env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
        if !has_display {
            return true;
        }
    }
    !io::stdin().is_terminal() && !io::stderr().is_terminal()
}

fn env_is_truthy(name: &str) -> bool {
    env::var(name)
        .ok()
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes" | "YES"))
}

/// Validates that `url` is a safe `http` or `https` URL with no whitespace, control characters,
/// quotes, or embedded userinfo before passing it to an OS browser launcher.
pub fn is_safe_browser_url(url: &str) -> bool {
    if url.is_empty()
        || url
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || ch == '"')
    {
        return false;
    }
    let Ok(parsed) = Url::parse(url) else {
        return false;
    };
    matches!(parsed.scheme(), "http" | "https")
        && parsed.host().is_some()
        && parsed.username().is_empty()
        && parsed.password().is_none()
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn spawn_detached_browser(program: &str, args: &[&str]) -> bool {
    Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .is_ok()
}

fn try_open_browser(url: &str) -> bool {
    if !is_safe_browser_url(url) {
        return false;
    }
    #[cfg(target_os = "macos")]
    {
        spawn_detached_browser("open", &[url])
    }
    #[cfg(target_os = "linux")]
    {
        spawn_detached_browser("xdg-open", &[url])
    }
    #[cfg(target_os = "windows")]
    {
        spawn_detached_browser("rundll32", &["url.dll,FileProtocolHandler", url])
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::{TenantSummary, TokenEndpointResponse};

    #[test]
    fn token_endpoint_response_debug_redacts_access_token() {
        let resp = TokenEndpointResponse {
            access_token: "gft_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcd0omAup".to_owned(),
            token_type: "Bearer".to_owned(),
            expires_in: 3600,
            tenant: TenantSummary {
                id: "t1".to_owned(),
                slug: "acme".to_owned(),
                name: "Acme".to_owned(),
            },
            role: "operator".to_owned(),
            token_id: "tok1".to_owned(),
            token_name: "cli".to_owned(),
        };
        let formatted = format!("{resp:?}");
        assert!(
            !formatted.contains("gft_0123456789"),
            "TokenEndpointResponse Debug leaked access_token: {formatted}"
        );
        assert!(formatted.contains("[REDACTED]"));
    }
}
