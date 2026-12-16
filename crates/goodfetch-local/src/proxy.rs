use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use goodfetch_core::ExitCode;
use goodfetch_vault::{AgeCredentials, Namespace, Vault, VaultError, VaultOpenOptions};
use secrecy::{ExposeSecret, SecretString};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use url::Url;
use zeroize::Zeroizing;

use crate::secrets::{SecretResolutionOptions, get_env_var};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Structured errors validating, resolving, or operating the opt-in local BYO proxy bridge.
#[derive(Debug, Error)]
pub enum ProxyError {
    #[error(
        "invalid proxy profile name `{0}` (expected lowercase alphanumeric slug matching `^[a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?$`)"
    )]
    InvalidProfileName(String),

    #[error(
        "proxy profile `{profile}` is not configured locally: set `{env_var}` (or `GOODFETCH_PROXY_URL`) or store `{env_var}` via `goodfetch secret set`"
    )]
    NotConfigured { profile: String, env_var: String },

    #[error("invalid proxy URL for profile `{profile}`: {reason}")]
    InvalidUrl { profile: String, reason: String },

    #[error("failed to unlock offline vault for proxy profile `{profile}`: {source}")]
    VaultAuth {
        profile: String,
        #[source]
        source: VaultError,
    },

    #[error("failed to generate ephemeral local proxy token: {0}")]
    Entropy(String),

    #[error("failed to bind loopback proxy bridge on 127.0.0.1:0: {0}")]
    Bind(#[source] io::Error),
}

impl ProxyError {
    pub const fn exit_code(&self) -> ExitCode {
        match self {
            Self::VaultAuth { .. } => ExitCode::Auth,
            Self::InvalidProfileName(_) | Self::NotConfigured { .. } | Self::InvalidUrl { .. } => {
                ExitCode::InvalidInput
            }
            Self::Entropy(_) | Self::Bind(_) => ExitCode::General,
        }
    }

    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::InvalidProfileName(_) => "invalid_proxy_profile",
            Self::NotConfigured { .. } => "proxy_not_configured",
            Self::InvalidUrl { .. } => "invalid_proxy_url",
            Self::VaultAuth { .. } => "proxy_vault_auth_failed",
            Self::Entropy(_) | Self::Bind(_) => "proxy_bridge_failed",
        }
    }
}

/// Validates a `--proxy <profile>` slug against `^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`.
pub fn validate_proxy_profile_name(profile: &str) -> Result<(), ProxyError> {
    let bytes = profile.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return Err(ProxyError::InvalidProfileName(profile.to_owned()));
    }
    let first = bytes[0];
    let last = bytes[bytes.len() - 1];
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return Err(ProxyError::InvalidProfileName(profile.to_owned()));
    }
    if !last.is_ascii_lowercase() && !last.is_ascii_digit() {
        return Err(ProxyError::InvalidProfileName(profile.to_owned()));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(ProxyError::InvalidProfileName(profile.to_owned()));
    }
    Ok(())
}

/// Offline-resolved upstream BYO proxy configuration.
pub struct ResolvedProxyConfig {
    pub profile: String,
    pub upstream_host: String,
    pub upstream_port: u16,
    upstream_auth_header: Option<SecretString>,
    upstream_password: Option<SecretString>,
    pub bypass: Option<String>,
}

impl std::fmt::Debug for ResolvedProxyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedProxyConfig")
            .field("profile", &self.profile)
            .field("upstream_host", &self.upstream_host)
            .field("upstream_port", &self.upstream_port)
            .field("has_auth", &self.upstream_auth_header.is_some())
            .field("bypass", &self.bypass)
            .finish()
    }
}

impl ResolvedProxyConfig {
    /// Upstream password (if any) to register with `SecretMasker` so it never leaks in logs.
    pub fn upstream_password(&self) -> Option<&SecretString> {
        self.upstream_password.as_ref()
    }
}

/// Resolves an opt-in `--proxy <profile>` upstream URL and optional bypass list strictly offline
/// from environment variables or `vault.enc` (`Namespace::Secrets`, zero gateway login).
pub fn resolve_proxy_config(
    profile: &str,
    env: &BTreeMap<String, String>,
    secret_opts: &SecretResolutionOptions,
) -> Result<ResolvedProxyConfig, ProxyError> {
    validate_proxy_profile_name(profile)?;

    let upper_slug = profile.to_ascii_uppercase().replace('-', "_");
    let profile_url_env = format!("GOODFETCH_PROXY_{upper_slug}_URL");
    let profile_bypass_env = format!("GOODFETCH_PROXY_{upper_slug}_BYPASS");

    let raw_url: Option<SecretString> = get_env_var(env, &profile_url_env)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| get_env_var(env, "GOODFETCH_PROXY_URL").filter(|s| !s.trim().is_empty()))
        .map(|s| SecretString::from(s.trim().to_owned()));

    let raw_url = match raw_url {
        Some(url) => url,
        None => resolve_proxy_url_from_vault(profile, &profile_url_env, secret_opts)?,
    };

    let parsed = Url::parse(raw_url.expose_secret()).map_err(|err| ProxyError::InvalidUrl {
        profile: profile.to_owned(),
        reason: err.to_string(),
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ProxyError::InvalidUrl {
            profile: profile.to_owned(),
            reason: format!(
                "unsupported proxy scheme `{}` (expected http or https)",
                parsed.scheme()
            ),
        });
    }
    let Some(host) = parsed.host_str() else {
        return Err(ProxyError::InvalidUrl {
            profile: profile.to_owned(),
            reason: "proxy URL must include a host".to_owned(),
        });
    };
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| ProxyError::InvalidUrl {
            profile: profile.to_owned(),
            reason: "proxy URL must include a port".to_owned(),
        })?;

    let (upstream_auth_header, upstream_password) =
        if !parsed.username().is_empty() || parsed.password().is_some() {
            let user = percent_decode(parsed.username());
            let pass = parsed.password().map(percent_decode).unwrap_or_default();
            let raw_creds = Zeroizing::new(format!("{user}:{pass}"));
            let header_val = format!("Basic {}", encode_base64(raw_creds.as_bytes()));
            let pass_secret = if pass.is_empty() {
                None
            } else {
                Some(SecretString::from(pass))
            };
            (Some(SecretString::from(header_val)), pass_secret)
        } else {
            (None, None)
        };

    let bypass = get_env_var(env, &profile_bypass_env)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| get_env_var(env, "GOODFETCH_PROXY_BYPASS").filter(|s| !s.trim().is_empty()))
        .map(|s| s.trim().to_owned());

    Ok(ResolvedProxyConfig {
        profile: profile.to_owned(),
        upstream_host: host.to_owned(),
        upstream_port: port,
        upstream_auth_header,
        upstream_password,
        bypass,
    })
}

fn resolve_proxy_url_from_vault(
    profile: &str,
    profile_url_env: &str,
    opts: &SecretResolutionOptions,
) -> Result<SecretString, ProxyError> {
    if !opts.config_paths.vault_file().is_file() {
        return Err(ProxyError::NotConfigured {
            profile: profile.to_owned(),
            env_var: profile_url_env.to_owned(),
        });
    }

    let age_credentials = opts.age_identity.clone().map(AgeCredentials::IdentityFile);
    let vault = Vault::open(
        &opts.config_paths,
        VaultOpenOptions {
            mode: opts.credential_store,
            age_credentials,
        },
    )
    .map_err(|source| ProxyError::VaultAuth {
        profile: profile.to_owned(),
        source,
    })?;

    let candidates = [
        profile_url_env.to_owned(),
        format!("proxy:{profile}"),
        "GOODFETCH_PROXY_URL".to_owned(),
    ];
    for key in candidates {
        match vault.get(Namespace::Secrets, &key) {
            Ok(Some(bytes)) => {
                let text = std::str::from_utf8(&bytes).map_err(|_| ProxyError::InvalidUrl {
                    profile: profile.to_owned(),
                    reason: format!("vault entry `{key}` is not valid UTF-8"),
                })?;
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    return Ok(SecretString::from(trimmed.to_owned()));
                }
            }
            Ok(None) => {}
            Err(source) => {
                return Err(ProxyError::VaultAuth {
                    profile: profile.to_owned(),
                    source,
                });
            }
        }
    }

    Err(ProxyError::NotConfigured {
        profile: profile.to_owned(),
        env_var: profile_url_env.to_owned(),
    })
}

struct BridgeState {
    upstream_host: String,
    upstream_port: u16,
    upstream_auth_header: Option<SecretString>,
    expected_client_auth: SecretString,
}

/// Strictly loopback (`127.0.0.1:0`) zero-TLS-termination HTTP / `CONNECT` proxy bridge.
///
/// Authenticates local child processes with a freshly minted ephemeral token and forwards raw
/// HTTP requests and `CONNECT` tunnels to the configured upstream proxy without exposing upstream
/// proxy credentials to the child environment or inspecting TLS payloads.
pub struct LocalProxyBridge {
    addr: SocketAddr,
    profile: String,
    bridge_token: SecretString,
    upstream_password: Option<SecretString>,
    bypass: Option<String>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl LocalProxyBridge {
    /// Starts the loopback proxy bridge bound strictly to `127.0.0.1:0`.
    pub async fn start(config: ResolvedProxyConfig) -> Result<Self, ProxyError> {
        let bridge_token = mint_ephemeral_bridge_token()?;
        let expected_raw = Zeroizing::new(format!("goodfetch:{}", bridge_token.expose_secret()));
        let expected_client_auth =
            SecretString::from(format!("Basic {}", encode_base64(expected_raw.as_bytes())));

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(ProxyError::Bind)?;
        let addr = listener.local_addr().map_err(ProxyError::Bind)?;

        let state = Arc::new(BridgeState {
            upstream_host: config.upstream_host,
            upstream_port: config.upstream_port,
            upstream_auth_header: config.upstream_auth_header,
            expected_client_auth,
        });

        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((stream, _peer)) => {
                                let st = Arc::clone(&state);
                                tokio::spawn(async move {
                                    let _ = handle_proxy_connection(stream, st).await;
                                });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        Ok(Self {
            addr,
            profile: config.profile,
            bridge_token,
            upstream_password: config.upstream_password,
            bypass: config.bypass,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        })
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    pub fn profile(&self) -> &str {
        &self.profile
    }

    pub fn bridge_token(&self) -> &SecretString {
        &self.bridge_token
    }

    pub fn upstream_password(&self) -> Option<&SecretString> {
        self.upstream_password.as_ref()
    }

    pub fn bypass(&self) -> Option<&str> {
        self.bypass.as_deref()
    }

    /// Loopback proxy URL with embedded ephemeral bridge credentials (`http://goodfetch:<token>@127.0.0.1:<port>`).
    pub fn proxy_url_for_host(&self, host: &str) -> String {
        format!(
            "http://goodfetch:{}@{host}:{}",
            self.bridge_token.expose_secret(),
            self.addr.port()
        )
    }

    /// Loopback proxy URL on `127.0.0.1`.
    pub fn proxy_url(&self) -> String {
        self.proxy_url_for_host("127.0.0.1")
    }

    /// Shuts down the loopback proxy listener cleanly.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.task.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for LocalProxyBridge {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

fn mint_ephemeral_bridge_token() -> Result<SecretString, ProxyError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|err| ProxyError::Entropy(err.to_string()))?;
    let mut token = String::with_capacity(4 + 32);
    token.push_str("gfp_");
    for byte in bytes {
        let _ = write!(&mut token, "{byte:02x}");
    }
    Ok(SecretString::from(token))
}

async fn handle_proxy_connection(mut client: TcpStream, state: Arc<BridgeState>) -> io::Result<()> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        let read_res = tokio::time::timeout(HEADER_READ_TIMEOUT, client.read(&mut chunk)).await;
        let n = match read_res {
            Ok(Ok(0)) => return Ok(()),
            Ok(Ok(n)) => n,
            Ok(Err(err)) => return Err(err),
            Err(_) => {
                let _ = client
                    .write_all(b"HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                return Ok(());
            }
        };
        buf.extend_from_slice(&chunk[..n]);
        if let Some(idx) = find_header_end(&buf) {
            break idx;
        }
        if buf.len() > MAX_HEADER_BYTES {
            let _ = client
                .write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            return Ok(());
        }
    };

    let head_bytes = &buf[..header_end];
    let trailing_bytes = &buf[header_end + 4..];

    let Ok(head_text) = std::str::from_utf8(head_bytes) else {
        let _ = client
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return Ok(());
    };

    let mut lines = head_text.split("\r\n");
    let Some(request_line) = lines.next() else {
        return Ok(());
    };
    let is_connect = request_line.starts_with("CONNECT ");

    let mut presented_auth: Option<&str> = None;
    let mut forwarded_headers: Vec<&str> = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("proxy-authorization") {
                presented_auth = Some(value.trim());
                continue;
            }
            if !is_connect
                && (name.trim().eq_ignore_ascii_case("proxy-connection")
                    || name.trim().eq_ignore_ascii_case("connection"))
            {
                continue;
            }
        }
        forwarded_headers.push(line);
    }

    let authorized = presented_auth.is_some_and(|presented| {
        bool::from(
            presented
                .as_bytes()
                .ct_eq(state.expected_client_auth.expose_secret().as_bytes()),
        )
    });
    if !authorized {
        let _ = client
            .write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"goodfetch-local-proxy\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return Ok(());
    }

    let upstream_addr = format!("{}:{}", state.upstream_host, state.upstream_port);
    let mut upstream =
        match tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(&upstream_addr))
            .await
        {
            Ok(Ok(stream)) => stream,
            _ => {
                let _ = client
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
                return Ok(());
            }
        };

    let mut outbound = Zeroizing::new(Vec::with_capacity(buf.len() + 128));
    outbound.extend_from_slice(request_line.as_bytes());
    outbound.extend_from_slice(b"\r\n");
    for h in forwarded_headers {
        outbound.extend_from_slice(h.as_bytes());
        outbound.extend_from_slice(b"\r\n");
    }
    if let Some(ref auth_header) = state.upstream_auth_header {
        outbound.extend_from_slice(b"Proxy-Authorization: ");
        outbound.extend_from_slice(auth_header.expose_secret().as_bytes());
        outbound.extend_from_slice(b"\r\n");
    }
    if !is_connect {
        outbound.extend_from_slice(b"Connection: close\r\n");
        outbound.extend_from_slice(b"Proxy-Connection: close\r\n");
    }
    outbound.extend_from_slice(b"\r\n");
    outbound.extend_from_slice(trailing_bytes);

    upstream.write_all(&outbound).await?;

    // Pure TCP bidirectional forwarding — zero TLS termination.
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map(u32::from).unwrap_or(0);
        let b2 = chunk.get(2).copied().map(u32::from).unwrap_or(0);
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(TABLE[((triple >> 18) & 0x3f) as usize]));
        out.push(char::from(TABLE[((triple >> 12) & 0x3f) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(TABLE[((triple >> 6) & 0x3f) as usize]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(TABLE[(triple & 0x3f) as usize]));
        } else {
            out.push('=');
        }
    }
    out
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
