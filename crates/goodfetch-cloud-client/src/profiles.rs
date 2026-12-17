use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, Write};

use clap::{Args, Subcommand};
use goodfetch_core::output::{write_error, write_json};
use goodfetch_core::paths::write_atomic;
use goodfetch_core::{CliContext, CommandOutcome, ConfigPaths, ExitCode, OutputMode};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

/// Persisted schema version for `~/.config/goodfetch/profiles.json`.
pub const PROFILES_SCHEMA_VERSION: u32 = 1;

/// Default Goodfetch Cloud Dashboard origin.
pub const DEFAULT_DASHBOARD_URL: &str = "https://app.goodfetch.dev";

/// Default Goodfetch Cloud Gateway origin.
pub const DEFAULT_GATEWAY_URL: &str = "https://eu.api.goodfetch.dev";

/// Environment variable overriding the Dashboard origin.
pub const DASHBOARD_URL_ENV: &str = "GOODFETCH_DASHBOARD_URL";

/// Environment variable overriding the Goodfetch Cloud Gateway origin.
/// Never reads `GOODFETCH_URL`, which is reserved for local engine daemon connections.
pub const GATEWAY_URL_ENV: &str = "GOODFETCH_CLOUD_URL";

const MAX_PROFILE_NAME_LEN: usize = 64;

/// Structured errors raised while reading, validating, or updating `profiles.json`.
#[derive(Debug, Error)]
pub enum ProfileError {
    #[error(
        "invalid profile name `{name}`: use 1-64 ASCII letters, digits, `.`, `_`, or `-` starting with a letter or digit"
    )]
    InvalidName { name: String },
    #[error("profile `{name}` does not exist")]
    NotFound { name: String },
    #[error("profile `{name}` already exists")]
    AlreadyExists { name: String },
    #[error("no active profile is configured; run `goodfetch login` or pass `--token`")]
    NoActiveProfile,
    #[error(
        "unsupported profiles.json schema version {version} (expected {PROFILES_SCHEMA_VERSION})"
    )]
    UnsupportedVersion { version: u32 },
    #[error("invalid URL `{url}`: {reason}")]
    InvalidUrl { url: String, reason: String },
    #[error("profiles.json is corrupt: {0}")]
    Corrupt(String),
    #[error("profiles I/O error on `{path}`: {source}")]
    Io {
        path: String,
        #[source]
        source: io::Error,
    },
}

impl ProfileError {
    pub const fn exit_code(&self) -> ExitCode {
        match self {
            Self::InvalidName { .. } | Self::AlreadyExists { .. } | Self::InvalidUrl { .. } => {
                ExitCode::InvalidInput
            }
            Self::NotFound { .. } => ExitCode::NotFound,
            Self::NoActiveProfile => ExitCode::Auth,
            Self::UnsupportedVersion { .. } | Self::Corrupt(_) | Self::Io { .. } => {
                ExitCode::General
            }
        }
    }

    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::InvalidName { .. } => "invalid_profile_name",
            Self::NotFound { .. } => "profile_not_found",
            Self::AlreadyExists { .. } => "profile_exists",
            Self::NoActiveProfile => "not_logged_in",
            Self::UnsupportedVersion { .. } => "unsupported_profiles_version",
            Self::InvalidUrl { .. } => "invalid_url",
            Self::Corrupt(_) => "corrupt_profiles",
            Self::Io { .. } => "profiles_io_error",
        }
    }
}

/// Non-secret metadata for one saved Goodfetch Cloud profile in `profiles.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileRecord {
    pub tenant_id: String,
    pub tenant_slug: String,
    pub tenant_name: String,
    pub role: String,
    pub token_id: String,
    pub token_name: String,
    pub dashboard_url: String,
    pub gateway_url: String,
}

/// Versioned non-secret profile index stored at `~/.config/goodfetch/profiles.json` (`0600`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfilesFile {
    pub version: u32,
    #[serde(default)]
    pub active: Option<String>,
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileRecord>,
}

impl Default for ProfilesFile {
    fn default() -> Self {
        Self {
            version: PROFILES_SCHEMA_VERSION,
            active: None,
            profiles: BTreeMap::new(),
        }
    }
}

/// Builds the immutable `Tokens` vault key from `(tenant_id, token_id)`.
/// Renaming a profile changes only its display key in `profiles.json` and preserves vault lookup.
pub fn vault_token_key(tenant_id: &str, token_id: &str) -> String {
    format!("{tenant_id}:{token_id}")
}

/// Validates a local profile name (`1..=64` ASCII letters, digits, `.`, `_`, `-`).
pub fn validate_profile_name(name: &str) -> Result<(), ProfileError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_PROFILE_NAME_LEN {
        return Err(ProfileError::InvalidName {
            name: name.to_owned(),
        });
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(ProfileError::InvalidName {
            name: name.to_owned(),
        });
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ProfileError::InvalidName {
            name: name.to_owned(),
        });
    }
    Ok(())
}

/// Normalizes an HTTP/HTTPS origin URL (stripping trailing `/` and rejecting query/fragment/userinfo).
pub fn normalize_origin_url(raw: &str) -> Result<String, ProfileError> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed).map_err(|err| ProfileError::InvalidUrl {
        url: raw.to_owned(),
        reason: err.to_string(),
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ProfileError::InvalidUrl {
            url: raw.to_owned(),
            reason: "URL scheme must be `http` or `https`".to_owned(),
        });
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ProfileError::InvalidUrl {
            url: raw.to_owned(),
            reason: "URL must not contain userinfo credentials".to_owned(),
        });
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(ProfileError::InvalidUrl {
            url: raw.to_owned(),
            reason: "base URL must not include a query string or fragment".to_owned(),
        });
    }
    let normalized = parsed.as_str().trim_end_matches('/').to_owned();
    Ok(normalized)
}

fn resolve_service_url_with<F>(
    flag: Option<&str>,
    env_name: &str,
    profile_url: Option<&str>,
    default_url: &str,
    lookup: F,
) -> Result<String, ProfileError>
where
    F: FnOnce(&str) -> Option<String>,
{
    if let Some(raw) = flag {
        return normalize_origin_url(raw);
    }
    if let Some(env_val) = lookup(env_name)
        && !env_val.trim().is_empty()
    {
        return normalize_origin_url(&env_val);
    }
    if let Some(url) = profile_url {
        return normalize_origin_url(url);
    }
    Ok(default_url.to_owned())
}

/// Resolves the Dashboard base URL: explicit flag -> `GOODFETCH_DASHBOARD_URL` -> profile -> default.
pub fn resolve_dashboard_url(
    flag: Option<&str>,
    profile: Option<&ProfileRecord>,
) -> Result<String, ProfileError> {
    resolve_service_url_with(
        flag,
        DASHBOARD_URL_ENV,
        profile.map(|rec| rec.dashboard_url.as_str()),
        DEFAULT_DASHBOARD_URL,
        |name| env::var(name).ok(),
    )
}

/// Resolves the Gateway base URL: explicit flag -> `GOODFETCH_CLOUD_URL` -> profile -> default.
pub fn resolve_gateway_url(
    flag: Option<&str>,
    profile: Option<&ProfileRecord>,
) -> Result<String, ProfileError> {
    resolve_gateway_url_with(flag, profile, |name| env::var(name).ok())
}

/// Resolves the Gateway base URL using a caller-provided environment lookup
/// (strictly reading `GOODFETCH_CLOUD_URL`, never `GOODFETCH_URL`).
pub fn resolve_gateway_url_with<F>(
    flag: Option<&str>,
    profile: Option<&ProfileRecord>,
    lookup: F,
) -> Result<String, ProfileError>
where
    F: FnOnce(&str) -> Option<String>,
{
    resolve_service_url_with(
        flag,
        GATEWAY_URL_ENV,
        profile.map(|rec| rec.gateway_url.as_str()),
        DEFAULT_GATEWAY_URL,
        lookup,
    )
}

impl ProfilesFile {
    /// Loads `profiles.json` from `paths` without ever touching the encrypted vault or OS keychain.
    pub fn load(paths: &ConfigPaths) -> Result<Self, ProfileError> {
        let file = paths.profiles_file();
        let raw = match fs::read(&file) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(source) => {
                return Err(ProfileError::Io {
                    path: file.display().to_string(),
                    source,
                });
            }
        };
        let trimmed = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&raw);
        let parsed: Self = serde_json::from_slice(trimmed)
            .map_err(|err| ProfileError::Corrupt(err.to_string()))?;
        if parsed.version != PROFILES_SCHEMA_VERSION {
            return Err(ProfileError::UnsupportedVersion {
                version: parsed.version,
            });
        }
        Ok(parsed)
    }

    /// Saves `profiles.json` atomically with mode `0600` on Unix.
    pub fn save(&self, paths: &ConfigPaths) -> Result<(), ProfileError> {
        let file = paths.profiles_file();
        let mut encoded = serde_json::to_vec_pretty(self)
            .map_err(|err| ProfileError::Corrupt(err.to_string()))?;
        encoded.push(b'\n');
        write_atomic(&file, &encoded, true).map_err(|source| ProfileError::Io {
            path: file.display().to_string(),
            source,
        })
    }

    /// Inserts or updates `name` and optionally activates it.
    pub fn upsert_profile(
        &mut self,
        name: &str,
        record: ProfileRecord,
        set_active: bool,
    ) -> Result<(), ProfileError> {
        validate_profile_name(name)?;
        self.profiles.insert(name.to_owned(), record);
        if set_active || self.active.is_none() {
            self.active = Some(name.to_owned());
        }
        Ok(())
    }

    /// Resolves either an explicit profile name or the currently active profile.
    pub fn select_profile(
        &self,
        override_name: Option<&str>,
    ) -> Result<(&str, &ProfileRecord), ProfileError> {
        let lookup = match override_name {
            Some(explicit) => explicit,
            None => self
                .active
                .as_deref()
                .ok_or(ProfileError::NoActiveProfile)?,
        };
        let (key, record) =
            self.profiles
                .get_key_value(lookup)
                .ok_or_else(|| ProfileError::NotFound {
                    name: lookup.to_owned(),
                })?;
        Ok((key.as_str(), record))
    }

    /// Switches the active profile in `profiles.json` (never touches OS keychain).
    pub fn switch(&mut self, name: &str) -> Result<&ProfileRecord, ProfileError> {
        if !self.profiles.contains_key(name) {
            return Err(ProfileError::NotFound {
                name: name.to_owned(),
            });
        }
        self.active = Some(name.to_owned());
        self.profiles
            .get(name)
            .ok_or_else(|| ProfileError::NotFound {
                name: name.to_owned(),
            })
    }

    /// Renames `old_name` to `new_name` in `profiles.json`, preserving `(tenant_id, token_id)`.
    pub fn rename(
        &mut self,
        old_name: &str,
        new_name: &str,
    ) -> Result<&ProfileRecord, ProfileError> {
        validate_profile_name(new_name)?;
        if !self.profiles.contains_key(old_name) {
            return Err(ProfileError::NotFound {
                name: old_name.to_owned(),
            });
        }
        if old_name != new_name && self.profiles.contains_key(new_name) {
            return Err(ProfileError::AlreadyExists {
                name: new_name.to_owned(),
            });
        }
        if let Some(record) = self.profiles.remove(old_name) {
            self.profiles.insert(new_name.to_owned(), record);
        }
        if self.active.as_deref() == Some(old_name) {
            self.active = Some(new_name.to_owned());
        }
        self.profiles
            .get(new_name)
            .ok_or_else(|| ProfileError::NotFound {
                name: new_name.to_owned(),
            })
    }

    /// Removes `name` from `profiles.json`, updating `active` if it referenced the removed entry.
    pub fn remove(&mut self, name: &str) -> Option<ProfileRecord> {
        let removed = self.profiles.remove(name)?;
        if self.active.as_deref() == Some(name) {
            self.active = self.profiles.keys().next().cloned();
        }
        Some(removed)
    }
}

/// CLI arguments for `goodfetch auth`.
#[derive(Debug, Args)]
pub struct AuthArgs {
    #[command(subcommand)]
    pub action: AuthAction,
}

/// Subcommands under `goodfetch auth` (strictly operating on `profiles.json`, never OS keychain).
#[derive(Debug, Subcommand)]
pub enum AuthAction {
    /// List saved Goodfetch Cloud profiles without accessing the OS keychain.
    List,
    /// Switch the active Goodfetch Cloud profile without accessing the OS keychain.
    Switch(AuthSwitchArgs),
    /// Rename a saved profile while preserving its immutable vault credential binding.
    Rename(AuthRenameArgs),
}

#[derive(Debug, Args)]
pub struct AuthSwitchArgs {
    /// Profile name to activate.
    pub name: String,
}

#[derive(Debug, Args)]
pub struct AuthRenameArgs {
    /// Existing profile name.
    pub old_name: String,
    /// New profile name.
    pub new_name: String,
}

#[derive(Debug, Serialize)]
struct AuthListItem<'a> {
    name: &'a str,
    active: bool,
    tenant_id: &'a str,
    tenant_slug: &'a str,
    tenant_name: &'a str,
    role: &'a str,
    token_id: &'a str,
    token_name: &'a str,
    dashboard_url: &'a str,
    gateway_url: &'a str,
}

/// Executes `goodfetch auth list | switch | rename` reading/writing `profiles.json` ONLY.
pub fn dispatch_auth(args: AuthArgs, ctx: &CliContext) -> CommandOutcome {
    let stdout = io::stdout();
    let stderr = io::stderr();
    let mut out_lock = stdout.lock();
    let mut err_lock = stderr.lock();
    dispatch_auth_with_io(args, ctx, &mut out_lock, &mut err_lock)
}

/// Executes `goodfetch auth list | switch | rename`, writing output into caller-provided buffers.
pub fn dispatch_auth_with_io<WOut: Write, WErr: Write>(
    args: AuthArgs,
    ctx: &CliContext,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> CommandOutcome {
    let result = match args.action {
        AuthAction::List => run_auth_list(ctx, stdout),
        AuthAction::Switch(switch) => run_auth_switch(&switch.name, ctx, stdout),
        AuthAction::Rename(rename) => {
            run_auth_rename(&rename.old_name, &rename.new_name, ctx, stdout)
        }
    };
    match result {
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

fn run_auth_list<WOut: Write>(
    ctx: &CliContext,
    stdout: &mut WOut,
) -> Result<CommandOutcome, ProfileError> {
    let file = ProfilesFile::load(&ctx.paths)?;
    match ctx.output {
        OutputMode::Json => {
            let items: Vec<AuthListItem<'_>> = file
                .profiles
                .iter()
                .map(|(name, rec)| AuthListItem {
                    name,
                    active: file.active.as_deref() == Some(name.as_str()),
                    tenant_id: &rec.tenant_id,
                    tenant_slug: &rec.tenant_slug,
                    tenant_name: &rec.tenant_name,
                    role: &rec.role,
                    token_id: &rec.token_id,
                    token_name: &rec.token_name,
                    dashboard_url: &rec.dashboard_url,
                    gateway_url: &rec.gateway_url,
                })
                .collect();
            let _ = write_json(
                stdout,
                &serde_json::json!({
                    "active": file.active,
                    "profiles": items,
                }),
            );
        }
        OutputMode::Human => {
            if file.profiles.is_empty() {
                let _ = writeln!(
                    stdout,
                    "No saved profiles. Run `goodfetch login` to sign in."
                );
            } else {
                for (name, rec) in &file.profiles {
                    let marker = if file.active.as_deref() == Some(name.as_str()) {
                        "*"
                    } else {
                        " "
                    };
                    let _ = writeln!(
                        stdout,
                        "{marker} {name}\ttenant={}\trole={}\tgateway={}",
                        rec.tenant_slug, rec.role, rec.gateway_url
                    );
                }
            }
        }
    }
    Ok(CommandOutcome::ok())
}

fn run_auth_switch<WOut: Write>(
    name: &str,
    ctx: &CliContext,
    stdout: &mut WOut,
) -> Result<CommandOutcome, ProfileError> {
    let mut file = ProfilesFile::load(&ctx.paths)?;
    let rec = file.switch(name)?.clone();
    file.save(&ctx.paths)?;
    match ctx.output {
        OutputMode::Json => {
            let _ = write_json(
                stdout,
                &serde_json::json!({
                    "active": name,
                    "tenant_slug": rec.tenant_slug,
                    "role": rec.role,
                    "gateway_url": rec.gateway_url,
                }),
            );
        }
        OutputMode::Human => {
            let _ = writeln!(
                stdout,
                "Active profile switched to `{name}` (tenant `{}`).",
                rec.tenant_slug
            );
        }
    }
    Ok(CommandOutcome::ok())
}

fn run_auth_rename<WOut: Write>(
    old_name: &str,
    new_name: &str,
    ctx: &CliContext,
    stdout: &mut WOut,
) -> Result<CommandOutcome, ProfileError> {
    let mut file = ProfilesFile::load(&ctx.paths)?;
    let rec = file.rename(old_name, new_name)?.clone();
    file.save(&ctx.paths)?;
    let is_active = file.active.as_deref() == Some(new_name);
    match ctx.output {
        OutputMode::Json => {
            let _ = write_json(
                stdout,
                &serde_json::json!({
                    "old_name": old_name,
                    "new_name": new_name,
                    "active": is_active,
                    "tenant_id": rec.tenant_id,
                    "token_id": rec.token_id,
                }),
            );
        }
        OutputMode::Human => {
            let _ = writeln!(stdout, "Renamed profile `{old_name}` to `{new_name}`.");
        }
    }
    Ok(CommandOutcome::ok())
}
