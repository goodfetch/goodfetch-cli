use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::PathBuf;

use goodfetch_core::{ConfigPaths, CredentialStoreMode};
use goodfetch_vault::{
    AGE_IDENTITY_ENV, AGE_PASSPHRASE_ENV, AgeCredentials, Namespace, Vault, VaultError,
    VaultOpenOptions,
};
use secrecy::{ExposeSecret, SecretString};
use thiserror::Error;
use zeroize::Zeroizing;

/// Environment variable carrying a Goodfetch Cloud Named token (stripped from child env by default).
pub const GOODFETCH_CLOUD_TOKEN_ENV: &str = "GOODFETCH_CLOUD_TOKEN";

/// Minimum byte length of a resolved Secret value to be masked in captured Run logs.
pub const MIN_MASK_SECRET_BYTES: usize = 8;

/// Replacement token substituted for masked Secret values in captured logs.
pub const REDACTED_MARKER: &[u8] = b"[REDACTED]";

/// Structured errors during offline Secret resolution.
#[derive(Debug, Error)]
pub enum SecretResolutionError {
    #[error("failed to read env file `{path}`: {source}")]
    EnvFileIo {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("invalid syntax in env file `{path}` at line {line}: {message}")]
    EnvFileSyntax {
        path: String,
        line: usize,
        message: String,
    },
    #[error("failed to open offline secret vault while resolving `{secret}`: {source}")]
    VaultOpen {
        secret: String,
        #[source]
        source: VaultError,
    },
    #[error("failed to read secret `{secret}` from offline vault: {source}")]
    VaultRead {
        secret: String,
        #[source]
        source: VaultError,
    },
    #[error("stored secret `{secret}` is not valid UTF-8")]
    InvalidUtf8 { secret: String },
    #[error(
        "missing required declared secret(s): {} (provide via environment, `--env-file`, `goodfetch secret set`, or pass `--allow-missing-secrets`)",
        missing.join(", ")
    )]
    MissingSecrets { missing: Vec<String> },
}

/// Options controlling offline Secret resolution.
#[derive(Debug, Clone)]
pub struct SecretResolutionOptions {
    pub env_file: Option<PathBuf>,
    pub allow_missing: bool,
    pub config_paths: ConfigPaths,
    pub credential_store: CredentialStoreMode,
    pub age_identity: Option<PathBuf>,
}

/// Resolved declared Secrets plus any additional key-value pairs loaded from `--env-file`.
pub struct ResolvedSecrets {
    pub secrets: BTreeMap<String, SecretString>,
    pub extra_env: BTreeMap<String, String>,
    pub missing: Vec<String>,
}

impl std::fmt::Debug for ResolvedSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&String> = self.secrets.keys().collect();
        f.debug_struct("ResolvedSecrets")
            .field("secret_names", &names)
            .field("extra_env_count", &self.extra_env.len())
            .field("missing", &self.missing)
            .finish()
    }
}

/// Parses a `.env` file supporting comments, blank lines, optional `export ` prefix, and quoted values.
pub fn parse_env_file(source: &str) -> Result<BTreeMap<String, String>, (usize, String)> {
    let mut out = BTreeMap::new();
    for (idx, raw_line) in source.lines().enumerate() {
        let line_num = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let body = line
            .strip_prefix("export ")
            .or_else(|| line.strip_prefix("export\t"))
            .unwrap_or(line)
            .trim_start();
        let Some((raw_key, raw_val)) = body.split_once('=') else {
            return Err((line_num, "expected `KEY=VALUE` assignment".to_owned()));
        };
        let key = raw_key.trim();
        if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err((line_num, format!("invalid variable name `{key}`")));
        }
        let val = parse_env_value(raw_val.trim()).map_err(|msg| (line_num, msg))?;
        out.insert(key.to_owned(), val);
    }
    Ok(out)
}

fn parse_env_value(raw: &str) -> Result<String, String> {
    if let Some(inner) = raw.strip_prefix('"') {
        let Some(content) = inner.strip_suffix('"') else {
            return Err("unterminated double-quoted value".to_owned());
        };
        let mut out = String::with_capacity(content.len());
        let mut chars = content.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(ch);
            }
        }
        Ok(out)
    } else if let Some(inner) = raw.strip_prefix('\'') {
        let Some(content) = inner.strip_suffix('\'') else {
            return Err("unterminated single-quoted value".to_owned());
        };
        Ok(content.to_owned())
    } else {
        Ok(raw.to_owned())
    }
}

/// Resolves declared Secrets strictly offline in precedence order:
/// 1. Process environment (`process_env`)
/// 2. `--env-file` (if provided)
/// 3. Offline `goodfetch-vault` (`Namespace::Secrets`), without requiring any gateway login
pub fn resolve_secrets(
    declared_names: &[String],
    process_env: &BTreeMap<String, String>,
    opts: &SecretResolutionOptions,
) -> Result<ResolvedSecrets, SecretResolutionError> {
    let env_file_values = match &opts.env_file {
        Some(path) => {
            let content =
                fs::read_to_string(path).map_err(|source| SecretResolutionError::EnvFileIo {
                    path: path.display().to_string(),
                    source,
                })?;
            parse_env_file(&content).map_err(|(line, message)| {
                SecretResolutionError::EnvFileSyntax {
                    path: path.display().to_string(),
                    line,
                    message,
                }
            })?
        }
        None => BTreeMap::new(),
    };

    let mut resolved: BTreeMap<String, SecretString> = BTreeMap::new();
    let mut unresolved: Vec<String> = Vec::new();

    for name in declared_names {
        if let Some(val) = process_env.get(name) {
            resolved.insert(name.clone(), SecretString::from(val.clone()));
        } else if let Some(val) = env_file_values.get(name) {
            resolved.insert(name.clone(), SecretString::from(val.clone()));
        } else {
            unresolved.push(name.clone());
        }
    }

    let mut missing: Vec<String> = Vec::new();

    if !unresolved.is_empty() {
        let age_credentials = opts.age_identity.clone().map(AgeCredentials::IdentityFile);
        let vault_res = Vault::open(
            &opts.config_paths,
            VaultOpenOptions {
                mode: opts.credential_store,
                age_credentials,
            },
        );
        match vault_res {
            Ok(vault) => {
                for name in unresolved {
                    match vault.get(Namespace::Secrets, &name) {
                        Ok(Some(bytes)) => {
                            let text = String::from_utf8(bytes.to_vec()).map_err(|_| {
                                SecretResolutionError::InvalidUtf8 {
                                    secret: name.clone(),
                                }
                            })?;
                            resolved.insert(name, SecretString::from(text));
                        }
                        Ok(None) => missing.push(name),
                        Err(source) => {
                            if opts.allow_missing {
                                missing.push(name);
                            } else {
                                return Err(SecretResolutionError::VaultRead {
                                    secret: name,
                                    source,
                                });
                            }
                        }
                    }
                }
            }
            Err(source) => {
                if opts.allow_missing {
                    missing.extend(unresolved);
                } else if opts.config_paths.vault_file().exists() {
                    return Err(SecretResolutionError::VaultOpen {
                        secret: unresolved[0].clone(),
                        source,
                    });
                } else {
                    missing.extend(unresolved);
                }
            }
        }
    }

    if !missing.is_empty() && !opts.allow_missing {
        return Err(SecretResolutionError::MissingSecrets { missing });
    }

    let mut extra_env = BTreeMap::new();
    for (k, v) in env_file_values {
        if !resolved.contains_key(&k) && !process_env.contains_key(&k) {
            extra_env.insert(k, v);
        }
    }

    Ok(ResolvedSecrets {
        secrets: resolved,
        extra_env,
        missing,
    })
}

/// Builds a sanitized child process environment:
/// - Strips `GOODFETCH_CLOUD_TOKEN` unless `pass_token` (`--pass-token`) is explicitly enabled.
/// - Always strips vault unlock credentials (`GOODFETCH_AGE_PASSPHRASE`, `GOODFETCH_AGE_IDENTITY`).
/// - Applies non-secret `--env-file` values (without overriding parent env) and resolved Secrets.
pub fn build_child_env(
    parent_env: &BTreeMap<String, String>,
    extra_env: &BTreeMap<String, String>,
    secrets: &BTreeMap<String, SecretString>,
    pass_token: bool,
) -> BTreeMap<String, String> {
    let mut child = BTreeMap::new();
    for (k, v) in parent_env {
        if k == GOODFETCH_CLOUD_TOKEN_ENV && !pass_token {
            continue;
        }
        if k == AGE_PASSPHRASE_ENV || k == AGE_IDENTITY_ENV {
            continue;
        }
        child.insert(k.clone(), v.clone());
    }
    for (k, v) in extra_env {
        if k == GOODFETCH_CLOUD_TOKEN_ENV && !pass_token {
            continue;
        }
        child.entry(k.clone()).or_insert_with(|| v.clone());
    }
    for (k, secret) in secrets {
        child.insert(k.clone(), secret.expose_secret().to_owned());
    }
    child
}

/// Streaming byte masker that redacts every Secret value of length `>= 8` bytes, even when a
/// Secret spans arbitrary chunk boundaries across captured child `stdout` / `stderr`.
pub struct SecretMasker {
    patterns: Vec<Zeroizing<Vec<u8>>>,
    max_len: usize,
    pending: Zeroizing<Vec<u8>>,
}

impl SecretMasker {
    /// Creates a streaming masker from an iterator of `SecretString` values.
    /// Values shorter than `MIN_MASK_SECRET_BYTES` (8 bytes) are ignored.
    pub fn from_secrets<'a>(secrets: impl IntoIterator<Item = &'a SecretString>) -> Self {
        let mut raw: Vec<Vec<u8>> = secrets
            .into_iter()
            .map(|s| s.expose_secret().as_bytes().to_vec())
            .filter(|b| b.len() >= MIN_MASK_SECRET_BYTES)
            .collect();
        // Sort longest-first, then lexicographically, and deduplicate.
        raw.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        raw.dedup();
        let max_len = raw.first().map_or(0, Vec::len);
        let patterns = raw.into_iter().map(Zeroizing::new).collect();
        Self {
            patterns,
            max_len,
            pending: Zeroizing::new(Vec::new()),
        }
    }

    /// Returns whether this masker has any active secret patterns to redact.
    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    /// Feeds one streamed chunk and returns all bytes guaranteed safe to flush immediately.
    pub fn push_chunk(&mut self, chunk: &[u8]) -> Vec<u8> {
        if self.patterns.is_empty() {
            return chunk.to_vec();
        }
        self.pending.extend_from_slice(chunk);
        self.drain(false)
    }

    /// Flushes any remaining buffered bytes at EOF, applying final masking.
    pub fn finish(&mut self) -> Vec<u8> {
        if self.patterns.is_empty() {
            return std::mem::take(&mut *self.pending);
        }
        self.drain(true)
    }

    /// Single-shot convenience helper for masking a complete UTF-8 string.
    pub fn mask_str(&self, input: &str) -> String {
        if self.patterns.is_empty() {
            return input.to_owned();
        }
        let mut copy = Self {
            patterns: self.patterns.clone(),
            max_len: self.max_len,
            pending: Zeroizing::new(Vec::new()),
        };
        let mut out = copy.push_chunk(input.as_bytes());
        out.extend_from_slice(&copy.finish());
        String::from_utf8_lossy(&out).into_owned()
    }

    fn drain(&mut self, flush_all: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.pending.len());
        let buf = self.pending.as_slice();
        let mut pos = 0usize;

        while pos < buf.len() {
            // Find the earliest match across all patterns from `pos`; ties go to the longest pattern.
            let mut best: Option<(usize, usize)> = None;
            for pat in &self.patterns {
                let needle = pat.as_slice();
                if let Some(rel) = find_subslice(&buf[pos..], needle) {
                    let abs = pos + rel;
                    best = match best {
                        None => Some((abs, needle.len())),
                        Some((cur_pos, cur_len)) => {
                            if abs < cur_pos || (abs == cur_pos && needle.len() > cur_len) {
                                Some((abs, needle.len()))
                            } else {
                                Some((cur_pos, cur_len))
                            }
                        }
                    };
                }
            }

            match best {
                Some((match_pos, match_len)) => {
                    out.extend_from_slice(&buf[pos..match_pos]);
                    out.extend_from_slice(REDACTED_MARKER);
                    pos = match_pos + match_len;
                }
                None => break,
            }
        }

        let remaining = &buf[pos..];
        if flush_all || self.max_len <= 1 || remaining.len() < self.max_len {
            if flush_all {
                out.extend_from_slice(remaining);
                self.pending.clear();
            } else {
                let kept = remaining.to_vec();
                self.pending.clear();
                self.pending.extend_from_slice(&kept);
            }
        } else {
            let keep = self.max_len - 1;
            let safe_len = remaining.len() - keep;
            out.extend_from_slice(&remaining[..safe_len]);
            let kept = remaining[safe_len..].to_vec();
            self.pending.clear();
            self.pending.extend_from_slice(&kept);
        }

        out
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}
