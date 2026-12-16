use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::PathBuf;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, AhoCorasickKind, MatchKind};
use goodfetch_core::{ConfigPaths, CredentialStoreMode};
use goodfetch_vault::{
    AGE_IDENTITY_ENV, AGE_PASSPHRASE_ENV, AgeCredentials, Namespace, Vault, VaultError,
    VaultOpenOptions,
};
use secrecy::{ExposeSecret, SecretString};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

/// Environment variable carrying a Goodfetch Cloud Named token (stripped from child env by default).
pub const GOODFETCH_CLOUD_TOKEN_ENV: &str = "GOODFETCH_CLOUD_TOKEN";

/// Minimum byte length of a resolved Secret value to be masked in captured Run logs.
pub const MIN_MASK_SECRET_BYTES: usize = 8;

/// Replacement token substituted for masked Secret values in captured logs.
pub const REDACTED_MARKER: &[u8] = b"[REDACTED]";

/// Compares two environment variable names using host OS semantics (ASCII case-insensitive on
/// Windows, exact match on Unix).
pub fn env_key_eq(a: &str, b: &str) -> bool {
    env_key_eq_mode(a, b, cfg!(windows))
}

/// Compares two environment variable names with explicit case-insensitivity control.
pub fn env_key_eq_mode(a: &str, b: &str, case_insensitive: bool) -> bool {
    if case_insensitive {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

/// Looks up an environment variable in `env` using host OS key-matching semantics (handles
/// Windows `Path` vs `PATH` and mixed-case `GOODFETCH_*` keys cleanly).
pub fn get_env_var<'a>(env: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    get_env_var_mode(env, key, cfg!(windows))
}

/// Looks up an environment variable in `env` with explicit case-insensitivity control.
pub fn get_env_var_mode<'a>(
    env: &'a BTreeMap<String, String>,
    key: &str,
    case_insensitive: bool,
) -> Option<&'a str> {
    if let Some(val) = env.get(key) {
        return Some(val.as_str());
    }
    if case_insensitive {
        env.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    } else {
        None
    }
}

/// Returns `true` if `key` must be stripped from child/tool environments (`GOODFETCH_CLOUD_TOKEN`
/// unless `pass_token` is true, and always `GOODFETCH_AGE_PASSPHRASE` / `GOODFETCH_AGE_IDENTITY`).
pub fn is_stripped_env_key(key: &str, pass_token: bool) -> bool {
    is_stripped_env_key_mode(key, pass_token, cfg!(windows))
}

/// Variant of [`is_stripped_env_key`] with explicit case-insensitivity control.
pub fn is_stripped_env_key_mode(key: &str, pass_token: bool, case_insensitive: bool) -> bool {
    (env_key_eq_mode(key, GOODFETCH_CLOUD_TOKEN_ENV, case_insensitive) && !pass_token)
        || env_key_eq_mode(key, AGE_PASSPHRASE_ENV, case_insensitive)
        || env_key_eq_mode(key, AGE_IDENTITY_ENV, case_insensitive)
}

/// Returns a sanitized copy of a host environment map suitable for spawning host tools such as
/// `docker`/`podman`: always strips vault unlock credentials (`GOODFETCH_AGE_*`) and strips
/// `GOODFETCH_CLOUD_TOKEN` unless `pass_token` is explicitly enabled.
pub fn sanitize_host_env(
    parent_env: &BTreeMap<String, String>,
    pass_token: bool,
) -> BTreeMap<String, String> {
    parent_env
        .iter()
        .filter(|(k, _)| !is_stripped_env_key(k, pass_token))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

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
    let parsed = parse_env_file_zeroizing(source)?;
    Ok(parsed.into_iter().map(|(k, v)| (k, (*v).clone())).collect())
}

fn parse_env_file_zeroizing(
    source: &str,
) -> Result<BTreeMap<String, Zeroizing<String>>, (usize, String)> {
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
        if !is_valid_env_key(key) {
            return Err((line_num, format!("invalid variable name `{key}`")));
        }
        let val = parse_env_value(raw_val.trim()).map_err(|msg| (line_num, msg))?;
        out.insert(key.to_owned(), val);
    }
    Ok(out)
}

fn is_valid_env_key(key: &str) -> bool {
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn parse_env_value(raw: &str) -> Result<Zeroizing<String>, String> {
    if let Some(rest) = raw.strip_prefix('"') {
        let mut out = Zeroizing::new(String::with_capacity(rest.len()));
        let mut chars = rest.char_indices();
        let mut closed_at: Option<usize> = None;
        while let Some((idx, ch)) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some((_, 'n')) => out.push('\n'),
                    Some((_, 'r')) => out.push('\r'),
                    Some((_, 't')) => out.push('\t'),
                    Some((_, '"')) => out.push('"'),
                    Some((_, '\\')) => out.push('\\'),
                    Some((_, other)) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => {
                        return Err("unterminated double-quoted value".to_owned());
                    }
                }
            } else if ch == '"' {
                closed_at = Some(idx + ch.len_utf8());
                break;
            } else {
                out.push(ch);
            }
        }
        let Some(end_idx) = closed_at else {
            return Err("unterminated double-quoted value".to_owned());
        };
        let trailing = rest[end_idx..].trim_start();
        if !trailing.is_empty() && !trailing.starts_with('#') {
            return Err("unexpected characters after closing double quote".to_owned());
        }
        Ok(out)
    } else if let Some(rest) = raw.strip_prefix('\'') {
        let Some(close_idx) = rest.find('\'') else {
            return Err("unterminated single-quoted value".to_owned());
        };
        let trailing = rest[close_idx + 1..].trim_start();
        if !trailing.is_empty() && !trailing.starts_with('#') {
            return Err("unexpected characters after closing single quote".to_owned());
        }
        Ok(Zeroizing::new(rest[..close_idx].to_owned()))
    } else {
        Ok(Zeroizing::new(raw.to_owned()))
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
    let mut env_file_values = match &opts.env_file {
        Some(path) => {
            let content = Zeroizing::new(fs::read_to_string(path).map_err(|source| {
                SecretResolutionError::EnvFileIo {
                    path: path.display().to_string(),
                    source,
                }
            })?);
            parse_env_file_zeroizing(&content).map_err(|(line, message)| {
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
        if let Some(val) = get_env_var(process_env, name) {
            resolved.insert(name.clone(), SecretString::from(val.to_owned()));
        } else if let Some(matched_key) = find_matching_key(&env_file_values, name)
            && let Some(val) = env_file_values.remove(&matched_key)
        {
            resolved.insert(name.clone(), SecretString::from((*val).clone()));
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
                            let text = std::str::from_utf8(&bytes).map_err(|_| {
                                SecretResolutionError::InvalidUtf8 {
                                    secret: name.clone(),
                                }
                            })?;
                            resolved.insert(name, SecretString::from(text.to_owned()));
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
        let already_in_resolved = resolved.keys().any(|rk| env_key_eq(rk, &k));
        let already_in_parent = process_env.keys().any(|pk| env_key_eq(pk, &k));
        if !already_in_resolved && !already_in_parent {
            extra_env.insert(k, (*v).clone());
        }
    }

    Ok(ResolvedSecrets {
        secrets: resolved,
        extra_env,
        missing,
    })
}

fn find_matching_key<V>(map: &BTreeMap<String, V>, key: &str) -> Option<String> {
    if map.contains_key(key) {
        return Some(key.to_owned());
    }
    if cfg!(windows) {
        map.keys().find(|k| k.eq_ignore_ascii_case(key)).cloned()
    } else {
        None
    }
}

/// Builds a sanitized child process environment:
/// - Strips `GOODFETCH_CLOUD_TOKEN` unless `pass_token` (`--pass-token`) is explicitly enabled,
///   across both `parent_env` and `extra_env`.
/// - Always strips vault unlock credentials (`GOODFETCH_AGE_PASSPHRASE`, `GOODFETCH_AGE_IDENTITY`)
///   across both `parent_env` and `extra_env`.
/// - Applies non-secret `--env-file` values (without overriding parent env) and resolved Secrets.
pub fn build_child_env(
    parent_env: &BTreeMap<String, String>,
    extra_env: &BTreeMap<String, String>,
    secrets: &BTreeMap<String, SecretString>,
    pass_token: bool,
) -> BTreeMap<String, String> {
    build_child_env_mode(parent_env, extra_env, secrets, pass_token, cfg!(windows))
}

/// Variant of [`build_child_env`] with explicit case-insensitivity control (for cross-OS tests).
pub fn build_child_env_mode(
    parent_env: &BTreeMap<String, String>,
    extra_env: &BTreeMap<String, String>,
    secrets: &BTreeMap<String, SecretString>,
    pass_token: bool,
    case_insensitive: bool,
) -> BTreeMap<String, String> {
    let mut child = BTreeMap::new();
    for (k, v) in parent_env {
        if is_stripped_env_key_mode(k, pass_token, case_insensitive) {
            continue;
        }
        child.insert(k.clone(), v.clone());
    }
    for (k, v) in extra_env {
        if is_stripped_env_key_mode(k, pass_token, case_insensitive) {
            continue;
        }
        let exists = child
            .keys()
            .any(|ck| env_key_eq_mode(ck, k, case_insensitive));
        if !exists {
            child.insert(k.clone(), v.clone());
        }
    }
    for (k, secret) in secrets {
        if case_insensitive {
            let stale: Vec<String> = child
                .keys()
                .filter(|ck| ck.eq_ignore_ascii_case(k) && ck.as_str() != k.as_str())
                .cloned()
                .collect();
            for s in stale {
                child.remove(&s);
            }
        }
        child.insert(k.clone(), secret.expose_secret().to_owned());
    }
    child
}

enum SecretMatcher {
    Empty,
    Automaton(AhoCorasick),
    Fallback(Vec<Zeroizing<Vec<u8>>>),
}

impl SecretMatcher {
    fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }

    fn find_earliest(&self, haystack: &[u8]) -> Option<(usize, usize)> {
        match self {
            Self::Empty => None,
            Self::Automaton(ac) => ac.find(haystack).map(|m| (m.start(), m.end() - m.start())),
            Self::Fallback(patterns) => {
                let mut best: Option<(usize, usize)> = None;
                for pat in patterns {
                    let needle = pat.as_slice();
                    if needle.is_empty() || needle.len() > haystack.len() {
                        continue;
                    }
                    if let Some(rel) = haystack.windows(needle.len()).position(|w| w == needle) {
                        best = match best {
                            None => Some((rel, needle.len())),
                            Some((cur_pos, cur_len)) => {
                                if rel < cur_pos || (rel == cur_pos && needle.len() > cur_len) {
                                    Some((rel, needle.len()))
                                } else {
                                    Some((cur_pos, cur_len))
                                }
                            }
                        };
                    }
                }
                best
            }
        }
    }
}

/// Streaming byte masker that redacts every Secret value of length `>= 8` bytes in single-pass
/// linear time, even when Secrets overlap or span arbitrary chunk boundaries across captured
/// child `stdout` / `stderr`.
pub struct SecretMasker {
    matcher: SecretMatcher,
    max_len: usize,
    pending: Zeroizing<Vec<u8>>,
}

impl SecretMasker {
    /// Creates a streaming masker from an iterator of `SecretString` values.
    /// Values shorter than `MIN_MASK_SECRET_BYTES` (8 bytes) are ignored.
    pub fn from_secrets<'a>(secrets: impl IntoIterator<Item = &'a SecretString>) -> Self {
        let mut patterns: Vec<Zeroizing<Vec<u8>>> = secrets
            .into_iter()
            .filter_map(|s| {
                let bytes = s.expose_secret().as_bytes();
                if bytes.len() >= MIN_MASK_SECRET_BYTES {
                    Some(Zeroizing::new(bytes.to_vec()))
                } else {
                    None
                }
            })
            .collect();

        // Sort longest-first, then lexicographically, and deduplicate without leaving unzeroized copies.
        patterns.sort_by(|a, b| {
            b.len()
                .cmp(&a.len())
                .then_with(|| a.as_slice().cmp(b.as_slice()))
        });
        patterns.dedup_by(|a, b| a.as_slice() == b.as_slice());

        if patterns.is_empty() {
            return Self {
                matcher: SecretMatcher::Empty,
                max_len: 0,
                pending: Zeroizing::new(Vec::new()),
            };
        }

        let max_len = patterns.first().map_or(0, |p| p.len());
        let built = AhoCorasickBuilder::new()
            .match_kind(MatchKind::LeftmostLongest)
            .build(patterns.iter().map(|p| p.as_slice()))
            .or_else(|_| {
                AhoCorasickBuilder::new()
                    .kind(Some(AhoCorasickKind::NoncontiguousNFA))
                    .match_kind(MatchKind::LeftmostLongest)
                    .build(patterns.iter().map(|p| p.as_slice()))
            });

        let matcher = match built {
            Ok(ac) => SecretMatcher::Automaton(ac),
            Err(_) => SecretMatcher::Fallback(patterns),
        };

        Self {
            matcher,
            max_len,
            pending: Zeroizing::new(Vec::new()),
        }
    }

    /// Returns whether this masker has any active secret patterns to redact.
    pub fn is_empty(&self) -> bool {
        self.matcher.is_empty()
    }

    /// Feeds one streamed chunk and returns all bytes guaranteed safe to flush immediately.
    pub fn push_chunk(&mut self, chunk: &[u8]) -> Vec<u8> {
        if self.matcher.is_empty() {
            return chunk.to_vec();
        }
        self.pending.extend_from_slice(chunk);
        self.drain(false)
    }

    /// Flushes any remaining buffered bytes at EOF, applying final masking.
    pub fn finish(&mut self) -> Vec<u8> {
        if self.matcher.is_empty() {
            let out = self.pending.to_vec();
            self.pending.zeroize();
            return out;
        }
        self.drain(true)
    }

    /// Single-shot convenience helper for masking a complete UTF-8 string without cloning patterns.
    pub fn mask_str(&self, input: &str) -> String {
        if self.matcher.is_empty() {
            return input.to_owned();
        }
        let bytes = input.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut pos = 0usize;
        while pos < bytes.len() {
            match self.matcher.find_earliest(&bytes[pos..]) {
                Some((rel, len)) => {
                    let match_pos = pos + rel;
                    out.extend_from_slice(&bytes[pos..match_pos]);
                    out.extend_from_slice(REDACTED_MARKER);
                    pos = match_pos + len;
                }
                None => break,
            }
        }
        out.extend_from_slice(&bytes[pos..]);
        String::from_utf8_lossy(&out).into_owned()
    }

    fn drain(&mut self, flush_all: bool) -> Vec<u8> {
        let len = self.pending.len();
        let mut out = Vec::with_capacity(len);
        let mut pos = 0usize;

        while pos < len {
            let Some((rel, match_len)) = self.matcher.find_earliest(&self.pending[pos..len]) else {
                break;
            };
            let match_pos = pos + rel;
            // While more chunks may still arrive, only commit a match once enough bytes follow
            // `match_pos` that no longer overlapping/prefix secret starting at `<= match_pos`
            // could complete in a subsequent chunk.
            if !flush_all && match_pos + self.max_len > len {
                break;
            }
            out.extend_from_slice(&self.pending[pos..match_pos]);
            out.extend_from_slice(REDACTED_MARKER);
            pos = match_pos + match_len;
        }

        if flush_all {
            out.extend_from_slice(&self.pending[pos..len]);
            self.pending.zeroize();
        } else {
            let remaining_len = len - pos;
            let keep = self.max_len.saturating_sub(1);
            let safe_len = remaining_len.saturating_sub(keep);
            if safe_len > 0 {
                out.extend_from_slice(&self.pending[pos..pos + safe_len]);
            }
            let keep_start = pos + safe_len;
            let new_len = len - keep_start;
            if keep_start > 0 {
                self.pending.copy_within(keep_start..len, 0);
                self.pending[new_len..len].zeroize();
                self.pending.truncate(new_len);
            }
        }

        out
    }
}
