use std::env;
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use goodfetch_core::archive::crc32;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use thiserror::Error;

/// Environment variable supplying a direct Goodfetch Cloud credential (`gft_...` or pipeline pass).
/// Never reads `GOODFETCH_TOKEN`, which is reserved for local engine daemon connections.
pub const CLOUD_TOKEN_ENV: &str = "GOODFETCH_CLOUD_TOKEN";

/// Canonical prefix of Goodfetch Cloud Named tokens (`^gft_[0-9A-Za-z]{46}$`).
pub const NAMED_TOKEN_PREFIX: &str = "gft_";

/// Protected JWT `typ` header identifying a short-lived CI Trusted pipeline credential.
pub const PIPELINE_PASS_TYP: &str = "gf-pipeline-pass+jwt";

const BASE62_ALPHABET: &[u8; 62] =
    b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const NAMED_TOKEN_RANDOM_LEN: usize = 40;
const NAMED_TOKEN_CHECKSUM_LEN: usize = 6;
const NAMED_TOKEN_TOTAL_LEN: usize =
    NAMED_TOKEN_PREFIX.len() + NAMED_TOKEN_RANDOM_LEN + NAMED_TOKEN_CHECKSUM_LEN;
const MAX_PIPELINE_PASS_BYTES: usize = 4096;

/// Kind of direct cloud bearer credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialKind {
    NamedToken,
    PipelinePass,
}

impl CredentialKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NamedToken => "named-token",
            Self::PipelinePass => "pipeline-pass",
        }
    }
}

/// Origin of a direct cloud bearer credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialSource {
    Flag,
    Env,
}

impl CredentialSource {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Flag => "--token",
            Self::Env => CLOUD_TOKEN_ENV,
        }
    }
}

/// Validated bearer credential held in memory with redacted `Debug`.
pub struct DirectCredential {
    value: SecretString,
    pub kind: CredentialKind,
    pub source: CredentialSource,
}

impl DirectCredential {
    pub fn expose(&self) -> &str {
        self.value.expose_secret()
    }

    pub fn into_secret(self) -> SecretString {
        self.value
    }
}

impl fmt::Debug for DirectCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectCredential")
            .field("value", &"[REDACTED]")
            .field("kind", &self.kind)
            .field("source", &self.source)
            .finish()
    }
}

/// Structured validation and conflict errors for direct cloud credentials.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TokenError {
    #[error(
        "{origin} contains a placeholder or empty value; provide a real `gft_...` Named token or unset it"
    )]
    Placeholder { origin: &'static str },
    #[error("{origin} is not a valid Goodfetch Cloud credential: {reason}")]
    InvalidFormat {
        origin: &'static str,
        reason: String,
    },
    #[error(
        "{origin} cannot be combined with `--profile`; unset {CLOUD_TOKEN_ENV} or omit `--token` to use a saved profile"
    )]
    ConflictWithProfile { origin: &'static str },
    #[error(
        "{origin} cannot be combined with `goodfetch login`; unset {CLOUD_TOKEN_ENV} and omit `--token` before signing in interactively"
    )]
    ConflictWithLogin { origin: &'static str },
}

/// Returns `true` if `raw` is empty, whitespace-only, or a common accidental CI/shell placeholder
/// (`undefined`, `null`, `none`, `0`, `-`, case-insensitive).
pub fn is_placeholder_token(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("undefined")
        || trimmed.eq_ignore_ascii_case("null")
        || trimmed.eq_ignore_ascii_case("none")
        || trimmed == "0"
        || trimmed == "-"
}

/// Computes the 6-character zero-padded base62 IEEE CRC-32 checksum of the 40-char random body.
pub fn named_token_checksum(random_40: &str) -> String {
    let mut rest = crc32(random_40.as_bytes());
    let mut digits = [b'0'; NAMED_TOKEN_CHECKSUM_LEN];
    for slot in digits.iter_mut().rev() {
        *slot = BASE62_ALPHABET[(rest % 62) as usize];
        rest /= 62;
    }
    let mut out = String::with_capacity(NAMED_TOKEN_CHECKSUM_LEN);
    for byte in digits {
        out.push(char::from(byte));
    }
    out
}

/// Returns `true` if `raw` matches `^gft_[0-9A-Za-z]{46}$` with a valid 6-char base62 CRC-32 checksum.
pub fn is_valid_named_token(raw: &str) -> bool {
    if raw.len() != NAMED_TOKEN_TOTAL_LEN {
        return false;
    }
    let Some(body) = raw.strip_prefix(NAMED_TOKEN_PREFIX) else {
        return false;
    };
    if !body.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return false;
    }
    let (random_part, checksum_part) = body.split_at(NAMED_TOKEN_RANDOM_LEN);
    named_token_checksum(random_part) == checksum_part
}

#[derive(Deserialize)]
struct JwtProtectedHeader {
    typ: Option<String>,
}

/// Returns `true` if `raw` is a well-formed compact JWS whose protected header declares
/// `"typ": "gf-pipeline-pass+jwt"`.
pub fn is_valid_pipeline_pass(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > MAX_PIPELINE_PASS_BYTES {
        return false;
    }
    let mut parts = raw.split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if header_b64.is_empty() || payload_b64.is_empty() || sig_b64.is_empty() {
        return false;
    }
    if ![header_b64, payload_b64, sig_b64].iter().all(|part| {
        part.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    }) {
        return false;
    }
    let Ok(header_bytes) = URL_SAFE_NO_PAD.decode(header_b64) else {
        return false;
    };
    let Ok(header) = serde_json::from_slice::<JwtProtectedHeader>(&header_bytes) else {
        return false;
    };
    header.typ.as_deref() == Some(PIPELINE_PASS_TYP)
}

/// Validates a direct cloud credential supplied via `--token` or `GOODFETCH_CLOUD_TOKEN`.
pub fn validate_direct_credential(
    raw: &str,
    source: CredentialSource,
) -> Result<DirectCredential, TokenError> {
    let origin = source.label();
    if is_placeholder_token(raw) {
        return Err(TokenError::Placeholder { origin });
    }
    let trimmed = raw.trim();
    if trimmed != raw {
        return Err(TokenError::InvalidFormat {
            origin,
            reason: "credential must not contain leading or trailing whitespace".to_owned(),
        });
    }
    if is_valid_named_token(raw) {
        return Ok(DirectCredential {
            value: SecretString::from(raw),
            kind: CredentialKind::NamedToken,
            source,
        });
    }
    if is_valid_pipeline_pass(raw) {
        return Ok(DirectCredential {
            value: SecretString::from(raw),
            kind: CredentialKind::PipelinePass,
            source,
        });
    }
    Err(TokenError::InvalidFormat {
        origin,
        reason: format!(
            "expected a `{NAMED_TOKEN_PREFIX}...` Named token (50 chars with valid checksum) or `{PIPELINE_PASS_TYP}` pipeline credential"
        ),
    })
}

/// Reads `GOODFETCH_CLOUD_TOKEN` from the current process environment (preserving empty values
/// so accidental `GOODFETCH_CLOUD_TOKEN=""` is caught as a placeholder rather than silently skipped).
pub fn read_cloud_token_env() -> Option<SecretString> {
    read_cloud_token_with(|name| env::var(name).ok())
}

/// Reads `GOODFETCH_CLOUD_TOKEN` using a caller-supplied lookup (never `GOODFETCH_TOKEN`).
pub fn read_cloud_token_with<F>(lookup: F) -> Option<SecretString>
where
    F: FnOnce(&str) -> Option<String>,
{
    lookup(CLOUD_TOKEN_ENV).map(SecretString::from)
}

/// Resolves direct token sources (`--token` over `GOODFETCH_CLOUD_TOKEN`), enforcing placeholder
/// validation and mutual-exclusion guards against `--profile` and `goodfetch login`.
pub fn resolve_direct_credential(
    flag_token: Option<&SecretString>,
    env_token: Option<&str>,
    profile_flag: Option<&str>,
    is_login: bool,
) -> Result<Option<DirectCredential>, TokenError> {
    let chosen: Option<(&str, CredentialSource)> = if let Some(flag) = flag_token {
        Some((flag.expose_secret(), CredentialSource::Flag))
    } else {
        env_token.map(|val| (val, CredentialSource::Env))
    };

    let Some((raw, source)) = chosen else {
        return Ok(None);
    };

    if is_login {
        return Err(TokenError::ConflictWithLogin {
            origin: source.label(),
        });
    }
    if profile_flag.is_some() {
        return Err(TokenError::ConflictWithProfile {
            origin: source.label(),
        });
    }

    validate_direct_credential(raw, source).map(Some)
}

/// Scrubs explicit secret values as well as any `gft_...` Named tokens or `Bearer <...>` tokens
/// from error/diagnostic strings before printing or returning them.
pub fn redact_secrets(text: &str, secrets: &[&str]) -> String {
    let mut scrubbed = text.to_owned();
    for secret in secrets {
        if !secret.is_empty() {
            scrubbed = scrubbed.replace(secret, "[REDACTED]");
        }
    }
    scrubbed = redact_gft_tokens(&scrubbed);
    redact_bearer_values(&scrubbed)
}

fn redact_gft_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(NAMED_TOKEN_PREFIX.as_bytes()) {
            let mut end = i + NAMED_TOKEN_PREFIX.len();
            while end < bytes.len() && bytes[end].is_ascii_alphanumeric() {
                end += 1;
            }
            if end - i >= 12 {
                out.push_str("[REDACTED]");
                i = end;
                continue;
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn redact_bearer_values(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let bytes = input.as_bytes();
    let lower_bytes = lower.as_bytes();
    let needle = "bearer";
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0;
    while let Some(rel) = lower[cursor..].find(needle) {
        let match_start = cursor + rel;
        let after_word = match_start + needle.len();
        let word_boundary_ok =
            match_start == 0 || !lower_bytes[match_start - 1].is_ascii_alphanumeric();
        let mut value_start = after_word;
        if word_boundary_ok {
            while value_start < lower_bytes.len()
                && matches!(lower_bytes[value_start], b' ' | b'\t')
            {
                value_start += 1;
            }
        }
        if !word_boundary_ok || value_start == after_word {
            out.push_str(&input[cursor..after_word]);
            cursor = after_word;
            continue;
        }
        out.push_str(&input[cursor..value_start]);
        let mut value_end = value_start;
        while value_end < bytes.len()
            && !bytes[value_end].is_ascii_whitespace()
            && !matches!(bytes[value_end], b'"' | b'\'' | b',' | b';')
        {
            value_end += 1;
        }
        if value_end > value_start {
            out.push_str("[REDACTED]");
        }
        cursor = value_end;
    }
    out.push_str(&input[cursor..]);
    out
}
