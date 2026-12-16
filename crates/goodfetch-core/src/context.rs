use std::fmt;
use std::path::PathBuf;

use secrecy::SecretString;
use serde::{Deserialize, Serialize};

use crate::output::{ExitCode, OutputMode};
use crate::paths::ConfigPaths;

/// Credential store selection matching `--credential-store <auto|keychain|age|file>`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CredentialStoreMode {
    /// Prefer the native OS keychain; if unavailable, fail closed unless an explicit fallback is configured.
    #[default]
    Auto,
    /// Require the native OS keychain (macOS Keychain, Windows Credential Manager, Linux Secret Service).
    Keychain,
    /// Encrypt the vault master key with `age` (passphrase or X25519 identity keyfile).
    Age,
    /// Explicit opt-in local keyfile (`0600`) with a warning written to `stderr`. Never selected implicitly.
    File,
}

impl CredentialStoreMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Keychain => "keychain",
            Self::Age => "age",
            Self::File => "file",
        }
    }
}

/// Shared runtime context passed into every CLI subcommand crate.
pub struct CliContext {
    pub paths: ConfigPaths,
    pub output: OutputMode,
    pub credential_store: CredentialStoreMode,
    pub age_identity: Option<PathBuf>,
    pub profile: Option<String>,
    pub token: Option<SecretString>,
    pub cli_version: &'static str,
}

impl CliContext {
    pub fn new(
        paths: ConfigPaths,
        output: OutputMode,
        credential_store: CredentialStoreMode,
        age_identity: Option<PathBuf>,
        profile: Option<String>,
        token: Option<SecretString>,
        cli_version: &'static str,
    ) -> Self {
        Self {
            paths,
            output,
            credential_store,
            age_identity,
            profile,
            token,
            cli_version,
        }
    }
}

impl fmt::Debug for CliContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CliContext")
            .field("paths", &self.paths)
            .field("output", &self.output)
            .field("credential_store", &self.credential_store)
            .field("age_identity", &self.age_identity)
            .field("profile", &self.profile)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("cli_version", &self.cli_version)
            .finish()
    }
}

/// Structured command execution result used to set the process exit code and record
/// allow-listed telemetry metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutcome {
    pub exit_code: ExitCode,
    pub runtime_kind: Option<String>,
    pub flags: Vec<String>,
}

impl CommandOutcome {
    pub const fn ok() -> Self {
        Self {
            exit_code: ExitCode::Success,
            runtime_kind: None,
            flags: Vec::new(),
        }
    }

    pub const fn with_exit(exit_code: ExitCode) -> Self {
        Self {
            exit_code,
            runtime_kind: None,
            flags: Vec::new(),
        }
    }

    pub fn with_runtime_kind(mut self, kind: impl Into<String>) -> Self {
        self.runtime_kind = Some(kind.into());
        self
    }

    pub fn with_flag(mut self, flag: impl Into<String>) -> Self {
        self.flags.push(flag.into());
        self
    }

    pub fn with_flags(mut self, flags: impl IntoIterator<Item = String>) -> Self {
        self.flags.extend(flags);
        self
    }
}
