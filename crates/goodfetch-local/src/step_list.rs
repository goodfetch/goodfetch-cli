use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use goodfetch_core::{ExitCode, OutputMode};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::field_rules::DataQualitySummary;
use crate::manifest::{CloudManifest, Product, RawStepListFormat};

/// Canonical step-list entry filename declared in `goodfetch-cloud.toml`.
pub const STEPS_ENTRY_FILE: &str = "steps.json";

/// Currently supported step-list format major version.
pub const SUPPORTED_FORMAT_MAJOR: &str = "1";

/// Structured errors returned across the step-list dispatch seam.
#[derive(Debug, Error)]
pub enum StepListError {
    #[error(
        "Step-list manifest (`entry = \"{STEPS_ENTRY_FILE}\"`) requires `format = \"{SUPPORTED_FORMAT_MAJOR}\"`."
    )]
    MissingFormat,

    #[error(
        "Step-list manifest `format` must be the string `\"{SUPPORTED_FORMAT_MAJOR}\"` (got {found_type})."
    )]
    InvalidFormatType { found_type: String },

    #[error(
        "Unsupported step-list format major `{found}` (this CLI supports format `{supported}`). Run `goodfetch upgrade` to install a newer version of Goodfetch CLI."
    )]
    UnsupportedFormatMajor {
        found: String,
        supported: &'static str,
    },

    #[error("Step-list manifest requires `product = \"collie\"` or `product = \"foxhound\"`.")]
    MissingProduct,

    #[error("Step-list entry file `{path}` was not found.")]
    MissingStepsFile { path: PathBuf },

    #[error("Step-list entry file `{path}` is not a valid JSON object: {reason}")]
    InvalidStepsJson { path: PathBuf, reason: String },

    #[error(
        "Step-list {operation} requires the step-runner module, which is not yet linked in this build."
    )]
    RunnerUnavailable { operation: &'static str },
}

impl StepListError {
    /// Semantic CLI exit code for this step-list failure.
    pub const fn exit_code(&self) -> ExitCode {
        match self {
            Self::MissingFormat
            | Self::InvalidFormatType { .. }
            | Self::UnsupportedFormatMajor { .. }
            | Self::MissingProduct
            | Self::MissingStepsFile { .. }
            | Self::InvalidStepsJson { .. } => ExitCode::InvalidInput,
            Self::RunnerUnavailable { .. } => ExitCode::General,
        }
    }

    /// Stable machine-readable error code for `--json` error envelopes.
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::MissingFormat => "missing_format",
            Self::InvalidFormatType { .. } => "invalid_format",
            Self::UnsupportedFormatMajor { .. } => "unsupported_format_major",
            Self::MissingProduct => "missing_product",
            Self::MissingStepsFile { .. } => "missing_steps_file",
            Self::InvalidStepsJson { .. } => "invalid_steps_json",
            Self::RunnerUnavailable { .. } => "step_list_unavailable",
        }
    }
}

/// Result returned when step-list validation succeeds behind this dispatch seam.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepListValidation {
    pub format: String,
    pub product: Product,
    pub entry: String,
    pub runnable_in_v1: bool,
}

/// Structured drift failure reported when a step-list target no longer matches the page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepListDriftFailure {
    pub step_id: String,
    pub target_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// Execution context passed across the step-list dispatch seam.
pub struct StepListRunContext {
    pub dir: PathBuf,
    pub manifest: CloudManifest,
    pub input_json: Option<serde_json::Value>,
    pub storage_dir: PathBuf,
    pub secrets: BTreeMap<String, SecretString>,
    pub parent_env: BTreeMap<String, String>,
    pub engine_url: Option<String>,
    pub engine_token: Option<SecretString>,
    pub engine_bin: Option<PathBuf>,
    pub headed: bool,
    pub proxy_profile: Option<String>,
    pub output_mode: OutputMode,
    pub timeout_seconds: Option<u64>,
}

/// Execution summary returned when a step-list run finishes behind this dispatch seam.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepListRunOutcome {
    pub exit_code: u8,
    pub product: Product,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quality: Option<DataQualitySummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step_runner_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drift: Option<StepListDriftFailure>,
}

/// Returns `true` when `manifest` declares a step-list Recipe (`entry = "steps.json"`).
pub fn is_step_list(manifest: &CloudManifest) -> bool {
    manifest.entry.as_deref() == Some(STEPS_ENTRY_FILE)
}

/// Checks `format` up front for step-list manifests, failing immediately with
/// `ExitCode::InvalidInput` (`3`) and an explicit `goodfetch upgrade` hint on any unknown or
/// newer format major.
pub fn check_format_major(format: Option<&str>) -> Result<(), StepListError> {
    match format {
        Some(SUPPORTED_FORMAT_MAJOR) => Ok(()),
        None => Err(StepListError::MissingFormat),
        Some(other) => Err(StepListError::UnsupportedFormatMajor {
            found: other.to_owned(),
            supported: SUPPORTED_FORMAT_MAJOR,
        }),
    }
}

/// Checks the raw parsed step-list `format` field, distinguishing missing `format`, non-string
/// values (such as `format = 2`), and unsupported format major strings (such as `format = "2"`).
pub fn check_raw_format_major(raw: &RawStepListFormat) -> Result<(), StepListError> {
    match raw {
        RawStepListFormat::Missing => Err(StepListError::MissingFormat),
        RawStepListFormat::Str(s) => check_format_major(Some(s.as_str())),
        RawStepListFormat::NonString(found_type) => Err(StepListError::InvalidFormatType {
            found_type: found_type.clone(),
        }),
    }
}

/// Validates a step-list Recipe directory (`goodfetch-cloud.toml` + `steps.json`).
///
/// The step-format / step-runner crates plug into this function body without modifying callers.
pub fn validate_step_list(
    dir: &Path,
    manifest: &CloudManifest,
) -> Result<StepListValidation, StepListError> {
    check_format_major(manifest.format.as_deref())?;
    let _product = manifest.product.ok_or(StepListError::MissingProduct)?;

    let steps_path = dir.join(STEPS_ENTRY_FILE);
    let raw = fs::read_to_string(&steps_path).map_err(|_| StepListError::MissingStepsFile {
        path: steps_path.clone(),
    })?;
    let parsed: serde_json::Value =
        serde_json::from_str(&raw).map_err(|err| StepListError::InvalidStepsJson {
            path: steps_path.clone(),
            reason: err.to_string(),
        })?;
    if !parsed.is_object() {
        return Err(StepListError::InvalidStepsJson {
            path: steps_path,
            reason: "root value must be a JSON object".to_owned(),
        });
    }

    Err(StepListError::RunnerUnavailable {
        operation: "validation",
    })
}

/// Runs a step-list Recipe (`entry = "steps.json"`).
///
/// The step-runner crate plugs into this function body without modifying host, container, or
/// `--cloud-sim` execution paths.
pub async fn run_step_list(ctx: StepListRunContext) -> Result<StepListRunOutcome, StepListError> {
    check_format_major(ctx.manifest.format.as_deref())?;
    let _product = ctx.manifest.product.ok_or(StepListError::MissingProduct)?;

    let steps_path = ctx.dir.join(STEPS_ENTRY_FILE);
    if !steps_path.is_file() {
        return Err(StepListError::MissingStepsFile { path: steps_path });
    }

    Err(StepListError::RunnerUnavailable {
        operation: "execution",
    })
}
