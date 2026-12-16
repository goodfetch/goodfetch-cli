use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use goodfetch_core::ExitCode;
use goodfetch_step_format::{
    CLOUD_MANIFEST_FILE, INPUT_SCHEMA_FILE, RECIPE_MANIFEST_FILE, STEPS_FILE, StepListCaps,
    StepListProduct, StepListValidationError, validate_step_list_package,
};
use goodfetch_step_runner::{
    ATTACHED_ENGINE_SUBCOMMAND, CompiledStepList, DriftFailure, PackageManifestConfig,
    ProtocolTransport, QualityReport, RuleQualityResult, RunnerDatasetDecl, RunnerFieldRule,
    RunnerRuleFormat, RunnerVerdict, STEP_RUNNER_VERSION, StdioTransport, StepRunInput, StepRunner,
    StepRunnerError, WebSocketTransport, protocol_product_of,
};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

use crate::field_rules::{
    DataQualitySummary, DatasetQualitySummary, FieldQualitySummary, FieldRuleQualitySummary,
    QualityVerdict,
};
use crate::manifest::{CloudFieldRule, CloudManifest, Product, RawStepListFormat, RuleFormat};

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
        "Step-list package in `{dir}` cannot coexist with `{RECIPE_MANIFEST_FILE}`; step-list packages use `{}` alone.",
        goodfetch_step_format::CLOUD_MANIFEST_FILE
    )]
    RecipeManifestCoexistence { dir: PathBuf },

    #[error("Step-list validation failed: {message}")]
    ValidationFailed { message: String },

    #[error("Step-list contains constructs not runnable in v1: {message}")]
    UnmappedV1Constructs {
        constructs: Vec<String>,
        message: String,
    },

    #[error(
        "Step-list manifest declares `product = \"{}\"`, but `steps.json` requires `product = \"{}\"`.",
        declared.as_str(),
        derived.as_str()
    )]
    ProductMismatch { declared: Product, derived: Product },

    #[error(
        "Step-list execution requires a running Goodfetch engine (`GOODFETCH_URL`) or installed `{}` binary.",
        product.as_str()
    )]
    EngineRequired { product: Product },

    #[error(
        "Egress refused for URL `{url}`: host is outside approved domains [{}].",
        allowed_domains.join(", ")
    )]
    EgressRefused {
        url: String,
        allowed_domains: Vec<String>,
    },

    #[error("Step-list execution failed: {message}")]
    ExecutionFailed { message: String },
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
            | Self::InvalidStepsJson { .. }
            | Self::RecipeManifestCoexistence { .. }
            | Self::ValidationFailed { .. }
            | Self::UnmappedV1Constructs { .. }
            | Self::ProductMismatch { .. } => ExitCode::InvalidInput,
            Self::EngineRequired { .. } => ExitCode::NotFound,
            Self::EgressRefused { .. } | Self::ExecutionFailed { .. } => ExitCode::General,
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
            Self::RecipeManifestCoexistence { .. } => "recipe_manifest_coexistence",
            Self::ValidationFailed { .. } => "step_list_invalid",
            Self::UnmappedV1Constructs { .. } => "unmapped_v1_constructs",
            Self::ProductMismatch { .. } => "step_list_product_mismatch",
            Self::EngineRequired { .. } => "engine_required",
            Self::EgressRefused { .. } => "egress_refused",
            Self::ExecutionFailed { .. } => "step_list_run_failed",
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
    #[serde(default)]
    pub derived_sites: Vec<String>,
    #[serde(default)]
    pub derived_secrets: Vec<String>,
    #[serde(default)]
    pub derived_inputs: Vec<String>,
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
    pub proxy_server: Option<String>,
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

/// Validates a step-list Recipe directory (`goodfetch-cloud.toml` + `steps.json` [+ optional
/// `input.schema.json`]) by delegating package/schema checks to `goodfetch-step-format`.
pub fn validate_step_list(
    dir: &Path,
    manifest: &CloudManifest,
) -> Result<StepListValidation, StepListError> {
    check_format_major(manifest.format.as_deref())?;
    let declared_product = manifest.product.ok_or(StepListError::MissingProduct)?;

    if dir.join(RECIPE_MANIFEST_FILE).exists() {
        return Err(StepListError::RecipeManifestCoexistence {
            dir: dir.to_path_buf(),
        });
    }

    let steps_path = dir.join(STEPS_ENTRY_FILE);
    let raw_steps =
        fs::read_to_string(&steps_path).map_err(|_| StepListError::MissingStepsFile {
            path: steps_path.clone(),
        })?;
    let parsed: Value =
        serde_json::from_str(&raw_steps).map_err(|err| StepListError::InvalidStepsJson {
            path: steps_path.clone(),
            reason: err.to_string(),
        })?;
    if !parsed.is_object() {
        return Err(StepListError::InvalidStepsJson {
            path: steps_path,
            reason: "root value must be a JSON object".to_owned(),
        });
    }

    let cloud_path = dir.join(CLOUD_MANIFEST_FILE);
    let cloud_toml = if cloud_path.is_file() {
        fs::read_to_string(&cloud_path).map_err(|err| StepListError::ValidationFailed {
            message: format!("failed to read `{CLOUD_MANIFEST_FILE}`: {err}"),
        })?
    } else {
        format!(
            "format = \"{}\"\nproduct = \"{}\"\nentry = \"{STEPS_ENTRY_FILE}\"\n",
            manifest.format.as_deref().unwrap_or(SUPPORTED_FORMAT_MAJOR),
            declared_product.as_str(),
        )
    };

    let mut pkg_files = BTreeMap::new();
    pkg_files.insert(CLOUD_MANIFEST_FILE.to_owned(), cloud_toml);
    pkg_files.insert(STEPS_FILE.to_owned(), raw_steps);

    let input_schema_path = dir.join(INPUT_SCHEMA_FILE);
    if input_schema_path.is_file() {
        let raw_schema = fs::read_to_string(&input_schema_path).map_err(|err| {
            StepListError::ValidationFailed {
                message: format!("failed to read `{INPUT_SCHEMA_FILE}`: {err}"),
            }
        })?;
        pkg_files.insert(INPUT_SCHEMA_FILE.to_owned(), raw_schema);
    }

    let pkg = validate_step_list_package(&pkg_files, &StepListCaps::default()).map_err(|err| {
        if let StepListValidationError::Invalid(ref issues) = err
            && issues.iter().any(|i| {
                i.file.as_deref() == Some(CLOUD_MANIFEST_FILE) && i.path.as_slice() == ["product"]
            })
        {
            let derived = match declared_product {
                Product::Collie => Product::Foxhound,
                Product::Foxhound => Product::Collie,
            };
            return StepListError::ProductMismatch {
                declared: declared_product,
                derived,
            };
        }
        map_format_validation_error(err)
    })?;

    if !pkg.v1.runnable_in_v1 {
        let constructs: Vec<String> = pkg
            .v1
            .unmapped
            .iter()
            .map(|f| f.construct.as_str().to_owned())
            .collect();
        let details = pkg
            .v1
            .unmapped
            .iter()
            .map(|f| format!("{} ({})", f.construct.as_str(), f.path.join(".")))
            .collect::<Vec<_>>()
            .join(", ");
        return Err(StepListError::UnmappedV1Constructs {
            constructs,
            message: details,
        });
    }

    let derived_product = local_product_from_step_format(pkg.product);
    if declared_product != derived_product {
        return Err(StepListError::ProductMismatch {
            declared: declared_product,
            derived: derived_product,
        });
    }

    let derived_inputs: Vec<String> = pkg.inputs.into_iter().map(|i| i.name).collect();

    Ok(StepListValidation {
        format: pkg.steps.format,
        product: derived_product,
        entry: STEPS_ENTRY_FILE.to_owned(),
        runnable_in_v1: true,
        derived_sites: pkg.access.sites,
        derived_secrets: pkg.access.secrets,
        derived_inputs,
    })
}

/// Runs a step-list Recipe (`entry = "steps.json"`) through `goodfetch-step-runner`.
pub async fn run_step_list(ctx: StepListRunContext) -> Result<StepListRunOutcome, StepListError> {
    let (compiled, declared_product) = prepare_step_list_run(&ctx)?;
    let proto_product = protocol_product_of(compiled.product);

    if let Some(url) = ctx.engine_url.as_deref().filter(|s| !s.trim().is_empty()) {
        let transport = WebSocketTransport::connect(url, ctx.engine_token.as_ref(), proto_product)
            .await
            .map_err(|err| StepListError::ExecutionFailed {
                message: err.to_string(),
            })?;
        execute_compiled_step_list(&compiled, declared_product, ctx, &transport).await
    } else if let Some(bin) = ctx.engine_bin.clone() {
        let env_opt = (!ctx.parent_env.is_empty()).then_some(&ctx.parent_env);
        let transport = StdioTransport::spawn_with_env(
            &bin,
            &[ATTACHED_ENGINE_SUBCOMMAND],
            env_opt,
            proto_product,
        )
        .await
        .map_err(|err| StepListError::ExecutionFailed {
            message: err.to_string(),
        })?;
        let res = execute_compiled_step_list(&compiled, declared_product, ctx, &transport).await;
        transport.shutdown().await;
        res
    } else {
        Err(StepListError::EngineRequired {
            product: declared_product,
        })
    }
}

/// Runs a step-list Recipe over an explicit `ProtocolTransport` (primarily for deterministic
/// integration testing without spawning an external engine daemon).
pub async fn run_step_list_with_transport<T: ProtocolTransport + ?Sized>(
    ctx: StepListRunContext,
    transport: &T,
) -> Result<StepListRunOutcome, StepListError> {
    let (compiled, declared_product) = prepare_step_list_run(&ctx)?;
    execute_compiled_step_list(&compiled, declared_product, ctx, transport).await
}

fn prepare_step_list_run(
    ctx: &StepListRunContext,
) -> Result<(CompiledStepList, Product), StepListError> {
    check_format_major(ctx.manifest.format.as_deref())?;
    let declared_product = ctx.manifest.product.ok_or(StepListError::MissingProduct)?;

    if ctx.dir.join(RECIPE_MANIFEST_FILE).exists() {
        return Err(StepListError::RecipeManifestCoexistence {
            dir: ctx.dir.clone(),
        });
    }

    let steps_path = ctx.dir.join(STEPS_ENTRY_FILE);
    let raw_steps =
        fs::read_to_string(&steps_path).map_err(|_| StepListError::MissingStepsFile {
            path: steps_path.clone(),
        })?;

    let mut manifest_cfg = manifest_config_from_cloud(&ctx.manifest);
    if ctx.headed {
        manifest_cfg
            .settings
            .insert("browser.headless".to_owned(), Value::Bool(false));
    }
    if let Some(ref server) = ctx.proxy_server {
        manifest_cfg
            .settings
            .insert("proxy.server".to_owned(), Value::String(server.clone()));
    }
    let compiled = CompiledStepList::compile(&raw_steps, manifest_cfg, &StepListCaps::default())
        .map_err(map_runner_error)?;

    let derived_product = local_product_from_step_format(compiled.product);
    if declared_product != derived_product {
        return Err(StepListError::ProductMismatch {
            declared: declared_product,
            derived: derived_product,
        });
    }

    Ok((compiled, derived_product))
}

async fn execute_compiled_step_list<T: ProtocolTransport + ?Sized>(
    compiled: &CompiledStepList,
    product: Product,
    ctx: StepListRunContext,
    transport: &T,
) -> Result<StepListRunOutcome, StepListError> {
    let inputs = match ctx.input_json {
        Some(Value::Object(map)) => map,
        Some(_) => {
            return Err(StepListError::ValidationFailed {
                message: "step-list input must be a JSON object".to_owned(),
            });
        }
        None => Map::new(),
    };

    let run_input = StepRunInput {
        inputs,
        secrets: ctx.secrets,
        storage_dir: Some(ctx.storage_dir),
        run_id: None,
        timeout_ms: ctx.timeout_seconds.map(|s| s.saturating_mul(1000)),
        skip_retry_sleep: false,
    };

    match StepRunner::execute(compiled, run_input, transport).await {
        Ok(report) => {
            let rejected = report.quality.verdict == RunnerVerdict::Rejected;
            let quality = convert_quality_report(report.quality);
            Ok(StepListRunOutcome {
                exit_code: u8::from(rejected),
                product,
                quality: Some(quality),
                step_runner_version: Some(report.step_runner_version),
                drift: None,
            })
        }
        Err(StepRunnerError::Drift(drift)) => Ok(StepListRunOutcome {
            exit_code: 1,
            product,
            quality: None,
            step_runner_version: Some(STEP_RUNNER_VERSION.to_owned()),
            drift: Some(convert_drift(*drift)),
        }),
        Err(other) => Err(map_runner_error(other)),
    }
}

fn manifest_config_from_cloud(manifest: &CloudManifest) -> PackageManifestConfig {
    let datasets = manifest
        .datasets
        .iter()
        .map(|d| RunnerDatasetDecl {
            name: d.name.clone(),
            schema: d.schema.clone(),
            key: d.key.clone(),
        })
        .collect();
    let field_rules = manifest
        .field_rules
        .iter()
        .map(|r| match r {
            CloudFieldRule::Required { dataset, field } => RunnerFieldRule::Required {
                dataset: dataset.clone(),
                field: field.clone(),
            },
            CloudFieldRule::Filled {
                dataset,
                field,
                at_least,
            } => RunnerFieldRule::Filled {
                dataset: dataset.clone(),
                field: field.clone(),
                at_least: *at_least,
            },
            CloudFieldRule::Format {
                dataset,
                field,
                format,
            } => RunnerFieldRule::Format {
                dataset: dataset.clone(),
                field: field.clone(),
                format: match format {
                    RuleFormat::Number => RunnerRuleFormat::Number,
                    RuleFormat::Integer => RunnerRuleFormat::Integer,
                    RuleFormat::Date => RunnerRuleFormat::Date,
                    RuleFormat::Url => RunnerRuleFormat::Url,
                    RuleFormat::Email => RunnerRuleFormat::Email,
                },
            },
            CloudFieldRule::Range {
                dataset,
                field,
                min,
                max,
            } => RunnerFieldRule::Range {
                dataset: dataset.clone(),
                field: field.clone(),
                min: *min,
                max: *max,
            },
            CloudFieldRule::RowCount { dataset, min, max } => RunnerFieldRule::RowCount {
                dataset: dataset.clone(),
                min: *min,
                max: *max,
            },
        })
        .collect();
    let declared_sites = manifest
        .access
        .as_ref()
        .map(|a| a.sites.clone())
        .unwrap_or_default();

    PackageManifestConfig {
        datasets,
        primary_dataset: manifest.primary_dataset.clone(),
        field_rules,
        declared_sites,
        settings: manifest.settings.clone(),
    }
}

fn convert_quality_report(report: QualityReport) -> DataQualitySummary {
    let verdict = match report.verdict {
        RunnerVerdict::Verified => QualityVerdict::Verified,
        RunnerVerdict::Rejected => QualityVerdict::Rejected,
        RunnerVerdict::NeedsReview => QualityVerdict::NeedsReview,
        RunnerVerdict::NotChecked => QualityVerdict::NotChecked,
    };
    let datasets = report
        .datasets
        .into_iter()
        .map(|ds| DatasetQualitySummary {
            dataset: ds.dataset,
            row_count: ds.row_count,
            rejected_count: ds.rejected_count,
            schema_rejected_count: ds.schema_rejected_count,
            fields: ds
                .fields
                .into_iter()
                .map(|f| FieldQualitySummary {
                    field: f.field,
                    null_count: f.null_count,
                    empty_count: f.empty_count,
                })
                .collect(),
            rules: ds
                .rules
                .into_iter()
                .map(|r| match r {
                    RuleQualityResult::Required {
                        field,
                        passed,
                        pass_count,
                        fail_count,
                    } => FieldRuleQualitySummary::Required {
                        field,
                        passed,
                        pass_count,
                        fail_count,
                    },
                    RuleQualityResult::Filled {
                        field,
                        passed,
                        pass_count,
                        fail_count,
                    } => FieldRuleQualitySummary::Filled {
                        field,
                        passed,
                        pass_count,
                        fail_count,
                    },
                    RuleQualityResult::Format {
                        field,
                        passed,
                        pass_count,
                        fail_count,
                    } => FieldRuleQualitySummary::Format {
                        field,
                        passed,
                        pass_count,
                        fail_count,
                    },
                    RuleQualityResult::Range {
                        field,
                        passed,
                        pass_count,
                        fail_count,
                    } => FieldRuleQualitySummary::Range {
                        field,
                        passed,
                        pass_count,
                        fail_count,
                    },
                    RuleQualityResult::RowCount {
                        passed,
                        pass_count,
                        fail_count,
                    } => FieldRuleQualitySummary::RowCount {
                        passed,
                        pass_count,
                        fail_count,
                    },
                })
                .collect(),
        })
        .collect();

    DataQualitySummary {
        verdict,
        row_count: report.row_count,
        rejected_count: report.rejected_count,
        datasets,
    }
}

fn convert_drift(drift: DriftFailure) -> StepListDriftFailure {
    let fingerprint = drift
        .fingerprint
        .and_then(|fp| serde_json::to_string(&fp).ok());
    StepListDriftFailure {
        step_id: drift.step_id,
        target_id: drift.target_id,
        fingerprint,
        url: drift.url,
    }
}

const fn local_product_from_step_format(product: StepListProduct) -> Product {
    match product {
        StepListProduct::Collie => Product::Collie,
        StepListProduct::Foxhound => Product::Foxhound,
    }
}

fn map_format_validation_error(err: StepListValidationError) -> StepListError {
    match err {
        StepListValidationError::UnsupportedFormatMajor { found, supported } => {
            StepListError::UnsupportedFormatMajor { found, supported }
        }
        other => StepListError::ValidationFailed {
            message: other.to_string(),
        },
    }
}

fn map_runner_error(err: StepRunnerError) -> StepListError {
    match err {
        StepRunnerError::Validation(v) => map_format_validation_error(v),
        StepRunnerError::UnmappedV1Constructs(findings) => {
            let constructs = findings
                .iter()
                .map(|f| f.construct.as_str().to_owned())
                .collect();
            let message = findings
                .iter()
                .map(|f| format!("{} ({})", f.construct.as_str(), f.path.join(".")))
                .collect::<Vec<_>>()
                .join(", ");
            StepListError::UnmappedV1Constructs {
                constructs,
                message,
            }
        }
        StepRunnerError::EgressRefused {
            url,
            allowed_domains,
        } => StepListError::EgressRefused {
            url,
            allowed_domains,
        },
        StepRunnerError::MissingInput { .. }
        | StepRunnerError::InvalidInput { .. }
        | StepRunnerError::SchemaCompile { .. }
        | StepRunnerError::RegexCompile { .. } => StepListError::ValidationFailed {
            message: err.to_string(),
        },
        other => StepListError::ExecutionFailed {
            message: other.to_string(),
        },
    }
}
