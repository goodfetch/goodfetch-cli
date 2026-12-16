use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::PathBuf;

use clap::Args;
use goodfetch_core::digest::{DigestInputFile, RecipeDigestError, recipe_tree_digest};
use goodfetch_core::ignore::{WalkError, collect_directory_files, has_unignored_storage};
use goodfetch_core::output::{print_error, print_json};
use goodfetch_core::{CliContext, CommandOutcome, ExitCode, OutputMode};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::manifest::{
    CLOUD_MANIFEST_FILE, INPUT_SCHEMA_FILE, MadeOf, ManifestIssue, Product, RECIPE_MANIFEST_FILE,
    inspect_raw_step_list_header, validate_recipe_manifests,
};
use crate::step_list::{StepListError, check_format_major, is_step_list, validate_step_list};

/// CLI arguments for `goodfetch validate`.
#[derive(Debug, Clone, Args)]
pub struct ValidateArgs {
    /// Recipe directory to validate offline (defaults to current working directory).
    pub dir: Option<PathBuf>,
}

/// Complete offline validation result for a Recipe package directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidateReport {
    pub valid: bool,
    pub dir: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub made_of: MadeOf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product: Option<Product>,
    pub needs_engine: bool,
    pub digest: String,
    pub file_count: usize,
    pub files: Vec<String>,
    pub has_input_schema: bool,
    pub datasets: Vec<String>,
    pub field_rule_count: usize,
    pub warnings: Vec<String>,
}

/// Structured offline validation errors.
#[derive(Debug, Error)]
pub enum ValidateError {
    #[error("directory `{0}` does not exist")]
    DirectoryNotFound(PathBuf),
    #[error(
        "no Recipe manifest found in `{0}` (expected `{RECIPE_MANIFEST_FILE}` or `{CLOUD_MANIFEST_FILE}`)"
    )]
    ManifestNotFound(PathBuf),
    #[error("manifest validation failed: {}", format_issues(.0))]
    ManifestInvalid(Vec<ManifestIssue>),
    #[error(transparent)]
    StepList(#[from] StepListError),
    #[error(transparent)]
    Walk(#[from] WalkError),
    #[error(transparent)]
    Digest(#[from] RecipeDigestError),
    #[error("I/O error while reading manifest: {0}")]
    Io(#[from] io::Error),
}

fn format_issues(issues: &[ManifestIssue]) -> String {
    issues
        .iter()
        .map(|i| {
            if i.path.is_empty() {
                format!("{}: {}", i.file, i.message)
            } else {
                format!("{}:{}: {}", i.file, i.path, i.message)
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

impl ValidateError {
    pub const fn exit_code(&self) -> ExitCode {
        match self {
            Self::DirectoryNotFound(_) => ExitCode::NotFound,
            Self::ManifestNotFound(_)
            | Self::ManifestInvalid(_)
            | Self::Walk(_)
            | Self::Digest(_) => ExitCode::InvalidInput,
            Self::StepList(err) => err.exit_code(),
            Self::Io(_) => ExitCode::General,
        }
    }

    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::DirectoryNotFound(_) => "directory_not_found",
            Self::ManifestNotFound(_) => "manifest_not_found",
            Self::ManifestInvalid(_) => "manifest_invalid",
            Self::StepList(err) => err.error_code(),
            Self::Walk(_) => "package_walk_failed",
            Self::Digest(_) => "recipe_invalid",
            Self::Io(_) => "io_error",
        }
    }
}

/// Dispatches `goodfetch validate` from the CLI (strictly offline, zero network calls).
pub fn dispatch_validate(args: ValidateArgs, ctx: &CliContext) -> CommandOutcome {
    match execute_validate(&args) {
        Ok(report) => {
            match ctx.output {
                OutputMode::Json => {
                    let _ = print_json(&report);
                }
                OutputMode::Human => {
                    println!("valid: {} ({})", report.dir, report.digest);
                    println!(
                        "files: {} | made_of: {} | engine_required: {}",
                        report.file_count,
                        report.made_of.as_str(),
                        report.needs_engine
                    );
                    for warning in &report.warnings {
                        eprintln!("warning: {warning}");
                    }
                }
            }
            CommandOutcome::ok()
        }
        Err(err) => {
            let code = err.exit_code();
            print_error(ctx.output, err.error_code(), &err.to_string(), code);
            CommandOutcome::with_exit(code)
        }
    }
}

/// Validates manifests, `input.schema.json`, Dataset JSON Schema & `field_rules`, ignore rules,
/// `#1664` tree digest, and step-list dispatch strictly offline.
pub fn execute_validate(args: &ValidateArgs) -> Result<ValidateReport, ValidateError> {
    let dir = match &args.dir {
        Some(p) => p.clone(),
        None => std::env::current_dir()?,
    };
    if !dir.is_dir() {
        return Err(ValidateError::DirectoryNotFound(dir));
    }

    let recipe_path = dir.join(RECIPE_MANIFEST_FILE);
    let cloud_path = dir.join(CLOUD_MANIFEST_FILE);
    let input_schema_path = dir.join(INPUT_SCHEMA_FILE);

    if !recipe_path.is_file() && !cloud_path.is_file() {
        return Err(ValidateError::ManifestNotFound(dir));
    }

    let mut manifest_files = BTreeMap::new();
    if recipe_path.is_file() {
        manifest_files.insert(
            RECIPE_MANIFEST_FILE.to_owned(),
            fs::read_to_string(&recipe_path)?,
        );
    }
    if cloud_path.is_file() {
        let raw_cloud = fs::read_to_string(&cloud_path)?;
        // Check step-list format major up front so newer majors ALWAYS direct to `goodfetch upgrade`.
        if let Some(raw_format) = inspect_raw_step_list_header(&raw_cloud) {
            check_format_major(raw_format.as_deref())?;
        }
        manifest_files.insert(CLOUD_MANIFEST_FILE.to_owned(), raw_cloud);
    }
    let has_input_schema = input_schema_path.is_file();
    if has_input_schema {
        manifest_files.insert(
            INPUT_SCHEMA_FILE.to_owned(),
            fs::read_to_string(&input_schema_path)?,
        );
    }

    let manifests =
        validate_recipe_manifests(&manifest_files).map_err(ValidateError::ManifestInvalid)?;

    // Dispatch step-list validation across the dedicated seam when `entry = "steps.json"`.
    if let Some(cloud) = manifests.cloud.as_ref()
        && is_step_list(cloud)
    {
        let _ = validate_step_list(&dir, cloud)?;
    }

    // Walk directory under `.goodfetchignore` + `ALWAYS_IGNORED` (ignoring `.gitignore`) and compute `#1664` digest.
    let owned_files = collect_directory_files(&dir)?;
    let digest_inputs: Vec<DigestInputFile<'_>> = owned_files
        .iter()
        .map(|f| DigestInputFile {
            path: &f.path,
            bytes: &f.bytes,
        })
        .collect();
    let tree_digest = recipe_tree_digest(&digest_inputs, false)?;

    let mut warnings = Vec::new();
    if has_unignored_storage(&digest_inputs) {
        warnings.push(
            "`storage/` is present and not excluded by `.goodfetchignore`; add `storage/` to `.goodfetchignore` to keep local outputs out of Recipe digests and uploads.".to_owned(),
        );
    }

    let (datasets, field_rule_count) = match manifests.cloud.as_ref() {
        Some(cloud) => (
            cloud.datasets.iter().map(|d| d.name.clone()).collect(),
            cloud.field_rules.len(),
        ),
        None => (Vec::new(), 0),
    };

    Ok(ValidateReport {
        valid: true,
        dir: dir.display().to_string(),
        name: manifests.name,
        made_of: manifests.made_of,
        product: manifests.product,
        needs_engine: manifests.needs_engine,
        digest: tree_digest.digest,
        file_count: tree_digest.files.len(),
        files: tree_digest.files,
        has_input_schema,
        datasets,
        field_rule_count,
        warnings,
    })
}
