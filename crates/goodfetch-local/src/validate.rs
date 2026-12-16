use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use clap::Args;
use goodfetch_core::digest::{DigestInputFile, RecipeDigestError, recipe_tree_digest};
use goodfetch_core::ignore::{
    RECIPE_IGNORE_FILE, WalkError, collect_directory_files, has_unignored_storage,
    select_recipe_package_files,
};
use goodfetch_core::output::{print_error, print_json};
use goodfetch_core::{CliContext, CommandOutcome, ExitCode, OutputMode};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::manifest::{
    CLOUD_MANIFEST_FILE, MadeOf, ManifestIssue, Product, RECIPE_MANIFEST_FILE,
    format_manifest_issues, load_manifest_files, validate_recipe_manifests,
};
use crate::step_list::{
    StepListError, StepListValidation, check_raw_format_major, is_step_list, validate_step_list,
};

const HUMAN_PREVIEW_LIMIT: usize = 20;

/// CLI arguments for `goodfetch validate`.
#[derive(Debug, Clone, Args)]
pub struct ValidateArgs {
    /// Recipe directory to validate offline (defaults to current working directory).
    pub dir: Option<PathBuf>,
}

/// One path excluded from the Recipe package digest/archive by ignore rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IgnoredEntry {
    pub path: String,
    /// Rule source that excluded this entry (`"always_ignored"` or `".goodfetchignore"`).
    pub source: String,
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
    pub ignored_count: usize,
    pub ignored: Vec<IgnoredEntry>,
    pub has_input_schema: bool,
    pub datasets: Vec<String>,
    pub field_rule_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step_list: Option<StepListValidation>,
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
    #[error("manifest validation failed: {}", format_manifest_issues(.0))]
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
                        "files: {} | ignored: {} | made_of: {} | engine_required: {}",
                        report.file_count,
                        report.ignored_count,
                        report.made_of.as_str(),
                        report.needs_engine
                    );
                    if !report.files.is_empty() {
                        println!("included files:");
                        for path in report.files.iter().take(HUMAN_PREVIEW_LIMIT) {
                            println!("  + {path}");
                        }
                        if report.files.len() > HUMAN_PREVIEW_LIMIT {
                            println!(
                                "  ... and {} more included file(s)",
                                report.files.len() - HUMAN_PREVIEW_LIMIT
                            );
                        }
                    }
                    if !report.ignored.is_empty() {
                        println!("ignored entries:");
                        for entry in report.ignored.iter().take(HUMAN_PREVIEW_LIMIT) {
                            println!("  - {} ({})", entry.path, entry.source);
                        }
                        if report.ignored.len() > HUMAN_PREVIEW_LIMIT {
                            println!(
                                "  ... and {} more ignored entry(s)",
                                report.ignored.len() - HUMAN_PREVIEW_LIMIT
                            );
                        }
                    }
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

    let loaded = load_manifest_files(&dir)?;
    if !loaded.has_recipe && !loaded.has_cloud {
        return Err(ValidateError::ManifestNotFound(dir));
    }
    if let Some(ref raw_format) = loaded.step_list_header {
        check_raw_format_major(raw_format)?;
    }

    let manifests =
        validate_recipe_manifests(&loaded.files).map_err(ValidateError::ManifestInvalid)?;

    // Dispatch step-list validation across the dedicated seam when `entry = "steps.json"`.
    let step_list = if let Some(cloud) = manifests.cloud.as_ref()
        && is_step_list(cloud)
    {
        Some(validate_step_list(&dir, cloud)?)
    } else {
        None
    };

    // Walk directory under `.goodfetchignore` + `ALWAYS_IGNORED` (ignoring `.gitignore`) and compute `#1664` digest.
    let owned_files = collect_directory_files(&dir)?;
    let ignored = collect_ignored_preview(&dir)?;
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
        ignored_count: ignored.len(),
        ignored,
        has_input_schema: loaded.has_input_schema,
        datasets,
        field_rule_count,
        step_list,
        warnings,
    })
}

/// Directory-pruned ignore-rule preview matching `goodfetch_core::ignore` exactly.
/// Never descends into ignored directories so symlinks inside ignored trees never cause errors.
fn collect_ignored_preview(root: &Path) -> Result<Vec<IgnoredEntry>, WalkError> {
    let mut ignore_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut ignored = Vec::new();
    walk_ignored_pruned(root, "", &mut ignore_files, &mut ignored)?;
    ignored.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    Ok(ignored)
}

fn walk_ignored_pruned(
    dir_on_disk: &Path,
    rel_dir: &str,
    ignore_files: &mut BTreeMap<String, Vec<u8>>,
    out: &mut Vec<IgnoredEntry>,
) -> Result<(), WalkError> {
    let ignore_path_on_disk = dir_on_disk.join(RECIPE_IGNORE_FILE);
    if let Ok(meta) = fs::symlink_metadata(&ignore_path_on_disk)
        && meta.file_type().is_file()
    {
        let ignore_rel = join_rel(rel_dir, RECIPE_IGNORE_FILE);
        let bytes = fs::read(&ignore_path_on_disk).map_err(|source| WalkError::Io {
            path: ignore_rel.clone(),
            source,
        })?;
        ignore_files.insert(ignore_rel, bytes);
    }

    let read_dir = fs::read_dir(dir_on_disk).map_err(|source| WalkError::Io {
        path: if rel_dir.is_empty() {
            ".".to_owned()
        } else {
            rel_dir.to_owned()
        },
        source,
    })?;

    let mut children = Vec::new();
    for item in read_dir {
        let entry = item.map_err(|source| WalkError::Io {
            path: rel_dir.to_owned(),
            source,
        })?;
        let os_name = entry.file_name();
        let Some(name) = os_name.to_str() else {
            return Err(WalkError::InvalidUtf8 {
                path: entry.path().to_string_lossy().into_owned(),
            });
        };
        let rel_path = join_rel(rel_dir, name);
        let ft = entry.file_type().map_err(|source| WalkError::Io {
            path: rel_path.clone(),
            source,
        })?;
        children.push((rel_path, entry.path(), ft));
    }
    children.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

    // Build probe paths so `select_recipe_package_files` evaluates both dir-only and file rules
    // using the canonical ignore engine without duplicating glob logic.
    struct ChildProbe {
        rel_path: String,
        full_path: PathBuf,
        is_dir: bool,
        is_symlink: bool,
        file_probe: String,
        dir_probe: String,
    }

    let probes: Vec<ChildProbe> = children
        .into_iter()
        .map(|(rel_path, full_path, ft)| {
            let dir_probe = format!("{rel_path}/__goodfetch_probe__");
            ChildProbe {
                file_probe: rel_path.clone(),
                dir_probe,
                rel_path,
                full_path,
                is_dir: ft.is_dir(),
                is_symlink: ft.is_symlink(),
            }
        })
        .collect();

    if probes.is_empty() {
        return Ok(());
    }

    // Evaluate all direct children in two passes inside an inner scope so borrows on `probes` and
    // `ignore_files` end before recursing into non-ignored subdirectories.
    let subdirs_to_recurse: Vec<(PathBuf, String)> = {
        let mut always_inputs: Vec<DigestInputFile<'_>> = Vec::with_capacity(probes.len() * 2);
        for p in &probes {
            if p.is_dir {
                always_inputs.push(DigestInputFile {
                    path: &p.dir_probe,
                    bytes: &[],
                });
            } else if p.is_symlink {
                always_inputs.push(DigestInputFile {
                    path: &p.file_probe,
                    bytes: &[],
                });
                always_inputs.push(DigestInputFile {
                    path: &p.dir_probe,
                    bytes: &[],
                });
            } else {
                always_inputs.push(DigestInputFile {
                    path: &p.file_probe,
                    bytes: &[],
                });
            }
        }
        let kept_always: HashSet<&str> = select_recipe_package_files(&always_inputs)
            .into_iter()
            .map(|f| f.path)
            .collect();

        let mut full_inputs: Vec<DigestInputFile<'_>> =
            Vec::with_capacity(ignore_files.len() + always_inputs.len());
        for (ig_path, ig_bytes) in ignore_files.iter() {
            full_inputs.push(DigestInputFile {
                path: ig_path.as_str(),
                bytes: ig_bytes.as_slice(),
            });
        }
        for input in &always_inputs {
            if !ignore_files.contains_key(input.path) {
                full_inputs.push(*input);
            }
        }
        let kept_full: HashSet<&str> = select_recipe_package_files(&full_inputs)
            .into_iter()
            .map(|f| f.path)
            .collect();

        let mut next_dirs = Vec::new();
        for p in &probes {
            let ignored_by_always = if p.is_dir {
                !kept_always.contains(p.dir_probe.as_str())
            } else if p.is_symlink {
                !kept_always.contains(p.file_probe.as_str())
                    || !kept_always.contains(p.dir_probe.as_str())
            } else {
                !kept_always.contains(p.file_probe.as_str())
            };

            if ignored_by_always {
                out.push(IgnoredEntry {
                    path: if p.is_dir {
                        format!("{}/", p.rel_path)
                    } else {
                        p.rel_path.clone()
                    },
                    source: "always_ignored".to_owned(),
                });
                continue;
            }

            let ignored_by_file = if p.is_dir {
                !kept_full.contains(p.dir_probe.as_str())
            } else if p.is_symlink {
                !kept_full.contains(p.file_probe.as_str())
                    || !kept_full.contains(p.dir_probe.as_str())
            } else {
                !kept_full.contains(p.file_probe.as_str())
            };

            if ignored_by_file {
                out.push(IgnoredEntry {
                    path: if p.is_dir {
                        format!("{}/", p.rel_path)
                    } else {
                        p.rel_path.clone()
                    },
                    source: RECIPE_IGNORE_FILE.to_owned(),
                });
                continue;
            }

            if p.is_dir {
                next_dirs.push((p.full_path.clone(), p.rel_path.clone()));
            }
        }
        next_dirs
    };

    for (sub_full, sub_rel) in subdirs_to_recurse {
        walk_ignored_pruned(&sub_full, &sub_rel, ignore_files, out)?;
    }

    Ok(())
}

fn join_rel(rel_dir: &str, name: &str) -> String {
    if rel_dir.is_empty() {
        name.to_owned()
    } else {
        format!("{rel_dir}/{name}")
    }
}
