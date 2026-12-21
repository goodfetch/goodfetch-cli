#![forbid(unsafe_code)]

//! Reproducible mirror & parity checker for third-party MIT-0 Starters embedded in
//! `goodfetch-local` (`crates/goodfetch-local/starters/`).
//!
//! Usage:
//!   cargo run -p goodfetch-local --example sync_starters -- --source /path/to/starters [--check]

use std::collections::BTreeSet;
use std::env;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use goodfetch_core::digest::{DigestInputFile, recipe_tree_digest};
use goodfetch_core::ignore::{OwnedPackageFile, collect_directory_files};
use goodfetch_local::init::available_starters;
use serde::{Deserialize, Serialize};

const IGNORED_SOURCE_DIRS: [&str; 7] = [
    ".git",
    ".pytest_cache",
    ".tmp",
    ".venv",
    "__pycache__",
    "node_modules",
    "storage",
];
const IGNORED_SOURCE_FILES: [&str; 1] = [".DS_Store"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StartersSyncManifest {
    schema_version: u32,
    source_commit: String,
    license: String,
    starters: Vec<StarterSyncEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StarterSyncEntry {
    language: String,
    name: String,
    file_count: usize,
    digest: String,
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut source: Option<PathBuf> = None;
    let mut check_only = false;
    let mut args = env::args().skip(1);

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--source" => {
                let value = args.next().ok_or("missing path argument after --source")?;
                source = Some(PathBuf::from(value));
            }
            "--check" => {
                check_only = true;
            }
            "--help" | "-h" => {
                println!(
                    "Usage: cargo run -p goodfetch-local --example sync_starters -- --source <starters-repo-dir> [--check]"
                );
                return Ok(());
            }
            other => {
                return Err(format!("unknown argument `{other}`").into());
            }
        }
    }

    let source_root = source.ok_or(
        "missing required `--source <starters-repo-dir>` argument (pass --help for usage)",
    )?;
    if !source_root.is_dir() {
        return Err(format!("source directory does not exist: {}", source_root.display()).into());
    }

    let dest_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("starters");
    let source_commit = git_head_sha(&source_root)?;
    let source_license_bytes = read_lf_file(&source_root.join("LICENSE"))?;

    let mut pairs: BTreeSet<(String, String)> = BTreeSet::new();
    for starter in available_starters().iter().filter(|s| !s.uses_engine) {
        for &lang in starter.languages {
            pairs.insert((lang.to_owned(), starter.name.to_owned()));
        }
    }

    let mut entries = Vec::with_capacity(pairs.len());
    let mut collected_trees: Vec<(String, String, Vec<OwnedPackageFile>)> =
        Vec::with_capacity(pairs.len());

    for (language, name) in &pairs {
        let starter_src = source_root.join("starters").join(language).join(name);
        if !starter_src.is_dir() {
            return Err(format!(
                "missing starter directory in source repo: {}",
                starter_src.display()
            )
            .into());
        }
        let files = collect_source_starter_files(&starter_src)?;
        let digest_inputs: Vec<DigestInputFile<'_>> = files
            .iter()
            .map(|file| DigestInputFile {
                path: file.path.as_str(),
                bytes: file.bytes.as_slice(),
            })
            .collect();
        let tree_digest = recipe_tree_digest(&digest_inputs, true)?;
        if tree_digest.files.len() != files.len() {
            return Err(format!(
                "starter `{language}/{name}` contains ignored files that would not survive packaging ({} collected vs {} selected)",
                files.len(),
                tree_digest.files.len()
            )
            .into());
        }
        entries.push(StarterSyncEntry {
            language: language.clone(),
            name: name.clone(),
            file_count: files.len(),
            digest: tree_digest.digest,
        });
        collected_trees.push((language.clone(), name.clone(), files));
    }

    let expected_manifest = StartersSyncManifest {
        schema_version: 1,
        source_commit,
        license: "MIT-0".to_owned(),
        starters: entries,
    };
    let expected_manifest_json = format!("{}\n", serde_json::to_string_pretty(&expected_manifest)?);

    if check_only {
        verify_mirror(
            &dest_root,
            &source_license_bytes,
            &expected_manifest,
            &collected_trees,
        )?;
        println!(
            "sync_starters: OK ({} starters at {} match byte-for-byte)",
            expected_manifest.starters.len(),
            &expected_manifest.source_commit[..8]
        );
        return Ok(());
    }

    write_mirror(
        &dest_root,
        &source_license_bytes,
        &expected_manifest_json,
        &collected_trees,
    )?;
    println!(
        "sync_starters: mirrored {} starters from {} into {}",
        expected_manifest.starters.len(),
        &expected_manifest.source_commit[..8],
        dest_root.display()
    );
    Ok(())
}

fn git_head_sha(repo_root: &Path) -> Result<String, Box<dyn Error>> {
    let output = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(repo_root)
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "git rev-parse HEAD failed in {}: {}",
            repo_root.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        )
        .into());
    }
    let sha = String::from_utf8(output.stdout)?.trim().to_owned();
    if sha.len() != 40 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("unexpected git HEAD commit SHA `{sha}`").into());
    }
    Ok(sha)
}

fn read_lf_file(path: &Path) -> Result<Vec<u8>, Box<dyn Error>> {
    let bytes = fs::read(path)?;
    if bytes.contains(&b'\r') {
        return Err(format!(
            "file `{}` contains CR (\\r); normalize to LF before mirroring",
            path.display()
        )
        .into());
    }
    Ok(bytes)
}

fn collect_source_starter_files(root: &Path) -> Result<Vec<OwnedPackageFile>, Box<dyn Error>> {
    let mut out = Vec::new();
    walk_source_dir(root, "", &mut out)?;
    out.sort_by(|left, right| left.path.as_bytes().cmp(right.path.as_bytes()));
    Ok(out)
}

fn walk_source_dir(
    dir: &Path,
    prefix: &str,
    out: &mut Vec<OwnedPackageFile>,
) -> Result<(), Box<dyn Error>> {
    let mut entries = Vec::new();
    for entry_res in fs::read_dir(dir)? {
        entries.push(entry_res?);
    }
    entries.sort_by_key(|entry| entry.file_name());

    for entry in entries {
        let os_name = entry.file_name();
        let name = os_name
            .to_str()
            .ok_or_else(|| format!("non-UTF-8 path inside {}", dir.display()))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        let ft = meta.file_type();
        let rel = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };

        if ft.is_symlink() {
            return Err(format!("symbolic link `{rel}` is not allowed in a Starter").into());
        }
        if ft.is_dir() {
            if IGNORED_SOURCE_DIRS.contains(&name) {
                continue;
            }
            walk_source_dir(&path, &rel, out)?;
        } else if ft.is_file() {
            if IGNORED_SOURCE_FILES.contains(&name) {
                continue;
            }
            let bytes = read_lf_file(&path)?;
            out.push(OwnedPackageFile { path: rel, bytes });
        } else {
            return Err(format!("unsupported special file `{rel}` in Starter").into());
        }
    }
    Ok(())
}

fn verify_mirror(
    dest_root: &Path,
    expected_license: &[u8],
    expected_manifest: &StartersSyncManifest,
    expected_trees: &[(String, String, Vec<OwnedPackageFile>)],
) -> Result<(), Box<dyn Error>> {
    let actual_license = fs::read(dest_root.join("LICENSE"))?;
    if actual_license != expected_license {
        return Err("mirrored starters/LICENSE differs from source LICENSE".into());
    }

    let manifest_raw = fs::read_to_string(dest_root.join("STARTERS_SYNC.json"))?;
    let actual_manifest: StartersSyncManifest = serde_json::from_str(&manifest_raw)?;
    if actual_manifest != *expected_manifest {
        return Err(format!(
            "STARTERS_SYNC.json is out of date (mirror commit {} vs source commit {})",
            actual_manifest.source_commit, expected_manifest.source_commit
        )
        .into());
    }

    for (language, name, expected_files) in expected_trees {
        let dest_dir = dest_root.join(language).join(name);
        if !dest_dir.is_dir() {
            return Err(
                format!("missing mirrored starter directory {}", dest_dir.display()).into(),
            );
        }
        let actual_files = collect_directory_files(&dest_dir)?;
        if actual_files != *expected_files {
            return Err(
                format!("mirrored files for `{language}/{name}` differ from source").into(),
            );
        }
    }

    Ok(())
}

fn write_mirror(
    dest_root: &Path,
    license_bytes: &[u8],
    manifest_json: &str,
    trees: &[(String, String, Vec<OwnedPackageFile>)],
) -> Result<(), Box<dyn Error>> {
    fs::create_dir_all(dest_root)?;
    for lang in ["python", "typescript"] {
        let lang_dir = dest_root.join(lang);
        if lang_dir.exists() {
            fs::remove_dir_all(&lang_dir)?;
        }
        fs::create_dir_all(&lang_dir)?;
    }

    fs::write(dest_root.join("LICENSE"), license_bytes)?;
    fs::write(dest_root.join("STARTERS_SYNC.json"), manifest_json)?;

    for (language, name, files) in trees {
        let starter_dir = dest_root.join(language).join(name);
        fs::create_dir_all(&starter_dir)?;
        for file in files {
            let out_path = starter_dir.join(&file.path);
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&out_path, &file.bytes)?;
        }
    }

    Ok(())
}
