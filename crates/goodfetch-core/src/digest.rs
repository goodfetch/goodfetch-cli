use std::fmt::Write as _;

use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::ignore::select_recipe_package_files;
use crate::paths::{PathRefusal, check_distinct_portable_paths, validate_portable_path};

const FILE_KIND_BYTE: u8 = b'f';
const NUL_BYTE: u8 = 0x00;
const NEWLINE_BYTE: u8 = b'\n';

/// One borrowed `(path, bytes)` entry fed into `#1664` package selection and tree digesting.
#[derive(Debug, Clone, Copy)]
pub struct DigestInputFile<'a> {
    pub path: &'a str,
    pub bytes: &'a [u8],
}

/// One validated, NFC-normalized selected package file in UTF-8 byte order.
#[derive(Debug, Clone)]
pub struct SelectedPackageFile<'a> {
    pub path: String,
    pub bytes: &'a [u8],
}

/// Result of computing a Recipe package's `#1664` tree digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipeTreeDigest {
    /// `sha256:` followed by 64 lowercase hexadecimal digits.
    pub digest: String,
    /// Lowercase 64-char hex portion without the `sha256:` prefix.
    pub digest_hex: String,
    /// Selected package file paths in Unicode NFC, sorted by raw UTF-8 bytes.
    pub files: Vec<String>,
}

/// Refusal when a Recipe package has no portable `#1664` tree digest (`recipe_invalid`).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{code}: `{path}`: {reason}")]
pub struct RecipeDigestError {
    pub code: &'static str,
    pub path: String,
    pub reason: String,
}

impl From<PathRefusal> for RecipeDigestError {
    fn from(value: PathRefusal) -> Self {
        match value {
            PathRefusal::OutsideFolder { path, reason } => Self {
                code: "recipe_invalid",
                path,
                reason,
            },
            PathRefusal::NonPortable { path, reason } => Self {
                code: "recipe_invalid",
                path,
                reason,
            },
            PathRefusal::Collision { path } => Self {
                code: "recipe_invalid",
                path,
                reason: "another path of the package is the same in Unicode NFC, or differs from it only in case".to_owned(),
            },
        }
    }
}

/// Validates, NFC-normalizes, and sorts selected Recipe package files in raw UTF-8 byte order,
/// optionally applying `ALWAYS_IGNORED` and `.goodfetchignore` first.
pub fn prepare_recipe_package_files<'a>(
    files: &[DigestInputFile<'a>],
    apply_ignore: bool,
) -> Result<Vec<SelectedPackageFile<'a>>, RecipeDigestError> {
    let candidates = if apply_ignore {
        select_recipe_package_files(files)
    } else {
        files.to_vec()
    };

    let mut prepared: Vec<SelectedPackageFile<'a>> = Vec::with_capacity(candidates.len());
    let mut nfc_paths: Vec<String> = Vec::with_capacity(candidates.len());
    for entry in candidates {
        let canonical = validate_portable_path(entry.path)?;
        nfc_paths.push(canonical.clone());
        prepared.push(SelectedPackageFile {
            path: canonical,
            bytes: entry.bytes,
        });
    }
    prepared.sort_by(|left, right| left.path.as_bytes().cmp(right.path.as_bytes()));
    check_distinct_portable_paths(&nfc_paths)?;
    Ok(prepared)
}

/// Computes the canonical `#1664` file-by-file SHA-256 tree digest over already-prepared
/// (validated, NFC-normalized, UTF-8 byte-ordered) package files.
///
/// Preimage for each selected file in raw UTF-8 byte order of its NFC path:
/// `<path>\0f\0<32-byte raw SHA-256 of file bytes>\n`.
pub fn recipe_tree_digest_prepared(prepared: &[SelectedPackageFile<'_>]) -> RecipeTreeDigest {
    let mut tree_hasher = Sha256::new();
    let mut paths = Vec::with_capacity(prepared.len());

    for entry in prepared {
        let file_hash = Sha256::digest(entry.bytes);
        tree_hasher.update(entry.path.as_bytes());
        tree_hasher.update([NUL_BYTE, FILE_KIND_BYTE, NUL_BYTE]);
        tree_hasher.update(file_hash);
        tree_hasher.update([NEWLINE_BYTE]);
        paths.push(entry.path.clone());
    }

    let final_hash = tree_hasher.finalize();
    let digest_hex = encode_hex(&final_hash);
    let digest = format!("sha256:{digest_hex}");
    RecipeTreeDigest {
        digest,
        digest_hex,
        files: paths,
    }
}

/// Computes the canonical `#1664` file-by-file SHA-256 tree digest over `files`.
pub fn recipe_tree_digest(
    files: &[DigestInputFile<'_>],
    apply_ignore: bool,
) -> Result<RecipeTreeDigest, RecipeDigestError> {
    let prepared = prepare_recipe_package_files(files, apply_ignore)?;
    Ok(recipe_tree_digest_prepared(&prepared))
}

/// Computes a lowercase 64-char SHA-256 hex digest of raw bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    encode_hex(&digest)
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}
