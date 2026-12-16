use std::fs;
use std::io;
use std::path::Path;

use miniz_oxide::deflate::compress_to_vec;
use miniz_oxide::inflate::{TINFLStatus, decompress_to_vec_with_limit};
use thiserror::Error;

use crate::digest::DigestInputFile;
use crate::ignore::is_git_metadata_path;
use crate::paths::{PathRefusal, check_distinct_portable_paths, validate_portable_path};

/// Maximum compressed archive size accepted (50 MB).
pub const MAX_COMPRESSED_ARCHIVE_BYTES: u64 = 50_000_000;

/// Maximum unpacked byte total accepted in a Recipe version archive (250 MiB).
pub const MAX_UNPACKED_ARCHIVE_BYTES: u64 = 250 * 1024 * 1024;

/// Maximum file count accepted in a Recipe version archive.
pub const MAX_ARCHIVE_FILES: usize = 10_000;

const LOCAL_HEADER_SIG: u32 = 0x0403_4b50;
const CENTRAL_HEADER_SIG: u32 = 0x0201_4b50;
const EOCD_SIG: u32 = 0x0605_4b50;

const FLAG_ENCRYPTED: u16 = 0x0001;
const FLAG_UTF8: u16 = 0x0800;
const METHOD_STORED: u16 = 0;
const METHOD_DEFLATED: u16 = 8;

const DOS_DATE_1980_01_01: u16 = (1 << 5) | 1;
const DOS_TIME_00_00: u16 = 0;
const VERSION_NEEDED_DEFLATED: u16 = 20;
const VERSION_MADE_BY_UNIX: u16 = (3 << 8) | 20;
const UNIX_FILE_MODE: u32 = 0o100_644 << 16;

const UNIX_TYPE_MASK: u32 = 0o170_000;
const UNIX_TYPE_SYMLINK: u32 = 0o120_000;
const UNIX_TYPE_REGULAR: u32 = 0o100_000;
const UNIX_TYPE_DIR: u32 = 0o040_000;

/// One validated, binary-preserving file decoded from an untrusted ZIP archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedArchiveFile {
    pub path: String,
    pub bytes: Vec<u8>,
}

/// Structured refusal for untrusted archive packing or extraction.
#[derive(Debug, Error)]
pub enum ArchiveError {
    #[error("archive is not a valid ZIP: {0}")]
    NotAnArchive(String),
    #[error("archive exceeds size limit ({size_bytes} bytes > {limit_bytes} bytes)")]
    TooLarge { size_bytes: u64, limit_bytes: u64 },
    #[error("archive contains more than {max_files} files")]
    TooManyFiles { max_files: usize },
    #[error("archive entry `{path}` leaves its folder: {reason}")]
    OutsideFolder { path: String, reason: String },
    #[error("archive entry `{path}` is a symbolic link or special file, which is refused")]
    SymbolicLink { path: String },
    #[error("archive entry `{path}` targets forbidden `.git` metadata")]
    ForbiddenGitPath { path: String },
    #[error("archive entry `{path}` has an invalid path: {reason}")]
    InvalidPath { path: String, reason: String },
    #[error("archive entry `{path}` collides in Unicode NFC or case with another entry")]
    PathCollision { path: String },
    #[error("archive entry `{path}` is encrypted")]
    Encrypted { path: String },
    #[error("archive entry `{path}` uses unsupported compression method {method}")]
    UnsupportedCompression { path: String, method: u16 },
    #[error("archive entry `{path}` is damaged: {reason}")]
    Corrupt { path: String, reason: String },
    #[error("expected archive entry `{path}` was not found")]
    MissingEntry { path: String },
    #[error("filesystem error while extracting `{path}`: {source}")]
    Io {
        path: String,
        #[source]
        source: io::Error,
    },
}

impl From<PathRefusal> for ArchiveError {
    fn from(value: PathRefusal) -> Self {
        match value {
            PathRefusal::OutsideFolder { path, reason } => Self::OutsideFolder { path, reason },
            PathRefusal::NonPortable { path, reason } => Self::InvalidPath { path, reason },
            PathRefusal::Collision { path } => Self::PathCollision { path },
        }
    }
}

/// Standard IEEE 802.3 CRC-32 used by ZIP headers.
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff_u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xedb8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn check_raw_entry_bounds(raw_name: &str) -> Result<(), ArchiveError> {
    if raw_name.starts_with('/') {
        return Err(ArchiveError::OutsideFolder {
            path: raw_name.to_owned(),
            reason: "path must be relative, not absolute".to_owned(),
        });
    }
    if raw_name.contains('\\') || raw_name.contains('\0') {
        return Err(ArchiveError::OutsideFolder {
            path: raw_name.to_owned(),
            reason: "path must not contain backslashes or NUL bytes".to_owned(),
        });
    }
    let body = raw_name.strip_suffix('/').unwrap_or(raw_name);
    if !body.is_empty() {
        for segment in body.split('/') {
            if segment.is_empty() || segment == "." || segment == ".." {
                return Err(ArchiveError::OutsideFolder {
                    path: raw_name.to_owned(),
                    reason: "path has an empty, `.` or `..` segment".to_owned(),
                });
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ZipCompressionMethod {
    Stored,
    Deflated,
}

impl ZipCompressionMethod {
    fn from_raw(raw: u16, path: &str) -> Result<Self, ArchiveError> {
        match raw {
            METHOD_STORED => Ok(Self::Stored),
            METHOD_DEFLATED => Ok(Self::Deflated),
            method => Err(ArchiveError::UnsupportedCompression {
                path: path.to_owned(),
                method,
            }),
        }
    }
}

struct CentralEntry {
    canonical_path: String,
    method: ZipCompressionMethod,
    crc: u32,
    compressed_size: usize,
    uncompressed_size: usize,
    local_offset: usize,
}

/// Writes the canonical, deterministic, binary-preserving deflated ZIP for Recipe version uploads:
/// - Root-relative Unicode NFC paths sorted in raw UTF-8 byte order (no wrapper folder)
/// - Every entry compressed with raw deflate (method 8), fixed DOS timestamp (`1980-01-01 00:00`),
///   UTF-8 flag (`0x0800`), Unix `-rw-r--r--` mode (`0o100644`), zero extra fields or comments
/// - Enforces `MAX_ARCHIVE_FILES` (10,000), `MAX_UNPACKED_ARCHIVE_BYTES` (250 MiB), and
///   `max_compressed_bytes` (default 50 MB).
pub fn write_version_archive(
    files: &[DigestInputFile<'_>],
    max_compressed_bytes: u64,
) -> Result<Vec<u8>, ArchiveError> {
    if files.len() > MAX_ARCHIVE_FILES || files.len() >= usize::from(u16::MAX) {
        return Err(ArchiveError::TooManyFiles {
            max_files: MAX_ARCHIVE_FILES,
        });
    }

    let mut validated: Vec<(String, &[u8])> = Vec::with_capacity(files.len());
    let mut unpacked_total: u64 = 0;
    for file in files {
        let canonical = validate_portable_path(file.path)?;
        if is_git_metadata_path(&canonical) {
            return Err(ArchiveError::ForbiddenGitPath { path: canonical });
        }
        let raw_len = u64::try_from(file.bytes.len()).unwrap_or(u64::MAX);
        unpacked_total = unpacked_total.saturating_add(raw_len);
        if unpacked_total > MAX_UNPACKED_ARCHIVE_BYTES {
            return Err(ArchiveError::TooLarge {
                size_bytes: unpacked_total,
                limit_bytes: MAX_UNPACKED_ARCHIVE_BYTES,
            });
        }
        validated.push((canonical, file.bytes));
    }
    check_distinct_portable_paths(validated.iter().map(|(path, _)| path.as_str()))?;
    validated.sort_by(|left, right| left.0.as_bytes().cmp(right.0.as_bytes()));

    struct PreparedEntry {
        name: Vec<u8>,
        name_len: u16,
        crc: u32,
        packed_len: u32,
        uncompressed_size: u32,
        local_offset: u32,
    }

    let mut prepared = Vec::with_capacity(validated.len());
    let mut out = Vec::new();
    for (path, raw) in validated {
        let uncompressed_size = u32::try_from(raw.len()).map_err(|_| ArchiveError::TooLarge {
            size_bytes: u64::try_from(raw.len()).unwrap_or(u64::MAX),
            limit_bytes: MAX_UNPACKED_ARCHIVE_BYTES,
        })?;
        let crc = crc32(raw);
        let packed = compress_to_vec(raw, 6);
        let packed_len = u32::try_from(packed.len()).map_err(|_| ArchiveError::TooLarge {
            size_bytes: u64::try_from(packed.len()).unwrap_or(u64::MAX),
            limit_bytes: max_compressed_bytes,
        })?;
        let full_name = path.into_bytes();
        let name_len = u16::try_from(full_name.len()).map_err(|_| ArchiveError::InvalidPath {
            path: String::from_utf8_lossy(&full_name).into_owned(),
            reason: "archive entry path exceeds ZIP 16-bit name length".to_owned(),
        })?;
        let local_offset = u32::try_from(out.len()).map_err(|_| ArchiveError::TooLarge {
            size_bytes: u64::try_from(out.len()).unwrap_or(u64::MAX),
            limit_bytes: max_compressed_bytes,
        })?;

        out.extend_from_slice(&LOCAL_HEADER_SIG.to_le_bytes());
        out.extend_from_slice(&VERSION_NEEDED_DEFLATED.to_le_bytes());
        out.extend_from_slice(&FLAG_UTF8.to_le_bytes());
        out.extend_from_slice(&METHOD_DEFLATED.to_le_bytes());
        out.extend_from_slice(&DOS_TIME_00_00.to_le_bytes());
        out.extend_from_slice(&DOS_DATE_1980_01_01.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&packed_len.to_le_bytes());
        out.extend_from_slice(&uncompressed_size.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&full_name);
        out.extend_from_slice(&packed);

        prepared.push(PreparedEntry {
            name: full_name,
            name_len,
            crc,
            packed_len,
            uncompressed_size,
            local_offset,
        });
    }

    let central_start = u32::try_from(out.len()).map_err(|_| ArchiveError::TooLarge {
        size_bytes: u64::try_from(out.len()).unwrap_or(u64::MAX),
        limit_bytes: max_compressed_bytes,
    })?;
    for entry in &prepared {
        out.extend_from_slice(&CENTRAL_HEADER_SIG.to_le_bytes());
        out.extend_from_slice(&VERSION_MADE_BY_UNIX.to_le_bytes());
        out.extend_from_slice(&VERSION_NEEDED_DEFLATED.to_le_bytes());
        out.extend_from_slice(&FLAG_UTF8.to_le_bytes());
        out.extend_from_slice(&METHOD_DEFLATED.to_le_bytes());
        out.extend_from_slice(&DOS_TIME_00_00.to_le_bytes());
        out.extend_from_slice(&DOS_DATE_1980_01_01.to_le_bytes());
        out.extend_from_slice(&entry.crc.to_le_bytes());
        out.extend_from_slice(&entry.packed_len.to_le_bytes());
        out.extend_from_slice(&entry.uncompressed_size.to_le_bytes());
        out.extend_from_slice(&entry.name_len.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&UNIX_FILE_MODE.to_le_bytes());
        out.extend_from_slice(&entry.local_offset.to_le_bytes());
        out.extend_from_slice(&entry.name);
    }
    let central_end = u32::try_from(out.len()).map_err(|_| ArchiveError::TooLarge {
        size_bytes: u64::try_from(out.len()).unwrap_or(u64::MAX),
        limit_bytes: max_compressed_bytes,
    })?;
    let central_size = central_end - central_start;
    let count = u16::try_from(prepared.len()).unwrap_or(0);

    out.extend_from_slice(&EOCD_SIG.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&central_size.to_le_bytes());
    out.extend_from_slice(&central_start.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());

    let compressed_len = u64::try_from(out.len()).unwrap_or(u64::MAX);
    if compressed_len > max_compressed_bytes {
        return Err(ArchiveError::TooLarge {
            size_bytes: compressed_len,
            limit_bytes: max_compressed_bytes,
        });
    }

    Ok(out)
}

/// Validates and decodes an untrusted root-relative ZIP archive in memory, enforcing compressed
/// and unpacked byte bounds, `MAX_ARCHIVE_FILES`, zero symlinks, zero `.git/` entries, `#1664`
/// path portability/distinctness, and binary-safe CRC-32 verification.
pub fn read_version_archive(
    archive: &[u8],
    max_compressed_bytes: u64,
    max_unpacked_bytes: u64,
) -> Result<Vec<ExtractedArchiveFile>, ArchiveError> {
    let archive_len_u64 = u64::try_from(archive.len()).unwrap_or(u64::MAX);
    if archive_len_u64 > max_compressed_bytes {
        return Err(ArchiveError::TooLarge {
            size_bytes: archive_len_u64,
            limit_bytes: max_compressed_bytes,
        });
    }
    if archive.len() < 22 {
        return Err(ArchiveError::NotAnArchive(
            "input is shorter than a ZIP end-of-central-directory record".to_owned(),
        ));
    }

    let min_eocd = archive.len().saturating_sub(22 + usize::from(u16::MAX));
    let mut eocd_offset = None;
    for at in (min_eocd..=archive.len() - 22).rev() {
        if read_u32_le(archive, at) == Some(EOCD_SIG) {
            let comment_len = usize::from(read_u16_le(archive, at + 20).unwrap_or(0));
            if at + 22 + comment_len == archive.len() {
                eocd_offset = Some(at);
                break;
            }
        }
    }
    let eocd = eocd_offset
        .ok_or_else(|| ArchiveError::NotAnArchive("missing end of central directory".to_owned()))?;

    let disk_num = read_u16_le(archive, eocd + 4).unwrap_or(0);
    let cd_disk = read_u16_le(archive, eocd + 6).unwrap_or(0);
    let entries_on_disk = read_u16_le(archive, eocd + 8).unwrap_or(0);
    let total_entries = read_u16_le(archive, eocd + 10).unwrap_or(0);
    let cd_size = read_u32_le(archive, eocd + 12).unwrap_or(0);
    let cd_offset = read_u32_le(archive, eocd + 16).unwrap_or(0);

    if disk_num != 0 || cd_disk != 0 || entries_on_disk != total_entries {
        return Err(ArchiveError::NotAnArchive(
            "multi-disk ZIP archives are not supported".to_owned(),
        ));
    }
    if total_entries == u16::MAX || cd_size == u32::MAX || cd_offset == u32::MAX {
        return Err(ArchiveError::TooLarge {
            size_bytes: archive_len_u64,
            limit_bytes: max_compressed_bytes,
        });
    }

    let cd_start = usize::try_from(cd_offset)
        .map_err(|_| ArchiveError::NotAnArchive("central directory offset overflow".to_owned()))?;
    let cd_len = usize::try_from(cd_size)
        .map_err(|_| ArchiveError::NotAnArchive("central directory size overflow".to_owned()))?;
    let cd_end = cd_start.checked_add(cd_len).ok_or_else(|| {
        ArchiveError::NotAnArchive("central directory bounds overflow".to_owned())
    })?;
    if cd_end > eocd {
        return Err(ArchiveError::NotAnArchive(
            "central directory extends past EOCD".to_owned(),
        ));
    }

    let mut at = cd_start;
    let mut entries = Vec::with_capacity(usize::from(total_entries).min(MAX_ARCHIVE_FILES));
    for _ in 0..total_entries {
        if at.checked_add(46).is_none_or(|end| end > cd_end)
            || read_u32_le(archive, at) != Some(CENTRAL_HEADER_SIG)
        {
            return Err(ArchiveError::NotAnArchive(
                "malformed central directory header".to_owned(),
            ));
        }
        let version_made_by = read_u16_le(archive, at + 4).unwrap_or(0);
        let flags = read_u16_le(archive, at + 8).unwrap_or(0);
        let method = read_u16_le(archive, at + 10).unwrap_or(0);
        let crc = read_u32_le(archive, at + 16).unwrap_or(0);
        let compressed_size_u32 = read_u32_le(archive, at + 20).unwrap_or(0);
        let uncompressed_size_u32 = read_u32_le(archive, at + 24).unwrap_or(0);
        let name_len = usize::from(read_u16_le(archive, at + 28).unwrap_or(0));
        let extra_len = usize::from(read_u16_le(archive, at + 30).unwrap_or(0));
        let comment_len = usize::from(read_u16_le(archive, at + 32).unwrap_or(0));
        let external_attr = read_u32_le(archive, at + 38).unwrap_or(0);
        let local_offset_u32 = read_u32_le(archive, at + 42).unwrap_or(0);

        let name_start = at + 46;
        let name_end = name_start
            .checked_add(name_len)
            .ok_or_else(|| ArchiveError::NotAnArchive("entry name overflow".to_owned()))?;
        let next = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
            .ok_or_else(|| ArchiveError::NotAnArchive("entry header overflow".to_owned()))?;
        if next > cd_end {
            return Err(ArchiveError::NotAnArchive(
                "entry header extends past central directory".to_owned(),
            ));
        }

        let name_bytes = &archive[name_start..name_end];
        let raw_name = std::str::from_utf8(name_bytes)
            .map_err(|_| ArchiveError::NotAnArchive("entry name is not valid UTF-8".to_owned()))?
            .to_owned();

        let made_by_os = version_made_by >> 8;
        let unix_mode = (external_attr >> 16) & UNIX_TYPE_MASK;
        if unix_mode == UNIX_TYPE_SYMLINK {
            return Err(ArchiveError::SymbolicLink { path: raw_name });
        }
        if matches!(made_by_os, 3 | 19)
            && unix_mode != 0
            && unix_mode != UNIX_TYPE_REGULAR
            && unix_mode != UNIX_TYPE_DIR
        {
            return Err(ArchiveError::SymbolicLink { path: raw_name });
        }

        check_raw_entry_bounds(&raw_name)?;

        if let Some(dir_path) = raw_name.strip_suffix('/') {
            if !dir_path.is_empty() {
                let canonical = validate_portable_path(dir_path)?;
                if is_git_metadata_path(&canonical) {
                    return Err(ArchiveError::ForbiddenGitPath { path: canonical });
                }
            }
            at = next;
            continue;
        }

        let canonical_path = validate_portable_path(&raw_name)?;
        if is_git_metadata_path(&canonical_path) {
            return Err(ArchiveError::ForbiddenGitPath {
                path: canonical_path,
            });
        }
        if (flags & FLAG_ENCRYPTED) != 0 {
            return Err(ArchiveError::Encrypted {
                path: canonical_path,
            });
        }
        let method = ZipCompressionMethod::from_raw(method, &canonical_path)?;

        let compressed_size = usize::try_from(compressed_size_u32)
            .map_err(|_| ArchiveError::NotAnArchive("compressed size overflow".to_owned()))?;
        let uncompressed_size = usize::try_from(uncompressed_size_u32)
            .map_err(|_| ArchiveError::NotAnArchive("uncompressed size overflow".to_owned()))?;
        let local_offset = usize::try_from(local_offset_u32)
            .map_err(|_| ArchiveError::NotAnArchive("local offset overflow".to_owned()))?;

        entries.push(CentralEntry {
            canonical_path,
            method,
            crc,
            compressed_size,
            uncompressed_size,
            local_offset,
        });
        at = next;
    }

    if entries.len() > MAX_ARCHIVE_FILES {
        return Err(ArchiveError::TooManyFiles {
            max_files: MAX_ARCHIVE_FILES,
        });
    }

    let mut claimed_total_bytes: u64 = 0;
    for entry in &entries {
        let declared = u64::try_from(entry.uncompressed_size).unwrap_or(u64::MAX);
        claimed_total_bytes = claimed_total_bytes.saturating_add(declared);
        if claimed_total_bytes > max_unpacked_bytes {
            return Err(ArchiveError::TooLarge {
                size_bytes: claimed_total_bytes,
                limit_bytes: max_unpacked_bytes,
            });
        }
    }
    check_distinct_portable_paths(entries.iter().map(|entry| entry.canonical_path.as_str()))?;

    let mut unpacked_total: u64 = 0;
    let mut files = Vec::with_capacity(entries.len());
    for entry in entries {
        let path = entry.canonical_path;

        if entry
            .local_offset
            .checked_add(30)
            .is_none_or(|end| end > archive.len())
            || read_u32_le(archive, entry.local_offset) != Some(LOCAL_HEADER_SIG)
        {
            return Err(ArchiveError::Corrupt {
                path,
                reason: "invalid local file header".to_owned(),
            });
        }
        let local_name_len =
            usize::from(read_u16_le(archive, entry.local_offset + 26).unwrap_or(0));
        let local_extra_len =
            usize::from(read_u16_le(archive, entry.local_offset + 28).unwrap_or(0));
        let data_start = entry
            .local_offset
            .checked_add(30)
            .and_then(|v| v.checked_add(local_name_len))
            .and_then(|v| v.checked_add(local_extra_len))
            .ok_or_else(|| ArchiveError::Corrupt {
                path: path.clone(),
                reason: "local header offset overflow".to_owned(),
            })?;
        let data_end = data_start
            .checked_add(entry.compressed_size)
            .ok_or_else(|| ArchiveError::Corrupt {
                path: path.clone(),
                reason: "compressed payload overflow".to_owned(),
            })?;
        if data_end > archive.len() {
            return Err(ArchiveError::Corrupt {
                path,
                reason: "compressed payload truncated".to_owned(),
            });
        }
        let packed = &archive[data_start..data_end];
        let remaining_u64 = max_unpacked_bytes.saturating_sub(unpacked_total);
        let remaining_cap = usize::try_from(remaining_u64).unwrap_or(usize::MAX);

        let unpacked: Vec<u8> = match entry.method {
            ZipCompressionMethod::Stored => {
                if packed.len() > remaining_cap {
                    return Err(ArchiveError::TooLarge {
                        size_bytes: unpacked_total
                            .saturating_add(u64::try_from(packed.len()).unwrap_or(u64::MAX)),
                        limit_bytes: max_unpacked_bytes,
                    });
                }
                if packed.len() != entry.uncompressed_size {
                    return Err(ArchiveError::Corrupt {
                        path,
                        reason: "stored entry size mismatch".to_owned(),
                    });
                }
                packed.to_vec()
            }
            ZipCompressionMethod::Deflated => {
                let bound = remaining_cap.min(entry.uncompressed_size);
                match decompress_to_vec_with_limit(packed, bound) {
                    Ok(data) => data,
                    Err(err) if err.status == TINFLStatus::HasMoreOutput => {
                        if bound == remaining_cap && remaining_cap < entry.uncompressed_size {
                            return Err(ArchiveError::TooLarge {
                                size_bytes: max_unpacked_bytes.saturating_add(1),
                                limit_bytes: max_unpacked_bytes,
                            });
                        }
                        let attempted = unpacked_total
                            .saturating_add(u64::try_from(err.output.len()).unwrap_or(u64::MAX))
                            .saturating_add(1);
                        if attempted > max_unpacked_bytes {
                            return Err(ArchiveError::TooLarge {
                                size_bytes: attempted,
                                limit_bytes: max_unpacked_bytes,
                            });
                        }
                        return Err(ArchiveError::Corrupt {
                            path,
                            reason: "inflated stream exceeds declared size".to_owned(),
                        });
                    }
                    Err(_) => {
                        return Err(ArchiveError::Corrupt {
                            path,
                            reason: "invalid deflate stream".to_owned(),
                        });
                    }
                }
            }
        };

        if unpacked.len() != entry.uncompressed_size {
            return Err(ArchiveError::Corrupt {
                path,
                reason: "unpacked length differs from central directory".to_owned(),
            });
        }
        if crc32(&unpacked) != entry.crc {
            return Err(ArchiveError::Corrupt {
                path,
                reason: "CRC-32 checksum mismatch".to_owned(),
            });
        }
        let entry_len_u64 = u64::try_from(unpacked.len()).unwrap_or(u64::MAX);
        unpacked_total = unpacked_total.saturating_add(entry_len_u64);
        if unpacked_total > max_unpacked_bytes {
            return Err(ArchiveError::TooLarge {
                size_bytes: unpacked_total,
                limit_bytes: max_unpacked_bytes,
            });
        }

        files.push(ExtractedArchiveFile {
            path,
            bytes: unpacked,
        });
    }

    files.sort_by(|left, right| left.path.as_bytes().cmp(right.path.as_bytes()));
    Ok(files)
}

/// Validates an entire ZIP archive BEFORE writing any byte to disk, then extracts all files
/// preserving exact bytes into `dest`. Refuses any pre-existing symlink under `dest`.
pub fn extract_archive_to_dir(
    archive: &[u8],
    dest: &Path,
    max_compressed_bytes: u64,
    max_unpacked_bytes: u64,
) -> Result<Vec<String>, ArchiveError> {
    let files = read_version_archive(archive, max_compressed_bytes, max_unpacked_bytes)?;

    if let Ok(meta) = fs::symlink_metadata(dest)
        && meta.file_type().is_symlink()
    {
        return Err(ArchiveError::SymbolicLink {
            path: dest.display().to_string(),
        });
    }

    // Pre-scan every path component under `dest` before creating directories or writing bytes.
    for file in &files {
        let mut cursor = dest.to_path_buf();
        for segment in file.path.split('/') {
            cursor.push(segment);
            match fs::symlink_metadata(&cursor) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(ArchiveError::SymbolicLink {
                        path: file.path.clone(),
                    });
                }
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => break,
                Err(source) => {
                    return Err(ArchiveError::Io {
                        path: file.path.clone(),
                        source,
                    });
                }
            }
        }
    }

    fs::create_dir_all(dest).map_err(|source| ArchiveError::Io {
        path: dest.display().to_string(),
        source,
    })?;

    let mut written = Vec::with_capacity(files.len());
    for file in files {
        let segments: Vec<&str> = file.path.split('/').collect();
        let mut target = dest.to_path_buf();
        for &dir_segment in &segments[..segments.len().saturating_sub(1)] {
            target.push(dir_segment);
            match fs::symlink_metadata(&target) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(ArchiveError::SymbolicLink {
                        path: file.path.clone(),
                    });
                }
                Ok(meta) if !meta.file_type().is_dir() => {
                    return Err(ArchiveError::Io {
                        path: file.path.clone(),
                        source: io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            "non-directory path conflicts with archive directory",
                        ),
                    });
                }
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    fs::create_dir(&target).map_err(|source| ArchiveError::Io {
                        path: file.path.clone(),
                        source,
                    })?;
                }
                Err(source) => {
                    return Err(ArchiveError::Io {
                        path: file.path.clone(),
                        source,
                    });
                }
            }
        }

        if let Some(&file_segment) = segments.last() {
            target.push(file_segment);
        }
        if let Ok(meta) = fs::symlink_metadata(&target)
            && meta.file_type().is_symlink()
        {
            return Err(ArchiveError::SymbolicLink {
                path: file.path.clone(),
            });
        }
        fs::write(&target, &file.bytes).map_err(|source| ArchiveError::Io {
            path: file.path.clone(),
            source,
        })?;
        written.push(file.path);
    }
    Ok(written)
}

/// Extracts one root-level file (such as `goodfetch.exe`) from a flat ZIP archive safely.
pub fn extract_single_zip_file(
    archive: &[u8],
    entry_name: &str,
    max_unpacked_bytes: u64,
) -> Result<Vec<u8>, ArchiveError> {
    let files = read_version_archive(archive, max_unpacked_bytes, max_unpacked_bytes)?;
    files
        .into_iter()
        .find(|file| file.path == entry_name)
        .map(|file| file.bytes)
        .ok_or_else(|| ArchiveError::MissingEntry {
            path: entry_name.to_owned(),
        })
}
