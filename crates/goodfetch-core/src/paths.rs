use std::collections::HashMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use thiserror::Error;
use unicode_normalization::UnicodeNormalization;

/// Maximum UTF-8 byte length of a normalized relative path inside a Recipe package.
pub const MAX_RECIPE_PATH_BYTES: usize = 512;

/// Environment variable overriding the configuration directory (`~/.config/goodfetch`).
pub const CONFIG_DIR_ENV: &str = "GOODFETCH_CONFIG_DIR";

static ATOMIC_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Cross-platform configuration paths for Goodfetch CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigPaths {
    root: PathBuf,
}

impl ConfigPaths {
    /// Resolves configuration paths from `GOODFETCH_CONFIG_DIR` or platform defaults
    /// (`$XDG_CONFIG_HOME/goodfetch` / `$HOME/.config/goodfetch` on Unix,
    /// `%APPDATA%\goodfetch` / `%USERPROFILE%\.config\goodfetch` on Windows).
    pub fn resolve() -> io::Result<Self> {
        if let Some(override_dir) = env::var_os(CONFIG_DIR_ENV)
            && !override_dir.is_empty()
        {
            return Ok(Self {
                root: PathBuf::from(override_dir),
            });
        }
        Self::resolve_default()
    }

    /// Constructs configuration paths rooted at an explicit directory.
    pub fn from_dir(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Root configuration directory (`~/.config/goodfetch`).
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Encrypted multi-namespace vault file (`vault.enc`).
    pub fn vault_file(&self) -> PathBuf {
        self.root.join("vault.enc")
    }

    /// Age-encrypted vault master key file (`vault.key.age`).
    pub fn age_key_file(&self) -> PathBuf {
        self.root.join("vault.key.age")
    }

    /// Explicit opt-in local file-mode vault master key (`vault.key`).
    pub fn plain_key_file(&self) -> PathBuf {
        self.root.join("vault.key")
    }

    /// Persisted telemetry preferences and rotating anonymous install ID (`telemetry.json`).
    pub fn telemetry_file(&self) -> PathBuf {
        self.root.join("telemetry.json")
    }

    /// Saved Cloud profiles index (`profiles.json`).
    pub fn profiles_file(&self) -> PathBuf {
        self.root.join("profiles.json")
    }

    /// Install method receipt written by installers and `goodfetch upgrade` (`install.json`).
    pub fn install_receipt_file(&self) -> PathBuf {
        self.root.join("install.json")
    }

    #[cfg(windows)]
    fn resolve_default() -> io::Result<Self> {
        if let Some(appdata) = env::var_os("APPDATA")
            && !appdata.is_empty()
        {
            return Ok(Self {
                root: PathBuf::from(appdata).join("goodfetch"),
            });
        }
        if let Some(profile) = env::var_os("USERPROFILE")
            && !profile.is_empty()
        {
            return Ok(Self {
                root: PathBuf::from(profile).join(".config").join("goodfetch"),
            });
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "unable to determine configuration directory: neither APPDATA nor USERPROFILE is set",
        ))
    }

    #[cfg(not(windows))]
    fn resolve_default() -> io::Result<Self> {
        if let Some(xdg) = env::var_os("XDG_CONFIG_HOME")
            && !xdg.is_empty()
        {
            let xdg_path = PathBuf::from(&xdg);
            if xdg_path.is_absolute() {
                return Ok(Self {
                    root: xdg_path.join("goodfetch"),
                });
            }
        }
        if let Some(home) = env::var_os("HOME")
            && !home.is_empty()
        {
            return Ok(Self {
                root: PathBuf::from(home).join(".config").join("goodfetch"),
            });
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "unable to determine configuration directory: HOME is not set",
        ))
    }
}

/// Ensures `dir` exists, setting `0700` on newly created Unix directories when `restrictive` is set.
pub fn ensure_dir(dir: &Path, restrictive: bool) -> io::Result<()> {
    if dir.exists() {
        return Ok(());
    }
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    if restrictive {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    let _ = restrictive;
    Ok(())
}

/// Atomically writes `contents` to `path` via a unique temporary file in the same directory
/// followed by `sync_all` and `rename`. When `mode_0600` is true on Unix, the temporary file is
/// created with mode `0600` before any bytes are written.
pub fn write_atomic(path: &Path, contents: &[u8], mode_0600: bool) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "atomic write target has no parent directory",
        )
    })?;
    ensure_dir(parent, mode_0600)?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("goodfetch");
    let pid = std::process::id();
    let seq = ATOMIC_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);

    let mut attempt = 0u32;
    let (tmp_path, mut file) = loop {
        let candidate = parent.join(format!(".{file_name}.tmp.{pid}.{seq}.{attempt}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        if mode_0600 {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(file) => break (candidate, file),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists && attempt < 64 => {
                attempt += 1;
            }
            Err(err) => return Err(err),
        }
    };

    let write_res = (|| -> io::Result<()> {
        file.write_all(contents)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    drop(file);

    #[cfg(unix)]
    if mode_0600 {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
    }

    if let Err(err) = replace_file(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(())
}

fn replace_file(src: &Path, dst: &Path) -> io::Result<()> {
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        #[cfg(windows)]
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::AlreadyExists | io::ErrorKind::PermissionDenied
            ) =>
        {
            const RETRY_DELAYS_MS: [u64; 4] = [10, 25, 50, 100];
            let mut last_err = err;
            for delay_ms in RETRY_DELAYS_MS {
                std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                match fs::rename(src, dst) {
                    Ok(()) => return Ok(()),
                    Err(retry_err)
                        if matches!(
                            retry_err.kind(),
                            io::ErrorKind::AlreadyExists | io::ErrorKind::PermissionDenied
                        ) =>
                    {
                        last_err = retry_err;
                    }
                    Err(retry_err) => return Err(retry_err),
                }
            }
            let Some(parent) = dst.parent() else {
                return Err(last_err);
            };
            let file_name = dst
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("goodfetch");
            let pid = std::process::id();
            let seq = ATOMIC_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let backup = parent.join(format!(".{file_name}.bak.{pid}.{seq}"));
            swap_with_backup(src, dst, &backup)
        }
        Err(err) => Err(err),
    }
}

#[cfg(any(windows, test))]
fn swap_with_backup(src: &Path, dst: &Path, backup: &Path) -> io::Result<()> {
    let _ = fs::remove_file(backup);
    match fs::rename(dst, backup) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => return fs::rename(src, dst),
        Err(err) => return Err(err),
    }
    if let Err(swap_err) = fs::rename(src, dst) {
        let _ = fs::rename(backup, dst);
        return Err(swap_err);
    }
    let _ = fs::remove_file(backup);
    Ok(())
}

/// Structured refusal for a non-portable, traversing, reserved, or colliding Recipe path.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PathRefusal {
    #[error("path `{path}` leaves its folder: {reason}")]
    OutsideFolder { path: String, reason: String },
    #[error("path `{path}` has no portable form: {reason}")]
    NonPortable { path: String, reason: String },
    #[error("path `{path}` collides in Unicode NFC or case with another path or folder")]
    Collision { path: String },
}

impl PathRefusal {
    pub fn path(&self) -> &str {
        match self {
            Self::OutsideFolder { path, .. }
            | Self::NonPortable { path, .. }
            | Self::Collision { path } => path,
        }
    }

    pub const fn reason_code(&self) -> &'static str {
        match self {
            Self::OutsideFolder { .. } => "path_outside_folder",
            Self::NonPortable { .. } => "invalid_path",
            Self::Collision { .. } => "path_collision",
        }
    }
}

/// Returns whether a path segment matches a Windows reserved device name.
pub fn is_windows_reserved_device_name(segment: &str) -> bool {
    let stem = segment
        .split('.')
        .next()
        .unwrap_or(segment)
        .trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Validates one relative file path against Recipe portability, traversal, and Windows reserved
/// name rules, returning its Unicode NFC canonical path.
pub fn validate_portable_path(raw: &str) -> Result<String, PathRefusal> {
    if raw.is_empty() {
        return Err(PathRefusal::NonPortable {
            path: raw.to_owned(),
            reason: "it names no file".to_owned(),
        });
    }
    if raw.starts_with('/') {
        return Err(PathRefusal::OutsideFolder {
            path: raw.to_owned(),
            reason: "path must be relative, not absolute".to_owned(),
        });
    }
    if raw.contains('\\') || raw.contains('\0') {
        return Err(PathRefusal::OutsideFolder {
            path: raw.to_owned(),
            reason: "path must not contain backslashes or NUL bytes".to_owned(),
        });
    }
    if raw.contains(':') {
        return Err(PathRefusal::NonPortable {
            path: raw.to_owned(),
            reason: "path must not contain a drive or stream colon".to_owned(),
        });
    }
    if raw.chars().any(char::is_control) {
        return Err(PathRefusal::NonPortable {
            path: raw.to_owned(),
            reason: "path must not contain control characters".to_owned(),
        });
    }

    for segment in raw.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(PathRefusal::OutsideFolder {
                path: raw.to_owned(),
                reason: "path has an empty, `.` or `..` segment".to_owned(),
            });
        }
        if segment.ends_with('.') || segment.ends_with(' ') {
            return Err(PathRefusal::NonPortable {
                path: raw.to_owned(),
                reason: "path segment must not end with a dot or space".to_owned(),
            });
        }
        if segment
            .chars()
            .any(|ch| matches!(ch, '<' | '>' | '"' | '|' | '?' | '*'))
        {
            return Err(PathRefusal::NonPortable {
                path: raw.to_owned(),
                reason: "path contains a non-portable character".to_owned(),
            });
        }
        if is_windows_reserved_device_name(segment) {
            return Err(PathRefusal::NonPortable {
                path: raw.to_owned(),
                reason: format!("`{segment}` is a reserved device name"),
            });
        }
    }

    let normalized: String = raw.nfc().collect();
    if normalized.len() > MAX_RECIPE_PATH_BYTES {
        return Err(PathRefusal::NonPortable {
            path: normalized,
            reason: format!("path exceeds {MAX_RECIPE_PATH_BYTES} bytes"),
        });
    }
    Ok(normalized)
}

/// Validates that a set of NFC-normalized paths has zero exact duplicates, zero NFC collisions,
/// zero case-insensitive collisions, and zero file-vs-folder collisions across every OS filesystem.
/// When a collision exists, names the later colliding path or folder in raw UTF-8 byte order.
pub fn check_distinct_portable_paths<'a>(
    nfc_paths: impl IntoIterator<Item = &'a str>,
) -> Result<(), PathRefusal> {
    let mut sorted: Vec<&'a str> = nfc_paths.into_iter().collect();
    sorted.sort_unstable();

    let mut seen: HashMap<String, (&'a str, bool)> = HashMap::with_capacity(sorted.len() * 2);
    for path in sorted {
        for (idx, _) in path.match_indices('/') {
            let folder = &path[..idx];
            let folded = folder.to_lowercase();
            if let Some(&(existing_path, is_folder)) = seen.get(&folded) {
                if existing_path != folder || !is_folder {
                    return Err(PathRefusal::Collision {
                        path: folder.to_owned(),
                    });
                }
            } else {
                seen.insert(folded, (folder, true));
            }
        }
        let folded = path.to_lowercase();
        if seen.contains_key(&folded) {
            return Err(PathRefusal::Collision {
                path: path.to_owned(),
            });
        }
        seen.insert(folded, (path, false));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn swap_with_backup_replaces_atomically_and_rolls_back_on_error() {
        let tmp = TempDir::new().expect("tempdir");
        let dst = tmp.path().join("vault.enc");
        let src = tmp.path().join(".vault.enc.tmp");
        let backup = tmp.path().join(".vault.enc.bak");

        fs::write(&dst, b"original-vault").expect("write dst");
        fs::write(&src, b"updated-vault").expect("write src");
        swap_with_backup(&src, &dst, &backup).expect("swap succeeds");
        assert_eq!(fs::read(&dst).expect("read dst"), b"updated-vault");
        assert!(!backup.exists(), "backup cleaned up after success");

        // When src is missing, dst must be restored intact from backup
        let missing_src = tmp.path().join(".missing.tmp");
        let err = swap_with_backup(&missing_src, &dst, &backup).expect_err("missing src fails");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert_eq!(
            fs::read(&dst).expect("dst preserved after rollback"),
            b"updated-vault"
        );
        assert!(!backup.exists(), "backup moved back to dst");
    }
}
