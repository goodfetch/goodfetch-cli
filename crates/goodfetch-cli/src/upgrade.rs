use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use clap::Args;
use flate2::read::GzDecoder;
use goodfetch_core::archive::extract_single_zip_file;
use goodfetch_core::digest::sha256_hex;
use goodfetch_core::output::{print_error, print_json};
use goodfetch_core::paths::write_atomic;
use goodfetch_core::{CliContext, CommandOutcome, ConfigPaths, ExitCode, OutputMode};
use goodfetch_telemetry::{TELEMETRY_MODE_HEADER, record_telemetry_mode_header};
use serde::{Deserialize, Serialize};
use thiserror::Error;

const GITHUB_API_LATEST_URL: &str =
    "https://api.github.com/repos/goodfetch/goodfetch-cli/releases/latest";
const GITHUB_DOWNLOAD_BASE_URL: &str =
    "https://github.com/goodfetch/goodfetch-cli/releases/download";

/// Optional base URL override for local deterministic upgrade tests.
const UPGRADE_BASE_URL_ENV: &str = "GOODFETCH_UPGRADE_BASE_URL";
/// Optional target executable path override for local deterministic upgrade tests.
const UPGRADE_TARGET_BIN_ENV: &str = "GOODFETCH_UPGRADE_TARGET_BIN";

const MAX_METADATA_RESPONSE_BYTES: u64 = 1024 * 1024;
const MAX_RELEASE_ARCHIVE_BYTES: u64 = 150 * 1024 * 1024;
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

static UPGRADE_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// CLI arguments for `goodfetch upgrade`.
#[derive(Debug, Args)]
pub struct UpgradeArgs {
    /// Check whether a newer release is available without modifying the installed binary.
    #[arg(long)]
    pub check: bool,
    /// Install a specific release tag (for example `v0.2.0` or `0.2.0`).
    #[arg(long)]
    pub version: Option<String>,
}

/// Detected installation channel for `goodfetch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InstallMethod {
    Standalone,
    Homebrew,
    Npm,
}

impl InstallMethod {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standalone => "standalone",
            Self::Homebrew => "homebrew",
            Self::Npm => "npm",
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct InstallReceipt {
    method: InstallMethod,
    version: String,
}

#[derive(Debug, Deserialize)]
struct LatestReleaseResponse {
    tag_name: String,
}

#[derive(Debug, Error)]
enum UpgradeError {
    #[error("unsupported platform target ({os}/{arch}) for standalone upgrade")]
    UnsupportedPlatform {
        os: &'static str,
        arch: &'static str,
    },
    #[error("invalid version tag `{0}`")]
    InvalidVersion(String),
    #[error("HTTP request timed out: {0}")]
    Timeout(String),
    #[error("HTTP request failed: {0}")]
    Http(String),
    #[error("release `{0}` was not found")]
    NotFound(String),
    #[error("checksum entry for `{asset}` missing from SHA256SUMS.txt")]
    ChecksumMissing { asset: String },
    #[error("SHA-256 checksum mismatch for `{asset}` (expected {expected}, got {actual})")]
    ChecksumMismatch {
        asset: String,
        expected: String,
        actual: String,
    },
    #[error("invalid release archive: {0}")]
    InvalidArchive(String),
    #[error("filesystem error: {0}")]
    Io(#[from] io::Error),
}

impl UpgradeError {
    const fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedPlatform { .. } => "unsupported_platform",
            Self::InvalidVersion(_) => "invalid_version",
            Self::Timeout(_) => "timeout",
            Self::Http(_) => "network_error",
            Self::NotFound(_) => "release_not_found",
            Self::ChecksumMissing { .. } | Self::ChecksumMismatch { .. } => "checksum_mismatch",
            Self::InvalidArchive(_) => "invalid_archive",
            Self::Io(_) => "io_error",
        }
    }

    const fn exit_code(&self) -> ExitCode {
        match self {
            Self::InvalidVersion(_) => ExitCode::InvalidInput,
            Self::Timeout(_) => ExitCode::Timeout,
            Self::NotFound(_) => ExitCode::NotFound,
            Self::UnsupportedPlatform { .. }
            | Self::Http(_)
            | Self::ChecksumMissing { .. }
            | Self::ChecksumMismatch { .. }
            | Self::InvalidArchive(_)
            | Self::Io(_) => ExitCode::General,
        }
    }
}

/// Executes `goodfetch upgrade`. Never invoked implicitly by any other command.
pub async fn dispatch_upgrade(args: UpgradeArgs, ctx: &CliContext) -> CommandOutcome {
    let mut outcome = match run_upgrade(&args, ctx, HTTP_TIMEOUT).await {
        Ok(outcome) => outcome,
        Err(err) => {
            print_error(ctx.output, err.code(), &err.to_string(), err.exit_code());
            CommandOutcome::with_exit(err.exit_code())
        }
    };
    if args.check {
        outcome = outcome.with_flag("--check");
    }
    outcome
}

async fn run_upgrade(
    args: &UpgradeArgs,
    ctx: &CliContext,
    timeout: Duration,
) -> Result<CommandOutcome, UpgradeError> {
    let target_bin = resolve_target_bin()?;
    let method = detect_install_method(&ctx.paths, &target_bin);

    match method {
        InstallMethod::Homebrew => {
            let cmd = "brew upgrade goodfetch/tap/goodfetch";
            match ctx.output {
                OutputMode::Json => {
                    let _ = print_json(&serde_json::json!({
                        "install_method": method.as_str(),
                        "action": "run_package_manager",
                        "command": cmd,
                        "current_version": ctx.cli_version,
                    }));
                }
                OutputMode::Human => {
                    println!(
                        "Goodfetch was installed via Homebrew. Run `{cmd}` to upgrade cleanly."
                    );
                }
            }
            return Ok(CommandOutcome::ok());
        }
        InstallMethod::Npm => {
            let cmd = "npm install -g @goodfetch/cli@latest";
            match ctx.output {
                OutputMode::Json => {
                    let _ = print_json(&serde_json::json!({
                        "install_method": method.as_str(),
                        "action": "run_package_manager",
                        "command": cmd,
                        "current_version": ctx.cli_version,
                    }));
                }
                OutputMode::Human => {
                    println!("Goodfetch was installed via npm. Run `{cmd}` to upgrade cleanly.");
                }
            }
            return Ok(CommandOutcome::ok());
        }
        InstallMethod::Standalone => {}
    }

    let asset = platform_asset_name(env::consts::OS, env::consts::ARCH)?;
    let base_override = env::var(UPGRADE_BASE_URL_ENV)
        .ok()
        .filter(|v| !v.trim().is_empty());

    let client = reqwest::Client::builder()
        .timeout(timeout)
        .user_agent(format!("goodfetch-cli/{}", ctx.cli_version))
        .build()
        .map_err(|err| UpgradeError::Http(err.to_string()))?;

    let target_tag = match &args.version {
        Some(raw) => normalize_release_tag(raw)?,
        None => fetch_latest_tag(&client, base_override.as_deref(), &ctx.paths).await?,
    };
    let target_version = target_tag.strip_prefix('v').unwrap_or(&target_tag);
    let update_available = target_version != ctx.cli_version;

    if args.check {
        match ctx.output {
            OutputMode::Json => {
                let _ = print_json(&serde_json::json!({
                    "install_method": method.as_str(),
                    "current_version": ctx.cli_version,
                    "latest_version": target_version,
                    "tag": target_tag,
                    "update_available": update_available,
                }));
            }
            OutputMode::Human => {
                if update_available {
                    println!(
                        "Update available: goodfetch {} -> {} (run `goodfetch upgrade`).",
                        ctx.cli_version, target_version
                    );
                } else {
                    println!("goodfetch {} is up to date.", ctx.cli_version);
                }
            }
        }
        return Ok(CommandOutcome::ok());
    }

    let download_root = match base_override.as_deref() {
        Some(base) => format!("{}/{}", base.trim_end_matches('/'), target_tag),
        None => format!("{GITHUB_DOWNLOAD_BASE_URL}/{target_tag}"),
    };

    let sums_url = format!("{download_root}/SHA256SUMS.txt");
    let sums_text = fetch_text(&client, &sums_url, &ctx.paths).await?;
    let expected_sha = find_checksum_in_manifest(&sums_text, asset).ok_or_else(|| {
        UpgradeError::ChecksumMissing {
            asset: asset.to_owned(),
        }
    })?;

    let archive_url = format!("{download_root}/{asset}");
    let archive_bytes =
        fetch_bytes(&client, &archive_url, &ctx.paths, MAX_RELEASE_ARCHIVE_BYTES).await?;
    let actual_sha = sha256_hex(&archive_bytes);
    if !actual_sha.eq_ignore_ascii_case(&expected_sha) {
        return Err(UpgradeError::ChecksumMismatch {
            asset: asset.to_owned(),
            expected: expected_sha,
            actual: actual_sha,
        });
    }

    let binary_bytes = extract_release_binary(asset, &archive_bytes)?;
    replace_executable_atomically(&target_bin, &binary_bytes)?;
    write_install_receipt(&ctx.paths, method, target_version)?;

    match ctx.output {
        OutputMode::Json => {
            let _ = print_json(&serde_json::json!({
                "install_method": method.as_str(),
                "upgraded": true,
                "previous_version": ctx.cli_version,
                "version": target_version,
                "tag": target_tag,
                "sha256": actual_sha,
                "path": target_bin.display().to_string(),
            }));
        }
        OutputMode::Human => {
            println!(
                "Upgraded goodfetch to {} (verified SHA-256 {}) at {}.",
                target_version,
                actual_sha,
                target_bin.display()
            );
        }
    }

    Ok(CommandOutcome::ok())
}

fn resolve_target_bin() -> Result<PathBuf, UpgradeError> {
    if let Some(override_bin) = env::var_os(UPGRADE_TARGET_BIN_ENV)
        && !override_bin.is_empty()
    {
        return Ok(PathBuf::from(override_bin));
    }
    Ok(env::current_exe()?)
}

fn detect_install_method(paths: &ConfigPaths, exe_path: &Path) -> InstallMethod {
    let canonical = fs::canonicalize(exe_path).unwrap_or_else(|_| exe_path.to_path_buf());
    for candidate in [&canonical, exe_path] {
        if let Some(method) = detect_install_method_from_path(candidate) {
            return method;
        }
    }

    if let Ok(raw) = fs::read(paths.install_receipt_file()) {
        let trimmed = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&raw);
        if let Ok(receipt) = serde_json::from_slice::<InstallReceipt>(trimmed) {
            return receipt.method;
        }
    }

    InstallMethod::Standalone
}

fn detect_install_method_from_path(exe_path: &Path) -> Option<InstallMethod> {
    let normalized = exe_path.to_string_lossy().replace('\\', "/");
    if normalized.contains("/Cellar/goodfetch/")
        || normalized.contains("/homebrew/")
        || normalized.contains("/linuxbrew/")
    {
        return Some(InstallMethod::Homebrew);
    }
    if normalized.contains("/goodfetch/npm-cache/")
        || normalized.contains("/node_modules/")
        || normalized.contains("@goodfetch/cli")
    {
        return Some(InstallMethod::Npm);
    }
    None
}

fn platform_asset_name(os: &'static str, arch: &'static str) -> Result<&'static str, UpgradeError> {
    match (os, arch) {
        ("macos", "aarch64") => Ok("goodfetch-macos-arm64.tar.gz"),
        ("macos", "x86_64") => Ok("goodfetch-macos-x64.tar.gz"),
        ("linux", "x86_64") => Ok("goodfetch-linux-x64.tar.gz"),
        ("linux", "aarch64") => Ok("goodfetch-linux-arm64.tar.gz"),
        ("windows", "x86_64") => Ok("goodfetch-windows-x64.zip"),
        _ => Err(UpgradeError::UnsupportedPlatform { os, arch }),
    }
}

fn normalize_release_tag(raw: &str) -> Result<String, UpgradeError> {
    let trimmed = raw.trim();
    let body = trimmed.strip_prefix('v').unwrap_or(trimmed);
    if body.is_empty()
        || !body
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '+')
    {
        return Err(UpgradeError::InvalidVersion(raw.to_owned()));
    }
    Ok(format!("v{body}"))
}

async fn fetch_latest_tag(
    client: &reqwest::Client,
    base_override: Option<&str>,
    paths: &ConfigPaths,
) -> Result<String, UpgradeError> {
    let url = match base_override {
        Some(base) => format!("{}/latest.json", base.trim_end_matches('/')),
        None => GITHUB_API_LATEST_URL.to_owned(),
    };
    let text = fetch_text(client, &url, paths).await?;
    let parsed: LatestReleaseResponse = serde_json::from_str(&text)
        .map_err(|err| UpgradeError::Http(format!("invalid release metadata JSON: {err}")))?;
    normalize_release_tag(&parsed.tag_name)
}

fn map_reqwest_error(err: reqwest::Error) -> UpgradeError {
    if err.is_timeout() {
        UpgradeError::Timeout(err.to_string())
    } else {
        UpgradeError::Http(err.to_string())
    }
}

async fn fetch_text(
    client: &reqwest::Client,
    url: &str,
    paths: &ConfigPaths,
) -> Result<String, UpgradeError> {
    let bytes = fetch_bytes(client, url, paths, MAX_METADATA_RESPONSE_BYTES).await?;
    String::from_utf8(bytes)
        .map_err(|err| UpgradeError::Http(format!("response was not valid UTF-8: {err}")))
}

async fn fetch_bytes(
    client: &reqwest::Client,
    url: &str,
    paths: &ConfigPaths,
    max_bytes: u64,
) -> Result<Vec<u8>, UpgradeError> {
    let mut resp = client.get(url).send().await.map_err(map_reqwest_error)?;

    let mode_header = resp
        .headers()
        .get(TELEMETRY_MODE_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    if mode_header.is_some() {
        let _ = record_telemetry_mode_header(paths, mode_header.as_deref());
    }

    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Err(UpgradeError::NotFound(url.to_owned()));
    }
    if !status.is_success() {
        return Err(UpgradeError::Http(format!(
            "unexpected HTTP status {status} for {url}"
        )));
    }
    if let Some(content_len) = resp.content_length()
        && content_len > max_bytes
    {
        return Err(UpgradeError::InvalidArchive(format!(
            "response exceeds maximum allowed size ({content_len} > {max_bytes} bytes)"
        )));
    }

    let initial_cap = resp
        .content_length()
        .and_then(|len| usize::try_from(len.min(max_bytes)).ok())
        .unwrap_or(0)
        .min(1024 * 1024);
    let mut out = Vec::with_capacity(initial_cap);
    while let Some(chunk) = resp.chunk().await.map_err(map_reqwest_error)? {
        let next_len = u64::try_from(out.len())
            .unwrap_or(u64::MAX)
            .saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
        if next_len > max_bytes {
            return Err(UpgradeError::InvalidArchive(format!(
                "response exceeds maximum allowed size ({max_bytes} bytes)"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn find_checksum_in_manifest(sums: &str, asset: &str) -> Option<String> {
    for line in sums.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let hash = parts.next()?;
        let raw_name = parts.next()?;
        let name = raw_name.trim_start_matches('*').trim_start_matches("./");
        if name == asset && hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

fn extract_release_binary(asset: &str, archive_bytes: &[u8]) -> Result<Vec<u8>, UpgradeError> {
    extract_release_binary_with_limit(asset, archive_bytes, MAX_RELEASE_ARCHIVE_BYTES)
}

fn extract_release_binary_with_limit(
    asset: &str,
    archive_bytes: &[u8],
    max_unpacked_bytes: u64,
) -> Result<Vec<u8>, UpgradeError> {
    if asset.ends_with(".zip") {
        return extract_single_zip_file(archive_bytes, "goodfetch.exe", max_unpacked_bytes)
            .map_err(|err| UpgradeError::InvalidArchive(err.to_string()));
    }

    if asset.ends_with(".tar.gz") {
        let decoder = GzDecoder::new(archive_bytes);
        let mut limited = decoder.take(max_unpacked_bytes.saturating_add(1));
        let result: Result<Option<Vec<u8>>, UpgradeError> = (|| {
            let mut archive = tar::Archive::new(&mut limited);
            let entries = archive
                .entries()
                .map_err(|err| UpgradeError::InvalidArchive(err.to_string()))?;

            for entry_res in entries {
                let mut entry =
                    entry_res.map_err(|err| UpgradeError::InvalidArchive(err.to_string()))?;
                let path = entry
                    .path()
                    .map_err(|err| UpgradeError::InvalidArchive(err.to_string()))?;
                let path_str = path.to_string_lossy();
                let normalized = path_str.strip_prefix("./").unwrap_or(&path_str);
                if normalized == "goodfetch" {
                    if !entry.header().entry_type().is_file() {
                        return Err(UpgradeError::InvalidArchive(
                            "`goodfetch` entry in release archive must be a regular file"
                                .to_owned(),
                        ));
                    }
                    let size = entry.size();
                    if size > max_unpacked_bytes {
                        return Err(UpgradeError::InvalidArchive(
                            "extracted binary exceeds maximum size".to_owned(),
                        ));
                    }
                    let mut out =
                        Vec::with_capacity(usize::try_from(size.min(1024 * 1024)).unwrap_or(0));
                    entry
                        .read_to_end(&mut out)
                        .map_err(|err| UpgradeError::InvalidArchive(err.to_string()))?;
                    if u64::try_from(out.len()).unwrap_or(u64::MAX) > max_unpacked_bytes {
                        return Err(UpgradeError::InvalidArchive(
                            "extracted binary exceeds maximum size".to_owned(),
                        ));
                    }
                    return Ok(Some(out));
                }
            }
            Ok(None)
        })();

        if limited.limit() == 0 {
            return Err(UpgradeError::InvalidArchive(
                "decompressed release archive exceeds maximum size".to_owned(),
            ));
        }

        return match result? {
            Some(bytes) => Ok(bytes),
            None => Err(UpgradeError::InvalidArchive(
                "expected flat `goodfetch` binary at archive root".to_owned(),
            )),
        };
    }

    Err(UpgradeError::InvalidArchive(format!(
        "unsupported archive extension for `{asset}`"
    )))
}

fn replace_executable_atomically(target: &Path, binary_bytes: &[u8]) -> Result<(), UpgradeError> {
    let parent = target.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "target executable has no parent directory",
        )
    })?;
    fs::create_dir_all(parent)?;

    let pid = std::process::id();
    let seq = UPGRADE_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut attempt = 0u32;
    let (tmp_path, mut file) = loop {
        let candidate = parent.join(format!(".goodfetch-upgrade.tmp.{pid}.{seq}.{attempt}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o755);
        }
        match opts.open(&candidate) {
            Ok(file) => break (candidate, file),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists && attempt < 64 => {
                attempt += 1;
            }
            Err(err) => return Err(err.into()),
        }
    };

    let write_res = (|| -> io::Result<()> {
        file.write_all(binary_bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    drop(file);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755)) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }
    }

    if let Err(err) = atomic_swap_binary(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(())
}

fn atomic_swap_binary(staged: &Path, target: &Path) -> io::Result<()> {
    match fs::rename(staged, target) {
        Ok(()) => Ok(()),
        #[cfg(windows)]
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::AlreadyExists | io::ErrorKind::PermissionDenied
            ) =>
        {
            let backup = target.with_extension("exe.old");
            let _ = fs::remove_file(&backup);
            if target.exists() {
                fs::rename(target, &backup)?;
            }
            if let Err(swap_err) = fs::rename(staged, target) {
                let _ = fs::rename(&backup, target);
                return Err(swap_err);
            }
            let _ = fs::remove_file(&backup);
            Ok(())
        }
        Err(err) => Err(err),
    }
}

fn write_install_receipt(
    paths: &ConfigPaths,
    method: InstallMethod,
    version: &str,
) -> Result<(), UpgradeError> {
    let receipt = InstallReceipt {
        method,
        version: version.to_owned(),
    };
    let encoded = serde_json::to_vec_pretty(&receipt)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    write_atomic(&paths.install_receipt_file(), &encoded, false)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fetch_bytes_maps_http_timeout_to_semantic_exit_code_4() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            if let Ok((_stream, _)) = listener.accept().await {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });

        let tmp = TempDir::new().expect("tempdir");
        let paths = ConfigPaths::from_dir(tmp.path());
        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(120))
            .build()
            .expect("client");

        let url = format!("http://{addr}/latest.json");
        let err = fetch_bytes(&client, &url, &paths, MAX_METADATA_RESPONSE_BYTES)
            .await
            .expect_err("stalled server must time out");
        assert!(matches!(err, UpgradeError::Timeout(_)));
        assert_eq!(err.code(), "timeout");
        assert_eq!(err.exit_code(), ExitCode::Timeout);
        assert_eq!(err.exit_code().as_u8(), 4);

        server.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fetch_bytes_enforces_streaming_byte_cap_without_buffering_past_limit() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut req_buf = [0u8; 2048];
                let _ = stream.read(&mut req_buf).await;
                let header =
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(header.as_bytes()).await;
                let chunk = vec![b'A'; 4096];
                for _ in 0..8 {
                    let frame = format!("{:x}\r\n", chunk.len());
                    if stream.write_all(frame.as_bytes()).await.is_err() {
                        break;
                    }
                    if stream.write_all(&chunk).await.is_err() {
                        break;
                    }
                    if stream.write_all(b"\r\n").await.is_err() {
                        break;
                    }
                }
                let _ = stream.write_all(b"0\r\n\r\n").await;
                let _ = stream.flush().await;
            }
        });

        let tmp = TempDir::new().expect("tempdir");
        let paths = ConfigPaths::from_dir(tmp.path());
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("client");

        let url = format!("http://{addr}/oversized");
        let err = fetch_bytes(&client, &url, &paths, 1024)
            .await
            .expect_err("stream exceeding byte cap must fail closed");
        assert!(matches!(err, UpgradeError::InvalidArchive(_)));

        server.abort();
    }

    #[test]
    fn extract_release_binary_caps_decompressed_tar_gz_stream() {
        let decoy = vec![0u8; 32 * 1024];
        let payload = b"#!/bin/sh\necho hi\n";
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            let mut decoy_hdr = tar::Header::new_gnu();
            decoy_hdr.set_size(decoy.len() as u64);
            decoy_hdr.set_mode(0o644);
            decoy_hdr.set_cksum();
            builder
                .append_data(&mut decoy_hdr, "decoy.bin", decoy.as_slice())
                .expect("append decoy");

            let mut bin_hdr = tar::Header::new_gnu();
            bin_hdr.set_size(payload.len() as u64);
            bin_hdr.set_mode(0o755);
            bin_hdr.set_cksum();
            builder
                .append_data(&mut bin_hdr, "goodfetch", payload.as_slice())
                .expect("append bin");
            builder.finish().expect("finish tar");
        }
        let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(&tar_buf).expect("gzip write");
        let gz = encoder.finish().expect("gzip finish");

        let err = extract_release_binary_with_limit("goodfetch-linux-x64.tar.gz", &gz, 4096)
            .expect_err("gzip bomb exceeding decompression cap must fail closed");
        assert!(matches!(err, UpgradeError::InvalidArchive(_)));
    }
}
