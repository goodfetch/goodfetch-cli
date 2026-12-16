use std::io::Write;
use std::process::Command;

use flate2::Compression;
use flate2::write::GzEncoder;
use goodfetch_core::digest::sha256_hex;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn goodfetch_bin() -> &'static str {
    env!("CARGO_BIN_EXE_goodfetch")
}

fn current_platform_asset() -> &'static str {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => "goodfetch-macos-arm64.tar.gz",
        ("macos", "x86_64") => "goodfetch-macos-x64.tar.gz",
        ("linux", "x86_64") => "goodfetch-linux-x64.tar.gz",
        ("linux", "aarch64") => "goodfetch-linux-arm64.tar.gz",
        ("windows", "x86_64") => "goodfetch-windows-x64.zip",
        other => panic!("unsupported test target: {other:?}"),
    }
}

fn build_flat_archive(binary_bytes: &[u8]) -> Vec<u8> {
    if cfg!(windows) {
        let files = [goodfetch_core::digest::DigestInputFile {
            path: "goodfetch.exe",
            bytes: binary_bytes,
        }];
        goodfetch_core::archive::write_version_archive(&files, 50_000_000).expect("build zip")
    } else {
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            let mut header = tar::Header::new_gnu();
            header.set_size(binary_bytes.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder
                .append_data(&mut header, "goodfetch", binary_bytes)
                .expect("append tar entry");
            builder.finish().expect("finish tar");
        }
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&tar_buf).expect("gzip write");
        encoder.finish().expect("gzip finish")
    }
}

#[test]
fn version_outputs_human_and_strict_json_without_touching_config_dir() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg = tmp.path().join("never-created");

    let human = Command::new(goodfetch_bin())
        .arg("--version")
        .env("GOODFETCH_CONFIG_DIR", &cfg)
        .output()
        .expect("run --version");
    assert_eq!(human.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&human.stdout).contains(env!("CARGO_PKG_VERSION")),
        "expected version string in stdout"
    );
    assert!(
        !cfg.exists(),
        "--version must not touch or create config directory"
    );

    let json_out = Command::new(goodfetch_bin())
        .args(["--version", "--json"])
        .env("GOODFETCH_CONFIG_DIR", &cfg)
        .output()
        .expect("run --version --json");
    assert_eq!(json_out.status.code(), Some(0));
    assert!(json_out.stderr.is_empty());
    let parsed: serde_json::Value =
        serde_json::from_slice(&json_out.stdout).expect("strict json on stdout");
    assert_eq!(parsed["version"], env!("CARGO_PKG_VERSION"));
    assert!(!cfg.exists());

    // DisplayVersion via clap when global flags precede `--version --json` must also emit strict JSON
    let clap_json = Command::new(goodfetch_bin())
        .args(["--profile", "prod", "--version", "--json"])
        .env("GOODFETCH_CONFIG_DIR", &cfg)
        .output()
        .expect("run --profile prod --version --json");
    assert_eq!(clap_json.status.code(), Some(0));
    assert!(clap_json.stderr.is_empty());
    let clap_parsed: serde_json::Value =
        serde_json::from_slice(&clap_json.stdout).expect("strict json on clap DisplayVersion");
    assert_eq!(clap_parsed["version"], env!("CARGO_PKG_VERSION"));
}

#[test]
fn invalid_cli_arguments_return_semantic_exit_code_3_and_strict_json() {
    let tmp = TempDir::new().expect("tempdir");
    let out = Command::new(goodfetch_bin())
        .args(["--json", "definitely-not-a-command"])
        .env("GOODFETCH_CONFIG_DIR", tmp.path())
        .env("DO_NOT_TRACK", "1")
        .output()
        .expect("run invalid subcommand");
    assert_eq!(out.status.code(), Some(3));
    let parsed: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("strict json error on stdout");
    assert_eq!(parsed["error"]["exit_code"], 3);
}

#[test]
fn telemetry_subcommands_honor_json_and_zero_network_calls_on_non_upgrade_commands() {
    let tmp = TempDir::new().expect("tempdir");

    // 1. Default status is disabled (unknown region fails closed to opt-in)
    let status = Command::new(goodfetch_bin())
        .args(["telemetry", "status", "--json"])
        .env("GOODFETCH_CONFIG_DIR", tmp.path())
        .env_remove("DO_NOT_TRACK")
        .env_remove("GOODFETCH_TELEMETRY")
        .output()
        .expect("telemetry status");
    assert_eq!(status.status.code(), Some(0));
    let parsed: serde_json::Value =
        serde_json::from_slice(&status.stdout).expect("valid status json");
    assert_eq!(parsed["effective"], "disabled");
    assert_eq!(parsed["region_mode"], "unknown");

    // 2. telemetry status reflects GOODFETCH_TELEMETRY_MODE hint without writing disk or emitting telemetry
    let status_hint = Command::new(goodfetch_bin())
        .args(["telemetry", "status", "--json"])
        .env("GOODFETCH_CONFIG_DIR", tmp.path())
        .env("GOODFETCH_TELEMETRY_MODE", "opt-out")
        .env("GOODFETCH_TELEMETRY", "log")
        .env_remove("DO_NOT_TRACK")
        .output()
        .expect("telemetry status with hint and log");
    assert_eq!(status_hint.status.code(), Some(0));
    let hint_json: serde_json::Value =
        serde_json::from_slice(&status_hint.stdout).expect("valid status json");
    assert_eq!(hint_json["region_mode"], "opt-out");
    assert_eq!(hint_json["effective"], "log-only");
    assert!(
        status_hint.stderr.is_empty(),
        "telemetry subcommands must never print opt-out notices or post-command telemetry, got: {:?}",
        String::from_utf8_lossy(&status_hint.stderr)
    );

    // 3. GOODFETCH_TELEMETRY=log on a normal command logs strictly allow-listed boolean flags only
    let logged = Command::new(goodfetch_bin())
        .args(["validate", "--json", "--profile", "prod"])
        .env("GOODFETCH_CONFIG_DIR", tmp.path())
        .env_remove("DO_NOT_TRACK")
        .env("GOODFETCH_TELEMETRY", "log")
        .output()
        .expect("validate with log");
    let _stdout_json: serde_json::Value =
        serde_json::from_slice(&logged.stdout).expect("stdout remains strictly valid json");
    let stderr_line = String::from_utf8(logged.stderr).expect("utf8 stderr");
    let event_json: serde_json::Value =
        serde_json::from_str(stderr_line.trim()).expect("stderr carries allow-listed event json");
    assert_eq!(event_json["command"], "validate");
    assert_eq!(event_json["flags"], serde_json::json!(["--json"]));

    // 4. telemetry disable in an opt-out region prints zero notice to stderr
    let disable_opt_out = Command::new(goodfetch_bin())
        .args(["telemetry", "disable"])
        .env("GOODFETCH_CONFIG_DIR", tmp.path())
        .env("GOODFETCH_TELEMETRY_MODE", "opt-out")
        .env_remove("DO_NOT_TRACK")
        .env_remove("GOODFETCH_TELEMETRY")
        .output()
        .expect("telemetry disable in opt-out region");
    assert_eq!(disable_opt_out.status.code(), Some(0));
    assert!(
        disable_opt_out.stderr.is_empty(),
        "telemetry disable must not emit opt-out notice to stderr, got: {:?}",
        String::from_utf8_lossy(&disable_opt_out.stderr)
    );

    // 5. telemetry enable / disable persist state cleanly
    let enable = Command::new(goodfetch_bin())
        .args(["telemetry", "enable", "--json"])
        .env("GOODFETCH_CONFIG_DIR", tmp.path())
        .env("DO_NOT_TRACK", "1")
        .output()
        .expect("enable");
    assert_eq!(enable.status.code(), Some(0));
    let enable_json: serde_json::Value = serde_json::from_slice(&enable.stdout).expect("json");
    assert_eq!(enable_json["enabled"], true);

    let disable = Command::new(goodfetch_bin())
        .args(["telemetry", "disable", "--json"])
        .env("GOODFETCH_CONFIG_DIR", tmp.path())
        .output()
        .expect("disable");
    assert_eq!(disable.status.code(), Some(0));
    let disable_json: serde_json::Value = serde_json::from_slice(&disable.stdout).expect("json");
    assert_eq!(disable_json["enabled"], false);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upgrade_verifies_sha256_before_extracting_and_replaces_binary_atomically() {
    let asset = current_platform_asset();
    let new_binary = b"#!/bin/sh\necho upgraded-binary-v9.9.9\n".to_vec();
    let archive_bytes = build_flat_archive(&new_binary);
    let good_sha = sha256_hex(&archive_bytes);
    let bad_sha = "0".repeat(64);

    let sums_good = format!("{good_sha}  {asset}\n");
    let sums_bad = format!("{bad_sha}  {asset}\n");
    let latest_json = r#"{"tag_name":"v9.9.9"}"#.to_owned();

    // Local HTTP server serving both a valid release (/v9.9.9/...) and a tampered checksum release (/v9.9.8/...)
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    let archive_clone = archive_bytes.clone();
    let server = tokio::spawn(async move {
        for _ in 0..8 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut req_buf = vec![0u8; 4096];
            let n = stream.read(&mut req_buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&req_buf[..n]);
            let path = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/");

            let (status, content_type, body): (&str, &str, Vec<u8>) = if path == "/latest.json" {
                (
                    "200 OK",
                    "application/json",
                    latest_json.as_bytes().to_vec(),
                )
            } else if path == "/v9.9.9/SHA256SUMS.txt" {
                ("200 OK", "text/plain", sums_good.as_bytes().to_vec())
            } else if path == format!("/v9.9.9/{asset}") {
                ("200 OK", "application/octet-stream", archive_clone.clone())
            } else if path == "/v9.9.8/SHA256SUMS.txt" {
                ("200 OK", "text/plain", sums_bad.as_bytes().to_vec())
            } else if path == format!("/v9.9.8/{asset}") {
                ("200 OK", "application/octet-stream", archive_clone.clone())
            } else {
                ("404 Not Found", "text/plain", b"not found".to_vec())
            };

            let header = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(header.as_bytes()).await;
            let _ = stream.write_all(&body).await;
        }
    });

    let tmp = TempDir::new().expect("tempdir");
    let target_bin = tmp.path().join(if cfg!(windows) {
        "goodfetch.exe"
    } else {
        "goodfetch"
    });
    std::fs::write(&target_bin, b"original-binary").expect("write original");

    let base_url = format!("http://{addr}");

    // 1. --check reports update available without touching target binary
    let check_out = tokio::task::spawn_blocking({
        let cfg = tmp.path().to_path_buf();
        let base = base_url.clone();
        let target = target_bin.clone();
        move || {
            Command::new(goodfetch_bin())
                .args(["upgrade", "--check", "--json"])
                .env("GOODFETCH_CONFIG_DIR", &cfg)
                .env("GOODFETCH_UPGRADE_BASE_URL", &base)
                .env("GOODFETCH_UPGRADE_TARGET_BIN", &target)
                .env("DO_NOT_TRACK", "1")
                .output()
                .expect("upgrade --check")
        }
    })
    .await
    .expect("join check");
    assert_eq!(check_out.status.code(), Some(0));
    let check_json: serde_json::Value =
        serde_json::from_slice(&check_out.stdout).expect("check json");
    assert_eq!(check_json["latest_version"], "9.9.9");
    assert_eq!(check_json["update_available"], true);
    assert_eq!(
        std::fs::read(&target_bin).expect("read after check"),
        b"original-binary"
    );

    // 2. Tampered SHA256SUMS.txt MUST fail closed and leave original binary untouched!
    let bad_out = tokio::task::spawn_blocking({
        let cfg = tmp.path().to_path_buf();
        let base = base_url.clone();
        let target = target_bin.clone();
        move || {
            Command::new(goodfetch_bin())
                .args(["upgrade", "--version", "v9.9.8", "--json"])
                .env("GOODFETCH_CONFIG_DIR", &cfg)
                .env("GOODFETCH_UPGRADE_BASE_URL", &base)
                .env("GOODFETCH_UPGRADE_TARGET_BIN", &target)
                .env("DO_NOT_TRACK", "1")
                .output()
                .expect("upgrade tampered")
        }
    })
    .await
    .expect("join bad");
    assert_eq!(bad_out.status.code(), Some(1));
    let bad_json: serde_json::Value = serde_json::from_slice(&bad_out.stdout).expect("error json");
    assert_eq!(bad_json["error"]["code"], "checksum_mismatch");
    assert_eq!(
        std::fs::read(&target_bin).expect("read after bad sha"),
        b"original-binary"
    );

    // 3. Valid SHA-256 atomically replaces target binary and writes install receipt
    let ok_out = tokio::task::spawn_blocking({
        let cfg = tmp.path().to_path_buf();
        let base = base_url.clone();
        let target = target_bin.clone();
        move || {
            Command::new(goodfetch_bin())
                .args(["upgrade", "--version", "v9.9.9", "--json"])
                .env("GOODFETCH_CONFIG_DIR", &cfg)
                .env("GOODFETCH_UPGRADE_BASE_URL", &base)
                .env("GOODFETCH_UPGRADE_TARGET_BIN", &target)
                .env("DO_NOT_TRACK", "1")
                .output()
                .expect("upgrade valid")
        }
    })
    .await
    .expect("join ok");
    assert_eq!(ok_out.status.code(), Some(0));
    let ok_json: serde_json::Value = serde_json::from_slice(&ok_out.stdout).expect("ok json");
    assert_eq!(ok_json["upgraded"], true);
    assert_eq!(ok_json["version"], "9.9.9");
    assert_eq!(
        std::fs::read(&target_bin).expect("read upgraded"),
        new_binary
    );
    let receipt: serde_json::Value = serde_json::from_slice(
        &std::fs::read(tmp.path().join("install.json")).expect("read install.json receipt"),
    )
    .expect("valid install.json");
    assert_eq!(receipt["method"], "standalone");
    assert_eq!(receipt["version"], "9.9.9");

    // 3b. Executable path inside npm-cache overrides stale standalone install.json
    let npm_bin_dir = tmp.path().join("cache/goodfetch/npm-cache/v0.1.0");
    std::fs::create_dir_all(&npm_bin_dir).expect("mkdir npm-cache");
    let npm_bin = npm_bin_dir.join(if cfg!(windows) {
        "goodfetch.exe"
    } else {
        "goodfetch"
    });
    std::fs::write(&npm_bin, b"npm-binary").expect("write npm bin");
    let npm_out = tokio::task::spawn_blocking({
        let cfg = tmp.path().to_path_buf();
        let target = npm_bin.clone();
        move || {
            Command::new(goodfetch_bin())
                .args(["upgrade", "--json"])
                .env("GOODFETCH_CONFIG_DIR", &cfg)
                .env("GOODFETCH_UPGRADE_TARGET_BIN", &target)
                .env("DO_NOT_TRACK", "1")
                .output()
                .expect("upgrade npm")
        }
    })
    .await
    .expect("join npm");
    assert_eq!(npm_out.status.code(), Some(0));
    let npm_json: serde_json::Value = serde_json::from_slice(&npm_out.stdout).expect("npm json");
    assert_eq!(npm_json["install_method"], "npm");
    assert_eq!(npm_json["command"], "npm install -g @goodfetch/cli@latest");

    // 3c. Canonicalized Homebrew Cellar symlink overrides stale standalone install.json
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let cellar_dir = tmp.path().join("Cellar/goodfetch/0.1.0/bin");
        let link_dir = tmp.path().join("usr-local-bin");
        std::fs::create_dir_all(&cellar_dir).expect("mkdir cellar");
        std::fs::create_dir_all(&link_dir).expect("mkdir link dir");
        let cellar_bin = cellar_dir.join("goodfetch");
        let link_bin = link_dir.join("goodfetch");
        std::fs::write(&cellar_bin, b"brew-binary").expect("write cellar bin");
        symlink(&cellar_bin, &link_bin).expect("symlink brew bin");

        let cellar_out = tokio::task::spawn_blocking({
            let cfg = tmp.path().to_path_buf();
            let target = link_bin.clone();
            move || {
                Command::new(goodfetch_bin())
                    .args(["upgrade", "--json"])
                    .env("GOODFETCH_CONFIG_DIR", &cfg)
                    .env("GOODFETCH_UPGRADE_TARGET_BIN", &target)
                    .env("DO_NOT_TRACK", "1")
                    .output()
                    .expect("upgrade cellar symlink")
            }
        })
        .await
        .expect("join cellar");
        assert_eq!(cellar_out.status.code(), Some(0));
        let cellar_json: serde_json::Value =
            serde_json::from_slice(&cellar_out.stdout).expect("cellar json");
        assert_eq!(cellar_json["install_method"], "homebrew");
    }

    // 4. Homebrew install receipt delegates to `brew upgrade` instead of overwriting binary
    std::fs::write(
        tmp.path().join("install.json"),
        r#"{"method":"homebrew","version":"0.1.0"}"#,
    )
    .expect("write brew receipt");
    let brew_out = tokio::task::spawn_blocking({
        let cfg = tmp.path().to_path_buf();
        let target = target_bin.clone();
        move || {
            Command::new(goodfetch_bin())
                .args(["upgrade", "--json"])
                .env("GOODFETCH_CONFIG_DIR", &cfg)
                .env("GOODFETCH_UPGRADE_TARGET_BIN", &target)
                .env("DO_NOT_TRACK", "1")
                .output()
                .expect("upgrade brew")
        }
    })
    .await
    .expect("join brew");
    assert_eq!(brew_out.status.code(), Some(0));
    let brew_json: serde_json::Value = serde_json::from_slice(&brew_out.stdout).expect("brew json");
    assert_eq!(brew_json["install_method"], "homebrew");
    assert_eq!(brew_json["command"], "brew upgrade goodfetch/tap/goodfetch");

    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn non_upgrade_commands_make_zero_background_network_calls() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            hits_clone.fetch_add(1, Ordering::SeqCst);
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .await;
        }
    });

    let tmp = TempDir::new().expect("tempdir");
    let url = format!("http://{addr}");
    for args in [
        vec!["--version"],
        vec!["telemetry", "status", "--json"],
        vec!["telemetry", "log", "--json"],
        vec!["validate", "--json"],
    ] {
        let cfg = tmp.path().to_path_buf();
        let u = url.clone();
        let _ = tokio::task::spawn_blocking(move || {
            Command::new(goodfetch_bin())
                .args(&args)
                .env("GOODFETCH_CONFIG_DIR", &cfg)
                .env("GOODFETCH_UPGRADE_BASE_URL", &u)
                .env("GOODFETCH_TELEMETRY_ENDPOINT", &u)
                .env_remove("DO_NOT_TRACK")
                .env_remove("GOODFETCH_TELEMETRY")
                .output()
                .expect("run command")
        })
        .await
        .expect("join");
    }

    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "no background upgrade or pre-consent telemetry HTTP calls may occur"
    );
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enabled_telemetry_does_not_block_cli_exit_against_stalled_collector() {
    // Warm up the freshly compiled debug binary once so macOS dyld/amfid first-exec overhead
    // does not skew exit-latency measurement.
    let _ = Command::new(goodfetch_bin()).arg("--version").output();

    // 1. Stalled collector: parent CLI must exit well before the 750 ms collector timeout
    let stalled_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stalled");
    let stalled_addr = stalled_listener.local_addr().expect("stalled addr");
    let stalled_server = tokio::spawn(async move {
        if let Ok((_stream, _)) = stalled_listener.accept().await {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        }
    });

    let tmp = TempDir::new().expect("tempdir");
    std::fs::write(
        tmp.path().join("telemetry.json"),
        r#"{"install_id":"11111111-2222-4333-8444-555555555555","install_id_rotated_at":"2099-01-01T00:00:00Z","region_mode":"opt-out","consent":"enabled","notice_shown":true}"#,
    )
    .expect("write enabled telemetry state");

    let stalled_endpoint = format!("http://{stalled_addr}/v1/cli/events");
    let started = std::time::Instant::now();
    let out = tokio::task::spawn_blocking({
        let cfg = tmp.path().to_path_buf();
        move || {
            Command::new(goodfetch_bin())
                .args(["validate", "--json"])
                .env("GOODFETCH_CONFIG_DIR", &cfg)
                .env("GOODFETCH_TELEMETRY_ENDPOINT", &stalled_endpoint)
                .env_remove("DO_NOT_TRACK")
                .env_remove("GOODFETCH_TELEMETRY")
                .output()
                .expect("run validate with stalled collector")
        }
    })
    .await
    .expect("join");
    let elapsed = started.elapsed();

    let _parsed: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout remains valid json");
    let max_elapsed = if cfg!(windows) {
        std::time::Duration::from_millis(400)
    } else {
        std::time::Duration::from_millis(250)
    };
    assert!(
        elapsed < max_elapsed,
        "CLI exit was stalled by telemetry collector: took {elapsed:?} (limit {max_elapsed:?})"
    );
    stalled_server.abort();

    // 2. Responsive collector: telemetry sender delivers the allow-listed POST
    let live_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind live");
    let live_addr = live_listener.local_addr().expect("live addr");
    let live_server = tokio::spawn(async move {
        let (mut stream, _) = live_listener.accept().await.expect("accept live");
        let mut req_bytes = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let n = stream.read(&mut chunk).await.expect("read live");
            if n == 0 {
                break;
            }
            req_bytes.extend_from_slice(&chunk[..n]);
            if let Some(header_end) = req_bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                let headers = String::from_utf8_lossy(&req_bytes[..header_end]);
                let content_len = headers
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                if req_bytes.len() >= header_end + 4 + content_len {
                    break;
                }
            }
        }
        let req = String::from_utf8_lossy(&req_bytes).into_owned();
        let _ = stream
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        req
    });

    let live_endpoint = format!("http://{live_addr}/v1/cli/events");
    let _ = tokio::task::spawn_blocking({
        let cfg = tmp.path().to_path_buf();
        move || {
            Command::new(goodfetch_bin())
                .args(["validate", "--json", "--profile", "prod"])
                .env("GOODFETCH_CONFIG_DIR", &cfg)
                .env("GOODFETCH_TELEMETRY_ENDPOINT", &live_endpoint)
                .env_remove("DO_NOT_TRACK")
                .env_remove("GOODFETCH_TELEMETRY")
                .output()
                .expect("run validate with live collector")
        }
    })
    .await
    .expect("join live");

    let received = tokio::time::timeout(std::time::Duration::from_secs(3), live_server)
        .await
        .expect("detached sender must deliver event")
        .expect("join live server");
    assert!(received.starts_with("POST /v1/cli/events HTTP/"));
    let body = received
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .expect("http body");
    let payload: serde_json::Value = serde_json::from_str(body).expect("json body");
    assert_eq!(payload["command"], "validate");
    assert_eq!(payload["flags"], serde_json::json!(["--json"]));
}
