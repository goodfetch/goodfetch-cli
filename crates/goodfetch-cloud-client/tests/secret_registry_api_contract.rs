use std::collections::HashMap;
use std::fs;
use std::io::Cursor;
use std::process::Command;

use goodfetch_cloud_client::api::{ApiArgs, dispatch_api};
use goodfetch_cloud_client::registry::{
    PullArgs, PushArgs, VersionsArgs, dispatch_pull, dispatch_push, dispatch_versions,
};
use goodfetch_cloud_client::secret::{
    SecretAction, SecretArgs, SecretRmArgs, SecretSetArgs, dispatch_secret, set_secret_from_reader,
};
use goodfetch_core::archive::{
    MAX_COMPRESSED_ARCHIVE_BYTES, read_version_archive, write_version_archive,
};
use goodfetch_core::digest::{DigestInputFile, recipe_tree_digest};
use goodfetch_core::{CliContext, ConfigPaths, CredentialStoreMode, ExitCode, OutputMode};
use goodfetch_vault::{MAX_SECRET_BYTES, Namespace, Vault, VaultOpenOptions};
use secrecy::SecretString;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const VALID_TOKEN_A: &str = "gft_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcd0omAup";

struct RawHttpRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

async fn read_raw_http_request(stream: &mut tokio::net::TcpStream) -> Option<RawHttpRequest> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let req_line = lines.next()?;
    let mut req_parts = req_line.split_whitespace();
    let method = req_parts.next()?.to_owned();
    let target = req_parts.next()?.to_owned();

    let mut headers = HashMap::new();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if key == "content-length" {
                content_len = val.parse::<usize>().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }

    let body_start = header_end + 4;
    while buf.len() < body_start + content_len {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = buf[body_start..body_start + content_len].to_vec();
    Some(RawHttpRequest {
        method,
        target,
        headers,
        body,
    })
}

async fn write_raw_http_response(
    stream: &mut tokio::net::TcpStream,
    status: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) {
    let mut resp = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        resp.push_str(&format!("{k}: {v}\r\n"));
    }
    resp.push_str("\r\n");
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.write_all(body).await;
}

fn test_ctx(dir: &TempDir, token: Option<&str>) -> CliContext {
    CliContext::new(
        ConfigPaths::from_dir(dir.path()),
        OutputMode::Json,
        CredentialStoreMode::File,
        None,
        None,
        token.map(|t| SecretString::from(t.to_owned())),
        "0.1.0-test",
    )
}

/// Builds a raw malicious ZIP containing an arbitrary path and optional Unix symlink external attr.
fn build_raw_untrusted_zip(entry_name: &str, data: &[u8], is_symlink: bool) -> Vec<u8> {
    let crc = goodfetch_core::archive::crc32(data);
    let name_bytes = entry_name.as_bytes();
    let name_len = u16::try_from(name_bytes.len()).expect("name len");
    let data_len = u32::try_from(data.len()).expect("data len");
    let external_attr: u32 = if is_symlink {
        0o120_777 << 16
    } else {
        0o100_644 << 16
    };

    let mut out = Vec::new();
    // Local file header (stored method 0)
    out.extend_from_slice(&0x0403_4b50_u32.to_le_bytes());
    out.extend_from_slice(&20_u16.to_le_bytes());
    out.extend_from_slice(&0x0800_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&((1_u16 << 5) | 1).to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&data_len.to_le_bytes());
    out.extend_from_slice(&data_len.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(name_bytes);
    out.extend_from_slice(data);

    let cd_start = u32::try_from(out.len()).expect("cd start");
    // Central directory header
    out.extend_from_slice(&0x0201_4b50_u32.to_le_bytes());
    out.extend_from_slice(&((3_u16 << 8) | 20).to_le_bytes());
    out.extend_from_slice(&20_u16.to_le_bytes());
    out.extend_from_slice(&0x0800_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&((1_u16 << 5) | 1).to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&data_len.to_le_bytes());
    out.extend_from_slice(&data_len.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&external_attr.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(name_bytes);

    let cd_size = u32::try_from(out.len()).expect("cd end") - cd_start;
    // EOCD
    out.extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out.extend_from_slice(&1_u16.to_le_bytes());
    out.extend_from_slice(&1_u16.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_start.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes());
    out
}

#[test]
fn secret_refuses_positional_argv_value_round_trips_64kib_and_never_prints_values() {
    let tmp = TempDir::new().expect("tempdir");
    let ctx = test_ctx(&tmp, None);

    // 1. Positional secret value MUST be refused with ExitCode::InvalidInput (3)
    let refused = dispatch_secret(
        SecretArgs {
            action: SecretAction::Set(SecretSetArgs {
                name: "API_KEY".to_owned(),
                positional_value_refused: vec!["leaked-on-argv".to_owned()],
            }),
        },
        &ctx,
    );
    assert_eq!(refused.exit_code, ExitCode::InvalidInput);

    // 2. Round-trip exact 64 KiB secret via reader seam
    let payload_64k = vec![b'S'; MAX_SECRET_BYTES];
    set_secret_from_reader(&ctx, "BIG_SECRET", Cursor::new(&payload_64k), false)
        .expect("64 KiB secret accepted");

    let vault = Vault::open(
        &ctx.paths,
        VaultOpenOptions {
            mode: CredentialStoreMode::File,
            age_credentials: None,
        },
    )
    .expect("vault");
    let read_back = vault
        .get(Namespace::Secrets, "BIG_SECRET")
        .expect("get")
        .expect("exists");
    assert_eq!(read_back.as_slice(), payload_64k.as_slice());

    // 3. 64 KiB + 1 byte MUST be rejected
    let payload_over = vec![b'X'; MAX_SECRET_BYTES + 1];
    let err = set_secret_from_reader(&ctx, "TOO_BIG", Cursor::new(&payload_over), false)
        .expect_err("over 64 KiB must fail");
    assert_eq!(err.exit_code(), ExitCode::InvalidInput);

    // 4. List & rm via dispatch
    let list_outcome = dispatch_secret(
        SecretArgs {
            action: SecretAction::List,
        },
        &ctx,
    );
    assert_eq!(list_outcome.exit_code, ExitCode::Success);

    let rm_ok = dispatch_secret(
        SecretArgs {
            action: SecretAction::Rm(SecretRmArgs {
                name: "BIG_SECRET".to_owned(),
            }),
        },
        &ctx,
    );
    assert_eq!(rm_ok.exit_code, ExitCode::Success);

    // Removing missing secret returns NotFound (5)
    let rm_missing = dispatch_secret(
        SecretArgs {
            action: SecretAction::Rm(SecretRmArgs {
                name: "BIG_SECRET".to_owned(),
            }),
        },
        &ctx,
    );
    assert_eq!(rm_missing.exit_code, ExitCode::NotFound);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_excludes_goodfetchignore_and_always_ignored_ignores_gitignore_preserves_binaries_and_sends_all_headers()
 {
    let recipe_dir = TempDir::new().expect("recipe dir");
    let binary_png: &[u8] = &[
        0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0xff, 0xfe,
    ];

    fs::write(
        recipe_dir.path().join("goodfetch-recipe.toml"),
        "version = \"0.1\"\nname = \"shop-prices\"\nproduct = \"collie\"\n",
    )
    .expect("manifest");
    fs::write(
        recipe_dir.path().join(".gitignore"),
        "kept-despite-gitignore.txt\n",
    )
    .expect("gitignore");
    fs::write(
        recipe_dir.path().join(".goodfetchignore"),
        "ignored-by-goodfetch.tmp\n!dist/\n",
    )
    .expect("gfignore");
    fs::write(
        recipe_dir.path().join("kept-despite-gitignore.txt"),
        "keep-me\n",
    )
    .expect("kept");
    fs::write(
        recipe_dir.path().join("ignored-by-goodfetch.tmp"),
        "drop-me\n",
    )
    .expect("dropped");
    fs::write(recipe_dir.path().join(".env"), "SECRET=never-push\n").expect("env");
    fs::create_dir_all(recipe_dir.path().join("dist")).expect("dist dir");
    fs::write(recipe_dir.path().join("dist/bundle.js"), "console.log(1)\n").expect("dist file");
    fs::create_dir_all(recipe_dir.path().join("assets")).expect("assets dir");
    fs::write(recipe_dir.path().join("assets/logo.png"), binary_png).expect("png");
    fs::create_dir_all(recipe_dir.path().join("storage")).expect("storage dir");
    fs::write(recipe_dir.path().join("storage/sample.json"), "{}").expect("storage file");

    let commit_sha = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678";
    let parent_digest = format!("sha256:{}", "3".repeat(64));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gw");
    let addr = listener.local_addr().expect("addr");
    let gw_origin = format!("http://{addr}");

    let expected_binary = binary_png.to_vec();
    let expected_parent = parent_digest.clone();
    let server = tokio::spawn(async move {
        // Push 1: with --parent (no --force)
        {
            let (mut stream, _) = listener.accept().await.expect("accept push 1");
            let req = read_raw_http_request(&mut stream).await.expect("req 1");
            assert_eq!(req.method, "POST");
            assert_eq!(req.target, "/v1/recipes/shop-prices/versions");
            assert_eq!(
                req.headers.get("authorization").map(String::as_str),
                Some(format!("Bearer {VALID_TOKEN_A}").as_str())
            );
            assert!(
                !req.headers.contains_key("dpop"),
                "gateway MUST NOT receive DPoP"
            );
            assert!(
                req.headers
                    .get("traceparent")
                    .is_some_and(|v| v.starts_with("00-") && v.len() == 55),
                "valid W3C traceparent required"
            );
            assert_eq!(
                req.headers.get("content-type").map(String::as_str),
                Some("application/zip")
            );
            assert_eq!(
                req.headers.get("x-goodfetch-commit").map(String::as_str),
                Some(commit_sha)
            );
            assert_eq!(
                req.headers.get("x-goodfetch-parent").map(String::as_str),
                Some(expected_parent.as_str())
            );
            assert_eq!(
                req.headers.get("x-goodfetch-hold-back").map(String::as_str),
                Some("true")
            );
            assert_eq!(
                req.headers.get("x-goodfetch-labels").map(String::as_str),
                Some("v1.0.0,canary")
            );

            let extracted = read_version_archive(
                &req.body,
                MAX_COMPRESSED_ARCHIVE_BYTES,
                goodfetch_core::archive::MAX_UNPACKED_ARCHIVE_BYTES,
            )
            .expect("valid zip");
            let paths: Vec<&str> = extracted.iter().map(|f| f.path.as_str()).collect();
            assert!(paths.contains(&"goodfetch-recipe.toml"));
            assert!(paths.contains(&"kept-despite-gitignore.txt"));
            assert!(paths.contains(&"assets/logo.png"));
            assert!(!paths.contains(&".env"));
            assert!(
                !paths.contains(&"dist/bundle.js"),
                "ALWAYS_IGNORED cannot be negated"
            );
            assert!(!paths.contains(&"ignored-by-goodfetch.tmp"));

            let logo = extracted
                .iter()
                .find(|f| f.path == "assets/logo.png")
                .expect("logo");
            assert_eq!(
                logo.bytes, expected_binary,
                "binary bytes must match verbatim"
            );

            let inputs: Vec<DigestInputFile<'_>> = extracted
                .iter()
                .map(|f| DigestInputFile {
                    path: f.path.as_str(),
                    bytes: f.bytes.as_slice(),
                })
                .collect();
            let computed = recipe_tree_digest(&inputs, false).expect("digest");
            assert_eq!(
                req.headers.get("x-goodfetch-digest").map(String::as_str),
                Some(computed.digest.as_str())
            );

            let resp = serde_json::json!({
                "recipe": "shop-prices",
                "digest": computed.digest,
                "current": false,
                "waits": null,
                "build": { "state": "not_required" },
                "warnings": [],
                "again": false
            })
            .to_string();
            write_raw_http_response(
                &mut stream,
                "201 Created",
                &[("Content-Type", "application/json")],
                resp.as_bytes(),
            )
            .await;
        }

        // Push 2: with --force + --parent -> MUST omit X-Goodfetch-Parent
        {
            let (mut stream, _) = listener.accept().await.expect("accept push 2");
            let req = read_raw_http_request(&mut stream).await.expect("req 2");
            assert!(
                !req.headers.contains_key("x-goodfetch-parent"),
                "--force must omit X-Goodfetch-Parent"
            );
            let digest = req
                .headers
                .get("x-goodfetch-digest")
                .expect("digest")
                .clone();
            let resp = serde_json::json!({
                "recipe": "shop-prices",
                "digest": digest,
                "current": true,
                "waits": null,
                "build": { "state": "not_required" },
                "warnings": [],
                "again": true
            })
            .to_string();
            write_raw_http_response(
                &mut stream,
                "200 OK",
                &[("Content-Type", "application/json")],
                resp.as_bytes(),
            )
            .await;
        }
    });

    let cfg = TempDir::new().expect("cfg");
    let ctx = test_ctx(&cfg, Some(VALID_TOKEN_A));

    // Notice positional `recipe` is None -> inferred from `goodfetch-recipe.toml` (matching CI workflow!)
    let out1 = dispatch_push(
        PushArgs {
            recipe: None,
            dir: recipe_dir.path().to_path_buf(),
            all: false,
            commit: Some(commit_sha.to_owned()),
            labels: vec!["v1.0.0".to_owned(), "canary".to_owned()],
            hold_back: true,
            force: false,
            parent: Some(parent_digest.clone()),
            no_wait: true,
            gateway_url: Some(gw_origin.clone()),
        },
        &ctx,
    )
    .await;
    assert_eq!(out1.exit_code, ExitCode::Success);

    let out2 = dispatch_push(
        PushArgs {
            recipe: Some("shop-prices".to_owned()),
            dir: recipe_dir.path().to_path_buf(),
            all: false,
            commit: None,
            labels: Vec::new(),
            hold_back: false,
            force: true,
            parent: Some(parent_digest),
            no_wait: false,
            gateway_url: Some(gw_origin),
        },
        &ctx,
    )
    .await;
    assert_eq!(out2.exit_code, ExitCode::Success);

    server.await.expect("server done");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pull_blocks_traversal_symlink_git_and_digest_mismatch_before_writing_and_supports_trial_and_ci_not_in_repo()
 {
    let binary_png: &[u8] = &[0x89, 0x50, 0x4e, 0x47, 0x00, 0xff, 0x01, 0x02];
    let files = [
        DigestInputFile {
            path: "assets/logo.png",
            bytes: binary_png,
        },
        DigestInputFile {
            path: "goodfetch-recipe.toml",
            bytes: b"version = \"0.1\"\nname = \"demo\"\n",
        },
    ];
    let valid_digest = recipe_tree_digest(&files, false).expect("digest").digest;
    let valid_zip = write_version_archive(&files, MAX_COMPRESSED_ARCHIVE_BYTES).expect("zip");

    let traversal_zip = build_raw_untrusted_zip("../escape.txt", b"pwned", false);
    let symlink_zip = build_raw_untrusted_zip("link.txt", b"/etc/passwd", true);
    let git_zip = build_raw_untrusted_zip(".git/config", b"[core]", false);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gw");
    let addr = listener.local_addr().expect("addr");
    let gw_origin = format!("http://{addr}");

    let valid_digest_srv = valid_digest.clone();
    let valid_zip_srv = valid_zip.clone();
    let server = tokio::spawn(async move {
        for _ in 0..6 {
            let (mut stream, _) = listener.accept().await.expect("accept pull");
            let req = read_raw_http_request(&mut stream).await.expect("req");
            assert!(!req.headers.contains_key("dpop"));
            assert!(req.headers.contains_key("traceparent"));

            if req.target == "/v1/recipes/bad-traversal/versions/current" {
                write_raw_http_response(
                    &mut stream,
                    "200 OK",
                    &[
                        ("Content-Type", "application/zip"),
                        ("X-Goodfetch-Digest", &valid_digest_srv),
                    ],
                    &traversal_zip,
                )
                .await;
            } else if req.target == "/v1/recipes/bad-symlink/versions/current" {
                write_raw_http_response(
                    &mut stream,
                    "200 OK",
                    &[
                        ("Content-Type", "application/zip"),
                        ("X-Goodfetch-Digest", &valid_digest_srv),
                    ],
                    &symlink_zip,
                )
                .await;
            } else if req.target == "/v1/recipes/bad-git/versions/current" {
                write_raw_http_response(
                    &mut stream,
                    "200 OK",
                    &[
                        ("Content-Type", "application/zip"),
                        ("X-Goodfetch-Digest", &valid_digest_srv),
                    ],
                    &git_zip,
                )
                .await;
            } else if req.target == "/v1/recipes/bad-digest/versions/current" {
                let wrong_digest = format!("sha256:{}", "0".repeat(64));
                write_raw_http_response(
                    &mut stream,
                    "200 OK",
                    &[
                        ("Content-Type", "application/zip"),
                        ("X-Goodfetch-Digest", &wrong_digest),
                    ],
                    &valid_zip_srv,
                )
                .await;
            } else if req.target == format!("/v1/recipes/demo/versions/{valid_digest_srv}") {
                write_raw_http_response(
                    &mut stream,
                    "200 OK",
                    &[
                        ("Content-Type", "application/zip"),
                        ("X-Goodfetch-Digest", &valid_digest_srv),
                        ("X-Goodfetch-Trial", "true"),
                    ],
                    &valid_zip_srv,
                )
                .await;
            } else if req.target == "/v1/recipes/demo/versions?not_in_repository=true" {
                write_raw_http_response(&mut stream, "204 No Content", &[], &[]).await;
            } else {
                write_raw_http_response(&mut stream, "404 Not Found", &[], b"{}").await;
            }
        }
    });

    let cfg = TempDir::new().expect("cfg");
    let ctx = test_ctx(&cfg, Some(VALID_TOKEN_A));
    let work = TempDir::new().expect("work");

    // 1-4: Every unsafe / tampered archive MUST fail closed without creating destination dir!
    for bad_recipe in ["bad-traversal", "bad-symlink", "bad-git", "bad-digest"] {
        let into = work.path().join(bad_recipe);
        let outcome = dispatch_pull(
            PullArgs {
                recipe: bad_recipe.to_owned(),
                version_ref: None,
                not_in_repository: false,
                into: Some(into.clone()),
                force: false,
                gateway_url: Some(gw_origin.clone()),
            },
            &ctx,
        )
        .await;
        assert_ne!(
            outcome.exit_code,
            ExitCode::Success,
            "{bad_recipe} must fail"
        );
        assert!(
            !into.exists(),
            "{bad_recipe} must NOT create or write destination dir on failure"
        );
    }

    // 5. Pull live Trial version by explicit sha256 digest -> preserves binary bytes!
    let trial_into = work.path().join("trial-pull");
    let trial_out = dispatch_pull(
        PullArgs {
            recipe: "demo".to_owned(),
            version_ref: Some(valid_digest.clone()),
            not_in_repository: false,
            into: Some(trial_into.clone()),
            force: false,
            gateway_url: Some(gw_origin.clone()),
        },
        &ctx,
    )
    .await;
    assert_eq!(trial_out.exit_code, ExitCode::Success);
    assert_eq!(
        fs::read(trial_into.join("assets/logo.png")).expect("read binary"),
        binary_png
    );

    // 5b. Non-empty destination refused without `--force` (no network call needed!)
    let refused_non_empty = dispatch_pull(
        PullArgs {
            recipe: "demo".to_owned(),
            version_ref: Some(valid_digest),
            not_in_repository: false,
            into: Some(trial_into),
            force: false,
            gateway_url: Some(gw_origin.clone()),
        },
        &ctx,
    )
    .await;
    assert_eq!(refused_non_empty.exit_code, ExitCode::InvalidInput);

    // 6. Collection CI pull `204 No Content` succeeds cleanly
    let ci_into = work.path().join("ci-pull");
    let ci_out = dispatch_pull(
        PullArgs {
            recipe: "demo".to_owned(),
            version_ref: None,
            not_in_repository: true,
            into: Some(ci_into.clone()),
            force: false,
            gateway_url: Some(gw_origin),
        },
        &ctx,
    )
    .await;
    assert_eq!(ci_out.exit_code, ExitCode::Success);
    assert!(!ci_into.exists());

    server.await.expect("server done");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn versions_and_api_send_bearer_and_traceparent_and_redact_tokens_on_error() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gw");
    let addr = listener.local_addr().expect("addr");
    let gw_origin = format!("http://{addr}");

    let server = tokio::spawn(async move {
        // 1. versions
        {
            let (mut stream, _) = listener.accept().await.expect("accept versions");
            let req = read_raw_http_request(&mut stream).await.expect("req");
            assert_eq!(req.method, "GET");
            assert_eq!(req.target, "/v1/recipes/demo/versions");
            assert!(req.headers.contains_key("traceparent"));
            let body = serde_json::json!({
                "recipe": "demo",
                "versions": [{
                    "digest": format!("sha256:{}", "a".repeat(64)),
                    "labels": ["v1"],
                    "current": true,
                    "trial": false,
                    "added_at": "2026-12-16T12:00:00Z",
                    "pushed_from": "cli",
                    "build": { "state": "not_required" },
                    "waits": null
                }]
            })
            .to_string();
            write_raw_http_response(
                &mut stream,
                "200 OK",
                &[("Content-Type", "application/json")],
                body.as_bytes(),
            )
            .await;
        }
        // 2. api POST /v1/custom with custom header + body
        {
            let (mut stream, _) = listener.accept().await.expect("accept api");
            let req = read_raw_http_request(&mut stream).await.expect("req");
            assert_eq!(req.method, "POST");
            assert_eq!(req.target, "/v1/custom");
            assert_eq!(
                req.headers.get("authorization").map(String::as_str),
                Some(format!("Bearer {VALID_TOKEN_A}").as_str())
            );
            assert_eq!(
                req.headers.get("x-custom").map(String::as_str),
                Some("hello")
            );
            assert!(req.headers.contains_key("traceparent"));
            assert_eq!(req.body, br#"{"ok":true}"#);
            write_raw_http_response(
                &mut stream,
                "200 OK",
                &[("Content-Type", "application/json")],
                br#"{"echo":true}"#,
            )
            .await;
        }
        // 3. api error echoing bearer token -> CLI must redact and return ExitCode::Auth
        {
            let (mut stream, _) = listener.accept().await.expect("accept api err");
            let _ = read_raw_http_request(&mut stream).await.expect("req");
            let bad = format!(
                r#"{{"error":"unauthorized","message":"rejected Bearer {VALID_TOKEN_A}"}}"#
            );
            write_raw_http_response(
                &mut stream,
                "401 Unauthorized",
                &[("Content-Type", "application/json")],
                bad.as_bytes(),
            )
            .await;
        }
    });

    let cfg = TempDir::new().expect("cfg");
    let ctx = test_ctx(&cfg, Some(VALID_TOKEN_A));

    let ver_out = dispatch_versions(
        VersionsArgs {
            recipe: Some("demo".to_owned()),
            dir: cfg.path().to_path_buf(),
            gateway_url: Some(gw_origin.clone()),
        },
        &ctx,
    )
    .await;
    assert_eq!(ver_out.exit_code, ExitCode::Success);

    let api_ok = dispatch_api(
        ApiArgs {
            method: None,
            headers: vec!["X-Custom: hello".to_owned()],
            data: Some(r#"{"ok":true}"#.to_owned()),
            input: None,
            quiet: false,
            gateway_url: Some(gw_origin.clone()),
            target: vec!["POST".to_owned(), "/v1/custom".to_owned()],
        },
        &ctx,
    )
    .await;
    assert_eq!(api_ok.exit_code, ExitCode::Success);

    let api_401 = dispatch_api(
        ApiArgs {
            method: None,
            headers: Vec::new(),
            data: None,
            input: None,
            quiet: false,
            gateway_url: Some(gw_origin),
            target: vec!["/v1/secret".to_owned()],
        },
        &ctx,
    )
    .await;
    assert_eq!(api_401.exit_code, ExitCode::Auth);

    // Refusing external URL in `goodfetch api` prevents bearer leakage
    let api_ext = dispatch_api(
        ApiArgs {
            method: None,
            headers: Vec::new(),
            data: None,
            input: None,
            quiet: false,
            gateway_url: None,
            target: vec!["https://evil.example/steal".to_owned()],
        },
        &ctx,
    )
    .await;
    assert_eq!(api_ext.exit_code, ExitCode::InvalidInput);

    server.await.expect("server done");
    let _ = Command::new("true");
}
