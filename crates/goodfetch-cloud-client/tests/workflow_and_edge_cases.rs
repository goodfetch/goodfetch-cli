mod common;

use std::collections::HashMap;
use std::fs;
use std::io::Cursor;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::{
    VALID_TOKEN_A, make_ctx, read_http_request as read_req, write_http_response as write_resp,
};
use goodfetch_cloud_client::api::{ApiArgs, dispatch_api_with_io};
use goodfetch_cloud_client::auth::{
    CiOidcProviderEnv, LoginArgs, WhoamiArgs, dispatch_login_with_io, dispatch_whoami_with_io,
    exchange_ci_oidc, login_device_with_hook, login_pkce_with_hook,
};
use goodfetch_cloud_client::http::build_http_client;
use goodfetch_cloud_client::profiles::{
    AuthAction, AuthArgs, AuthRenameArgs, AuthSwitchArgs, ProfileRecord, ProfilesFile,
    dispatch_auth_with_io, vault_token_key,
};
use goodfetch_cloud_client::registry::{
    PullArgs, PushArgs, dispatch_pull_with_io, dispatch_push_with_io, dispatch_push_with_stdio,
};
use goodfetch_cloud_client::secret::{
    SecretAction, SecretArgs, SecretSetArgs, dispatch_secret_with_io, set_secret_from_reader,
};
use goodfetch_core::archive::{MAX_COMPRESSED_ARCHIVE_BYTES, write_version_archive};
use goodfetch_core::digest::{DigestInputFile, recipe_tree_digest};
use goodfetch_core::{ConfigPaths, CredentialStoreMode, ExitCode, OutputMode};
use goodfetch_vault::{Namespace, Vault, VaultOpenOptions};
use secrecy::SecretString;
use tempfile::TempDir;
use tokio::net::TcpListener;
use url::Url;

const FIXTURE_COMMIT: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pull_not_in_repository_json_matches_exact_ci_workflow_contract_on_204_and_200_with_and_without_base_commit()
 {
    let files = [
        DigestInputFile {
            path: "goodfetch-recipe.toml",
            bytes: b"version = \"0.1\"\nname = \"shop\"\n",
        },
        DigestInputFile {
            path: "src/main.ts",
            bytes: b"export const run = () => 1\n",
        },
    ];
    let digest = recipe_tree_digest(&files, false).expect("digest").digest;
    let zip_bytes = write_version_archive(&files, MAX_COMPRESSED_ARCHIVE_BYTES).expect("zip");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gw");
    let addr = listener.local_addr().expect("addr");
    let gw_origin = format!("http://{addr}");

    let digest_srv = digest.clone();
    let zip_srv = zip_bytes.clone();
    let server = tokio::spawn(async move {
        // 1. 204 No Content
        {
            let (mut stream, _) = listener.accept().await.expect("accept 1");
            let req = read_req(&mut stream).await.expect("req 1");
            assert_eq!(req.method, "GET");
            assert_eq!(
                req.target,
                "/v1/recipes/shop/versions?not_in_repository=true"
            );
            write_resp(&mut stream, "204 No Content", &[], &[]).await;
        }
        // 2. 200 OK WITH X-Goodfetch-Base-Commit
        {
            let (mut stream, _) = listener.accept().await.expect("accept 2");
            let req = read_req(&mut stream).await.expect("req 2");
            assert_eq!(
                req.target,
                "/v1/recipes/shop/versions?not_in_repository=true"
            );
            write_resp(
                &mut stream,
                "200 OK",
                &[
                    ("Content-Type", "application/zip"),
                    ("X-Goodfetch-Digest", &digest_srv),
                    ("X-Goodfetch-Base-Commit", FIXTURE_COMMIT),
                ],
                &zip_srv,
            )
            .await;
        }
        // 3. 200 OK WITHOUT X-Goodfetch-Base-Commit (base_commit MUST be null!)
        {
            let (mut stream, _) = listener.accept().await.expect("accept 3");
            let req = read_req(&mut stream).await.expect("req 3");
            assert_eq!(
                req.target,
                "/v1/recipes/shop/versions?not_in_repository=true"
            );
            write_resp(
                &mut stream,
                "200 OK",
                &[
                    ("Content-Type", "application/zip"),
                    ("X-Goodfetch-Digest", &digest_srv),
                ],
                &zip_srv,
            )
            .await;
        }
        // 4. 200 OK Trial version pull
        {
            let (mut stream, _) = listener.accept().await.expect("accept 4");
            let req = read_req(&mut stream).await.expect("req 4");
            assert_eq!(
                req.target,
                format!("/v1/recipes/shop/versions/{digest_srv}")
            );
            write_resp(
                &mut stream,
                "200 OK",
                &[
                    ("Content-Type", "application/zip"),
                    ("X-Goodfetch-Digest", &digest_srv),
                    ("X-Goodfetch-Trial", "true"),
                ],
                &zip_srv,
            )
            .await;
        }
    });

    let cfg = TempDir::new().expect("cfg");
    let work = TempDir::new().expect("work");
    let ctx_json = make_ctx(
        &cfg,
        OutputMode::Json,
        CredentialStoreMode::File,
        None,
        Some(VALID_TOKEN_A),
    );

    // Case 1: 204 -> EXACT `{"changed":false}` with ZERO extra keys!
    let mut out1 = Vec::new();
    let mut err1 = Vec::new();
    let res1 = dispatch_pull_with_io(
        PullArgs {
            recipe: "shop".to_owned(),
            version_ref: None,
            version: None,
            not_in_repository: true,
            into: Some(work.path().join("pull-204")),
            force: false,
            gateway_url: Some(gw_origin.clone()),
        },
        &ctx_json,
        &mut out1,
        &mut err1,
    )
    .await;
    assert_eq!(res1.exit_code, ExitCode::Success);
    assert_eq!(
        String::from_utf8(out1).expect("utf8").trim(),
        r#"{"changed":false}"#
    );
    assert!(err1.is_empty());

    // Case 2: 200 with base_commit -> EXACT 3 keys `changed`, `digest`, `base_commit`
    let mut out2 = Vec::new();
    let mut err2 = Vec::new();
    let into2 = work.path().join("pull-200-base");
    let res2 = dispatch_pull_with_io(
        PullArgs {
            recipe: "shop".to_owned(),
            version_ref: None,
            version: None,
            not_in_repository: true,
            into: Some(into2.clone()),
            force: false,
            gateway_url: Some(gw_origin.clone()),
        },
        &ctx_json,
        &mut out2,
        &mut err2,
    )
    .await;
    assert_eq!(res2.exit_code, ExitCode::Success);
    let json2: serde_json::Value = serde_json::from_slice(&out2).expect("valid json");
    let obj2 = json2.as_object().expect("json object");
    assert_eq!(obj2.len(), 3, "must have strictly 3 keys: {json2}");
    assert_eq!(json2["changed"], true);
    assert_eq!(json2["digest"], digest);
    assert_eq!(json2["base_commit"], FIXTURE_COMMIT);
    assert!(into2.join("src/main.ts").is_file());

    // Case 3: 200 without base_commit -> `base_commit: null`
    let mut out3 = Vec::new();
    let mut err3 = Vec::new();
    let into3 = work.path().join("pull-200-null");
    let res3 = dispatch_pull_with_io(
        PullArgs {
            recipe: "shop".to_owned(),
            version_ref: None,
            version: None,
            not_in_repository: true,
            into: Some(into3),
            force: false,
            gateway_url: Some(gw_origin.clone()),
        },
        &ctx_json,
        &mut out3,
        &mut err3,
    )
    .await;
    assert_eq!(res3.exit_code, ExitCode::Success);
    let json3: serde_json::Value = serde_json::from_slice(&out3).expect("valid json");
    let obj3 = json3.as_object().expect("json object");
    assert_eq!(obj3.len(), 3, "must have strictly 3 keys: {json3}");
    assert_eq!(json3["changed"], true);
    assert_eq!(json3["digest"], digest);
    assert!(json3["base_commit"].is_null());

    // Case 4: Trial version surfaces `trial: true` in JSON
    let mut out4 = Vec::new();
    let mut err4 = Vec::new();
    let res4 = dispatch_pull_with_io(
        PullArgs {
            recipe: "shop".to_owned(),
            version_ref: Some(digest.clone()),
            version: None,
            not_in_repository: false,
            into: Some(work.path().join("pull-trial")),
            force: false,
            gateway_url: Some(gw_origin),
        },
        &ctx_json,
        &mut out4,
        &mut err4,
    )
    .await;
    assert_eq!(res4.exit_code, ExitCode::Success);
    let json4: serde_json::Value = serde_json::from_slice(&out4).expect("valid json");
    assert_eq!(json4["trial"], true);
    assert_eq!(json4["digest"], digest);

    server.await.expect("server done");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_warns_storage_on_stderr_keeps_stdout_strict_7_key_json_supports_all_and_maps_http_errors()
 {
    let mono = TempDir::new().expect("monorepo");
    let r_a = mono.path().join("recipes/alpha");
    let r_b = mono.path().join("recipes/beta");
    fs::create_dir_all(r_a.join("storage")).expect("mkdir a");
    fs::create_dir_all(&r_b).expect("mkdir b");
    fs::write(
        r_a.join("goodfetch-recipe.toml"),
        "version = \"0.1\"\nname = \"alpha\"\n",
    )
    .expect("a");
    fs::write(r_a.join("storage/local.json"), "{}").expect("a storage");
    fs::write(
        r_b.join("goodfetch-cloud.toml"),
        "format = \"1\"\nname = \"beta\"\n",
    )
    .expect("b");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gw");
    let addr = listener.local_addr().expect("addr");
    let gw_origin = format!("http://{addr}");

    let server = tokio::spawn(async move {
        // 1 & 2: `--all` pushes alpha and beta
        for expected_name in ["alpha", "beta"] {
            let (mut stream, _) = listener.accept().await.expect("accept all");
            let req = read_req(&mut stream).await.expect("req");
            assert_eq!(req.target, format!("/v1/recipes/{expected_name}/versions"));
            assert!(!req.body.is_empty(), "push body must contain ZIP bytes");
            let digest = req.headers["x-goodfetch-digest"].clone();
            let body = serde_json::json!({
                "recipe": expected_name,
                "digest": digest,
                "current": true,
                "waits": null,
                "build": { "state": "not_required" },
                "warnings": [],
                "again": false
            })
            .to_string();
            write_resp(
                &mut stream,
                "201 Created",
                &[("Content-Type", "application/json")],
                body.as_bytes(),
            )
            .await;
        }
        // 3. Single push -> 403 forbidden role -> ExitCode::Auth (2)
        {
            let (mut stream, _) = listener.accept().await.expect("accept 403");
            let _ = read_req(&mut stream).await.expect("req");
            write_resp(
                &mut stream,
                "403 Forbidden",
                &[("Content-Type", "application/json")],
                br#"{"error":"forbidden","reason":"role","message":"member role cannot push"}"#,
            )
            .await;
        }
        // 4. Single push -> 422 ignored_files_refused -> ExitCode::InvalidInput (3)
        {
            let (mut stream, _) = listener.accept().await.expect("accept 422");
            let _ = read_req(&mut stream).await.expect("req");
            write_resp(
                &mut stream,
                "422 Unprocessable Entity",
                &[("Content-Type", "application/json")],
                br#"{"error":"ignored_files_refused","message":"ignored files","paths":[".env"]}"#,
            )
            .await;
        }
        // 5. Single push -> 404 version_not_found -> ExitCode::NotFound (5)
        {
            let (mut stream, _) = listener.accept().await.expect("accept 404");
            let _ = read_req(&mut stream).await.expect("req");
            write_resp(
                &mut stream,
                "404 Not Found",
                &[("Content-Type", "application/json")],
                br#"{"error":"version_not_found","message":"recipe missing"}"#,
            )
            .await;
        }
        // 6. Single push -> 503 competing_delete_in_flight -> ExitCode::General (1)
        {
            let (mut stream, _) = listener.accept().await.expect("accept 503");
            let _ = read_req(&mut stream).await.expect("req");
            write_resp(
                &mut stream,
                "503 Service Unavailable",
                &[("Content-Type", "application/json")],
                br#"{"error":"competing_delete_in_flight","message":"competing retention delete in flight; retry shortly"}"#,
            )
            .await;
        }
    });

    let cfg = TempDir::new().expect("cfg");
    let ctx = make_ctx(
        &cfg,
        OutputMode::Json,
        CredentialStoreMode::File,
        None,
        Some(VALID_TOKEN_A),
    );

    // `--all` pushes both recipes, emits storage/ warning strictly on stderr, and keeps stdout strict JSON
    let mut out_all = Vec::new();
    let mut err_all = Vec::new();
    let res_all = dispatch_push_with_io(
        PushArgs {
            recipe: None,
            dir: mono.path().to_path_buf(),
            all: true,
            commit: None,
            labels: Vec::new(),
            hold_back: false,
            force: false,
            parent: None,
            no_wait: false,
            gateway_url: Some(gw_origin.clone()),
        },
        &ctx,
        &mut out_all,
        &mut err_all,
    )
    .await;
    assert_eq!(res_all.exit_code, ExitCode::Success);
    let all_json: serde_json::Value = serde_json::from_slice(&out_all).expect("strict json stdout");
    let results = all_json["results"].as_array().expect("results array");
    assert_eq!(results.len(), 2);
    assert_eq!(results[0].as_object().expect("7 keys").len(), 7);
    assert_eq!(results[0]["recipe"], "alpha");
    assert_eq!(results[1]["recipe"], "beta");
    let stderr_text = String::from_utf8(err_all).expect("utf8 stderr");
    assert!(
        stderr_text.contains("storage/"),
        "expected unignored storage/ warning on stderr, got: {stderr_text}"
    );

    // Semantic HTTP error exit code & error code mappings: 403->2, 422->3, 404->5, 503->1
    for (expected_exit, expected_code) in [
        (ExitCode::Auth, "forbidden"),
        (ExitCode::InvalidInput, "ignored_files_refused"),
        (ExitCode::NotFound, "version_not_found"),
        (ExitCode::General, "competing_delete_in_flight"),
    ] {
        let mut o = Vec::new();
        let mut e = Vec::new();
        let res = dispatch_push_with_io(
            PushArgs {
                recipe: Some("beta".to_owned()),
                dir: r_b.clone(),
                all: false,
                commit: None,
                labels: Vec::new(),
                hold_back: false,
                force: false,
                parent: None,
                no_wait: false,
                gateway_url: Some(gw_origin.clone()),
            },
            &ctx,
            &mut o,
            &mut e,
        )
        .await;
        assert_eq!(res.exit_code, expected_exit);
        let err_json: serde_json::Value = serde_json::from_slice(&o).expect("error json on stdout");
        assert_eq!(err_json["error"]["code"], expected_code);
        assert_eq!(err_json["error"]["exit_code"], expected_exit.as_u8());
    }

    server.await.expect("server done");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_list_switch_rename_never_touch_vault_and_rename_preserves_whoami_vault_lookup() {
    let cfg = TempDir::new().expect("cfg");
    let paths = ConfigPaths::from_dir(cfg.path());
    let tenant_id = "11111111-2222-4333-8111-555555555555";
    let token_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";

    // Write a corrupt vault file AND use CredentialStoreMode::Age with NO age credentials:
    // if `auth list`, `auth switch`, or `auth rename` ever touched the vault or keychain, they would fail!
    fs::write(paths.vault_file(), b"intentionally-corrupt-vault").expect("corrupt vault");

    let mut pf = ProfilesFile::default();
    pf.upsert_profile(
        "acme",
        ProfileRecord {
            tenant_id: tenant_id.to_owned(),
            tenant_slug: "acme".to_owned(),
            tenant_name: "Acme".to_owned(),
            role: "operator".to_owned(),
            token_id: token_id.to_owned(),
            token_name: "laptop".to_owned(),
            dashboard_url: "http://127.0.0.1:3200".to_owned(),
            gateway_url: "http://127.0.0.1:3500".to_owned(),
        },
        true,
    )
    .expect("upsert");
    pf.save(&paths).expect("save");

    let no_keychain_ctx = make_ctx(&cfg, OutputMode::Json, CredentialStoreMode::Age, None, None);

    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(
        dispatch_auth_with_io(
            AuthArgs {
                action: AuthAction::List
            },
            &no_keychain_ctx,
            &mut out,
            &mut err
        )
        .exit_code,
        ExitCode::Success
    );
    let list_json: serde_json::Value = serde_json::from_slice(&out).expect("list json");
    assert_eq!(list_json["active"], "acme");

    out.clear();
    assert_eq!(
        dispatch_auth_with_io(
            AuthArgs {
                action: AuthAction::Rename(AuthRenameArgs {
                    old_name: "acme".to_owned(),
                    new_name: "prod".to_owned(),
                }),
            },
            &no_keychain_ctx,
            &mut out,
            &mut err
        )
        .exit_code,
        ExitCode::Success
    );

    out.clear();
    assert_eq!(
        dispatch_auth_with_io(
            AuthArgs {
                action: AuthAction::Switch(AuthSwitchArgs {
                    name: "prod".to_owned()
                }),
            },
            &no_keychain_ctx,
            &mut out,
            &mut err
        )
        .exit_code,
        ExitCode::Success
    );

    // Now replace corrupt vault with real vault holding token under `(tenant_id, token_id)` and
    // confirm `whoami` works under renamed profile `prod`!
    fs::remove_file(paths.vault_file()).expect("rm corrupt vault");
    let vault = Vault::open(
        &paths,
        VaultOpenOptions {
            mode: CredentialStoreMode::File,
            age_credentials: None,
        },
    )
    .expect("vault");
    vault
        .set(
            Namespace::Tokens,
            &vault_token_key(tenant_id, token_id),
            VALID_TOKEN_A.as_bytes(),
        )
        .expect("store token");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind dash");
    let addr = listener.local_addr().expect("addr");
    let dash_origin = format!("http://{addr}");
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept status");
        let req = read_req(&mut stream).await.expect("req");
        assert_eq!(
            req.headers.get("authorization").map(String::as_str),
            Some(format!("Bearer {VALID_TOKEN_A}").as_str())
        );
        let body = serde_json::json!({
            "person": { "id": "p1", "name": "Ada", "email": "ada@example.com" },
            "tenant": { "id": tenant_id, "slug": "acme", "name": "Acme" },
            "role": "operator",
            "token": { "id": token_id, "name": "laptop", "expiresAt": null, "restriction": "full" }
        })
        .to_string();
        write_resp(
            &mut stream,
            "200 OK",
            &[("Content-Type", "application/json")],
            body.as_bytes(),
        )
        .await;
    });

    let file_ctx = make_ctx(
        &cfg,
        OutputMode::Json,
        CredentialStoreMode::File,
        None,
        None,
    );
    let mut who_out = Vec::new();
    let mut who_err = Vec::new();
    let who = dispatch_whoami_with_io(
        WhoamiArgs {
            dashboard_url: Some(dash_origin),
        },
        &file_ctx,
        &mut who_out,
        &mut who_err,
    )
    .await;
    assert_eq!(who.exit_code, ExitCode::Success);
    assert!(who_err.is_empty());
    let who_json: serde_json::Value = serde_json::from_slice(&who_out).expect("whoami json");
    assert_eq!(who_json["profile"], "prod");
    server.await.expect("server done");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn secret_list_and_api_errors_never_leak_secret_values_or_bearer_tokens() {
    let cfg = TempDir::new().expect("cfg");
    let ctx = make_ctx(
        &cfg,
        OutputMode::Json,
        CredentialStoreMode::File,
        None,
        Some(VALID_TOKEN_A),
    );
    let secret_val = "ultra-secret-value-never-print-me";
    set_secret_from_reader(
        &ctx,
        "STRIPE_KEY",
        Cursor::new(secret_val.as_bytes()),
        false,
    )
    .expect("store secret");

    // secret list --json MUST never print secret value
    let mut out = Vec::new();
    let mut err = Vec::new();
    let res = dispatch_secret_with_io(
        SecretArgs {
            action: SecretAction::List,
        },
        &ctx,
        &mut out,
        &mut err,
    );
    assert_eq!(res.exit_code, ExitCode::Success);
    let list_str = String::from_utf8(out).expect("utf8");
    assert!(list_str.contains("STRIPE_KEY"));
    assert!(!list_str.contains(secret_val));

    // secret set positional argv refusal MUST never echo the passed value
    let mut out_arg = Vec::new();
    let mut err_arg = Vec::new();
    let arg_res = dispatch_secret_with_io(
        SecretArgs {
            action: SecretAction::Set(SecretSetArgs {
                name: "LEAK".to_owned(),
                positional_value_refused: vec![secret_val.to_owned()],
            }),
        },
        &ctx,
        &mut out_arg,
        &mut err_arg,
    );
    assert_eq!(arg_res.exit_code, ExitCode::InvalidInput);
    assert!(!String::from_utf8_lossy(&out_arg).contains(secret_val));
    assert!(!String::from_utf8_lossy(&err_arg).contains(secret_val));

    // api error echoing bearer token MUST redact it in captured output
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gw");
    let addr = listener.local_addr().expect("addr");
    let gw_origin = format!("http://{addr}");
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept api");
        let _ = read_req(&mut stream).await.expect("req");
        let leaked =
            format!(r#"{{"error":"unauthorized","message":"bad Bearer {VALID_TOKEN_A}"}}"#);
        write_resp(
            &mut stream,
            "401 Unauthorized",
            &[("Content-Type", "application/json")],
            leaked.as_bytes(),
        )
        .await;
    });

    let mut api_out = Vec::new();
    let mut api_err = Vec::new();
    let api_res = dispatch_api_with_io(
        ApiArgs {
            method: None,
            headers: Vec::new(),
            data: None,
            input: None,
            quiet: false,
            gateway_url: Some(gw_origin),
            target: vec!["/v1/private".to_owned()],
        },
        &ctx,
        &mut api_out,
        &mut api_err,
    )
    .await;
    assert_eq!(api_res.exit_code, ExitCode::Auth);
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&api_out),
        String::from_utf8_lossy(&api_err)
    );
    assert!(
        !combined.contains(VALID_TOKEN_A),
        "token leaked: {combined}"
    );
    assert!(combined.contains("[REDACTED]"));
    server.await.expect("server done");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn login_and_oidc_error_cases_return_semantic_exit_codes() {
    let cfg = TempDir::new().expect("cfg");

    // 1. `goodfetch login` with `--token` set fails fast with ExitCode::Auth (2)
    let conflict_ctx = make_ctx(
        &cfg,
        OutputMode::Json,
        CredentialStoreMode::File,
        None,
        Some(VALID_TOKEN_A),
    );
    let mut conflict_out = Vec::new();
    let mut conflict_err = Vec::new();
    let conflict = dispatch_login_with_io(
        LoginArgs {
            device: true,
            oidc: false,
            pipeline: None,
            no_browser: false,
            dashboard_url: None,
            gateway_url: None,
            timeout: 10,
        },
        &conflict_ctx,
        &mut conflict_out,
        &mut conflict_err,
    )
    .await;
    assert_eq!(conflict.exit_code, ExitCode::Auth);
    assert!(conflict_err.is_empty());
    let conflict_json: serde_json::Value =
        serde_json::from_slice(&conflict_out).expect("conflict json");
    assert_eq!(conflict_json["error"]["code"], "token_login_conflict");

    // 2. PKCE state mismatch fails with ExitCode::Auth (2)
    let clean_ctx = make_ctx(
        &cfg,
        OutputMode::Json,
        CredentialStoreMode::File,
        None,
        None,
    );
    let client = build_http_client("0.1.0-test", Duration::from_secs(5)).expect("client");
    let state_err = login_pkce_with_hook(
        &client,
        &clean_ctx,
        "http://127.0.0.1:3200",
        "http://127.0.0.1:3500",
        Duration::from_secs(5),
        move |auth_url| {
            let parsed = Url::parse(auth_url).expect("url");
            let params: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
            let cb = format!(
                "{}?code=ok&state=wrong-state&iss=http%3A%2F%2F127.0.0.1%3A3200",
                params["redirect_uri"]
            );
            tokio::spawn(async move {
                let _ = reqwest::get(cb).await;
            });
        },
    )
    .await
    .expect_err("state mismatch must fail");
    assert_eq!(state_err.exit_code(), ExitCode::Auth);

    // 3. Device code `access_denied` and `expired_token` both exit with ExitCode::Auth (2)
    for oauth_err in ["access_denied", "expired_token"] {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let origin = format!("http://{addr}");
        let origin_srv = origin.clone();
        let err_code = oauth_err.to_owned();
        let srv = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.expect("a1");
            let _ = read_req(&mut s1).await;
            let dev_body = serde_json::json!({
                "device_code": "dc",
                "user_code": "BCDF-GHJK",
                "verification_uri": format!("{origin_srv}/cli"),
                "verification_uri_complete": format!("{origin_srv}/cli?code=BCDF-GHJK"),
                "expires_in": 60,
                "interval": 0
            })
            .to_string();
            write_resp(
                &mut s1,
                "200 OK",
                &[("Content-Type", "application/json")],
                dev_body.as_bytes(),
            )
            .await;

            let (mut s2, _) = listener.accept().await.expect("a2");
            let _ = read_req(&mut s2).await;
            let err_body = serde_json::json!({ "error": err_code }).to_string();
            write_resp(
                &mut s2,
                "400 Bad Request",
                &[("Content-Type", "application/json")],
                err_body.as_bytes(),
            )
            .await;
        });

        let res = login_device_with_hook(
            &client,
            &clean_ctx,
            &origin,
            "http://127.0.0.1:3500",
            Duration::from_secs(5),
            Some(Duration::from_millis(5)),
            |_| {},
        )
        .await
        .expect_err("must fail");
        assert_eq!(res.exit_code(), ExitCode::Auth);
        srv.await.expect("srv");
    }

    // 4. CI OIDC GitLab (`409 pipeline_unconfirmed`), Bitbucket (`404` disabled), and valid JWT
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gw");
    let gw_addr = gw_listener.local_addr().expect("addr");
    let gw_origin = format!("http://{gw_addr}");
    let pipeline_id = "11111111-2222-4333-8111-555555555555";
    let valid_pass = format!(
        "{}.{}.{}",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","typ":"gf-pipeline-pass+jwt"}"#),
        URL_SAFE_NO_PAD.encode(r#"{"aud":"goodfetch"}"#),
        URL_SAFE_NO_PAD.encode([3u8; 64])
    );
    let valid_pass_srv = valid_pass.clone();
    let gw_srv = tokio::spawn(async move {
        // 4a. 409 pipeline_unconfirmed
        {
            let (mut s, _) = gw_listener.accept().await.expect("a");
            let req = read_req(&mut s).await.expect("r");
            assert_eq!(
                req.headers.get("authorization").map(String::as_str),
                Some("Bearer gitlab-jwt")
            );
            write_resp(
                &mut s,
                "409 Conflict",
                &[("Content-Type", "application/json")],
                br#"{"error":"pipeline_unconfirmed"}"#,
            )
            .await;
        }
        // 4b. 404 not_found
        {
            let (mut s, _) = gw_listener.accept().await.expect("b");
            let req = read_req(&mut s).await.expect("r");
            assert_eq!(
                req.headers.get("authorization").map(String::as_str),
                Some("Bearer bb-jwt")
            );
            write_resp(
                &mut s,
                "404 Not Found",
                &[("Content-Type", "application/json")],
                br#"{"error":"not_found"}"#,
            )
            .await;
        }
        // 4c. 200 OK
        {
            let (mut s, _) = gw_listener.accept().await.expect("c");
            let _ = read_req(&mut s).await.expect("r");
            let body = serde_json::json!({
                "credential": valid_pass_srv,
                "expires_at": "2027-01-01T00:10:00Z"
            })
            .to_string();
            write_resp(
                &mut s,
                "200 OK",
                &[("Content-Type", "application/json")],
                body.as_bytes(),
            )
            .await;
        }
    });

    let err_409 = exchange_ci_oidc(
        &client,
        &gw_origin,
        pipeline_id,
        &CiOidcProviderEnv::GitLab {
            id_token: SecretString::from("gitlab-jwt".to_owned()),
        },
    )
    .await
    .expect_err("409 fails");
    assert_eq!(err_409.exit_code(), ExitCode::Auth);
    assert_eq!(err_409.error_code(), "pipeline_unconfirmed");

    let err_404 = exchange_ci_oidc(
        &client,
        &gw_origin,
        pipeline_id,
        &CiOidcProviderEnv::Bitbucket {
            id_token: SecretString::from("bb-jwt".to_owned()),
        },
    )
    .await
    .expect_err("404 fails");
    assert_eq!(err_404.exit_code(), ExitCode::NotFound);

    let ok_gl = exchange_ci_oidc(
        &client,
        &gw_origin,
        pipeline_id,
        &CiOidcProviderEnv::GitLab {
            id_token: SecretString::from("gitlab-jwt".to_owned()),
        },
    )
    .await
    .expect("gitlab ok");
    assert_eq!(ok_gl.credential_expose(), valid_pass);

    gw_srv.await.expect("gw srv");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_validates_manifests_bom_labels_and_human_build_status_labels() {
    let cfg = TempDir::new().expect("cfg");
    let ctx_json = make_ctx(
        &cfg,
        OutputMode::Json,
        CredentialStoreMode::File,
        None,
        Some(VALID_TOKEN_A),
    );
    let ctx_human = make_ctx(
        &cfg,
        OutputMode::Human,
        CredentialStoreMode::File,
        None,
        Some(VALID_TOKEN_A),
    );

    // 1. Malformed TOML manifest MUST fail with `invalid_manifest` instead of falling back to dir name
    let bad_toml_dir = TempDir::new().expect("bad toml");
    fs::write(
        bad_toml_dir.path().join("goodfetch-recipe.toml"),
        "name = [unterminated",
    )
    .expect("write");
    let mut out = Vec::new();
    let mut err = Vec::new();
    let res_bad = dispatch_push_with_io(
        PushArgs {
            recipe: None,
            dir: bad_toml_dir.path().to_path_buf(),
            all: false,
            commit: None,
            labels: Vec::new(),
            hold_back: false,
            force: false,
            parent: None,
            no_wait: false,
            gateway_url: Some("http://127.0.0.1:1".to_owned()),
        },
        &ctx_json,
        &mut out,
        &mut err,
    )
    .await;
    assert_eq!(res_bad.exit_code, ExitCode::InvalidInput);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&out).expect("json")["error"]["code"],
        "invalid_manifest"
    );

    // 2. Non-string `name = 123` MUST fail with `invalid_manifest`
    let bad_name_dir = TempDir::new().expect("bad name");
    fs::write(
        bad_name_dir.path().join("goodfetch-recipe.toml"),
        "name = 123\n",
    )
    .expect("write");
    out.clear();
    let res_non_str = dispatch_push_with_io(
        PushArgs {
            recipe: None,
            dir: bad_name_dir.path().to_path_buf(),
            all: false,
            commit: None,
            labels: Vec::new(),
            hold_back: false,
            force: false,
            parent: None,
            no_wait: false,
            gateway_url: Some("http://127.0.0.1:1".to_owned()),
        },
        &ctx_json,
        &mut out,
        &mut err,
    )
    .await;
    assert_eq!(res_non_str.exit_code, ExitCode::InvalidInput);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&out).expect("json")["error"]["code"],
        "invalid_manifest"
    );

    // 3. Invalid `--label` values fail fast before any HTTP call
    let valid_dir = TempDir::new().expect("valid");
    // Include UTF-8 BOM `\u{feff}` to prove BOM manifests parse cleanly!
    fs::write(
        valid_dir.path().join("goodfetch-recipe.toml"),
        "\u{feff}version = \"0.1\"\nname = \"bom-recipe\"\n",
    )
    .expect("write bom");

    for bad_labels in [
        vec!["".to_owned()],
        vec!["a,b".to_owned()],
        vec!["a".repeat(101)],
        (0..11).map(|i| format!("l{i}")).collect::<Vec<_>>(),
        vec!["café".to_owned()],
    ] {
        out.clear();
        let res = dispatch_push_with_io(
            PushArgs {
                recipe: None,
                dir: valid_dir.path().to_path_buf(),
                all: false,
                commit: None,
                labels: bad_labels.clone(),
                hold_back: false,
                force: false,
                parent: None,
                no_wait: false,
                gateway_url: Some("http://127.0.0.1:1".to_owned()),
            },
            &ctx_json,
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(
            res.exit_code,
            ExitCode::InvalidInput,
            "invalid labels {bad_labels:?} must fail with InvalidInput"
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&out).expect("json")["error"]["code"],
            "invalid_label"
        );
    }

    // 4. BOM manifest succeeds AND Human push status distinguishes held-back vs awaiting-build vs failed
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gw");
    let gw_origin = format!("http://{}", listener.local_addr().expect("addr"));
    let srv = tokio::spawn(async move {
        for build_state in ["not_required", "not_built", "failed"] {
            let (mut s, _) = listener.accept().await.expect("accept");
            let req = read_req(&mut s).await.expect("req");
            assert_eq!(req.target, "/v1/recipes/bom-recipe/versions");
            let digest = req.headers["x-goodfetch-digest"].clone();
            let body = serde_json::json!({
                "recipe": "bom-recipe",
                "digest": digest,
                "current": false,
                "waits": null,
                "build": { "state": build_state },
                "warnings": [],
                "again": false
            })
            .to_string();
            write_resp(
                &mut s,
                "201 Created",
                &[("Content-Type", "application/json")],
                body.as_bytes(),
            )
            .await;
        }
    });

    for (hold_back, expected_status) in [
        (true, "status=stored (held back)"),
        (false, "status=stored (awaiting build)"),
        (false, "status=stored (build failed)"),
    ] {
        let mut h_out = Vec::new();
        let mut h_err = Vec::new();
        let res = dispatch_push_with_io(
            PushArgs {
                recipe: None,
                dir: valid_dir.path().to_path_buf(),
                all: false,
                commit: None,
                labels: Vec::new(),
                hold_back,
                force: false,
                parent: None,
                no_wait: false,
                gateway_url: Some(gw_origin.clone()),
            },
            &ctx_human,
            &mut h_out,
            &mut h_err,
        )
        .await;
        assert_eq!(res.exit_code, ExitCode::Success);
        let text = String::from_utf8(h_out).expect("utf8");
        assert!(
            text.contains(expected_status),
            "expected `{expected_status}` in `{text}`"
        );
    }

    srv.await.expect("srv");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_monorepo_guards_non_tty_supports_interactive_multiselect_and_skips_case_insensitive_git()
 {
    let mono = TempDir::new().expect("mono");
    let r_a = mono.path().join("recipes/alpha");
    let r_b = mono.path().join("recipes/beta");
    let fake_git = mono.path().join(".GIT/fake-recipe");
    fs::create_dir_all(&r_a).expect("mkdir a");
    fs::create_dir_all(&r_b).expect("mkdir b");
    fs::create_dir_all(&fake_git).expect("mkdir .GIT");
    fs::write(
        r_a.join("goodfetch-recipe.toml"),
        "version = \"0.1\"\nname = \"alpha\"\n",
    )
    .expect("a");
    fs::write(
        r_b.join("goodfetch-recipe.toml"),
        "version = \"0.1\"\nname = \"beta\"\n",
    )
    .expect("b");
    fs::write(
        fake_git.join("goodfetch-recipe.toml"),
        "version = \"0.1\"\nname = \"evil-git\"\n",
    )
    .expect("git");

    let cfg = TempDir::new().expect("cfg");
    let ctx_json = make_ctx(
        &cfg,
        OutputMode::Json,
        CredentialStoreMode::File,
        None,
        Some(VALID_TOKEN_A),
    );
    let ctx_human = make_ctx(
        &cfg,
        OutputMode::Human,
        CredentialStoreMode::File,
        None,
        Some(VALID_TOKEN_A),
    );

    // 1. Non-TTY / `--json` fails fast with `monorepo_selection_required` (and ignores `.GIT/`)
    for ctx_ref in [&ctx_json, &ctx_human] {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let res = dispatch_push_with_stdio(
            PushArgs {
                recipe: None,
                dir: mono.path().to_path_buf(),
                all: false,
                commit: None,
                labels: Vec::new(),
                hold_back: false,
                force: false,
                parent: None,
                no_wait: false,
                gateway_url: Some("http://127.0.0.1:1".to_owned()),
            },
            ctx_ref,
            Cursor::new(b""),
            false,
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(res.exit_code, ExitCode::InvalidInput);
        let msg = format!(
            "{}{}",
            String::from_utf8_lossy(&out),
            String::from_utf8_lossy(&err)
        );
        assert!(msg.contains("monorepo_selection_required"));
        assert!(msg.contains("--all"));
        assert!(msg.contains("--dir"));
        assert!(!msg.contains("evil-git"), ".GIT must be ignored: {msg}");
    }

    // 2. Interactive TTY empty input cancels cleanly
    {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let res = dispatch_push_with_stdio(
            PushArgs {
                recipe: None,
                dir: mono.path().to_path_buf(),
                all: false,
                commit: None,
                labels: Vec::new(),
                hold_back: false,
                force: false,
                parent: None,
                no_wait: false,
                gateway_url: Some("http://127.0.0.1:1".to_owned()),
            },
            &ctx_human,
            Cursor::new(b"\n"),
            true,
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(res.exit_code, ExitCode::Timeout);
        assert!(String::from_utf8_lossy(&err).contains("push_cancelled"));
    }

    // 3. Interactive TTY invalid selection fails cleanly
    {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let res = dispatch_push_with_stdio(
            PushArgs {
                recipe: None,
                dir: mono.path().to_path_buf(),
                all: false,
                commit: None,
                labels: Vec::new(),
                hold_back: false,
                force: false,
                parent: None,
                no_wait: false,
                gateway_url: Some("http://127.0.0.1:1".to_owned()),
            },
            &ctx_human,
            Cursor::new(b"99\n"),
            true,
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(res.exit_code, ExitCode::InvalidInput);
        assert!(String::from_utf8_lossy(&err).contains("invalid_selection"));
    }

    // 4. Interactive TTY selecting `"2\n"` pushes ONLY `beta`, and `"all\n"` pushes `alpha` + `beta`
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gw");
    let gw_origin = format!("http://{}", listener.local_addr().expect("addr"));
    let srv = tokio::spawn(async move {
        for expected in ["beta", "alpha", "beta"] {
            let (mut s, _) = listener.accept().await.expect("accept");
            let req = read_req(&mut s).await.expect("req");
            assert_eq!(req.target, format!("/v1/recipes/{expected}/versions"));
            let digest = req.headers["x-goodfetch-digest"].clone();
            let body = serde_json::json!({
                "recipe": expected,
                "digest": digest,
                "current": true,
                "waits": null,
                "build": { "state": "not_required" },
                "warnings": [],
                "again": false
            })
            .to_string();
            write_resp(
                &mut s,
                "201 Created",
                &[("Content-Type", "application/json")],
                body.as_bytes(),
            )
            .await;
        }
    });

    // Subset selection "2\n"
    {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let res = dispatch_push_with_stdio(
            PushArgs {
                recipe: None,
                dir: mono.path().to_path_buf(),
                all: false,
                commit: None,
                labels: Vec::new(),
                hold_back: false,
                force: false,
                parent: None,
                no_wait: false,
                gateway_url: Some(gw_origin.clone()),
            },
            &ctx_human,
            Cursor::new(b"2\n"),
            true,
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(res.exit_code, ExitCode::Success);
        let out_text = String::from_utf8(out).expect("utf8");
        assert!(out_text.contains("`beta`"));
        assert!(!out_text.contains("`alpha`"));
    }

    // All selection "all\n"
    {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let res = dispatch_push_with_stdio(
            PushArgs {
                recipe: None,
                dir: mono.path().to_path_buf(),
                all: false,
                commit: None,
                labels: Vec::new(),
                hold_back: false,
                force: false,
                parent: None,
                no_wait: false,
                gateway_url: Some(gw_origin),
            },
            &ctx_human,
            Cursor::new(b"all\n"),
            true,
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(res.exit_code, ExitCode::Success);
        let out_text = String::from_utf8(out).expect("utf8");
        assert!(out_text.contains("`alpha`"));
        assert!(out_text.contains("`beta`"));
    }

    srv.await.expect("srv");
}
