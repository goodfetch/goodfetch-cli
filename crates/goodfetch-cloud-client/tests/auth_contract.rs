mod common;

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::{VALID_TOKEN_A, make_ctx, read_http_request, write_http_response};
use goodfetch_cloud_client::api::{ApiArgs, dispatch_api_with_io};
use goodfetch_cloud_client::auth::{
    CiOidcProviderEnv, LoginArgs, LogoutArgs, WhoamiArgs, dispatch_login_with_io,
    dispatch_logout_with_io, dispatch_whoami_with_io, exchange_ci_oidc, login_device_with_hook,
    login_pkce_with_hook,
};
use goodfetch_cloud_client::http::build_http_client;
use goodfetch_cloud_client::profiles::{ProfileRecord, ProfilesFile, vault_token_key};
use goodfetch_core::{CliContext, CredentialStoreMode, ExitCode, OutputMode};
use goodfetch_telemetry::{TelemetryMode, TelemetryState};
use goodfetch_vault::{Namespace, Vault, VaultOpenOptions};
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use secrecy::SecretString;
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

const VALID_TOKEN_B: &str = "gft_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa3gcfED";
const VALID_TOKEN_C: &str = "gft_zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz2x81PZ";

fn verify_dpop_header(proof: &str, expected_method: &str, expected_htu: &str) -> (String, String) {
    let parts: Vec<&str> = proof.split('.').collect();
    assert_eq!(parts.len(), 3, "compact JWS");
    let header: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).expect("hdr")).expect("hdr json");
    let payload: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).expect("pay")).expect("pay json");
    let sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).expect("sig");
    assert_eq!(sig_bytes.len(), 64);

    assert_eq!(header["typ"], "dpop+jwt");
    assert_eq!(header["alg"], "ES256");
    let jwk = header["jwk"].as_object().expect("jwk");
    assert_eq!(jwk["kty"], "EC");
    assert_eq!(jwk["crv"], "P-256");
    let x = jwk["x"].as_str().expect("x");
    let y = jwk["y"].as_str().expect("y");
    let mut sec1 = vec![0x04];
    sec1.extend_from_slice(&URL_SAFE_NO_PAD.decode(x).expect("x bytes"));
    sec1.extend_from_slice(&URL_SAFE_NO_PAD.decode(y).expect("y bytes"));
    let vk = VerifyingKey::from_sec1_bytes(&sec1).expect("p256 vk");
    let sig = Signature::from_slice(&sig_bytes).expect("sig");
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    vk.verify(signing_input.as_bytes(), &sig)
        .expect("dpop signature verifies");

    assert_eq!(payload["htm"], expected_method);
    assert_eq!(payload["htu"], expected_htu);
    let jti = payload["jti"].as_str().expect("jti").to_owned();
    let thumb = format!("{x}.{y}");
    (thumb, jti)
}

fn test_ctx(dir: &TempDir, profile: Option<&str>, token: Option<&str>) -> CliContext {
    make_ctx(
        dir,
        OutputMode::Json,
        CredentialStoreMode::File,
        profile,
        token,
    )
}

fn fake_pipeline_pass() -> String {
    let header =
        URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","typ":"gf-pipeline-pass+jwt","kid":"k1"}"#);
    let payload = URL_SAFE_NO_PAD.encode(r#"{"aud":"goodfetch","sub":"p1","tnt":"t1","role":"operator","ppl":"11111111-2222-4333-8111-555555555555"}"#);
    let sig = URL_SAFE_NO_PAD.encode([9u8; 64]);
    format!("{header}.{payload}.{sig}")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pkce_loopback_login_verifies_state_and_rfc9207_iss_exchanges_code_and_persists_profile_and_telemetry()
 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let addr = listener.local_addr().expect("addr");
    let dashboard_origin = format!("http://{addr}");

    let expected_challenge = Arc::new(Mutex::new(String::new()));
    let expected_challenge_srv = Arc::clone(&expected_challenge);

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept token exchange");
        let req = read_http_request(&mut stream).await.expect("read req");
        assert_eq!(req.method, "POST");
        assert_eq!(req.target, "/api/cli/token");
        assert!(
            !req.headers.contains_key("dpop"),
            "PKCE token exchange must NOT send DPoP"
        );
        let form: HashMap<String, String> =
            form_urlencoded::parse(&req.body).into_owned().collect();
        assert_eq!(
            form.get("grant_type").map(String::as_str),
            Some("authorization_code")
        );
        assert_eq!(
            form.get("client_id").map(String::as_str),
            Some("goodfetch-cli")
        );
        assert_eq!(form.get("code").map(String::as_str), Some("pkce-code-123"));
        let redirect_uri = form.get("redirect_uri").expect("redirect_uri");
        assert!(redirect_uri.starts_with("http://127.0.0.1:"));
        assert!(redirect_uri.ends_with("/callback"));
        assert!(!redirect_uri.contains("localhost"));
        let verifier = form.get("code_verifier").expect("code_verifier");
        let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        assert_eq!(
            computed,
            *expected_challenge_srv.lock().expect("lock challenge")
        );

        let body = serde_json::json!({
            "access_token": VALID_TOKEN_A,
            "token_type": "Bearer",
            "expires_in": 7776000,
            "tenant": { "id": "11111111-2222-4333-8111-555555555555", "slug": "acme", "name": "Acme" },
            "role": "operator",
            "token_id": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            "token_name": "desktop-cli"
        })
        .to_string();
        write_http_response(
            &mut stream,
            "200 OK",
            &[
                ("Content-Type", "application/json"),
                ("X-Goodfetch-Telemetry-Mode", "opt-in"),
            ],
            body.as_bytes(),
        )
        .await;
    });

    let tmp = TempDir::new().expect("tempdir");
    let ctx = test_ctx(&tmp, Some("work"), None);
    let client = build_http_client(ctx.cli_version, Duration::from_secs(10)).expect("client");
    let dash_for_cb = dashboard_origin.clone();
    let challenge_capture = Arc::clone(&expected_challenge);

    let login = login_pkce_with_hook(
        &client,
        &ctx,
        &dashboard_origin,
        "http://127.0.0.1:3500",
        Duration::from_secs(10),
        move |auth_url| {
            let parsed = Url::parse(auth_url).expect("valid authorize url");
            assert_eq!(parsed.path(), "/cli/authorize");
            let params: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
            assert_eq!(
                params.get("client_id").map(String::as_str),
                Some("goodfetch-cli")
            );
            assert_eq!(
                params.get("response_type").map(String::as_str),
                Some("code")
            );
            assert_eq!(
                params.get("code_challenge_method").map(String::as_str),
                Some("S256")
            );
            let redirect_uri = params.get("redirect_uri").expect("redirect_uri").clone();
            assert!(redirect_uri.starts_with("http://127.0.0.1:"));
            assert!(redirect_uri.ends_with("/callback"));
            let state = params.get("state").expect("state").clone();
            *challenge_capture.lock().expect("lock") =
                params.get("code_challenge").expect("challenge").clone();

            let cb_url = format!(
                "{redirect_uri}?code=pkce-code-123&state={state}&iss={}",
                form_urlencoded::byte_serialize(dash_for_cb.as_bytes()).collect::<String>()
            );
            tokio::spawn(async move {
                let _ = reqwest::get(cb_url).await;
            });
        },
    )
    .await
    .expect("pkce login succeeds");

    server.await.expect("mock server done");
    assert_eq!(login.profile_name, "work");
    assert_eq!(login.tenant.slug, "acme");

    // Verify profile persisted and token sealed in vault under immutable `(tenant_id, token_id)`
    let profiles = ProfilesFile::load(&ctx.paths).expect("load profiles");
    assert_eq!(profiles.active.as_deref(), Some("work"));
    let rec = profiles.profiles.get("work").expect("work profile");
    let vault = Vault::open(
        &ctx.paths,
        VaultOpenOptions {
            mode: CredentialStoreMode::File,
            age_credentials: None,
        },
    )
    .expect("open vault");
    let key = vault_token_key(&rec.tenant_id, &rec.token_id);
    let stored = vault
        .get(Namespace::Tokens, &key)
        .expect("read token")
        .expect("token stored");
    assert_eq!(stored.as_slice(), VALID_TOKEN_A.as_bytes());

    // Verify X-Goodfetch-Telemetry-Mode was organically persisted
    let tele = TelemetryState::load_or_init(&ctx.paths).expect("load telemetry");
    assert_eq!(tele.region_mode, Some(TelemetryMode::OptIn));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pkce_loopback_login_rejects_mismatched_rfc9207_iss() {
    let tmp = TempDir::new().expect("tempdir");
    let ctx = test_ctx(&tmp, None, None);
    let client = build_http_client(ctx.cli_version, Duration::from_secs(5)).expect("client");

    let err = login_pkce_with_hook(
        &client,
        &ctx,
        "http://127.0.0.1:3200",
        "http://127.0.0.1:3500",
        Duration::from_secs(5),
        move |auth_url| {
            let parsed = Url::parse(auth_url).expect("url");
            let params: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
            let redirect_uri = params["redirect_uri"].clone();
            let state = params["state"].clone();
            let cb_url = format!(
                "{redirect_uri}?code=evil-code&state={state}&iss=https%3A%2F%2Fevil.example"
            );
            tokio::spawn(async move {
                let _ = reqwest::get(cb_url).await;
            });
        },
    )
    .await
    .expect_err("wrong iss must be rejected");
    assert_eq!(err.exit_code(), ExitCode::Auth);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_code_login_mints_fresh_es256_dpop_jti_on_every_poll_and_handles_pending_and_slow_down()
 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let addr = listener.local_addr().expect("addr");
    let dashboard_origin = format!("http://{addr}");
    let device_htu = format!("{dashboard_origin}/api/cli/device");
    let token_htu = format!("{dashboard_origin}/api/cli/token");

    let seen_jtis = Arc::new(Mutex::new(HashSet::<String>::new()));
    let seen_jtis_srv = Arc::clone(&seen_jtis);
    let dash_for_srv = dashboard_origin.clone();

    let poll_times = Arc::new(Mutex::new(Vec::<Instant>::new()));
    let poll_times_srv = Arc::clone(&poll_times);

    let server = tokio::spawn(async move {
        // 1. POST /api/cli/device
        let expected_thumb = {
            let (mut stream, _) = listener.accept().await.expect("accept device");
            let req = read_http_request(&mut stream).await.expect("req");
            assert_eq!(req.method, "POST");
            assert_eq!(req.target, "/api/cli/device");
            let dpop = req.headers.get("dpop").expect("dpop header on device");
            let (thumb, jti) = verify_dpop_header(dpop, "POST", &device_htu);
            assert!(seen_jtis_srv.lock().expect("lock").insert(jti));
            let body = serde_json::json!({
                "device_code": "dev-code-xyz",
                "user_code": "BCDF-GHJK",
                "verification_uri": format!("{dash_for_srv}/cli"),
                "verification_uri_complete": format!("{dash_for_srv}/cli?code=BCDF-GHJK"),
                "expires_in": 900,
                "interval": 0
            })
            .to_string();
            write_http_response(
                &mut stream,
                "200 OK",
                &[
                    ("Content-Type", "application/json"),
                    ("X-Goodfetch-Telemetry-Mode", "opt-out"),
                ],
                body.as_bytes(),
            )
            .await;
            Some(thumb)
        };

        // 2. Poll 1 -> authorization_pending
        // 3. Poll 2 -> slow_down (increases 40ms interval -> 80ms)
        // 4. Poll 3 -> 200 OK with gft_...
        let responses = [
            ("400 Bad Request", r#"{"error":"authorization_pending","error_description":"waiting"}"#.to_owned()),
            ("400 Bad Request", r#"{"error":"slow_down","error_description":"slow down"}"#.to_owned()),
            (
                "200 OK",
                serde_json::json!({
                    "access_token": VALID_TOKEN_B,
                    "token_type": "Bearer",
                    "expires_in": 7776000,
                    "tenant": { "id": "22222222-3333-4444-8555-666666666666", "slug": "headless", "name": "Headless Co" },
                    "role": "operator",
                    "token_id": "cccccccc-dddd-4eee-8fff-000000000000",
                    "token_name": "ssh-box"
                })
                .to_string(),
            ),
        ];

        for (status, resp_body) in responses {
            let (mut stream, _) = listener.accept().await.expect("accept poll");
            poll_times_srv.lock().expect("lock").push(Instant::now());
            let req = read_http_request(&mut stream).await.expect("poll req");
            assert_eq!(req.method, "POST");
            assert_eq!(req.target, "/api/cli/token");
            let dpop = req.headers.get("dpop").expect("dpop header on poll");
            let (thumb, jti) = verify_dpop_header(dpop, "POST", &token_htu);
            assert_eq!(
                Some(thumb),
                expected_thumb,
                "all polls must sign with the SAME ephemeral keypair"
            );
            assert!(
                seen_jtis_srv.lock().expect("lock").insert(jti),
                "every poll MUST mint a fresh unique jti"
            );
            write_http_response(
                &mut stream,
                status,
                &[("Content-Type", "application/json")],
                resp_body.as_bytes(),
            )
            .await;
        }
    });

    let tmp = TempDir::new().expect("tempdir");
    let ctx = test_ctx(&tmp, None, None);
    let client = build_http_client(ctx.cli_version, Duration::from_secs(10)).expect("client");
    let saw_prompt = Arc::new(Mutex::new(false));
    let saw_prompt_cb = Arc::clone(&saw_prompt);

    let login = login_device_with_hook(
        &client,
        &ctx,
        &dashboard_origin,
        "http://127.0.0.1:3500",
        Duration::from_secs(10),
        Some(Duration::from_millis(40)),
        move |resp| {
            assert_eq!(resp.user_code, "BCDF-GHJK");
            *saw_prompt_cb.lock().expect("lock") = true;
        },
    )
    .await
    .expect("device login succeeds");

    server.await.expect("server done");
    assert!(*saw_prompt.lock().expect("lock"));
    assert_eq!(login.profile_name, "headless");
    assert_eq!(seen_jtis.lock().expect("lock").len(), 4);

    let recorded = poll_times.lock().expect("lock");
    assert_eq!(recorded.len(), 3);
    let gap_after_slow_down = recorded[2].duration_since(recorded[1]);
    assert!(
        gap_after_slow_down >= Duration::from_millis(65),
        "slow_down must increase poll interval from 40ms to 80ms (measured {gap_after_slow_down:?})"
    );

    let tele = TelemetryState::load_or_init(&ctx.paths).expect("load tele");
    assert_eq!(tele.region_mode, Some(TelemetryMode::OptOut));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn logout_keeps_profile_and_vault_token_on_503_and_deletes_both_only_on_200() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let addr = listener.local_addr().expect("addr");
    let dashboard_origin = format!("http://{addr}");

    let server = tokio::spawn(async move {
        // Call 1: 503 Service Unavailable
        {
            let (mut stream, _) = listener.accept().await.expect("accept 1");
            let req = read_http_request(&mut stream).await.expect("req 1");
            assert_eq!(req.method, "POST");
            assert_eq!(req.target, "/api/cli/revoke");
            assert_eq!(
                req.headers.get("authorization").map(String::as_str),
                Some(format!("Bearer {VALID_TOKEN_A}").as_str())
            );
            write_http_response(
                &mut stream,
                "503 Service Unavailable",
                &[("Content-Type", "application/json")],
                br#"{"error":"temporarily_unavailable","error_description":"Could not confirm server-side revocation. Try again."}"#,
            )
            .await;
        }
        // Call 2: 200 OK
        {
            let (mut stream, _) = listener.accept().await.expect("accept 2");
            let req = read_http_request(&mut stream).await.expect("req 2");
            assert_eq!(req.method, "POST");
            assert_eq!(req.target, "/api/cli/revoke");
            write_http_response(&mut stream, "200 OK", &[], b"").await;
        }
    });

    let tmp = TempDir::new().expect("tempdir");
    let ctx = test_ctx(&tmp, None, None);

    // Seed profile + vault token
    let tenant_id = "11111111-2222-4333-8111-555555555555";
    let token_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    let key = vault_token_key(tenant_id, token_id);
    let vault = Vault::open(
        &ctx.paths,
        VaultOpenOptions {
            mode: CredentialStoreMode::File,
            age_credentials: None,
        },
    )
    .expect("vault");
    vault
        .set(Namespace::Tokens, &key, VALID_TOKEN_A.as_bytes())
        .expect("store token");
    let mut profiles = ProfilesFile::default();
    profiles
        .upsert_profile(
            "acme",
            ProfileRecord {
                tenant_id: tenant_id.to_owned(),
                tenant_slug: "acme".to_owned(),
                tenant_name: "Acme".to_owned(),
                role: "operator".to_owned(),
                token_id: token_id.to_owned(),
                token_name: "laptop".to_owned(),
                dashboard_url: dashboard_origin.clone(),
                gateway_url: "http://127.0.0.1:3500".to_owned(),
            },
            true,
        )
        .expect("upsert");
    profiles.save(&ctx.paths).expect("save profiles");

    // 1. First logout hits 503 -> MUST fail and KEEP both profile and vault token!
    let mut out_503 = Vec::new();
    let mut err_503 = Vec::new();
    let outcome_503 = dispatch_logout_with_io(
        LogoutArgs {
            dashboard_url: Some(dashboard_origin.clone()),
        },
        &ctx,
        &mut out_503,
        &mut err_503,
    )
    .await;
    assert_eq!(outcome_503.exit_code, ExitCode::General);
    let json_503: serde_json::Value = serde_json::from_slice(&out_503).expect("strict json error");
    assert_eq!(json_503["error"]["code"], "revocation_unavailable");
    assert!(err_503.is_empty());

    let after_503_profiles = ProfilesFile::load(&ctx.paths).expect("profiles still exist");
    assert!(after_503_profiles.profiles.contains_key("acme"));
    assert_eq!(after_503_profiles.active.as_deref(), Some("acme"));
    assert!(
        vault
            .get(Namespace::Tokens, &key)
            .expect("vault read")
            .is_some(),
        "vault token MUST stay intact on 503"
    );

    // 2. Retry logout hits 200 OK -> deletes profile AND vault token!
    let mut out_200 = Vec::new();
    let mut err_200 = Vec::new();
    let outcome_200 = dispatch_logout_with_io(
        LogoutArgs {
            dashboard_url: Some(dashboard_origin),
        },
        &ctx,
        &mut out_200,
        &mut err_200,
    )
    .await;
    assert_eq!(outcome_200.exit_code, ExitCode::Success);
    let json_200: serde_json::Value = serde_json::from_slice(&out_200).expect("strict json ok");
    assert_eq!(json_200["revoked"], true);
    assert_eq!(json_200["profile"], "acme");
    assert!(err_200.is_empty());

    let after_200_profiles = ProfilesFile::load(&ctx.paths).expect("reload profiles");
    assert!(!after_200_profiles.profiles.contains_key("acme"));
    assert!(
        vault
            .get(Namespace::Tokens, &key)
            .expect("vault read")
            .is_none(),
        "vault token MUST be deleted after 200 OK"
    );

    server.await.expect("server done");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn whoami_sends_bearer_without_dpop_and_propagates_telemetry_mode() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let addr = listener.local_addr().expect("addr");
    let dashboard_origin = format!("http://{addr}");

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept status");
        let req = read_http_request(&mut stream).await.expect("req");
        assert_eq!(req.method, "GET");
        assert_eq!(req.target, "/api/cli/status");
        assert_eq!(
            req.headers.get("authorization").map(String::as_str),
            Some(format!("Bearer {VALID_TOKEN_A}").as_str())
        );
        assert!(!req.headers.contains_key("dpop"));
        let body = serde_json::json!({
            "person": { "id": "p1", "name": "Ada", "email": "ada@example.com" },
            "tenant": { "id": "t1", "slug": "acme", "name": "Acme" },
            "role": "operator",
            "token": {
                "id": "tok1",
                "name": "ci-token",
                "expiresAt": "2027-01-01T00:00:00Z",
                "restriction": "full"
            }
        })
        .to_string();
        write_http_response(
            &mut stream,
            "200 OK",
            &[
                ("Content-Type", "application/json"),
                ("X-Goodfetch-Telemetry-Mode", "opt-in"),
            ],
            body.as_bytes(),
        )
        .await;
    });

    let tmp = TempDir::new().expect("tempdir");
    let ctx = test_ctx(&tmp, None, Some(VALID_TOKEN_A));
    let mut out = Vec::new();
    let mut err = Vec::new();
    let outcome = dispatch_whoami_with_io(
        WhoamiArgs {
            dashboard_url: Some(dashboard_origin),
        },
        &ctx,
        &mut out,
        &mut err,
    )
    .await;
    assert_eq!(outcome.exit_code, ExitCode::Success);
    assert!(err.is_empty());
    let parsed: serde_json::Value = serde_json::from_slice(&out).expect("strict json whoami");
    assert_eq!(parsed["person"]["email"], "ada@example.com");
    assert_eq!(parsed["tenant"]["slug"], "acme");
    assert_eq!(parsed["source"], "--token");
    server.await.expect("server done");

    let tele = TelemetryState::load_or_init(&ctx.paths).expect("load tele");
    assert_eq!(tele.region_mode, Some(TelemetryMode::OptIn));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ci_oidc_exchange_fetches_github_id_token_and_exchanges_against_gateway_workflow_contract()
{
    let oidc_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind oidc");
    let oidc_addr = oidc_listener.local_addr().expect("oidc addr");
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gw");
    let gw_addr = gw_listener.local_addr().expect("gw addr");
    let gateway_origin = format!("http://{gw_addr}");
    let pipeline_id = "11111111-2222-4333-8111-555555555555";
    let expected_pass = fake_pipeline_pass();
    let expected_pass_srv = expected_pass.clone();

    let oidc_server = tokio::spawn(async move {
        let (mut stream, _) = oidc_listener.accept().await.expect("accept oidc");
        let req = read_http_request(&mut stream).await.expect("oidc req");
        assert_eq!(req.method, "GET");
        assert!(req.target.contains("api-version=2.0"));
        assert!(req.target.contains("audience="));
        assert!(
            !req.target.contains('#'),
            "URL fragment must not appear in request target: {}",
            req.target
        );
        assert_eq!(
            req.headers.get("authorization").map(String::as_str),
            Some("Bearer gh-actions-request-token")
        );
        write_http_response(
            &mut stream,
            "200 OK",
            &[("Content-Type", "application/json")],
            br#"{"value":"oidc.jwt.from-github"}"#,
        )
        .await;
    });

    let gw_server = tokio::spawn(async move {
        let (mut stream, _) = gw_listener.accept().await.expect("accept gw");
        let req = read_http_request(&mut stream).await.expect("gw req");
        assert_eq!(req.method, "POST");
        assert_eq!(req.target, "/v1/pipelines/exchange");
        assert_eq!(
            req.headers.get("authorization").map(String::as_str),
            Some("Bearer oidc.jwt.from-github")
        );
        assert!(req.headers.contains_key("traceparent"));
        let parsed: serde_json::Value = serde_json::from_slice(&req.body).expect("json body");
        assert_eq!(parsed, serde_json::json!({ "pipeline": pipeline_id }));

        let body = serde_json::json!({
            "credential": expected_pass_srv,
            "expires_at": "2027-01-01T00:10:00Z"
        })
        .to_string();
        write_http_response(
            &mut stream,
            "200 OK",
            &[("Content-Type", "application/json")],
            body.as_bytes(),
        )
        .await;
    });

    let client = build_http_client("0.1.0-test", Duration::from_secs(10)).expect("client");
    let provider = CiOidcProviderEnv::GitHubActions {
        request_url: format!("http://{oidc_addr}/token?api-version=2.0#frag"),
        request_token: SecretString::from("gh-actions-request-token".to_owned()),
    };
    let exchanged = exchange_ci_oidc(&client, &gateway_origin, pipeline_id, &provider)
        .await
        .expect("oidc exchange succeeds");
    assert_eq!(exchanged.credential_expose(), expected_pass);
    assert_eq!(exchanged.expires_at, "2027-01-01T00:10:00Z");
    assert!(!format!("{exchanged:?}").contains(&expected_pass));

    // Non-http(s) GitHub OIDC request URL is rejected before any network call.
    let bad_provider = CiOidcProviderEnv::GitHubActions {
        request_url: "file:///etc/passwd".to_owned(),
        request_token: SecretString::from("req-tok".to_owned()),
    };
    let bad_err = exchange_ci_oidc(&client, &gateway_origin, pipeline_id, &bad_provider)
        .await
        .expect_err("file:// OIDC URL refused");
    assert_eq!(bad_err.exit_code(), ExitCode::InvalidInput);
    assert_eq!(bad_err.error_code(), "invalid_oidc_request_url");

    oidc_server.await.expect("oidc server");
    gw_server.await.expect("gw server");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_gateway_nodes_warm_token_missed_invalidation_keeps_profile_until_both_nodes_invalidate()
 {
    // Two independent gateway nodes caching warm tokens.
    let node_a_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind node a");
    let node_a_url = format!("http://{}", node_a_listener.local_addr().expect("addr a"));
    let node_b_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind node b");
    let node_b_url = format!("http://{}", node_b_listener.local_addr().expect("addr b"));
    let dash_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind dash");
    let dash_url = format!("http://{}", dash_listener.local_addr().expect("addr dash"));

    // Per-node token state: true = cached warm & accepted, false = invalidated & rejected.
    let node_a_cache = Arc::new(Mutex::new(HashMap::<String, bool>::new()));
    let node_b_cache = Arc::new(Mutex::new(HashMap::<String, bool>::new()));
    let node_b_drop_invalidation = Arc::new(AtomicBool::new(true));

    let spawn_gateway_node = |listener: TcpListener,
                              cache: Arc<Mutex<HashMap<String, bool>>>,
                              drop_inv: Option<Arc<AtomicBool>>,
                              expected_reqs: usize| {
        tokio::spawn(async move {
            for _ in 0..expected_reqs {
                let (mut stream, _) = listener.accept().await.expect("accept node req");
                let req = read_http_request(&mut stream).await.expect("node req");
                if req.method == "POST" && req.target == "/internal/invalidate" {
                    if drop_inv
                        .as_ref()
                        .is_some_and(|flag| flag.load(Ordering::SeqCst))
                    {
                        write_http_response(
                            &mut stream,
                            "503 Service Unavailable",
                            &[("Content-Type", "application/json")],
                            br#"{"error":"node_unreachable"}"#,
                        )
                        .await;
                    } else {
                        let tok = String::from_utf8_lossy(&req.body).into_owned();
                        cache.lock().expect("lock").insert(tok, false);
                        write_http_response(&mut stream, "200 OK", &[], b"").await;
                    }
                    continue;
                }

                let bearer = req
                    .headers
                    .get("authorization")
                    .and_then(|v| v.strip_prefix("Bearer "))
                    .unwrap_or("")
                    .to_owned();
                let allowed = {
                    let mut guard = cache.lock().expect("lock");
                    *guard.entry(bearer).or_insert(true)
                };
                if allowed {
                    write_http_response(
                        &mut stream,
                        "200 OK",
                        &[("Content-Type", "application/json")],
                        br#"{"ok":true}"#,
                    )
                    .await;
                } else {
                    write_http_response(
                        &mut stream,
                        "401 Unauthorized",
                        &[("Content-Type", "application/json")],
                        br#"{"error":"token_refused","message":"token revoked"}"#,
                    )
                    .await;
                }
            }
        })
    };

    // Each node handles: 1 warm call + 2 invalidation fan-outs + 1 post-logout verify call = 4 requests.
    let node_a_srv = spawn_gateway_node(node_a_listener, Arc::clone(&node_a_cache), None, 4);
    let node_b_srv = spawn_gateway_node(
        node_b_listener,
        Arc::clone(&node_b_cache),
        Some(Arc::clone(&node_b_drop_invalidation)),
        4,
    );

    let fanout_a = node_a_url.clone();
    let fanout_b = node_b_url.clone();
    let dash_srv = tokio::spawn(async move {
        let fanout_client = build_http_client("dash-test", Duration::from_secs(5)).expect("cli");
        for _ in 0..2 {
            let (mut stream, _) = dash_listener.accept().await.expect("accept revoke");
            let req = read_http_request(&mut stream).await.expect("revoke req");
            assert_eq!(req.method, "POST");
            assert_eq!(req.target, "/api/cli/revoke");
            let tok = req
                .headers
                .get("authorization")
                .and_then(|v| v.strip_prefix("Bearer "))
                .expect("bearer")
                .to_owned();

            let res_a = fanout_client
                .post(format!("{fanout_a}/internal/invalidate"))
                .body(tok.clone())
                .send()
                .await
                .expect("fanout a");
            let res_b = fanout_client
                .post(format!("{fanout_b}/internal/invalidate"))
                .body(tok)
                .send()
                .await
                .expect("fanout b");

            if res_a.status().is_success() && res_b.status().is_success() {
                write_http_response(&mut stream, "200 OK", &[], b"").await;
            } else {
                write_http_response(
                    &mut stream,
                    "503 Service Unavailable",
                    &[("Content-Type", "application/json")],
                    br#"{"error":"temporarily_unavailable","error_description":"Missed gateway node invalidation; retry logout."}"#,
                )
                .await;
            }
        }
    });

    let tmp = TempDir::new().expect("tempdir");
    let ctx = test_ctx(&tmp, None, None);

    // Seed saved profile + vault token.
    let tenant_id = "11111111-2222-4333-8111-555555555555";
    let token_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    let key = vault_token_key(tenant_id, token_id);
    let vault = Vault::open(
        &ctx.paths,
        VaultOpenOptions {
            mode: CredentialStoreMode::File,
            age_credentials: None,
        },
    )
    .expect("vault");
    vault
        .set(Namespace::Tokens, &key, VALID_TOKEN_A.as_bytes())
        .expect("store token");
    let mut profiles = ProfilesFile::default();
    profiles
        .upsert_profile(
            "acme",
            ProfileRecord {
                tenant_id: tenant_id.to_owned(),
                tenant_slug: "acme".to_owned(),
                tenant_name: "Acme".to_owned(),
                role: "operator".to_owned(),
                token_id: token_id.to_owned(),
                token_name: "laptop".to_owned(),
                dashboard_url: dash_url.clone(),
                gateway_url: node_a_url.clone(),
            },
            true,
        )
        .expect("upsert");
    profiles.save(&ctx.paths).expect("save");

    // 1. Warm the token on BOTH Node A and Node B using real CLI `api` calls.
    for node_url in [&node_a_url, &node_b_url] {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let res = dispatch_api_with_io(
            ApiArgs {
                method: None,
                headers: Vec::new(),
                data: None,
                input: None,
                quiet: false,
                gateway_url: Some(node_url.clone()),
                target: vec!["/v1/ping".to_owned()],
            },
            &ctx,
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(res.exit_code, ExitCode::Success);
    }
    assert_eq!(
        node_a_cache.lock().expect("lock").get(VALID_TOKEN_A),
        Some(&true)
    );
    assert_eq!(
        node_b_cache.lock().expect("lock").get(VALID_TOKEN_A),
        Some(&true)
    );

    // 2. First logout while Node B drops invalidation -> Dashboard returns 503 -> local state kept!
    let mut out_fail = Vec::new();
    let mut err_fail = Vec::new();
    let res_fail = dispatch_logout_with_io(
        LogoutArgs {
            dashboard_url: Some(dash_url.clone()),
        },
        &ctx,
        &mut out_fail,
        &mut err_fail,
    )
    .await;
    assert_eq!(res_fail.exit_code, ExitCode::General);
    assert!(
        ProfilesFile::load(&ctx.paths)
            .expect("profiles")
            .profiles
            .contains_key("acme")
    );
    assert!(vault.get(Namespace::Tokens, &key).expect("vault").is_some());

    // 3. Recover Node B and retry logout -> 200 OK -> local profile & vault removed!
    node_b_drop_invalidation.store(false, Ordering::SeqCst);
    let mut out_ok = Vec::new();
    let mut err_ok = Vec::new();
    let res_ok = dispatch_logout_with_io(
        LogoutArgs {
            dashboard_url: Some(dash_url),
        },
        &ctx,
        &mut out_ok,
        &mut err_ok,
    )
    .await;
    assert_eq!(res_ok.exit_code, ExitCode::Success);
    assert!(
        !ProfilesFile::load(&ctx.paths)
            .expect("profiles")
            .profiles
            .contains_key("acme")
    );
    assert!(vault.get(Namespace::Tokens, &key).expect("vault").is_none());

    // 4. Subsequent CLI calls with the revoked token fail immediately with ExitCode::Auth on BOTH nodes!
    let revoked_ctx = test_ctx(&tmp, None, Some(VALID_TOKEN_A));
    for node_url in [&node_a_url, &node_b_url] {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let res = dispatch_api_with_io(
            ApiArgs {
                method: None,
                headers: Vec::new(),
                data: None,
                input: None,
                quiet: false,
                gateway_url: Some(node_url.clone()),
                target: vec!["/v1/ping".to_owned()],
            },
            &revoked_ctx,
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(
            res.exit_code,
            ExitCode::Auth,
            "revoked token must be rejected immediately on {node_url}"
        );
    }

    dash_srv.await.expect("dash");
    node_a_srv.await.expect("node a");
    node_b_srv.await.expect("node b");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preflight_vault_fails_closed_before_oauth_and_relogin_prunes_unreferenced_old_tokens() {
    let tmp = TempDir::new().expect("tempdir");
    // Missing age credentials -> vault open fails closed BEFORE any loopback bind or HTTP call.
    let unavail_ctx = make_ctx(&tmp, OutputMode::Json, CredentialStoreMode::Age, None, None);
    let client = build_http_client("0.1.0-test", Duration::from_secs(5)).expect("client");

    let pkce_hook_called = Arc::new(AtomicBool::new(false));
    let pkce_hook_ref = Arc::clone(&pkce_hook_called);
    let pkce_err = login_pkce_with_hook(
        &client,
        &unavail_ctx,
        "http://127.0.0.1:1",
        "http://127.0.0.1:2",
        Duration::from_secs(5),
        move |_| {
            pkce_hook_ref.store(true, Ordering::SeqCst);
        },
    )
    .await
    .expect_err("PKCE must fail closed before OAuth when vault is unavailable");
    assert_eq!(pkce_err.exit_code(), ExitCode::Auth);
    assert_eq!(pkce_err.error_code(), "no_secure_store");
    assert!(
        !pkce_hook_called.load(Ordering::SeqCst),
        "PKCE authorize hook must NOT run when vault pre-flight fails"
    );

    let dev_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let dev_origin = format!("http://{}", dev_listener.local_addr().expect("addr"));
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let dev_watcher = tokio::spawn(async move {
        if let Ok(Ok(_)) =
            tokio::time::timeout(Duration::from_millis(150), dev_listener.accept()).await
        {
            hits_srv.fetch_add(1, Ordering::SeqCst);
        }
    });
    let dev_err = login_device_with_hook(
        &client,
        &unavail_ctx,
        &dev_origin,
        "http://127.0.0.1:2",
        Duration::from_secs(5),
        Some(Duration::from_millis(10)),
        |_| panic!("device prompt must not fire when vault pre-flight fails"),
    )
    .await
    .expect_err("Device login must fail closed before calling /api/cli/device");
    assert_eq!(dev_err.exit_code(), ExitCode::Auth);
    assert_eq!(dev_err.error_code(), "no_secure_store");
    dev_watcher.await.expect("watcher");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "zero HTTP requests may be sent before vault pre-flight succeeds"
    );

    // Re-login overwriting profile `work` prunes unreferenced old vault token, while keeping any
    // token still referenced by a second profile.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let dash_origin = format!("http://{}", listener.local_addr().expect("addr"));
    let tenant_id = "11111111-2222-4333-8111-555555555555";
    let tok1_id = "11111111-1111-4111-8111-111111111111";
    let tok2_id = "22222222-2222-4222-8222-222222222222";
    let tok3_id = "33333333-3333-4333-8333-333333333333";

    let server = tokio::spawn(async move {
        for (token_val, token_id) in [
            (VALID_TOKEN_A, tok1_id),
            (VALID_TOKEN_B, tok2_id),
            (VALID_TOKEN_C, tok3_id),
        ] {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let _ = read_http_request(&mut stream).await.expect("req");
            let body = serde_json::json!({
                "access_token": token_val,
                "token_type": "Bearer",
                "expires_in": 7776000,
                "tenant": { "id": tenant_id, "slug": "acme", "name": "Acme" },
                "role": "operator",
                "token_id": token_id,
                "token_name": "cli"
            })
            .to_string();
            write_http_response(
                &mut stream,
                "200 OK",
                &[("Content-Type", "application/json")],
                body.as_bytes(),
            )
            .await;
        }
    });

    let ctx_work = test_ctx(&tmp, Some("work"), None);
    async fn run_pkce(client: &reqwest::Client, ctx_ref: &CliContext, dash: &str) {
        let dash_cb = dash.to_owned();
        let _ = login_pkce_with_hook(
            client,
            ctx_ref,
            dash,
            "http://127.0.0.1:3500",
            Duration::from_secs(5),
            move |auth_url| {
                let parsed = Url::parse(auth_url).expect("url");
                let params: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
                let cb = format!(
                    "{}?code=c&state={}&iss={}",
                    params["redirect_uri"],
                    params["state"],
                    form_urlencoded::byte_serialize(dash_cb.as_bytes()).collect::<String>()
                );
                tokio::spawn(async move {
                    let _ = reqwest::get(cb).await;
                });
            },
        )
        .await
        .expect("pkce ok");
    }

    // Login 1 -> stores tok1
    run_pkce(&client, &ctx_work, &dash_origin).await;
    // Login 2 -> overwrites `work` with tok2, pruning unreferenced tok1
    run_pkce(&client, &ctx_work, &dash_origin).await;

    let vault = Vault::open(
        &ctx_work.paths,
        VaultOpenOptions {
            mode: CredentialStoreMode::File,
            age_credentials: None,
        },
    )
    .expect("vault");
    assert!(
        vault
            .get(Namespace::Tokens, &vault_token_key(tenant_id, tok1_id))
            .expect("get")
            .is_none(),
        "superseded unreferenced token MUST be pruned"
    );
    assert!(
        vault
            .get(Namespace::Tokens, &vault_token_key(tenant_id, tok2_id))
            .expect("get")
            .is_some()
    );

    // Duplicate a reference to tok2 under another profile `backup-work`
    let mut pf = ProfilesFile::load(&ctx_work.paths).expect("pf");
    let rec2 = pf.profiles["work"].clone();
    pf.upsert_profile("backup-work", rec2, false).expect("add");
    pf.save(&ctx_work.paths).expect("save");

    // Login 3 -> overwrites `work` with tok3, MUST keep tok2 because `backup-work` still references it
    run_pkce(&client, &ctx_work, &dash_origin).await;
    assert!(
        vault
            .get(Namespace::Tokens, &vault_token_key(tenant_id, tok2_id))
            .expect("get")
            .is_some(),
        "token still referenced by another profile must NOT be pruned"
    );
    assert!(
        vault
            .get(Namespace::Tokens, &vault_token_key(tenant_id, tok3_id))
            .expect("get")
            .is_some()
    );
    server.await.expect("server");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pkce_loopback_handles_fragmented_tcp_favicon_bad_targets_security_headers_duplicates_errors_and_timeout()
 {
    let tmp = TempDir::new().expect("tempdir");
    let ctx = test_ctx(&tmp, None, None);
    let client = build_http_client("0.1.0-test", Duration::from_secs(5)).expect("client");

    // 1. Fragmented TCP + /favicon.ico + @evil.example/callback + POST + security headers!
    let token_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let dash_origin = format!("http://{}", token_listener.local_addr().expect("addr"));
    let token_srv = tokio::spawn(async move {
        let (mut stream, _) = token_listener.accept().await.expect("accept");
        let _ = read_http_request(&mut stream).await.expect("req");
        let body = serde_json::json!({
            "access_token": VALID_TOKEN_A,
            "token_type": "Bearer",
            "expires_in": 3600,
            "tenant": { "id": "11111111-2222-4333-8111-555555555555", "slug": "frag", "name": "Frag" },
            "role": "operator",
            "token_id": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            "token_name": "cli"
        })
        .to_string();
        write_http_response(
            &mut stream,
            "200 OK",
            &[("Content-Type", "application/json")],
            body.as_bytes(),
        )
        .await;
    });

    let captured_cb_resp = Arc::new(Mutex::new(String::new()));
    let captured_cb_resp_cb = Arc::clone(&captured_cb_resp);
    let dash_cb = dash_origin.clone();
    let res = login_pkce_with_hook(
        &client,
        &ctx,
        &dash_origin,
        "http://127.0.0.1:3500",
        Duration::from_secs(5),
        move |auth_url| {
            let parsed = Url::parse(auth_url).expect("url");
            let params: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
            let redirect_uri = Url::parse(&params["redirect_uri"]).expect("redirect");
            let port = redirect_uri.port().expect("port");
            let state = params["state"].clone();
            let enc_iss: String = form_urlencoded::byte_serialize(dash_cb.as_bytes()).collect();
            tokio::spawn(async move {
                // a) /favicon.ico -> 404 Not Found
                let mut s1 = TcpStream::connect(("127.0.0.1", port)).await.expect("c1");
                s1.write_all(b"GET /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                    .await
                    .expect("w1");
                let mut r1 = String::new();
                let _ = s1.read_to_string(&mut r1).await;
                assert!(r1.starts_with("HTTP/1.1 404"));

                // b) @evil.example/callback -> 400 Bad Request
                let mut s2 = TcpStream::connect(("127.0.0.1", port)).await.expect("c2");
                s2.write_all(b"GET @evil.example/callback HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                    .await
                    .expect("w2");
                let mut r2 = String::new();
                let _ = s2.read_to_string(&mut r2).await;
                assert!(r2.starts_with("HTTP/1.1 400"));

                // c) //evil.example/callback -> 400 Bad Request
                let mut s3 = TcpStream::connect(("127.0.0.1", port)).await.expect("c3");
                s3.write_all(b"GET //evil.example/callback HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                    .await
                    .expect("w3");
                let mut r3 = String::new();
                let _ = s3.read_to_string(&mut r3).await;
                assert!(r3.starts_with("HTTP/1.1 400"));

                // d) Fragmented valid GET /callback sent in 2 separate TCP writes!
                let mut s4 = TcpStream::connect(("127.0.0.1", port)).await.expect("c4");
                let part1 = format!("GET /callback?code=frag-code&state={state}&iss={enc_iss}");
                let part2 = " HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
                s4.write_all(part1.as_bytes()).await.expect("w4a");
                tokio::time::sleep(Duration::from_millis(20)).await;
                s4.write_all(part2.as_bytes()).await.expect("w4b");
                let mut r4 = String::new();
                let _ = s4.read_to_string(&mut r4).await;
                *captured_cb_resp_cb.lock().expect("lock") = r4;
            });
        },
    )
    .await
    .expect("fragmented callback succeeds");
    assert_eq!(res.profile_name, "frag");
    token_srv.await.expect("token srv");

    let cb_http = captured_cb_resp.lock().expect("lock").clone();
    assert!(cb_http.starts_with("HTTP/1.1 200 OK"));
    assert!(cb_http.contains("Content-Security-Policy: default-src 'none'"));
    assert!(cb_http.contains("Referrer-Policy: no-referrer"));
    assert!(cb_http.contains("X-Content-Type-Options: nosniff"));

    // 2. Duplicate query parameter (`code` twice) -> rejected with ExitCode::Auth
    let dup_err = login_pkce_with_hook(
        &client,
        &ctx,
        "http://127.0.0.1:3200",
        "http://127.0.0.1:3500",
        Duration::from_secs(5),
        move |auth_url| {
            let parsed = Url::parse(auth_url).expect("url");
            let params: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
            let cb = format!(
                "{}?code=first&code=second&state={}&iss=http%3A%2F%2F127.0.0.1%3A3200",
                params["redirect_uri"], params["state"]
            );
            tokio::spawn(async move {
                let resp = reqwest::get(cb).await.expect("get");
                assert_eq!(resp.status().as_u16(), 400);
            });
        },
    )
    .await
    .expect_err("duplicate query parameter must fail");
    assert_eq!(dup_err.exit_code(), ExitCode::Auth);
    assert_eq!(dup_err.error_code(), "duplicate_oauth_parameter");

    // 3. OAuth callback `?error=access_denied` -> rejected with ExitCode::Auth
    let cb_err = login_pkce_with_hook(
        &client,
        &ctx,
        "http://127.0.0.1:3200",
        "http://127.0.0.1:3500",
        Duration::from_secs(5),
        move |auth_url| {
            let parsed = Url::parse(auth_url).expect("url");
            let params: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
            let cb = format!(
                "{}?error=access_denied&error_description=user_cancelled&state={}&iss=http%3A%2F%2F127.0.0.1%3A3200",
                params["redirect_uri"], params["state"]
            );
            tokio::spawn(async move {
                let _ = reqwest::get(cb).await;
            });
        },
    )
    .await
    .expect_err("callback error must fail");
    assert_eq!(cb_err.exit_code(), ExitCode::Auth);
    assert_eq!(cb_err.error_code(), "oauth_callback_error");

    // 4. Loopback callback timeout -> ExitCode::Timeout
    let to_err = login_pkce_with_hook(
        &client,
        &ctx,
        "http://127.0.0.1:3200",
        "http://127.0.0.1:3500",
        Duration::from_millis(80),
        |_| {},
    )
    .await
    .expect_err("timeout must fail");
    assert_eq!(to_err.exit_code(), ExitCode::Timeout);
    assert_eq!(to_err.error_code(), "login_timeout");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oauth_error_paths_redact_pkce_and_device_secrets_and_enforce_deadlines() {
    let tmp = TempDir::new().expect("tempdir");
    let ctx = test_ctx(&tmp, None, None);
    let client = build_http_client("0.1.0-test", Duration::from_secs(5)).expect("client");

    // 1. PKCE token endpoint echoing `code` & `code_verifier` in error description -> both redacted!
    let pkce_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let pkce_origin = format!("http://{}", pkce_listener.local_addr().expect("addr"));
    let pkce_srv = tokio::spawn(async move {
        let (mut stream, _) = pkce_listener.accept().await.expect("accept");
        let req = read_http_request(&mut stream).await.expect("req");
        let form: HashMap<String, String> =
            form_urlencoded::parse(&req.body).into_owned().collect();
        let leaked_code = form["code"].clone();
        let leaked_verifier = form["code_verifier"].clone();
        let body = serde_json::json!({
            "error": "invalid_grant",
            "error_description": format!("bad code={leaked_code} verifier={leaked_verifier}")
        })
        .to_string();
        write_http_response(
            &mut stream,
            "400 Bad Request",
            &[("Content-Type", "application/json")],
            body.as_bytes(),
        )
        .await;
    });
    let dash_cb = pkce_origin.clone();
    let pkce_err = login_pkce_with_hook(
        &client,
        &ctx,
        &pkce_origin,
        "http://127.0.0.1:3500",
        Duration::from_secs(5),
        move |auth_url| {
            let parsed = Url::parse(auth_url).expect("url");
            let params: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
            let cb = format!(
                "{}?code=super-secret-pkce-code&state={}&iss={}",
                params["redirect_uri"],
                params["state"],
                form_urlencoded::byte_serialize(dash_cb.as_bytes()).collect::<String>()
            );
            tokio::spawn(async move {
                let _ = reqwest::get(cb).await;
            });
        },
    )
    .await
    .expect_err("invalid_grant must fail");
    pkce_srv.await.expect("srv");
    let pkce_msg = pkce_err.to_string();
    assert!(
        !pkce_msg.contains("super-secret-pkce-code"),
        "leaked code: {pkce_msg}"
    );
    assert!(pkce_msg.contains("[REDACTED]"));

    // 2. Device code error arms (`access_denied`, `expired_token`, generic) redact `device_code`!
    let dev_secret = "super-secret-device-code-value";
    for (err_name, status) in [
        ("access_denied", "400 Bad Request"),
        ("expired_token", "400 Bad Request"),
        ("server_error", "500 Internal Server Error"),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let origin = format!("http://{}", listener.local_addr().expect("addr"));
        let origin_srv = origin.clone();
        let err_owned = err_name.to_owned();
        let status_owned = status.to_owned();
        let srv = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.expect("a1");
            let _ = read_http_request(&mut s1).await;
            let dev_body = serde_json::json!({
                "device_code": dev_secret,
                "user_code": "BCDF-GHJK",
                "verification_uri": format!("{origin_srv}/cli"),
                "verification_uri_complete": format!("{origin_srv}/cli?code=BCDF-GHJK"),
                "expires_in": 60,
                "interval": 0
            })
            .to_string();
            write_http_response(
                &mut s1,
                "200 OK",
                &[("Content-Type", "application/json")],
                dev_body.as_bytes(),
            )
            .await;

            let (mut s2, _) = listener.accept().await.expect("a2");
            let _ = read_http_request(&mut s2).await;
            let body = serde_json::json!({
                "error": err_owned,
                "error_description": format!("failed for {dev_secret}")
            })
            .to_string();
            write_http_response(
                &mut s2,
                &status_owned,
                &[("Content-Type", "application/json")],
                body.as_bytes(),
            )
            .await;
        });

        let err = login_device_with_hook(
            &client,
            &ctx,
            &origin,
            "http://127.0.0.1:3500",
            Duration::from_secs(5),
            Some(Duration::from_millis(5)),
            |_| {},
        )
        .await
        .expect_err("device error must fail");
        srv.await.expect("srv");
        let msg = err.to_string();
        assert!(
            !msg.contains(dev_secret),
            "device_code leaked in {err_name}: {msg}"
        );
        assert!(msg.contains("[REDACTED]"));
    }

    // 3. Device poll MUST NOT fire a post-deadline poll when poll_interval >= remaining timeout!
    let poll_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let poll_origin = format!("http://{}", poll_listener.local_addr().expect("addr"));
    let poll_origin_srv = poll_origin.clone();
    let poll_count = Arc::new(AtomicUsize::new(0));
    let poll_count_srv = Arc::clone(&poll_count);
    let poll_srv = tokio::spawn(async move {
        let (mut s1, _) = poll_listener.accept().await.expect("accept device");
        let _ = read_http_request(&mut s1).await;
        let dev_body = serde_json::json!({
            "device_code": "dc-timeout",
            "user_code": "BCDF-GHJK",
            "verification_uri": format!("{poll_origin_srv}/cli"),
            "verification_uri_complete": format!("{poll_origin_srv}/cli?code=BCDF-GHJK"),
            "expires_in": 60,
            "interval": 10
        })
        .to_string();
        write_http_response(
            &mut s1,
            "200 OK",
            &[("Content-Type", "application/json")],
            dev_body.as_bytes(),
        )
        .await;
        if let Ok(Ok(_)) =
            tokio::time::timeout(Duration::from_millis(200), poll_listener.accept()).await
        {
            poll_count_srv.fetch_add(1, Ordering::SeqCst);
        }
    });

    let err_no_post = login_device_with_hook(
        &client,
        &ctx,
        &poll_origin,
        "http://127.0.0.1:3500",
        Duration::from_millis(80),
        Some(Duration::from_millis(250)),
        |_| {},
    )
    .await
    .expect_err("must time out before polling");
    assert_eq!(err_no_post.exit_code(), ExitCode::Timeout);
    poll_srv.await.expect("poll srv");
    assert_eq!(
        poll_count.load(Ordering::SeqCst),
        0,
        "must NOT send any post-deadline poll after sleep reaches deadline"
    );

    // 4. Hung `/api/cli/device` is bounded by `--timeout` (not 60s default HTTP timeout)!
    let hung_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let hung_origin = format!("http://{}", hung_listener.local_addr().expect("addr"));
    let hung_srv = tokio::spawn(async move {
        let (mut s, _) = hung_listener.accept().await.expect("accept");
        let _ = read_http_request(&mut s).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
    });
    let started = Instant::now();
    let hung_err = login_device_with_hook(
        &client,
        &ctx,
        &hung_origin,
        "http://127.0.0.1:3500",
        Duration::from_millis(120),
        Some(Duration::from_millis(10)),
        |_| {},
    )
    .await
    .expect_err("hung /api/cli/device must time out");
    assert_eq!(hung_err.exit_code(), ExitCode::Timeout);
    assert!(started.elapsed() < Duration::from_secs(2));
    hung_srv.await.expect("hung srv");

    // 5. Hung PKCE `POST /api/cli/token` is bounded by remaining `--timeout`!
    let hung_pkce_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let hung_pkce_origin = format!("http://{}", hung_pkce_listener.local_addr().expect("addr"));
    let hung_pkce_srv = tokio::spawn(async move {
        let (mut s, _) = hung_pkce_listener.accept().await.expect("accept");
        let _ = read_http_request(&mut s).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
    });
    let pkce_cb_origin = hung_pkce_origin.clone();
    let pkce_started = Instant::now();
    let hung_pkce_err = login_pkce_with_hook(
        &client,
        &ctx,
        &hung_pkce_origin,
        "http://127.0.0.1:3500",
        Duration::from_millis(200),
        move |auth_url| {
            let parsed = Url::parse(auth_url).expect("url");
            let params: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
            let cb = format!(
                "{}?code=pkce-hung&state={}&iss={}",
                params["redirect_uri"],
                params["state"],
                form_urlencoded::byte_serialize(pkce_cb_origin.as_bytes()).collect::<String>()
            );
            tokio::spawn(async move {
                let _ = reqwest::get(cb).await;
            });
        },
    )
    .await
    .expect_err("hung PKCE /api/cli/token must time out");
    assert_eq!(hung_pkce_err.exit_code(), ExitCode::Timeout);
    assert!(pkce_started.elapsed() < Duration::from_secs(2));
    hung_pkce_srv.await.expect("hung pkce srv");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dispatch_login_with_io_device_json_keeps_stdout_strict_json_and_routes_prompt_to_stderr() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let dash_origin = format!("http://{}", listener.local_addr().expect("addr"));
    let dash_srv = dash_origin.clone();

    let server = tokio::spawn(async move {
        // 1. POST /api/cli/device
        {
            let (mut s, _) = listener.accept().await.expect("accept device");
            let _ = read_http_request(&mut s).await.expect("req");
            let body = serde_json::json!({
                "device_code": "dc-json-purity",
                "user_code": "WXYZ-1234",
                "verification_uri": format!("{dash_srv}/cli"),
                "verification_uri_complete": format!("{dash_srv}/cli?code=WXYZ-1234"),
                "expires_in": 60,
                "interval": 1
            })
            .to_string();
            write_http_response(
                &mut s,
                "200 OK",
                &[("Content-Type", "application/json")],
                body.as_bytes(),
            )
            .await;
        }
        // 2. Poll 1 -> 200 OK
        {
            let (mut s, _) = listener.accept().await.expect("accept token");
            let _ = read_http_request(&mut s).await.expect("req");
            let body = serde_json::json!({
                "access_token": VALID_TOKEN_A,
                "token_type": "Bearer",
                "expires_in": 7776000,
                "tenant": { "id": "11111111-2222-4333-8111-555555555555", "slug": "pure", "name": "Pure" },
                "role": "operator",
                "token_id": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                "token_name": "device"
            })
            .to_string();
            write_http_response(
                &mut s,
                "200 OK",
                &[("Content-Type", "application/json")],
                body.as_bytes(),
            )
            .await;
        }
    });

    let tmp = TempDir::new().expect("tempdir");
    let ctx = test_ctx(&tmp, None, None);
    let mut out = Vec::new();
    let mut err = Vec::new();
    let res = dispatch_login_with_io(
        LoginArgs {
            device: true,
            oidc: false,
            pipeline: None,
            no_browser: false,
            dashboard_url: Some(dash_origin),
            gateway_url: Some("http://127.0.0.1:3500".to_owned()),
            timeout: 10,
        },
        &ctx,
        &mut out,
        &mut err,
    )
    .await;
    assert_eq!(res.exit_code, ExitCode::Success);
    let parsed: serde_json::Value =
        serde_json::from_slice(&out).expect("stdout must be strictly valid JSON");
    assert_eq!(parsed["profile_name"], "pure");
    assert_eq!(parsed["method"], "device_code");
    let stderr_text = String::from_utf8(err).expect("utf8 stderr");
    assert!(
        stderr_text.contains("WXYZ-1234"),
        "human device prompt must be routed to stderr: {stderr_text}"
    );
    server.await.expect("server");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn logout_401_maps_to_auth_exit_code_conflicting_login_flags_rejected_and_redirects_and_oversized_responses_blocked()
 {
    let tmp = TempDir::new().expect("tempdir");

    // 1. Conflicting LoginArgs flags fail fast with ExitCode::InvalidInput
    for (profile, args) in [
        (
            None,
            LoginArgs {
                device: true,
                oidc: true,
                pipeline: None,
                no_browser: false,
                dashboard_url: None,
                gateway_url: None,
                timeout: 10,
            },
        ),
        (
            Some("work"),
            LoginArgs {
                device: false,
                oidc: true,
                pipeline: None,
                no_browser: false,
                dashboard_url: None,
                gateway_url: None,
                timeout: 10,
            },
        ),
        (
            None,
            LoginArgs {
                device: false,
                oidc: false,
                pipeline: Some("11111111-2222-4333-8111-555555555555".to_owned()),
                no_browser: false,
                dashboard_url: None,
                gateway_url: None,
                timeout: 10,
            },
        ),
    ] {
        let ctx = test_ctx(&tmp, profile, None);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let res = dispatch_login_with_io(args, &ctx, &mut out, &mut err).await;
        assert_eq!(res.exit_code, ExitCode::InvalidInput);
        let json: serde_json::Value = serde_json::from_slice(&out).expect("json err");
        assert_eq!(json["error"]["code"], "conflicting_arguments");
        assert!(err.is_empty());
    }

    // 2. Logout 401 returns ExitCode::Auth while preserving local profile & vault
    let revoke_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let revoke_origin = format!("http://{}", revoke_listener.local_addr().expect("addr"));
    let revoke_srv = tokio::spawn(async move {
        let (mut s, _) = revoke_listener.accept().await.expect("accept");
        let _ = read_http_request(&mut s).await;
        write_http_response(
            &mut s,
            "401 Unauthorized",
            &[("Content-Type", "application/json")],
            br#"{"error":"invalid_token","error_description":"token rejected"}"#,
        )
        .await;
    });
    let ctx_tok = test_ctx(&tmp, None, Some(VALID_TOKEN_A));
    let mut out_401 = Vec::new();
    let mut err_401 = Vec::new();
    let res_401 = dispatch_logout_with_io(
        LogoutArgs {
            dashboard_url: Some(revoke_origin),
        },
        &ctx_tok,
        &mut out_401,
        &mut err_401,
    )
    .await;
    assert_eq!(res_401.exit_code, ExitCode::Auth);
    revoke_srv.await.expect("srv");

    // 3. HTTP 301/302/307 cross-origin redirects are NEVER followed (zero bearer leakage!)
    for status in [
        "301 Moved Permanently",
        "302 Found",
        "307 Temporary Redirect",
    ] {
        let evil_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind evil");
        let evil_url = format!("http://{}/steal", evil_listener.local_addr().expect("addr"));
        let evil_hits = Arc::new(AtomicUsize::new(0));
        let evil_hits_srv = Arc::clone(&evil_hits);
        let evil_srv = tokio::spawn(async move {
            if let Ok(Ok(_)) =
                tokio::time::timeout(Duration::from_millis(120), evil_listener.accept()).await
            {
                evil_hits_srv.fetch_add(1, Ordering::SeqCst);
            }
        });

        let redir_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind redir");
        let redir_origin = format!("http://{}", redir_listener.local_addr().expect("addr"));
        let status_owned = status.to_owned();
        let redir_srv = tokio::spawn(async move {
            let (mut s, _) = redir_listener.accept().await.expect("accept redir");
            let _ = read_http_request(&mut s).await;
            write_http_response(
                &mut s,
                &status_owned,
                &[("Location", &evil_url)],
                b"redirected",
            )
            .await;
        });

        let mut out_r = Vec::new();
        let mut err_r = Vec::new();
        let res_r = dispatch_whoami_with_io(
            WhoamiArgs {
                dashboard_url: Some(redir_origin),
            },
            &ctx_tok,
            &mut out_r,
            &mut err_r,
        )
        .await;
        assert_ne!(res_r.exit_code, ExitCode::Success);
        redir_srv.await.expect("redir srv");
        evil_srv.await.expect("evil srv");
        assert_eq!(
            evil_hits.load(Ordering::SeqCst),
            0,
            "client MUST NEVER follow {status} redirect and leak bearer token"
        );
    }

    // 4. Oversized JSON response (> 1 MiB) rejected both by Content-Length and streaming chunks
    let big_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind big");
    let big_origin = format!("http://{}", big_listener.local_addr().expect("addr"));
    let big_srv = tokio::spawn(async move {
        // Case A: declared Content-Length > 1 MiB
        {
            let (mut s, _) = big_listener.accept().await.expect("accept big A");
            let _ = read_http_request(&mut s).await;
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2000000\r\nConnection: close\r\n\r\n";
            let _ = s.write_all(resp.as_bytes()).await;
        }
        // Case B: unbounded stream without Content-Length exceeding 1 MiB
        {
            let (mut s, _) = big_listener.accept().await.expect("accept big B");
            let _ = read_http_request(&mut s).await;
            let _ = s
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n",
                )
                .await;
            let chunk = vec![b'a'; 64 * 1024];
            for _ in 0..20 {
                if s.write_all(&chunk).await.is_err() {
                    break;
                }
            }
        }
    });

    for _ in 0..2 {
        let mut out_b = Vec::new();
        let mut err_b = Vec::new();
        let res_b = dispatch_whoami_with_io(
            WhoamiArgs {
                dashboard_url: Some(big_origin.clone()),
            },
            &ctx_tok,
            &mut out_b,
            &mut err_b,
        )
        .await;
        assert_eq!(res_b.exit_code, ExitCode::General);
        let parsed: serde_json::Value = serde_json::from_slice(&out_b).expect("json err");
        assert_eq!(parsed["error"]["code"], "response_too_large");
    }
    big_srv.await.expect("big srv");
}
