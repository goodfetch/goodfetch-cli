use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use goodfetch_cloud_client::auth::{
    CiOidcProviderEnv, LogoutArgs, WhoamiArgs, dispatch_logout, dispatch_whoami, exchange_ci_oidc,
    login_device_with_hook, login_pkce_with_hook,
};
use goodfetch_cloud_client::http::build_http_client;
use goodfetch_cloud_client::profiles::{ProfilesFile, vault_token_key};
use goodfetch_core::{CliContext, ConfigPaths, CredentialStoreMode, ExitCode, OutputMode};
use goodfetch_telemetry::{TelemetryMode, TelemetryState};
use goodfetch_vault::{Namespace, Vault, VaultOpenOptions};
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use secrecy::SecretString;
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

const VALID_TOKEN_A: &str = "gft_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcd0omAup";
const VALID_TOKEN_B: &str = "gft_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa3gcfED";

struct CapturedHttpRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: String,
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Option<CapturedHttpRequest> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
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
    let body = String::from_utf8_lossy(&buf[body_start..body_start + content_len]).into_owned();
    Some(CapturedHttpRequest {
        method,
        target,
        headers,
        body,
    })
}

async fn write_http_response(
    stream: &mut tokio::net::TcpStream,
    status: &str,
    extra_headers: &[(&str, &str)],
    body: &str,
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
    let _ = stream.write_all(body.as_bytes()).await;
}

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
    CliContext::new(
        ConfigPaths::from_dir(dir.path()),
        OutputMode::Json,
        CredentialStoreMode::File,
        None,
        profile.map(str::to_owned),
        token.map(|t| SecretString::from(t.to_owned())),
        "0.1.0-test",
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
        let form: HashMap<String, String> = form_urlencoded::parse(req.body.as_bytes())
            .into_owned()
            .collect();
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
            &body,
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
                &body,
            )
            .await;
            Some(thumb)
        };

        // 2. Poll 1 -> authorization_pending
        // 3. Poll 2 -> slow_down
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
                &resp_body,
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
        Some(Duration::from_millis(5)),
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
                r#"{"error":"temporarily_unavailable","error_description":"Could not confirm server-side revocation. Try again."}"#,
            )
            .await;
        }
        // Call 2: 200 OK
        {
            let (mut stream, _) = listener.accept().await.expect("accept 2");
            let req = read_http_request(&mut stream).await.expect("req 2");
            assert_eq!(req.method, "POST");
            assert_eq!(req.target, "/api/cli/revoke");
            write_http_response(&mut stream, "200 OK", &[], "").await;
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
            goodfetch_cloud_client::profiles::ProfileRecord {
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
    let outcome_503 = dispatch_logout(
        LogoutArgs {
            dashboard_url: Some(dashboard_origin.clone()),
        },
        &ctx,
    )
    .await;
    assert_eq!(outcome_503.exit_code, ExitCode::General);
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
    let outcome_200 = dispatch_logout(
        LogoutArgs {
            dashboard_url: Some(dashboard_origin),
        },
        &ctx,
    )
    .await;
    assert_eq!(outcome_200.exit_code, ExitCode::Success);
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
            &body,
        )
        .await;
    });

    let tmp = TempDir::new().expect("tempdir");
    let ctx = test_ctx(&tmp, None, Some(VALID_TOKEN_A));
    let outcome = dispatch_whoami(
        WhoamiArgs {
            dashboard_url: Some(dashboard_origin),
        },
        &ctx,
    )
    .await;
    assert_eq!(outcome.exit_code, ExitCode::Success);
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
        assert!(req.target.contains("audience="));
        assert_eq!(
            req.headers.get("authorization").map(String::as_str),
            Some("Bearer gh-actions-request-token")
        );
        write_http_response(
            &mut stream,
            "200 OK",
            &[("Content-Type", "application/json")],
            r#"{"value":"oidc.jwt.from-github"}"#,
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
        let parsed: serde_json::Value = serde_json::from_str(&req.body).expect("json body");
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
            &body,
        )
        .await;
    });

    let client = build_http_client("0.1.0-test", Duration::from_secs(10)).expect("client");
    let provider = CiOidcProviderEnv::GitHubActions {
        request_url: format!("http://{oidc_addr}/token?api-version=2.0"),
        request_token: SecretString::from("gh-actions-request-token".to_owned()),
    };
    let exchanged = exchange_ci_oidc(&client, &gateway_origin, pipeline_id, &provider)
        .await
        .expect("oidc exchange succeeds");
    assert_eq!(exchanged.credential_expose(), expected_pass);
    assert_eq!(exchanged.expires_at, "2027-01-01T00:10:00Z");

    oidc_server.await.expect("oidc server");
    gw_server.await.expect("gw server");
}
