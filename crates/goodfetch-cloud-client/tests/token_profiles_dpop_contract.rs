use std::collections::HashSet;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use clap::Parser;
use goodfetch_cloud_client::CloudCommand;
use goodfetch_cloud_client::auth::{
    CiOidcProviderEnv, DeviceAuthorizationResponse, is_safe_browser_url,
};
use goodfetch_cloud_client::dpop::{DPOP_MAX_PROOF_BYTES, DpopSigner, normalize_htu};
use goodfetch_cloud_client::http::parse_gateway_http_error;
use goodfetch_cloud_client::profiles::{
    DEFAULT_DASHBOARD_URL, DEFAULT_GATEWAY_URL, GATEWAY_URL_ENV, ProfileRecord, ProfilesFile,
    resolve_gateway_url_with, vault_token_key,
};
use goodfetch_cloud_client::token::{
    CLOUD_TOKEN_ENV, CredentialKind, CredentialSource, TokenError, is_placeholder_token,
    is_valid_named_token, is_valid_pipeline_pass, read_cloud_token_with, redact_secrets,
    resolve_direct_credential, validate_direct_credential,
};
use goodfetch_core::{ConfigPaths, ExitCode};
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use secrecy::ExposeSecret;
use secrecy::SecretString;
use tempfile::TempDir;

const VALID_TOKEN_A: &str = "gft_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcd0omAup";
const VALID_TOKEN_B: &str = "gft_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa3gcfED";
const VALID_TOKEN_C: &str = "gft_zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz2x81PZ";

fn fake_pipeline_pass_jwt() -> String {
    let header =
        URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","typ":"gf-pipeline-pass+jwt","kid":"k1"}"#);
    let payload = URL_SAFE_NO_PAD.encode(r#"{"aud":"goodfetch","sub":"p1","tnt":"t1","role":"operator","ppl":"11111111-2222-4333-8111-555555555555"}"#);
    let sig = URL_SAFE_NO_PAD.encode([7u8; 64]);
    format!("{header}.{payload}.{sig}")
}

#[test]
fn named_token_validation_matches_exact_gft_prefix_and_base62_crc32() {
    assert!(is_valid_named_token(VALID_TOKEN_A));
    assert!(is_valid_named_token(VALID_TOKEN_B));
    assert!(is_valid_named_token(VALID_TOKEN_C));

    // Wrong prefix (`gf_` instead of `gft_`) is refused.
    assert!(!is_valid_named_token(
        "gf_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcd0omAup"
    ));
    // Tampered checksum is refused.
    assert!(!is_valid_named_token(
        "gft_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcd0omAuq"
    ));
    // Wrong length or non-base62 chars refused.
    assert!(!is_valid_named_token("gft_short"));
    assert!(!is_valid_named_token(
        "gft_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabc-0omAup"
    ));
}

#[test]
fn direct_credential_rejects_placeholders_and_enforces_profile_and_login_conflicts() {
    for placeholder in [
        "",
        "   ",
        "undefined",
        "UNDEFINED",
        "null",
        "Null",
        "none",
        "NONE",
        "0",
        "-",
        "  null  ",
    ] {
        assert!(
            is_placeholder_token(placeholder),
            "expected `{placeholder}` to be rejected as placeholder"
        );
        let err = validate_direct_credential(placeholder, CredentialSource::Env)
            .expect_err("placeholder must fail");
        assert!(matches!(err, TokenError::Placeholder { .. }));
    }

    // Valid pipeline pass JWT is accepted as direct credential (used by CI workflows).
    let pipeline_jwt = fake_pipeline_pass_jwt();
    assert!(is_valid_pipeline_pass(&pipeline_jwt));
    let parsed_pass = validate_direct_credential(&pipeline_jwt, CredentialSource::Env)
        .expect("pipeline pass accepted");
    assert_eq!(parsed_pass.kind, CredentialKind::PipelinePass);
    assert_eq!(parsed_pass.source, CredentialSource::Env);

    // Regular non-pipeline JWT must NOT be accepted as a pipeline pass.
    let other_jwt = format!(
        "{}.{}.{}",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","typ":"JWT"}"#),
        URL_SAFE_NO_PAD.encode(r#"{"sub":"u"}"#),
        URL_SAFE_NO_PAD.encode([1u8; 64])
    );
    assert!(!is_valid_pipeline_pass(&other_jwt));

    // Conflict guards: `--token` or `GOODFETCH_CLOUD_TOKEN` with `--profile` or `login` fail fast.
    let flag_secret = SecretString::from(VALID_TOKEN_A.to_owned());
    let err_profile = resolve_direct_credential(Some(&flag_secret), None, Some("prod"), false)
        .expect_err("token + profile must conflict");
    assert!(matches!(
        err_profile,
        TokenError::ConflictWithProfile { .. }
    ));

    let err_env_profile = resolve_direct_credential(None, Some(VALID_TOKEN_A), Some("prod"), false)
        .expect_err("env token + profile must conflict");
    assert!(matches!(
        err_env_profile,
        TokenError::ConflictWithProfile { .. }
    ));

    let err_login_flag = resolve_direct_credential(Some(&flag_secret), None, None, true)
        .expect_err("token + login must conflict");
    assert!(matches!(
        err_login_flag,
        TokenError::ConflictWithLogin { .. }
    ));

    let err_login_env = resolve_direct_credential(None, Some(VALID_TOKEN_A), None, true)
        .expect_err("env token + login must conflict");
    assert!(matches!(
        err_login_env,
        TokenError::ConflictWithLogin { .. }
    ));

    // Flag takes precedence over env when both are present without conflicts.
    let resolved = resolve_direct_credential(Some(&flag_secret), Some(VALID_TOKEN_B), None, false)
        .expect("flag resolves")
        .expect("some credential");
    assert_eq!(resolved.source, CredentialSource::Flag);
    assert_eq!(resolved.expose(), VALID_TOKEN_A);
}

#[test]
fn redact_secrets_scrubs_explicit_values_and_gft_and_bearer_patterns() {
    let secret = "super-secret-oidc-jwt-value";
    let raw = format!(
        "request failed with Authorization: Bearer {VALID_TOKEN_A} and body={secret} and extra {VALID_TOKEN_B}"
    );
    let scrubbed = redact_secrets(&raw, &[secret]);
    assert!(!scrubbed.contains(VALID_TOKEN_A));
    assert!(!scrubbed.contains(VALID_TOKEN_B));
    assert!(!scrubbed.contains(secret));
    assert!(scrubbed.contains("[REDACTED]"));

    // Multi-space and tab OWS after Bearer must also be redacted.
    for variant in [
        "Authorization: Bearer  multi-space-secret",
        "Authorization: Bearer\ttab-secret",
        "Authorization: bearer \t  mixed-ows-secret, ok",
    ] {
        let out = redact_secrets(variant, &[]);
        assert!(
            !out.contains("secret"),
            "failed to redact `{variant}` -> `{out}`"
        );
        assert!(
            out.contains("[REDACTED]"),
            "missing marker for `{variant}` -> `{out}`"
        );
    }

    // Word ending in `bearer` is not treated as an HTTP Bearer scheme prefix.
    assert_eq!(
        redact_secrets("swordbearer retains value", &[]),
        "swordbearer retains value"
    );
}

#[test]
fn default_gateway_url_uses_eu_region_and_browser_url_guard_blocks_unsafe_inputs() {
    assert_eq!(DEFAULT_GATEWAY_URL, "https://eu.api.goodfetch.dev");

    assert!(is_safe_browser_url(
        "https://app.goodfetch.dev/cli/authorize?client_id=goodfetch-cli&response_type=code&state=abc"
    ));
    assert!(is_safe_browser_url(
        "http://127.0.0.1:3200/cli/authorize?a=1&b=2"
    ));

    for bad in [
        "",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "https://app.goodfetch.dev/cli\"&calc",
        "https://app.goodfetch.dev/cli with spaces",
        "https://app.goodfetch.dev/cli\r\nHeader: x",
        "https://user:pass@app.goodfetch.dev/cli",
        "not-a-url",
    ] {
        assert!(
            !is_safe_browser_url(bad),
            "expected browser URL guard to reject `{bad}`"
        );
    }
}

#[test]
fn secret_bearing_structs_redact_debug_and_isolate_cloud_token_env_from_local_token_env() {
    let device = DeviceAuthorizationResponse {
        device_code: "secret-device-code-999".to_owned(),
        user_code: "BCDF-GHJK".to_owned(),
        verification_uri: "https://app.goodfetch.dev/cli".to_owned(),
        verification_uri_complete: "https://app.goodfetch.dev/cli?code=BCDF-GHJK".to_owned(),
        expires_in: 900,
        interval: 5,
    };
    let dbg = format!("{device:?}");
    assert!(
        !dbg.contains("secret-device-code-999"),
        "Debug leaked device_code: {dbg}"
    );
    assert!(dbg.contains("[REDACTED]"));
    let serialized = serde_json::to_string(&device).expect("serialize device");
    assert!(
        !serialized.contains("secret-device-code-999"),
        "Serialize must omit device_code: {serialized}"
    );

    let direct = validate_direct_credential(VALID_TOKEN_A, CredentialSource::Flag).expect("valid");
    let direct_dbg = format!("{direct:?}");
    assert!(!direct_dbg.contains(VALID_TOKEN_A));
    assert!(direct_dbg.contains("[REDACTED]"));

    let gh = CiOidcProviderEnv::GitHubActions {
        request_url: "https://oidc.example/token".to_owned(),
        request_token: SecretString::from("gh-secret-req-token"),
    };
    assert!(!format!("{gh:?}").contains("gh-secret-req-token"));

    // Strictly reads GOODFETCH_CLOUD_TOKEN, never GOODFETCH_TOKEN.
    assert_eq!(CLOUD_TOKEN_ENV, "GOODFETCH_CLOUD_TOKEN");
    let only_local_env = read_cloud_token_with(|name| {
        if name == "GOODFETCH_TOKEN" {
            Some(VALID_TOKEN_A.to_owned())
        } else {
            None
        }
    });
    assert!(only_local_env.is_none());

    let cloud_env = read_cloud_token_with(|name| {
        if name == "GOODFETCH_CLOUD_TOKEN" {
            Some(VALID_TOKEN_B.to_owned())
        } else {
            None
        }
    })
    .expect("reads GOODFETCH_CLOUD_TOKEN");
    assert_eq!(cloud_env.expose_secret(), VALID_TOKEN_B);

    // Strictly reads GOODFETCH_CLOUD_URL for gateway origin, never GOODFETCH_URL (local engine daemon).
    assert_eq!(GATEWAY_URL_ENV, "GOODFETCH_CLOUD_URL");
    let profile = ProfileRecord {
        tenant_id: "11111111-2222-4333-8111-555555555555".to_owned(),
        tenant_slug: "acme".to_owned(),
        tenant_name: "Acme".to_owned(),
        role: "operator".to_owned(),
        token_id: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".to_owned(),
        token_name: "dev".to_owned(),
        dashboard_url: DEFAULT_DASHBOARD_URL.to_owned(),
        gateway_url: "https://profile.goodfetch.dev".to_owned(),
    };
    let only_local_engine_url = resolve_gateway_url_with(None, Some(&profile), |name| {
        if name == "GOODFETCH_URL" {
            Some("http://127.0.0.1:41234".to_owned())
        } else {
            None
        }
    })
    .expect("falls back to profile when only local GOODFETCH_URL is set");
    assert_eq!(only_local_engine_url, "https://profile.goodfetch.dev");

    let cloud_url_env = resolve_gateway_url_with(None, Some(&profile), |name| match name {
        "GOODFETCH_URL" => Some("http://127.0.0.1:41234".to_owned()),
        "GOODFETCH_CLOUD_URL" => Some("https://staging.api.goodfetch.dev/".to_owned()),
        _ => None,
    })
    .expect("reads GOODFETCH_CLOUD_URL");
    assert_eq!(cloud_url_env, "https://staging.api.goodfetch.dev");

    let flag_wins = resolve_gateway_url_with(
        Some("http://127.0.0.1:3500/"),
        Some(&profile),
        |name| match name {
            "GOODFETCH_CLOUD_URL" => Some("https://staging.api.goodfetch.dev".to_owned()),
            _ => None,
        },
    )
    .expect("flag overrides env");
    assert_eq!(flag_wins, "http://127.0.0.1:3500");
}

#[derive(Debug, Parser)]
struct TestCli {
    #[command(subcommand)]
    cmd: CloudCommand,
}

#[test]
fn cli_surface_supports_pull_version_flag_and_omits_login_print_token() {
    let digest = format!("sha256:{}", "a".repeat(64));
    let parsed = TestCli::try_parse_from(["goodfetch", "pull", "demo", "--version", &digest])
        .expect("pull --version parses cleanly");
    match parsed.cmd {
        CloudCommand::Pull(args) => {
            assert_eq!(args.recipe, "demo");
            assert_eq!(args.version.as_deref(), Some(digest.as_str()));
            assert!(args.version_ref.is_none());
        }
        other => panic!("unexpected command: {other:?}"),
    }

    let rejected = TestCli::try_parse_from(["goodfetch", "login", "--oidc", "--print-token"]);
    assert!(
        rejected.is_err(),
        "unrequested `login --print-token` must not exist on CLI surface"
    );
}

#[test]
fn profiles_round_trip_atomic_0600_switch_and_rename_preserve_immutable_vault_key() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = ConfigPaths::from_dir(tmp.path());

    let mut file = ProfilesFile::load(&paths).expect("load empty");
    assert_eq!(file.version, 1);
    assert!(file.active.is_none());
    assert!(file.profiles.is_empty());

    let rec_a = ProfileRecord {
        tenant_id: "11111111-2222-4333-8111-555555555555".to_owned(),
        tenant_slug: "acme".to_owned(),
        tenant_name: "Acme Corp".to_owned(),
        role: "operator".to_owned(),
        token_id: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".to_owned(),
        token_name: "dev-laptop".to_owned(),
        dashboard_url: DEFAULT_DASHBOARD_URL.to_owned(),
        gateway_url: DEFAULT_GATEWAY_URL.to_owned(),
    };
    let rec_b = ProfileRecord {
        tenant_id: "99999999-2222-4333-8111-555555555555".to_owned(),
        tenant_slug: "staging".to_owned(),
        tenant_name: "Staging".to_owned(),
        role: "member".to_owned(),
        token_id: "bbbbbbbb-cccc-4ddd-8eee-ffffffffffff".to_owned(),
        token_name: "staging-cli".to_owned(),
        dashboard_url: "http://127.0.0.1:3200".to_owned(),
        gateway_url: "http://127.0.0.1:3500".to_owned(),
    };

    let key_before = vault_token_key(&rec_a.tenant_id, &rec_a.token_id);
    file.upsert_profile("acme", rec_a, true)
        .expect("upsert acme");
    file.upsert_profile("staging", rec_b, false)
        .expect("upsert staging");
    file.save(&paths).expect("save profiles");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(paths.profiles_file())
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "profiles.json must be mode 0600");
    }

    // Reload, rename active profile, verify active follows and immutable vault key is unchanged.
    let mut loaded = ProfilesFile::load(&paths).expect("reload");
    assert_eq!(loaded.active.as_deref(), Some("acme"));
    loaded.rename("acme", "work").expect("rename active");
    assert_eq!(loaded.active.as_deref(), Some("work"));
    let renamed = loaded.profiles.get("work").expect("renamed entry exists");
    assert_eq!(
        vault_token_key(&renamed.tenant_id, &renamed.token_id),
        key_before
    );
    assert!(!loaded.profiles.contains_key("acme"));

    // Switch to staging and persist.
    loaded.switch("staging").expect("switch staging");
    loaded.save(&paths).expect("save switched");
    let reloaded = ProfilesFile::load(&paths).expect("reload switched");
    assert_eq!(reloaded.active.as_deref(), Some("staging"));

    // Vault file must NEVER have been created or touched by profile operations!
    assert!(!paths.vault_file().exists());
}

#[test]
fn dpop_generates_valid_es256_p1363_proofs_with_public_jwk_only_normalized_htu_and_unique_jti() {
    assert_eq!(
        normalize_htu("https://app.goodfetch.dev/api/cli/token?foo=1&bar=2#frag")
            .expect("normalize https"),
        "https://app.goodfetch.dev/api/cli/token"
    );
    assert_eq!(
        normalize_htu("http://127.0.0.1:3200/api/cli/device?x=1").expect("normalize loopback"),
        "http://127.0.0.1:3200/api/cli/device"
    );

    let signer = DpopSigner::generate();
    assert!(
        format!("{signer:?}").contains("REDACTED"),
        "DpopSigner Debug must redact private key"
    );

    let mut seen_jtis = HashSet::new();
    let mut expected_xy: Option<(String, String)> = None;

    for url in [
        "https://app.goodfetch.dev/api/cli/device?ignored=1#top",
        "https://app.goodfetch.dev/api/cli/token",
        "https://app.goodfetch.dev/api/cli/token?poll=2",
    ] {
        let proof = signer.proof("POST", url).expect("generate dpop proof");
        assert!(proof.len() <= DPOP_MAX_PROOF_BYTES);
        let parts: Vec<&str> = proof.split('.').collect();
        assert_eq!(parts.len(), 3, "compact JWS must have 3 parts");

        let header_bytes = URL_SAFE_NO_PAD.decode(parts[0]).expect("b64url header");
        let payload_bytes = URL_SAFE_NO_PAD.decode(parts[1]).expect("b64url payload");
        let sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).expect("b64url sig");
        assert_eq!(
            sig_bytes.len(),
            64,
            "ES256 P1363 signature must be 64 bytes"
        );

        let header: serde_json::Value = serde_json::from_slice(&header_bytes).expect("json header");
        assert_eq!(header["typ"], "dpop+jwt");
        assert_eq!(header["alg"], "ES256");
        let jwk = header["jwk"].as_object().expect("public jwk object");
        assert_eq!(jwk.get("kty").and_then(|v| v.as_str()), Some("EC"));
        assert_eq!(jwk.get("crv").and_then(|v| v.as_str()), Some("P-256"));
        for forbidden in ["d", "p", "q", "dp", "dq", "qi", "k"] {
            assert!(
                !jwk.contains_key(forbidden),
                "public JWK must never include private key field `{forbidden}`"
            );
        }

        let x = jwk["x"].as_str().expect("x").to_owned();
        let y = jwk["y"].as_str().expect("y").to_owned();
        if let Some((prev_x, prev_y)) = &expected_xy {
            assert_eq!(prev_x, &x);
            assert_eq!(prev_y, &y);
        } else {
            expected_xy = Some((x.clone(), y.clone()));
        }

        // Reconstruct public verifying key purely from JWK (x, y) and verify signature!
        let x_bytes = URL_SAFE_NO_PAD.decode(&x).expect("x bytes");
        let y_bytes = URL_SAFE_NO_PAD.decode(&y).expect("y bytes");
        assert_eq!(x_bytes.len(), 32);
        assert_eq!(y_bytes.len(), 32);
        let mut sec1 = Vec::with_capacity(65);
        sec1.push(0x04);
        sec1.extend_from_slice(&x_bytes);
        sec1.extend_from_slice(&y_bytes);
        let vk = VerifyingKey::from_sec1_bytes(&sec1).expect("valid P-256 point");
        let sig = Signature::from_slice(&sig_bytes).expect("valid P1363 signature");
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        vk.verify(signing_input.as_bytes(), &sig)
            .expect("ES256 signature must verify against header JWK");

        let payload: serde_json::Value =
            serde_json::from_slice(&payload_bytes).expect("json payload");
        assert_eq!(payload["htm"], "POST");
        let htu = payload["htu"].as_str().expect("htu");
        assert!(!htu.contains('?') && !htu.contains('#'));
        let jti = payload["jti"].as_str().expect("jti");
        assert!(!jti.is_empty() && jti.len() <= 128);
        assert!(
            seen_jtis.insert(jti.to_owned()),
            "every DPoP proof MUST mint a fresh unique jti"
        );
        assert!(payload["iat"].as_i64().is_some());
    }
}

#[test]
fn parse_gateway_http_error_preserves_singular_path_arrival_file_and_path_and_active_codes() {
    // 1. Singular `path` on `too_many_files` and `archive_refused` is preserved in message and code.
    let too_many = parse_gateway_http_error(
        reqwest::StatusCode::UNPROCESSABLE_ENTITY,
        r#"{"error":"too_many_files","reason":"too_many_files","message":"archive contains too many files","path":"extra/file_5001.txt"}"#,
        &[],
    );
    assert_eq!(too_many.error_code(), "too_many_files");
    assert_eq!(too_many.exit_code(), ExitCode::InvalidInput);
    assert!(
        too_many.to_string().contains("[path: extra/file_5001.txt]"),
        "expected singular path in message: {too_many}"
    );

    let refused = parse_gateway_http_error(
        reqwest::StatusCode::UNPROCESSABLE_ENTITY,
        r#"{"error":"archive_refused","reason":"symlink_refused","message":"symbolic links are not allowed","path":"src/link.ts"}"#,
        &[],
    );
    assert_eq!(refused.error_code(), "archive_refused");
    assert_eq!(refused.exit_code(), ExitCode::InvalidInput);
    let refused_msg = refused.to_string();
    assert!(
        refused_msg.contains("(reason: symlink_refused)"),
        "got: {refused_msg}"
    );
    assert!(
        refused_msg.contains("[path: src/link.ts]"),
        "got: {refused_msg}"
    );

    // 2. Plural `paths` on `ignored_files_refused` remains preserved.
    let ignored = parse_gateway_http_error(
        reqwest::StatusCode::UNPROCESSABLE_ENTITY,
        r#"{"error":"ignored_files_refused","message":"ignored files present","paths":[".env","node_modules/a.js"]}"#,
        &[],
    );
    assert_eq!(ignored.error_code(), "ignored_files_refused");
    assert!(
        ignored
            .to_string()
            .contains("[paths: .env, node_modules/a.js]"),
        "got: {ignored}"
    );

    // 3. `ArrivalIssue` preserves BOTH `file` and `path` (`file:path`) without hiding `path`.
    let arrival = parse_gateway_http_error(
        reqwest::StatusCode::UNPROCESSABLE_ENTITY,
        r#"{"error":"arrival_refused","message":"Recipe Arrival validation refused this upload.","issues":[{"file":"goodfetch-cloud.toml","path":"access.sites","message":"must be array"},{"file":"steps.json","path":"","message":"invalid step"},{"file":"","path":"runtime.language","message":"unsupported"},{"file":"","path":"","message":"corrupt archive"}]}"#,
        &[],
    );
    assert_eq!(arrival.error_code(), "arrival_refused");
    assert_eq!(arrival.exit_code(), ExitCode::InvalidInput);
    let arrival_msg = arrival.to_string();
    assert!(
        arrival_msg.contains("goodfetch-cloud.toml:access.sites: must be array"),
        "expected file:path preserved, got: {arrival_msg}"
    );
    assert!(
        arrival_msg.contains("steps.json: invalid step"),
        "expected file-only fallback, got: {arrival_msg}"
    );
    assert!(
        arrival_msg.contains("runtime.language: unsupported"),
        "expected path-only fallback, got: {arrival_msg}"
    );
    assert!(
        arrival_msg.contains("package: corrupt archive"),
        "expected package fallback when both empty, got: {arrival_msg}"
    );

    // 4. All active gateway error codes map directly instead of collapsing to `gateway_error`.
    let cases = [
        (
            reqwest::StatusCode::BAD_REQUEST,
            "invalid_request",
            "invalid_request",
            ExitCode::InvalidInput,
        ),
        (
            reqwest::StatusCode::UNAUTHORIZED,
            "pass_expired",
            "pass_expired",
            ExitCode::Auth,
        ),
        (
            reqwest::StatusCode::UNAUTHORIZED,
            "pass_refused",
            "pass_refused",
            ExitCode::Auth,
        ),
        (
            reqwest::StatusCode::FORBIDDEN,
            "access_removed",
            "access_removed",
            ExitCode::Auth,
        ),
        (
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
            "access_state_uncertain",
            "access_state_uncertain",
            ExitCode::General,
        ),
        (
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
            "competing_delete_in_flight",
            "competing_delete_in_flight",
            ExitCode::General,
        ),
        (
            reqwest::StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "internal_error",
            ExitCode::General,
        ),
    ];
    for (status, wire_code, expected_code, expected_exit) in cases {
        let body = serde_json::json!({
            "error": wire_code,
            "message": format!("gateway returned {wire_code}"),
        })
        .to_string();
        let parsed = parse_gateway_http_error(status, &body, &[]);
        assert_eq!(
            parsed.error_code(),
            expected_code,
            "wrong mapped code for {wire_code}"
        );
        assert_eq!(
            parsed.exit_code(),
            expected_exit,
            "wrong exit code for {wire_code}"
        );
    }

    // 5. Dead `parent_conflict` is no longer a mapped code (falls through to `gateway_error`).
    let dead = parse_gateway_http_error(
        reqwest::StatusCode::CONFLICT,
        r#"{"error":"parent_conflict","message":"legacy"}"#,
        &[],
    );
    assert_eq!(dead.error_code(), "gateway_error");
    assert_eq!(dead.exit_code(), ExitCode::General);
}
