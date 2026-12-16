use std::collections::HashSet;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use goodfetch_cloud_client::dpop::{DPOP_MAX_PROOF_BYTES, DpopSigner, normalize_htu};
use goodfetch_cloud_client::profiles::{
    DEFAULT_DASHBOARD_URL, DEFAULT_GATEWAY_URL, ProfileRecord, ProfilesFile, vault_token_key,
};
use goodfetch_cloud_client::token::{
    CredentialKind, CredentialSource, TokenError, is_placeholder_token, is_valid_named_token,
    is_valid_pipeline_pass, redact_secrets, resolve_direct_credential, validate_direct_credential,
};
use goodfetch_core::ConfigPaths;
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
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
