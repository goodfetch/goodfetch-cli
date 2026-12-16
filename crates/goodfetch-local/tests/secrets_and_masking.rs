use std::collections::BTreeMap;

use goodfetch_core::{ConfigPaths, CredentialStoreMode};
use goodfetch_local::secrets::{
    GOODFETCH_CLOUD_TOKEN_ENV, SecretMasker, SecretResolutionOptions, build_child_env,
    build_child_env_mode, get_env_var_mode, parse_env_file, resolve_secrets,
};
use goodfetch_vault::{Namespace, Vault, VaultOpenOptions};
use secrecy::{ExposeSecret, SecretString};
use tempfile::TempDir;

#[test]
fn resolves_secrets_offline_in_precedence_env_then_env_file_then_vault() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg_dir = tmp.path().join("cfg");
    let paths = ConfigPaths::from_dir(&cfg_dir);

    // Seed offline vault using explicit file mode (no network, no gateway login, no OS keychain mutation).
    let mut warn_sink = Vec::new();
    let vault = Vault::open_with_warning_sink(
        &paths,
        VaultOpenOptions {
            mode: CredentialStoreMode::File,
            age_credentials: None,
        },
        &mut warn_sink,
    )
    .expect("open file vault");
    vault
        .set(
            Namespace::Secrets,
            "FROM_VAULT",
            b"vault-secret-value-12345",
        )
        .expect("set FROM_VAULT");
    vault
        .set(Namespace::Secrets, "FROM_ENV_FILE", b"vault-overridden")
        .expect("set FROM_ENV_FILE");
    vault
        .set(
            Namespace::Secrets,
            "FROM_PROCESS_ENV",
            b"vault-overridden-2",
        )
        .expect("set FROM_PROCESS_ENV");

    let env_file = tmp.path().join(".env.local");
    std::fs::write(
        &env_file,
        "# comment\nexport FROM_ENV_FILE=\"env-file-secret-67890\"\nFROM_PROCESS_ENV=from-file\nEXTRA_VAR='hello world'\n",
    )
    .expect("write env file");

    let process_env = BTreeMap::from([
        (
            "FROM_PROCESS_ENV".to_owned(),
            "process-env-secret-abcde".to_owned(),
        ),
        (
            GOODFETCH_CLOUD_TOKEN_ENV.to_owned(),
            "gft_should_not_leak_to_child_0123456789abcdef012345".to_owned(),
        ),
    ]);

    let declared = vec![
        "FROM_PROCESS_ENV".to_owned(),
        "FROM_ENV_FILE".to_owned(),
        "FROM_VAULT".to_owned(),
    ];

    let resolved = resolve_secrets(
        &declared,
        &process_env,
        &SecretResolutionOptions {
            env_file: Some(env_file.clone()),
            allow_missing: false,
            config_paths: paths.clone(),
            credential_store: CredentialStoreMode::File,
            age_identity: None,
        },
    )
    .expect("resolve all secrets offline");

    assert_eq!(
        resolved.secrets["FROM_PROCESS_ENV"].expose_secret(),
        "process-env-secret-abcde"
    );
    assert_eq!(
        resolved.secrets["FROM_ENV_FILE"].expose_secret(),
        "env-file-secret-67890"
    );
    assert_eq!(
        resolved.secrets["FROM_VAULT"].expose_secret(),
        "vault-secret-value-12345"
    );
    assert_eq!(
        resolved.extra_env.get("EXTRA_VAR").map(String::as_str),
        Some("hello world")
    );

    // Missing secret fails unless --allow-missing-secrets is set.
    let err = resolve_secrets(
        &["MISSING_API_KEY".to_owned()],
        &BTreeMap::new(),
        &SecretResolutionOptions {
            env_file: None,
            allow_missing: false,
            config_paths: paths.clone(),
            credential_store: CredentialStoreMode::File,
            age_identity: None,
        },
    )
    .expect_err("missing secret must fail");
    assert!(err.to_string().contains("MISSING_API_KEY"));

    let allowed = resolve_secrets(
        &["MISSING_API_KEY".to_owned()],
        &BTreeMap::new(),
        &SecretResolutionOptions {
            env_file: None,
            allow_missing: true,
            config_paths: paths,
            credential_store: CredentialStoreMode::File,
            age_identity: None,
        },
    )
    .expect("allow_missing skips missing secret");
    assert!(allowed.secrets.is_empty());
    assert_eq!(allowed.missing, vec!["MISSING_API_KEY".to_owned()]);
}

#[test]
fn secret_masker_masks_values_at_least_8_bytes_including_across_chunk_boundaries() {
    let secrets = [
        SecretString::from("short77".to_owned()), // 7 bytes -> NOT masked
        SecretString::from("exact8ch".to_owned()), // 8 bytes -> masked
        SecretString::from("super_secret_token".to_owned()), // 18 bytes -> masked
    ];

    let mut masker = SecretMasker::from_secrets(secrets.iter());
    let mut output = Vec::new();
    // Split "super_secret_token" across 3 arbitrary chunks + include 7-byte and 8-byte values.
    output.extend_from_slice(&masker.push_chunk(b"short=short77 tok=super_"));
    output.extend_from_slice(&masker.push_chunk(b"secret_to"));
    output.extend_from_slice(&masker.push_chunk(b"ken and exact8ch done\n"));
    output.extend_from_slice(&masker.finish());

    let text = String::from_utf8(output).expect("valid utf8");
    assert!(
        text.contains("short=short77"),
        "7-byte value must not be masked"
    );
    assert!(!text.contains("exact8ch"), "8-byte secret must be masked");
    assert!(
        !text.contains("super_secret_token"),
        "split secret must be masked across chunk boundaries"
    );
    assert_eq!(text, "short=short77 tok=[REDACTED] and [REDACTED] done\n");
}

#[test]
fn secret_masker_never_leaks_overlapping_prefix_or_substring_secrets_across_chunk_boundaries() {
    // 1. Prefix overlap: S1 is a strict prefix of S2
    let prefix_secrets = [
        SecretString::from("token_1234".to_owned()),
        SecretString::from("token_1234_secret_suffix".to_owned()),
    ];
    let payload = b"before token_1234_secret_suffix after";
    // Test EVERY possible single-split boundary and 1-byte streaming
    for split in 0..=payload.len() {
        let mut masker = SecretMasker::from_secrets(prefix_secrets.iter());
        let mut out = masker.push_chunk(&payload[..split]);
        out.extend_from_slice(&masker.push_chunk(&payload[split..]));
        out.extend_from_slice(&masker.finish());
        let rendered = String::from_utf8(out).expect("utf8");
        assert_eq!(
            rendered, "before [REDACTED] after",
            "prefix secret leaked at split {split}: {rendered}"
        );
    }

    // 2. Substring overlap: S1 sits strictly inside S2
    let sub_secrets = [
        SecretString::from("12345678".to_owned()),
        SecretString::from("prefix_12345678_suffix".to_owned()),
    ];
    let sub_payload = b"log=xxxx_prefix_12345678_suffix end";
    for split in 0..=sub_payload.len() {
        let mut masker = SecretMasker::from_secrets(sub_secrets.iter());
        let mut out = masker.push_chunk(&sub_payload[..split]);
        out.extend_from_slice(&masker.push_chunk(&sub_payload[split..]));
        out.extend_from_slice(&masker.finish());
        let rendered = String::from_utf8(out).expect("utf8");
        assert_eq!(
            rendered, "log=xxxx_[REDACTED] end",
            "substring secret leaked at split {split}: {rendered}"
        );
    }

    // 3. Single-shot `mask_str` matches streaming output without cloning
    let masker = SecretMasker::from_secrets(sub_secrets.iter());
    assert_eq!(
        masker.mask_str("log=xxxx_prefix_12345678_suffix end"),
        "log=xxxx_[REDACTED] end"
    );
}

#[test]
fn child_env_strips_tokens_and_age_vars_across_parent_and_extra_env_including_windows_casing() {
    let base = BTreeMap::from([
        ("PATH".to_owned(), "/usr/bin".to_owned()),
        (
            GOODFETCH_CLOUD_TOKEN_ENV.to_owned(),
            "gft_topsecret012345678901234567890123456789012345".to_owned(),
        ),
        (
            "GOODFETCH_AGE_PASSPHRASE".to_owned(),
            "do-not-expose-passphrase".to_owned(),
        ),
    ]);
    let extra = BTreeMap::from([
        (
            "GOODFETCH_AGE_IDENTITY".to_owned(),
            "/tmp/secret.key".to_owned(),
        ),
        (
            "GOODFETCH_AGE_PASSPHRASE".to_owned(),
            "from-env-file-passphrase".to_owned(),
        ),
        (
            GOODFETCH_CLOUD_TOKEN_ENV.to_owned(),
            "gft_from_env_file_token".to_owned(),
        ),
        ("SAFE_EXTRA".to_owned(), "ok".to_owned()),
    ]);

    let stripped = build_child_env(&base, &extra, &BTreeMap::new(), false);
    assert!(!stripped.contains_key(GOODFETCH_CLOUD_TOKEN_ENV));
    assert!(!stripped.contains_key("GOODFETCH_AGE_PASSPHRASE"));
    assert!(!stripped.contains_key("GOODFETCH_AGE_IDENTITY"));
    assert_eq!(stripped.get("SAFE_EXTRA").map(String::as_str), Some("ok"));
    assert_eq!(stripped.get("PATH").map(String::as_str), Some("/usr/bin"));

    let passed = build_child_env(&base, &extra, &BTreeMap::new(), true);
    assert_eq!(
        passed.get(GOODFETCH_CLOUD_TOKEN_ENV).map(String::as_str),
        Some("gft_topsecret012345678901234567890123456789012345")
    );
    assert!(!passed.contains_key("GOODFETCH_AGE_PASSPHRASE"));
    assert!(!passed.contains_key("GOODFETCH_AGE_IDENTITY"));

    // Windows case-insensitive semantics: mixed-case Path, cloud token, and age keys
    let win_parent = BTreeMap::from([
        ("Path".to_owned(), "C:\\Windows\\System32".to_owned()),
        (
            "goodfetch_cloud_token".to_owned(),
            "gft_win_secret".to_owned(),
        ),
        ("Goodfetch_Age_Passphrase".to_owned(), "win-pass".to_owned()),
    ]);
    let win_extra = BTreeMap::from([
        ("goodfetch_age_identity".to_owned(), "C:\\id.age".to_owned()),
        (
            "Goodfetch_Cloud_Token".to_owned(),
            "gft_win_extra".to_owned(),
        ),
    ]);
    assert_eq!(
        get_env_var_mode(&win_parent, "PATH", true),
        Some("C:\\Windows\\System32")
    );
    let win_child = build_child_env_mode(&win_parent, &win_extra, &BTreeMap::new(), false, true);
    assert!(
        !win_child
            .keys()
            .any(|k| k.eq_ignore_ascii_case(GOODFETCH_CLOUD_TOKEN_ENV))
    );
    assert!(
        !win_child
            .keys()
            .any(|k| k.eq_ignore_ascii_case("GOODFETCH_AGE_PASSPHRASE"))
    );
    assert!(
        !win_child
            .keys()
            .any(|k| k.eq_ignore_ascii_case("GOODFETCH_AGE_IDENTITY"))
    );
}

#[test]
fn parse_env_file_handles_quotes_inline_comments_and_rejects_invalid_keys_and_unterminated_escapes()
{
    let parsed = parse_env_file(
        "\n# Header\nexport FOO=\"bar\\nbaz\" # inline comment\nSINGLE='literal\\nval' # comment\nPLAIN = trimmed  \n_UNDERSCORE_OK=1\n",
    )
    .expect("parse");
    assert_eq!(parsed.get("FOO").map(String::as_str), Some("bar\nbaz"));
    assert_eq!(
        parsed.get("SINGLE").map(String::as_str),
        Some("literal\\nval")
    );
    assert_eq!(parsed.get("PLAIN").map(String::as_str), Some("trimmed"));
    assert_eq!(parsed.get("_UNDERSCORE_OK").map(String::as_str), Some("1"));

    // Escaped trailing quote is unterminated!
    assert!(
        parse_env_file("FOO=\"abc\\\"").is_err(),
        "unterminated escaped quote must fail"
    );
    // Digit-prefixed variable name is invalid!
    assert!(
        parse_env_file("1FOO=bar").is_err(),
        "digit-prefixed env key must fail"
    );
    // Non-comment trailing garbage after closing quote must fail!
    assert!(
        parse_env_file("FOO=\"bar\" extra").is_err(),
        "trailing tokens after closing quote must fail"
    );
}
