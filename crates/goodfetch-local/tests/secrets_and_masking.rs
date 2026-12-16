use std::collections::BTreeMap;

use goodfetch_core::{ConfigPaths, CredentialStoreMode};
use goodfetch_local::secrets::{
    GOODFETCH_CLOUD_TOKEN_ENV, SecretMasker, SecretResolutionOptions, build_child_env,
    parse_env_file, resolve_secrets,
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
fn child_env_strips_goodfetch_cloud_token_unless_pass_token_is_set() {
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

    let stripped = build_child_env(&base, &BTreeMap::new(), &BTreeMap::new(), false);
    assert!(!stripped.contains_key(GOODFETCH_CLOUD_TOKEN_ENV));
    assert!(!stripped.contains_key("GOODFETCH_AGE_PASSPHRASE"));
    assert_eq!(stripped.get("PATH").map(String::as_str), Some("/usr/bin"));

    let passed = build_child_env(&base, &BTreeMap::new(), &BTreeMap::new(), true);
    assert_eq!(
        passed.get(GOODFETCH_CLOUD_TOKEN_ENV).map(String::as_str),
        Some("gft_topsecret012345678901234567890123456789012345")
    );
    assert!(!passed.contains_key("GOODFETCH_AGE_PASSPHRASE"));
}

#[test]
fn parse_env_file_handles_comments_exports_and_quotes() {
    let parsed = parse_env_file(
        "\n# Header\nexport FOO=\"bar\\nbaz\"\nSINGLE='literal\\nval'\nPLAIN = trimmed  \n",
    )
    .expect("parse");
    assert_eq!(parsed.get("FOO").map(String::as_str), Some("bar\nbaz"));
    assert_eq!(
        parsed.get("SINGLE").map(String::as_str),
        Some("literal\\nval")
    );
    assert_eq!(parsed.get("PLAIN").map(String::as_str), Some("trimmed"));
}
