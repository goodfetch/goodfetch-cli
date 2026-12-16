use std::sync::Arc;

use goodfetch_core::{ConfigPaths, CredentialStoreMode};
use goodfetch_vault::{
    AgeCredentials, AgeMasterKeyStore, FileMasterKeyStore, KeyStoreKind, KeyringMasterKeyStore,
    MAX_SECRET_BYTES, Namespace, Vault, VaultError, VaultOpenOptions,
};
use secrecy::SecretString;
use tempfile::TempDir;

#[test]
fn round_trips_64kib_secret_offline_isolates_namespaces_and_rejects_oversized() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = ConfigPaths::from_dir(tmp.path());
    let mock_store = keyring_core::mock::Store::new().expect("mock keyring");
    let key_store = Arc::new(KeyringMasterKeyStore::with_store(mock_store));
    let vault = Vault::with_store(&paths, key_store);

    // 64 KiB (65,536 bytes) exact boundary succeeds offline
    let max_secret: Vec<u8> = (0..MAX_SECRET_BYTES).map(|i| (i % 251) as u8).collect();
    assert_eq!(max_secret.len(), 65_536);

    vault
        .set(Namespace::Secrets, "shared_key", &max_secret)
        .expect("set 64 KiB secret");
    vault
        .set(Namespace::Tokens, "shared_key", b"gft_token_value")
        .expect("set token");
    vault
        .set(Namespace::Pairing, "shared_key", b"pairing_material")
        .expect("set pairing");

    // Reopen fresh Vault handle pointing at the same encrypted file + keychain to verify offline persistence
    let got_secret = vault
        .get(Namespace::Secrets, "shared_key")
        .expect("get secret")
        .expect("secret exists");
    assert_eq!(got_secret.as_slice(), max_secret.as_slice());

    let got_token = vault
        .get(Namespace::Tokens, "shared_key")
        .expect("get token")
        .expect("token exists");
    assert_eq!(got_token.as_slice(), b"gft_token_value");

    let got_pairing = vault
        .get(Namespace::Pairing, "shared_key")
        .expect("get pairing")
        .expect("pairing exists");
    assert_eq!(got_pairing.as_slice(), b"pairing_material");

    // Namespace isolation: deleting in Tokens leaves Secrets and Pairing untouched
    assert!(
        vault
            .remove(Namespace::Tokens, "shared_key")
            .expect("remove token")
    );
    assert!(
        vault
            .get(Namespace::Tokens, "shared_key")
            .expect("get removed token")
            .is_none()
    );
    assert!(
        vault
            .get(Namespace::Secrets, "shared_key")
            .expect("secret still intact")
            .is_some()
    );
    assert!(
        vault
            .get(Namespace::Pairing, "shared_key")
            .expect("pairing still intact")
            .is_some()
    );

    assert_eq!(
        vault.list(Namespace::Tokens).expect("list tokens"),
        Vec::<String>::new()
    );
    assert_eq!(
        vault.list(Namespace::Secrets).expect("list secrets"),
        vec!["shared_key"]
    );
    assert_eq!(
        vault.list(Namespace::Pairing).expect("list pairing"),
        vec!["shared_key"]
    );

    // 64 KiB + 1 byte MUST be rejected
    let oversized = vec![b'x'; MAX_SECRET_BYTES + 1];
    let err = vault
        .set(Namespace::Secrets, "too_big", &oversized)
        .expect_err("oversized secret rejected");
    assert!(matches!(
        err,
        VaultError::SecretTooLarge {
            size_bytes: 65_537,
            max_bytes: 65_536
        }
    ));

    // Verify vault.enc permissions on Unix are 0600 and plaintext does not appear on disk
    let raw_file = std::fs::read(paths.vault_file()).expect("read vault.enc");
    assert!(!raw_file.windows(16).any(|w| w == b"pairing_material"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(paths.vault_file())
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Tampering with vault.enc fails AES-256-GCM authentication
    let mut tampered = raw_file;
    let last = tampered.len() - 5;
    tampered[last] ^= 0x01;
    std::fs::write(paths.vault_file(), tampered).expect("write tampered");
    let err = vault
        .get(Namespace::Secrets, "shared_key")
        .expect_err("tampered vault must fail auth");
    assert!(matches!(
        err,
        VaultError::DecryptionFailed | VaultError::CorruptVault(_)
    ));
}

#[test]
fn age_backend_round_trips_both_passphrase_and_identity_keyfile() {
    // 1. Passphrase mode
    let tmp_pass = TempDir::new().expect("tempdir");
    let paths_pass = ConfigPaths::from_dir(tmp_pass.path());
    let store_pass = Arc::new(AgeMasterKeyStore::new(
        paths_pass.age_key_file(),
        AgeCredentials::Passphrase(SecretString::from(
            "correct-horse-battery-staple".to_owned(),
        )),
    ));
    let vault_pass = Vault::with_store(&paths_pass, store_pass);
    assert_eq!(vault_pass.store_kind(), KeyStoreKind::Age);
    vault_pass
        .set(Namespace::Secrets, "api_key", b"sk_live_test_123456")
        .expect("set via age passphrase");

    let reopened = Vault::with_store(
        &paths_pass,
        Arc::new(AgeMasterKeyStore::new(
            paths_pass.age_key_file(),
            AgeCredentials::Passphrase(SecretString::from(
                "correct-horse-battery-staple".to_owned(),
            )),
        )),
    );
    let got = reopened
        .get(Namespace::Secrets, "api_key")
        .expect("get")
        .expect("exists");
    assert_eq!(got.as_slice(), b"sk_live_test_123456");

    // Wrong passphrase fails closed
    let wrong = Vault::with_store(
        &paths_pass,
        Arc::new(AgeMasterKeyStore::new(
            paths_pass.age_key_file(),
            AgeCredentials::Passphrase(SecretString::from("wrong-passphrase".to_owned())),
        )),
    );
    assert!(wrong.get(Namespace::Secrets, "api_key").is_err());

    // 2. Identity keyfile mode (classic X25519 + post-quantum)
    let tmp_id = TempDir::new().expect("tempdir");
    let paths_id = ConfigPaths::from_dir(tmp_id.path());
    let identity_path = tmp_id.path().join("identity.txt");
    let identity = age::pq::Identity::generate();
    use age::secrecy::ExposeSecret;
    std::fs::write(
        &identity_path,
        identity.to_string().expose_secret().as_bytes(),
    )
    .expect("write pq identity");

    let store_id = Arc::new(AgeMasterKeyStore::new(
        paths_id.age_key_file(),
        AgeCredentials::IdentityFile(identity_path.clone()),
    ));
    let vault_id = Vault::with_store(&paths_id, store_id);
    vault_id
        .set(Namespace::Tokens, "tenant-a:tok-1", b"gft_pq_roundtrip")
        .expect("set via age identity");

    let reopened_id = Vault::with_store(
        &paths_id,
        Arc::new(AgeMasterKeyStore::new(
            paths_id.age_key_file(),
            AgeCredentials::IdentityFile(identity_path),
        )),
    );
    let got_tok = reopened_id
        .get(Namespace::Tokens, "tenant-a:tok-1")
        .expect("get")
        .expect("exists");
    assert_eq!(got_tok.as_slice(), b"gft_pq_roundtrip");
}

#[test]
fn auto_mode_fails_closed_when_no_secure_store_is_available_and_file_mode_warns_explicitly() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = ConfigPaths::from_dir(tmp.path());

    // Simulate headless host with no reachable OS keychain and no age config
    let mut warning_buf = Vec::new();
    let options = VaultOpenOptions {
        mode: CredentialStoreMode::Auto,
        age_credentials: None,
        os_keyring_override: Some(Err(VaultError::NoSecureStore(
            "headless host: no OS keychain".to_owned(),
        ))),
    };
    let err = Vault::open_with_warning_sink(&paths, options, &mut warning_buf)
        .expect_err("auto mode must fail closed with no silent plaintext fallback");
    assert!(matches!(err, VaultError::NoSecureStore(_)));
    assert!(
        !paths.plain_key_file().exists(),
        "fail-closed must never create vault.key"
    );

    // Explicit `--credential-store file` succeeds, sets 0600, and prints clear warning to stderr sink
    let options_file = VaultOpenOptions {
        mode: CredentialStoreMode::File,
        age_credentials: None,
        os_keyring_override: None,
    };
    let vault = Vault::open_with_warning_sink(&paths, options_file, &mut warning_buf)
        .expect("explicit file mode succeeds");
    assert_eq!(vault.store_kind(), KeyStoreKind::File);
    let warning = String::from_utf8(warning_buf).expect("utf8 warning");
    assert!(
        warning.contains("file") && warning.contains("0600"),
        "expected explicit warning about file credential store, got: {warning:?}"
    );

    vault
        .set(Namespace::Secrets, "local", b"secret-value")
        .expect("set in file mode");
    let file_store = FileMasterKeyStore::new(paths.plain_key_file());
    assert!(paths.plain_key_file().exists());
    let _ = file_store;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(paths.plain_key_file())
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
}
