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
    let mock_store: Arc<keyring_core::CredentialStore> =
        keyring_core::mock::Store::new().expect("mock keyring");
    let key_store = Arc::new(KeyringMasterKeyStore::with_store(Arc::clone(&mock_store)));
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
    let reopened = Vault::with_store(
        &paths,
        Arc::new(KeyringMasterKeyStore::with_store(Arc::clone(&mock_store))),
    );
    let got_secret = reopened
        .get(Namespace::Secrets, "shared_key")
        .expect("get secret")
        .expect("secret exists");
    assert_eq!(got_secret.as_slice(), max_secret.as_slice());

    let got_token = reopened
        .get(Namespace::Tokens, "shared_key")
        .expect("get token")
        .expect("token exists");
    assert_eq!(got_token.as_slice(), b"gft_token_value");

    let got_pairing = reopened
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

    // 3. Classic X25519 identity keyfile mode (`AGE-SECRET-KEY-1...`), encoded dynamically
    // to avoid static key literals in source or deprecated `generate()` warnings.
    let tmp_x25519 = TempDir::new().expect("tempdir x25519");
    let paths_x25519 = ConfigPaths::from_dir(tmp_x25519.path());
    let x25519_path = tmp_x25519.path().join("x25519-identity.txt");
    let x25519_key = encode_test_x25519_identity(&[0x42u8; 32]);
    std::fs::write(&x25519_path, x25519_key.as_bytes()).expect("write x25519 identity");

    let vault_x25519 = Vault::with_store(
        &paths_x25519,
        Arc::new(AgeMasterKeyStore::new(
            paths_x25519.age_key_file(),
            AgeCredentials::IdentityFile(x25519_path.clone()),
        )),
    );
    vault_x25519
        .set(Namespace::Secrets, "classic_key", b"x25519_roundtrip_value")
        .expect("set via x25519 age identity");

    let reopened_x25519 = Vault::with_store(
        &paths_x25519,
        Arc::new(AgeMasterKeyStore::new(
            paths_x25519.age_key_file(),
            AgeCredentials::IdentityFile(x25519_path),
        )),
    );
    let got_classic = reopened_x25519
        .get(Namespace::Secrets, "classic_key")
        .expect("get x25519")
        .expect("x25519 secret exists");
    assert_eq!(got_classic.as_slice(), b"x25519_roundtrip_value");
}

#[test]
fn explicit_file_mode_warns_sets_0600_and_persists_across_reopen() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = ConfigPaths::from_dir(tmp.path());
    let mut warning_buf = Vec::new();

    // Explicit `--credential-store file` succeeds, sets 0600, and prints clear warning to stderr sink
    let options_file = VaultOpenOptions {
        mode: CredentialStoreMode::File,
        age_credentials: None,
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
    assert!(paths.plain_key_file().exists());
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

    // Reopen fresh handle backed by FileMasterKeyStore and verify persistence
    let reopened = Vault::with_store(
        &paths,
        Arc::new(FileMasterKeyStore::new(paths.plain_key_file())),
    );
    let got = reopened
        .get(Namespace::Secrets, "local")
        .expect("read back from reopened file vault")
        .expect("secret persisted");
    assert_eq!(got.as_slice(), b"secret-value");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn opening_vault_inside_tokio_runtime_never_panics() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = ConfigPaths::from_dir(tmp.path());
    let mut warning_buf = Vec::new();

    // Calling Vault::open in Auto mode inside an active Tokio multi-thread runtime must never panic
    // (critical on Linux D-Bus Secret Service where nested Tokio runtimes otherwise abort/panic).
    let res = Vault::open_with_warning_sink(&paths, VaultOpenOptions::default(), &mut warning_buf);
    match res {
        Ok(vault) => {
            assert_eq!(vault.store_kind(), KeyStoreKind::OsKeychain);
        }
        Err(VaultError::NoSecureStore(_)) => {
            assert!(!paths.plain_key_file().exists());
        }
        Err(other) => panic!("unexpected vault error inside Tokio runtime: {other:?}"),
    }
}

fn encode_test_x25519_identity(secret_bytes: &[u8; 32]) -> String {
    const CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    fn polymod(values: &[u8]) -> u32 {
        let mut chk: u32 = 1;
        for &v in values {
            let b = chk >> 25;
            chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
            for (i, &g) in GEN.iter().enumerate() {
                if ((b >> i) & 1) != 0 {
                    chk ^= g;
                }
            }
        }
        chk
    }

    let hrp = "age-secret-key-";
    let mut data5 = Vec::with_capacity(52);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in secret_bytes {
        acc = (acc << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            data5.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        data5.push(((acc << (5 - bits)) & 31) as u8);
    }

    let mut chk_input = Vec::with_capacity(hrp.len() * 2 + 1 + data5.len() + 6);
    for b in hrp.bytes() {
        chk_input.push(b >> 5);
    }
    chk_input.push(0);
    for b in hrp.bytes() {
        chk_input.push(b & 31);
    }
    chk_input.extend_from_slice(&data5);
    chk_input.extend_from_slice(&[0u8; 6]);
    let checksum = polymod(&chk_input) ^ 1;
    for i in 0..6 {
        data5.push(((checksum >> (5 * (5 - i))) & 31) as u8);
    }

    let mut out = String::with_capacity(hrp.len() + 1 + data5.len());
    out.push_str(hrp);
    out.push('1');
    for d in data5 {
        out.push(char::from(CHARSET[usize::from(d)]));
    }
    out.to_ascii_uppercase()
}
