#![forbid(unsafe_code)]

pub mod key_store;

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use goodfetch_core::paths::write_atomic;
use goodfetch_core::{ConfigPaths, CredentialStoreMode};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

pub use key_store::{
    AgeCredentials, AgeMasterKeyStore, FileMasterKeyStore, KEYCHAIN_ACCOUNT, KEYCHAIN_SERVICE,
    KeyStoreKind, KeyringMasterKeyStore, MASTER_KEY_LEN, MasterKey, MasterKeyStore,
    os_keyring_store,
};

/// Maximum size in bytes of a single local Secret entry (64 KiB).
pub const MAX_SECRET_BYTES: usize = 65_536;

/// Environment variable specifying an age identity keyfile path.
pub const AGE_IDENTITY_ENV: &str = "GOODFETCH_AGE_IDENTITY";

/// Environment variable specifying an age vault passphrase.
pub const AGE_PASSPHRASE_ENV: &str = "GOODFETCH_AGE_PASSPHRASE";

const VAULT_FORMAT_VERSION: u8 = 1;
const VAULT_AAD: &[u8] = b"goodfetch-vault-v1";
const NONCE_LEN: usize = 12;

/// Strictly isolated logical namespaces stored inside `vault.enc`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Namespace {
    /// Cloud Named tokens keyed by immutable `(tenant_id, token_id)`.
    Tokens,
    /// Local user Secrets (up to 64 KiB each), readable offline without gateway login.
    Secrets,
    /// Device/session pairing key material.
    Pairing,
}

impl Namespace {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tokens => "tokens",
            Self::Secrets => "secrets",
            Self::Pairing => "pairing",
        }
    }
}

/// Structured errors returned by the encrypted vault.
#[derive(Debug, Error)]
pub enum VaultError {
    #[error(
        "no secure credential store is available ({0}); configure an OS keychain, use `--credential-store age`, pass `GOODFETCH_CLOUD_TOKEN`, or explicitly opt into `--credential-store file`"
    )]
    NoSecureStore(String),
    #[error("credential store error: {0}")]
    KeyStore(String),
    #[error("vault key must not be empty")]
    EmptyKey,
    #[error("local secret exceeds maximum size ({size_bytes} bytes > {max_bytes} bytes)")]
    SecretTooLarge { size_bytes: usize, max_bytes: usize },
    #[error("failed to decrypt or authenticate vault data")]
    DecryptionFailed,
    #[error("vault file is corrupt: {0}")]
    CorruptVault(String),
    #[error("cryptographic error: {0}")]
    Crypto(String),
    #[error("vault I/O error on `{path}`: {source}")]
    Io {
        path: String,
        #[source]
        source: io::Error,
    },
}

/// Configuration for opening a [`Vault`].
#[derive(Debug, Default)]
pub struct VaultOpenOptions {
    pub mode: CredentialStoreMode,
    pub age_credentials: Option<AgeCredentials>,
}

impl VaultOpenOptions {
    /// Resolves age credentials from explicit options first, then `GOODFETCH_AGE_IDENTITY` /
    /// `GOODFETCH_AGE_PASSPHRASE` environment variables.
    fn resolve_age_credentials(self_creds: Option<AgeCredentials>) -> Option<AgeCredentials> {
        if self_creds.is_some() {
            return self_creds;
        }
        if let Some(identity) = env::var_os(AGE_IDENTITY_ENV)
            && !identity.is_empty()
        {
            return Some(AgeCredentials::IdentityFile(PathBuf::from(identity)));
        }
        if let Ok(pass) = env::var(AGE_PASSPHRASE_ENV)
            && !pass.is_empty()
        {
            return Some(AgeCredentials::Passphrase(SecretString::from(pass)));
        }
        None
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct VaultEnvelope {
    version: u8,
    alg: String,
    nonce: String,
    ciphertext: String,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(transparent)]
struct ZeroizedString(String);

impl Drop for ZeroizedString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Default, Serialize, Deserialize)]
struct VaultPlaintext {
    #[serde(default)]
    tokens: BTreeMap<String, ZeroizedString>,
    #[serde(default)]
    secrets: BTreeMap<String, ZeroizedString>,
    #[serde(default)]
    pairing: BTreeMap<String, ZeroizedString>,
}

impl VaultPlaintext {
    fn map(&self, ns: Namespace) -> &BTreeMap<String, ZeroizedString> {
        match ns {
            Namespace::Tokens => &self.tokens,
            Namespace::Secrets => &self.secrets,
            Namespace::Pairing => &self.pairing,
        }
    }

    fn map_mut(&mut self, ns: Namespace) -> &mut BTreeMap<String, ZeroizedString> {
        match ns {
            Namespace::Tokens => &mut self.tokens,
            Namespace::Secrets => &mut self.secrets,
            Namespace::Pairing => &mut self.pairing,
        }
    }
}

/// Master-key store used in `Auto` mode when `age` credentials are configured: prefers the OS
/// keychain and falls back to `AgeMasterKeyStore` if any keychain call fails with `NoSecureStore`
/// (such as locked macOS login keychains or non-interactive Windows Credential Manager sessions).
struct AutoFallbackMasterKeyStore {
    primary: KeyringMasterKeyStore,
    fallback: AgeMasterKeyStore,
    fell_back: AtomicBool,
}

impl AutoFallbackMasterKeyStore {
    fn new(primary: KeyringMasterKeyStore, fallback: AgeMasterKeyStore) -> Self {
        Self {
            primary,
            fallback,
            fell_back: AtomicBool::new(false),
        }
    }
}

impl MasterKeyStore for AutoFallbackMasterKeyStore {
    fn store_kind(&self) -> KeyStoreKind {
        if self.fell_back.load(Ordering::Acquire) {
            self.fallback.store_kind()
        } else {
            self.primary.store_kind()
        }
    }

    fn load_master_key(&self) -> Result<Option<MasterKey>, VaultError> {
        if self.fell_back.load(Ordering::Acquire) {
            return self.fallback.load_master_key();
        }
        match self.primary.load_master_key() {
            Ok(Some(key)) => Ok(Some(key)),
            Ok(None) => {
                // If an age-wrapped master key already exists while the keychain is empty, use it.
                if let Some(age_key) = self.fallback.load_master_key()? {
                    self.fell_back.store(true, Ordering::Release);
                    return Ok(Some(age_key));
                }
                Ok(None)
            }
            Err(VaultError::NoSecureStore(_)) => {
                self.fell_back.store(true, Ordering::Release);
                self.fallback.load_master_key()
            }
            Err(err) => Err(err),
        }
    }

    fn save_master_key(&self, key: &MasterKey) -> Result<(), VaultError> {
        if self.fell_back.load(Ordering::Acquire) {
            return self.fallback.save_master_key(key);
        }
        match self.primary.save_master_key(key) {
            Ok(()) => Ok(()),
            Err(VaultError::NoSecureStore(_)) => {
                self.fell_back.store(true, Ordering::Release);
                self.fallback.save_master_key(key)
            }
            Err(err) => Err(err),
        }
    }

    fn delete_master_key(&self) -> Result<(), VaultError> {
        if self.fell_back.load(Ordering::Acquire) {
            return self.fallback.delete_master_key();
        }
        match self.primary.delete_master_key() {
            Ok(()) => Ok(()),
            Err(VaultError::NoSecureStore(_)) => {
                self.fell_back.store(true, Ordering::Release);
                self.fallback.delete_master_key()
            }
            Err(err) => Err(err),
        }
    }
}

/// Encrypted multi-namespace credential and secret vault (`~/.config/goodfetch/vault.enc`).
pub struct Vault {
    vault_file: PathBuf,
    store: Arc<dyn MasterKeyStore>,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vault")
            .field("vault_file", &self.vault_file)
            .field("store_kind", &self.store.store_kind())
            .finish()
    }
}

impl Vault {
    /// Opens the vault using `options`, emitting any explicit file-mode warning to `stderr`.
    pub fn open(paths: &ConfigPaths, options: VaultOpenOptions) -> Result<Self, VaultError> {
        let stderr = io::stderr();
        let mut handle = stderr.lock();
        Self::open_with_warning_sink(paths, options, &mut handle)
    }

    /// Opens the vault while directing any explicit `--credential-store file` warning to `warning_sink`.
    pub fn open_with_warning_sink<W: Write>(
        paths: &ConfigPaths,
        options: VaultOpenOptions,
        warning_sink: &mut W,
    ) -> Result<Self, VaultError> {
        Self::open_with_keyring_loader(paths, options, warning_sink, KeyringMasterKeyStore::open_os)
    }

    pub(crate) fn open_with_keyring_loader<W: Write, F>(
        paths: &ConfigPaths,
        options: VaultOpenOptions,
        warning_sink: &mut W,
        load_keyring: F,
    ) -> Result<Self, VaultError>
    where
        F: FnOnce() -> Result<KeyringMasterKeyStore, VaultError>,
    {
        let age_creds = VaultOpenOptions::resolve_age_credentials(options.age_credentials);
        let store: Arc<dyn MasterKeyStore> = match options.mode {
            CredentialStoreMode::Auto => match load_keyring() {
                Ok(ks) => match ks.load_master_key() {
                    Ok(_) => {
                        if let Some(creds) = age_creds {
                            Arc::new(AutoFallbackMasterKeyStore::new(
                                ks,
                                AgeMasterKeyStore::new(paths.age_key_file(), creds),
                            ))
                        } else {
                            Arc::new(ks)
                        }
                    }
                    Err(VaultError::NoSecureStore(reason)) => {
                        if let Some(creds) = age_creds {
                            Arc::new(AgeMasterKeyStore::new(paths.age_key_file(), creds))
                        } else {
                            return Err(VaultError::NoSecureStore(reason));
                        }
                    }
                    Err(other) => return Err(other),
                },
                Err(VaultError::NoSecureStore(reason)) => {
                    if let Some(creds) = age_creds {
                        Arc::new(AgeMasterKeyStore::new(paths.age_key_file(), creds))
                    } else {
                        return Err(VaultError::NoSecureStore(reason));
                    }
                }
                Err(other) => return Err(other),
            },
            CredentialStoreMode::Keychain => Arc::new(load_keyring()?),
            CredentialStoreMode::Age => {
                let Some(creds) = age_creds else {
                    return Err(VaultError::NoSecureStore(
                        "`--credential-store age` requires `--age-identity <path>`, `GOODFETCH_AGE_IDENTITY`, or `GOODFETCH_AGE_PASSPHRASE`".to_owned(),
                    ));
                };
                Arc::new(AgeMasterKeyStore::new(paths.age_key_file(), creds))
            }
            CredentialStoreMode::File => {
                let _ = writeln!(
                    warning_sink,
                    "warning: using `--credential-store file` stores the vault master key on disk (mode 0600 at {}); prefer an OS keychain or `--credential-store age` when available.",
                    paths.plain_key_file().display()
                );
                let _ = warning_sink.flush();
                Arc::new(FileMasterKeyStore::new(paths.plain_key_file()))
            }
        };

        Ok(Self::with_store(paths, store))
    }

    /// Constructs a [`Vault`] bound to a specific [`MasterKeyStore`] adapter.
    pub fn with_store(paths: &ConfigPaths, store: Arc<dyn MasterKeyStore>) -> Self {
        Self {
            vault_file: paths.vault_file(),
            store,
        }
    }

    /// Returns the active key-storage backend kind.
    pub fn store_kind(&self) -> KeyStoreKind {
        self.store.store_kind()
    }

    /// Stores `value` under `(ns, key)`, creating the master key and `vault.enc` atomically if needed.
    pub fn set(&self, ns: Namespace, key: &str, value: &[u8]) -> Result<(), VaultError> {
        if key.is_empty() {
            return Err(VaultError::EmptyKey);
        }
        if matches!(ns, Namespace::Secrets) && value.len() > MAX_SECRET_BYTES {
            return Err(VaultError::SecretTooLarge {
                size_bytes: value.len(),
                max_bytes: MAX_SECRET_BYTES,
            });
        }

        let (master_key, mut data) = self.load_or_init_for_write()?;
        let mut encoded = ZeroizedString(String::with_capacity(value.len().div_ceil(3) * 4));
        BASE64_STANDARD.encode_string(value, &mut encoded.0);
        data.map_mut(ns).insert(key.to_owned(), encoded);
        self.save_encrypted(&master_key, &data)
    }

    /// Reads the raw bytes stored at `(ns, key)`, returning `Ok(None)` if absent.
    pub fn get(&self, ns: Namespace, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
        if key.is_empty() {
            return Err(VaultError::EmptyKey);
        }
        let Some(data) = self.load_existing()? else {
            return Ok(None);
        };
        let Some(encoded) = data.map(ns).get(key) else {
            return Ok(None);
        };
        let decoded = BASE64_STANDARD
            .decode(&encoded.0)
            .map_err(|_| VaultError::CorruptVault("stored entry is not valid base64".to_owned()))?;
        Ok(Some(Zeroizing::new(decoded)))
    }

    /// Removes `(ns, key)` from the vault, returning `true` if the entry existed.
    pub fn remove(&self, ns: Namespace, key: &str) -> Result<bool, VaultError> {
        if key.is_empty() {
            return Err(VaultError::EmptyKey);
        }
        let Some(raw) = self.read_vault_file_optional()? else {
            return Ok(false);
        };
        let Some(master_key) = self.store.load_master_key()? else {
            return Err(VaultError::DecryptionFailed);
        };
        let mut data = self.decrypt_bytes(&raw, &master_key)?;
        let existed = data.map_mut(ns).remove(key).is_some();
        if existed {
            self.save_encrypted(&master_key, &data)?;
        }
        Ok(existed)
    }

    /// Lists sorted key names inside `ns` without exposing any secret values.
    pub fn list(&self, ns: Namespace) -> Result<Vec<String>, VaultError> {
        let Some(data) = self.load_existing()? else {
            return Ok(Vec::new());
        };
        Ok(data.map(ns).keys().cloned().collect())
    }

    fn read_vault_file_optional(&self) -> Result<Option<Vec<u8>>, VaultError> {
        match fs::read(&self.vault_file) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(VaultError::Io {
                path: self.vault_file.display().to_string(),
                source: err,
            }),
        }
    }

    fn load_existing(&self) -> Result<Option<VaultPlaintext>, VaultError> {
        let Some(raw) = self.read_vault_file_optional()? else {
            return Ok(None);
        };
        let Some(master_key) = self.store.load_master_key()? else {
            return Err(VaultError::DecryptionFailed);
        };
        Ok(Some(self.decrypt_bytes(&raw, &master_key)?))
    }

    fn load_or_init_for_write(&self) -> Result<(MasterKey, VaultPlaintext), VaultError> {
        if let Some(raw) = self.read_vault_file_optional()? {
            let Some(master_key) = self.store.load_master_key()? else {
                return Err(VaultError::DecryptionFailed);
            };
            let data = self.decrypt_bytes(&raw, &master_key)?;
            return Ok((master_key, data));
        }

        let master_key = match self.store.load_master_key()? {
            Some(existing) => existing,
            None => {
                let generated = MasterKey::generate()?;
                self.store.save_master_key(&generated)?;
                generated
            }
        };
        Ok((master_key, VaultPlaintext::default()))
    }

    fn decrypt_bytes(
        &self,
        raw: &[u8],
        master_key: &MasterKey,
    ) -> Result<VaultPlaintext, VaultError> {
        let envelope: VaultEnvelope = serde_json::from_slice(raw)
            .map_err(|err| VaultError::CorruptVault(format!("invalid envelope JSON: {err}")))?;
        if envelope.version != VAULT_FORMAT_VERSION || envelope.alg != "AES-256-GCM" {
            return Err(VaultError::CorruptVault(format!(
                "unsupported vault format v{} ({})",
                envelope.version, envelope.alg
            )));
        }
        let nonce_bytes = BASE64_STANDARD
            .decode(&envelope.nonce)
            .map_err(|_| VaultError::CorruptVault("invalid nonce base64".to_owned()))?;
        let nonce_arr: [u8; NONCE_LEN] = nonce_bytes
            .try_into()
            .map_err(|_| VaultError::CorruptVault("invalid nonce length".to_owned()))?;
        let ciphertext = BASE64_STANDARD
            .decode(&envelope.ciphertext)
            .map_err(|_| VaultError::CorruptVault("invalid ciphertext base64".to_owned()))?;

        let cipher = Aes256Gcm::new(master_key.expose_bytes().into());
        let nonce = Nonce::from(nonce_arr);
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: &ciphertext,
                        aad: VAULT_AAD,
                    },
                )
                .map_err(|_| VaultError::DecryptionFailed)?,
        );
        serde_json::from_slice(&plaintext)
            .map_err(|err| VaultError::CorruptVault(format!("invalid decrypted payload: {err}")))
    }

    fn save_encrypted(
        &self,
        master_key: &MasterKey,
        data: &VaultPlaintext,
    ) -> Result<(), VaultError> {
        let plaintext = Zeroizing::new(
            serde_json::to_vec(data)
                .map_err(|err| VaultError::Crypto(format!("serialize vault payload: {err}")))?,
        );
        let mut nonce_arr = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce_arr)
            .map_err(|err| VaultError::Crypto(format!("failed to generate nonce: {err}")))?;

        let cipher = Aes256Gcm::new(master_key.expose_bytes().into());
        let nonce = Nonce::from(nonce_arr);
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext.as_slice(),
                    aad: VAULT_AAD,
                },
            )
            .map_err(|_| VaultError::Crypto("AES-256-GCM encryption failed".to_owned()))?;

        let envelope = VaultEnvelope {
            version: VAULT_FORMAT_VERSION,
            alg: "AES-256-GCM".to_owned(),
            nonce: BASE64_STANDARD.encode(nonce_arr),
            ciphertext: BASE64_STANDARD.encode(ciphertext),
        };
        let encoded = serde_json::to_vec(&envelope)
            .map_err(|err| VaultError::Crypto(format!("serialize vault envelope: {err}")))?;

        write_atomic(&self.vault_file, &encoded, true).map_err(|err| VaultError::Io {
            path: self.vault_file.display().to_string(),
            source: err,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::any::Any;
    use std::collections::HashMap;

    use keyring_core::api::{CredentialApi, CredentialStoreApi};
    use keyring_core::{Credential, CredentialStore, Entry, Error as KeyringError};
    use tempfile::TempDir;

    use super::*;

    #[derive(Clone, Copy)]
    enum FailingBehavior {
        PlatformFailureOnRead,
        NoStorageAccessOnRead,
        PlatformFailureOnWrite,
    }

    struct FailingCred {
        behavior: FailingBehavior,
    }

    impl CredentialApi for FailingCred {
        fn set_secret(&self, _secret: &[u8]) -> keyring_core::Result<()> {
            match self.behavior {
                FailingBehavior::NoStorageAccessOnRead => {
                    Err(KeyringError::NoStorageAccess(Box::new(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "keychain locked",
                    ))))
                }
                FailingBehavior::PlatformFailureOnRead
                | FailingBehavior::PlatformFailureOnWrite => {
                    Err(KeyringError::PlatformFailure(Box::new(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "errSecInteractionNotAllowed",
                    ))))
                }
            }
        }

        fn get_secret(&self) -> keyring_core::Result<Vec<u8>> {
            match self.behavior {
                FailingBehavior::PlatformFailureOnRead => {
                    Err(KeyringError::PlatformFailure(Box::new(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "errSecInteractionNotAllowed",
                    ))))
                }
                FailingBehavior::NoStorageAccessOnRead => {
                    Err(KeyringError::NoStorageAccess(Box::new(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "no logon session",
                    ))))
                }
                FailingBehavior::PlatformFailureOnWrite => Err(KeyringError::NoEntry),
            }
        }

        fn delete_credential(&self) -> keyring_core::Result<()> {
            Err(KeyringError::NoEntry)
        }

        fn get_credential(&self) -> keyring_core::Result<Option<Arc<Credential>>> {
            Ok(None)
        }

        fn get_specifiers(&self) -> Option<(String, String)> {
            None
        }

        fn as_any(&self) -> &dyn Any {
            self
        }
    }

    struct FailingKeyringStore {
        behavior: FailingBehavior,
    }

    impl CredentialStoreApi for FailingKeyringStore {
        fn vendor(&self) -> String {
            "test-failing".to_owned()
        }

        fn id(&self) -> String {
            "test-failing".to_owned()
        }

        fn build(
            &self,
            _service: &str,
            _user: &str,
            _modifiers: Option<&HashMap<&str, &str>>,
        ) -> keyring_core::Result<Entry> {
            Ok(Entry::new_with_credential(Arc::new(FailingCred {
                behavior: self.behavior,
            })))
        }

        fn as_any(&self) -> &dyn Any {
            self
        }
    }

    fn failing_store(behavior: FailingBehavior) -> Arc<CredentialStore> {
        Arc::new(FailingKeyringStore { behavior })
    }

    #[test]
    fn vault_open_options_implements_debug_and_redacts_passphrase() {
        let opts = VaultOpenOptions {
            mode: CredentialStoreMode::Age,
            age_credentials: Some(AgeCredentials::Passphrase(SecretString::from(
                "top-secret-passphrase".to_owned(),
            ))),
        };
        let rendered = format!("{opts:?}");
        assert!(!rendered.contains("top-secret-passphrase"));
        assert!(rendered.contains("REDACTED"));
    }

    #[test]
    fn auto_mode_fails_closed_when_os_keyring_unavailable_or_locked_without_age() {
        let tmp = TempDir::new().expect("tempdir");
        let paths = ConfigPaths::from_dir(tmp.path());
        let mut sink = Vec::new();

        // 1. Store::new() itself fails with NoSecureStore
        let err =
            Vault::open_with_keyring_loader(&paths, VaultOpenOptions::default(), &mut sink, || {
                Err(VaultError::NoSecureStore("headless host".to_owned()))
            })
            .expect_err("auto must fail closed");
        assert!(matches!(err, VaultError::NoSecureStore(_)));
        assert!(!paths.plain_key_file().exists());

        // 2. Store::new() succeeds (Windows / locked macOS), but get_secret fails with PlatformFailure
        let err =
            Vault::open_with_keyring_loader(&paths, VaultOpenOptions::default(), &mut sink, || {
                Ok(KeyringMasterKeyStore::with_store(failing_store(
                    FailingBehavior::PlatformFailureOnRead,
                )))
            })
            .expect_err("locked keychain without age must fail closed");
        assert!(matches!(err, VaultError::NoSecureStore(_)));
        assert!(!paths.plain_key_file().exists());
    }

    #[test]
    fn auto_mode_falls_back_to_age_when_store_new_succeeds_but_read_or_write_returns_no_secure_store()
     {
        for behavior in [
            FailingBehavior::PlatformFailureOnRead,
            FailingBehavior::NoStorageAccessOnRead,
            FailingBehavior::PlatformFailureOnWrite,
        ] {
            let tmp = TempDir::new().expect("tempdir");
            let paths = ConfigPaths::from_dir(tmp.path());
            let mut sink = Vec::new();
            let opts = VaultOpenOptions {
                mode: CredentialStoreMode::Auto,
                age_credentials: Some(AgeCredentials::Passphrase(SecretString::from(
                    "fallback-age-passphrase".to_owned(),
                ))),
            };

            let vault = Vault::open_with_keyring_loader(&paths, opts, &mut sink, || {
                Ok(KeyringMasterKeyStore::with_store(failing_store(behavior)))
            })
            .expect("auto falls back to age");

            vault
                .set(Namespace::Secrets, "db_url", b"postgres://localhost/test")
                .expect("write succeeds via age fallback");
            assert_eq!(vault.store_kind(), KeyStoreKind::Age);
            assert!(paths.age_key_file().exists());
            assert!(!paths.plain_key_file().exists());

            // Reopen and verify readback via the same Auto fallback
            let reopened = Vault::open_with_keyring_loader(
                &paths,
                VaultOpenOptions {
                    mode: CredentialStoreMode::Auto,
                    age_credentials: Some(AgeCredentials::Passphrase(SecretString::from(
                        "fallback-age-passphrase".to_owned(),
                    ))),
                },
                &mut sink,
                || Ok(KeyringMasterKeyStore::with_store(failing_store(behavior))),
            )
            .expect("reopen auto fallback");
            let got = reopened
                .get(Namespace::Secrets, "db_url")
                .expect("get via age fallback")
                .expect("secret exists");
            assert_eq!(got.as_slice(), b"postgres://localhost/test");
            assert_eq!(reopened.store_kind(), KeyStoreKind::Age);
        }
    }
}
