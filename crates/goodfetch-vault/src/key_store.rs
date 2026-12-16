use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::iter;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;

use age::armor::{ArmoredReader, ArmoredWriter, Format};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use goodfetch_core::paths::write_atomic;
use keyring_core::CredentialStore;
use secrecy::{ExposeSecret, SecretBox, SecretString};
use zeroize::{Zeroize, Zeroizing};

use crate::VaultError;

/// Service identifier stored in the native OS keychain.
pub const KEYCHAIN_SERVICE: &str = "dev.goodfetch.cli";

/// Account identifier for the single 32-byte vault master key in the native OS keychain.
pub const KEYCHAIN_ACCOUNT: &str = "vault-master-key";

/// Length in bytes of the AES-256-GCM vault master key.
pub const MASTER_KEY_LEN: usize = 32;

/// Secret 32-byte master key zeroized on drop and redacted in `Debug`.
pub struct MasterKey(SecretBox<[u8; MASTER_KEY_LEN]>);

impl MasterKey {
    /// Generates a cryptographically secure random 32-byte master key.
    pub fn generate() -> Result<Self, VaultError> {
        let mut fill_err: Option<VaultError> = None;
        let key = SecretBox::init_with_mut(|buf: &mut [u8; MASTER_KEY_LEN]| {
            if let Err(err) = getrandom::fill(buf) {
                fill_err = Some(VaultError::Crypto(format!(
                    "failed to draw OS entropy: {err}"
                )));
            }
        });
        if let Some(err) = fill_err {
            return Err(err);
        }
        Ok(Self(key))
    }

    /// Constructs a master key from exact 32-byte key material.
    pub fn from_bytes(mut bytes: [u8; MASTER_KEY_LEN]) -> Self {
        let key = SecretBox::init_with_mut(|buf: &mut [u8; MASTER_KEY_LEN]| {
            buf.copy_from_slice(&bytes);
        });
        bytes.zeroize();
        Self(key)
    }

    /// Parses a master key from a 32-byte slice.
    pub fn from_slice(slice: &[u8]) -> Result<Self, VaultError> {
        if slice.len() != MASTER_KEY_LEN {
            return Err(VaultError::CorruptVault(
                "master key must be exactly 32 bytes".to_owned(),
            ));
        }
        let key = SecretBox::init_with_mut(|buf: &mut [u8; MASTER_KEY_LEN]| {
            buf.copy_from_slice(slice);
        });
        Ok(Self(key))
    }

    /// Borrows the raw 32-byte key material.
    pub fn expose_bytes(&self) -> &[u8; MASTER_KEY_LEN] {
        self.0.expose_secret()
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

/// Active master-key storage backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStoreKind {
    OsKeychain,
    Age,
    File,
}

impl KeyStoreKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OsKeychain => "keychain",
            Self::Age => "age",
            Self::File => "file",
        }
    }
}

/// Abstract backend responsible for storing and loading the single 32-byte vault master key.
pub trait MasterKeyStore: Send + Sync {
    fn store_kind(&self) -> KeyStoreKind;
    fn load_master_key(&self) -> Result<Option<MasterKey>, VaultError>;
    fn save_master_key(&self, key: &MasterKey) -> Result<(), VaultError>;
    fn delete_master_key(&self) -> Result<(), VaultError>;
}

/// Native OS keychain master-key store backed by `keyring-core`.
pub struct KeyringMasterKeyStore {
    store: Arc<CredentialStore>,
    service: String,
    account: String,
}

impl KeyringMasterKeyStore {
    /// Connects to the current operating system's native keychain store.
    pub fn open_os() -> Result<Self, VaultError> {
        let store = os_keyring_store()?;
        Ok(Self::with_store(store))
    }

    /// Wraps any `keyring_core::CredentialStore` (for OS backends or in-memory mock tests).
    pub fn with_store(store: Arc<CredentialStore>) -> Self {
        Self {
            store,
            service: KEYCHAIN_SERVICE.to_owned(),
            account: KEYCHAIN_ACCOUNT.to_owned(),
        }
    }
}

#[cfg(target_os = "linux")]
fn run_keyring_op<F, T>(op: F) -> Result<T, VaultError>
where
    F: FnOnce() -> Result<T, VaultError> + Send,
    T: Send,
{
    std::thread::scope(|scope| {
        scope
            .spawn(op)
            .join()
            .map_err(|_| VaultError::KeyStore("OS keychain worker thread panicked".to_owned()))?
    })
}

#[cfg(not(target_os = "linux"))]
fn run_keyring_op<F, T>(op: F) -> Result<T, VaultError>
where
    F: FnOnce() -> Result<T, VaultError>,
{
    op()
}

impl MasterKeyStore for KeyringMasterKeyStore {
    fn store_kind(&self) -> KeyStoreKind {
        KeyStoreKind::OsKeychain
    }

    fn load_master_key(&self) -> Result<Option<MasterKey>, VaultError> {
        run_keyring_op(|| {
            let entry = self
                .store
                .build(&self.service, &self.account, None)
                .map_err(map_keyring_error)?;
            match entry.get_secret() {
                Ok(raw) => {
                    let raw = Zeroizing::new(raw);
                    let text = std::str::from_utf8(&raw).map_err(|_| {
                        VaultError::CorruptVault(
                            "keychain master key is not valid UTF-8".to_owned(),
                        )
                    })?;
                    let decoded =
                        Zeroizing::new(BASE64_STANDARD.decode(text.trim()).map_err(|_| {
                            VaultError::CorruptVault(
                                "keychain master key is invalid base64".to_owned(),
                            )
                        })?);
                    Ok(Some(MasterKey::from_slice(&decoded)?))
                }
                Err(keyring_core::Error::NoEntry) => Ok(None),
                Err(err) => Err(map_keyring_error(err)),
            }
        })
    }

    fn save_master_key(&self, key: &MasterKey) -> Result<(), VaultError> {
        run_keyring_op(|| {
            let entry = self
                .store
                .build(&self.service, &self.account, None)
                .map_err(map_keyring_error)?;
            let mut encoded = Zeroizing::new(String::with_capacity(44));
            BASE64_STANDARD.encode_string(key.expose_bytes(), &mut encoded);
            entry
                .set_secret(encoded.as_bytes())
                .map_err(map_keyring_error)
        })
    }

    fn delete_master_key(&self) -> Result<(), VaultError> {
        run_keyring_op(|| {
            let entry = self
                .store
                .build(&self.service, &self.account, None)
                .map_err(map_keyring_error)?;
            match entry.delete_credential() {
                Ok(()) | Err(keyring_core::Error::NoEntry) => Ok(()),
                Err(err) => Err(map_keyring_error(err)),
            }
        })
    }
}

fn map_keyring_error(err: keyring_core::Error) -> VaultError {
    match err {
        keyring_core::Error::NoStorageAccess(_)
        | keyring_core::Error::PlatformFailure(_)
        | keyring_core::Error::NoDefaultStore => {
            VaultError::NoSecureStore(format!("OS keychain unavailable: {err}"))
        }
        other => VaultError::KeyStore(format!("OS keychain error: {other}")),
    }
}

/// Opens the native OS keychain store:
/// - macOS: `apple-native-keyring-store` (`keychain` module) after confirming a user default keychain exists
/// - Windows: `windows-native-keyring-store` (Windows Credential Manager)
/// - Linux: `zbus-secret-service-keyring-store` (D-Bus Secret Service over pure Rust crypto)
#[cfg(target_os = "macos")]
pub fn os_keyring_store() -> Result<Arc<CredentialStore>, VaultError> {
    use security_framework::os::macos::keychain::{SecKeychain, SecPreferencesDomain};
    SecKeychain::default_for_domain(SecPreferencesDomain::User)
        .map_err(apple_native_keyring_store::keychain::decode_error)
        .map_err(map_keyring_error)?;
    let store = apple_native_keyring_store::keychain::Store::new().map_err(map_keyring_error)?;
    Ok(store)
}

#[cfg(target_os = "windows")]
pub fn os_keyring_store() -> Result<Arc<CredentialStore>, VaultError> {
    let store = windows_native_keyring_store::Store::new().map_err(map_keyring_error)?;
    Ok(store)
}

#[cfg(target_os = "linux")]
pub fn os_keyring_store() -> Result<Arc<CredentialStore>, VaultError> {
    run_keyring_op(|| {
        let store: Arc<CredentialStore> =
            zbus_secret_service_keyring_store::Store::new().map_err(map_keyring_error)?;
        Ok(store)
    })
}

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
pub fn os_keyring_store() -> Result<Arc<CredentialStore>, VaultError> {
    Err(VaultError::NoSecureStore(
        "no native OS keychain store is supported on this platform".to_owned(),
    ))
}

/// Credentials unlocking an `age`-encrypted master-key file (`vault.key.age`).
pub enum AgeCredentials {
    /// Encrypt/decrypt using an scrypt passphrase.
    Passphrase(SecretString),
    /// Encrypt/decrypt using an age identity keyfile (`AGE-SECRET-KEY-PQ-1...` or `AGE-SECRET-KEY-1...`).
    IdentityFile(PathBuf),
}

impl fmt::Debug for AgeCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Passphrase(_) => f.write_str("AgeCredentials::Passphrase([REDACTED])"),
            Self::IdentityFile(path) => f
                .debug_tuple("AgeCredentials::IdentityFile")
                .field(path)
                .finish(),
        }
    }
}

enum ParsedAgeIdentity {
    Pq(age::pq::Identity),
    X25519(age::x25519::Identity),
}

impl ParsedAgeIdentity {
    fn load_from_file(path: &Path) -> Result<Self, VaultError> {
        let raw = Zeroizing::new(fs::read_to_string(path).map_err(|err| VaultError::Io {
            path: path.display().to_string(),
            source: err,
        })?);
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Ok(pq) = age::pq::Identity::from_str(trimmed) {
                return Ok(Self::Pq(pq));
            }
            if let Ok(x25519) = age::x25519::Identity::from_str(trimmed) {
                return Ok(Self::X25519(x25519));
            }
        }
        Err(VaultError::KeyStore(format!(
            "no valid age identity found in `{}`",
            path.display()
        )))
    }

    fn encrypt_bytes(&self, plaintext: &[u8]) -> Result<Vec<u8>, VaultError> {
        match self {
            Self::Pq(id) => {
                let recipient = id.to_public();
                encrypt_with_recipient(&recipient, plaintext)
            }
            Self::X25519(id) => {
                let recipient = id.to_public();
                encrypt_with_recipient(&recipient, plaintext)
            }
        }
    }

    fn decrypt_bytes(&self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        match self {
            Self::Pq(id) => decrypt_with_identity(id, ciphertext),
            Self::X25519(id) => decrypt_with_identity(id, ciphertext),
        }
    }
}

fn encrypt_with_recipient(
    recipient: &dyn age::Recipient,
    plaintext: &[u8],
) -> Result<Vec<u8>, VaultError> {
    let encryptor = age::Encryptor::with_recipients(iter::once(recipient))
        .map_err(|err| VaultError::Crypto(format!("age encryption init failed: {err}")))?;
    let mut out = Vec::new();
    let armor = ArmoredWriter::wrap_output(&mut out, Format::AsciiArmor)
        .map_err(|err| VaultError::Crypto(format!("age armor init failed: {err}")))?;
    let mut writer = encryptor
        .wrap_output(armor)
        .map_err(|err| VaultError::Crypto(format!("age stream wrap failed: {err}")))?;
    writer
        .write_all(plaintext)
        .map_err(|err| VaultError::Crypto(format!("age write failed: {err}")))?;
    let armor = writer
        .finish()
        .map_err(|err| VaultError::Crypto(format!("age stream finish failed: {err}")))?;
    armor
        .finish()
        .map_err(|err| VaultError::Crypto(format!("age armor finish failed: {err}")))?;
    Ok(out)
}

fn decrypt_with_identity(
    identity: &dyn age::Identity,
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let decryptor = age::Decryptor::new(ArmoredReader::new(ciphertext))
        .map_err(|_| VaultError::DecryptionFailed)?;
    let mut reader = decryptor
        .decrypt(iter::once(identity))
        .map_err(|_| VaultError::DecryptionFailed)?;
    let mut plaintext = Zeroizing::new(Vec::new());
    reader
        .read_to_end(&mut plaintext)
        .map_err(|_| VaultError::DecryptionFailed)?;
    Ok(plaintext)
}

/// Headless `age`-encrypted master-key store (`vault.key.age`, mode `0600`).
pub struct AgeMasterKeyStore {
    key_file: PathBuf,
    credentials: AgeCredentials,
}

impl AgeMasterKeyStore {
    pub fn new(key_file: PathBuf, credentials: AgeCredentials) -> Self {
        Self {
            key_file,
            credentials,
        }
    }
}

impl MasterKeyStore for AgeMasterKeyStore {
    fn store_kind(&self) -> KeyStoreKind {
        KeyStoreKind::Age
    }

    fn load_master_key(&self) -> Result<Option<MasterKey>, VaultError> {
        let ciphertext = match fs::read(&self.key_file) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(VaultError::Io {
                    path: self.key_file.display().to_string(),
                    source: err,
                });
            }
        };

        let plaintext = match &self.credentials {
            AgeCredentials::Passphrase(pass) => {
                let id = age::scrypt::Identity::new(age::secrecy::SecretString::from(
                    pass.expose_secret().to_owned(),
                ));
                decrypt_with_identity(&id, &ciphertext)?
            }
            AgeCredentials::IdentityFile(path) => {
                let parsed = ParsedAgeIdentity::load_from_file(path)?;
                parsed.decrypt_bytes(&ciphertext)?
            }
        };
        Ok(Some(MasterKey::from_slice(&plaintext)?))
    }

    fn save_master_key(&self, key: &MasterKey) -> Result<(), VaultError> {
        let ciphertext = match &self.credentials {
            AgeCredentials::Passphrase(pass) => {
                let recipient = age::scrypt::Recipient::new(age::secrecy::SecretString::from(
                    pass.expose_secret().to_owned(),
                ));
                encrypt_with_recipient(&recipient, key.expose_bytes())?
            }
            AgeCredentials::IdentityFile(path) => {
                let parsed = ParsedAgeIdentity::load_from_file(path)?;
                parsed.encrypt_bytes(key.expose_bytes())?
            }
        };
        write_atomic(&self.key_file, &ciphertext, true).map_err(|err| VaultError::Io {
            path: self.key_file.display().to_string(),
            source: err,
        })
    }

    fn delete_master_key(&self) -> Result<(), VaultError> {
        match fs::remove_file(&self.key_file) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(VaultError::Io {
                path: self.key_file.display().to_string(),
                source: err,
            }),
        }
    }
}

/// Explicit opt-in local file-mode master-key store (`vault.key`, mode `0600`).
/// Never selected automatically; only enabled when the user explicitly opts in via
/// `--credential-store file`.
pub struct FileMasterKeyStore {
    key_file: PathBuf,
}

impl FileMasterKeyStore {
    pub fn new(key_file: PathBuf) -> Self {
        Self { key_file }
    }
}

impl MasterKeyStore for FileMasterKeyStore {
    fn store_kind(&self) -> KeyStoreKind {
        KeyStoreKind::File
    }

    fn load_master_key(&self) -> Result<Option<MasterKey>, VaultError> {
        let raw = match fs::read_to_string(&self.key_file) {
            Ok(text) => Zeroizing::new(text),
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(VaultError::Io {
                    path: self.key_file.display().to_string(),
                    source: err,
                });
            }
        };
        let decoded = Zeroizing::new(BASE64_STANDARD.decode(raw.trim()).map_err(|_| {
            VaultError::CorruptVault("file master key is invalid base64".to_owned())
        })?);
        Ok(Some(MasterKey::from_slice(&decoded)?))
    }

    fn save_master_key(&self, key: &MasterKey) -> Result<(), VaultError> {
        let mut encoded = Zeroizing::new(String::with_capacity(45));
        BASE64_STANDARD.encode_string(key.expose_bytes(), &mut encoded);
        encoded.push('\n');
        write_atomic(&self.key_file, encoded.as_bytes(), true).map_err(|err| VaultError::Io {
            path: self.key_file.display().to_string(),
            source: err,
        })
    }

    fn delete_master_key(&self) -> Result<(), VaultError> {
        match fs::remove_file(&self.key_file) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(VaultError::Io {
                path: self.key_file.display().to_string(),
                source: err,
            }),
        }
    }
}
