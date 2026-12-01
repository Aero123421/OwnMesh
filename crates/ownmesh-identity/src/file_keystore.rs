//! Headless encrypted file keystore (`.oms`, ChaCha20-Poly1305 + Argon2id) and the
//! machine-local `.unlock` fallback passphrase.
//!
//! On-disk format (`OMK2`, written by every store):
//!
//! ```text
//! b"OMK2" || salt[16] || nonce[12] || ciphertext+tag
//! AAD = b"OMK2" || purpose.account() || salt
//! ```
//!
//! Binding the purpose into the AAD means a file copied or renamed to another purpose's
//! path fails authentication instead of being served as that purpose's secret. Legacy
//! `OMK1` files (no AAD) are still read so existing installs keep working; the next
//! `store` for that purpose rewrites them as `OMK2`. Loads never rewrite (doctor runs are
//! read-only).

use crate::error::{IdentityError, IdentityResult};
use crate::secret::{SecretBytes, SecretPurpose};
use crate::store::SecretStore;
use std::io::Read;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const MAGIC_V1: &[u8; 4] = b"OMK1";
const MAGIC_V2: &[u8; 4] = b"OMK2";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const HEADER_LEN: usize = 4 + SALT_LEN + NONCE_LEN;
/// Upper bound on a keystore file; stored secrets are small (keys, tokens, envelopes).
const MAX_KEYSTORE_FILE_BYTES: u64 = 64 * 1024;
const UNLOCK_FILE_NAME: &str = ".unlock";
const UNLOCK_LEN: usize = 32;

/// Apply owner-only permissions to secret material before it is committed.
/// (Windows stamps a protected owner-only DACL at creation via `ownmesh-ipc`.)
#[cfg(not(windows))]
#[cfg_attr(not(unix), allow(clippy::unnecessary_wraps))]
pub(crate) fn restrict_secret_file(file: &std::fs::File) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = file;
    }
    Ok(())
}

/// Create `dir` (owner-only on unix) or tighten an existing directory to `0700`.
///
/// Existing installs created the keystore directory with default permissions, so a
/// directory we own is tightened in place rather than rejected. A symlink or non-directory
/// at `dir` is rejected. The permission change goes through the opened handle, so a swap
/// between the check and the `chmod` cannot redirect it.
pub(crate) fn ensure_private_dir(dir: &Path) -> IdentityResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        match std::fs::DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err.into()),
        }
        let link_meta = std::fs::symlink_metadata(dir)?;
        if !link_meta.file_type().is_dir() {
            return Err(IdentityError::Keystore(format!(
                "keystore path {} must be a real directory (symlinks are rejected)",
                dir.display()
            )));
        }
        let handle = std::fs::File::open(dir)?;
        let meta = handle.metadata()?;
        if meta.dev() != link_meta.dev() || meta.ino() != link_meta.ino() {
            return Err(IdentityError::Keystore(format!(
                "keystore directory {} changed while being opened",
                dir.display()
            )));
        }
        if meta.mode() & 0o077 != 0 {
            handle.set_permissions(std::fs::Permissions::from_mode(0o700))?;
        }
    }
    #[cfg(windows)]
    {
        // Protected owner-only DACL (`D:P(A;OICI;FA;;;<sid>)`) inherited by
        // `.oms`/`.unlock`, with reparse-point and owner attestation (#416 P0-2).
        ownmesh_ipc::prepare_owner_only_state_dir(dir)
            .map_err(|err| IdentityError::Keystore(format!("keystore directory: {err}")))?;
    }
    #[cfg(not(any(unix, windows)))]
    {
        std::fs::create_dir_all(dir)?;
    }
    Ok(())
}

/// Open an existing secret file without following links (#416 P0-2, #403 P1).
///
/// Unix: `O_NOFOLLOW | O_NONBLOCK` (a planted FIFO cannot block the open), then
/// the handle must be a regular file owned by this user. Group/other bits are
/// tightened through the handle when `tighten`, otherwise rejected.
/// Windows: the `ownmesh-ipc` custody path (reparse rejection plus owner and
/// owner-only DACL attestation on the opened handle).
fn open_private_file(path: &Path, tighten: bool) -> IdentityResult<Option<std::fs::File>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        let opened = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path);
        let file = match opened {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
                return Err(secret_file_rejected(
                    path,
                    "is a symlink, not a regular file",
                ));
            }
            Err(err) => return Err(err.into()),
        };
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(secret_file_rejected(path, "is not a regular file"));
        }
        if meta.uid() != rustix::process::geteuid().as_raw() {
            return Err(secret_file_rejected(
                path,
                "is not owned by the current user",
            ));
        }
        if meta.mode() & 0o077 != 0 {
            if !tighten {
                return Err(secret_file_rejected(
                    path,
                    "is accessible by group or others",
                ));
            }
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(Some(file))
    }
    #[cfg(windows)]
    {
        let _ = tighten;
        match std::fs::symlink_metadata(path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            _ => ownmesh_ipc::open_owner_only_file_read(path)
                .map(Some)
                .map_err(|err| secret_file_rejected(path, &format!("failed custody: {err}"))),
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = tighten;
        match std::fs::File::open(path) {
            Ok(file) => Ok(Some(file)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err.into()),
        }
    }
}

fn secret_file_rejected(path: &Path, why: &str) -> IdentityError {
    IdentityError::Invalid(format!("secret file at {} {why}", path.display()))
}

/// Headless encrypted file keystore (ChaCha20-Poly1305 + Argon2id).
///
/// Unlock source is an explicit passphrase (env / prompt). Plaintext refresh-token
/// files are intentionally not supported.
pub struct EncryptedFileKeystore {
    dir: PathBuf,
    passphrase: SecretBytes,
}

impl EncryptedFileKeystore {
    /// Open (or create) a keystore directory unlocked by `passphrase`.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>, passphrase: impl AsRef<[u8]>) -> Self {
        Self {
            dir: dir.into(),
            passphrase: SecretBytes::new(passphrase.as_ref().to_vec()),
        }
    }

    pub(crate) fn path_for(&self, purpose: SecretPurpose) -> PathBuf {
        self.dir.join(format!("{}.oms", purpose.account()))
    }

    fn derive_key(&self, salt: &[u8; SALT_LEN]) -> IdentityResult<Zeroizing<[u8; 32]>> {
        use argon2::{Algorithm, Argon2, Params, Version};
        let params = Params::new(19_456, 2, 1, Some(32))
            .map_err(|err| IdentityError::Crypto(format!("argon2 params: {err}")))?;
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut key = Zeroizing::new([0_u8; 32]);
        argon
            .hash_password_into(self.passphrase.expose(), salt, key.as_mut())
            .map_err(|err| IdentityError::Crypto(format!("argon2 derive: {err}")))?;
        Ok(key)
    }

    fn cipher(&self, salt: &[u8; SALT_LEN]) -> IdentityResult<chacha20poly1305::ChaCha20Poly1305> {
        use chacha20poly1305::aead::KeyInit;
        let key = self.derive_key(salt)?;
        chacha20poly1305::ChaCha20Poly1305::new_from_slice(key.as_ref())
            .map_err(|err| IdentityError::Crypto(format!("chacha key: {err}")))
    }

    /// Encrypt `secret` into the `OMK2` file layout for `purpose`.
    fn seal(&self, purpose: SecretPurpose, secret: &[u8]) -> IdentityResult<Vec<u8>> {
        use chacha20poly1305::aead::{Aead, Payload};
        use rand::RngCore;

        let mut salt = [0_u8; SALT_LEN];
        let mut nonce = [0_u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        rand::thread_rng().fill_bytes(&mut nonce);
        let aad = omk2_aad(purpose, &salt);
        let ciphertext = self
            .cipher(&salt)?
            .encrypt(
                &nonce.into(),
                Payload {
                    msg: secret,
                    aad: &aad,
                },
            )
            .map_err(|err| IdentityError::Crypto(format!("encrypt: {err}")))?;

        let mut file_bytes = Vec::with_capacity(HEADER_LEN + ciphertext.len());
        file_bytes.extend_from_slice(MAGIC_V2);
        file_bytes.extend_from_slice(&salt);
        file_bytes.extend_from_slice(&nonce);
        file_bytes.extend_from_slice(&ciphertext);
        Ok(file_bytes)
    }

    /// Decrypt an `OMK2` (purpose-bound) or legacy `OMK1` file image.
    fn open_sealed(
        &self,
        purpose: SecretPurpose,
        raw: &[u8],
        path: &Path,
    ) -> IdentityResult<SecretBytes> {
        use chacha20poly1305::aead::{Aead, Payload};

        if raw.len() < HEADER_LEN + TAG_LEN {
            return Err(IdentityError::Keystore(format!(
                "keystore file too short: {}",
                path.display()
            )));
        }
        let (magic, rest) = raw.split_at(4);
        let (salt, rest) = rest.split_at(SALT_LEN);
        let (nonce, ciphertext) = rest.split_at(NONCE_LEN);
        let salt: [u8; SALT_LEN] = salt
            .try_into()
            .map_err(|_| IdentityError::Keystore("salt slice".into()))?;
        let nonce: [u8; NONCE_LEN] = nonce
            .try_into()
            .map_err(|_| IdentityError::Keystore("nonce slice".into()))?;
        let aad = match magic {
            m if m == MAGIC_V2 => omk2_aad(purpose, &salt),
            m if m == MAGIC_V1 => Vec::new(),
            _ => {
                return Err(IdentityError::Keystore(format!(
                    "unknown keystore magic in {}",
                    path.display()
                )))
            }
        };
        let plain = self
            .cipher(&salt)?
            .decrypt(
                &nonce.into(),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| IdentityError::Keystore("decrypt failed (bad passphrase?)".into()))?;
        Ok(SecretBytes::new(plain))
    }
}

/// `b"OMK2" || purpose.account() || salt`.
fn omk2_aad(purpose: SecretPurpose, salt: &[u8; SALT_LEN]) -> Vec<u8> {
    let account = purpose.account().as_bytes();
    let mut aad = Vec::with_capacity(4 + account.len() + SALT_LEN);
    aad.extend_from_slice(MAGIC_V2);
    aad.extend_from_slice(account);
    aad.extend_from_slice(salt);
    aad
}

impl SecretStore for EncryptedFileKeystore {
    fn store(&self, purpose: SecretPurpose, secret: &SecretBytes) -> IdentityResult<()> {
        ensure_private_dir(&self.dir)?;
        let file_bytes = self.seal(purpose, secret.expose())?;
        // Windows: owner-only DACL at creation plus reparse/owner attestation.
        #[cfg(windows)]
        ownmesh_ipc::atomic_write_owner_only(&self.path_for(purpose), &file_bytes)
            .map_err(|err| IdentityError::Keystore(format!("keystore write: {err}")))?;
        // The shared primitive applies permissions before writing, syncs the
        // encrypted bytes, and atomically replaces without pre-deleting `path`.
        #[cfg(not(windows))]
        ownmesh_persist::write_atomically_with(
            &self.path_for(purpose),
            &file_bytes,
            restrict_secret_file,
        )?;
        Ok(())
    }

    fn load(&self, purpose: SecretPurpose) -> IdentityResult<Option<SecretBytes>> {
        let path = self.path_for(purpose);
        let Some(file) = open_private_file(&path, true)? else {
            return Ok(None);
        };
        let mut raw = Vec::new();
        file.take(MAX_KEYSTORE_FILE_BYTES + 1)
            .read_to_end(&mut raw)?;
        if raw.len() as u64 > MAX_KEYSTORE_FILE_BYTES {
            return Err(IdentityError::Keystore(format!(
                "keystore file exceeds {MAX_KEYSTORE_FILE_BYTES} bytes: {}",
                path.display()
            )));
        }
        self.open_sealed(purpose, &raw, &path).map(Some)
    }

    fn delete(&self, purpose: SecretPurpose) -> IdentityResult<()> {
        match std::fs::remove_file(self.path_for(purpose)) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err.into()),
        }
    }

    fn backend_name(&self) -> &'static str {
        "encrypted-file"
    }
}

/// Fallback passphrase: `OWNMESH_KEYSTORE_PASSWORD` when set, else `dir/.unlock`.
pub(crate) fn resolve_fallback_passphrase(dir: &Path) -> IdentityResult<Zeroizing<Vec<u8>>> {
    if let Ok(pass) = std::env::var("OWNMESH_KEYSTORE_PASSWORD") {
        let pass = Zeroizing::new(pass);
        if !pass.is_empty() {
            return Ok(Zeroizing::new(pass.as_bytes().to_vec()));
        }
    }
    resolve_file_fallback_passphrase(dir)
}

/// Read the machine-local `.unlock` key, creating it exactly once when absent.
pub(crate) fn resolve_file_fallback_passphrase(dir: &Path) -> IdentityResult<Zeroizing<Vec<u8>>> {
    ensure_private_dir(dir)?;
    let unlock_path = dir.join(UNLOCK_FILE_NAME);
    if let Some(existing) = read_verified_unlock(&unlock_path)? {
        return Ok(existing);
    }

    let mut candidate = Zeroizing::new(vec![0_u8; UNLOCK_LEN]);
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), candidate.as_mut_slice());
    #[cfg(windows)]
    let created = create_unlock_once(&unlock_path, &candidate)?;
    #[cfg(not(windows))]
    let created =
        ownmesh_persist::create_once_with(&unlock_path, &candidate, restrict_secret_file)?;
    match created {
        ownmesh_persist::CreateOnce::Created => Ok(candidate),
        ownmesh_persist::CreateOnce::AlreadyExists => read_verified_unlock(&unlock_path)?
            .ok_or_else(|| {
                IdentityError::Keystore(format!(
                    "fallback unlock data at {} vanished during creation",
                    unlock_path.display()
                ))
            }),
    }
}

/// Windows create-once for `.unlock`. `create_owner_only_file_new` stamps the protected
/// owner-only DACL that [`read_verified_unlock`] demands (a plain temp would only inherit
/// it and be rejected on the next read). The complete, synced temp is then hard-linked
/// into place, so a racing reader never observes a partial key, and a lost race maps to
/// `AlreadyExists` exactly like `ownmesh_persist::create_once_with`.
#[cfg(windows)]
fn create_unlock_once(path: &Path, data: &[u8]) -> IdentityResult<ownmesh_persist::CreateOnce> {
    use rand::RngCore;
    let tmp = path.with_file_name(format!(
        "{UNLOCK_FILE_NAME}.tmp-{}-{:016x}",
        std::process::id(),
        rand::thread_rng().next_u64()
    ));
    ownmesh_ipc::create_owner_only_file_new(&tmp, data)
        .map_err(|err| IdentityError::Keystore(format!("fallback unlock create: {err}")))?;
    let published = std::fs::hard_link(&tmp, path);
    let _ = std::fs::remove_file(&tmp);
    match published {
        Ok(()) => Ok(ownmesh_persist::CreateOnce::Created),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            Ok(ownmesh_persist::CreateOnce::AlreadyExists)
        }
        Err(err) => Err(err.into()),
    }
}

/// Read `.unlock` only when it is a regular, owner-only file owned by this process' uid
/// (see [`open_private_file`]; unlike `.oms`, loose permissions are rejected, not fixed).
fn read_verified_unlock(path: &Path) -> IdentityResult<Option<Zeroizing<Vec<u8>>>> {
    let Some(file) = open_private_file(path, false)? else {
        return Ok(None);
    };
    let mut bytes = Zeroizing::new(Vec::with_capacity(UNLOCK_LEN));
    file.take(UNLOCK_LEN as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() != UNLOCK_LEN {
        return Err(IdentityError::Invalid(format!(
            "fallback unlock data at {} must be exactly {UNLOCK_LEN} bytes (found {}{})",
            path.display(),
            bytes.len(),
            if bytes.len() > UNLOCK_LEN { "+" } else { "" }
        )));
    }
    Ok(Some(bytes))
}

#[cfg(test)]
#[path = "file_keystore_tests.rs"]
mod tests;
