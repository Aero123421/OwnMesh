use super::*;
use crate::device_key::{
    load_human_refresh_token, load_or_create_device_key, store_human_refresh_token,
};
use crate::secret::SecretString;
use std::sync::{Arc, Barrier};
use tempfile::tempdir;

const PASS: &[u8] = b"test-passphrase-for-ci";

/// Build a legacy `OMK1` image (no AAD) the way pre-v2 builds wrote it.
fn legacy_omk1_image(store: &EncryptedFileKeystore, secret: &[u8]) -> Vec<u8> {
    use chacha20poly1305::aead::Aead;
    let salt = [3_u8; SALT_LEN];
    let nonce = [5_u8; NONCE_LEN];
    let ciphertext = store
        .cipher(&salt)
        .unwrap()
        .encrypt(&nonce.into(), secret)
        .unwrap();
    [MAGIC_V1.as_slice(), &salt, &nonce, &ciphertext].concat()
}

#[test]
fn fallback_unlock_creation_is_create_once_under_concurrency() {
    const THREADS: usize = 16;
    let dir = tempdir().unwrap();
    let root = Arc::new(dir.path().to_path_buf());
    let barrier = Arc::new(Barrier::new(THREADS));

    let workers: Vec<_> = (0..THREADS)
        .map(|_| {
            let root = Arc::clone(&root);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                resolve_file_fallback_passphrase(&root)
            })
        })
        .collect();

    let resolved: Vec<Zeroizing<Vec<u8>>> = workers
        .into_iter()
        .map(|worker| worker.join().unwrap().unwrap())
        .collect();
    assert!(resolved.iter().all(|bytes| bytes == &resolved[0]));
    assert_eq!(resolved[0].len(), 32);
    assert_eq!(
        std::fs::read(root.join(".unlock")).unwrap(),
        resolved[0].as_slice()
    );
}

/// Plant a secret fixture the way this crate commits one: mode `0600` on Unix, a
/// protected owner-only DACL inside a prepared directory on Windows (a plain
/// `std::fs::write` there is rejected; see `windows_plain_secret_files_fail_custody`).
fn write_fixture_secret(path: &Path, bytes: &[u8]) {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        file.write_all(bytes).unwrap();
    }
    #[cfg(windows)]
    {
        ensure_private_dir(path.parent().unwrap()).unwrap();
        ownmesh_ipc::atomic_write_owner_only(path, bytes).unwrap();
    }
}

#[test]
fn malformed_existing_fallback_unlock_data_is_rejected_without_replacement() {
    let dir = tempdir().unwrap();
    let unlock = dir.path().join(".unlock");
    let malformed = vec![7_u8; 31];
    write_fixture_secret(&unlock, &malformed);

    let err = resolve_file_fallback_passphrase(dir.path())
        .expect_err("malformed unlock data must not be accepted");
    assert!(err.to_string().contains("exactly 32 bytes"), "{err}");
    assert_eq!(std::fs::read(unlock).unwrap(), malformed);
}

#[cfg(unix)]
#[test]
fn unlock_with_group_or_world_access_is_rejected() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempdir().unwrap();
    let unlock = dir.path().join(".unlock");
    write_fixture_secret(&unlock, &[9_u8; 32]);
    std::fs::set_permissions(&unlock, std::fs::Permissions::from_mode(0o640)).unwrap();
    let err = resolve_file_fallback_passphrase(dir.path()).unwrap_err();
    assert!(err.to_string().contains("group or others"), "{err}");

    std::fs::set_permissions(&unlock, std::fs::Permissions::from_mode(0o600)).unwrap();
    let ok = resolve_file_fallback_passphrase(dir.path()).unwrap();
    assert_eq!(ok.as_slice(), &[9_u8; 32]);
    // Custody checks must not leave files behind.
    let names: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, vec![std::ffi::OsString::from(".unlock")]);
}

#[cfg(unix)]
#[test]
fn unlock_symlink_is_rejected() {
    let dir = tempdir().unwrap();
    let target = dir.path().join("elsewhere");
    write_fixture_secret(&target, &[1_u8; 32]);
    std::os::unix::fs::symlink(&target, dir.path().join(".unlock")).unwrap();
    let err = resolve_file_fallback_passphrase(dir.path()).unwrap_err();
    assert!(err.to_string().contains("regular file"), "{err}");
}

#[cfg(unix)]
#[test]
fn keystore_directory_is_created_and_tightened_to_0700() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempdir().unwrap();
    let fresh = root.path().join("fresh");
    let store = EncryptedFileKeystore::new(&fresh, PASS);
    store
        .store(
            SecretPurpose::HumanRefreshToken,
            &SecretBytes::new(b"x".to_vec()),
        )
        .unwrap();
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&fresh), 0o700);

    let legacy = root.path().join("legacy");
    std::fs::create_dir(&legacy).unwrap();
    std::fs::set_permissions(&legacy, std::fs::Permissions::from_mode(0o755)).unwrap();
    resolve_file_fallback_passphrase(&legacy).unwrap();
    assert_eq!(mode(&legacy), 0o700);

    let link = root.path().join("link");
    std::os::unix::fs::symlink(&legacy, &link).unwrap();
    assert!(ensure_private_dir(&link).is_err());
}

#[cfg(unix)]
#[test]
fn encrypted_keystore_commits_owner_only_file() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir().unwrap();
    let store = EncryptedFileKeystore::new(dir.path(), PASS);
    let purpose = SecretPurpose::HumanRefreshToken;
    store
        .store(purpose, &SecretBytes::new(b"secret".to_vec()))
        .unwrap();

    let mode = std::fs::metadata(store.path_for(purpose))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
}

#[cfg(windows)]
#[test]
fn encrypted_keystore_failed_replace_preserves_old_secret() {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;

    let dir = tempdir().unwrap();
    let store = EncryptedFileKeystore::new(dir.path(), PASS);
    let purpose = SecretPurpose::HumanRefreshToken;
    store
        .store(purpose, &SecretBytes::new(b"stable-old-secret".to_vec()))
        .unwrap();

    let path = store.path_for(purpose);
    let guard = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(&path)
        .expect("exclusive destination lock");
    store
        .store(purpose, &SecretBytes::new(b"new-secret".to_vec()))
        .expect_err("atomic replacement must fail while destination is locked");
    drop(guard);

    let loaded = store.load(purpose).unwrap().expect("old secret remains");
    assert_eq!(loaded.expose(), b"stable-old-secret");
}

#[test]
fn encrypted_keystore_roundtrip_device_and_refresh() {
    let dir = tempdir().unwrap();
    let store = EncryptedFileKeystore::new(dir.path(), PASS);
    let key = load_or_create_device_key(&store).unwrap();
    let fp = key.public_identity().fingerprint.clone();

    store_human_refresh_token(&store, &SecretString::new("refresh-token-abc-xyz")).unwrap();

    // Simulate process restart with a new store handle.
    let store2 = EncryptedFileKeystore::new(dir.path(), PASS);
    let key2 = load_or_create_device_key(&store2).unwrap();
    assert_eq!(key2.public_identity().fingerprint, fp);
    let token = load_human_refresh_token(&store2).unwrap().unwrap();
    assert_eq!(token.expose(), "refresh-token-abc-xyz");

    // Secrets must not appear in debug of store path listings.
    let listing = format!("{:?}", std::fs::read_dir(dir.path()).unwrap());
    assert!(!listing.contains("refresh-token-abc-xyz"));
}

#[test]
fn store_writes_omk2_and_legacy_omk1_still_loads_until_rewritten() {
    let dir = tempdir().unwrap();
    let store = EncryptedFileKeystore::new(dir.path(), PASS);
    let purpose = SecretPurpose::DevicePrivateKey;
    let path = store.path_for(purpose);

    write_fixture_secret(&path, &legacy_omk1_image(&store, b"legacy-seed"));
    let loaded = store.load(purpose).unwrap().unwrap();
    assert_eq!(loaded.expose(), b"legacy-seed");
    assert_eq!(
        &std::fs::read(&path).unwrap()[..4],
        MAGIC_V1,
        "load is read-only"
    );

    store.store(purpose, &loaded).unwrap();
    assert_eq!(&std::fs::read(&path).unwrap()[..4], MAGIC_V2);
    assert_eq!(
        store.load(purpose).unwrap().unwrap().expose(),
        b"legacy-seed"
    );
}

#[test]
fn omk2_file_moved_to_another_purpose_fails_authentication() {
    let dir = tempdir().unwrap();
    let store = EncryptedFileKeystore::new(dir.path(), PASS);
    store
        .store(
            SecretPurpose::HumanRefreshToken,
            &SecretBytes::new(b"refresh".to_vec()),
        )
        .unwrap();
    write_fixture_secret(
        &store.path_for(SecretPurpose::DeviceCredential),
        &std::fs::read(store.path_for(SecretPurpose::HumanRefreshToken)).unwrap(),
    );
    let err = store.load(SecretPurpose::DeviceCredential).unwrap_err();
    assert!(err.to_string().contains("decrypt failed"), "{err}");
}

#[test]
fn omk2_tampered_salt_or_magic_is_rejected() {
    let dir = tempdir().unwrap();
    let store = EncryptedFileKeystore::new(dir.path(), PASS);
    let purpose = SecretPurpose::HumanRefreshToken;
    store
        .store(purpose, &SecretBytes::new(b"refresh".to_vec()))
        .unwrap();
    let path = store.path_for(purpose);
    let original = std::fs::read(&path).unwrap();

    let mut salt_flip = original.clone();
    salt_flip[4] ^= 0x01;
    std::fs::write(&path, &salt_flip).unwrap();
    assert!(store.load(purpose).is_err());

    // Downgrading the magic to OMK1 drops the AAD and must not authenticate either.
    let mut downgrade = original;
    downgrade[..4].copy_from_slice(MAGIC_V1);
    std::fs::write(&path, &downgrade).unwrap();
    assert!(store.load(purpose).is_err());

    std::fs::write(&path, b"OMK9short").unwrap();
    assert!(store.load(purpose).is_err());
}

#[test]
fn oversized_keystore_file_is_rejected() {
    let dir = tempdir().unwrap();
    let store = EncryptedFileKeystore::new(dir.path(), PASS);
    let purpose = SecretPurpose::HumanRefreshToken;
    let mut huge = MAGIC_V2.to_vec();
    huge.resize(usize::try_from(MAX_KEYSTORE_FILE_BYTES).unwrap() + 1, 0);
    write_fixture_secret(&store.path_for(purpose), &huge);
    let err = store.load(purpose).unwrap_err();
    assert!(err.to_string().contains("exceeds"), "{err}");
}

#[cfg(windows)]
#[test]
fn windows_plain_secret_files_fail_custody() {
    let dir = tempdir().unwrap();
    ensure_private_dir(dir.path()).unwrap();
    let store = EncryptedFileKeystore::new(dir.path(), PASS);
    let purpose = SecretPurpose::HumanRefreshToken;
    // Created without the protected owner-only DACL: the file only inherits ACEs.
    std::fs::write(
        store.path_for(purpose),
        legacy_omk1_image(&store, b"planted"),
    )
    .unwrap();
    let err = store.load(purpose).unwrap_err();
    assert!(err.to_string().contains("failed custody"), "{err}");

    let unlock = dir.path().join(UNLOCK_FILE_NAME);
    std::fs::write(&unlock, [9_u8; UNLOCK_LEN]).unwrap();
    let err = resolve_file_fallback_passphrase(dir.path()).unwrap_err();
    assert!(err.to_string().contains("failed custody"), "{err}");
    assert_eq!(
        std::fs::read(&unlock).unwrap(),
        [9_u8; UNLOCK_LEN],
        "never replaced"
    );
}

#[test]
fn delete_is_idempotent() {
    let dir = tempdir().unwrap();
    let store = EncryptedFileKeystore::new(dir.path(), PASS);
    store.delete(SecretPurpose::HumanRefreshToken).unwrap();
    store
        .store(
            SecretPurpose::HumanRefreshToken,
            &SecretBytes::new(b"x".to_vec()),
        )
        .unwrap();
    store.delete(SecretPurpose::HumanRefreshToken).unwrap();
    assert!(store
        .load(SecretPurpose::HumanRefreshToken)
        .unwrap()
        .is_none());
}

/// #416 P0-2 / #403 P1: `.oms` loads never follow a symlink or block on a FIFO.
#[cfg(unix)]
#[test]
fn oms_symlinks_and_fifos_are_rejected_fail_closed() {
    let dir = tempdir().unwrap();
    let store = EncryptedFileKeystore::new(dir.path(), PASS);
    let purpose = SecretPurpose::HumanRefreshToken;
    store
        .store(purpose, &SecretBytes::new(b"tok".to_vec()))
        .unwrap();
    let path = store.path_for(purpose);
    let real = dir.path().join("real.oms");
    std::fs::rename(&path, &real).unwrap();
    std::os::unix::fs::symlink(&real, &path).unwrap();
    let err = store.load(purpose).unwrap_err();
    assert!(err.to_string().contains("symlink"), "{err}");

    std::fs::remove_file(&path).unwrap();
    let status = std::process::Command::new("mkfifo")
        .arg(&path)
        .status()
        .unwrap();
    assert!(status.success());
    let err = store.load(purpose).unwrap_err();
    assert!(err.to_string().contains("regular file"), "{err}");
}

/// An owned `.oms` with loose permissions (older installs) is tightened
/// through the opened handle and still loads.
#[cfg(unix)]
#[test]
fn oms_group_readable_is_tightened_on_load() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempdir().unwrap();
    let store = EncryptedFileKeystore::new(dir.path(), PASS);
    let purpose = SecretPurpose::HumanRefreshToken;
    store
        .store(purpose, &SecretBytes::new(b"tok".to_vec()))
        .unwrap();
    let path = store.path_for(purpose);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(store.load(purpose).unwrap().unwrap().expose(), b"tok");
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}
