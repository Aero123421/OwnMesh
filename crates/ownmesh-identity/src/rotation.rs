//! Two-phase device key rotation.
//!
//! [`crate::rotate_device_key`] replaces the active seed in one step, so a crash or a
//! rejected control-plane registration after the write leaves the device holding a key the
//! control plane does not know. The two-phase flow keeps the old key active until the new
//! public key is accepted:
//!
//! 1. [`begin_device_key_rotation`] stages a new seed under
//!    [`SecretPurpose::DevicePrivateKeyPending`] (reused if already staged, so retries
//!    register the same public key).
//! 2. The caller registers the pending public key, authenticating with the still-active key.
//! 3. [`commit_device_key_rotation`] promotes the pending seed and removes the staging slot,
//!    or [`abort_device_key_rotation`] discards it.
//!
//! Every step converges when re-run after a crash.

use crate::device_key::{DeviceKeyPair, DevicePublicIdentity};
use crate::error::{IdentityError, IdentityResult};
use crate::secret::SecretPurpose;
use crate::store::SecretStore;

/// A staged rotation: the next key and the identity it will replace.
#[derive(Debug)]
pub struct PendingDeviceKeyRotation {
    /// Staged key; not used for signing device traffic until committed.
    pub next_key: DeviceKeyPair,
    /// Public identity of the currently active key, if any.
    pub current_public: Option<DevicePublicIdentity>,
}

/// Stage (or resume) a rotation without touching the active key.
///
/// # Errors
///
/// Returns store / key-decoding errors.
pub fn begin_device_key_rotation(
    store: &dyn SecretStore,
) -> IdentityResult<PendingDeviceKeyRotation> {
    let active = store.load(SecretPurpose::DevicePrivateKey)?;
    let current_public = active
        .as_ref()
        .map(|seed| DeviceKeyPair::from_seed(seed.expose()).map(|key| key.public_identity()))
        .transpose()?;

    if let Some(staged) = store.load(SecretPurpose::DevicePrivateKeyPending)? {
        // A staged seed equal to the active one is a commit that crashed before clearing
        // the slot; it is not a rotation in progress.
        let already_committed = active.as_ref().is_some_and(|seed| seed.ct_eq(&staged));
        if !already_committed {
            return Ok(PendingDeviceKeyRotation {
                next_key: DeviceKeyPair::from_seed(staged.expose())?,
                current_public,
            });
        }
    }
    let next_key = DeviceKeyPair::generate();
    store.store(
        SecretPurpose::DevicePrivateKeyPending,
        &next_key.seed_bytes(),
    )?;
    Ok(PendingDeviceKeyRotation {
        next_key,
        current_public,
    })
}

/// Promote the staged key to active and clear the staging slot.
///
/// Re-running after a crash between the two writes finishes the clear.
///
/// # Errors
///
/// Returns [`IdentityError::NotFound`] when no rotation is staged, or store errors.
pub fn commit_device_key_rotation(store: &dyn SecretStore) -> IdentityResult<DeviceKeyPair> {
    let staged = store
        .load(SecretPurpose::DevicePrivateKeyPending)?
        .ok_or_else(|| IdentityError::NotFound("no pending device key rotation".into()))?;
    let next_key = DeviceKeyPair::from_seed(staged.expose())?;
    let already_active = store
        .load(SecretPurpose::DevicePrivateKey)?
        .is_some_and(|seed| seed.ct_eq(&staged));
    if !already_active {
        store.store(SecretPurpose::DevicePrivateKey, &staged)?;
    }
    store.delete(SecretPurpose::DevicePrivateKeyPending)?;
    Ok(next_key)
}

/// Discard a staged rotation; the active key is untouched. No-op when nothing is staged.
///
/// # Errors
///
/// Returns store errors.
pub fn abort_device_key_rotation(store: &dyn SecretStore) -> IdentityResult<()> {
    store.delete(SecretPurpose::DevicePrivateKeyPending)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device_key::load_or_create_device_key;
    use crate::store::MemorySecretStore;

    fn fingerprint(key: &DeviceKeyPair) -> String {
        key.public_identity().fingerprint
    }

    #[test]
    fn begin_keeps_active_key_and_is_idempotent() {
        let store = MemorySecretStore::default();
        let active = load_or_create_device_key(&store).unwrap();
        let first = begin_device_key_rotation(&store).unwrap();
        let again = begin_device_key_rotation(&store).unwrap();
        assert_eq!(fingerprint(&first.next_key), fingerprint(&again.next_key));
        assert_ne!(fingerprint(&first.next_key), fingerprint(&active));
        assert_eq!(
            first.current_public.unwrap().fingerprint,
            fingerprint(&active)
        );
        let still_active = load_or_create_device_key(&store).unwrap();
        assert_eq!(fingerprint(&still_active), fingerprint(&active));
    }

    #[test]
    fn commit_promotes_and_clears_and_is_rerunnable() {
        let store = MemorySecretStore::default();
        load_or_create_device_key(&store).unwrap();
        let staged = begin_device_key_rotation(&store).unwrap();
        let committed = commit_device_key_rotation(&store).unwrap();
        assert_eq!(fingerprint(&committed), fingerprint(&staged.next_key));
        let active = load_or_create_device_key(&store).unwrap();
        assert_eq!(fingerprint(&active), fingerprint(&staged.next_key));
        assert!(store
            .load(SecretPurpose::DevicePrivateKeyPending)
            .unwrap()
            .is_none());
        assert!(matches!(
            commit_device_key_rotation(&store),
            Err(IdentityError::NotFound(_))
        ));
    }

    #[test]
    fn crash_between_promote_and_clear_converges() {
        let store = MemorySecretStore::default();
        load_or_create_device_key(&store).unwrap();
        let staged = begin_device_key_rotation(&store).unwrap();
        // Simulate: active written, pending not yet deleted.
        store
            .store(
                SecretPurpose::DevicePrivateKey,
                &staged.next_key.seed_bytes(),
            )
            .unwrap();
        // A new begin must not treat the leftover as a rotation in progress.
        let fresh = begin_device_key_rotation(&store).unwrap();
        assert_ne!(fingerprint(&fresh.next_key), fingerprint(&staged.next_key));
        assert_eq!(
            fresh.current_public.unwrap().fingerprint,
            fingerprint(&staged.next_key)
        );
    }

    #[test]
    fn abort_discards_staged_key_only() {
        let store = MemorySecretStore::default();
        let active = load_or_create_device_key(&store).unwrap();
        begin_device_key_rotation(&store).unwrap();
        abort_device_key_rotation(&store).unwrap();
        abort_device_key_rotation(&store).unwrap();
        assert!(store
            .load(SecretPurpose::DevicePrivateKeyPending)
            .unwrap()
            .is_none());
        let still = load_or_create_device_key(&store).unwrap();
        assert_eq!(fingerprint(&still), fingerprint(&active));
    }
}
