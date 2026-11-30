# ownmesh-identity

Device Ed25519 keys, OS keychain integration, and purpose-separated credential storage.

## Backends

1. **OS keychain** via `keyring`  
   - Windows Credential Manager / DPAPI  
   - macOS Keychain  
   - Linux Secret Service
2. **Encrypted file keystore** (ChaCha20-Poly1305 + Argon2id) for headless environments  
   - Unlock via `OWNMESH_KEYSTORE_PASSWORD` or a `.unlock` key file  
   - On Unix the keystore directory is kept at `0700`, and `.unlock` must be a regular
     file (not a symlink) owned by the current user with no group/other access  
   - Files are written as `OMK2`: the AEAD additional data binds the purpose and salt
     (`b"OMK2" || purpose || salt`), so a file moved to another purpose fails to decrypt.
     Legacy `OMK1` files are still read and are rewritten as `OMK2` on the next store.

A successful primary (keychain) write deletes an older fallback copy of the same purpose
once a read-back confirms the primary holds the new value.

## Purposes

- `device-private-key`
- `device-private-key-pending` (two-phase rotation staging slot)
- `human-refresh-token`
- `device-enrollment-proof`
- `device-credential`

## Signatures

- `DeviceKeyPair::sign_enrollment_challenge` / `sign_transport_challenge` sign a
  domain-separated, length-prefixed preimage of `issuer`, `device_id`, `nonce` (16–256
  bytes), and `expires_at` after validating expiry and future skew. Verify with
  `verify_challenge_signature`.
- Verification uses `verify_strict` (rejects small-order keys and malleable signatures).
- `DeviceKeyPair::sign` (raw bytes) remains for existing enrollment/transport callers until
  they migrate together with the control-plane verifier.

## Key rotation

`begin_device_key_rotation` stages a new key without changing the active one,
`commit_device_key_rotation` promotes it, and `abort_device_key_rotation` discards it.
Each step is safe to re-run after a crash.

`SecretString` / `SecretBytes` redact on `Debug`, `Display`, and serde, and zeroize on drop.
