//! Domain-separated device challenge signatures (enrollment and transport).
//!
//! A raw `sign(message)` lets any signature be replayed in any context that accepts the
//! same bytes. These APIs sign a fixed, versioned preimage instead, so an enrollment
//! signature never verifies as a transport signature (or as anything else), and the claims
//! are validated before the private key is touched.
//!
//! Signed preimage (all lengths are big-endian `u32`, `expires_at` is big-endian `i64`
//! Unix seconds):
//!
//! ```text
//! domain (fixed ASCII, NUL-terminated, see ChallengeKind::domain)
//! len(issuer)    || issuer      (normalized: trimmed, trailing '/' removed)
//! len(device_id) || device_id
//! len(nonce)     || nonce       (16..=256 raw bytes)
//! expires_at
//! ```
//!
//! Every field is length-prefixed, so no two distinct claim sets share a preimage.

use crate::device_key::{
    normalize_issuer, verify_with_public, verifying_key_from_hex, DeviceKeyPair,
};
use crate::error::{IdentityError, IdentityResult};

/// Minimum challenge nonce length (128 bits of server randomness).
pub const MIN_CHALLENGE_NONCE_BYTES: usize = 16;
/// Maximum challenge nonce length.
pub const MAX_CHALLENGE_NONCE_BYTES: usize = 256;
/// Maximum challenge lifetime the signer accepts (`expires_at - now`).
pub const MAX_CHALLENGE_TTL_SECS: i64 = 300;
/// Clock skew tolerated on top of [`MAX_CHALLENGE_TTL_SECS`] for a future `expires_at`.
pub const CHALLENGE_CLOCK_SKEW_SECS: i64 = 60;
const MAX_ISSUER_BYTES: usize = 2048;
const MAX_DEVICE_ID_BYTES: usize = 256;

/// Which protocol step a challenge signature authorizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeKind {
    /// Device enrollment proof-of-possession.
    Enrollment,
    /// Device transport (WebSocket) session challenge.
    Transport,
}

impl ChallengeKind {
    /// Fixed domain prefix that starts every preimage of this kind.
    #[must_use]
    pub const fn domain(self) -> &'static [u8] {
        match self {
            Self::Enrollment => b"ownmesh.v2.device-enrollment-challenge\0",
            Self::Transport => b"ownmesh.v2.device-transport-challenge\0",
        }
    }
}

/// Server-issued challenge facts bound into the signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChallengeClaims<'a> {
    /// Control-plane issuer / base URL.
    pub issuer: &'a str,
    /// Device id the challenge was issued to.
    pub device_id: &'a str,
    /// Raw server nonce bytes.
    pub nonce: &'a [u8],
    /// Challenge expiry, Unix seconds.
    pub expires_at_unix: i64,
}

impl ChallengeClaims<'_> {
    /// Validate the claims at `now_unix` and build the signed preimage for `kind`.
    ///
    /// # Errors
    ///
    /// Returns [`IdentityError::Invalid`] for an empty/oversized/control-character issuer or
    /// device id, a nonce outside `16..=256` bytes, an expired challenge, or an `expires_at`
    /// further in the future than the TTL plus skew allows.
    pub fn signing_input(&self, kind: ChallengeKind, now_unix: i64) -> IdentityResult<Vec<u8>> {
        let issuer = normalize_issuer(self.issuer);
        check_text("issuer", &issuer, MAX_ISSUER_BYTES)?;
        check_text("device_id", self.device_id, MAX_DEVICE_ID_BYTES)?;
        if !(MIN_CHALLENGE_NONCE_BYTES..=MAX_CHALLENGE_NONCE_BYTES).contains(&self.nonce.len()) {
            return Err(IdentityError::Invalid(format!(
                "challenge nonce must be {MIN_CHALLENGE_NONCE_BYTES}..={MAX_CHALLENGE_NONCE_BYTES} bytes, got {}",
                self.nonce.len()
            )));
        }
        if self.expires_at_unix <= now_unix {
            return Err(IdentityError::Invalid("challenge has expired".into()));
        }
        let latest = now_unix.saturating_add(MAX_CHALLENGE_TTL_SECS + CHALLENGE_CLOCK_SKEW_SECS);
        if self.expires_at_unix > latest {
            return Err(IdentityError::Invalid(format!(
                "challenge expires_at is more than {MAX_CHALLENGE_TTL_SECS}s (+{CHALLENGE_CLOCK_SKEW_SECS}s skew) in the future"
            )));
        }

        let domain = kind.domain();
        let mut out = Vec::with_capacity(
            domain.len() + 12 + issuer.len() + self.device_id.len() + self.nonce.len() + 8,
        );
        out.extend_from_slice(domain);
        for field in [issuer.as_bytes(), self.device_id.as_bytes(), self.nonce] {
            let len = u32::try_from(field.len())
                .map_err(|_| IdentityError::Invalid("challenge field too long".into()))?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(field);
        }
        out.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        Ok(out)
    }
}

fn check_text(label: &str, value: &str, max: usize) -> IdentityResult<()> {
    if value.is_empty() || value.len() > max {
        return Err(IdentityError::Invalid(format!(
            "challenge {label} must be 1..={max} bytes"
        )));
    }
    if value.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(IdentityError::Invalid(format!(
            "challenge {label} must not contain whitespace or control characters"
        )));
    }
    Ok(())
}

impl DeviceKeyPair {
    /// Sign a device enrollment challenge after validating its claims at `now_unix`.
    ///
    /// # Errors
    ///
    /// Returns [`IdentityError::Invalid`] when the claims fail validation; nothing is
    /// signed in that case.
    pub fn sign_enrollment_challenge(
        &self,
        claims: &ChallengeClaims<'_>,
        now_unix: i64,
    ) -> IdentityResult<[u8; 64]> {
        self.sign_challenge(ChallengeKind::Enrollment, claims, now_unix)
    }

    /// Sign a device transport challenge after validating its claims at `now_unix`.
    ///
    /// # Errors
    ///
    /// Returns [`IdentityError::Invalid`] when the claims fail validation; nothing is
    /// signed in that case.
    pub fn sign_transport_challenge(
        &self,
        claims: &ChallengeClaims<'_>,
        now_unix: i64,
    ) -> IdentityResult<[u8; 64]> {
        self.sign_challenge(ChallengeKind::Transport, claims, now_unix)
    }

    fn sign_challenge(
        &self,
        kind: ChallengeKind,
        claims: &ChallengeClaims<'_>,
        now_unix: i64,
    ) -> IdentityResult<[u8; 64]> {
        let input = claims.signing_input(kind, now_unix)?;
        Ok(self.sign_raw(&input))
    }
}

/// Verify a domain-separated challenge signature against a hex Ed25519 public key.
///
/// Validates the claims at `now_unix` with the same rules as signing, then checks the
/// signature with `verify_strict`.
///
/// # Errors
///
/// Returns [`IdentityError::Invalid`] for invalid claims or malformed key/signature, and
/// [`IdentityError::Crypto`] when the signature does not verify for `kind`.
pub fn verify_challenge_signature(
    kind: ChallengeKind,
    public_key_hex: &str,
    claims: &ChallengeClaims<'_>,
    now_unix: i64,
    signature: &[u8],
) -> IdentityResult<()> {
    let input = claims.signing_input(kind, now_unix)?;
    let verifying = verifying_key_from_hex(public_key_hex)?;
    verify_with_public(&verifying, &input, signature)
}

#[cfg(test)]
#[path = "challenge_tests.rs"]
mod tests;
