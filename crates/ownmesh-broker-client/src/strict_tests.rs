//! Strict Ed25519 capability verification and broker secret entropy.

use super::*;

/// #403 P1: an identity (small-order) key with an all-identity signature
/// satisfies non-strict Ed25519 for every message; strict rejects it.
#[test]
fn capability_signatures_verify_strictly() {
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let weak = CapabilityVerifyKey::from_bytes(&identity).unwrap();
    let mut forged = [0u8; 64];
    forged[0] = 1;
    let sig = Signature::from_bytes(&forged);
    assert!(ed25519_dalek::Verifier::verify(&weak.key, b"any", &sig).is_ok());
    assert!(weak.verify(b"any", &forged).is_err());
    let secret = BrokerSecret::generate();
    assert_eq!(secret.as_bytes().len(), 32);
    assert_ne!(secret.as_bytes(), BrokerSecret::generate().as_bytes());
}
