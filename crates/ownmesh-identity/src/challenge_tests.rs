use super::*;

const NOW: i64 = 1_790_000_000;
const NONCE: &[u8] = b"0123456789abcdef-nonce";

fn claims(expires_at_unix: i64) -> ChallengeClaims<'static> {
    ChallengeClaims {
        issuer: "https://cp.example/",
        device_id: "dev_abc",
        nonce: NONCE,
        expires_at_unix,
    }
}

fn pk(key: &DeviceKeyPair) -> String {
    key.public_identity().public_key_hex
}

#[test]
fn enrollment_and_transport_signatures_verify_for_their_own_kind_only() {
    let key = DeviceKeyPair::generate();
    let c = claims(NOW + 120);
    let enroll = key.sign_enrollment_challenge(&c, NOW).unwrap();
    let transport = key.sign_transport_challenge(&c, NOW).unwrap();
    assert_ne!(enroll, transport);

    verify_challenge_signature(ChallengeKind::Enrollment, &pk(&key), &c, NOW, &enroll).unwrap();
    verify_challenge_signature(ChallengeKind::Transport, &pk(&key), &c, NOW, &transport).unwrap();

    let cross = verify_challenge_signature(ChallengeKind::Transport, &pk(&key), &c, NOW, &enroll);
    assert!(matches!(cross, Err(IdentityError::Crypto(_))), "{cross:?}");
    let cross =
        verify_challenge_signature(ChallengeKind::Enrollment, &pk(&key), &c, NOW, &transport);
    assert!(matches!(cross, Err(IdentityError::Crypto(_))), "{cross:?}");
}

#[test]
fn challenge_signature_is_not_a_raw_signature_over_any_field() {
    let key = DeviceKeyPair::generate();
    let c = claims(NOW + 120);
    let sig = key.sign_enrollment_challenge(&c, NOW).unwrap();
    for raw in [NONCE, c.device_id.as_bytes(), c.issuer.as_bytes()] {
        assert!(key.verify(raw, &sig).is_err());
    }
}

#[test]
fn every_bound_field_changes_the_verdict() {
    let key = DeviceKeyPair::generate();
    let c = claims(NOW + 120);
    let sig = key.sign_transport_challenge(&c, NOW).unwrap();
    let other_nonce = b"fedcba9876543210-nonce";
    let variants = [
        ChallengeClaims {
            issuer: "https://evil.example",
            ..c
        },
        ChallengeClaims {
            device_id: "dev_other",
            ..c
        },
        ChallengeClaims {
            nonce: other_nonce,
            ..c
        },
        ChallengeClaims {
            expires_at_unix: NOW + 121,
            ..c
        },
    ];
    for variant in variants {
        let result =
            verify_challenge_signature(ChallengeKind::Transport, &pk(&key), &variant, NOW, &sig);
        assert!(
            matches!(result, Err(IdentityError::Crypto(_))),
            "{variant:?}"
        );
    }
}

#[test]
fn issuer_trailing_slash_is_normalized_before_signing() {
    let key = DeviceKeyPair::generate();
    let sig = key
        .sign_enrollment_challenge(&claims(NOW + 60), NOW)
        .unwrap();
    let normalized = ChallengeClaims {
        issuer: "https://cp.example",
        ..claims(NOW + 60)
    };
    verify_challenge_signature(ChallengeKind::Enrollment, &pk(&key), &normalized, NOW, &sig)
        .unwrap();
}

#[test]
fn preimage_layout_is_length_prefixed_and_stable() {
    let c = ChallengeClaims {
        issuer: "https://i/",
        device_id: "dev_1",
        nonce: &[0xAA; 16],
        expires_at_unix: NOW + 10,
    };
    let input = c.signing_input(ChallengeKind::Transport, NOW).unwrap();
    let mut expected = b"ownmesh.v2.device-transport-challenge\0".to_vec();
    expected.extend_from_slice(&9_u32.to_be_bytes());
    expected.extend_from_slice(b"https://i");
    expected.extend_from_slice(&5_u32.to_be_bytes());
    expected.extend_from_slice(b"dev_1");
    expected.extend_from_slice(&16_u32.to_be_bytes());
    expected.extend_from_slice(&[0xAA; 16]);
    expected.extend_from_slice(&(NOW + 10).to_be_bytes());
    assert_eq!(input, expected);
}

#[test]
fn invalid_claims_are_rejected_before_signing() {
    let key = DeviceKeyPair::generate();
    let short_nonce = [1_u8; 15];
    let long_nonce = [1_u8; 257];
    let bad = [
        ChallengeClaims {
            issuer: "",
            ..claims(NOW + 60)
        },
        ChallengeClaims {
            issuer: "/",
            ..claims(NOW + 60)
        },
        ChallengeClaims {
            device_id: "",
            ..claims(NOW + 60)
        },
        ChallengeClaims {
            device_id: "dev\nabc",
            ..claims(NOW + 60)
        },
        ChallengeClaims {
            device_id: "dev abc",
            ..claims(NOW + 60)
        },
        ChallengeClaims {
            nonce: &short_nonce,
            ..claims(NOW + 60)
        },
        ChallengeClaims {
            nonce: &long_nonce,
            ..claims(NOW + 60)
        },
        // Expired (boundary: expires_at == now is expired).
        claims(NOW),
        claims(NOW - 1),
        // Too far in the future.
        claims(NOW + MAX_CHALLENGE_TTL_SECS + CHALLENGE_CLOCK_SKEW_SECS + 1),
        claims(i64::MAX),
    ];
    for c in bad {
        let enroll = key.sign_enrollment_challenge(&c, NOW);
        assert!(matches!(enroll, Err(IdentityError::Invalid(_))), "{c:?}");
        let transport = key.sign_transport_challenge(&c, NOW);
        assert!(matches!(transport, Err(IdentityError::Invalid(_))), "{c:?}");
    }
    // Upper bound is inclusive.
    let edge = claims(NOW + MAX_CHALLENGE_TTL_SECS + CHALLENGE_CLOCK_SKEW_SECS);
    key.sign_enrollment_challenge(&edge, NOW).unwrap();
    let min_nonce = [7_u8; MIN_CHALLENGE_NONCE_BYTES];
    key.sign_enrollment_challenge(
        &ChallengeClaims {
            nonce: &min_nonce,
            ..claims(NOW + 1)
        },
        NOW,
    )
    .unwrap();
}

#[test]
fn verification_rejects_expired_claims_even_with_valid_signature() {
    let key = DeviceKeyPair::generate();
    let c = claims(NOW + 30);
    let sig = key.sign_enrollment_challenge(&c, NOW).unwrap();
    let late = verify_challenge_signature(ChallengeKind::Enrollment, &pk(&key), &c, NOW + 30, &sig);
    assert!(matches!(late, Err(IdentityError::Invalid(_))), "{late:?}");
}

#[test]
fn verification_rejects_malformed_key_and_signature() {
    let key = DeviceKeyPair::generate();
    let c = claims(NOW + 30);
    let sig = key.sign_transport_challenge(&c, NOW).unwrap();
    assert!(verify_challenge_signature(ChallengeKind::Transport, "zz", &c, NOW, &sig).is_err());
    assert!(
        verify_challenge_signature(ChallengeKind::Transport, &pk(&key), &c, NOW, &sig[..63])
            .is_err()
    );
}
