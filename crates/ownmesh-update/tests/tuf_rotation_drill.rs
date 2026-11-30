//! TUF multi-root rotation drill: an expired `1.root.json` chains through
//! three rotations to `4.root.json`, while forged, skipped, replayed, and
//! expired metadata fail closed.

use ed25519_dalek::{Signer, SigningKey};
use ownmesh_update::tuf_chain::{
    canonical_json, update_root_chain, verify_snapshot, verify_timestamp, TrustedRoot, TufError,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// 2026-11-30T00:00:00Z.
const NOW: i64 = 1_795_996_800;
const PAST: &str = "2020-01-01T00:00:00Z";
const FUTURE: &str = "2030-01-01T00:00:00Z";

/// Deterministic test-only keys from fixed seeds (never real key material).
fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn key_json(signer: &SigningKey) -> Value {
    json!({
        "keytype": "ed25519",
        "scheme": "ed25519",
        "keyval": { "public": hex::encode(signer.verifying_key().to_bytes()) },
    })
}

fn keyid(signer: &SigningKey) -> String {
    hex::encode(Sha256::digest(canonical_json(&key_json(signer)).unwrap()))
}

fn root_signed(version: u64, expires: &str, root_keys: &[&SigningKey], threshold: usize) -> Value {
    let online = key(200);
    let mut keys = serde_json::Map::new();
    for signer in root_keys.iter().copied().chain([&online]) {
        keys.insert(keyid(signer), key_json(signer));
    }
    let root_ids: Vec<String> = root_keys.iter().map(|k| keyid(k)).collect();
    let online_role = json!({ "keyids": [keyid(&online)], "threshold": 1 });
    json!({
        "_type": "root",
        "spec_version": "1.0.31",
        "version": version,
        "expires": expires,
        "consistent_snapshot": true,
        "keys": keys,
        "roles": {
            "root": { "keyids": root_ids, "threshold": threshold },
            "timestamp": online_role,
            "snapshot": online_role,
            "targets": online_role,
        },
    })
}

fn sign(signed: &Value, signers: &[&SigningKey]) -> Vec<u8> {
    let canonical = canonical_json(signed).unwrap();
    let signatures: Vec<Value> = signers
        .iter()
        .map(|signer| {
            json!({
                "keyid": keyid(signer),
                "sig": hex::encode(signer.sign(&canonical).to_bytes()),
            })
        })
        .collect();
    serde_json::to_vec(&json!({ "signed": signed, "signatures": signatures })).unwrap()
}

struct Chain {
    initial: Vec<u8>,
    rotations: Vec<Vec<u8>>,
}

/// Root keys: v1 {A}, v2 {B}, v3 {C}, v4 {D, E} threshold 2.
fn rotation_chain(final_expires: &str) -> Chain {
    let k: Vec<SigningKey> = (1..=5).map(key).collect();
    let v1 = root_signed(1, PAST, &[&k[0]], 1);
    let v2 = root_signed(2, PAST, &[&k[1]], 1);
    let v3 = root_signed(3, PAST, &[&k[2]], 1);
    let v4 = root_signed(4, final_expires, &[&k[3], &k[4]], 2);
    Chain {
        initial: sign(&v1, &[&k[0]]),
        rotations: vec![
            sign(&v2, &[&k[0], &k[1]]),
            sign(&v3, &[&k[1], &k[2]]),
            sign(&v4, &[&k[2], &k[3], &k[4]]),
        ],
    }
}

fn walk(chain: &Chain) -> Result<TrustedRoot, TufError> {
    let trusted = TrustedRoot::from_initial(&chain.initial)?;
    let refs: Vec<&[u8]> = chain.rotations.iter().map(Vec::as_slice).collect();
    update_root_chain(trusted, &refs, NOW)
}

#[test]
fn expired_root_one_chains_through_three_rotations_to_root_four() {
    let chain = rotation_chain(FUTURE);
    let trusted = TrustedRoot::from_initial(&chain.initial).unwrap();
    assert_eq!(
        trusted.expires(),
        PAST,
        "shipped root is expired on purpose"
    );
    let root = walk(&chain).unwrap();
    assert_eq!(root.version(), 4);
}

#[test]
fn rotation_not_signed_by_previous_root_is_forged() {
    let mut chain = rotation_chain(FUTURE);
    // v3 signed only by its own new key C: the trusted v2 key B never vouched.
    chain.rotations[1] = sign(&root_signed(3, PAST, &[&key(3)], 1), &[&key(3)]);
    assert!(matches!(
        walk(&chain),
        Err(TufError::Threshold { role: "root", .. })
    ));
}

#[test]
fn rotation_not_signed_by_its_own_new_keys_is_refused() {
    let mut chain = rotation_chain(FUTURE);
    chain.rotations[1] = sign(&root_signed(3, PAST, &[&key(3)], 1), &[&key(2)]);
    assert!(matches!(
        walk(&chain),
        Err(TufError::Threshold { role: "root", .. })
    ));
}

#[test]
fn skipped_or_replayed_root_versions_are_refused() {
    let mut skipped = rotation_chain(FUTURE);
    skipped.rotations[1] = sign(&root_signed(4, PAST, &[&key(3)], 1), &[&key(2), &key(3)]);
    assert!(matches!(
        walk(&skipped),
        Err(TufError::Version { found: 4, .. })
    ));

    let mut replayed = rotation_chain(FUTURE);
    replayed.rotations[1] = replayed.rotations[0].clone();
    assert!(walk(&replayed).is_err(), "replayed v2 after v2 must fail");
}

#[test]
fn expired_final_root_is_a_freeze_attack() {
    let chain = rotation_chain(PAST);
    assert!(matches!(
        walk(&chain),
        Err(TufError::Expired { role: "root", .. })
    ));
}

#[test]
fn threshold_counts_distinct_keys_not_duplicate_signatures() {
    let mut chain = rotation_chain(FUTURE);
    let v4 = root_signed(4, FUTURE, &[&key(4), &key(5)], 2);
    chain.rotations[2] = sign(&v4, &[&key(3), &key(4), &key(4)]);
    assert!(matches!(
        walk(&chain),
        Err(TufError::Threshold {
            role: "root",
            valid: 1,
            threshold: 2
        })
    ));
}

#[test]
fn tampered_signed_body_breaks_every_signature() {
    let chain = rotation_chain(FUTURE);
    let mut envelope: Value = serde_json::from_slice(&chain.rotations[0]).unwrap();
    envelope["signed"]["expires"] = json!(FUTURE);
    let mut tampered = rotation_chain(FUTURE);
    tampered.rotations[0] = serde_json::to_vec(&envelope).unwrap();
    assert!(matches!(walk(&tampered), Err(TufError::Threshold { .. })));
}

fn versioned(kind: &str, version: u64, expires: &str, meta: &Value) -> Vec<u8> {
    let signed = json!({ "_type": kind, "version": version, "expires": expires, "meta": meta });
    sign(&signed, &[&key(200)])
}

#[test]
fn timestamp_and_snapshot_enforce_freeze_and_rollback_protection() {
    let root = walk(&rotation_chain(FUTURE)).unwrap();
    let snapshot_meta = json!({ "snapshot.json": { "version": 7 } });

    let timestamp = versioned("timestamp", 9, FUTURE, &snapshot_meta);
    let info = verify_timestamp(&root, &timestamp, Some(8), NOW).unwrap();
    assert_eq!((info.version, info.snapshot_version), (9, 7));

    let frozen = versioned("timestamp", 9, PAST, &snapshot_meta);
    assert!(matches!(
        verify_timestamp(&root, &frozen, None, NOW),
        Err(TufError::Expired {
            role: "timestamp",
            ..
        })
    ));
    assert!(matches!(
        verify_timestamp(&root, &timestamp, Some(10), NOW),
        Err(TufError::Version { found: 9, .. })
    ));

    let snapshot = versioned("snapshot", 7, FUTURE, &json!({}));
    assert_eq!(
        verify_snapshot(&root, &snapshot, &info, Some(6), NOW),
        Ok(7)
    );
    let mismatched = versioned("snapshot", 6, FUTURE, &json!({}));
    assert!(verify_snapshot(&root, &mismatched, &info, None, NOW).is_err());
    let stale = versioned("snapshot", 7, PAST, &json!({}));
    assert!(matches!(
        verify_snapshot(&root, &stale, &info, None, NOW),
        Err(TufError::Expired {
            role: "snapshot",
            ..
        })
    ));

    // A timestamp signed by a root key (not the timestamp role) is refused.
    let wrong_role = sign(
        &json!({ "_type": "timestamp", "version": 9, "expires": FUTURE, "meta": snapshot_meta }),
        &[&key(4)],
    );
    assert!(matches!(
        verify_timestamp(&root, &wrong_role, None, NOW),
        Err(TufError::Threshold { .. })
    ));
}

#[test]
fn version_zero_metadata_is_refused_for_every_role() {
    let zero_root = sign(&root_signed(0, FUTURE, &[&key(1)], 1), &[&key(1)]);
    assert!(matches!(
        TrustedRoot::from_initial(&zero_root),
        Err(TufError::Version {
            role: "root",
            found: 0,
            ..
        })
    ));
    let root = walk(&rotation_chain(FUTURE)).unwrap();
    let zero_timestamp = versioned(
        "timestamp",
        0,
        FUTURE,
        &json!({ "snapshot.json": { "version": 1 } }),
    );
    assert!(matches!(
        verify_timestamp(&root, &zero_timestamp, None, NOW),
        Err(TufError::Version {
            role: "timestamp",
            found: 0,
            ..
        })
    ));
    let info = verify_timestamp(
        &root,
        &versioned(
            "timestamp",
            1,
            FUTURE,
            &json!({ "snapshot.json": { "version": 0 } }),
        ),
        None,
        NOW,
    )
    .unwrap();
    assert!(matches!(
        verify_snapshot(
            &root,
            &versioned("snapshot", 0, FUTURE, &json!({})),
            &info,
            None,
            NOW
        ),
        Err(TufError::Version {
            role: "snapshot",
            found: 0,
            ..
        })
    ));
}

#[test]
fn expires_must_be_a_real_calendar_day() {
    let root_expiring = |expires: &str| {
        TrustedRoot::from_initial(&sign(&root_signed(1, expires, &[&key(1)], 1), &[&key(1)]))
    };
    for bad in [
        "2030-02-31T00:00:00Z",
        "2030-02-29T00:00:00Z",
        "2100-02-29T00:00:00Z",
        "2030-04-31T00:00:00Z",
        "2030-13-01T00:00:00Z",
        "2030-01-00T00:00:00Z",
    ] {
        assert!(
            matches!(
                root_expiring(bad),
                Err(TufError::Malformed { role: "root", .. })
            ),
            "{bad}"
        );
    }
    for leap_day in ["2028-02-29T00:00:00Z", "2000-02-29T00:00:00Z"] {
        assert_eq!(root_expiring(leap_day).unwrap().expires(), leap_day);
    }
}

#[test]
fn snapshot_must_match_timestamp_length_and_sha256() {
    let root = walk(&rotation_chain(FUTURE)).unwrap();
    let snapshot = versioned("snapshot", 7, FUTURE, &json!({}));
    let tampered = versioned(
        "snapshot",
        7,
        FUTURE,
        &json!({ "targets.json": { "version": 1 } }),
    );
    let digest = hex::encode(Sha256::digest(&snapshot));
    let timestamp_with = |meta: Value| {
        let bytes = versioned("timestamp", 9, FUTURE, &json!({ "snapshot.json": meta }));
        verify_timestamp(&root, &bytes, None, NOW)
    };

    let pinned = timestamp_with(json!({
        "version": 7,
        "length": snapshot.len(),
        "hashes": { "sha256": digest },
    }))
    .unwrap();
    assert_eq!(pinned.snapshot_length, Some(snapshot.len() as u64));
    assert_eq!(verify_snapshot(&root, &snapshot, &pinned, None, NOW), Ok(7));
    // Validly signed by the snapshot role, but not the file the timestamp named.
    let error = verify_snapshot(&root, &tampered, &pinned, None, NOW).unwrap_err();
    assert!(error.to_string().contains("length"), "{error}");

    let hash_only =
        timestamp_with(json!({ "version": 7, "hashes": { "sha256": "00".repeat(32) } })).unwrap();
    let error = verify_snapshot(&root, &snapshot, &hash_only, None, NOW).unwrap_err();
    assert!(error.to_string().contains("sha256"), "{error}");

    let length_only =
        timestamp_with(json!({ "version": 7, "length": snapshot.len() + 1 })).unwrap();
    assert!(verify_snapshot(&root, &snapshot, &length_only, None, NOW).is_err());

    for bad in [
        json!({ "version": 7, "length": "12" }),
        json!({ "version": 7, "hashes": {} }),
        json!({ "version": 7, "hashes": { "sha256": "zz" } }),
        json!({ "version": 7, "hashes": { "sha512": digest } }),
    ] {
        assert!(
            matches!(
                timestamp_with(bad.clone()),
                Err(TufError::Malformed {
                    role: "timestamp",
                    ..
                })
            ),
            "{bad}"
        );
    }
}

#[test]
fn canonical_json_sorts_keys_escapes_and_rejects_floats() {
    let value = json!({"b": 1, "a": ["x\"y", true, null], "_type": "root"});
    assert_eq!(
        canonical_json(&value).unwrap(),
        br#"{"_type":"root","a":["x\"y",true,null],"b":1}"#.to_vec()
    );
    assert!(canonical_json(&json!({"f": 1.5})).is_err());
}

#[test]
fn malformed_expiry_timestamps_fail_closed() {
    for bad in [
        "2030-13-01T00:00:00Z",
        "2030-01-01 00:00:00Z",
        "2030-01-01T00:00:00",
    ] {
        let a = key(1);
        let initial = sign(&root_signed(1, bad, &[&a], 1), &[&a]);
        assert!(
            matches!(
                TrustedRoot::from_initial(&initial),
                Err(TufError::Malformed { .. })
            ),
            "{bad}"
        );
    }
}
