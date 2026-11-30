use super::*;
use crate::runtime::PendingRequest;
use serde_json::json;

const NOW: i64 = 1_900_000_000;

fn approval(id: &str, state: &str, decided_at: Option<i64>) -> (String, ApprovalRecord) {
    let record = ApprovalRecord {
        id: id.into(),
        operation_id: format!("op_{id}"),
        capability: "filesystem.read".into(),
        state: state.into(),
        reason: "test".into(),
        created_at_unix: NOW - 10 * DECIDED_APPROVAL_TTL_SECS,
        decided_at_unix: decided_at,
        expires_at_unix: None,
        target_payload_hash: None,
        matched_rule_id: None,
        requester_principal: "requester".into(),
        facts: None,
        request: PendingRequest::FsList(serde_json::from_value(json!({ "path": "." })).unwrap()),
        result: None,
        decided_by_principal: None,
    };
    (id.to_owned(), record)
}

fn grant(id: &str, expires_unix: i64) -> StoredGrant {
    serde_json::from_value(json!({
        "id": id,
        "capability": "filesystem.read",
        "principal_id": "principal",
        "expires_unix": expires_unix,
    }))
    .unwrap()
}

#[test]
fn decided_approvals_expire_but_pending_and_executing_never_do() {
    let stale = NOW - DECIDED_APPROVAL_TTL_SECS;
    let mut approvals: HashMap<_, _> = [
        approval("old_approved", "approved", Some(stale)),
        approval("old_denied", "denied", Some(stale)),
        approval("fresh_denied", "denied", Some(NOW - 60)),
        // Created long ago but undecided: fail-closed markers stay.
        approval("old_pending", "pending", None),
        approval("old_executing", "executing", Some(stale)),
    ]
    .into_iter()
    .collect();

    assert_eq!(prune_decided_approvals(&mut approvals, NOW), 2);
    let mut kept: Vec<_> = approvals.keys().map(String::as_str).collect();
    kept.sort_unstable();
    assert_eq!(kept, ["fresh_denied", "old_executing", "old_pending"]);
}

#[test]
fn decided_approvals_beyond_the_cap_drop_oldest_first() {
    let mut approvals: HashMap<_, _> = (0..MAX_DECIDED_APPROVALS + 40)
        .map(|n| {
            approval(
                &format!("apr_{n:04}"),
                "approved",
                Some(NOW - 1_000 + n as i64),
            )
        })
        .chain([approval("pending", "pending", None)])
        .collect();

    assert_eq!(prune_decided_approvals(&mut approvals, NOW), 40);
    assert_eq!(approvals.len(), MAX_DECIDED_APPROVALS + 1);
    assert!(approvals.contains_key("pending"));
    assert!(
        !approvals.contains_key("apr_0039"),
        "oldest decided go first"
    );
    assert!(approvals.contains_key("apr_0040"));
}

#[test]
fn only_expired_grants_are_pruned() {
    let mut grants = vec![
        grant("expired", NOW - 1),
        grant("boundary", NOW),
        grant("live", NOW + 1),
    ];
    assert_eq!(prune_expired_grants(&mut grants, NOW), 2);
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].id(), "live");
}

#[test]
fn decided_approvals_with_large_results_stay_within_the_load_budget() {
    let result = json!({ "stdout": "x".repeat(8 * 1024) });
    let mut approvals: HashMap<_, _> = (0..MAX_DECIDED_APPROVALS)
        .map(|n| {
            let (id, mut record) = approval(
                &format!("apr_{n:04}"),
                "approved",
                Some(NOW - 1_000 + n as i64),
            );
            record.result = Some(result.clone());
            (id, record)
        })
        .collect();

    assert!(prune_decided_approvals(&mut approvals, NOW) > 0);
    let bytes = serde_json::to_vec(&approvals).unwrap().len();
    assert!(bytes <= MAX_DECIDED_APPROVAL_BYTES + 64 * 1024, "{bytes}");
    assert!(
        approvals.contains_key(&format!("apr_{:04}", MAX_DECIDED_APPROVALS - 1)),
        "newest decided record is kept"
    );
    assert!(!approvals.contains_key("apr_0000"), "oldest go first");
}
