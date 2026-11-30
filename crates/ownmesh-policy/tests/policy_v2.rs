//! Policy v2: Developer preset, unified `ScopedGrant`, and `ApprovalChallenge`.

use ownmesh_policy::approval_v2::{
    ApprovalChallenge, ApprovalDecision, ApprovalItem, ApprovalMode, ApprovalOutcome, UvAttestor,
    UvMethod, UvProof, APPROVAL_CHALLENGE_SCHEMA_VERSION,
};
use ownmesh_policy::scoped_grant::{
    evaluate_with_scoped_grants, scoped_grant_forbidden, GrantTarget, ScopedGrant,
    MAX_SCOPED_GRANT_TTL_SECS, SCOPED_GRANT_SCHEMA_VERSION,
};
use ownmesh_policy::{
    evaluate, evaluate_with_grants, is_safe_dev_command, preset_document, AccessPreset,
    BoundedToolGrant, BoundedToolGrantType, Decision, OperationFacts, PolicyRule, TemporaryGrant,
    CAPABILITY_COMMAND_RUN_UNSANDBOXED, DEV_ASK_COMMAND_RULE_ID, DEV_SANDBOXED_ALLOW_RULE_ID,
    TAG_READS_SENSITIVE_LOCATION, TAG_SAFE_DEV_COMMAND, TAG_SANDBOX_ENFORCED,
    TAG_WRITES_EXECUTION_TRAP,
};

const NOW: i64 = 1_800_000_000;
const DEVICE: &str = "dev_1";
const PRINCIPAL: &str = "user:alice";

fn command(tags: &[&str]) -> OperationFacts {
    OperationFacts {
        capability: "command.run".into(),
        kind: "structured".into(),
        program: Some("git".into()),
        workspace_id: Some("ws_main".into()),
        tags: tags.iter().map(|tag| (*tag).to_owned()).collect(),
        ..Default::default()
    }
}

fn write(path: &str) -> OperationFacts {
    OperationFacts {
        capability: "filesystem.write".into(),
        kind: "file".into(),
        path: Some(path.into()),
        workspace_relative: true,
        workspace_id: Some("ws_main".into()),
        tool: Some("fs_write".into()),
        ..Default::default()
    }
}

// ---- Developer preset ----

#[test]
fn developer_round_trips_its_wire_name_and_fails_closed_by_default() {
    assert_eq!(AccessPreset::Developer.wire_name(), "developer");
    for preset in AccessPreset::ALL {
        assert_eq!(
            AccessPreset::from_wire_name(preset.wire_name()),
            Some(preset)
        );
    }
    assert_eq!(
        AccessPreset::from_wire_name("Full-Access"),
        Some(AccessPreset::FullAccess)
    );
    assert_eq!(AccessPreset::from_wire_name("everything"), None);
    let doc = preset_document(AccessPreset::Developer);
    let unmatched = OperationFacts {
        capability: "network.listen".into(),
        ..Default::default()
    };
    assert_eq!(evaluate(&doc, &unmatched).decision, Decision::Deny);
}

#[test]
fn developer_auto_allows_only_vetted_commands_inside_an_enforced_sandbox() {
    let doc = preset_document(AccessPreset::Developer);
    let both = command(&[TAG_SAFE_DEV_COMMAND, TAG_SANDBOX_ENFORCED]);
    let verdict = evaluate(&doc, &both);
    assert_eq!(verdict.decision, Decision::Allow);
    assert_eq!(
        verdict.matched_rule_id.as_deref(),
        Some(DEV_SANDBOXED_ALLOW_RULE_ID)
    );

    for tags in [
        &[][..],
        &[TAG_SAFE_DEV_COMMAND][..],
        &[TAG_SANDBOX_ENFORCED][..],
    ] {
        let verdict = evaluate(&doc, &command(tags));
        assert_eq!(verdict.decision, Decision::Ask, "tags {tags:?}");
        assert_eq!(
            verdict.matched_rule_id.as_deref(),
            Some(DEV_ASK_COMMAND_RULE_ID)
        );
    }
}

#[test]
fn developer_lift_never_overrides_elevation_raw_shell_or_extra_rules() {
    let doc = preset_document(AccessPreset::Developer);
    let mut elevated = command(&[TAG_SAFE_DEV_COMMAND, TAG_SANDBOX_ENFORCED]);
    elevated.elevated = true;
    assert_eq!(evaluate(&doc, &elevated).decision, Decision::Ask);

    let mut raw = command(&[TAG_SAFE_DEV_COMMAND, TAG_SANDBOX_ENFORCED]);
    raw.kind = "raw_shell".into();
    assert_eq!(evaluate(&doc, &raw).decision, Decision::Ask);

    let mut extra_ask = doc.clone();
    extra_ask.rules.push(PolicyRule {
        id: "user-ask-git".into(),
        decision: Decision::Ask,
        priority: 1,
        capability: "command.run".into(),
        when_elevated: None,
        when_kind: None,
        path_prefix: None,
        program_equals: Some("git".into()),
        when_tag: None,
        description: None,
    });
    let tagged = command(&[TAG_SAFE_DEV_COMMAND, TAG_SANDBOX_ENFORCED]);
    assert_eq!(evaluate(&extra_ask, &tagged).decision, Decision::Ask);

    let mut deny = doc.clone();
    deny.rules[0].decision = Decision::Deny;
    deny.rules[0].when_elevated = None;
    deny.rules[0].capability = "command.run".into();
    assert_eq!(evaluate(&deny, &tagged).decision, Decision::Deny);

    let mut renamed = doc;
    renamed.preset = AccessPreset::Recommended;
    assert_ne!(evaluate(&renamed, &tagged).decision, Decision::Allow);
}

#[test]
fn developer_keeps_recommended_guards_for_sessions_writes_and_unsandboxed() {
    let doc = preset_document(AccessPreset::Developer);
    let session = OperationFacts {
        capability: "session.open".into(),
        ..Default::default()
    };
    assert_eq!(evaluate(&doc, &session).decision, Decision::Deny);
    let unsandboxed = OperationFacts {
        capability: CAPABILITY_COMMAND_RUN_UNSANDBOXED.into(),
        ..Default::default()
    };
    assert_eq!(evaluate(&doc, &unsandboxed).decision, Decision::Ask);
    assert_eq!(
        evaluate(&doc, &write("src/main.rs")).decision,
        Decision::Ask
    );
    let read = OperationFacts {
        capability: "filesystem.read".into(),
        ..Default::default()
    };
    assert_eq!(evaluate(&doc, &read).decision, Decision::Allow);
}

#[test]
fn existing_presets_never_lift_tagged_commands() {
    let tagged = command(&[TAG_SAFE_DEV_COMMAND, TAG_SANDBOX_ENFORCED]);
    for preset in [AccessPreset::WorkspaceOnly, AccessPreset::Recommended] {
        assert_eq!(
            evaluate(&preset_document(preset), &tagged).decision,
            Decision::Deny
        );
    }
}

// ---- ScopedGrant ----

fn path_grant(ttl: i64) -> ScopedGrant {
    ScopedGrant::issue(
        "g_path".into(),
        PRINCIPAL.into(),
        DEVICE.into(),
        GrantTarget::PathScope {
            capability: "filesystem.write".into(),
            workspace_id: "ws_main".into(),
            path_prefix: "src".into(),
        },
        NOW,
        ttl,
    )
    .unwrap()
}

#[test]
fn scoped_grant_ttl_is_clamped_to_four_hours_and_schema_is_v2() {
    let grant = path_grant(30 * 24 * 60 * 60);
    assert_eq!(grant.schema_version, SCOPED_GRANT_SCHEMA_VERSION);
    assert_eq!(
        grant.expires_unix - grant.issued_at_unix,
        MAX_SCOPED_GRANT_TTL_SECS
    );
    assert!(ScopedGrant::issue(
        "g".into(),
        PRINCIPAL.into(),
        DEVICE.into(),
        GrantTarget::ToolAllowlist {
            tools: vec!["fs_read".into()],
            workspace_id: None,
        },
        NOW,
        0,
    )
    .is_err());
    let mut forged = grant.clone();
    forged.expires_unix = NOW + MAX_SCOPED_GRANT_TTL_SECS + 1;
    assert!(forged.validate().is_err());
    let json = serde_json::to_value(&grant).unwrap();
    assert_eq!(json["target"]["type"], "path_scope");
    let mut extra = json;
    extra["unexpected"] = serde_json::json!(true);
    assert!(serde_json::from_value::<ScopedGrant>(extra).is_err());
}

#[test]
fn scoped_grant_lifts_ask_within_scope_device_and_workspace_only() {
    let doc = preset_document(AccessPreset::Recommended);
    let grants = [path_grant(3600)];
    let lift = |facts: &OperationFacts, device: Option<&str>| {
        evaluate_with_scoped_grants(&doc, facts, &grants, NOW + 10, PRINCIPAL, device).decision
    };
    assert_eq!(lift(&write("src/lib.rs"), Some(DEVICE)), Decision::Allow);
    assert_eq!(
        lift(&write("src_backup/lib.rs"), Some(DEVICE)),
        Decision::Ask
    );
    assert_eq!(lift(&write("src/lib.rs"), Some("other")), Decision::Ask);
    assert_eq!(lift(&write("src/lib.rs"), None), Decision::Ask);
    let mut other_ws = write("src/lib.rs");
    other_ws.workspace_id = Some("ws_other".into());
    assert_eq!(lift(&other_ws, Some(DEVICE)), Decision::Ask);
    let expired = evaluate_with_scoped_grants(
        &doc,
        &write("src/a"),
        &grants,
        NOW + 3600,
        PRINCIPAL,
        Some(DEVICE),
    );
    assert_eq!(expired.decision, Decision::Ask);
}

#[test]
fn scoped_grant_never_lifts_deny_or_non_escalation_invariants() {
    let doc = preset_document(AccessPreset::Recommended);
    let tool_grant = ScopedGrant::issue(
        "g_tools".into(),
        PRINCIPAL.into(),
        DEVICE.into(),
        GrantTarget::ToolAllowlist {
            tools: vec!["command_run".into(), "fs_write".into(), "fs_read".into()],
            workspace_id: None,
        },
        NOW,
        3600,
    )
    .unwrap();
    let grants = [path_grant(3600), tool_grant];
    let decide = |facts: &OperationFacts| {
        evaluate_with_scoped_grants(&doc, facts, &grants, NOW + 1, PRINCIPAL, Some(DEVICE)).decision
    };
    // Recommended denies command.run outright: a grant cannot lift Deny.
    let mut run = command(&[]);
    run.tool = Some("command_run".into());
    assert_eq!(decide(&run), Decision::Deny);

    let mut trap = write("src/.git/hooks/pre-commit");
    trap.tags.push(TAG_WRITES_EXECUTION_TRAP.into());
    assert_eq!(decide(&trap), Decision::Ask);
    let mut elevated = write("src/x");
    elevated.elevated = true;
    assert!(scoped_grant_forbidden(&elevated));
    assert_ne!(decide(&elevated), Decision::Allow);
    let mut sensitive = OperationFacts {
        capability: "filesystem.read".into(),
        tool: Some("fs_read".into()),
        ..Default::default()
    };
    sensitive.tags.push(TAG_READS_SENSITIVE_LOCATION.into());
    assert_eq!(decide(&sensitive), Decision::Ask);
    let unsandboxed = OperationFacts {
        capability: CAPABILITY_COMMAND_RUN_UNSANDBOXED.into(),
        tool: Some("command_run".into()),
        ..Default::default()
    };
    assert_eq!(decide(&unsandboxed), Decision::Ask);
}

#[test]
fn path_scope_targets_refuse_commands_absolute_paths_and_traversal() {
    for (capability, path) in [
        ("command.run", "src"),
        ("filesystem.write", "/etc"),
        ("filesystem.write", "../escape"),
        ("filesystem.write", ""),
        ("filesystem.*", "src"),
        ("*", "src"),
    ] {
        let result = ScopedGrant::issue(
            "g".into(),
            PRINCIPAL.into(),
            DEVICE.into(),
            GrantTarget::PathScope {
                capability: capability.into(),
                workspace_id: "ws_main".into(),
                path_prefix: path.into(),
            },
            NOW,
            60,
        );
        assert!(result.is_err(), "{capability} {path:?} must be refused");
    }
}

fn temporary(capability: &str, path: Option<&str>, workspace: Option<&str>) -> TemporaryGrant {
    TemporaryGrant {
        id: "t1".into(),
        capability: capability.into(),
        principal_id: PRINCIPAL.into(),
        expires_unix: NOW + 24 * 3600,
        path_prefix: path.map(str::to_owned),
        kind: None,
        program_equals: None,
        elevated: None,
        executable_identity: None,
        workspace_id: workspace.map(str::to_owned),
    }
}

#[test]
fn temporary_grant_migration_preserves_scope_and_refuses_unsafe_rows() {
    let migrated = ScopedGrant::from_temporary(
        &temporary("filesystem.write", Some("docs"), Some("ws_main")),
        DEVICE,
        NOW,
    )
    .unwrap();
    assert_eq!(migrated.expires_unix, NOW + MAX_SCOPED_GRANT_TTL_SECS);
    assert!(
        matches!(migrated.target, GrantTarget::PathScope { ref path_prefix, .. } if path_prefix == "docs")
    );
    assert!(migrated.matches(&write("docs/a.md"), PRINCIPAL, Some(DEVICE), NOW + 1));

    let refused = [
        temporary("command.run", Some("src"), Some("ws_main")),
        temporary("filesystem.write", None, Some("ws_main")),
        temporary("filesystem.write", Some("src"), None),
        temporary("logs.read", None, None),
        TemporaryGrant {
            program_equals: Some("git".into()),
            ..temporary("filesystem.write", Some("src"), Some("ws_main"))
        },
        TemporaryGrant {
            expires_unix: NOW,
            ..temporary("filesystem.write", Some("src"), Some("ws_main"))
        },
    ];
    for row in refused {
        assert!(
            ScopedGrant::from_temporary(&row, DEVICE, NOW).is_err(),
            "{row:?}"
        );
    }
}

#[test]
fn bounded_tool_migration_keeps_device_uses_and_lifts_like_the_legacy_row() {
    let legacy = BoundedToolGrant {
        grant_type: BoundedToolGrantType::BoundedTool,
        id: "b1".into(),
        principal_id: PRINCIPAL.into(),
        device_id: DEVICE.into(),
        tools: vec!["ownmesh_write_file".into()],
        workspace_id: Some("ws_main".into()),
        expires_unix: NOW + 3600,
        max_uses: Some(3),
        uses: 1,
        minted_at_unix: NOW,
    };
    let migrated = ScopedGrant::from_bounded_tool(&legacy, NOW + 1).unwrap();
    assert_eq!(migrated.device_id, DEVICE);
    assert_eq!((migrated.max_uses, migrated.uses), (Some(3), 1));
    assert!(
        matches!(&migrated.target, GrantTarget::ToolAllowlist { tools, .. } if tools == &["fs_write"])
    );
    let doc = preset_document(AccessPreset::Recommended);
    let facts = write("anything.txt");
    let legacy_verdict = evaluate_with_grants(
        &doc,
        &facts,
        &[legacy.clone().into()],
        NOW + 1,
        PRINCIPAL,
        Some(DEVICE),
    );
    let v2_verdict =
        evaluate_with_scoped_grants(&doc, &facts, &[migrated], NOW + 1, PRINCIPAL, Some(DEVICE));
    assert_eq!(legacy_verdict.decision, Decision::Allow);
    assert_eq!(v2_verdict.decision, legacy_verdict.decision);
    let expired = BoundedToolGrant {
        expires_unix: NOW,
        ..legacy
    };
    assert!(ScopedGrant::from_bounded_tool(&expired, NOW).is_err());
}

// ---- ApprovalChallenge ----

struct EchoAttestor;

impl UvAttestor for EchoAttestor {
    fn verify(
        &self,
        challenge: &ApprovalChallenge,
        decision: &ApprovalDecision,
        proof: &UvProof,
    ) -> Result<(), String> {
        (proof.assertion == format!("signed:{}", challenge.binding_message(decision)))
            .then_some(())
            .ok_or_else(|| "assertion does not cover the challenge".into())
    }
}

fn item(digest_byte: char) -> ApprovalItem {
    ApprovalItem {
        action_digest: digest_byte.to_string().repeat(64),
        capability: "command.run".into(),
        summary: "git status".into(),
    }
}

fn challenge(
    mode: ApprovalMode,
    items: Vec<ApprovalItem>,
    uv: Option<UvMethod>,
) -> ApprovalChallenge {
    ApprovalChallenge {
        schema_version: APPROVAL_CHALLENGE_SCHEMA_VERSION,
        challenge_id: "ch_1".into(),
        nonce: "0123456789abcdef0123456789abcdef".into(),
        mode,
        items,
        principal_id: PRINCIPAL.into(),
        device_id: DEVICE.into(),
        issued_at_unix: NOW,
        expires_unix: NOW + 120,
        required_uv: uv,
        grant_offer: Some(GrantTarget::ToolAllowlist {
            tools: vec!["fs_read".into()],
            workspace_id: None,
        }),
    }
}

fn proof(challenge: &ApprovalChallenge, decision: &ApprovalDecision, method: UvMethod) -> UvProof {
    UvProof {
        method,
        challenge_id: challenge.challenge_id.clone(),
        nonce: challenge.nonce.clone(),
        assertion: format!("signed:{}", challenge.binding_message(decision)),
    }
}

#[test]
fn single_and_batch_modes_bind_exact_unique_digests() {
    assert!(challenge(ApprovalMode::Single, vec![item('a')], None)
        .validate()
        .is_ok());
    assert!(
        challenge(ApprovalMode::Single, vec![item('a'), item('b')], None)
            .validate()
            .is_err()
    );
    assert!(challenge(ApprovalMode::Batch, vec![item('a')], None)
        .validate()
        .is_err());
    assert!(
        challenge(ApprovalMode::Batch, vec![item('a'), item('a')], None)
            .validate()
            .is_err()
    );
    let batch = challenge(ApprovalMode::Batch, vec![item('a'), item('b')], None);
    let outcome = batch
        .resolve(&ApprovalDecision::ApproveOnce, None, &EchoAttestor, NOW + 1)
        .unwrap();
    assert_eq!(
        outcome,
        ApprovalOutcome::ApprovedOnce {
            action_digests: vec!["a".repeat(64), "b".repeat(64)]
        }
    );
    let mut long_lived = batch;
    long_lived.expires_unix = NOW + 3600;
    assert!(long_lived.validate().is_err());
}

#[test]
fn uv_is_required_bound_and_verified_before_approval() {
    let ch = challenge(
        ApprovalMode::Single,
        vec![item('c')],
        Some(UvMethod::Passkey),
    );
    let approve = ApprovalDecision::ApproveOnce;
    assert!(ch.resolve(&approve, None, &EchoAttestor, NOW + 1).is_err());
    let good = proof(&ch, &approve, UvMethod::Passkey);
    assert!(ch
        .resolve(&approve, Some(&good), &EchoAttestor, NOW + 1)
        .is_ok());
    let wrong_method = proof(&ch, &approve, UvMethod::LocalOsPrompt);
    assert!(ch
        .resolve(&approve, Some(&wrong_method), &EchoAttestor, NOW + 1)
        .is_err());
    let replayed = UvProof {
        nonce: "f".repeat(32),
        ..good.clone()
    };
    assert!(ch
        .resolve(&approve, Some(&replayed), &EchoAttestor, NOW + 1)
        .is_err());
    let forged = UvProof {
        assertion: "signed:something else".into(),
        ..good.clone()
    };
    assert!(ch
        .resolve(&approve, Some(&forged), &EchoAttestor, NOW + 1)
        .is_err());
    assert!(ch
        .resolve(&approve, Some(&good), &EchoAttestor, NOW + 120)
        .is_err());
    assert_eq!(
        ch.resolve(&ApprovalDecision::Deny, None, &EchoAttestor, NOW + 1),
        Ok(ApprovalOutcome::Denied)
    );
}

#[test]
fn grant_minting_requires_uv_and_clamps_ttl() {
    let no_uv = challenge(ApprovalMode::Single, vec![item('d')], None);
    let with_grant = ApprovalDecision::ApproveWithGrant { ttl_secs: 86_400 };
    assert!(no_uv
        .resolve(&with_grant, None, &EchoAttestor, NOW + 1)
        .is_err());
    let ch = challenge(
        ApprovalMode::Single,
        vec![item('d')],
        Some(UvMethod::PlatformAuthenticator),
    );
    let good = proof(&ch, &with_grant, UvMethod::PlatformAuthenticator);
    match ch
        .resolve(&with_grant, Some(&good), &EchoAttestor, NOW + 1)
        .unwrap()
    {
        ApprovalOutcome::ApprovedWithGrant { ttl_secs, .. } => {
            assert_eq!(ttl_secs, MAX_SCOPED_GRANT_TTL_SECS);
        }
        other => panic!("unexpected outcome {other:?}"),
    }
    let mut no_offer = ch.clone();
    no_offer.grant_offer = None;
    assert!(no_offer
        .resolve(
            &with_grant,
            Some(&proof(
                &no_offer,
                &with_grant,
                UvMethod::PlatformAuthenticator
            )),
            &EchoAttestor,
            NOW + 1
        )
        .is_err());
}

#[test]
fn uv_proof_binds_the_exact_decision_ttl_and_grant_offer() {
    let ch = challenge(
        ApprovalMode::Single,
        vec![item('e')],
        Some(UvMethod::Passkey),
    );
    let once = ApprovalDecision::ApproveOnce;
    let one_hour = ApprovalDecision::ApproveWithGrant { ttl_secs: 3600 };
    let signed_once = proof(&ch, &once, UvMethod::Passkey);
    assert!(ch
        .resolve(&once, Some(&signed_once), &EchoAttestor, NOW + 1)
        .is_ok());
    // A proof the user produced for "approve once" cannot mint a grant.
    assert!(ch
        .resolve(&one_hour, Some(&signed_once), &EchoAttestor, NOW + 1)
        .is_err());
    // ...nor can a grant proof be replayed with a longer lifetime.
    let signed_one_hour = proof(&ch, &one_hour, UvMethod::Passkey);
    assert!(ch
        .resolve(&one_hour, Some(&signed_one_hour), &EchoAttestor, NOW + 1)
        .is_ok());
    let four_hours = ApprovalDecision::ApproveWithGrant { ttl_secs: 4 * 3600 };
    assert!(ch
        .resolve(&four_hours, Some(&signed_one_hour), &EchoAttestor, NOW + 1)
        .is_err());
    // Requests above the ceiling bind to the clamped lifetime actually minted.
    let one_day = ApprovalDecision::ApproveWithGrant { ttl_secs: 86_400 };
    let signed_four_hours = proof(&ch, &four_hours, UvMethod::Passkey);
    assert!(ch
        .resolve(&one_day, Some(&signed_four_hours), &EchoAttestor, NOW + 1)
        .is_ok());
    // ...and to the exact grant that was offered.
    let mut swapped_offer = ch.clone();
    swapped_offer.grant_offer = Some(GrantTarget::ToolAllowlist {
        tools: vec!["fs_write".into()],
        workspace_id: None,
    });
    assert!(swapped_offer
        .resolve(&one_hour, Some(&signed_one_hour), &EchoAttestor, NOW + 1)
        .is_err());
    assert_ne!(
        ch.binding_message(&ApprovalDecision::Deny),
        ch.binding_message(&once)
    );
}

#[test]
fn challenge_identifiers_reject_control_characters() {
    let base = challenge(ApprovalMode::Single, vec![item('f')], None);
    assert!(base.validate().is_ok());
    for bad in ["ch\n1", "ch\r1", "ch\x001", "ch\x7f1", "ch\t1"] {
        let mut ch = base.clone();
        ch.challenge_id = bad.into();
        assert!(ch.validate().is_err(), "challenge_id {bad:?}");
        let mut ch = base.clone();
        ch.principal_id = format!("user:{bad}");
        assert!(ch.validate().is_err(), "principal_id {bad:?}");
        let mut ch = base.clone();
        ch.device_id = format!("dev{bad}");
        assert!(ch.validate().is_err(), "device_id {bad:?}");
    }
    // A newline in an id could otherwise forge the next binding line.
    let mut forged = base;
    forged.principal_id = format!("{PRINCIPAL}\n{DEVICE}");
    assert!(forged
        .resolve(&ApprovalDecision::ApproveOnce, None, &EchoAttestor, NOW + 1)
        .is_err());
}

#[test]
fn developer_auto_run_excludes_content_dumpers_and_workspace_code_runners() {
    let safe = |program: &str, args: &[&str]| {
        let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
        is_safe_dev_command(program, &args)
    };
    for (program, args) in [
        ("rg", &["TODO"][..]),
        ("grep", &["-r", "TODO", "."]),
        ("diff", &["a", "b"]),
        ("git", &["diff"]),
        ("git", &["show"]),
        ("git", &["blame", "src/lib.rs"]),
        ("git", &["log", "-p"]),
        ("git", &["log", "--patch"]),
        ("git", &["log", "-Ssecret"]),
        ("cargo", &["check"]),
        ("cargo", &["test"]),
        ("cargo", &["clippy"]),
    ] {
        assert!(!safe(program, args), "{program} {args:?} must not auto-run");
    }
    for (program, args) in [
        ("git", &["status"][..]),
        ("git", &["log", "--oneline", "-n", "5"]),
        ("ls", &["-la"]),
        ("stat", &["Cargo.toml"]),
        ("cat", &["README.md"]),
    ] {
        assert!(safe(program, args), "{program} {args:?} stays vetted");
    }
}
