use ownmesh_policy::{
    evaluate, preset_document, AccessPreset, Decision, OperationFacts, PolicyRule,
};

#[test]
fn absolute_root_parent_traversal_cannot_bypass_deny_path_prefix() {
    let mut doc = preset_document(AccessPreset::FullUserAccess);
    doc.rules.push(PolicyRule {
        id: "deny-etc".into(),
        decision: Decision::Deny,
        priority: 1,
        capability: "filesystem.read".into(),
        when_elevated: None,
        when_kind: None,
        path_prefix: Some("/etc".into()),
        program_equals: None,
        when_tag: None,
        description: Some("Deny reading /etc".into()),
    });

    for path in [
        "/etc/passwd",
        "/../etc/passwd",
        "/../../etc/hosts",
        "/etc/../../etc/passwd",
    ] {
        let verdict = evaluate(
            &doc,
            &OperationFacts {
                capability: "filesystem.read".into(),
                kind: "file".into(),
                path: Some(path.into()),
                ..Default::default()
            },
        );
        assert_eq!(
            verdict.decision,
            Decision::Deny,
            "path {path:?} must match /etc deny rule: {verdict:?}"
        );
        assert_eq!(verdict.matched_rule_id.as_deref(), Some("deny-etc"));
    }

    // Relative traversal escaping above CWD must still fail closed on Allow rules.
    let mut allow_doc = preset_document(AccessPreset::WorkspaceOnly);
    allow_doc.rules.push(PolicyRule {
        id: "allow-src".into(),
        decision: Decision::Allow,
        priority: 1,
        capability: "filesystem.write".into(),
        when_elevated: None,
        when_kind: None,
        path_prefix: Some("src".into()),
        program_equals: None,
        when_tag: None,
        description: None,
    });
    let rel_escape = evaluate(
        &allow_doc,
        &OperationFacts {
            capability: "filesystem.write".into(),
            kind: "file".into(),
            path: Some("../src/main.rs".into()),
            ..Default::default()
        },
    );
    assert_ne!(
        rel_escape.matched_rule_id.as_deref(),
        Some("allow-src"),
        "relative parent escape must never match allow-src: {rel_escape:?}"
    );
}
