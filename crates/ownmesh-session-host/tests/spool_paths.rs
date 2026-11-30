use ownmesh_session_host::{HostManifest, OwnerSpool};

#[test]
fn spool_refuses_non_session_paths_before_touching_disk() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("unused-root");
    for id in [
        ".",
        "..",
        "ses_",
        "ses_../other",
        "ses_1:stream",
        "ses_1.",
        "ses_1 ",
    ] {
        assert!(
            HostManifest::new(id, "dev", "ws", "client:remote:t:p", 1, 10, 20).is_err(),
            "{id}"
        );
        assert_eq!(
            OwnerSpool::open(&root, id).err().as_deref(),
            Some("invalid supervisor session id")
        );
        assert_eq!(
            OwnerSpool::termination_receipt(&root, id).unwrap_err(),
            "invalid supervisor session id"
        );
    }
    assert!(!root.exists());
}
