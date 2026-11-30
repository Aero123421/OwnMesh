//! Tests for config / policy persistence, recovery, and file hardening.

use super::*;
use crate::file_io::MAX_CONFIG_FILE_BYTES;
use tempfile::tempdir;

#[test]
fn load_config_does_not_create_the_file() {
    let dir = tempdir().unwrap();
    let paths = OwnMeshPaths::for_base(dir.path());
    let cfg = load_config(&paths).unwrap();
    assert_eq!(cfg, OwnMeshConfig::default());
    assert!(
        !paths.config_file().exists(),
        "reading configuration must never materialize config.toml"
    );
    // Repeated reads stay side-effect free.
    let _ = load_config(&paths).unwrap();
    assert!(!paths.config_file().exists());
}

/// P0-B: the no-backup atomic writer used for the op journal must never
/// create a `path.bak` copy of the previous contents — that backup would
/// duplicate exactly the large/sensitive result bodies compaction exists
/// to remove, and a crash between the backup and its cleanup could leave
/// it behind indefinitely. The generic writer still preserves the backup
/// for config/policy crash recovery.
#[test]
fn atomic_write_without_backup_never_creates_a_bak() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("op-journal.json");
    let bak = dir.path().join("op-journal.json.bak");
    for body in [br#"{"op":"x"}"#.to_vec(), br#"{"op":"y"}"#.to_vec()] {
        atomic_write_without_backup(&path, &body).unwrap();
        assert_eq!(fs::read(&path).unwrap(), body);
        assert!(!bak.exists(), "no-backup writer must never create {bak:?}");
    }
    // The generic writer still does (config/policy crash recovery relies
    // on the previous contents being preserved before the replace).
    atomic_write(&path, br#"{"op":"z"}"#).unwrap();
    assert!(bak.exists(), "generic writer keeps the .bak contract");
}

#[test]
fn loads_legacy_unicode_instance_aliases() {
    let dir = tempdir().unwrap();
    let paths = OwnMeshPaths::for_base(dir.path());
    paths.ensure_layout().unwrap();
    fs::write(
        paths.config_file(),
        r#"schema_version = 1
lang = "en-US"
active_instance = "家の PC"

[[instances]]
id = "家の PC"
base_url = "https://example.test"
"#,
    )
    .unwrap();

    let config = load_config(&paths).expect("v1.2 aliases must remain readable");
    assert_eq!(config.active_instance.as_deref(), Some("家の PC"));
}

#[test]
fn load_policy_does_not_create_the_file() {
    let dir = tempdir().unwrap();
    let paths = OwnMeshPaths::for_base(dir.path());
    let policy = load_policy(&paths).unwrap();
    assert_eq!(policy, PolicyFile::default());
    assert!(
        !paths.policy_file().exists(),
        "reading policy must never materialize policy.toml"
    );
}

#[test]
fn load_save_roundtrip_and_backup() {
    let dir = tempdir().unwrap();
    let paths = OwnMeshPaths::for_base(dir.path());
    let mut cfg = load_config(&paths).unwrap();
    cfg.lang = "ja-JP".into();
    save_config(&paths, &cfg).unwrap();

    cfg.lang = "en-US".into();
    save_config(&paths, &cfg).unwrap();
    assert!(
        paths.config_file().with_extension("toml.bak").exists() || {
            // backup_path appends .bak to full file name
            let mut p = paths.config_file().into_os_string();
            p.push(".bak");
            PathBuf::from(p).exists()
        }
    );

    let loaded = load_config(&paths).unwrap();
    assert_eq!(loaded.lang, "en-US");
}

#[test]
fn migration_from_missing_version() {
    let dir = tempdir().unwrap();
    let paths = OwnMeshPaths::for_base(dir.path());
    paths.ensure_layout().unwrap();
    fs::write(paths.config_file(), "lang = \"zh-Hans\"\n").unwrap();
    let cfg = load_config(&paths).unwrap();
    assert_eq!(cfg.schema_version, CONFIG_SCHEMA_VERSION);
    assert_eq!(cfg.lang, "zh-Hans");
}

#[test]
fn rejects_secret_markers_on_write() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("evil.toml");
    let err = atomic_write(&path, b"refresh_token = \"abc\"\n");
    // atomic_write itself does not check — save_config does.
    assert!(err.is_ok());
    let err = assert_no_plaintext_secrets("refresh_token = \"abc\"");
    assert!(err.is_err());
}

#[test]
fn migrate_one_at_current_is_identity() {
    let mut table = toml::map::Map::new();
    let v = migrate_one(&mut table, CONFIG_SCHEMA_VERSION).unwrap();
    assert_eq!(v, CONFIG_SCHEMA_VERSION);
}

#[test]
fn atomic_write_replaces_without_deleting_first() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("state.json");
    atomic_write(&path, b"version-one").unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), "version-one");

    atomic_write(&path, b"version-two").unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), "version-two");

    // Backup of the pre-replace contents must exist.
    let bak = backup_path(&path);
    assert!(bak.is_file());
    assert_eq!(fs::read_to_string(&bak).unwrap(), "version-one");

    // No per-operation temp may linger after successful rename.
    let temp_prefix = format!("{}.tmp.", path.file_name().unwrap().to_string_lossy());
    assert!(!fs::read_dir(dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .any(|entry| entry
            .file_name()
            .to_string_lossy()
            .starts_with(&temp_prefix)));
}

#[test]
fn atomic_write_failed_replace_keeps_old_contents() {
    let dir = tempdir().unwrap();
    let path2 = dir.path().join("stable.json");
    atomic_write(&path2, b"STABLE-OLD").unwrap();

    // Hold an exclusive lock on Windows so MoveFileExW replace fails while
    // the original bytes stay readable. On Unix, open+unlink semantics differ,
    // so we instead make the temp path a directory to fail File::create.
    #[cfg(windows)]
    {
        use std::fs::OpenOptions;
        use std::io::{Read, Seek, SeekFrom};
        use std::os::windows::fs::OpenOptionsExt;
        // share_mode(0) denies FILE_SHARE_DELETE required by replace.
        let mut guard = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&path2)
            .expect("exclusive lock");
        let err = atomic_write(&path2, b"STABLE-NEW");
        assert!(err.is_err(), "replace must fail under exclusive lock");
        // Read via the held handle (path open is denied under share_mode 0).
        guard.seek(SeekFrom::Start(0)).unwrap();
        let mut got = String::new();
        guard.read_to_string(&mut got).unwrap();
        assert_eq!(got, "STABLE-OLD");
        drop(guard);
        assert_eq!(fs::read_to_string(&path2).unwrap(), "STABLE-OLD");
    }

    #[cfg(not(windows))]
    {
        // Fault injection must not depend on guessing the helper's unique temp name.
        // Make the destination a non-empty directory and retain the stable file nearby.
        let saved = dir.path().join("stable.saved-for-fault-injection");
        fs::rename(&path2, &saved).unwrap();
        fs::create_dir(&path2).unwrap();
        fs::write(path2.join("blocker"), b"1").unwrap();
        let err = atomic_write(&path2, b"STABLE-NEW");
        assert!(err.is_err(), "write must fail for a directory destination");
        assert_eq!(fs::read_to_string(&saved).unwrap(), "STABLE-OLD");
        fs::remove_dir_all(&path2).unwrap();
        fs::rename(&saved, &path2).unwrap();
        assert_eq!(fs::read_to_string(&path2).unwrap(), "STABLE-OLD");
    }

    // Directory-as-target also fails and must not wipe the stable neighbor.
    let path = dir.path().join("dir-target.json");
    fs::create_dir(&path).unwrap();
    fs::write(path.join("child"), b"x").unwrap();
    let err = atomic_write(&path, b"nope");
    assert!(err.is_err());
    assert!(path.is_dir());
    assert_eq!(fs::read_to_string(&path2).unwrap(), "STABLE-OLD");
}

#[test]
fn config_policy_transaction_commits_pair() {
    let dir = tempdir().unwrap();
    let paths = OwnMeshPaths::for_base(dir.path());
    let cfg = OwnMeshConfig {
        active_instance: Some("a".into()),
        instances: vec![crate::schema::InstanceConfig {
            id: "a".into(),
            base_url: "https://cp.example.test".into(),
            display_name: None,
        }],
        ..OwnMeshConfig::default()
    };
    let policy = PolicyFile {
        schema_version: 1,
        preset: Some("recommended".into()),
        delegate_remote_mcp: false,
        rules: Vec::new(),
    };
    save_config_and_policy_transactional(&paths, &cfg, &policy).unwrap();
    assert!(!transaction_path(&paths).exists());
    let loaded = load_config(&paths).unwrap();
    assert_eq!(loaded.active_instance.as_deref(), Some("a"));
    let pol = load_policy(&paths).unwrap();
    assert_eq!(pol.preset.as_deref(), Some("recommended"));
}

#[test]
fn config_policy_transaction_fault_on_policy_restores_old_pair() {
    let dir = tempdir().unwrap();
    let paths = OwnMeshPaths::for_base(dir.path());
    let old_cfg = OwnMeshConfig {
        active_instance: Some("old".into()),
        instances: vec![crate::schema::InstanceConfig {
            id: "old".into(),
            base_url: "https://old.example.test".into(),
            display_name: None,
        }],
        ..OwnMeshConfig::default()
    };
    let old_policy = PolicyFile {
        schema_version: 1,
        preset: Some("full_access".into()),
        delegate_remote_mcp: false,
        rules: Vec::new(),
    };
    save_config_and_policy_transactional(&paths, &old_cfg, &old_policy).unwrap();

    let new_cfg = OwnMeshConfig {
        active_instance: Some("new".into()),
        instances: vec![crate::schema::InstanceConfig {
            id: "new".into(),
            base_url: "https://new.example.test".into(),
            display_name: None,
        }],
        ..OwnMeshConfig::default()
    };
    let new_policy = PolicyFile {
        schema_version: 1,
        preset: Some("workspace_only".into()),
        delegate_remote_mcp: false,
        rules: Vec::new(),
    };

    // Simulate crash after config stage: journal left in config_written with new config
    // already on disk and old strong policy still present.
    let new_config = toml::to_string_pretty(&new_cfg).unwrap();
    let new_policy_text = toml::to_string_pretty(&new_policy).unwrap();
    let old_config = fs::read_to_string(paths.config_file()).unwrap();
    let old_policy_text = fs::read_to_string(paths.policy_file()).unwrap();
    let tx = ConfigPolicyTransaction {
        schema_version: TX_SCHEMA,
        phase: "config_written".into(),
        old_config: Some(old_config),
        old_policy: Some(old_policy_text.clone()),
        new_config: new_config.clone(),
        new_policy: new_policy_text,
    };
    write_transaction_journal(&transaction_path(&paths), &tx).unwrap();
    atomic_write(&paths.config_file(), new_config.as_bytes()).unwrap();
    // Policy intentionally left as old strong full_access.

    // load_config must recover before consuming the pair (mandatory on every read path).
    let cfg = load_config(&paths).unwrap();
    assert!(!transaction_path(&paths).exists());
    assert_eq!(cfg.active_instance.as_deref(), Some("old"));
    let pol = load_policy(&paths).unwrap();
    assert_eq!(pol.preset.as_deref(), Some("full_access"));
    assert_eq!(
        fs::read_to_string(paths.policy_file()).unwrap(),
        old_policy_text
    );
}

#[test]
fn load_paths_recover_config_written_before_policy_use() {
    let dir = tempdir().unwrap();
    let paths = OwnMeshPaths::for_base(dir.path());
    let old_cfg = OwnMeshConfig {
        active_instance: Some("stable".into()),
        instances: vec![crate::schema::InstanceConfig {
            id: "stable".into(),
            base_url: "https://stable.example.test".into(),
            display_name: None,
        }],
        ..OwnMeshConfig::default()
    };
    let old_policy = PolicyFile {
        schema_version: 1,
        preset: Some("full_access".into()),
        delegate_remote_mcp: false,
        rules: Vec::new(),
    };
    save_config_and_policy_transactional(&paths, &old_cfg, &old_policy).unwrap();

    let new_cfg = OwnMeshConfig {
        active_instance: Some("half".into()),
        instances: vec![crate::schema::InstanceConfig {
            id: "half".into(),
            base_url: "https://half.example.test".into(),
            display_name: None,
        }],
        ..OwnMeshConfig::default()
    };
    let new_policy = PolicyFile {
        schema_version: 1,
        preset: Some("workspace_only".into()),
        delegate_remote_mcp: false,
        rules: Vec::new(),
    };
    let new_config = toml::to_string_pretty(&new_cfg).unwrap();
    let new_policy_text = toml::to_string_pretty(&new_policy).unwrap();
    let old_config = fs::read_to_string(paths.config_file()).unwrap();
    let old_policy_text = fs::read_to_string(paths.policy_file()).unwrap();
    let tx = ConfigPolicyTransaction {
        schema_version: TX_SCHEMA,
        phase: "config_written".into(),
        old_config: Some(old_config),
        old_policy: Some(old_policy_text),
        new_config: new_config.clone(),
        new_policy: new_policy_text,
    };
    write_transaction_journal(&transaction_path(&paths), &tx).unwrap();
    atomic_write(&paths.config_file(), new_config.as_bytes()).unwrap();

    // Policy load (daemon path) must recover first — never observe new cfg + old full_access.
    let pol = load_policy(&paths).unwrap();
    assert_eq!(pol.preset.as_deref(), Some("full_access"));
    assert!(!transaction_path(&paths).exists());
    let cfg = load_config(&paths).unwrap();
    assert_eq!(cfg.active_instance.as_deref(), Some("stable"));
}

#[test]
fn recovery_failure_preserves_journal_and_fails_closed() {
    let dir = tempdir().unwrap();
    let paths = OwnMeshPaths::for_base(dir.path());
    paths.ensure_layout().unwrap();

    let old_cfg_text = "schema_version = 1\nlang = \"en-US\"\n";
    let old_pol_text = "schema_version = 1\npreset = \"full_access\"\n";
    let new_cfg_text = "schema_version = 1\nlang = \"ja-JP\"\n";
    let new_pol_text = "schema_version = 1\npreset = \"recommended\"\n";
    atomic_write(&paths.config_file(), new_cfg_text.as_bytes()).unwrap();
    atomic_write(&paths.policy_file(), old_pol_text.as_bytes()).unwrap();

    let tx = ConfigPolicyTransaction {
        schema_version: TX_SCHEMA,
        phase: "config_written".into(),
        old_config: Some(old_cfg_text.into()),
        old_policy: Some(old_pol_text.into()),
        new_config: new_cfg_text.into(),
        new_policy: new_pol_text.into(),
    };
    let tx_path = transaction_path(&paths);
    write_transaction_journal(&tx_path, &tx).unwrap();

    // Fault-inject: make config path a non-empty directory so restore cannot rewrite it.
    fs::remove_file(paths.config_file()).unwrap();
    fs::create_dir(paths.config_file()).unwrap();
    fs::write(paths.config_file().join("blocker"), b"1").unwrap();

    let err = recover_config_policy_transaction(&paths).expect_err("must fail closed");
    let msg = err.to_string();
    assert!(
        msg.contains("journal preserved") || msg.contains("rollback failed"),
        "{msg}"
    );
    assert!(
        tx_path.is_file(),
        "journal must remain on disk after recovery failure"
    );

    // Production load paths must also refuse rather than consume the broken pair.
    let load_err = load_config(&paths).expect_err("load must fail closed");
    assert!(
        load_err.to_string().contains("journal preserved")
            || load_err.to_string().contains("rollback failed")
            || load_err.to_string().contains("Is a directory")
            || load_err.to_string().contains("directory"),
        "{load_err}"
    );
    assert!(
        tx_path.is_file(),
        "journal still preserved after load attempt"
    );
}

#[test]
fn concurrent_setup_is_serialized() {
    use std::sync::{Arc, Barrier};
    use std::thread;

    let dir = tempdir().unwrap();
    let base = dir.path().to_path_buf();
    let paths = OwnMeshPaths::for_base(&base);
    let initial = OwnMeshConfig {
        active_instance: Some("seed".into()),
        instances: vec![crate::schema::InstanceConfig {
            id: "seed".into(),
            base_url: "https://seed.example.test".into(),
            display_name: None,
        }],
        ..OwnMeshConfig::default()
    };
    let policy = PolicyFile {
        schema_version: 1,
        preset: Some("recommended".into()),
        delegate_remote_mcp: false,
        rules: Vec::new(),
    };
    save_config_and_policy_transactional(&paths, &initial, &policy).unwrap();

    const N: usize = 8;
    let barrier = Arc::new(Barrier::new(N));
    let mut handles = Vec::new();
    for i in 0..N {
        let base = base.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let paths = OwnMeshPaths::for_base(&base);
            let cfg = OwnMeshConfig {
                active_instance: Some(format!("w{i}")),
                instances: vec![crate::schema::InstanceConfig {
                    id: format!("w{i}"),
                    base_url: format!("https://w{i}.example.test"),
                    display_name: None,
                }],
                ..OwnMeshConfig::default()
            };
            let pol = PolicyFile {
                schema_version: 1,
                preset: Some(if i % 2 == 0 {
                    "recommended".into()
                } else {
                    "workspace_only".into()
                }),
                delegate_remote_mcp: false,
                rules: Vec::new(),
            };
            barrier.wait();
            save_config_and_policy_transactional(&paths, &cfg, &pol).expect("serialized setup");
        }));
    }
    for h in handles {
        h.join().expect("thread");
    }
    assert!(!transaction_path(&paths).exists());
    let cfg = load_config(&paths).unwrap();
    let id = cfg.active_instance.expect("active");
    assert!(id.starts_with('w'), "{id}");
    let pol = load_policy(&paths).unwrap();
    assert!(pol.preset.is_some());
    // Pair must be internally consistent: instance id matches a configured instance.
    assert!(cfg.instances.iter().any(|i| i.id == id));
}

#[test]
fn config_policy_transaction_policy_write_failure_rolls_back() {
    let dir = tempdir().unwrap();
    let paths = OwnMeshPaths::for_base(dir.path());
    let old_cfg = OwnMeshConfig {
        active_instance: Some("stable".into()),
        instances: vec![crate::schema::InstanceConfig {
            id: "stable".into(),
            base_url: "https://stable.example.test".into(),
            display_name: None,
        }],
        ..OwnMeshConfig::default()
    };
    let old_policy = PolicyFile {
        schema_version: 1,
        preset: Some("recommended".into()),
        delegate_remote_mcp: false,
        rules: Vec::new(),
    };
    save_config_and_policy_transactional(&paths, &old_cfg, &old_policy).unwrap();

    let new_cfg = OwnMeshConfig {
        active_instance: Some("broken".into()),
        instances: vec![crate::schema::InstanceConfig {
            id: "broken".into(),
            base_url: "https://broken.example.test".into(),
            display_name: None,
        }],
        ..OwnMeshConfig::default()
    };
    let new_policy = PolicyFile {
        schema_version: 1,
        preset: Some("workspace_only".into()),
        delegate_remote_mcp: false,
        rules: Vec::new(),
    };

    // Fault-inject policy destination as a non-empty directory so atomic_write fails.
    let policy_path = paths.policy_file();
    let policy_backup = dir.path().join("policy.saved");
    fs::rename(&policy_path, &policy_backup).unwrap();
    fs::create_dir(&policy_path).unwrap();
    fs::write(policy_path.join("blocker"), b"1").unwrap();

    let err = save_config_and_policy_transactional(&paths, &new_cfg, &new_policy);
    assert!(err.is_err(), "policy fault must fail the transaction");

    // Clean the blocker and restore path shape so we can inspect results.
    fs::remove_dir_all(&policy_path).unwrap();
    fs::rename(&policy_backup, &policy_path).unwrap();

    // Transaction helper should have restored config to old and left no journal.
    // (policy path was a directory during failure; restore writes old policy bytes back).
    recover_config_policy_transaction(&paths).unwrap();
    assert!(!transaction_path(&paths).exists());
    let cfg = load_config(&paths).unwrap();
    assert_eq!(
        cfg.active_instance.as_deref(),
        Some("stable"),
        "must not leave new config after policy failure"
    );
    let pol = load_policy(&paths).unwrap();
    assert_eq!(pol.preset.as_deref(), Some("recommended"));
}

#[test]
fn tx_lock_open_creates_without_truncating_existing_contents() {
    // Lock files use create + explicit truncate(false): an existing lock node
    // must keep its bytes (crash-safe journal lock semantics).
    let dir = tempdir().unwrap();
    let paths = OwnMeshPaths::for_base(dir.path());
    paths.ensure_layout().unwrap();
    let lock_path = transaction_lock_path(&paths);
    const MARKER: &[u8] = b"lock-marker-keep-me";
    fs::write(&lock_path, MARKER).unwrap();

    let guard = acquire_config_policy_tx_lock(&paths).unwrap();
    // On Windows the lock is opened with share_mode(0), so peer path reads are
    // denied while held; release first, then attest bytes were not truncated.
    drop(guard);
    assert_eq!(
        fs::read(&lock_path).unwrap(),
        MARKER,
        "open_tx_lock_file must not truncate existing lock contents"
    );

    // Second acquire/release still preserves the marker (create+truncate(false)).
    let guard = acquire_config_policy_tx_lock(&paths).unwrap();
    drop(guard);
    assert_eq!(fs::read(&lock_path).unwrap(), MARKER);
}

#[cfg(unix)]
fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[cfg(unix)]
#[test]
fn writes_are_owner_only_and_replace_permissive_files() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempdir().unwrap();
    let paths = OwnMeshPaths::for_base(dir.path());
    save_config(&paths, &OwnMeshConfig::default()).unwrap();
    save_policy(&paths, &PolicyFile::default()).unwrap();
    // A file left world-readable by an older writer is replaced by a 0600 one.
    for path in [paths.config_file(), paths.policy_file()] {
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    }
    let cfg = OwnMeshConfig {
        lang: "ja-JP".into(),
        ..OwnMeshConfig::default()
    };
    save_config(&paths, &cfg).unwrap();
    save_policy(&paths, &PolicyFile::default()).unwrap();

    for path in [
        paths.config_file(),
        paths.policy_file(),
        backup_path(&paths.config_file()),
        backup_path(&paths.policy_file()),
    ] {
        assert_eq!(mode_of(&path), 0o600, "{}", path.display());
    }

    let plain = dir.path().join("journal.json");
    atomic_write_without_backup(&plain, b"{}").unwrap();
    assert_eq!(mode_of(&plain), 0o600);

    let journal = transaction_path(&paths);
    let tx = ConfigPolicyTransaction {
        schema_version: TX_SCHEMA,
        phase: "prepared".into(),
        old_config: None,
        old_policy: None,
        new_config: String::new(),
        new_policy: String::new(),
    };
    write_transaction_journal(&journal, &tx).unwrap();
    assert_eq!(mode_of(&journal), 0o600);
}

#[cfg(unix)]
#[test]
fn tx_lock_permissions_are_tightened_through_the_open_handle() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempdir().unwrap();
    let paths = OwnMeshPaths::for_base(dir.path());
    paths.ensure_layout().unwrap();
    let lock_path = transaction_lock_path(&paths);
    fs::write(&lock_path, b"").unwrap();
    fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o666)).unwrap();
    let guard = acquire_config_policy_tx_lock(&paths).unwrap();
    assert_eq!(mode_of(&lock_path), 0o600);
    drop(guard);
}

#[test]
fn oversized_config_is_rejected() {
    let dir = tempdir().unwrap();
    let paths = OwnMeshPaths::for_base(dir.path());
    paths.ensure_layout().unwrap();
    let oversized = vec![b'#'; usize::try_from(MAX_CONFIG_FILE_BYTES).unwrap() + 1];
    fs::write(paths.config_file(), &oversized).unwrap();
    let err = load_config(&paths).unwrap_err();
    assert!(matches!(err, ConfigError::Validation { .. }), "{err}");
}

#[test]
fn oversized_policy_is_rejected() {
    let dir = tempdir().unwrap();
    let paths = OwnMeshPaths::for_base(dir.path());
    paths.ensure_layout().unwrap();
    let oversized = vec![b'#'; usize::try_from(MAX_CONFIG_FILE_BYTES).unwrap() + 1];
    fs::write(paths.policy_file(), &oversized).unwrap();
    let err = load_policy(&paths).unwrap_err();
    assert!(matches!(err, ConfigError::Validation { .. }), "{err}");
}

#[test]
fn oversized_journal_fails_closed_and_is_preserved() {
    let dir = tempdir().unwrap();
    let paths = OwnMeshPaths::for_base(dir.path());
    paths.ensure_layout().unwrap();
    let journal = transaction_path(&paths);
    let oversized = vec![b' '; usize::try_from(MAX_CONFIG_FILE_BYTES).unwrap() + 1];
    fs::write(&journal, &oversized).unwrap();
    let err = load_config(&paths).unwrap_err();
    assert!(matches!(err, ConfigError::Validation { .. }), "{err}");
    assert!(journal.exists(), "an unreadable journal must be preserved");
}

#[test]
fn oversized_documents_are_refused_before_writing() {
    let dir = tempdir().unwrap();
    let paths = OwnMeshPaths::for_base(dir.path());
    let cfg = OwnMeshConfig {
        lang: "x".repeat(usize::try_from(MAX_CONFIG_FILE_BYTES).unwrap()),
        ..OwnMeshConfig::default()
    };
    let err = save_config(&paths, &cfg).unwrap_err();
    assert!(matches!(err, ConfigError::Validation { .. }), "{err}");
    assert!(!paths.config_file().exists());
    let err =
        save_config_and_policy_transactional(&paths, &cfg, &PolicyFile::default()).unwrap_err();
    assert!(matches!(err, ConfigError::Validation { .. }), "{err}");
    assert!(!transaction_path(&paths).exists());
}
