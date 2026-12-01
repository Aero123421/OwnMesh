use super::*;
use std::path::PathBuf;

#[test]
fn default_endpoint_is_platform_specific() {
    let ep = Endpoint::default_for(Path::new("/tmp/ownmesh-test"), IpcBus::Daemon);
    let text = ep.display();
    assert!(text.contains("daemon") || text.contains("ownmesh"));
    let _ = PathBuf::from(text);
}

#[test]
fn configured_daemon_uses_shared_platform_resolution() {
    let runtime = Path::new("runtime-root");
    #[cfg(unix)]
    assert_eq!(
        Endpoint::configured_daemon(runtime, Some("custom.sock")).unwrap(),
        Endpoint::UnixSocket(runtime.join("custom.sock"))
    );
    #[cfg(windows)]
    assert_eq!(
        Endpoint::configured_daemon(runtime, Some("pipe:custom")).unwrap(),
        Endpoint::NamedPipe(r"\\.\pipe\custom".into())
    );
    assert!(Endpoint::configured_daemon(runtime, Some("   ")).is_err());
}

#[test]
fn bus_tags_stay_injective() {
    let buses = [
        IpcBus::Daemon,
        IpcBus::SessionSupervisor,
        IpcBus::Privileged,
    ];
    for (i, a) in buses.iter().enumerate() {
        for b in &buses[i + 1..] {
            assert_ne!(a.short_tag(), b.short_tag());
            assert_ne!(a.suffix(), b.suffix());
        }
    }
}

#[cfg(unix)]
mod unix {
    use super::*;

    /// Runtime directory whose derived socket pathname exceeds `sun_path`.
    fn over_limit_runtime_dir() -> PathBuf {
        PathBuf::from(format!("/tmp/{}", "a".repeat(MAX_SOCKET_PATH_BYTES)))
    }

    #[test]
    fn platform_capacity_matches_sockaddr_un() {
        // Linux stores 108 bytes, macOS 104; one byte is the NUL terminator.
        assert!(
            (100..=110).contains(&Endpoint::unix_path_capacity()),
            "unexpected sun_path capacity {}",
            Endpoint::unix_path_capacity()
        );
    }

    #[test]
    fn endpoint_just_below_the_limit_is_used_verbatim() {
        let basename = format!("ownmesh-{}.sock", IpcBus::Daemon.suffix());
        // Longest runtime dir whose daemon socket still fits.
        let dir_len = MAX_SOCKET_PATH_BYTES - basename.len() - 1;
        let runtime = PathBuf::from(format!("/{}", "a".repeat(dir_len - 1)));
        let endpoint = Endpoint::default_for(&runtime, IpcBus::Daemon);
        assert_eq!(endpoint, Endpoint::UnixSocket(runtime.join(&basename)));
        endpoint.ensure_bindable().unwrap();
    }

    #[test]
    fn endpoint_above_the_limit_falls_back_to_a_bindable_path() {
        for bus in [
            IpcBus::Daemon,
            IpcBus::SessionSupervisor,
            IpcBus::Privileged,
        ] {
            let endpoint = Endpoint::default_for(&over_limit_runtime_dir(), bus);
            let Endpoint::UnixSocket(path) = &endpoint else {
                panic!("expected a unix socket endpoint");
            };
            assert!(path.starts_with(short_socket_root()));
            endpoint.ensure_bindable().unwrap();
        }
    }

    #[test]
    fn session_supervisor_basename_reaches_the_limit_first() {
        let basename = format!("ownmesh-{}.sock", IpcBus::SessionSupervisor.suffix());
        let dir_len = MAX_SOCKET_PATH_BYTES - basename.len() + 1;
        let runtime = PathBuf::from(format!("/{}", "a".repeat(dir_len - 1)));
        // The daemon bus still fits at this length; the supervisor does not.
        assert!(!matches!(
            Endpoint::default_for(&runtime, IpcBus::SessionSupervisor),
            Endpoint::UnixSocket(ref p) if p.starts_with(&runtime)
        ));
        Endpoint::default_for(&runtime, IpcBus::Daemon)
            .ensure_bindable()
            .unwrap();
    }

    #[test]
    fn listener_and_client_derive_the_same_fallback() {
        let runtime = over_limit_runtime_dir();
        assert_eq!(
            Endpoint::default_for(&runtime, IpcBus::Daemon),
            Endpoint::default_for(&runtime, IpcBus::Daemon)
        );
    }

    #[test]
    fn distinct_long_runtime_dirs_stay_isolated() {
        let mut seen = std::collections::HashSet::new();
        for i in 0..512 {
            let runtime = PathBuf::from(format!("/tmp/{}{i}", "b".repeat(MAX_SOCKET_PATH_BYTES)));
            let endpoint = Endpoint::default_for(&runtime, IpcBus::Daemon);
            endpoint.ensure_bindable().unwrap();
            assert!(seen.insert(endpoint.display()), "duplicate endpoint at {i}");
        }
    }

    #[test]
    fn buses_do_not_collide_under_the_fallback() {
        let runtime = over_limit_runtime_dir();
        let daemon = Endpoint::default_for(&runtime, IpcBus::Daemon);
        let supervisor = Endpoint::default_for(&runtime, IpcBus::SessionSupervisor);
        let privileged = Endpoint::default_for(&runtime, IpcBus::Privileged);
        assert_ne!(daemon, supervisor);
        assert_ne!(daemon, privileged);
        assert_ne!(supervisor, privileged);
    }

    #[test]
    fn non_utf8_runtime_bytes_are_measured_as_encoded_bytes() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let mut bytes = b"/tmp/".to_vec();
        bytes.extend(std::iter::repeat_n(0xff_u8, MAX_SOCKET_PATH_BYTES));
        let runtime = PathBuf::from(OsString::from_vec(bytes));
        let endpoint = Endpoint::default_for(&runtime, IpcBus::Daemon);
        endpoint.ensure_bindable().unwrap();
        let Endpoint::UnixSocket(path) = &endpoint else {
            panic!("expected a unix socket endpoint");
        };
        assert!(path.starts_with(short_socket_root()));
    }

    #[test]
    fn configured_absolute_path_over_the_limit_is_rejected_with_the_reduction() {
        let long = format!("/tmp/{}.sock", "c".repeat(MAX_SOCKET_PATH_BYTES));
        let err = Endpoint::configured_daemon(Path::new("/tmp"), Some(&long)).unwrap_err();
        let message = err.to_string();
        assert!(message.contains("shorten it by"), "{message}");
        assert!(
            message.contains(&MAX_SOCKET_PATH_BYTES.to_string()),
            "{message}"
        );
    }

    #[test]
    fn configured_relative_path_over_the_limit_is_rejected() {
        let runtime = over_limit_runtime_dir();
        assert!(Endpoint::configured_daemon(&runtime, Some("custom.sock")).is_err());
    }
}

#[cfg(windows)]
mod windows {
    use super::*;

    #[test]
    fn punctuation_differences_do_not_collide() {
        assert_ne!(
            Endpoint::default_for(Path::new(r"C:\OwnMesh\instances\a-b\run"), IpcBus::Daemon),
            Endpoint::default_for(Path::new(r"C:\OwnMesh\instances\ab\run"), IpcBus::Daemon)
        );
    }

    #[test]
    fn paths_differing_after_forty_characters_do_not_collide() {
        let prefix = r"C:\OwnMesh\instances\averylongcommonprefixsegment\run";
        assert_ne!(
            Endpoint::default_for(&PathBuf::from(format!(r"{prefix}\alpha")), IpcBus::Daemon),
            Endpoint::default_for(&PathBuf::from(format!(r"{prefix}\bravo")), IpcBus::Daemon)
        );
    }

    #[test]
    fn equivalent_spellings_resolve_to_the_same_endpoint() {
        let canonical = Endpoint::default_for(Path::new(r"C:\OwnMesh\run"), IpcBus::Daemon);
        for spelling in [
            r"c:\ownmesh\run",
            r"C:/OwnMesh/run",
            r"C:\OwnMesh\\run\",
            r"\\?\C:\OwnMesh\run",
        ] {
            assert_eq!(
                Endpoint::default_for(Path::new(spelling), IpcBus::Daemon),
                canonical,
                "spelling {spelling} did not normalize"
            );
        }
        assert_eq!(
            Endpoint::default_for(Path::new(r"C:\Équipe\run"), IpcBus::Daemon),
            Endpoint::default_for(Path::new(r"C:\équipe\run"), IpcBus::Daemon),
            "Unicode case pairs must resolve to the same Windows pipe"
        );
    }

    #[test]
    fn buses_remain_distinct() {
        let runtime = Path::new(r"C:\OwnMesh\run");
        assert_ne!(
            Endpoint::default_for(runtime, IpcBus::Daemon),
            Endpoint::default_for(runtime, IpcBus::SessionSupervisor)
        );
        assert_ne!(
            Endpoint::default_for(runtime, IpcBus::SessionSupervisor),
            Endpoint::default_for(runtime, IpcBus::Privileged)
        );
    }

    #[test]
    fn generated_temp_paths_have_no_duplicate_endpoint() {
        let mut seen = std::collections::HashSet::new();
        for i in 0..512 {
            let runtime = PathBuf::from(format!(
                r"C:\Users\runner\AppData\Local\Temp\ownmesh-{i}\run"
            ));
            let endpoint = Endpoint::default_for(&runtime, IpcBus::Daemon);
            assert!(seen.insert(endpoint.display()), "duplicate endpoint at {i}");
        }
    }

    #[test]
    fn digest_endpoint_differs_from_the_legacy_name() {
        let runtime = Path::new(r"C:\OwnMesh\run");
        assert_ne!(
            Endpoint::default_for(runtime, IpcBus::Daemon),
            Endpoint::legacy_default_for(runtime, IpcBus::Daemon)
        );
    }

    #[test]
    fn pipe_name_stays_within_the_windows_limit() {
        let runtime = PathBuf::from(format!(r"C:\{}\run", "d".repeat(400)));
        let Endpoint::NamedPipe(name) = Endpoint::default_for(&runtime, IpcBus::SessionSupervisor)
        else {
            panic!("expected a named pipe endpoint");
        };
        assert!(name.len() < 256, "pipe name too long: {}", name.len());
    }
}
