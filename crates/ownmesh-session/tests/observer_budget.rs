#![forbid(unsafe_code)]

use ownmesh_session::{SessionKind, SessionManager, SessionState, MAX_OBSERVERS};

#[test]
fn observer_quota_never_prevents_controller_revocation() {
    let mut sessions = SessionManager::new();
    let id = sessions
        .open(SessionKind::Pty, "test", "owner", 0)
        .unwrap()
        .id;
    for n in 0..MAX_OBSERVERS {
        sessions
            .attach_observer(&id, format!("observer_{n}"), 0)
            .unwrap();
    }
    sessions.attach_observer(&id, "observer_0", 0).unwrap();
    assert!(sessions.attach_observer(&id, "overflow", 0).is_err());
    sessions
        .give_controller(&id, "owner", "observer_0", 0)
        .unwrap();
    let info = sessions.get(&id).unwrap();
    assert_eq!(info.observers.len(), MAX_OBSERVERS);
    assert!(info.observers.iter().any(|observer| observer == "owner"));
    assert!(!info
        .observers
        .iter()
        .any(|observer| observer == "observer_0"));

    sessions.release_controller(&id, "observer_0", 0).unwrap();
    let info = sessions.get(&id).unwrap();
    assert_eq!(info.state, SessionState::Detached);
    assert!(info.controller.is_none());
    assert_eq!(info.observers.len(), MAX_OBSERVERS);
    assert!(sessions.authorize_stdin(&id, "observer_0", 0).is_err());
}
