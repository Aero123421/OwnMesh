//! Explicit, user-initiated control-plane requests (device inventory).
//!
//! Refreshes are serialized behind one mutex and the access token is cached
//! for its lifetime, so concurrent views can never replay one refresh token.
//! When the server rotates the refresh token, the new one is persisted
//! before the access token is used (#333); a failed save is reported, and
//! the rotated token is kept in memory so this session keeps working.
//! Tokens never enter status text or logs.

use super::parse;
use crate::model::{DeviceMeta, DeviceRow};
use crate::state::{Fault, FaultKind};
use ownmesh_config::{validate_control_plane_base_url, OwnMeshPaths};
use ownmesh_identity::{
    load_human_refresh_token, store_human_refresh_token, PreferredSecretStore, SecretStore,
    SecretString, DEFAULT_KEYCHAIN_SERVICE,
};
use serde::Deserialize;
use std::fmt::Write as _;
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::Mutex;

const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const ACCESS_MARGIN: Duration = Duration::from_secs(30);
const MAX_ACCESS_SECS: u64 = 3_600;

/// What cached credentials belong to. Any change (another server, another
/// client, or a rewritten `auth_session.json` after `ownmesh login`) drops
/// the cache, so a token is never sent to a server it was not issued by and
/// a superseded refresh token is never replayed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionKey {
    pub issuer: String,
    pub client_id: String,
    pub session_modified: Option<SystemTime>,
}

/// Cached credentials for this TUI process.
#[derive(Default)]
pub struct CloudSession {
    key: Option<SessionKey>,
    access: Option<(String, Instant)>,
    /// Rotated refresh token that could not be persisted.
    unsaved_refresh: Option<SecretString>,
}

impl CloudSession {
    /// Keep the cache only if it was built for `key`.
    pub fn bind(&mut self, key: SessionKey) {
        if self.key.as_ref() != Some(&key) {
            *self = Self {
                key: Some(key),
                ..Self::default()
            };
        }
    }

    fn cached_access(&self, now: Instant) -> Option<String> {
        self.access
            .as_ref()
            .filter(|(_, until)| *until > now)
            .map(|(token, _)| token.clone())
    }
}

/// When a token valid for `expires_in` seconds should be refreshed. Remote
/// values are clamped so a hostile lifetime can neither overflow nor pin a
/// token for long.
#[must_use]
pub fn access_deadline(now: Instant, expires_in: Option<u64>) -> Instant {
    let lifetime = Duration::from_secs(expires_in.unwrap_or(300).min(MAX_ACCESS_SECS));
    now.checked_add(lifetime.saturating_sub(ACCESS_MARGIN))
        .unwrap_or(now)
}

/// Shared, refresh-serializing session.
pub type SharedSession = Mutex<CloudSession>;

#[derive(Deserialize)]
struct SessionFile {
    #[serde(default)]
    issuer: String,
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    has_refresh_token: bool,
}

#[derive(Deserialize)]
struct TokenResponse {
    #[serde(default)]
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
}

/// Result of persisting a token response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rotation {
    Unchanged,
    Saved,
    SaveFailed,
}

/// Persist a rotated refresh token. Called before the new access token is
/// used, so a crash afterwards cannot strand the account (#333).
pub fn persist_rotation(store: &dyn SecretStore, old: &str, new: Option<&str>) -> Rotation {
    match new.filter(|token| !token.is_empty() && *token != old) {
        None => Rotation::Unchanged,
        Some(token) => match store_human_refresh_token(store, &SecretString::new(token)) {
            Ok(()) => Rotation::Saved,
            Err(_) => Rotation::SaveFailed,
        },
    }
}

fn other(detail: &str) -> Fault {
    Fault::new(FaultKind::Other, detail)
}

/// Fetch the device inventory. Call only from an explicit user action.
///
/// # Errors
///
/// Returns a classified fault; token material never appears in it.
pub async fn fetch_devices(
    paths: &OwnMeshPaths,
    shared: &SharedSession,
) -> Result<(Vec<DeviceRow>, DeviceMeta), Fault> {
    let session_path = paths.state_dir.join("auth_session.json");
    let raw = std::fs::read_to_string(&session_path)
        .map_err(|_| Fault::bare(FaultKind::SignInRequired))?;
    let session_modified = std::fs::metadata(&session_path)
        .and_then(|meta| meta.modified())
        .ok();
    let file: SessionFile =
        serde_json::from_str(&raw).map_err(|_| other("auth session metadata is unreadable"))?;
    if !file.has_refresh_token {
        return Err(Fault::bare(FaultKind::SignInRequired));
    }
    let issuer = validate_control_plane_base_url(file.issuer.trim())
        .map_err(|err| other(&format!("issuer: {err}")))?;
    let client_id = match file.client_id.trim() {
        "" => "client_ownmesh_cli",
        id => id,
    };
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|_| other("cannot build HTTP client"))?;
    let mut session = shared.lock().await;
    session.bind(SessionKey {
        issuer: issuer.clone(),
        client_id: client_id.to_owned(),
        session_modified,
    });
    let mut meta = DeviceMeta::default();
    let access = if let Some(token) = session.cached_access(Instant::now()) {
        token
    } else {
        let (token, rotation) = refresh(paths, &http, &issuer, client_id, &mut session).await?;
        meta.token_not_saved = rotation == Rotation::SaveFailed;
        token
    };
    meta.token_not_saved |= session.unsaved_refresh.is_some();
    let response = http
        .get(format!("{issuer}/v1/devices"))
        .bearer_auth(&access)
        .send()
        .await
        .map_err(|_| other("control plane is unreachable"))?;
    let status = response.status();
    if status == reqwest::StatusCode::UNAUTHORIZED {
        session.access = None;
        return Err(Fault::bare(FaultKind::LoginRejected));
    }
    if !status.is_success() {
        return Err(other(&format!(
            "device list returned HTTP {}",
            status.as_u16()
        )));
    }
    let body = read_bounded(response).await?;
    let value: serde_json::Value =
        serde_json::from_slice(&body).map_err(|_| other("device list is not JSON"))?;
    let (rows, parsed) = parse::devices(&value)?;
    meta.truncated = parsed.truncated;
    Ok((rows, meta))
}

async fn refresh(
    paths: &OwnMeshPaths,
    http: &reqwest::Client,
    issuer: &str,
    client_id: &str,
    session: &mut CloudSession,
) -> Result<(String, Rotation), Fault> {
    let store = PreferredSecretStore::open(DEFAULT_KEYCHAIN_SERVICE, paths.keystore_dir())
        .map_err(|_| other("cannot open the secret store"))?;
    let refresh = match session.unsaved_refresh.clone() {
        Some(token) => token,
        None => load_human_refresh_token(&store)
            .map_err(|_| other("cannot read the saved login"))?
            .ok_or_else(|| Fault::bare(FaultKind::SignInRequired))?,
    };
    let response = http
        .post(format!("{issuer}/oauth/token"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh.expose()),
            ("client_id", client_id),
        ]))
        .send()
        .await
        .map_err(|_| other("token endpoint is unreachable"))?;
    let status = response.status();
    if status.is_redirection() {
        return Err(other("token endpoint refused an HTTP redirect"));
    }
    if status.is_client_error() {
        return Err(Fault::bare(FaultKind::LoginRejected));
    }
    if !status.is_success() {
        return Err(other(&format!(
            "token endpoint returned HTTP {}",
            status.as_u16()
        )));
    }
    let body = read_bounded(response).await?;
    let tokens: TokenResponse =
        serde_json::from_slice(&body).map_err(|_| other("token response is not JSON"))?;
    if tokens.access_token.is_empty() {
        return Err(Fault::bare(FaultKind::LoginRejected));
    }
    let rotation = persist_rotation(&store, refresh.expose(), tokens.refresh_token.as_deref());
    session.unsaved_refresh = match (rotation, tokens.refresh_token) {
        (Rotation::SaveFailed, Some(token)) => Some(SecretString::new(token)),
        (Rotation::Saved, _) => None,
        (_, _) => session.unsaved_refresh.take(),
    };
    let until = access_deadline(Instant::now(), tokens.expires_in);
    session.access = Some((tokens.access_token.clone(), until));
    Ok((tokens.access_token, rotation))
}

fn form(pairs: &[(&str, &str)]) -> String {
    let mut out = String::new();
    for (index, (key, value)) in pairs.iter().enumerate() {
        if index > 0 {
            out.push('&');
        }
        encode_into(&mut out, key);
        out.push('=');
        encode_into(&mut out, value);
    }
    out
}

fn encode_into(out: &mut String, text: &str) {
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
}

async fn read_bounded(mut response: reqwest::Response) -> Result<Vec<u8>, Fault> {
    let too_big = || other("control plane response is too large");
    if response
        .content_length()
        .is_some_and(|n| n > MAX_RESPONSE_BYTES as u64)
    {
        return Err(too_big());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| other("control plane response was cut off"))?
    {
        if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
            return Err(too_big());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ownmesh_identity::{
        IdentityError, IdentityResult, MemorySecretStore, SecretBytes, SecretPurpose,
    };

    struct FailingStore;

    impl SecretStore for FailingStore {
        fn store(&self, _: SecretPurpose, _: &SecretBytes) -> IdentityResult<()> {
            Err(IdentityError::Keystore("locked".into()))
        }
        fn load(&self, _: SecretPurpose) -> IdentityResult<Option<SecretBytes>> {
            Ok(None)
        }
        fn delete(&self, _: SecretPurpose) -> IdentityResult<()> {
            Ok(())
        }
        fn backend_name(&self) -> &'static str {
            "failing"
        }
    }

    #[test]
    fn rotated_refresh_token_is_persisted() {
        let store = MemorySecretStore::default();
        store_human_refresh_token(&store, &SecretString::new("rt_old")).unwrap();
        assert_eq!(
            persist_rotation(&store, "rt_old", Some("rt_new")),
            Rotation::Saved
        );
        let saved = load_human_refresh_token(&store).unwrap().unwrap();
        assert_eq!(
            saved.expose(),
            "rt_new",
            "#333: the rotated token must replace the old one"
        );
    }

    #[test]
    fn unrotated_or_missing_tokens_leave_the_store_alone() {
        let store = MemorySecretStore::default();
        store_human_refresh_token(&store, &SecretString::new("rt_same")).unwrap();
        assert_eq!(
            persist_rotation(&store, "rt_same", Some("rt_same")),
            Rotation::Unchanged
        );
        assert_eq!(
            persist_rotation(&store, "rt_same", None),
            Rotation::Unchanged
        );
        assert_eq!(
            persist_rotation(&store, "rt_same", Some("")),
            Rotation::Unchanged
        );
        assert_eq!(
            load_human_refresh_token(&store).unwrap().unwrap().expose(),
            "rt_same"
        );
    }

    #[test]
    fn failed_persistence_is_reported_not_swallowed() {
        assert_eq!(
            persist_rotation(&FailingStore, "rt_old", Some("rt_new")),
            Rotation::SaveFailed
        );
    }

    fn key(issuer: &str) -> SessionKey {
        SessionKey {
            issuer: issuer.into(),
            client_id: "client_ownmesh_cli".into(),
            session_modified: None,
        }
    }

    #[test]
    fn cached_tokens_never_cross_servers_or_logins() {
        let now = Instant::now();
        let mut session = CloudSession::default();
        session.bind(key("https://a.example.test"));
        session.access = Some(("at_a".into(), now + Duration::from_secs(60)));
        session.unsaved_refresh = Some(SecretString::new("rt_a"));
        session.bind(key("https://a.example.test"));
        assert_eq!(session.cached_access(now).as_deref(), Some("at_a"));
        session.bind(key("https://b.example.test"));
        assert_eq!(
            session.cached_access(now),
            None,
            "A's token must not reach B"
        );
        assert!(session.unsaved_refresh.is_none());
        session.access = Some(("at_b".into(), now + Duration::from_secs(60)));
        let mut relogged = key("https://b.example.test");
        relogged.session_modified = Some(SystemTime::UNIX_EPOCH);
        session.bind(relogged);
        assert_eq!(
            session.cached_access(now),
            None,
            "a new login drops the cache"
        );
    }

    #[test]
    fn hostile_lifetimes_neither_overflow_nor_linger() {
        let now = Instant::now();
        let capped = access_deadline(now, Some(u64::MAX));
        assert!(capped <= now + Duration::from_secs(MAX_ACCESS_SECS));
        assert_eq!(access_deadline(now, Some(0)), now);
        assert!(access_deadline(now, None) > now);
    }

    #[test]
    fn form_encoding_escapes_reserved_bytes() {
        assert_eq!(form(&[("a b", "x&y=z")]), "a%20b=x%26y%3Dz");
    }

    #[tokio::test]
    async fn missing_login_is_sign_in_required_without_network() {
        let dir = tempfile::tempdir().unwrap();
        let paths = OwnMeshPaths::for_base(dir.path());
        let shared = SharedSession::default();
        let fault = fetch_devices(&paths, &shared).await.unwrap_err();
        assert_eq!(fault.kind, FaultKind::SignInRequired);
    }
}
