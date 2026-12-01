//! Lock-screen-safe notification content and the approval click URL.
//!
//! A desktop notification is visible on a locked screen and to anyone near the
//! display. Content is therefore built from a closed template: a fixed title,
//! the device label, and an operation-id prefix. Command arguments, file
//! paths, and secrets are not inputs to this module, so they cannot leak.

use ownmesh_client::SanitizedLine;
use url::Url;

/// Fixed notification title.
pub const NOTIFICATION_TITLE: &str = "OwnMesh approval requested";
/// Characters of the operation id shown in the body.
const OPERATION_PREFIX_CHARS: usize = 12;
const MAX_DEVICE_LABEL_BYTES: usize = 64;
const MAX_OPERATION_ID_BYTES: usize = 128;
const MAX_ISSUER_BYTES: usize = 2048;

/// Why a notice or URL was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ContentError {
    /// The issuer is not an acceptable HTTPS (or loopback HTTP) origin.
    #[error("invalid issuer URL: {0}")]
    Issuer(&'static str),
    /// The operation id is empty, too long, or has unexpected characters.
    #[error("invalid operation id")]
    OperationId,
}

/// Validate `operation_id`: 1..=128 bytes of `[A-Za-z0-9._:-]`, not starting
/// with `-` (backends pass it to helpers such as `notify-send` as an argument,
/// where a leading dash would read as an option; #404 P1).
///
/// # Errors
///
/// Returns [`ContentError::OperationId`] otherwise.
pub fn validate_operation_id(operation_id: &str) -> Result<(), ContentError> {
    let ok = !operation_id.is_empty()
        && !operation_id.starts_with('-')
        && operation_id.len() <= MAX_OPERATION_ID_BYTES
        && operation_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(ContentError::OperationId)
    }
}

/// Build `{issuer}/approve?operation_id={operation_id}`.
///
/// The issuer must be `https://`, or `http://` only for `127.0.0.1` and
/// `localhost` (local development). Control characters, whitespace, userinfo,
/// query, and fragment are refused; the operation id is percent-encoded.
///
/// # Errors
///
/// Returns [`ContentError`] when either input is rejected.
pub fn approval_click_url(issuer: &str, operation_id: &str) -> Result<String, ContentError> {
    validate_operation_id(operation_id)?;
    if issuer.is_empty() || issuer.len() > MAX_ISSUER_BYTES {
        return Err(ContentError::Issuer("empty or too long"));
    }
    if issuer.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(ContentError::Issuer(
            "contains control or whitespace characters",
        ));
    }
    let mut url = Url::parse(issuer).map_err(|_| ContentError::Issuer("not a URL"))?;
    let host = url.host_str().unwrap_or_default().to_owned();
    match url.scheme() {
        "https" if !host.is_empty() => {}
        "http" if host == "127.0.0.1" || host == "localhost" => {}
        _ => {
            return Err(ContentError::Issuer(
                "must be https (http only for loopback)",
            ))
        }
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ContentError::Issuer("must not carry userinfo"));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(ContentError::Issuer("must not carry a query or fragment"));
    }
    let base_path = url.path().trim_end_matches('/').to_owned();
    url.set_path(&format!("{base_path}/approve"));
    url.query_pairs_mut()
        .append_pair("operation_id", operation_id);
    Ok(url.into())
}

/// One approval to announce. Carries only what the template needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalNotice {
    /// Operation awaiting approval (deduplication and dismissal key).
    pub operation_id: String,
    /// Human device label, sanitized and clipped when rendered.
    pub device_label: String,
    /// Validated click URL, when an issuer is configured.
    pub click_url: Option<String>,
    /// Unix seconds after which the approval can no longer be granted.
    pub expires_at_unix: Option<i64>,
}

impl ApprovalNotice {
    /// Build a notice, attaching a click URL when `issuer` validates.
    ///
    /// # Errors
    ///
    /// Returns [`ContentError::OperationId`] for an unusable operation id.
    /// An invalid issuer only drops the click URL: the notice still informs.
    pub fn new(
        operation_id: &str,
        device_label: &str,
        issuer: Option<&str>,
        expires_at_unix: Option<i64>,
    ) -> Result<Self, ContentError> {
        validate_operation_id(operation_id)?;
        let click_url = issuer.and_then(|issuer| approval_click_url(issuer, operation_id).ok());
        Ok(Self {
            operation_id: operation_id.to_owned(),
            device_label: device_label.to_owned(),
            click_url,
            expires_at_unix,
        })
    }

    /// Render the lock-screen-safe title/body.
    #[must_use]
    pub fn content(&self) -> NotificationContent {
        let label = SanitizedLine::new(self.device_label.trim(), MAX_DEVICE_LABEL_BYTES);
        let device = if label.as_str().trim().is_empty() {
            "this device"
        } else {
            label.as_str()
        };
        let prefix: String = self
            .operation_id
            .chars()
            .take(OPERATION_PREFIX_CHARS)
            .collect();
        NotificationContent {
            tag: self.operation_id.clone(),
            title: NOTIFICATION_TITLE.to_owned(),
            body: format!("Approval requested on {device} (operation {prefix})"),
            click_url: self.click_url.clone(),
        }
    }
}

/// Rendered, backend-agnostic notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationContent {
    /// Stable identifier (the validated operation id) for replace/dismiss.
    pub tag: String,
    /// Fixed title.
    pub title: String,
    /// Generic body: device label plus operation-id prefix.
    pub body: String,
    /// Validated approval URL opened on click (when supported).
    pub click_url: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_https_and_loopback_click_urls() {
        assert_eq!(
            approval_click_url("https://cp.example.test", "op_1").unwrap(),
            "https://cp.example.test/approve?operation_id=op_1"
        );
        assert_eq!(
            approval_click_url("https://cp.example.test/base/", "op_1").unwrap(),
            "https://cp.example.test/base/approve?operation_id=op_1"
        );
        assert_eq!(
            approval_click_url("http://127.0.0.1:8787", "op_1").unwrap(),
            "http://127.0.0.1:8787/approve?operation_id=op_1"
        );
        assert!(approval_click_url("http://localhost:8787", "op_1").is_ok());
    }

    #[test]
    fn rejects_unsafe_issuers() {
        for bad in [
            "http://cp.example.test",
            "http://127.0.0.2",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "https://user:pw@cp.example.test",
            "https://cp.example.test/?x=1",
            "https://cp.example.test/#f",
            "https://cp.example.test\r\nX: y",
            "https://cp.example.test /a",
            "",
        ] {
            assert!(approval_click_url(bad, "op_1").is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn operation_id_is_validated_and_never_injects_query() {
        for bad in [
            "",
            "op 1",
            "op&x=1",
            "op\n1",
            "op/1",
            "-op",
            "--help",
            &"a".repeat(129),
        ] {
            assert!(
                approval_click_url("https://cp.test", bad).is_err(),
                "{bad:?}"
            );
        }
        let url = approval_click_url("https://cp.test", "op:1.2-x_y").unwrap();
        assert_eq!(url, "https://cp.test/approve?operation_id=op%3A1.2-x_y");
    }

    #[test]
    fn content_is_generic_and_sanitized() {
        let notice = ApprovalNotice::new(
            "op_0123456789abcdef",
            "lap\u{1b}]52;c;AAAA\u{07}top\u{202E}",
            Some("https://cp.test"),
            None,
        )
        .unwrap();
        let content = notice.content();
        assert_eq!(content.title, NOTIFICATION_TITLE);
        assert_eq!(
            content.body,
            "Approval requested on laptop (operation op_012345678)"
        );
        assert_eq!(
            content.click_url.as_deref(),
            Some("https://cp.test/approve?operation_id=op_0123456789abcdef")
        );
    }

    #[test]
    fn invalid_issuer_drops_only_the_url() {
        let notice = ApprovalNotice::new("op_1", "", Some("http://evil.test"), None).unwrap();
        assert!(notice.click_url.is_none());
        assert!(notice.content().body.contains("this device"));
    }
}
