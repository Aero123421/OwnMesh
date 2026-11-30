//! Windows toast descriptor: declarative, XML-escaped, protocol activation.
//!
//! The toast is described as `ToastGeneric` XML whose click launches the
//! validated approval URL through protocol activation. Every text field and
//! attribute is XML-escaped, and the launch URL is re-validated here, so no
//! field can inject markup or a different activation target.
//!
//! Dispatching a toast needs `WinRT` and a registered `AppUserModelID`; this
//! build does not register one, so the Windows backend reports itself
//! unavailable ([`DISPATCH_UNAVAILABLE`]) rather than pretending to notify.

use crate::content::NotificationContent;
use url::Url;

/// Honest reason reported by the Windows backend.
pub const DISPATCH_UNAVAILABLE: &str =
    "Windows toast dispatch requires a registered AppUserModelID, which this build does not install";

/// Escape `text` for XML element content and double-quoted attributes.
#[must_use]
pub fn xml_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// True when `url` is safe as a protocol-activation launch target: https (or
/// loopback http) with no userinfo and no fragment.
fn launch_url_ok(url: &str) -> bool {
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    Url::parse(url).is_ok_and(|parsed| {
        let host_ok = match parsed.scheme() {
            "https" => parsed.host_str().is_some(),
            "http" => matches!(parsed.host_str(), Some("127.0.0.1" | "localhost")),
            _ => false,
        };
        host_ok
            && parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.fragment().is_none()
    })
}

/// Build the toast XML for `content`.
///
/// A click URL that fails validation is omitted (the toast still informs).
#[must_use]
pub fn toast_xml(content: &NotificationContent) -> String {
    let launch = content
        .click_url
        .as_deref()
        .filter(|url| launch_url_ok(url))
        .map(|url| {
            format!(
                " activationType=\"protocol\" launch=\"{}\"",
                xml_escape(url)
            )
        })
        .unwrap_or_default();
    format!(
        "<toast{launch} scenario=\"reminder\"><visual><binding template=\"ToastGeneric\"><text>{}</text><text>{}</text></binding></visual></toast>",
        xml_escape(&content.title),
        xml_escape(&content.body)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn content(body: &str, url: Option<&str>) -> NotificationContent {
        NotificationContent {
            tag: "op_1".into(),
            title: "OwnMesh approval requested".into(),
            body: body.into(),
            click_url: url.map(str::to_owned),
        }
    }

    #[test]
    fn fields_are_escaped_and_url_is_protocol_activated() {
        let xml = toast_xml(&content(
            "on <b>\"x\"</b> & 'y'",
            Some("https://cp.test/approve?operation_id=op_1&x=2"),
        ));
        assert_eq!(
            xml,
            "<toast activationType=\"protocol\" launch=\"https://cp.test/approve?operation_id=op_1&amp;x=2\" scenario=\"reminder\"><visual><binding template=\"ToastGeneric\"><text>OwnMesh approval requested</text><text>on &lt;b&gt;&quot;x&quot;&lt;/b&gt; &amp; &apos;y&apos;</text></binding></visual></toast>"
        );
    }

    #[test]
    fn unsafe_launch_targets_are_dropped() {
        for bad in [
            "ms-settings:privacy",
            "file:///C:/Windows/System32/calc.exe",
            "http://evil.test/approve",
            "https://cp.test/a\"b onload=\"x",
            "https://cp.test/\r\n",
            "https://user@cp.test/approve",
            "https://user:pw@cp.test/approve",
            "https://:pw@cp.test/approve",
            "http://user@127.0.0.1/approve",
            "https://cp.test/approve#frag",
            "https://cp.test/approve#",
        ] {
            let xml = toast_xml(&content("b", Some(bad)));
            assert!(!xml.contains("launch="), "kept {bad:?}: {xml}");
        }
    }

    #[test]
    fn control_characters_are_removed() {
        assert_eq!(xml_escape("a\u{0}b\u{1b}c"), "abc");
    }
}
