//! Windows path-component equality (#416 P1), kept platform-neutral so the
//! rules are unit-tested on every CI host.
//!
//! NTFS and SMB compare names ordinally after a one-to-one uppercase mapping,
//! so `C:\Users\Bob\WS` and `c:\users\bob\ws` name the same directory, as do
//! `\\SERVER\Share` and `\\server\share`.

use std::ffi::OsStr;
use std::path::Prefix;

/// Ordinal comparison after simple (one-to-one) uppercasing. Non-UTF-8 names
/// fall back to exact comparison (fail closed: never a looser match).
pub(crate) fn names_equal_ignore_case(a: &OsStr, b: &OsStr) -> bool {
    match (a.to_str(), b.to_str()) {
        (Some(a), Some(b)) => a.chars().map(simple_upper).eq(b.chars().map(simple_upper)),
        _ => a == b,
    }
}

/// Windows has no multi-char case mapping (`ß` never becomes `SS`).
fn simple_upper(c: char) -> char {
    let mut upper = c.to_uppercase();
    match (upper.next(), upper.next()) {
        (Some(u), None) => u,
        _ => c,
    }
}

/// Verbatim (`\\?\`) and conventional spellings of the same disk or UNC share
/// are equal; UNC server and share names compare case-insensitively.
pub(crate) fn prefixes_equal(a: Prefix<'_>, b: Prefix<'_>) -> bool {
    match (conventional(a), conventional(b)) {
        (Prefix::UNC(server_a, share_a), Prefix::UNC(server_b, share_b)) => {
            names_equal_ignore_case(server_a, server_b) && names_equal_ignore_case(share_a, share_b)
        }
        (Prefix::Disk(a), Prefix::Disk(b)) => a.eq_ignore_ascii_case(&b),
        (a, b) => a == b,
    }
}

fn conventional(prefix: Prefix<'_>) -> Prefix<'_> {
    match prefix {
        Prefix::VerbatimDisk(disk) => Prefix::Disk(disk),
        Prefix::VerbatimUNC(server, share) => Prefix::UNC(server, share),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_compare_case_insensitively_with_simple_mapping() {
        let eq = |a: &str, b: &str| names_equal_ignore_case(OsStr::new(a), OsStr::new(b));
        assert!(eq("Workspace", "WORKSPACE"));
        assert!(eq("Ünïcode", "üNÏCODE"));
        assert!(!eq("straße", "STRASSE"), "no multi-char folding");
        assert!(!eq("ws", "ws2"));
        assert!(!eq("a", "b"));
    }

    #[test]
    fn unc_and_disk_prefixes_ignore_case_and_verbatim_spelling() {
        let unc = |s: &'static str, h: &'static str| Prefix::UNC(OsStr::new(s), OsStr::new(h));
        let verbatim = Prefix::VerbatimUNC(OsStr::new("server"), OsStr::new("SHARE"));
        assert!(prefixes_equal(unc("SERVER", "Share"), verbatim));
        assert!(!prefixes_equal(
            unc("server", "share"),
            unc("server", "other")
        ));
        assert!(prefixes_equal(
            Prefix::VerbatimDisk(b'c'),
            Prefix::Disk(b'C')
        ));
        assert!(!prefixes_equal(Prefix::Disk(b'C'), Prefix::Disk(b'D')));
        assert!(!prefixes_equal(Prefix::Disk(b'C'), unc("c", "share")));
    }
}
