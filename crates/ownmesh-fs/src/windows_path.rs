use crate::windows_names::{names_equal_ignore_case, prefixes_equal};
use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf, Prefix};

pub(super) fn valid_component(name: &OsStr) -> bool {
    let units: Vec<_> = name.encode_wide().collect();
    if units.contains(&u16::from(b':'))
        || units
            .last()
            .is_some_and(|&c| c == u16::from(b'.') || c == u16::from(b' '))
    {
        return false;
    }
    // DOS devices are reserved even with an extension (and with spaces before
    // that extension). Include the superscript digits Windows also recognizes.
    let stem = name
        .as_encoded_bytes()
        .split(|&b| b == b'.')
        .next()
        .unwrap_or_default();
    let stem = stem.trim_ascii_end().to_ascii_uppercase();
    if matches!(
        stem.as_slice(),
        b"CON" | b"PRN" | b"AUX" | b"NUL" | b"CONIN$" | b"CONOUT$"
    ) {
        return false;
    }
    let Some(port) = stem
        .strip_prefix(b"COM")
        .or_else(|| stem.strip_prefix(b"LPT"))
    else {
        return true;
    };
    !matches!(
        std::str::from_utf8(port),
        Ok("1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³")
    )
}

pub(super) fn strip_extended_prefix(path: PathBuf) -> PathBuf {
    let mut components = path.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return path;
    };
    let (skip, prepend_unc) = match prefix.kind() {
        Prefix::VerbatimUNC(..) => (8, true),
        Prefix::VerbatimDisk(_) => (4, false),
        _ => return path,
    };
    // Don't turn a verbatim-only name into a different Win32 path.
    if components.any(|c| match c {
        Component::Normal(name) => {
            !valid_component(name) || name.as_encoded_bytes().contains(&b'/')
        }
        Component::RootDir => false,
        _ => true,
    }) {
        return path;
    }
    let units: Vec<_> = path.as_os_str().encode_wide().collect();
    let initial = if prepend_unc {
        &[u16::from(b'\\'); 2][..]
    } else {
        &[]
    };
    // MAX_PATH includes the terminating NUL.
    if units.len() - skip + initial.len() >= 260 {
        return path;
    }
    let short: Vec<_> = initial
        .iter()
        .copied()
        .chain(units[skip..].iter().copied())
        .collect();
    PathBuf::from(OsString::from_wide(&short))
}

/// Compare short and long DOS/UNC spellings, case-insensitively as NTFS/SMB
/// do, without changing the path used for I/O.
pub(super) fn strip_root<'a>(path: &'a Path, root: &Path) -> Option<&'a Path> {
    let mut remaining = path.components();
    for expected in root.components() {
        match (remaining.next()?, expected) {
            (Component::Prefix(a), Component::Prefix(b)) if prefixes_equal(a.kind(), b.kind()) => {}
            (Component::Normal(a), Component::Normal(b)) if names_equal_ignore_case(a, b) => {}
            (a, b) if a == b => {}
            _ => return None,
        }
    }
    Some(remaining.as_path())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_root_ignores_case_in_names_and_unc_prefixes() {
        let root = Path::new(r"C:\Users\Bob\Workspace");
        let path = Path::new(r"c:\users\BOB\workspace\src\Main.rs");
        assert_eq!(strip_root(path, root), Some(Path::new(r"src\Main.rs")));
        let unc_root = Path::new(r"\\SERVER\Share\ws");
        let unc = Path::new(r"\\?\UNC\server\share\WS\a.txt");
        assert_eq!(strip_root(unc, unc_root), Some(Path::new("a.txt")));
        assert_eq!(strip_root(Path::new(r"C:\Users\Bobby\x"), root), None);
    }

    #[test]
    fn unc_and_long_paths_stay_absolute() {
        let root = Path::new(r"\\server\share\root");
        assert_eq!(
            strip_extended_prefix(PathBuf::from(r"\\?\UNC\server\share")),
            Path::new(r"\\server\share")
        );
        let long = PathBuf::from(format!(
            r"\\?\UNC\server\share\root\{}\file",
            "a".repeat(250)
        ));
        assert_eq!(strip_extended_prefix(long.clone()), long);
        assert!(strip_root(&long, root).is_some());
    }

    #[test]
    fn prefixes_are_removed_without_lossy_utf8_conversion() {
        let mut units: Vec<_> = r"\\?\C:\workspace\".encode_utf16().collect();
        units.push(0xd800);
        let path = PathBuf::from(OsString::from_wide(&units));
        assert_eq!(
            strip_extended_prefix(path)
                .as_os_str()
                .encode_wide()
                .collect::<Vec<_>>(),
            &units[4..]
        );
    }
}
