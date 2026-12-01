//! Log text sanitization applied to every line any provider returns.
//!
//! Two passes, in this order:
//! 1. [`strip_terminal_controls`] removes ANSI/VT escape sequences and replaces
//!    other control and bidi-override characters, so log text cannot drive the
//!    reader's terminal or hide content. It runs first so an escape sequence
//!    cannot split a secret and slip past redaction.
//! 2. [`redact_secrets`] masks secret values token by token: sensitive
//!    `key=value` / `"key": value` pairs, `Authorization`/`Bearer` credentials,
//!    URL userinfo passwords and token-only userinfo, `Basic` credentials,
//!    PEM private-key blocks, JWTs, and well-known API-token prefixes
//!    (including OwnMesh's own token families).

/// Replacement for a masked secret value.
pub const REDACTED: &str = "[REDACTED]";

/// Strip terminal controls, then redact secrets.
#[must_use]
pub fn sanitize_log_text(text: &str) -> String {
    redact_secrets(&strip_terminal_controls(text))
}

/// Drop escape sequences; replace other control and bidi characters with U+FFFD.
///
/// Tab and newline survive (multi-line Windows events keep their layout).
#[must_use]
pub fn strip_terminal_controls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\u{1b}' => match chars.next() {
                Some('[') => skip_csi(&mut chars),
                Some(']' | 'P' | 'X' | '^' | '_') => skip_control_string(&mut chars),
                Some(next) => skip_escape_tail(next, &mut chars),
                None => {}
            },
            '\u{9b}' => skip_csi(&mut chars),
            '\u{90}' | '\u{98}' | '\u{9d}' | '\u{9e}' | '\u{9f}' => skip_control_string(&mut chars),
            '\t' | '\n' => out.push(c),
            c if c.is_control() || is_bidi_control(c) => out.push('\u{FFFD}'),
            c => out.push(c),
        }
    }
    out
}

type Chars<'a> = std::iter::Peekable<std::str::Chars<'a>>;

/// CSI: parameter/intermediate bytes, then one final byte in `@`..=`~`.
fn skip_csi(chars: &mut Chars<'_>) {
    for c in chars.by_ref() {
        if ('@'..='~').contains(&c) {
            return;
        }
    }
}

/// OSC/DCS/SOS/PM/APC body, terminated by BEL, `ESC \`, or C1 ST.
fn skip_control_string(chars: &mut Chars<'_>) {
    while let Some(c) = chars.next() {
        match c {
            '\u{07}' | '\u{9c}' => return,
            '\u{1b}' if chars.peek() == Some(&'\\') => {
                chars.next();
                return;
            }
            _ => {}
        }
    }
}

/// Two-or-more byte escape: intermediates `0x20..=0x2F`, then one final byte.
fn skip_escape_tail(first: char, chars: &mut Chars<'_>) {
    let mut c = first;
    while (' '..='/').contains(&c) {
        match chars.next() {
            Some(next) => c = next,
            None => return,
        }
    }
}

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )
}

/// Mask secret values in `text`, preserving whitespace and surrounding punctuation.
///
/// A sensitive key masks its whole value: a quoted value up to its closing
/// quote (even across spaces), an unquoted one up to the next `key=`/`key:`.
#[must_use]
pub fn redact_secrets(text: &str) -> String {
    let unpem = redact_pem_private_keys(text);
    let text = unpem.as_str();
    let mut out = String::with_capacity(text.len());
    let mut state = Pending::Nothing;
    let mut start = 0;
    let mut in_space = text.starts_with(char::is_whitespace);
    for (i, c) in text.char_indices() {
        if c.is_whitespace() != in_space {
            emit_run(&text[start..i], in_space, &mut state, &mut out);
            start = i;
            in_space = !in_space;
        }
    }
    emit_run(&text[start..], in_space, &mut state, &mut out);
    out
}

/// Redaction state carried across whitespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pending {
    Nothing,
    /// The previous token announced a secret (`password:`, `Bearer`).
    NextToken,
    /// A bare `Basic`: mask the next token only if it is a `user:pass` credential.
    BasicCredential,
    /// Inside a masked quoted value; swallow input through the closing quote.
    UntilQuote(char),
}

fn emit_run(run: &str, is_space: bool, state: &mut Pending, out: &mut String) {
    if run.is_empty() {
        return;
    }
    if is_space {
        if !matches!(state, Pending::UntilQuote(_)) {
            out.push_str(run);
        }
        return;
    }
    match *state {
        Pending::UntilQuote(quote) => {
            if let Some(i) = closing_quote(run, quote) {
                *state = Pending::Nothing;
                out.push(quote);
                redact_plain(&run[i + quote.len_utf8()..], state, out);
            }
        }
        Pending::BasicCredential => {
            *state = Pending::Nothing;
            if is_basic_credential(core(run)) {
                out.push_str(&mask(run));
            } else {
                redact_plain(run, state, out);
            }
        }
        Pending::NextToken => {
            if is_auth_scheme(core(run)) {
                out.push_str(run);
                return;
            }
            *state = Pending::Nothing;
            let consumed = mask_value(run, state, out);
            redact_plain(&run[consumed..], state, out);
        }
        Pending::Nothing => {
            if core(run).eq_ignore_ascii_case("bearer") {
                *state = Pending::NextToken;
                out.push_str(run);
            } else if core(run).eq_ignore_ascii_case("basic") {
                *state = Pending::BasicCredential;
                out.push_str(run);
            } else {
                redact_plain(run, state, out);
            }
        }
    }
}

/// Splits compact JSON (`{"a":1,"b":2}`) and query strings (`?a=1&b=2`) into pairs.
fn is_segment_delimiter(c: char) -> bool {
    matches!(c, ',' | '&' | ';' | '?' | '{' | '}' | '[' | ']')
}

/// Redact a token with no pending state, pair by pair.
fn redact_plain(token: &str, state: &mut Pending, out: &mut String) {
    let mut rest = token;
    while !rest.is_empty() {
        let seg_end = rest.find(is_segment_delimiter).unwrap_or(rest.len());
        let seg = &rest[..seg_end];
        // Any `key=`/`key:` in the segment may announce a secret, so that
        // `app:password=x` masks `x` (the key starts after the previous separator).
        let sensitive_sep = seg.match_indices(['=', ':']).map(|(i, _)| i).find(|&sep| {
            let key_start = seg[..sep].rfind(['=', ':']).map_or(0, |p| p + 1);
            is_sensitive_key(&seg[key_start..sep])
        });
        if let Some(sep) = sensitive_sep {
            out.push_str(&seg[..=sep]);
            let value = &rest[sep + 1..];
            if value.is_empty() {
                *state = Pending::NextToken;
                return;
            }
            let scheme_len = value.find(is_segment_delimiter).unwrap_or(value.len());
            if is_auth_scheme(core(&value[..scheme_len])) {
                *state = Pending::NextToken;
                out.push_str(value);
                return;
            }
            let consumed = mask_value(value, state, out);
            rest = &value[consumed..];
            continue;
        }
        if let Some(masked) = mask_url_password(seg) {
            out.push_str(&masked);
        } else if looks_like_token(core(seg)) {
            out.push_str(&mask(seg));
        } else {
            out.push_str(seg);
        }
        let Some(delim) = rest[seg_end..].chars().next() else {
            return;
        };
        out.push(delim);
        rest = &rest[seg_end + delim.len_utf8()..];
    }
}

/// Mask the secret value at the start of `value`; returns the bytes consumed.
fn mask_value(value: &str, state: &mut Pending, out: &mut String) -> usize {
    if let Some(quote) = value.chars().next().filter(|c| QUOTES.contains(c)) {
        let body = &value[quote.len_utf8()..];
        if let Some(i) = closing_quote(body, quote) {
            let end = quote.len_utf8() + i + quote.len_utf8();
            out.push_str(&mask(&value[..end]));
            return end;
        }
        out.push(quote);
        out.push_str(REDACTED);
        *state = Pending::UntilQuote(quote);
        return value.len();
    }
    let end = unquoted_value_end(value);
    out.push_str(&mask(&value[..end]));
    end
}

/// Byte index of the first unescaped `quote` in `s`.
fn closing_quote(s: &str, quote: char) -> Option<usize> {
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == quote {
            return Some(i);
        }
    }
    None
}

/// An unquoted value runs to the next delimiter that starts another
/// `key=`/`key:` pair (so `a,b` stays one secret but `x&next=1` does not).
fn unquoted_value_end(value: &str) -> usize {
    value
        .char_indices()
        .find(|&(i, c)| is_segment_delimiter(c) && starts_with_key(&value[i + c.len_utf8()..]))
        .map_or(value.len(), |(i, _)| i)
}

fn starts_with_key(s: &str) -> bool {
    let s = s.trim_start_matches(QUOTES);
    let key_len = s
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
        .unwrap_or(s.len());
    key_len > 0
        && s[key_len..]
            .trim_start_matches(QUOTES)
            .starts_with(['=', ':'])
}

const QUOTES: &[char] = &['"', '\''];
const TRAILING: &[char] = &['"', '\'', ',', ';', ')', '}', ']', '.'];

/// The token with surrounding quotes and trailing punctuation removed.
fn core(token: &str) -> &str {
    token.trim_start_matches(QUOTES).trim_end_matches(TRAILING)
}

/// Replace the core of `token` with [`REDACTED`], keeping quotes/punctuation.
fn mask(token: &str) -> String {
    let lead = token.len() - token.trim_start_matches(QUOTES).len();
    let trail = token.len() - token.trim_end_matches(TRAILING).len();
    if lead + trail >= token.len() {
        return token.to_string();
    }
    format!(
        "{}{REDACTED}{}",
        &token[..lead],
        &token[token.len() - trail..]
    )
}

fn is_auth_scheme(word: &str) -> bool {
    ["bearer", "basic", "digest", "token", "negotiate"]
        .iter()
        .any(|s| word.eq_ignore_ascii_case(s))
}

fn is_sensitive_key(key: &str) -> bool {
    const CONTAINS: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "secret",
        "token",
        "apikey",
        "accesskey",
        "privatekey",
        "authorization",
        "credential",
        "cookie",
    ];
    const EXACT: &[&str] = &["pass", "auth", "sessionid", "jwt"];
    let norm: String = key
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    CONTAINS.iter().any(|k| norm.contains(k)) || EXACT.contains(&norm.as_str())
}

/// Shortest token-only userinfo treated as a credential (`git@` stays).
const MIN_USERINFO_TOKEN: usize = 16;

/// `scheme://user:password@host` → `scheme://user:[REDACTED]@host`, and
/// `scheme://<token>@host` → `scheme://[REDACTED]@host`.
fn mask_url_password(seg: &str) -> Option<String> {
    let authority_start = seg.find("://")? + 3;
    let rest = &seg[authority_start..];
    let authority_end = rest.find(['/', '#']).unwrap_or(rest.len());
    let at = rest[..authority_end].rfind('@')?;
    let Some(colon) = rest[..at].find(':') else {
        return (at >= MIN_USERINFO_TOKEN).then(|| {
            format!(
                "{}{REDACTED}{}",
                &seg[..authority_start],
                &seg[authority_start + at..]
            )
        });
    };
    if colon + 1 == at {
        return None;
    }
    Some(format!(
        "{}{REDACTED}{}",
        &seg[..=authority_start + colon],
        &seg[authority_start + at..]
    ))
}

/// Well-known credential shapes that are secret regardless of their key.
fn looks_like_token(word: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "glpat-",
        "xoxa-",
        "xoxb-",
        "xoxp-",
        "xoxr-",
        "xoxs-",
        "sk-",
        "sk_live_",
        "rk_live_",
        "npm_",
        "pypi-",
        "AIza",
        // OwnMesh access/refresh tokens, device credentials, claim and
        // authorization codes, capabilities, and webhook signing secrets.
        "atk_",
        "rtk_",
        "dcred_",
        "clm_",
        "ac_",
        "dcode_",
        "cap_",
        "cap2_",
        "whsec_",
    ];
    let charset_ok = word
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
    if !charset_ok || word.len() < 16 {
        return false;
    }
    if PREFIXES.iter().any(|p| word.starts_with(p)) {
        return true;
    }
    let aws_key_id = word.len() == 20
        && (word.starts_with("AKIA") || word.starts_with("ASIA"))
        && word
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit());
    aws_key_id || is_jwt(word)
}

fn is_jwt(word: &str) -> bool {
    let mut parts = word.split('.');
    let (Some(header), Some(payload), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    header.starts_with("eyJ")
        && payload.starts_with("eyJ")
        && !sig.is_empty()
        && [header, payload, sig].iter().all(|p| {
            p.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        })
}

/// `true` when `word` is base64 for a `user:pass` pair (a bare `Basic` value).
fn is_basic_credential(word: &str) -> bool {
    if word.len() < 8 || !word.len().is_multiple_of(4) {
        return false;
    }
    let (mut bits, mut pending, mut colon) = (0_u32, 0_u32, false);
    for b in word.trim_end_matches('=').bytes() {
        let sextet = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return false,
        };
        bits = (bits << 6) | u32::from(sextet);
        pending += 6;
        if pending >= 8 {
            pending -= 8;
            colon |= (bits >> pending) & 0xFF == u32::from(b':');
            bits &= (1 << pending) - 1;
        }
    }
    colon
}

/// Mask the body of every `-----BEGIN ... PRIVATE KEY-----` block (through
/// its `END` line, or the end of `text` when the block is cut off).
fn redact_pem_private_keys(text: &str) -> String {
    const BEGIN: &str = "-----BEGIN ";
    const DASHES: &str = "-----";
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find(BEGIN) {
        let label_start = start + BEGIN.len();
        let Some(label_len) = rest[label_start..].find(DASHES) else {
            break;
        };
        let header_end = label_start + label_len + DASHES.len();
        if !rest[label_start..label_start + label_len].ends_with("PRIVATE KEY") {
            out.push_str(&rest[..header_end]);
            rest = &rest[header_end..];
            continue;
        }
        out.push_str(&rest[..header_end]);
        out.push_str(REDACTED);
        rest = &rest[header_end..];
        match rest.find("-----END ") {
            Some(end) => rest = &rest[end..],
            None => return out,
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
#[path = "redact_tests.rs"]
mod tests;
