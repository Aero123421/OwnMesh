//! Shared, dependency-light client primitives for `OwnMesh` command-line surfaces.
//!
//! - [`sanitize`]: terminal-safe rendering of remote or otherwise untrusted text.
//! - [`http`]: a redirect-free HTTP client with timeouts and bounded body reads.
//! - [`duration`]: human duration parsing (`30s`, `15m`, `1h`, `2d`) for CLI flags.

#![forbid(unsafe_code)]

pub mod duration;
pub mod http;
pub mod sanitize;

pub use duration::{parse_bounded_duration, parse_human_duration, DurationError};
pub use http::{form_urlencode, read_bounded, BoundedHttpClient, HttpError};
pub use sanitize::{clip_utf8, SanitizedBlock, SanitizedLine};
