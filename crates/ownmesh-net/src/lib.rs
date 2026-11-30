//! Edge resilience: calibrated clock, proxy resolution, extra CA roots.
//!
//! Everything here fails closed: an unparseable proxy URL, a CA bundle with no
//! certificate (or with private-key material), and a proxy `407` are errors,
//! never silent fallbacks to a direct connection or to fewer roots.

#![forbid(unsafe_code)]

pub mod clock;
mod error;
pub mod proxy;
pub mod tls;

pub use clock::{
    parse_http_date_ms, CalibratedClock, CALIBRATED_GRACE, MAX_CALIBRATION_RTT, UNCALIBRATED_GRACE,
};
pub use error::NetError;
pub use proxy::{ProxyConfig, ProxyEnv};
pub use tls::{
    load_extra_roots, native_root_store_with_extra, read_ca_bundle, resolve_ca_bundle_path,
    root_store_with_extra, CaBundleSource,
};
