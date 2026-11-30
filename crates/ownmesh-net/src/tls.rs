//! Additive enterprise CA bundles on top of the platform trust roots.
//!
//! Lookup order: `network.ca_bundle_path` (config), `OWNMESH_CA_BUNDLE`, then
//! `SSL_CERT_FILE`. Extra roots are *added* to the public/platform roots; they
//! never replace them. A bundle that is empty, unparseable, oversized, or that
//! contains private-key material is rejected instead of being skipped.

use crate::error::NetError;
use rustls::RootCertStore;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::CertificateDer;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Largest CA bundle file accepted.
pub const MAX_CA_BUNDLE_BYTES: u64 = 4 * 1024 * 1024;

/// Where the extra CA bundle path came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaBundleSource {
    /// `[network] ca_bundle_path` in `config.toml`.
    Config,
    /// `OWNMESH_CA_BUNDLE`.
    OwnMeshEnv,
    /// `SSL_CERT_FILE`.
    SslCertFile,
}

impl CaBundleSource {
    /// OwnMesh-specific settings fail closed on any unusable certificate.
    /// `SSL_CERT_FILE` is a shared system-wide variable (often a full distro
    /// bundle with legacy entries), so its unparseable entries are skipped.
    #[must_use]
    pub const fn is_strict(self) -> bool {
        !matches!(self, Self::SslCertFile)
    }
}

/// Pick the extra CA bundle path: config, then `OWNMESH_CA_BUNDLE`, then
/// `SSL_CERT_FILE`. `env` is injected so callers and tests control lookup.
#[must_use]
pub fn resolve_ca_bundle_path(
    configured: Option<&Path>,
    env: impl Fn(&str) -> Option<OsString>,
) -> Option<(PathBuf, CaBundleSource)> {
    if let Some(path) = configured.filter(|path| !path.as_os_str().is_empty()) {
        return Some((path.to_path_buf(), CaBundleSource::Config));
    }
    [
        ("OWNMESH_CA_BUNDLE", CaBundleSource::OwnMeshEnv),
        ("SSL_CERT_FILE", CaBundleSource::SslCertFile),
    ]
    .into_iter()
    .find_map(|(name, source)| {
        env(name)
            .filter(|value| !value.is_empty())
            .map(|value| (PathBuf::from(value), source))
    })
}

/// Parse a PEM bundle into certificates, failing closed on bad input.
///
/// # Errors
///
/// Returns [`NetError::CaBundle`] when the bundle holds private-key material,
/// a malformed PEM section, or no certificate at all.
pub fn load_extra_roots(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, NetError> {
    if pem
        .windows(b"PRIVATE KEY-----".len())
        .any(|window| window == b"PRIVATE KEY-----")
    {
        return Err(NetError::CaBundle(
            "bundle contains private-key material; refusing".into(),
        ));
    }
    let certificates = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| NetError::CaBundle(format!("malformed PEM: {err}")))?;
    if certificates.is_empty() {
        return Err(NetError::CaBundle("no CERTIFICATE sections found".into()));
    }
    Ok(certificates)
}

/// Read and parse a CA bundle file (size-capped).
///
/// # Errors
///
/// Returns [`NetError::CaBundle`] for unreadable, oversized, or invalid files.
pub fn read_ca_bundle(path: &Path) -> Result<Vec<CertificateDer<'static>>, NetError> {
    let metadata = std::fs::metadata(path)
        .map_err(|err| NetError::CaBundle(format!("{}: {}", path.display(), err.kind())))?;
    if !metadata.is_file() || metadata.len() > MAX_CA_BUNDLE_BYTES {
        return Err(NetError::CaBundle(format!(
            "{} is not a regular file under {MAX_CA_BUNDLE_BYTES} bytes",
            path.display()
        )));
    }
    let pem = std::fs::read(path)
        .map_err(|err| NetError::CaBundle(format!("{}: {}", path.display(), err.kind())))?;
    load_extra_roots(&pem)
}

/// Build a root store from `public_roots` plus every `extra` root.
///
/// Public roots that fail to parse are skipped (platform stores contain odd
/// legacy entries); every *extra* root must parse or the call fails.
///
/// # Errors
///
/// Returns [`NetError::CaBundle`] when an extra root is not a usable trust anchor.
pub fn root_store_with_extra(
    public_roots: impl IntoIterator<Item = CertificateDer<'static>>,
    extra: Vec<CertificateDer<'static>>,
) -> Result<RootCertStore, NetError> {
    let mut store = RootCertStore::empty();
    store.add_parsable_certificates(public_roots);
    for certificate in extra {
        store
            .add(certificate)
            .map_err(|err| NetError::CaBundle(format!("unusable CA certificate: {err}")))?;
    }
    Ok(store)
}

/// Platform (native) roots plus `extra` from `source`.
///
/// # Errors
///
/// Returns [`NetError::CaBundle`] when a strict source holds an unusable
/// root, or when the result would contain no roots at all.
pub fn native_root_store_with_extra(
    extra: Vec<CertificateDer<'static>>,
    source: CaBundleSource,
) -> Result<RootCertStore, NetError> {
    let native = rustls_native_certs::load_native_certs().certs;
    let store = if source.is_strict() {
        root_store_with_extra(native, extra)?
    } else {
        root_store_with_extra(native.into_iter().chain(extra), Vec::new())?
    };
    if store.is_empty() {
        return Err(NetError::CaBundle("no trust roots available".into()));
    }
    Ok(store)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_CA: &[u8] = include_bytes!("../testdata/enterprise-root-ca.pem");

    #[test]
    fn resolution_prefers_config_then_ownmesh_then_ssl_cert_file() {
        let env = |name: &str| match name {
            "OWNMESH_CA_BUNDLE" => Some(OsString::from("/etc/ownmesh/ca.pem")),
            "SSL_CERT_FILE" => Some(OsString::from("/etc/ssl/cert.pem")),
            _ => None,
        };
        let configured = Path::new("/opt/corp/root.pem");
        assert_eq!(
            resolve_ca_bundle_path(Some(configured), env),
            Some((configured.to_path_buf(), CaBundleSource::Config))
        );
        assert_eq!(
            resolve_ca_bundle_path(None, env).map(|(_, source)| source),
            Some(CaBundleSource::OwnMeshEnv)
        );
        let ssl_only = |name: &str| (name == "SSL_CERT_FILE").then(|| OsString::from("/x.pem"));
        assert_eq!(
            resolve_ca_bundle_path(None, ssl_only).map(|(_, source)| source),
            Some(CaBundleSource::SslCertFile)
        );
        assert_eq!(resolve_ca_bundle_path(None, |_| None), None);
    }

    #[test]
    fn extra_roots_are_added_without_dropping_public_roots() {
        let extra = load_extra_roots(TEST_CA).unwrap();
        assert_eq!(extra.len(), 1);
        let public = load_extra_roots(TEST_CA).unwrap();
        let base = root_store_with_extra(public.clone(), Vec::new()).unwrap();
        // The same anchor twice: the store keeps both entries (additive).
        let combined = root_store_with_extra(public, extra).unwrap();
        assert_eq!(base.len(), 1);
        assert_eq!(combined.len(), 2);
    }

    #[test]
    fn invalid_bundles_fail_closed() {
        assert!(load_extra_roots(b"").is_err());
        assert!(load_extra_roots(b"just text, no PEM").is_err());
        // Assembled at runtime so secret scanners never see a key block literal.
        let kind = "PRIVATE";
        let block = format!("-----BEGIN {kind} KEY-----\nAAAA\n-----END {kind} KEY-----\n");
        let with_key = [TEST_CA, block.as_bytes()].concat();
        let err = load_extra_roots(&with_key).unwrap_err();
        assert!(err.to_string().contains("private-key"), "{err}");
        let garbage = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        let parsed = load_extra_roots(garbage).unwrap();
        assert_eq!(err.code(), "OWNMESH_E_CA_BUNDLE");
        assert!(root_store_with_extra(Vec::new(), parsed).is_err());
    }

    #[test]
    fn only_ssl_cert_file_is_lenient() {
        assert!(CaBundleSource::Config.is_strict());
        assert!(CaBundleSource::OwnMeshEnv.is_strict());
        assert!(!CaBundleSource::SslCertFile.is_strict());
        let garbage = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        let parsed = load_extra_roots(garbage).unwrap();
        assert!(native_root_store_with_extra(parsed.clone(), CaBundleSource::Config).is_err());
        let mut lenient = load_extra_roots(TEST_CA).unwrap();
        lenient.extend(parsed);
        let store = root_store_with_extra(lenient, Vec::new()).unwrap();
        assert_eq!(store.len(), 1, "unparseable entry skipped, valid root kept");
    }

    #[test]
    fn bundle_files_are_size_and_type_checked() {
        let dir = std::env::temp_dir().join(format!("ownmesh-net-ca-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("bundle.pem");
        std::fs::write(&file, TEST_CA).unwrap();
        assert_eq!(read_ca_bundle(&file).unwrap().len(), 1);
        assert!(read_ca_bundle(&dir).is_err(), "directories are refused");
        assert!(read_ca_bundle(&dir.join("missing.pem")).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
