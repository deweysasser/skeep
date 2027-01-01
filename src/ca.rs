//! The certificate authority that lets the proxy stand in for an upstream server.
//!
//! Agents trust the CA certificate. For each intercepted host the authority mints a
//! short-lived leaf certificate, and caches the TLS configuration built from it.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Context, anyhow, bail};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SanType, SerialNumber,
};
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::net::Host;

/// How long a leaf certificate is valid for.
const LEAF_LIFETIME: Duration = Duration::from_hours(7 * 24);
/// A cached leaf is replaced after this long, well before it expires.
const LEAF_REFRESH: Duration = Duration::from_hours(24);
/// Leaf certificates start this far in the past, for agents whose clocks run behind.
const CLOCK_SKEW: Duration = Duration::from_hours(1);
/// Cached TLS configurations. Agents choose the host names, so the cache is bounded.
const CACHE_LIMIT: usize = 4096;
/// The CA certificate's lifetime.
const CA_LIFETIME: Duration = Duration::from_hours(10 * 365 * 24);

/// The application protocol to offer a client on an intercepted connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Alpn {
    /// The client did not ask for one.
    None,
    Http1,
    Http2,
}

impl Alpn {
    fn protocols(self) -> Vec<Vec<u8>> {
        match self {
            Self::None => vec![],
            Self::Http1 => vec![b"http/1.1".to_vec()],
            Self::Http2 => vec![b"h2".to_vec()],
        }
    }
}

/// TLS configurations by host and protocol, with the time each was made.
type Cache = HashMap<(Host, Alpn), (Instant, Arc<ServerConfig>)>;

/// A certificate authority that mints leaf certificates on demand.
pub struct Authority {
    issuer: Issuer<'static, KeyPair>,
    cert_pem: String,
    ca_der: CertificateDer<'static>,
    /// One key for every leaf: the leaves are all this proxy, and generating a key per
    /// host would cost more than it protects.
    leaf_key: KeyPair,
    leaf_signer: Arc<dyn rustls::sign::SigningKey>,
    cache: Mutex<Cache>,
}

impl std::fmt::Debug for Authority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Authority(..)")
    }
}

impl Authority {
    /// Loads the CA from `cert` and `key` (PEM), creating both when neither exists.
    ///
    /// # Errors
    ///
    /// Fails when only one of the two files exists, when either cannot be read or
    /// parsed, or when a new pair cannot be written.
    pub fn load_or_create(cert: &Path, key: &Path) -> anyhow::Result<Self> {
        match (cert.exists(), key.exists()) {
            (true, true) => {
                refuse_if_exposed(key)?;
                let cert_pem = std::fs::read_to_string(cert)
                    .with_context(|| format!("cannot read {}", cert.display()))?;
                let key_pem = Zeroizing::new(
                    std::fs::read_to_string(key)
                        .with_context(|| format!("cannot read {}", key.display()))?,
                );
                Self::from_pem(&cert_pem, &key_pem)
                    .with_context(|| format!("cannot use the CA in {}", cert.display()))
            }
            (false, false) => {
                let (cert_pem, key_pem) = generate_ca()?;
                write_new(key, key_pem.as_bytes(), true)?;
                write_new(cert, cert_pem.as_bytes(), false)?;
                tracing::info!(cert = %cert.display(), "Created a new certificate authority");
                Self::from_pem(&cert_pem, &key_pem)
            }
            (true, false) => bail!(
                "{} exists but {} does not; restore the key or remove the certificate",
                cert.display(),
                key.display()
            ),
            (false, true) => bail!(
                "{} exists but {} does not; restore the certificate or remove the key",
                key.display(),
                cert.display()
            ),
        }
    }

    /// Builds an authority from a CA certificate and its private key, both PEM.
    ///
    /// # Errors
    ///
    /// Fails when either does not parse.
    pub fn from_pem(cert_pem: &str, key_pem: &str) -> anyhow::Result<Self> {
        use rustls_pki_types::pem::PemObject;

        let ca_key = KeyPair::from_pem(key_pem).map_err(|_| anyhow!("invalid CA private key"))?;
        let ca_der = CertificateDer::from_pem_slice(cert_pem.as_bytes())
            .map_err(|_| anyhow!("invalid CA certificate"))?;
        let issuer = Issuer::from_ca_cert_der(&ca_der, ca_key)
            .map_err(|e| anyhow!("invalid CA certificate: {e}"))?;

        let leaf_key = KeyPair::generate().context("cannot generate a key")?;
        let leaf_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
        let leaf_signer = aws_lc_rs::sign::any_supported_type(&leaf_der)
            .map_err(|e| anyhow!("cannot use the generated key: {e}"))?;

        Ok(Self {
            issuer,
            cert_pem: cert_pem.to_string(),
            ca_der,
            leaf_key,
            leaf_signer,
            cache: Mutex::new(HashMap::new()),
        })
    }

    /// The CA certificate, PEM. This is what agents add to their trust store.
    #[must_use]
    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    /// The TLS configuration for answering as `host`.
    ///
    /// # Errors
    ///
    /// Fails when a certificate for `host` cannot be made.
    pub fn server_config(&self, host: &Host, alpn: Alpn) -> anyhow::Result<Arc<ServerConfig>> {
        let key = (host.clone(), alpn);
        {
            let cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some((made, config)) = cache.get(&key)
                && made.elapsed() < LEAF_REFRESH
            {
                return Ok(config.clone());
            }
        }

        let leaf = self.mint(host)?;
        let certified =
            CertifiedKey::new(vec![leaf, self.ca_der.clone()], self.leaf_signer.clone());
        let mut config =
            ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|e| anyhow!("TLS setup failed: {e}"))?
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));
        config.alpn_protocols = alpn.protocols();
        let config = Arc::new(config);

        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        if cache.len() >= CACHE_LIMIT {
            cache.clear();
        }
        cache.insert(key, (Instant::now(), config.clone()));
        Ok(config)
    }

    fn mint(&self, host: &Host) -> anyhow::Result<CertificateDer<'static>> {
        let mut params = CertificateParams::default();
        params.subject_alt_names = vec![match host {
            Host::Name(name) => SanType::DnsName(
                name.as_str()
                    .try_into()
                    .map_err(|_| anyhow!("{name} cannot be put in a certificate"))?,
            ),
            Host::Ip(ip) => SanType::IpAddress(*ip),
        }];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, host.to_string());
        params.distinguished_name = dn;
        let now = OffsetDateTime::now_utc();
        params.not_before = now - CLOCK_SKEW;
        params.not_after = now + LEAF_LIFETIME;
        // The leaves share a key, so the default serial (derived from the key) would repeat.
        let mut serial = [0u8; 16];
        ::aws_lc_rs::rand::fill(&mut serial).map_err(|_| anyhow!("the random source failed"))?;
        serial[0] &= 0x7f;
        params.serial_number = Some(SerialNumber::from(serial.to_vec()));
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let cert = params
            .signed_by(&self.leaf_key, &self.issuer)
            .map_err(|e| anyhow!("cannot sign a certificate for {host}: {e}"))?;
        Ok(cert.der().clone())
    }
}

/// A new CA certificate and private key, both PEM.
fn generate_ca() -> anyhow::Result<(String, Zeroizing<String>)> {
    let key = KeyPair::generate().context("cannot generate a key")?;
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "skeep proxy CA");
    params.distinguished_name = dn;
    // It signs leaves only: it cannot be used to create further authorities.
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let now = OffsetDateTime::now_utc();
    params.not_before = now - CLOCK_SKEW;
    params.not_after = now + CA_LIFETIME;
    let cert = params
        .self_signed(&key)
        .map_err(|e| anyhow!("cannot create a CA certificate: {e}"))?;
    Ok((cert.pem(), Zeroizing::new(key.serialize_pem())))
}

/// Writes a file that must not exist yet. A private file is created readable by its
/// owner only.
fn write_new(path: &Path, contents: &[u8], private: bool) -> anyhow::Result<()> {
    use std::io::Write;

    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if private { 0o600 } else { 0o644 });
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut file = options
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    file.write_all(contents)
        .and_then(|()| file.sync_all())
        .with_context(|| format!("cannot write {}", path.display()))
}

/// Refuses a CA key that other users can read: whoever holds it can pose as any site
/// to every agent.
fn refuse_if_exposed(path: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .with_context(|| format!("cannot read {}", path.display()))?
            .permissions()
            .mode()
            & 0o777;
        if mode & 0o077 != 0 {
            anyhow::bail!(
                "{} is accessible to other users (mode {mode:o}); it must be owner-only",
                path.display()
            );
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("skeep-ca-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn creates_then_reloads_the_same_authority() {
        let dir = temp_dir("reload");
        let (cert, key) = (dir.join("ca.pem"), dir.join("private/ca-key.pem"));
        let first = Authority::load_or_create(&cert, &key).unwrap();
        let second = Authority::load_or_create(&cert, &key).unwrap();
        assert_eq!(first.cert_pem(), second.cert_pem());
        assert!(first.cert_pem().starts_with("-----BEGIN CERTIFICATE-----"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&key).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "the CA key must be private");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn half_a_pair_is_an_error() {
        let dir = temp_dir("half");
        let (cert, key) = (dir.join("ca.pem"), dir.join("ca-key.pem"));
        Authority::load_or_create(&cert, &key).unwrap();
        std::fs::remove_file(&key).unwrap();
        let err = Authority::load_or_create(&cert, &key).unwrap_err();
        assert!(format!("{err:#}").contains("does not"), "{err:#}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn configurations_are_cached_per_host_and_protocol() {
        let (cert, key) = generate_ca().unwrap();
        let ca = Authority::from_pem(&cert, &key).unwrap();
        let host = Host::parse("api.example.com").unwrap();
        let a = ca.server_config(&host, Alpn::Http2).unwrap();
        let b = ca.server_config(&host, Alpn::Http2).unwrap();
        let c = ca.server_config(&host, Alpn::Http1).unwrap();
        let d = ca
            .server_config(&Host::parse("10.0.0.1").unwrap(), Alpn::None)
            .unwrap();
        assert!(Arc::ptr_eq(&a, &b));
        assert!(!Arc::ptr_eq(&a, &c));
        assert_eq!(a.alpn_protocols, [b"h2".to_vec()]);
        assert_eq!(d.alpn_protocols, Vec::<Vec<u8>>::new());
    }

    #[test]
    fn garbage_is_refused() {
        let (cert, key) = generate_ca().unwrap();
        assert!(Authority::from_pem("nope", &key).is_err());
        assert!(Authority::from_pem(&cert, "nope").is_err());
    }
}
