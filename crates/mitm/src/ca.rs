use anyhow::{Context, Result};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Once, OnceLock, RwLock};
use tokio_rustls::TlsConnector;

static CRYPTO_INIT: Once = Once::new();
static CLIENT_TLS_CONNECTOR: OnceLock<Arc<TlsConnector>> = OnceLock::new();

#[allow(deprecated)]
pub fn ensure_crypto_provider() {
    CRYPTO_INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Returns a process-wide cached `TlsConnector` loaded with OS native root certs once,
/// preventing rustls 0.23 CryptoProvider panics and avoiding blocking keychain loads per request.
#[allow(deprecated)]
pub fn client_tls_connector() -> Arc<TlsConnector> {
    CLIENT_TLS_CONNECTOR
        .get_or_init(|| {
            ensure_crypto_provider();
            let mut root_store = rustls::RootCertStore::empty();
            let loaded = rustls_native_certs::load_native_certs();
            for cert in loaded.certs {
                let _ = root_store.add(cert);
            }
            let cfg = rustls::ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth();
            Arc::new(TlsConnector::from(Arc::new(cfg)))
        })
        .clone()
}

/// Manages the local Root CA and dynamically issues cached per-host TLS `ServerConfig`s.
pub struct CaAuthority {
    cert_path: PathBuf,
    key_path: PathBuf,
    ca_cert_pem: String,
    ca_key_pem: String,
    cache: RwLock<HashMap<String, Arc<ServerConfig>>>,
}

impl CaAuthority {
    /// Loads an existing Root CA from `dir` or generates a new ECDSA P-256 Root CA.
    pub fn load_or_create(dir: &Path) -> Result<Self> {
        ensure_crypto_provider();
        std::fs::create_dir_all(dir)
            .with_context(|| format!("failed to create CA dir {}", dir.display()))?;

        let cert_path = dir.join("netprism-ca.crt");
        let key_path = dir.join("netprism-ca.key");

        let (ca_cert_pem, ca_key_pem) = if cert_path.exists() && key_path.exists() {
            let cert = std::fs::read_to_string(&cert_path)?;
            let key = std::fs::read_to_string(&key_path)?;
            // Validate that the private key parses cleanly before keeping it.
            let _ = KeyPair::from_pem(&key).context("invalid CA private key PEM")?;
            (cert, key)
        } else {
            let (cert, key) = generate_root_ca()?;
            std::fs::write(&cert_path, &cert)?;
            std::fs::write(&key_path, &key)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
            }
            (cert, key)
        };

        Ok(Self {
            cert_path,
            key_path,
            ca_cert_pem,
            ca_key_pem,
            cache: RwLock::new(HashMap::new()),
        })
    }

    pub fn cert_path(&self) -> &Path {
        &self.cert_path
    }

    pub fn key_path(&self) -> &Path {
        &self.key_path
    }

    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    /// Returns a cached or freshly issued TLS `ServerConfig` for the given hostname.
    pub fn server_config_for_host(&self, host: &str) -> Result<Arc<ServerConfig>> {
        let normalized = normalize_host(host);
        if let Some(cfg) = self
            .cache
            .read()
            .ok()
            .and_then(|c| c.get(&normalized).cloned())
        {
            return Ok(cfg);
        }

        let cfg = self.issue_server_config(&normalized)?;
        if let Ok(mut cache) = self.cache.write() {
            if cache.len() >= 512 {
                let keys_to_drop: Vec<String> = cache.keys().take(256).cloned().collect();
                for k in keys_to_drop {
                    cache.remove(&k);
                }
            }
            cache.insert(normalized, Arc::clone(&cfg));
        }
        Ok(cfg)
    }

    fn issue_server_config(&self, host: &str) -> Result<Arc<ServerConfig>> {
        ensure_crypto_provider();
        let ca_key = KeyPair::from_pem(&self.ca_key_pem)?;
        let issuer = Issuer::new(root_ca_params(), ca_key);

        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let mut params = CertificateParams::new(vec![host.to_string()])?;
        params.distinguished_name.push(DnType::CommonName, host);
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

        let leaf_cert = params.signed_by(&leaf_key, &issuer)?;
        let leaf_pem = leaf_cert.pem();
        let key_pem = leaf_key.serialize_pem();

        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(leaf_pem.as_bytes())
                .collect::<std::result::Result<Vec<_>, _>>()?;
        let private_key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())?;

        #[allow(deprecated)]
        let mut cfg = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, private_key)?;
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

        Ok(Arc::new(cfg))
    }
}

fn root_ca_params() -> CertificateParams {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(DnType::CommonName, "NetPrism Local Root CA");
    params
        .distinguished_name
        .push(DnType::OrganizationName, "NetPrism");
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params
}

fn generate_root_ca() -> Result<(String, String)> {
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let params = root_ca_params();
    let cert = params.self_signed(&key_pair)?;
    Ok((cert.pem(), key_pair.serialize_pem()))
}

fn normalize_host(host: &str) -> String {
    let trimmed = host.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((ip, _)) = rest.split_once(']') {
            return ip.to_ascii_lowercase();
        }
    }
    if trimmed.matches(':').count() == 1 {
        if let Some((h, p)) = trimmed.rsplit_once(':') {
            if p.parse::<u16>().is_ok() {
                return h.to_ascii_lowercase();
            }
        }
    }
    if trimmed.is_empty() {
        "localhost".to_string()
    } else {
        trimmed.to_ascii_lowercase()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_reloads_and_issues_leaf_cert() {
        let dir = std::env::temp_dir().join(format!(
            "netprism-ca-test-{}",
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let ca1 = CaAuthority::load_or_create(&dir).unwrap();
        assert!(ca1.cert_path().exists());
        assert!(ca1.key_path().exists());
        let cfg1 = ca1.server_config_for_host("api.example.com").unwrap();
        let cfg2 = ca1.server_config_for_host("api.example.com").unwrap();
        assert!(Arc::ptr_eq(&cfg1, &cfg2));

        let ca2 = CaAuthority::load_or_create(&dir).unwrap();
        assert_eq!(ca1.ca_cert_pem(), ca2.ca_cert_pem());
        assert!(ca2.server_config_for_host("game.example.net").is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
