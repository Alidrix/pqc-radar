//! Configuration TLS côté serveur (console et bouclier) : X25519MLKEM768 en priorité.

use anyhow::{Context, Result};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Lit le certificat et la clé, ou fabrique un certificat auto-signé dans `dir` au premier lancement.
pub fn ensure_certificate(dir: &Path, names: &[String]) -> Result<(PathBuf, PathBuf)> {
    let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
    if !cert.exists() || !key.exists() {
        let mut sans = vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
            "::1".to_string(),
        ];
        sans.extend(names.iter().cloned());
        let made = rcgen::generate_simple_self_signed(sans).context("fabrication du certificat")?;
        crate::private_file(&key, made.key_pair.serialize_pem().as_bytes())?;
        std::fs::write(&cert, made.cert.pem())?;
    }
    Ok((cert, key))
}

/// `hybrid_only` : refuse tout client qui ne négocie pas X25519MLKEM768 (TLS 1.3 uniquement).
pub fn server(cert: &Path, key: &Path, hybrid_only: bool) -> Result<Arc<ServerConfig>> {
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut std::io::BufReader::new(
        std::fs::File::open(cert).with_context(|| format!("ouverture de {}", cert.display()))?,
    ))
    .collect::<std::result::Result<_, _>>()?;
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut std::io::BufReader::new(
        std::fs::File::open(key).with_context(|| format!("ouverture de {}", key.display()))?,
    ))?
    .context("aucune clé privée dans le fichier")?;
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    let builder = if hybrid_only {
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
        ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])?
    } else {
        ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()?
    };
    let mut config = builder.with_no_client_auth().with_single_cert(certs, key)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}
