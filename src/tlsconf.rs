//! Configuration TLS côté serveur (console et bouclier) : X25519MLKEM768 en priorité.

use anyhow::{Context, Result};
use rustls::pki_types::pem::PemObject;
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
        let (pem, key_pem) = self_signed(sans).context("fabrication du certificat")?;
        crate::private_file(&key, key_pem.as_bytes())?;
        std::fs::write(&cert, pem)?;
    } else if expires_soon(&cert) {
        // Pas de remplacement automatique : les capteurs distants font confiance à ce fichier, et
        // ce peut être le certificat de votre autorité.
        eprintln!(
            "attention : {} expire dans moins de 30 jours (ou a expiré). Remplacez-le, ou supprimez cert.pem et key.pem pour en fabriquer un nouveau.",
            cert.display()
        );
    }
    Ok((cert, key))
}

/// Durée maximale que les appareils Apple acceptent pour un certificat de serveur.
const VALIDITY_DAYS: i64 = 825;

fn self_signed(names: Vec<String>) -> Result<(String, String), rcgen::Error> {
    let mut params = rcgen::CertificateParams::new(names)?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "PQC Radar");
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    // Un jour de marge pour les horloges en retard.
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::days(1);
    params.not_after = now + time::Duration::days(VALIDITY_DAYS - 1);
    let key = rcgen::KeyPair::generate()?;
    Ok((params.self_signed(&key)?.pem(), key.serialize_pem()))
}

fn expires_soon(path: &Path) -> bool {
    let Some(Ok(der)) = CertificateDer::pem_file_iter(path)
        .ok()
        .and_then(|mut certs| certs.next())
    else {
        return false; // illisible : `server` le dira avec une erreur précise.
    };
    x509_parser::parse_x509_certificate(&der).is_ok_and(|(_, c)| {
        c.validity().not_after.timestamp()
            < time::OffsetDateTime::now_utc().unix_timestamp() + 30 * 86_400
    })
}

/// `hybrid_only` : refuse tout client qui ne négocie pas X25519MLKEM768 (TLS 1.3 uniquement).
pub fn server(cert: &Path, key: &Path, hybrid_only: bool) -> Result<Arc<ServerConfig>> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .and_then(Iterator::collect)
        .with_context(|| format!("lecture du certificat {}", cert.display()))?;
    let key = PrivateKeyDer::from_pem_file(key)
        .with_context(|| format!("lecture de la clé privée {}", key.display()))?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_certificate_is_short_lived_and_for_servers() {
        let (pem, _) = self_signed(vec!["localhost".into()]).unwrap();
        let der = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
        let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
        let validity = cert.validity();
        let days = (validity.not_after.timestamp() - validity.not_before.timestamp()) / 86_400;
        assert_eq!(days, VALIDITY_DAYS);
        assert!(
            cert.extended_key_usage()
                .unwrap()
                .unwrap()
                .value
                .server_auth
        );
    }
}
