//! Serveur et client QUIC minimaux pour le laboratoire et les essais.
//!
//!   quic_lab serve 0.0.0.0:4443
//!   quic_lab client hote:4443 nom.lab [--classique]

use anyhow::{Context, Result};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::rustls::{self, pki_types::PrivateKeyDer};
use std::net::ToSocketAddrs;
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    match args.first().map(String::as_str) {
        Some("serve") => {
            let made = rcgen::generate_simple_self_signed(vec!["quic.lab".to_string()])?;
            let key = PrivateKeyDer::Pkcs8(made.key_pair.serialize_der().into());
            let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_no_client_auth()
                .with_single_cert(vec![made.cert.der().clone()], key)?;
            tls.alpn_protocols = vec![b"hq-interop".to_vec(), b"h3".to_vec()];
            let config =
                quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
            let endpoint =
                quinn::Endpoint::server(config, args.get(1).context("adresse")?.parse()?)?;
            while let Some(incoming) = endpoint.accept().await {
                tokio::spawn(async move {
                    if let Ok(connection) = incoming.await {
                        connection.closed().await;
                    }
                });
            }
        }
        Some("client") => {
            let target = args.get(1).context("cible")?;
            let name = args.get(2).context("nom")?;
            if args.iter().any(|a| a == "--classique") {
                provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
            }
            let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider.clone()))
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider)))
                .with_no_client_auth();
            tls.alpn_protocols = vec![b"hq-interop".to_vec()];
            let address = target
                .to_socket_addrs()?
                .next()
                .context("adresse introuvable")?;
            let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse()?)?;
            endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
                QuicClientConfig::try_from(tls)?,
            )));
            let connection = endpoint.connect(address, name)?.await?;
            println!("QUIC OK {target} ({name})");
            connection.close(0u32.into(), b"fin");
            endpoint.wait_idle().await;
        }
        _ => anyhow::bail!(
            "usage : quic_lab serve <adresse> | client <hôte:port> <nom> [--classique]"
        ),
    }
    Ok(())
}

/// Laboratoire uniquement : le certificat jetable du serveur est accepté sans contrôle.
#[derive(Debug)]
struct AnyCertificate(rustls::crypto::CryptoProvider);

impl rustls::client::danger::ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}
