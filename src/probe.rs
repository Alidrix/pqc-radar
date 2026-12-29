//! Sonde active : une simple poignée de main avec un serveur que l'on désigne, sans aucune donnée
//! applicative. Elle voit ce que l'écoute passive ne voit pas : le certificat et la liste SSH.
//! Une liste d'autorisation évite qu'un appelant (un LLM en particulier) ne sonde n'importe quoi.

use crate::algo;
use crate::assess::{advise, Advice};
use crate::engine::{tls_verdict, version_label};
use crate::model::{clean_token, now, Observation, Protocol, Verdict};
use crate::proto::ssh;
use anyhow::{anyhow, bail, ensure, Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};
use serde::Serialize;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(5);

/// Cibles autorisées : `any`, nom exact, `*.domaine`, adresse IP ou réseau `10.0.0.0/8`.
#[derive(Debug, Clone, Default)]
pub struct Allow(pub Vec<String>);

impl Allow {
    pub fn any() -> Allow {
        Allow(vec!["any".into()])
    }

    pub fn permits(&self, host: &str, ip: IpAddr) -> bool {
        self.0.iter().any(|p| {
            if p == "any" || p.eq_ignore_ascii_case(host) {
                true
            } else if let Some(suffix) = p.strip_prefix("*.") {
                host.to_ascii_lowercase()
                    .ends_with(&format!(".{}", suffix.to_ascii_lowercase()))
            } else if let Some((net, bits)) = p.split_once('/') {
                in_network(ip, net, bits)
            } else {
                p.parse::<IpAddr>().is_ok_and(|a| a == ip)
            }
        })
    }
}

fn in_network(ip: IpAddr, net: &str, bits: &str) -> bool {
    let (Ok(net), Ok(bits)) = (net.parse::<IpAddr>(), bits.parse::<u32>()) else {
        return false;
    };
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) if bits <= 32 => {
            let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
            u32::from(a) & mask == u32::from(n) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(n)) if bits <= 128 => {
            let mask = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
            u128::from(a) & mask == u128::from(n) & mask
        }
        _ => false,
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Certificate {
    pub signature: String,
    pub public_key: String,
    pub not_after: String,
    pub expired: bool,
    /// Vrai seulement si la signature et la clé sont post-quantiques.
    pub quantum_safe: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Probe {
    pub target: String,
    #[serde(flatten)]
    pub observation: Observation,
    pub advice: Advice,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate: Option<Certificate>,
    /// Échanges de clés proposés par un serveur SSH.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub offered: Vec<String>,
}

/// `hôte`, `hôte:port` ou `[v6]:port`.
pub fn split_target(target: &str, default_port: u16) -> Result<(String, u16)> {
    let target = target.trim();
    let (host, port) = if let Some(rest) = target.strip_prefix('[') {
        let (host, tail) = rest.split_once(']').context("adresse IPv6 mal formée")?;
        (host, tail.strip_prefix(':'))
    } else if target.matches(':').count() == 1 {
        let (h, p) = target.split_once(':').expect("un deux-points");
        (h, Some(p))
    } else {
        (target, None)
    };
    let port = match port {
        Some(p) => p.parse().context("port invalide")?,
        None => default_port,
    };
    ensure!(
        clean_token(host.as_bytes(), 253).is_some() && !host.contains('/'),
        "nom d'hôte invalide"
    );
    Ok((host.to_string(), port))
}

fn connect(host: &str, port: u16, allow: &Allow) -> Result<(TcpStream, SocketAddr)> {
    let addresses: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .with_context(|| format!("résolution de {host}"))?
        .collect();
    // La liste est vérifiée sur l'adresse réellement contactée, pas seulement sur le nom.
    let allowed: Vec<_> = addresses
        .into_iter()
        .filter(|a| allow.permits(host, a.ip()))
        .collect();
    ensure!(
        !allowed.is_empty(),
        "cible non autorisée : {host} (voir l'option --allow)"
    );
    let mut error = anyhow!("aucune adresse joignable");
    for address in allowed {
        match TcpStream::connect_timeout(&address, TIMEOUT) {
            Ok(stream) => {
                stream.set_read_timeout(Some(TIMEOUT))?;
                stream.set_write_timeout(Some(TIMEOUT))?;
                return Ok((stream, address));
            }
            Err(e) => error = e.into(),
        }
    }
    Err(error.context(format!("connexion à {host}:{port}")))
}

/// Accepte tout certificat : on l'inspecte, on ne lui fait pas confiance et on n'envoie rien.
#[derive(Debug)]
struct Observe(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for Observe {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn oid_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.1" => "RSA",
        "1.2.840.113549.1.1.5" => "RSA-SHA1",
        "1.2.840.113549.1.1.10" => "RSA-PSS",
        "1.2.840.113549.1.1.11" => "RSA-SHA256",
        "1.2.840.113549.1.1.12" => "RSA-SHA384",
        "1.2.840.113549.1.1.13" => "RSA-SHA512",
        "1.2.840.10045.2.1" => "ECDSA",
        "1.2.840.10045.4.3.2" => "ECDSA-SHA256",
        "1.2.840.10045.4.3.3" => "ECDSA-SHA384",
        "1.2.840.10045.4.3.4" => "ECDSA-SHA512",
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        "2.16.840.1.101.3.4.3.17" => "ML-DSA-44",
        "2.16.840.1.101.3.4.3.18" => "ML-DSA-65",
        "2.16.840.1.101.3.4.3.19" => "ML-DSA-87",
        // SLH-DSA (FIPS 205) : douze variantes, de .20 à .31.
        other => match other.strip_prefix("2.16.840.1.101.3.4.3.").map(str::parse) {
            Some(Ok(20..=31)) => "SLH-DSA",
            _ => return format!("OID {other}"),
        },
    }
    .to_string()
}

fn certificate(der: &[u8]) -> Option<Certificate> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    let signature = oid_name(&cert.signature_algorithm.algorithm.to_id_string());
    let public_key = oid_name(&cert.public_key().algorithm.algorithm.to_id_string());
    let not_after = cert.validity().not_after.timestamp().max(0) as u64;
    let pq = |s: &str| s.starts_with("ML-DSA") || s.starts_with("SLH-DSA");
    Some(Certificate {
        quantum_safe: pq(&signature) && pq(&public_key),
        signature,
        public_key,
        not_after: crate::report::iso8601(not_after),
        expired: not_after < now(),
    })
}

pub fn tls(host: &str, port: u16, allow: &Allow) -> Result<Probe> {
    let (mut stream, address) = connect(host, port, allow)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Observe(provider)))
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_string()).context("nom de serveur invalide")?;
    let mut session = ClientConnection::new(Arc::new(config), name)?;
    let deadline = Instant::now() + TIMEOUT * 2;
    while session.is_handshaking() {
        ensure!(Instant::now() < deadline, "poignée de main trop longue");
        session
            .complete_io(&mut stream)
            .context("échec de la poignée de main TLS (serveur limité à TLS 1.0/1.1, certificat d'un type non géré, ou service non TLS)")?;
    }
    let version = session.protocol_version().map_or(0, u16::from);
    let suite = session
        .negotiated_cipher_suite()
        .map_or(0, |s| u16::from(s.suite()));
    let group = session
        .negotiated_key_exchange_group()
        .map(|g| u16::from(g.name()));
    let verdict = tls_verdict(version, suite, group);
    let certificate = session
        .peer_certificates()
        .and_then(|c| c.first())
        .and_then(|c| certificate(c));
    // Fermeture propre, sans échec si le serveur a déjà raccroché.
    session.send_close_notify();
    let _ = session.complete_io(&mut stream);
    let blocker = (!verdict.is_quantum_safe()).then_some(crate::model::Blocker::Serveur);
    Ok(Probe {
        target: format!("{host}:{port}"),
        observation: Observation {
            protocol: Protocol::Tls,
            client: None,
            server: address,
            // Sonder une adresse ne donne pas de nom : le service observé sur le réseau n'en a pas
            // non plus, et les deux ne doivent pas faire doublon dans l'inventaire.
            name: host.parse::<IpAddr>().is_err().then(|| host.to_string()),
            version: Some(version_label(version).into()),
            kex: group.map(algo::group_name),
            cipher: Some(algo::cipher_name(suite)),
            verdict,
            blocker,
            ts: now(),
        },
        advice: advise(Protocol::Tls, verdict, blocker),
        certificate,
        offered: Vec::new(),
    })
}

/// Le meilleur échange proposé. Un nom inconnu ne l'emporte jamais sur un algorithme connu.
fn best_kex(offered: &[String]) -> (Verdict, Option<String>) {
    offered
        .iter()
        .filter_map(|k| Some((algo::ssh_verdict(k)?, k)))
        .min_by_key(|(v, _)| (*v == Verdict::Unknown, *v))
        .map_or((Verdict::Unknown, None), |(v, k)| (v, Some(k.clone())))
}

pub fn ssh(host: &str, port: u16, allow: &Allow) -> Result<Probe> {
    let (mut stream, address) = connect(host, port, allow)?;
    stream.write_all(b"SSH-2.0-PQCRadar_0.2\r\n")?;
    let mut data = Vec::new();
    let mut chunk = [0u8; 4096];
    let deadline = Instant::now() + TIMEOUT * 2;
    let server = loop {
        if let Some(kex) = ssh::parse(&data) {
            break kex;
        }
        ensure!(
            data.len() < 64 * 1024 && Instant::now() < deadline,
            "pas de KEXINIT SSH"
        );
        match stream.read(&mut chunk)? {
            0 => bail!("connexion fermée avant le KEXINIT SSH"),
            n => data.extend_from_slice(&chunk[..n]),
        }
    };
    // Capacité du serveur : le meilleur algorithme proposé. La présence d'algorithmes SHA-1 à côté
    // est signalée par le verdict « obsolète » seulement s'il n'y a rien de mieux.
    let (verdict, kex) = best_kex(&server.kex);
    let blocker = (!verdict.is_quantum_safe()).then_some(crate::model::Blocker::Serveur);
    Ok(Probe {
        target: format!("{host}:{port}"),
        observation: Observation {
            protocol: Protocol::Ssh,
            client: None,
            server: address,
            name: server.software,
            version: Some("2.0".into()),
            kex,
            cipher: None,
            verdict,
            blocker,
            ts: now(),
        },
        advice: advise(Protocol::Ssh, verdict, blocker),
        certificate: None,
        offered: server.kex,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allow_list() {
        let allow = Allow(vec![
            "10.0.0.0/8".into(),
            "*.lab".into(),
            "intra".into(),
            "fd00::/8".into(),
        ]);
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(allow.permits("x", ip("10.9.9.9")));
        assert!(allow.permits("web.lab", ip("8.8.8.8")));
        assert!(allow.permits("intra", ip("1.1.1.1")));
        assert!(allow.permits("y", ip("fd00::1")));
        assert!(!allow.permits("evil.com", ip("192.168.1.1")));
        assert!(!allow.permits("notlab", ip("11.0.0.1")));
        assert!(!Allow::default().permits("localhost", ip("127.0.0.1")));
    }

    #[test]
    fn unknown_kex_never_hides_a_known_one() {
        let offered =
            |list: &[&str]| best_kex(&list.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(
            offered(&["nouveau-kex@exemple", "curve25519-sha256"]).0,
            Verdict::Classic
        );
        assert_eq!(
            offered(&["curve25519-sha256", "mlkem768x25519-sha256"]).0,
            Verdict::Hybrid
        );
        assert_eq!(offered(&["nouveau-kex@exemple"]).0, Verdict::Unknown);
    }

    #[test]
    fn targets() {
        assert_eq!(split_target("a.lab", 443).unwrap(), ("a.lab".into(), 443));
        assert_eq!(
            split_target("a.lab:8443", 443).unwrap(),
            ("a.lab".into(), 8443)
        );
        assert_eq!(split_target("[::1]:22", 443).unwrap(), ("::1".into(), 22));
        assert_eq!(split_target("fd00::2", 22).unwrap(), ("fd00::2".into(), 22));
        assert!(split_target("http://a.lab", 443).is_err());
        assert!(split_target("a b", 443).is_err());
    }
}
