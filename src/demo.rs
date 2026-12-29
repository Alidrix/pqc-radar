//! Données fictives pour découvrir la console sans capture. La console les signale comme telles.

use crate::model::{Blocker, Observation, Protocol, Verdict};

type Row = (
    Protocol,
    &'static str,
    &'static str,
    Option<&'static str>,
    Option<&'static str>,
    Verdict,
    Option<Blocker>,
);

const ROWS: &[Row] = &[
    (
        Protocol::Tls,
        "10.20.0.10:443",
        "www.exemple.lab",
        Some("1.3"),
        Some("X25519MLKEM768"),
        Verdict::Hybrid,
        None,
    ),
    (
        Protocol::Quic,
        "10.20.0.10:443",
        "cdn.exemple.lab",
        Some("1.3"),
        Some("X25519MLKEM768"),
        Verdict::Hybrid,
        None,
    ),
    (
        Protocol::Tls,
        "10.20.0.11:443",
        "mail.exemple.lab",
        Some("1.3"),
        Some("X25519"),
        Verdict::Classic,
        Some(Blocker::Serveur),
    ),
    (
        Protocol::Tls,
        "10.20.0.12:443",
        "intranet.exemple.lab",
        Some("1.2"),
        Some("secp256r1"),
        Verdict::Classic,
        Some(Blocker::Serveur),
    ),
    (
        Protocol::Tls,
        "10.20.0.13:8443",
        "erp.exemple.lab",
        Some("1.1"),
        Some("RSA"),
        Verdict::Obsolete,
        Some(Blocker::Serveur),
    ),
    (
        Protocol::Tls,
        "10.20.0.14:443",
        "api.exemple.lab",
        Some("1.3"),
        Some("X25519"),
        Verdict::Classic,
        Some(Blocker::Client),
    ),
    (
        Protocol::Ssh,
        "10.20.0.20:22",
        "OpenSSH_10.0",
        Some("2.0"),
        Some("mlkem768x25519-sha256"),
        Verdict::Hybrid,
        None,
    ),
    (
        Protocol::Ssh,
        "10.20.0.21:22",
        "OpenSSH_8.9p1",
        Some("2.0"),
        Some("curve25519-sha256"),
        Verdict::Classic,
        Some(Blocker::Serveur),
    ),
    (
        Protocol::Dns,
        "10.20.0.53:53",
        "paie.exemple.lab",
        None,
        None,
        Verdict::Clear,
        None,
    ),
    (
        Protocol::Http,
        "10.20.0.30:80",
        "imprimante.exemple.lab",
        None,
        None,
        Verdict::Clear,
        None,
    ),
    (
        Protocol::Tls,
        "10.20.0.15:443",
        "git.exemple.lab",
        Some("1.3"),
        Some("SecP256r1MLKEM768"),
        Verdict::Hybrid,
        None,
    ),
    (
        Protocol::Tls,
        "10.20.0.16:11434",
        "llm.exemple.lab",
        Some("1.3"),
        Some("X25519MLKEM768"),
        Verdict::Hybrid,
        None,
    ),
    (
        Protocol::Postgres,
        "10.20.0.50:5432",
        "",
        None,
        None,
        Verdict::Clear,
        None,
    ),
    (
        Protocol::Rdp,
        "10.20.0.60:3389",
        "",
        None,
        Some("RSA"),
        Verdict::Obsolete,
        None,
    ),
    // VPN : l'identité voyage chiffrée, il n'y a donc pas de nom.
    (
        Protocol::Ike,
        "10.20.0.40:500",
        "",
        Some("2.0"),
        Some("modp2048"),
        Verdict::Classic,
        Some(Blocker::Serveur),
    ),
    (
        Protocol::Wireguard,
        "10.20.0.41:51820",
        "",
        None,
        Some("X25519"),
        Verdict::Classic,
        None,
    ),
];

/// Observation fictive numéro `i` (la suite est déterministe).
pub fn observation(i: u64, ts: u64) -> Observation {
    // Parcours pseudo-aléatoire mais reproductible des services.
    let row = if i < ROWS.len() as u64 {
        i
    } else {
        (i.wrapping_mul(2_654_435_761) >> 7) % ROWS.len() as u64
    };
    let (protocol, server, name, version, kex, verdict, blocker) = ROWS[row as usize];
    Observation {
        protocol,
        client: Some(std::net::SocketAddr::from((
            [10, 30, (i % 7) as u8, (i % 200) as u8 + 1],
            50000,
        ))),
        server: server.parse().expect("adresse de démonstration"),
        name: (!name.is_empty()).then(|| name.into()),
        version: version.map(Into::into),
        kex: kex.map(Into::into),
        cipher: None,
        verdict,
        blocker,
        ts,
    }
}
