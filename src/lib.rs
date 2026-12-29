//! PQC Radar : inventaire post-quantique et fuites de métadonnées d'un réseau.
#![forbid(unsafe_code)]

pub mod algo;
pub mod assess;
pub mod audit;
pub mod capture;
pub mod cbom;
pub mod demo;
pub mod engine;
pub mod ingest;
pub mod inventory;
pub mod mcp;
pub mod model;
pub mod probe;
pub mod proto;
pub mod report;
pub mod server;
pub mod shield;
pub mod tlsconf;
pub mod tools;

/// Ferme les connexions qui n'envoient pas de requête complète à temps : sans cela, un inconnu
/// peut en accumuler sans limite, avant même de présenter un jeton. HTTP/1.1 seulement, car la
/// détection automatique du protocole, elle, n'a pas de délai.
pub(crate) fn close_idle<A: axum_server::Address, B>(
    server: axum_server::Server<A, B>,
) -> axum_server::Server<A, B> {
    let mut server = server.http1_only();
    server
        .http_builder()
        .http1()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(std::time::Duration::from_secs(20));
    server
}

#[cfg(test)]
mod testnet;

use std::path::Path;

/// Écrit un fichier lisible par le seul propriétaire (jetons, clés, inventaire).
pub fn private_file(path: &Path, content: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(content)
}

/// Jeton aléatoire de 256 bits en hexadécimal.
pub fn random_token() -> String {
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};
    let mut b = [0u8; 32];
    SystemRandom::new()
        .fill(&mut b)
        .expect("générateur aléatoire");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Comparaison en temps constant de deux secrets.
pub fn same_secret(a: &str, b: &str) -> bool {
    use aws_lc_rs::hmac;
    let key = hmac::Key::new(hmac::HMAC_SHA256, b"pqc-radar");
    let tag = hmac::sign(&key, a.as_bytes());
    hmac::verify(&key, b.as_bytes(), tag.as_ref()).is_ok()
}
