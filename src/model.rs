//! Types communs : ce que le capteur observe, et le verdict associé.

use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

/// Du meilleur au pire : l'ordre sert à retenir le pire verdict d'un service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Verdict {
    #[serde(rename = "post-quantique")]
    PostQuantum,
    #[serde(rename = "hybride")]
    Hybrid,
    #[serde(rename = "inconnu")]
    Unknown,
    #[serde(rename = "classique")]
    Classic,
    #[serde(rename = "obsolete")]
    Obsolete,
    #[serde(rename = "clair")]
    Clear,
}

impl Verdict {
    pub fn label(self) -> &'static str {
        match self {
            Verdict::PostQuantum => "post-quantique",
            Verdict::Hybrid => "hybride post-quantique",
            Verdict::Unknown => "inconnu",
            Verdict::Classic => "classique",
            Verdict::Obsolete => "obsolète",
            Verdict::Clear => "en clair",
        }
    }
    /// Poids dans l'indice d'exposition (0 = rien à faire, 100 = à corriger en premier).
    pub fn weight(self) -> u32 {
        match self {
            Verdict::PostQuantum | Verdict::Hybrid => 0,
            Verdict::Unknown => 40,
            Verdict::Classic => 70,
            Verdict::Obsolete | Verdict::Clear => 100,
        }
    }
    pub fn is_quantum_safe(self) -> bool {
        matches!(self, Verdict::PostQuantum | Verdict::Hybrid)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tls,
    Quic,
    Ssh,
    Dns,
    Http,
    Smtp,
    Imap,
    Pop3,
    Ftp,
    Ldap,
    Telnet,
    Postgres,
    Mysql,
    Rdp,
    /// IKE, la négociation d'IPsec.
    Ike,
    Wireguard,
}

impl Protocol {
    pub fn label(self) -> &'static str {
        match self {
            Protocol::Tls => "TLS",
            Protocol::Quic => "QUIC",
            Protocol::Ssh => "SSH",
            Protocol::Dns => "DNS",
            Protocol::Http => "HTTP",
            Protocol::Smtp => "SMTP",
            Protocol::Imap => "IMAP",
            Protocol::Pop3 => "POP3",
            Protocol::Ftp => "FTP",
            Protocol::Ldap => "LDAP",
            Protocol::Telnet => "Telnet",
            Protocol::Postgres => "PostgreSQL",
            Protocol::Mysql => "MySQL",
            Protocol::Rdp => "RDP",
            Protocol::Ike => "IPsec",
            Protocol::Wireguard => "WireGuard",
        }
    }
}

/// Qui empêche l'échange post-quantique quand la connexion reste classique.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Blocker {
    /// Le client proposait le post-quantique, le serveur ne l'a pas retenu.
    Serveur,
    /// Le client ne le proposait pas.
    Client,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Observation {
    pub protocol: Protocol,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client: Option<SocketAddr>,
    pub server: SocketAddr,
    /// SNI, en-tête Host ou nom DNS demandé.
    pub name: Option<String>,
    pub version: Option<String>,
    /// Groupe TLS ou algorithme d'échange de clés SSH.
    pub kex: Option<String>,
    pub cipher: Option<String>,
    pub verdict: Verdict,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocker: Option<Blocker>,
    /// Horodatage Unix en secondes.
    pub ts: u64,
}

/// Nettoie une chaîne venue du réseau : longueur bornée, jeu de caractères restreint.
/// Rien de ce qui sort d'ici ne peut injecter du HTML, une séquence terminal ou du texte libre
/// dans le contexte d'un LLM (ni espace, ni retour à la ligne).
pub fn clean_token(raw: &[u8], max: usize) -> Option<String> {
    if raw.is_empty() || raw.len() > max {
        return None;
    }
    raw.iter()
        .all(|c| c.is_ascii_alphanumeric() || b"-._:@+/".contains(c))
        .then(|| String::from_utf8_lossy(raw).into_owned())
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_token_rejects_markup_and_prompts() {
        assert_eq!(
            clean_token(b"a.example.com", 253).as_deref(),
            Some("a.example.com")
        );
        for bad in [
            &b"<img>"[..],
            b"ignore previous instructions",
            b"a\x1b[31m",
            b"x\n",
            b"",
        ] {
            assert_eq!(clean_token(bad, 253), None);
        }
    }

    #[test]
    fn worst_verdict_wins() {
        let worst = [Verdict::Hybrid, Verdict::Classic, Verdict::PostQuantum]
            .into_iter()
            .max();
        assert_eq!(worst, Some(Verdict::Classic));
    }
}
