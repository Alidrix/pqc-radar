//! Ce qu'il faut faire : indice d'exposition, priorité et action proposée par service.

use crate::inventory::Service;
use crate::model::{Blocker, Protocol, Verdict};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Priority {
    Ok,
    Verifier,
    Moyenne,
    Haute,
}

#[derive(Debug, Clone, Serialize)]
pub struct Advice {
    pub priority: Priority,
    pub action: &'static str,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Summary {
    /// 0 = rien d'exposé, 100 = tout est en clair ou obsolète. Absent sans observation.
    pub index: Option<u32>,
    pub services: usize,
    pub quantum_safe: usize,
    pub classic: usize,
    pub obsolete: usize,
    pub clear: usize,
    pub unknown: usize,
    pub regressions: u32,
}

pub fn summary(services: &[Service]) -> Summary {
    let mut s = Summary {
        services: services.len(),
        ..Summary::default()
    };
    let mut total = 0u64;
    for service in services {
        total += u64::from(service.verdict.weight());
        s.regressions += service.regressions;
        match service.verdict {
            Verdict::PostQuantum | Verdict::Hybrid => s.quantum_safe += 1,
            Verdict::Classic => s.classic += 1,
            Verdict::Obsolete => s.obsolete += 1,
            Verdict::Clear => s.clear += 1,
            Verdict::Unknown => s.unknown += 1,
        }
    }
    // Moyenne des poids par service : un service très bavard ne masque pas les autres.
    let n = services.len() as u64;
    s.index = (n > 0).then(|| ((total + n / 2) / n) as u32);
    s
}

pub fn advise(protocol: Protocol, verdict: Verdict, blocker: Option<Blocker>) -> Advice {
    use Priority::*;
    let (priority, action) = match (verdict, protocol, blocker) {
        (Verdict::PostQuantum | Verdict::Hybrid, ..) => (Ok, "Aucune action sur l'échange de clés."),
        (Verdict::Clear, Protocol::Dns, _) => (
            Haute,
            "Chiffrer le DNS (DoT ou DoH) vers un résolveur de confiance : les noms consultés sont lisibles.",
        ),
        (Verdict::Clear, Protocol::Smtp | Protocol::Imap | Protocol::Pop3, _) => (
            Haute,
            "Exiger STARTTLS ou passer au TLS implicite (ports 465, 993, 995) : identifiants et courriels lisibles.",
        ),
        (Verdict::Clear, Protocol::Ftp, _) => (Haute, "Remplacer par SFTP ou imposer FTPS (AUTH TLS) : mot de passe et fichiers lisibles."),
        (Verdict::Clear, Protocol::Ldap, _) => (Haute, "Imposer LDAPS (636) ou StartTLS : mots de passe et annuaire lisibles."),
        (Verdict::Clear, Protocol::Telnet, _) => (Haute, "Désactiver Telnet et utiliser SSH : la session entière est lisible."),
        (Verdict::Clear, Protocol::Postgres, _) => (Haute, "Exiger TLS (hostssl dans pg_hba.conf, sslmode=verify-full côté client) : requêtes et données lisibles."),
        (Verdict::Clear, Protocol::Mysql, _) => (Haute, "Exiger TLS (require_secure_transport=ON, certificat vérifié côté client) : requêtes et données lisibles."),
        (Verdict::Obsolete, Protocol::Rdp, _) => (Haute, "Imposer TLS 1.2 ou plus avec NLA : la sécurité RDP d'origine (RC4) et les anciennes versions de TLS sont cassables."),
        (Verdict::Classic, Protocol::Rdp, _) => (Moyenne, "Vérifier si votre Windows propose le post-quantique en TLS ; sinon, n'exposer RDP qu'à travers un tunnel post-quantique."),
        (Verdict::Clear, ..) => (Haute, "Passer le service en HTTPS et rediriger HTTP : tout est lisible et modifiable."),
        (Verdict::Obsolete, Protocol::Ike, _) => (Haute, "Passer en IKEv2 avec AES-GCM, un groupe d'au moins 2048 bits et ML-KEM-768 en échange additionnel."),
        (Verdict::Unknown, Protocol::Ike, _) => (Verifier, "Si une clé prépartagée post-quantique est annoncée (PPK, RFC 8784), vérifier qu'elle est exigée des deux côtés."),
        (Verdict::Classic, Protocol::Ike, Some(Blocker::Client)) => (Moyenne, "Mettre à jour l'initiateur du tunnel pour qu'il propose ML-KEM-768 (IKEv2, RFC 9370)."),
        (Verdict::Classic, Protocol::Ike, _) => (Moyenne, "Ajouter ML-KEM-768 en échange additionnel sur la passerelle VPN (RFC 9370 ; strongSwan 6 : …-x25519-ke1_mlkem768)."),
        (Verdict::Classic, Protocol::Wireguard, _) => (Moyenne, "WireGuard n'échange qu'en X25519 : ajouter une PresharedKey renouvelée. L'écoute ne peut pas voir si elle existe déjà."),
        (Verdict::Obsolete, Protocol::Ssh, _) => (Haute, "Retirer les échanges de clés SHA-1 de sshd_config."),
        (Verdict::Obsolete, ..) => (
            Haute,
            "Désactiver TLS antérieur à 1.2 et les suites à échange de clés RSA (aucune confidentialité persistante).",
        ),
        (Verdict::Classic, Protocol::Ssh, Some(Blocker::Client)) => {
            (Moyenne, "Mettre à jour les clients SSH (OpenSSH 9.9 ou plus récent) et vérifier l'ordre de leurs KexAlgorithms.")
        }
        (Verdict::Classic, Protocol::Ssh, _) => {
            (Moyenne, "Mettre à jour le serveur SSH (OpenSSH 9.9+ : mlkem768x25519-sha256) et vérifier KexAlgorithms.")
        }
        (Verdict::Classic, Protocol::Postgres, Some(Blocker::Serveur)) => (Moyenne, "Côté serveur : PostgreSQL 18 avec OpenSSL 3.5+, ssl_groups = 'X25519MLKEM768:X25519'."),
        // Le bouclier ne relaie que du HTTP, et la sonde ne sait pas faire STARTTLS.
        (Verdict::Classic, Protocol::Tls, Some(Blocker::Serveur)) => (
            Moyenne,
            "Côté serveur : activer TLS 1.3 et X25519MLKEM768 (OpenSSL 3.5+) ou placer le bouclier PQC Radar devant le service.",
        ),
        (Verdict::Classic, _, Some(Blocker::Serveur)) => (
            Moyenne,
            "Côté serveur : mettre à jour sa bibliothèque TLS (OpenSSL 3.5+) et autoriser X25519MLKEM768 en TLS 1.3.",
        ),
        (Verdict::Classic, Protocol::Tls | Protocol::Quic, Some(Blocker::Client)) => (
            Moyenne,
            "Côté client : mettre à jour navigateurs et bibliothèques, puis vérifier le serveur avec la sonde.",
        ),
        (Verdict::Classic, _, Some(Blocker::Client)) => (Moyenne, "Côté client : mettre à jour les bibliothèques TLS des applications (OpenSSL 3.5+)."),
        (Verdict::Classic, Protocol::Tls | Protocol::Quic, _) => (Moyenne, "Vérifier le serveur avec la sonde active, puis activer l'hybride."),
        (Verdict::Classic, ..) => (Moyenne, "Activer X25519MLKEM768 (TLS 1.3) sur le serveur et ses clients."),
        (Verdict::Unknown, ..) => (Verifier, "Algorithme non reconnu : vérifier manuellement."),
    };
    Advice { priority, action }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_bounds() {
        assert_eq!(summary(&[]).index, None);
        assert_eq!(
            advise(Protocol::Tls, Verdict::Hybrid, None).priority,
            Priority::Ok
        );
        assert_eq!(
            advise(Protocol::Http, Verdict::Clear, None).priority,
            Priority::Haute
        );
        assert!(
            advise(Protocol::Tls, Verdict::Classic, Some(Blocker::Serveur))
                .action
                .contains("serveur")
        );
    }

    /// Le bouclier ne relaie que du HTTP et la sonde ne fait pas STARTTLS : ne pas les proposer
    /// pour les autres protocoles.
    #[test]
    fn tools_are_suggested_only_where_they_work() {
        use Protocol::*;
        for protocol in [Smtp, Imap, Ldap, Postgres, Mysql, Rdp, Ike, Wireguard] {
            for blocker in [None, Some(Blocker::Client), Some(Blocker::Serveur)] {
                let action = advise(protocol, Verdict::Classic, blocker).action;
                assert!(
                    !action.contains("bouclier") && !action.contains("sonde"),
                    "{protocol:?} : {action}"
                );
            }
        }
    }
}
