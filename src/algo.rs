//! Catalogue des groupes TLS, des échanges de clés SSH et des suites : noms, verdicts, explications.

use crate::model::Verdict;

pub struct Group {
    pub id: u16,
    pub name: &'static str,
    pub verdict: Verdict,
}

macro_rules! groups {
    ($($id:expr, $name:expr, $v:ident;)*) => {
        pub const GROUPS: &[Group] = &[$(Group { id: $id, name: $name, verdict: Verdict::$v }),*];
    };
}

// Registre IANA « TLS Supported Groups ».
groups! {
    4588, "X25519MLKEM768", Hybrid;
    4587, "SecP256r1MLKEM768", Hybrid;
    4589, "SecP384r1MLKEM1024", Hybrid;
    25497, "X25519Kyber768Draft00", Hybrid;
    25498, "SecP256r1Kyber768Draft00", Hybrid;
    4590, "curveSM2MLKEM768", Hybrid;
    512, "MLKEM512", PostQuantum;
    513, "MLKEM768", PostQuantum;
    514, "MLKEM1024", PostQuantum;
    29, "X25519", Classic;
    30, "X448", Classic;
    23, "secp256r1", Classic;
    24, "secp384r1", Classic;
    25, "secp521r1", Classic;
    256, "ffdhe2048", Classic;
    257, "ffdhe3072", Classic;
    258, "ffdhe4096", Classic;
    259, "ffdhe6144", Classic;
    260, "ffdhe8192", Classic;
    19, "secp192r1", Obsolete;
    21, "secp224r1", Obsolete;
    22, "secp256k1", Classic;
    26, "brainpoolP256r1", Classic;
    27, "brainpoolP384r1", Classic;
    28, "brainpoolP512r1", Classic;
    31, "brainpoolP256r1tls13", Classic;
    32, "brainpoolP384r1tls13", Classic;
    33, "brainpoolP512r1tls13", Classic;
    41, "curveSM2", Classic;
}

pub fn group(id: u16) -> Option<&'static Group> {
    GROUPS.iter().find(|g| g.id == id)
}

/// Les valeurs GREASE (RFC 8701) sont du bruit volontaire, à ignorer.
pub fn is_grease(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff
}

pub fn group_name(id: u16) -> String {
    group(id).map_or_else(|| format!("groupe-{id}"), |g| g.name.to_string())
}

pub fn group_verdict(id: u16) -> Verdict {
    group(id).map_or(Verdict::Unknown, |g| g.verdict)
}

/// Échange de clés SSH. Les pseudo-algorithmes de signalisation renvoient `None`.
pub fn ssh_verdict(name: &str) -> Option<Verdict> {
    let base = name.split('@').next().unwrap_or(name);
    if base.starts_with("ext-info-") || base.starts_with("kex-strict-") {
        return None;
    }
    Some(if base.contains("mlkem") || base.contains("sntrup") {
        Verdict::Hybrid
    } else if base == "diffie-hellman-group1-sha1"
        || base == "diffie-hellman-group-exchange-sha1"
        || base == "diffie-hellman-group14-sha1"
        || base == "rsa1024-sha1"
        || base.starts_with("gss-group1-")
    {
        Verdict::Obsolete
    } else if base.starts_with("curve25519")
        || base.starts_with("curve448")
        || base.starts_with("ecdh-")
        || base.starts_with("diffie-hellman-")
    {
        Verdict::Classic
    } else {
        Verdict::Unknown
    })
}

pub fn cipher_name(id: u16) -> String {
    match id {
        0x1301 => "TLS_AES_128_GCM_SHA256",
        0x1302 => "TLS_AES_256_GCM_SHA384",
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256",
        0xc02b => "ECDHE-ECDSA-AES128-GCM-SHA256",
        0xc02c => "ECDHE-ECDSA-AES256-GCM-SHA384",
        0xc02f => "ECDHE-RSA-AES128-GCM-SHA256",
        0xc030 => "ECDHE-RSA-AES256-GCM-SHA384",
        0xcca8 => "ECDHE-RSA-CHACHA20-POLY1305",
        0xcca9 => "ECDHE-ECDSA-CHACHA20-POLY1305",
        0x009c => "RSA-AES128-GCM-SHA256",
        0x009d => "RSA-AES256-GCM-SHA384",
        0x002f => "RSA-AES128-CBC-SHA",
        0x0035 => "RSA-AES256-CBC-SHA",
        0x000a => "RSA-3DES-CBC-SHA",
        _ => return format!("suite-0x{id:04x}"),
    }
    .to_string()
}

/// Suites à échange de clés RSA : aucune confidentialité persistante, une clé volée suffit.
pub fn is_rsa_key_exchange(suite: u16) -> bool {
    // Registre IANA : les suites TLS_RSA_* seulement. Dans la plage CCM, les TLS_DHE_RSA_*
    // (0xc09e, 0xc09f, 0xc0a2, 0xc0a3) sont intercalées et ne doivent pas être comptées.
    matches!(
        suite,
        0x0001..=0x000a
            | 0x002f
            | 0x0035
            | 0x003b..=0x003d
            | 0x0041
            | 0x0084
            | 0x009c
            | 0x009d
            | 0x00ba
            | 0x00c0
            | 0xc050
            | 0xc051
            | 0xc07a
            | 0xc07b
            | 0xc09c
            | 0xc09d
            | 0xc0a0
            | 0xc0a1
    )
}

/// Explique un nom d'algorithme (groupe TLS, échange SSH ou signature) à un humain ou un LLM.
pub fn explain(name: &str) -> (Verdict, String) {
    let lower = name.to_ascii_lowercase();
    let verdict = GROUPS
        .iter()
        .find(|g| g.name.eq_ignore_ascii_case(name))
        .map(|g| g.verdict)
        .or_else(|| {
            if lower.contains("ml-dsa") || lower.contains("mldsa") || lower.contains("slh-dsa") {
                Some(Verdict::PostQuantum)
            } else if lower == "rsa" || lower.starts_with("ecdsa") || lower.starts_with("ed25519") {
                Some(Verdict::Classic)
            } else {
                crate::proto::vpn::name_verdict(name)
                    .or_else(|| ssh_verdict(&lower).filter(|v| *v != Verdict::Unknown))
            }
        })
        .unwrap_or(Verdict::Unknown);
    let why = match verdict {
        Verdict::Hybrid => "Combine un algorithme classique et un algorithme post-quantique : il faut casser les deux. C'est le choix recommandé pendant la transition.",
        Verdict::PostQuantum => "Algorithme post-quantique seul. L'hybridation reste recommandée pendant la transition (position de l'ANSSI).",
        Verdict::Classic => "Vulnérable à l'algorithme de Shor sur un futur ordinateur quantique. Les échanges enregistrés aujourd'hui pourront alors être déchiffrés.",
        Verdict::Obsolete => "Faible dès aujourd'hui, sans ordinateur quantique. À retirer en priorité.",
        _ => "Algorithme non reconnu par PQC Radar : à vérifier à la main.",
    };
    (verdict, why.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification() {
        assert_eq!(group_verdict(4588), Verdict::Hybrid);
        assert_eq!(group_verdict(29), Verdict::Classic);
        assert_eq!(group_verdict(9999), Verdict::Unknown);
        assert_eq!(ssh_verdict("mlkem768x25519-sha256"), Some(Verdict::Hybrid));
        assert_eq!(
            ssh_verdict("sntrup761x25519-sha512@openssh.com"),
            Some(Verdict::Hybrid)
        );
        assert_eq!(ssh_verdict("curve25519-sha256"), Some(Verdict::Classic));
        assert_eq!(
            ssh_verdict("diffie-hellman-group1-sha1"),
            Some(Verdict::Obsolete)
        );
        assert_eq!(ssh_verdict("kex-strict-c-v00@openssh.com"), None);
        assert_eq!(group_verdict(31), Verdict::Classic);
        // TLS_RSA_* : échange RSA. TLS_DHE_RSA_* de la même plage : échange éphémère.
        assert!([0x000a, 0x009c, 0xc09c, 0xc0a1].map(is_rsa_key_exchange) == [true; 4]);
        assert!(
            [0x009e, 0xc09e, 0xc09f, 0xc0a2, 0xc0a3, 0xc02f].map(is_rsa_key_exchange) == [false; 6]
        );
        assert_eq!(explain("x25519mlkem768").0, Verdict::Hybrid);
        assert_eq!(explain("ML-DSA-65").0, Verdict::PostQuantum);
    }

    #[test]
    fn grease() {
        assert!(is_grease(0x0a0a) && is_grease(0xfafa));
        assert!(!is_grease(29) && !is_grease(4588));
    }
}
