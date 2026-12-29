//! VPN : IKE (IPsec) et WireGuard. Un VPN enregistré aujourd'hui est la cible même du
//! « capturer maintenant, déchiffrer plus tard », et le début de sa négociation voyage en clair.
//!
//! IKEv2 : RFC 7296, échanges de clés additionnels RFC 9370, clé prépartagée RFC 8784. Les numéros
//! de ML-KEM viennent du registre IANA (brouillon draft-ietf-ipsecme-ikev2-mlkem).

use super::Reader;
use crate::model::Verdict;

/// `(numéro, nom, verdict)` des méthodes d'échange de clés du registre IKEv2.
const METHODS: [(u16, &str, Verdict); 30] = [
    (1, "modp768", Verdict::Obsolete),
    (2, "modp1024", Verdict::Obsolete),
    (5, "modp1536", Verdict::Obsolete),
    (14, "modp2048", Verdict::Classic),
    (15, "modp3072", Verdict::Classic),
    (16, "modp4096", Verdict::Classic),
    (17, "modp6144", Verdict::Classic),
    (18, "modp8192", Verdict::Classic),
    (19, "secp256r1", Verdict::Classic),
    (20, "secp384r1", Verdict::Classic),
    (21, "secp521r1", Verdict::Classic),
    (22, "modp1024s160", Verdict::Obsolete),
    (23, "modp2048s224", Verdict::Obsolete),
    (24, "modp2048s256", Verdict::Obsolete),
    (25, "secp192r1", Verdict::Obsolete),
    (26, "secp224r1", Verdict::Classic),
    (27, "brainpoolP224r1", Verdict::Classic),
    (28, "brainpoolP256r1", Verdict::Classic),
    (29, "brainpoolP384r1", Verdict::Classic),
    (30, "brainpoolP512r1", Verdict::Classic),
    (31, "X25519", Verdict::Classic),
    (32, "X448", Verdict::Classic),
    (33, "gost256", Verdict::Classic),
    (34, "gost512", Verdict::Classic),
    (35, "ML-KEM-512", Verdict::PostQuantum),
    (36, "ML-KEM-768", Verdict::PostQuantum),
    (37, "ML-KEM-1024", Verdict::PostQuantum),
    // Groupes retirés de TLS mais encore vus sur de vieux tunnels.
    (3, "gf2n155", Verdict::Obsolete),
    (4, "gf2n185", Verdict::Obsolete),
    (0, "aucun", Verdict::Obsolete),
];

fn is_ml_kem(id: u16) -> bool {
    (35..=37).contains(&id)
}

fn method_name(id: u16) -> String {
    METHODS
        .iter()
        .find(|m| m.0 == id)
        .map_or_else(|| format!("groupe-{id}"), |m| m.1.to_string())
}

/// Verdict d'un nom de méthode IKE, hybrides `a+b` comprises.
pub fn name_verdict(name: &str) -> Option<Verdict> {
    let mut parts = name.split('+');
    let first = parts.next()?;
    let lookup = |n: &str| {
        METHODS
            .iter()
            .find(|m| m.0 != 0 && m.1.eq_ignore_ascii_case(n))
            .map(|m| m.2)
    };
    let base = lookup(first)?;
    let rest: Vec<_> = parts.collect();
    let extra_pq = rest.iter().any(|p| lookup(p) == Some(Verdict::PostQuantum));
    Some(match base {
        _ if rest.is_empty() => base,
        Verdict::PostQuantum => base,
        _ if extra_pq => Verdict::Hybrid,
        Verdict::Obsolete => base,
        _ => Verdict::Unknown,
    })
}

/// Ce que le répondeur a retenu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice {
    pub method: u16,
    /// Échanges additionnels (RFC 9370), sans les « aucun ».
    pub additional: Vec<u16>,
    pub encryption: Option<u16>,
    /// Clé prépartagée post-quantique annoncée (RFC 8784).
    pub ppk: bool,
}

impl Choice {
    pub fn kex(&self) -> String {
        let mut name = method_name(self.method);
        for &a in &self.additional {
            name.push('+');
            name.push_str(&method_name(a));
        }
        if self.ppk {
            name.push_str("+PPK");
        }
        name
    }

    pub fn verdict(&self) -> Verdict {
        let weak_cipher = matches!(self.encryption, Some(1..=3 | 11));
        let base = METHODS
            .iter()
            .find(|m| m.0 == self.method && m.0 != 0)
            .map_or(Verdict::Unknown, |m| m.2);
        let extra_pq = self.additional.iter().any(|&a| is_ml_kem(a));
        if weak_cipher || base == Verdict::Obsolete && !extra_pq {
            Verdict::Obsolete
        } else if is_ml_kem(self.method) {
            Verdict::PostQuantum
        } else if extra_pq {
            Verdict::Hybrid
        } else if self.ppk {
            // La protection dépend d'un secret dont l'usage ne se voit pas : à vérifier.
            Verdict::Unknown
        } else {
            base
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ike {
    /// Demande IKE_SA_INIT : propose-t-elle un échange post-quantique ?
    Offer { spi: [u8; 8], post_quantum: bool },
    /// Réponse IKE_SA_INIT avec la proposition retenue.
    Answer { spi: [u8; 8], choice: Choice },
    /// Réponse d'une phase 1 IKEv1, protocole abandonné (RFC 9395).
    Legacy { spi: [u8; 8], method: Option<u16> },
}

const SA: u8 = 33;
const NOTIFY: u8 = 41;
const USE_PPK: u16 = 16435;

/// Décode un message IKE. `natt` : port 4500, où IKE est précédé de quatre octets nuls.
pub fn ike(mut data: &[u8], natt: bool) -> Option<Ike> {
    if natt {
        data = data.strip_prefix(&[0, 0, 0, 0])?;
    }
    let mut r = Reader(data);
    let spi: [u8; 8] = r.take(8)?.try_into().ok()?;
    let responder_spi = r.take(8)?;
    let next = r.u8()?;
    let major = r.u8()? >> 4;
    let exchange = r.u8()?;
    let flags = r.u8()?;
    r.u32()?; // numéro de message
    if r.u32()? as usize != data.len() || spi == [0; 8] {
        return None;
    }
    match major {
        // Mode principal (2) ou agressif (4) : la première réponse porte l'association retenue.
        1 if matches!(exchange, 2 | 4) && next == 1 && responder_spi != [0; 8] => {
            Some(Ike::Legacy {
                spi,
                method: legacy_group(r.0),
            })
        }
        2 if exchange == 34 => {
            let response = flags & 0x20 != 0;
            let (mut proposals, mut ppk) = (None, false);
            let mut kind = next;
            while kind != 0 {
                let following = r.u8()?;
                r.u8()?;
                let length = usize::from(r.u16()?);
                let body = r.take(length.checked_sub(4)?)?;
                match kind {
                    SA => proposals = Some(body),
                    NOTIFY => ppk |= notify_type(body) == Some(USE_PPK),
                    _ => {}
                }
                kind = following;
            }
            let transforms = transforms(proposals?, response)?;
            if response {
                let of = |t: u8| transforms.iter().find(|x| x.0 == t).map(|x| x.1);
                Some(Ike::Answer {
                    spi,
                    choice: Choice {
                        method: of(4)?,
                        additional: transforms
                            .iter()
                            .filter(|x| (6..=12).contains(&x.0) && x.1 != 0)
                            .map(|x| x.1)
                            .take(7)
                            .collect(),
                        encryption: of(1),
                        ppk,
                    },
                })
            } else {
                Some(Ike::Offer {
                    spi,
                    post_quantum: transforms
                        .iter()
                        .any(|x| matches!(x.0, 4 | 6..=12) && is_ml_kem(x.1)),
                })
            }
        }
        _ => None,
    }
}

fn notify_type(body: &[u8]) -> Option<u16> {
    let mut r = Reader(body);
    r.u16()?;
    r.u16()
}

/// `(type, identifiant)` des transformations : de la première proposition seulement pour une
/// réponse, de toutes pour une demande.
fn transforms(body: &[u8], first_only: bool) -> Option<Vec<(u8, u16)>> {
    let mut r = Reader(body);
    let mut found = Vec::new();
    while !r.0.is_empty() {
        r.u16()?;
        let length = usize::from(r.u16()?);
        let mut proposal = Reader(r.take(length.checked_sub(4)?)?);
        proposal.u16()?; // numéro, protocole
        let spi_size = usize::from(proposal.u8()?);
        proposal.u8()?; // nombre de transformations
        proposal.take(spi_size)?;
        while !proposal.0.is_empty() {
            proposal.u16()?;
            let length = usize::from(proposal.u16()?);
            let mut transform = Reader(proposal.take(length.checked_sub(4)?)?);
            let kind = transform.u8()?;
            transform.u8()?;
            found.push((kind, transform.u16()?));
        }
        if first_only {
            break;
        }
    }
    Some(found)
}

/// Groupe Diffie-Hellman de la proposition IKEv1 retenue (attribut 4), s'il se lit.
fn legacy_group(payload: &[u8]) -> Option<u16> {
    let mut r = Reader(payload);
    r.u16()?;
    r.u16()?; // longueur
    r.take(8)?; // domaine et situation
    r.take(4)?; // en-tête de la proposition
    r.take(2)?; // numéro, protocole
    let spi_size = usize::from(r.u8()?);
    r.u8()?;
    r.take(spi_size)?;
    r.take(2)?;
    let length = usize::from(r.u16()?);
    let mut attributes = Reader(r.take(length.checked_sub(4)?)?);
    attributes.take(4)?; // numéro, identifiant, réservé
    while let Some(kind) = attributes.u16() {
        if kind & 0x8000 != 0 {
            let value = attributes.u16()?;
            if kind == 0x8004 {
                return Some(value);
            }
        } else {
            attributes.vec16()?;
        }
    }
    None
}

pub fn legacy_name(method: Option<u16>) -> Option<String> {
    method.map(method_name)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wireguard {
    Initiation { sender: u32 },
    Response { receiver: u32 },
}

/// Poignée de main WireGuard : type, trois octets nuls et taille fixe.
pub fn wireguard(data: &[u8]) -> Option<Wireguard> {
    let index = |at: usize| Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?));
    match (data.len(), data.get(..4)?) {
        (148, [1, 0, 0, 0]) => Some(Wireguard::Initiation { sender: index(4)? }),
        (92, [2, 0, 0, 0]) => Some(Wireguard::Response {
            receiver: index(8)?,
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn choice(method: u16, additional: &[u16]) -> Choice {
        Choice {
            method,
            additional: additional.to_vec(),
            encryption: Some(20),
            ppk: false,
        }
    }

    #[test]
    fn verdicts() {
        assert_eq!(choice(31, &[36]).verdict(), Verdict::Hybrid);
        assert_eq!(choice(31, &[36]).kex(), "X25519+ML-KEM-768");
        assert_eq!(choice(36, &[]).verdict(), Verdict::PostQuantum);
        assert_eq!(choice(14, &[]).verdict(), Verdict::Classic);
        assert_eq!(choice(2, &[]).verdict(), Verdict::Obsolete);
        assert_eq!(choice(1000, &[]).verdict(), Verdict::Unknown);
        let mut old_cipher = choice(31, &[36]);
        old_cipher.encryption = Some(3);
        assert_eq!(old_cipher.verdict(), Verdict::Obsolete);
        let mut shared = choice(31, &[]);
        shared.ppk = true;
        assert_eq!(shared.verdict(), Verdict::Unknown);
        assert_eq!(name_verdict("x25519+ml-kem-768"), Some(Verdict::Hybrid));
        assert_eq!(name_verdict("X25519+PPK"), Some(Verdict::Unknown));
        assert_eq!(name_verdict("modp1024"), Some(Verdict::Obsolete));
        assert_eq!(name_verdict("modp1024+PPK"), Some(Verdict::Obsolete));
        assert_eq!(name_verdict("inconnu"), None);
    }

    proptest::proptest! {
        #[test]
        fn arbitrary_datagrams_never_panic(data: Vec<u8>, natt: bool) {
            let _ = ike(&data, natt);
            let _ = wireguard(&data);
            let _ = legacy_group(&data);
        }

        /// En-tête valide, contenu quelconque : les boucles doivent toujours avancer.
        #[test]
        fn forged_payloads_never_panic(body: Vec<u8>, next: u8, version in 1u8..3, response: bool) {
            let mut m = vec![7; 16];
            m.extend([next, version << 4, if version == 2 { 34 } else { 2 }, if response { 0x20 } else { 8 }, 0, 0, 0, 0]);
            m.extend(((28 + body.len()) as u32).to_be_bytes());
            m.extend(body);
            let _ = ike(&m, false);
        }
    }
}
