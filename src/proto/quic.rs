//! Paquets QUIC « Initial » (RFC 9001 et RFC 9369). Leurs clés dérivent d'un sel public et de
//! l'identifiant de connexion : un observateur passif lit donc la poignée de main TLS qu'ils portent.
//! Les paquets suivants sont chiffrés avec des clés secrètes et restent illisibles.

use super::Reader;
use aws_lc_rs::aead::{self, quic::HeaderProtectionKey};
use aws_lc_rs::hkdf;

const V1: u32 = 0x0000_0001;
const V2: u32 = 0x6b33_43cf;
const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

/// Un paquet Initial encore protégé, découpé dans un datagramme.
pub struct Initial<'a> {
    pub version: u32,
    pub dcid: &'a [u8],
    header_and_payload: &'a [u8],
    pn_offset: usize,
}

struct Length(usize);
impl hkdf::KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}

fn expand_label(prk: &hkdf::Prk, label: &str, out: &mut [u8]) -> Option<()> {
    let full = [b"tls13 ", label.as_bytes()].concat();
    let len = (out.len() as u16).to_be_bytes();
    let info: [&[u8]; 4] = [&len, &[full.len() as u8], &full, &[0]];
    prk.expand(&info, Length(out.len())).ok()?.fill(out).ok()
}

pub struct Keys {
    key: [u8; 16],
    iv: [u8; 12],
    hp: [u8; 16],
}

pub fn initial_keys(version: u32, dcid: &[u8], from_server: bool) -> Option<Keys> {
    let (salt, prefix) = match version {
        V1 => (SALT_V1, "quic"),
        V2 => (SALT_V2, "quicv2"),
        _ => return None,
    };
    let initial = hkdf::Salt::new(hkdf::HKDF_SHA256, &salt).extract(dcid);
    let mut secret = [0u8; 32];
    expand_label(
        &initial,
        if from_server {
            "server in"
        } else {
            "client in"
        },
        &mut secret,
    )?;
    let secret = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &secret);
    let mut keys = Keys {
        key: [0; 16],
        iv: [0; 12],
        hp: [0; 16],
    };
    expand_label(&secret, &format!("{prefix} key"), &mut keys.key)?;
    expand_label(&secret, &format!("{prefix} iv"), &mut keys.iv)?;
    expand_label(&secret, &format!("{prefix} hp"), &mut keys.hp)?;
    Some(keys)
}

/// Découpe les paquets Initial d'un datagramme (plusieurs paquets peuvent y être accolés).
pub fn initials(datagram: &[u8]) -> Vec<Initial<'_>> {
    let mut found = Vec::new();
    let mut rest = datagram;
    while found.len() < 4 {
        let Some((initial, used)) = next_long_packet(rest) else {
            break;
        };
        found.extend(initial);
        rest = &rest[used..];
    }
    found
}

/// Lit un paquet à en-tête long : `(Some(initial), taille)`, ou `(None, taille)` pour un autre type.
fn next_long_packet(data: &[u8]) -> Option<(Option<Initial<'_>>, usize)> {
    let mut r = Reader(data);
    let first = r.u8()?;
    // En-tête long seulement. Le « bit fixe » (0x40) n'est pas exigé : un pair peut le tirer au
    // hasard (RFC 9287). La version puis le déchiffrement authentifié écartent le reste.
    if first & 0x80 == 0 {
        return None;
    }
    let version = r.u32()?;
    let kind = (first >> 4) & 3;
    let initial_kind = match version {
        V1 => 0,
        V2 => 1,
        _ => return None,
    };
    let retry_kind = if version == V1 { 3 } else { 0 };
    let dcid = r.vec8()?;
    r.vec8()?; // identifiant source
    if dcid.len() > 20 || kind == retry_kind {
        return None;
    }
    if kind == initial_kind {
        let token = usize::try_from(r.varint()?).ok()?;
        r.take(token)?;
    }
    let len = usize::try_from(r.varint()?).ok()?;
    let pn_offset = data.len() - r.0.len();
    r.take(len)?;
    let used = data.len() - r.0.len();
    let initial = (kind == initial_kind).then_some(Initial {
        version,
        dcid,
        header_and_payload: &data[..used],
        pn_offset,
    });
    Some((initial, used))
}

/// Retire la protection et déchiffre. `None` si les clés ne sont pas les bonnes.
pub fn open(packet: &Initial<'_>, keys: &Keys) -> Option<Vec<u8>> {
    let mut buf = packet.header_and_payload.to_vec();
    let at = packet.pn_offset;
    let sample = buf.get(at + 4..at + 20)?.to_vec();
    let mask = HeaderProtectionKey::new(&aead::quic::AES_128, &keys.hp)
        .ok()?
        .new_mask(&sample)
        .ok()?;
    buf[0] ^= mask[0] & 0x0f;
    let pn_len = usize::from(buf[0] & 3) + 1;
    let mut pn = 0u64;
    for i in 0..pn_len {
        buf[at + i] ^= mask[i + 1];
        pn = pn << 8 | u64::from(buf[at + i]);
    }
    let mut nonce = keys.iv;
    for (n, b) in nonce[4..].iter_mut().zip(pn.to_be_bytes()) {
        *n ^= b;
    }
    let (header, payload) = buf.split_at_mut(at + pn_len);
    let key = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_128_GCM, &keys.key).ok()?);
    let plain = key
        .open_in_place(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(&*header),
            payload,
        )
        .ok()?;
    Some(plain.to_vec())
}

/// Extrait les fragments `(position, octets)` des trames CRYPTO d'un paquet déchiffré.
pub fn crypto_frames(payload: &[u8]) -> Vec<(usize, &[u8])> {
    let mut r = Reader(payload);
    let mut found = Vec::new();
    while let Some(kind) = r.u8() {
        let ok = match kind {
            0x00 | 0x01 => Some(()),
            0x02 | 0x03 => ack(&mut r, kind == 0x03),
            0x06 => (|| {
                let offset = usize::try_from(r.varint()?).ok()?;
                let len = usize::try_from(r.varint()?).ok()?;
                found.push((offset, r.take(len)?));
                Some(())
            })(),
            _ => None, // CONNECTION_CLOSE ou trame inconnue : on s'arrête.
        };
        if ok.is_none() {
            break;
        }
    }
    found
}

fn ack(r: &mut Reader<'_>, ecn: bool) -> Option<()> {
    r.varint()?;
    r.varint()?;
    let ranges = r.varint()?;
    r.varint()?;
    for _ in 0..ranges.min(256) {
        r.varint()?;
        r.varint()?;
    }
    if ecn {
        for _ in 0..3 {
            r.varint()?;
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Vecteurs de l'annexe A de la RFC 9001.
    #[test]
    fn derives_rfc9001_keys() {
        let dcid = hex("8394c8f03e515708");
        let c = initial_keys(V1, &dcid, false).unwrap();
        assert_eq!(c.key.to_vec(), hex("1f369613dd76d5467730efcbe3b1a22d"));
        assert_eq!(c.iv.to_vec(), hex("fa044b2f42a3fd3b46fb255c"));
        assert_eq!(c.hp.to_vec(), hex("9f50449e04a0e810283a1e9933adedd2"));
        let s = initial_keys(V1, &dcid, true).unwrap();
        assert_eq!(s.key.to_vec(), hex("cf3a5331653c364c88f0f379b6067e37"));
        assert_eq!(s.iv.to_vec(), hex("0ac1493ca1905853b0bba03e"));
        assert_eq!(s.hp.to_vec(), hex("c206b8d9b9f0f37644430b490eeaa314"));
    }

    #[test]
    fn reads_crypto_frames_between_padding_and_acks() {
        let mut p = vec![0x00, 0x01, 0x02, 5, 0, 0, 1];
        p.extend([
            0x06, 0x00, 0x03, b'a', b'b', b'c', 0x00, 0x06, 0x03, 0x01, b'd',
        ]);
        assert_eq!(crypto_frames(&p), [(0, &b"abc"[..]), (3, &b"d"[..])]);
    }

    proptest::proptest! {
        #[test]
        fn arbitrary_datagrams_never_panic(mut data: Vec<u8>) {
            if !data.is_empty() { data[0] |= 0xc0; }
            if data.len() > 4 { data[1..5].copy_from_slice(&V1.to_be_bytes()); }
            for p in initials(&data) {
                let _ = open(&p, &initial_keys(V1, p.dcid, false).unwrap());
            }
            let _ = crypto_frames(&data);
        }
    }
}
