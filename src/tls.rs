//! Lecture minimale des poignées de main TLS (ClientHello et ServerHello).
//! L'entrée vient du réseau, donc elle est hostile : aucun accès sans vérification de longueur.

const HANDSHAKE: u8 = 22;
/// Valeur `random` qui signale un HelloRetryRequest (RFC 8446, section 4.1.3).
const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

#[derive(Debug, PartialEq)]
pub enum Hello {
    Client { sni: Option<String> },
    Server { version: u16, group: Option<u16> },
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if n > self.0.len() {
            return None;
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Some(head)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u16(&mut self) -> Option<u16> {
        let b = self.take(2)?;
        Some(u16::from_be_bytes([b[0], b[1]]))
    }
    fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()? as usize;
        self.take(n)
    }
    fn vec16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()? as usize;
        self.take(n)
    }
}

/// Vrai si le flux commence comme un enregistrement TLS de poignée de main.
pub fn looks_like_tls(stream: &[u8]) -> bool {
    stream.len() >= 2 && stream[0] == HANDSHAKE && stream[1] == 3
}

/// Cherche le premier Hello complet au début d'un flux TCP.
/// Renvoie `None` tant qu'il manque des octets.
pub fn find_hello(stream: &[u8]) -> Option<Hello> {
    let mut records = Reader(stream);
    let mut handshake = Vec::new();
    let mut parsed = 0;
    loop {
        let kind = records.u8()?;
        records.u16()?;
        let body = records.vec16()?;
        if kind != HANDSHAKE {
            continue; // par exemple ChangeCipherSpec après un HelloRetryRequest
        }
        handshake.extend_from_slice(body);
        while let Some(rest) = handshake.get(parsed..).filter(|r| r.len() >= 4) {
            let len = u32::from_be_bytes([0, rest[1], rest[2], rest[3]]) as usize;
            let Some(msg) = rest.get(4..4 + len) else {
                break;
            };
            parsed += 4 + len;
            match rest[0] {
                1 => return client_hello(msg),
                2 if msg.get(2..34) != Some(&HRR_RANDOM[..]) => return server_hello(msg),
                _ => {}
            }
        }
    }
}

fn client_hello(msg: &[u8]) -> Option<Hello> {
    let mut r = Reader(msg);
    r.take(2 + 32)?; // version, random
    r.vec8()?; // session id
    r.vec16()?; // suites
    r.vec8()?; // compression
    let mut ext = Reader(r.vec16()?);
    let mut sni = None;
    while let (Some(kind), Some(data)) = (ext.u16(), ext.vec16()) {
        if kind == 0 {
            let mut list = Reader(Reader(data).vec16()?);
            if list.u8()? == 0 {
                let name = list.vec16()?;
                // Seuls les caractères d'un nom d'hôte sont acceptés (pas de séquences terminal).
                if name
                    .iter()
                    .all(|c| c.is_ascii_alphanumeric() || b"-._".contains(c))
                {
                    sni = Some(String::from_utf8_lossy(name).into_owned());
                }
            }
        }
    }
    Some(Hello::Client { sni })
}

fn server_hello(msg: &[u8]) -> Option<Hello> {
    let mut r = Reader(msg);
    let mut version = r.u16()?;
    r.take(32)?; // random
    r.vec8()?; // session id
    r.take(3)?; // suite, compression
    let mut group = None;
    let mut ext = Reader(r.vec16().unwrap_or(&[]));
    while let (Some(kind), Some(data)) = (ext.u16(), ext.vec16()) {
        match kind {
            43 => version = Reader(data).u16()?, // supported_versions
            51 => group = Reader(data).u16(),    // key_share
            _ => {}
        }
    }
    Some(Hello::Server { version, group })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server_stream(group: u16) -> Vec<u8> {
        let mut msg = vec![3, 3];
        msg.extend([0u8; 32]);
        msg.extend([0, 0x13, 0x02, 0]); // session id vide, suite, compression
        let g = group.to_be_bytes();
        let ext = [0, 43, 0, 2, 3, 4, 0, 51, 0, 2, g[0], g[1]];
        msg.extend((ext.len() as u16).to_be_bytes());
        msg.extend(ext);
        let mut hs = vec![2, 0, 0, msg.len() as u8];
        hs.extend(msg);
        let mut rec = vec![22, 3, 3, 0, hs.len() as u8];
        rec.extend(hs);
        rec
    }

    #[test]
    fn reads_the_group() {
        assert_eq!(
            find_hello(&server_stream(4588)),
            Some(Hello::Server {
                version: 0x0304,
                group: Some(4588)
            })
        );
    }

    #[test]
    fn truncated_input_is_not_a_hello() {
        let full = server_stream(29);
        for n in 0..full.len() {
            assert_eq!(find_hello(&full[..n]), None);
        }
    }

    #[test]
    fn garbage_does_not_panic() {
        for seed in 0..2000u32 {
            let mut bytes = server_stream(29);
            let i = seed as usize % bytes.len();
            bytes[i] = (seed.wrapping_mul(2654435761) >> 24) as u8;
            let _ = find_hello(&bytes);
        }
    }
}
