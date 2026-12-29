//! Poignées de main TLS, lisibles en clair : ClientHello, ServerHello et, en TLS 1.2,
//! ServerKeyExchange. Les mêmes messages sont transportés par QUIC.

use super::Reader;
use crate::algo::is_grease;
use crate::model::clean_token;

const HANDSHAKE: u8 = 22;
/// Valeur `random` qui signale un HelloRetryRequest (RFC 8446, section 4.1.3).
const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

#[derive(Debug, Default, Clone, PartialEq)]
pub struct ClientHello {
    pub sni: Option<String>,
    pub groups: Vec<u16>,
    pub versions: Vec<u16>,
    /// Extension Encrypted Client Hello présente (réelle ou leurre « GREASE »).
    pub ech: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ServerHello {
    pub version: u16,
    pub suite: u16,
    pub group: Option<u16>,
}

#[derive(Debug, PartialEq)]
pub enum Hello {
    Client(ClientHello),
    Server(ServerHello),
}

/// Vrai si le flux commence comme un enregistrement TLS de poignée de main.
pub fn looks_like_tls(stream: &[u8]) -> bool {
    stream.len() >= 3 && stream[0] == HANDSHAKE && stream[1] == 3 && stream[2] <= 4
}

/// Analyse le début d'un flux TCP. `None` tant qu'il manque des octets.
/// Avec `last_chance`, rend ce qui est déjà connu (fin de connexion ou tampon plein).
///
/// Les messages sont rassemblés puis lus une seule fois : relire à chaque enregistrement coûtait
/// un temps quadratique, qu'un flux de minuscules enregistrements suffisait à exploiter.
pub fn parse_records(stream: &[u8], last_chance: bool) -> Option<Hello> {
    let mut records = Reader(stream);
    let mut handshake = Vec::new();
    loop {
        let Some((kind, body)) = records.u8().and_then(|k| {
            records.u16()?;
            Some((k, records.vec16()?))
        }) else {
            return parse_messages(&handshake, last_chance);
        };
        match kind {
            HANDSHAKE => handshake.extend_from_slice(body),
            // ChangeCipherSpec : ce qui suit est chiffré. Après un ServerHello TLS 1.2 (reprise de
            // session), tout est dit ; après un HelloRetryRequest, la réponse reste à venir.
            20 => {
                if let Some(hello) = parse_messages(&handshake, true) {
                    return Some(hello);
                }
                handshake.clear();
            }
            // Alerte ou données applicatives : rien d'autre ne viendra en clair.
            _ => return parse_messages(&handshake, true),
        }
    }
}

/// Analyse une suite de messages de poignée de main (sans la couche d'enregistrement).
pub fn parse_messages(mut data: &[u8], last_chance: bool) -> Option<Hello> {
    let mut server: Option<ServerHello> = None;
    while data.len() >= 4 {
        let kind = data[0];
        let len = u32::from_be_bytes([0, data[1], data[2], data[3]]) as usize;
        let Some(msg) = data.get(4..4 + len) else {
            break;
        };
        data = &data[4 + len..];
        match kind {
            1 => return client_hello(msg).map(Hello::Client),
            2 if msg.get(2..34) == Some(&HRR_RANDOM[..]) => {}
            2 => {
                let hello = server_hello(msg)?;
                if hello.version >= 0x0304 || crate::algo::is_rsa_key_exchange(hello.suite) {
                    return Some(Hello::Server(hello));
                }
                server = Some(hello); // TLS 1.2 : le groupe arrive dans ServerKeyExchange.
            }
            12 => {
                if let Some(mut hello) = server.take() {
                    // curve_type 3 = courbe nommée.
                    if msg.first() == Some(&3) {
                        hello.group = Reader(&msg[1..]).u16();
                    }
                    return Some(Hello::Server(hello));
                }
            }
            14 => return server.map(Hello::Server),
            _ => {}
        }
    }
    if last_chance {
        server.map(Hello::Server)
    } else {
        None
    }
}

fn client_hello(msg: &[u8]) -> Option<ClientHello> {
    let mut r = Reader(msg);
    let legacy = r.u16()?;
    r.take(32)?; // random
    r.vec8()?; // identifiant de session
    r.vec16()?; // suites
    r.vec8()?; // compression
    let mut hello = ClientHello::default();
    let mut ext = Reader(r.vec16().unwrap_or(&[]));
    while let (Some(kind), Some(data)) = (ext.u16(), ext.vec16()) {
        match kind {
            0 => hello.sni = server_name(data),
            10 => {
                let mut list = Reader(Reader(data).vec16().unwrap_or(&[]));
                while let Some(g) = list.u16() {
                    if !is_grease(g) && hello.groups.len() < 64 {
                        hello.groups.push(g);
                    }
                }
            }
            43 => {
                let mut list = Reader(Reader(data).vec8().unwrap_or(&[]));
                while let Some(v) = list.u16() {
                    if !is_grease(v) && hello.versions.len() < 8 {
                        hello.versions.push(v);
                    }
                }
            }
            0xfe0d => hello.ech = true,
            _ => {}
        }
    }
    if hello.versions.is_empty() {
        hello.versions.push(legacy);
    }
    Some(hello)
}

fn server_name(data: &[u8]) -> Option<String> {
    let mut list = Reader(Reader(data).vec16()?);
    if list.u8()? != 0 {
        return None;
    }
    clean_token(list.vec16()?, 253)
}

fn server_hello(msg: &[u8]) -> Option<ServerHello> {
    let mut r = Reader(msg);
    let mut version = r.u16()?;
    r.take(32)?; // random
    r.vec8()?; // identifiant de session
    let suite = r.u16()?;
    r.u8()?; // compression
    let mut group = None;
    let mut ext = Reader(r.vec16().unwrap_or(&[]));
    while let (Some(kind), Some(data)) = (ext.u16(), ext.vec16()) {
        match kind {
            43 => version = Reader(data).u16()?, // supported_versions
            51 => group = Reader(data).u16(),    // key_share
            _ => {}
        }
    }
    Some(ServerHello {
        version,
        suite,
        group,
    })
}

/// Constructeurs de messages, pour les tests.
#[cfg(test)]
pub mod build {
    use super::HANDSHAKE;

    fn message(kind: u8, body: Vec<u8>) -> Vec<u8> {
        let len = (body.len() as u32).to_be_bytes();
        let mut m = vec![kind, len[1], len[2], len[3]];
        m.extend(body);
        m
    }

    fn extensions(list: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut all = Vec::new();
        for (kind, data) in list {
            all.extend(kind.to_be_bytes());
            all.extend((data.len() as u16).to_be_bytes());
            all.extend(data);
        }
        let mut out = (all.len() as u16).to_be_bytes().to_vec();
        out.extend(all);
        out
    }

    fn prefixed16(data: &[u8]) -> Vec<u8> {
        let mut out = (data.len() as u16).to_be_bytes().to_vec();
        out.extend(data);
        out
    }

    pub fn client_hello(sni: &str, groups: &[u16]) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend([1u8; 32]);
        body.extend([0, 0, 2, 0x13, 0x01, 1, 0]);
        let mut name = vec![0];
        name.extend(prefixed16(sni.as_bytes()));
        let ids: Vec<u8> = groups.iter().flat_map(|g| g.to_be_bytes()).collect();
        body.extend(extensions(&[
            (0, prefixed16(&name)),
            (10, prefixed16(&ids)),
            (43, vec![2, 3, 4]),
        ]));
        message(1, body)
    }

    pub fn server_hello(version: u16, suite: u16, group: Option<u16>) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend([2u8; 32]);
        body.push(0);
        body.extend(suite.to_be_bytes());
        body.push(0);
        let mut ext = Vec::new();
        if version >= 0x0304 {
            ext.push((43, version.to_be_bytes().to_vec()));
            if let Some(g) = group {
                ext.push((51, g.to_be_bytes().to_vec()));
            }
        }
        body.extend(extensions(&ext));
        message(2, body)
    }

    pub fn key_exchange_tls12(group: u16) -> Vec<u8> {
        let g = group.to_be_bytes();
        message(12, vec![3, g[0], g[1], 1, 4])
    }

    pub fn record(messages: &[u8]) -> Vec<u8> {
        let mut r = vec![HANDSHAKE, 3, 3];
        r.extend((messages.len() as u16).to_be_bytes());
        r.extend(messages);
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_client_hello() {
        let stream = build::record(&build::client_hello("lab.local", &[0x2a2a, 4588, 29]));
        let Some(Hello::Client(c)) = parse_records(&stream, false) else {
            panic!()
        };
        assert_eq!(c.sni.as_deref(), Some("lab.local"));
        assert_eq!(c.groups, [4588, 29]);
        assert_eq!(c.versions, [0x0304]);
    }

    #[test]
    fn reads_tls13_group() {
        let stream = build::record(&build::server_hello(0x0304, 0x1302, Some(4588)));
        assert_eq!(
            parse_records(&stream, false),
            Some(Hello::Server(ServerHello {
                version: 0x0304,
                suite: 0x1302,
                group: Some(4588)
            }))
        );
    }

    #[test]
    fn reads_tls12_group_from_key_exchange() {
        let sh = build::record(&build::server_hello(0x0303, 0xc02f, None));
        assert_eq!(parse_records(&sh, false), None, "attend ServerKeyExchange");
        let mut stream = sh;
        stream.extend(build::record(&build::key_exchange_tls12(23)));
        let Some(Hello::Server(s)) = parse_records(&stream, false) else {
            panic!()
        };
        assert_eq!((s.version, s.group), (0x0303, Some(23)));
    }

    #[test]
    fn rsa_key_exchange_has_no_group() {
        let stream = build::record(&build::server_hello(0x0303, 0x009c, None));
        let Some(Hello::Server(s)) = parse_records(&stream, false) else {
            panic!()
        };
        assert_eq!(s.group, None);
    }

    #[test]
    fn resumed_tls12_session_is_reported_without_waiting_for_the_end() {
        let mut stream = build::record(&build::server_hello(0x0303, 0xc02f, None));
        stream.extend([20, 3, 3, 0, 1, 1]);
        // Finished chiffré : illisible, et à ne surtout pas interpréter.
        stream.extend([22, 3, 3, 0, 8, 12, 0, 0, 4, 3, 0, 29, 0]);
        let Some(Hello::Server(s)) = parse_records(&stream, false) else {
            panic!()
        };
        assert_eq!((s.version, s.group), (0x0303, None));
    }

    #[test]
    fn hello_retry_request_is_followed_to_the_real_answer() {
        let mut retry = build::server_hello(0x0304, 0x1301, Some(29));
        retry[6..38].copy_from_slice(&HRR_RANDOM);
        let mut stream = build::record(&retry);
        stream.extend([20, 3, 3, 0, 1, 1]);
        assert_eq!(parse_records(&stream, false), None);
        stream.extend(build::record(&build::server_hello(
            0x0304,
            0x1301,
            Some(4588),
        )));
        let Some(Hello::Server(s)) = parse_records(&stream, false) else {
            panic!()
        };
        assert_eq!(s.group, Some(4588));
    }

    /// Un flux forgé d'enregistrements minuscules doit rester sans effet sur le temps de calcul.
    #[test]
    fn tiny_records_cost_linear_time() {
        let stream: Vec<u8> = [22u8, 3, 3, 0, 1, 0].repeat(65536 / 6);
        let started = std::time::Instant::now();
        for end in (1460..stream.len()).step_by(1460) {
            assert_eq!(parse_records(&stream[..end], false), None);
        }
        // Quelques millisecondes aujourd'hui ; près de cinq secondes avec l'ancienne lecture.
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn truncated_input_never_yields_a_hello() {
        let full = build::record(&build::server_hello(0x0304, 0x1301, Some(29)));
        for n in 0..full.len() {
            assert_eq!(parse_records(&full[..n], false), None);
        }
    }

    proptest::proptest! {
        #[test]
        fn arbitrary_bytes_never_panic(data: Vec<u8>) {
            let _ = parse_records(&data, true);
            let _ = parse_messages(&data, true);
        }

        #[test]
        fn corrupted_hellos_never_panic(i in 0usize..200, b: u8) {
            let mut s = build::record(&build::client_hello("lab.local", &[4588, 29]));
            let at = i % s.len();
            s[at] = b;
            let _ = parse_records(&s, true);
        }
    }
}
