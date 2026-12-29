//! Début d'une session SSH : bannière puis message KEXINIT, tous deux en clair (RFC 4253).

use super::Reader;
use crate::algo::ssh_verdict;
use crate::model::clean_token;

const SSH_MSG_KEXINIT: u8 = 20;
const MAX_BANNER: usize = 4096;

#[derive(Debug, Clone, PartialEq)]
pub struct KexInit {
    /// Nom du logiciel annoncé, par exemple `OpenSSH_10.0p2`.
    pub software: Option<String>,
    /// Algorithmes d'échange de clés, par ordre de préférence, sans les pseudo-algorithmes.
    pub kex: Vec<String>,
}

pub fn looks_like_ssh(stream: &[u8]) -> bool {
    stream.starts_with(b"SSH-")
}

/// `None` tant que la bannière et le KEXINIT ne sont pas complets.
pub fn parse(stream: &[u8]) -> Option<KexInit> {
    // Un serveur peut envoyer des lignes libres avant sa bannière.
    let mut rest = stream;
    let mut skipped = 0;
    let banner = loop {
        let end = rest.iter().position(|&b| b == b'\n')?;
        let line = rest[..end].strip_suffix(b"\r").unwrap_or(&rest[..end]);
        rest = &rest[end + 1..];
        if line.starts_with(b"SSH-") {
            break line;
        }
        skipped += end + 1;
        if skipped > MAX_BANNER {
            return None;
        }
    };
    let software = banner
        .splitn(3, |&b| b == b'-')
        .nth(2)
        .and_then(|s| s.split(|&b| b == b' ').next())
        .and_then(|s| clean_token(s, 64));

    let mut r = Reader(rest);
    let len = r.u32()? as usize;
    let mut packet = Reader(r.take(len)?);
    packet.u8()?; // longueur du bourrage
    if packet.u8()? != SSH_MSG_KEXINIT {
        return None;
    }
    packet.take(16)?; // cookie
    let n = packet.u32()? as usize;
    let kex = packet
        .take(n)?
        .split(|&b| b == b',')
        .filter_map(|a| clean_token(a, 64))
        .filter(|a| ssh_verdict(a).is_some())
        .take(64)
        .collect();
    Some(KexInit { software, kex })
}

/// Algorithme retenu : le premier de la liste du client que le serveur connaît (RFC 4253, 7.1).
pub fn negotiate<'a>(client: &'a KexInit, server: &KexInit) -> Option<&'a str> {
    client
        .kex
        .iter()
        .find(|a| server.kex.contains(a))
        .map(String::as_str)
}

/// Construit une bannière suivie d'un KEXINIT, pour la sonde et les tests.
pub fn build(banner: &str, kex: &[&str]) -> Vec<u8> {
    let mut payload = vec![SSH_MSG_KEXINIT];
    payload.extend([7u8; 16]);
    let lists = [
        kex.join(","),
        "ssh-ed25519".into(),
        "aes256-gcm@openssh.com".into(),
        "aes256-gcm@openssh.com".into(),
        "hmac-sha2-256".into(),
        "hmac-sha2-256".into(),
        "none".into(),
        "none".into(),
        String::new(),
        String::new(),
    ];
    for list in lists {
        payload.extend((list.len() as u32).to_be_bytes());
        payload.extend(list.as_bytes());
    }
    payload.extend([0; 5]); // first_kex_packet_follows, réservé
    let padding = 8 - (payload.len() + 5) % 8 + 4;
    let mut out = format!("{banner}\r\n").into_bytes();
    out.extend(((payload.len() + padding + 1) as u32).to_be_bytes());
    out.push(padding as u8);
    out.extend(payload);
    out.extend(std::iter::repeat_n(0, padding));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_and_negotiates() {
        let client = parse(&build(
            "SSH-2.0-OpenSSH_10.0",
            &["mlkem768x25519-sha256", "curve25519-sha256", "ext-info-c"],
        ))
        .unwrap();
        let old = parse(&build(
            "SSH-2.0-OpenSSH_8.9p1 Ubuntu",
            &["curve25519-sha256"],
        ))
        .unwrap();
        assert_eq!(client.kex, ["mlkem768x25519-sha256", "curve25519-sha256"]);
        assert_eq!(old.software.as_deref(), Some("OpenSSH_8.9p1"));
        assert_eq!(negotiate(&client, &old), Some("curve25519-sha256"));
    }

    #[test]
    fn skips_lines_before_banner_and_waits_for_more() {
        let mut data = b"bienvenue\r\n".to_vec();
        data.extend(build("SSH-2.0-x", &["curve25519-sha256"]));
        assert!(parse(&data).is_some());
        for n in 0..40 {
            assert_eq!(parse(&data[..n]), None);
        }
    }

    proptest::proptest! {
        #[test]
        fn arbitrary_bytes_never_panic(data: Vec<u8>) {
            let mut s = b"SSH-2.0-a\n".to_vec();
            s.extend(&data);
            let _ = parse(&s);
            let _ = parse(&data);
        }
    }
}
