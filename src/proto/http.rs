//! HTTP non chiffré. Seul l'en-tête Host est retenu : ni le chemin, ni le contenu.

use crate::model::clean_token;

const METHODS: [&[u8]; 7] = [
    b"GET ",
    b"POST ",
    b"PUT ",
    b"HEAD ",
    b"DELETE ",
    b"PATCH ",
    b"OPTIONS ",
];
pub const MAX_HEAD: usize = 8192;

pub fn looks_like_http(stream: &[u8]) -> bool {
    METHODS.iter().any(|m| stream.starts_with(m))
}

/// `None` tant que la ligne Host n'est pas arrivée. `Some(None)` : requête sans Host exploitable.
pub fn host(stream: &[u8]) -> Option<Option<String>> {
    let mut lines = stream.split_inclusive(|&b| b == b'\n');
    let request = lines.next()?;
    if !request.ends_with(b"\n") {
        return None;
    }
    if !request.windows(6).any(|w| w == b" HTTP/") {
        return Some(None);
    }
    for line in lines {
        if !line.ends_with(b"\n") {
            return None;
        }
        let line = line.trim_ascii_end();
        if line.is_empty() {
            return Some(None);
        }
        if line.len() > 5 && line[..5].eq_ignore_ascii_case(b"host:") {
            return Some(clean_token(line[5..].trim_ascii(), 260));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_host_only() {
        let req = b"GET /secret?token=1 HTTP/1.1\r\nUser-Agent: x\r\nHost: intra.lab:8080\r\n\r\n";
        assert_eq!(host(req), Some(Some("intra.lab:8080".into())));
        assert_eq!(host(&req[..30]), None);
        assert_eq!(host(b"GET / HTTP/1.0\r\n\r\n"), Some(None));
    }

    proptest::proptest! {
        #[test]
        fn arbitrary_bytes_never_panic(data: Vec<u8>) {
            let _ = host(&data);
        }
    }
}
