//! Requêtes DNS non chiffrées : chaque nom demandé est lisible par quiconque voit le trafic.

use super::Reader;
use crate::model::clean_token;

/// Renvoie le nom demandé si le message est une requête DNS standard.
pub fn query_name(msg: &[u8]) -> Option<String> {
    let mut r = Reader(msg);
    r.u16()?; // identifiant
    let flags = r.u16()?;
    // QR = 0 (requête) et opcode = 0 (standard).
    if flags & 0xf800 != 0 {
        return None;
    }
    let questions = r.u16()?;
    let answers = r.u16()?;
    r.take(4)?;
    if questions != 1 || answers != 0 {
        return None;
    }
    let mut name = Vec::new();
    loop {
        let len = r.u8()? as usize;
        if len == 0 {
            break;
        }
        // Pas de compression dans la question d'une requête.
        if len > 63 || name.len() + len > 253 {
            return None;
        }
        if !name.is_empty() {
            name.push(b'.');
        }
        name.extend_from_slice(r.take(len)?);
    }
    r.take(4)?; // type, classe
    clean_token(&name, 253)
}

#[cfg(test)]
pub fn build(name: &str) -> Vec<u8> {
    let mut m = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        m.push(label.len() as u8);
        m.extend(label.as_bytes());
    }
    m.extend([0, 0, 1, 0, 1]);
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_query_and_ignores_answer() {
        assert_eq!(
            query_name(&build("mail.example.org")).as_deref(),
            Some("mail.example.org")
        );
        let mut answer = build("mail.example.org");
        answer[2] |= 0x80;
        assert_eq!(query_name(&answer), None);
    }

    proptest::proptest! {
        #[test]
        fn arbitrary_bytes_never_panic(data: Vec<u8>) {
            let _ = query_name(&data);
        }
    }
}
