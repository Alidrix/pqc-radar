//! Décodeurs de protocoles. Toutes les entrées viennent du réseau et sont considérées hostiles :
//! aucun accès sans vérification de longueur, aucune allocation pilotée par l'émetteur sans borne.

pub mod dns;
pub mod http;
pub mod plain;
pub mod quic;
pub mod ssh;
pub mod tls;
pub mod vpn;

/// Curseur de lecture qui renvoie `None` au lieu de paniquer.
pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if n > self.0.len() {
            return None;
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Some(head)
    }
    pub fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Option<u16> {
        let b = self.take(2)?;
        Some(u16::from_be_bytes([b[0], b[1]]))
    }
    pub fn u32(&mut self) -> Option<u32> {
        let b = self.take(4)?;
        Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    pub fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()? as usize;
        self.take(n)
    }
    pub fn vec16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()? as usize;
        self.take(n)
    }
    /// Entier à longueur variable de QUIC (RFC 9000, section 16).
    pub fn varint(&mut self) -> Option<u64> {
        let first = self.u8()?;
        let mut v = u64::from(first & 0x3f);
        for b in self.take((1usize << (first >> 6)) - 1)? {
            v = v << 8 | u64::from(*b);
        }
        Some(v)
    }
}
