//! Sources de paquets : fichiers pcap et pcapng (lus sans dépendance, sur tout système) et
//! interface réseau en direct (libpcap, fonctionnalité `live`).

use crate::engine::{Engine, Link};
use crate::model::Observation;
use anyhow::{bail, ensure, Context, Result};
use std::io::{BufReader, Read};
use std::path::Path;

/// Borne contre un fichier corrompu qui annoncerait un bloc géant.
const MAX_BLOCK: usize = 1 << 20;

fn read_exact_or_end(r: &mut impl Read, buf: &mut [u8]) -> Result<bool> {
    let mut filled = 0;
    while filled < buf.len() {
        match r.read(&mut buf[filled..])? {
            0 => return Ok(false), // fin de fichier (un dernier bloc tronqué est ignoré)
            n => filled += n,
        }
    }
    Ok(true)
}

struct Endian(bool);
impl Endian {
    fn u16(&self, b: &[u8]) -> u16 {
        let a = [b[0], b[1]];
        if self.0 {
            u16::from_le_bytes(a)
        } else {
            u16::from_be_bytes(a)
        }
    }
    fn u32(&self, b: &[u8]) -> u32 {
        let a = [b[0], b[1], b[2], b[3]];
        if self.0 {
            u32::from_le_bytes(a)
        } else {
            u32::from_be_bytes(a)
        }
    }
}

/// Appelle `each(liaison, horodatage_s, octets)` pour chaque paquet du fichier.
pub fn read_packets(input: impl Read, mut each: impl FnMut(Link, u64, &[u8])) -> Result<()> {
    let mut r = BufReader::with_capacity(1 << 16, input);
    let mut magic = [0u8; 4];
    ensure!(
        read_exact_or_end(&mut r, &mut magic)?,
        "fichier vide ou trop court"
    );
    match u32::from_le_bytes(magic) {
        0xa1b2_c3d4 | 0xa1b2_3c4d => read_pcap(r, Endian(true), &mut each),
        0xd4c3_b2a1 | 0x4d3c_b2a1 => read_pcap(r, Endian(false), &mut each),
        0x0a0d_0d0a => read_pcapng(r, &mut each),
        _ => bail!("format inconnu : ni pcap ni pcapng"),
    }
}

fn read_pcap(mut r: impl Read, e: Endian, each: &mut impl FnMut(Link, u64, &[u8])) -> Result<()> {
    let mut header = [0u8; 20];
    ensure!(
        read_exact_or_end(&mut r, &mut header)?,
        "en-tête pcap tronqué"
    );
    let link = Link(e.u32(&header[16..]) as u16);
    ensure!(
        link.supported(),
        "type de liaison non pris en charge : {}",
        link.0
    );
    let mut record = [0u8; 16];
    let mut data = Vec::new();
    while read_exact_or_end(&mut r, &mut record)? {
        let len = e.u32(&record[8..]) as usize;
        ensure!(
            len <= MAX_BLOCK,
            "paquet de taille invraisemblable ({len} octets)"
        );
        data.resize(len, 0);
        if !read_exact_or_end(&mut r, &mut data)? {
            break;
        }
        each(link, u64::from(e.u32(&record)), &data);
    }
    Ok(())
}

fn read_pcapng(mut r: impl Read, each: &mut impl FnMut(Link, u64, &[u8])) -> Result<()> {
    let mut e = Endian(true);
    // (liaison, unités de temps par seconde) pour chaque interface de la section courante.
    let mut interfaces: Vec<(Link, u64)> = Vec::new();
    let mut kind = 0x0a0d_0d0au32;
    let mut body = Vec::new();
    loop {
        let mut len_bytes = [0u8; 4];
        if !read_exact_or_end(&mut r, &mut len_bytes)? {
            break;
        }
        if kind == 0x0a0d_0d0a {
            // Nouvelle section : la marque d'ordre des octets suit la longueur.
            let mut bom = [0u8; 4];
            ensure!(read_exact_or_end(&mut r, &mut bom)?, "section tronquée");
            e = Endian(u32::from_le_bytes(bom) == 0x1a2b_3c4d);
            let len = e.u32(&len_bytes) as usize;
            ensure!((28..=MAX_BLOCK).contains(&len), "section invalide");
            body.resize(len - 12, 0);
            if !read_exact_or_end(&mut r, &mut body)? {
                break;
            }
            interfaces.clear();
        } else {
            let len = e.u32(&len_bytes) as usize;
            ensure!((12..=MAX_BLOCK).contains(&len), "bloc pcapng invalide");
            body.resize(len - 8, 0);
            if !read_exact_or_end(&mut r, &mut body)? {
                break;
            }
            let content = &body[..len - 12];
            match kind {
                1 if content.len() >= 8 => {
                    ensure!(interfaces.len() < 256, "trop d'interfaces");
                    interfaces.push((Link(e.u16(content)), resolution(&e, &content[8..])));
                }
                6 if content.len() >= 20 => {
                    let id = e.u32(content) as usize;
                    let captured = e.u32(&content[12..]) as usize;
                    let (Some(&(link, per_sec)), Some(data)) = (
                        interfaces.get(id),
                        content.get(20..20usize.saturating_add(captured)),
                    ) else {
                        bail!("paquet pcapng incohérent");
                    };
                    let ticks =
                        u64::from(e.u32(&content[4..])) << 32 | u64::from(e.u32(&content[8..]));
                    each(link, ticks / per_sec, data);
                }
                3 if content.len() >= 4 => {
                    if let Some(&(link, _)) = interfaces.first() {
                        let original = e.u32(content) as usize;
                        each(link, 0, &content[4..4 + original.min(content.len() - 4)]);
                    }
                }
                _ => {}
            }
        }
        let mut next = [0u8; 4];
        if !read_exact_or_end(&mut r, &mut next)? {
            break;
        }
        kind = e.u32(&next);
    }
    Ok(())
}

/// Option `if_tsresol` : résolution des horodatages d'une interface (microseconde par défaut).
fn resolution(e: &Endian, mut options: &[u8]) -> u64 {
    while options.len() >= 4 {
        let (code, len) = (e.u16(options), usize::from(e.u16(&options[2..])));
        if code == 0 {
            break;
        }
        if code == 9 && len == 1 && options.len() > 4 {
            let v = options[4];
            let exp = u32::from(v & 0x7f);
            let base: u64 = if v & 0x80 == 0 { 10 } else { 2 };
            return base.checked_pow(exp).unwrap_or(1_000_000).max(1);
        }
        let skip = 4 + len.div_ceil(4) * 4;
        options = options.get(skip..).unwrap_or(&[]);
    }
    1_000_000
}

/// Ce que la lecture a rencontré, en plus des observations.
#[derive(Debug, Default, Clone, Copy)]
pub struct Stats {
    pub packets: u64,
    /// Connexions dont un seul sens a été vu.
    pub one_sided: u64,
}

/// À dire à qui lit les résultats quand des connexions ne sont vues que d'un côté.
pub const ONE_SIDED_HINT: &str = "connexion(s) vue(s) dans un seul sens, verdicts possiblement incomplets : vérifiez que le port miroir copie réception et émission, et que le capteur n'est pas à un point de traduction d'adresses (NAT)";

/// Analyse un fichier de capture complet.
pub fn analyze_file(path: &Path, mut found: impl FnMut(Observation)) -> Result<Stats> {
    let file =
        std::fs::File::open(path).with_context(|| format!("ouverture de {}", path.display()))?;
    analyze(file, &mut found)
}

pub fn analyze(input: impl Read, found: &mut impl FnMut(Observation)) -> Result<Stats> {
    let mut engine = Engine::default();
    let mut last = 0;
    read_packets(input, |link, ts, data| {
        last = ts;
        engine
            .packet(link, data, ts)
            .into_iter()
            .for_each(&mut *found);
    })?;
    engine.finish(last).into_iter().for_each(found);
    Ok(Stats {
        packets: engine.packets,
        one_sided: engine.one_sided,
    })
}

/// Interface ouverte, prête à être écoutée. L'ouvrir à part fait échouer tout de suite un nom
/// d'interface faux ou un manque de droits.
#[cfg(feature = "live")]
pub struct Live {
    capture: pcap::Capture<pcap::Active>,
    link: Link,
}

/// Ouvre une interface. Le mode promiscuité est nécessaire derrière un port miroir.
#[cfg(feature = "live")]
pub fn open(interface: &str) -> Result<Live> {
    let mut capture = pcap::Capture::from_device(interface)?
        .promisc(true)
        .snaplen(65_535)
        .buffer_size(16 * 1024 * 1024)
        .immediate_mode(true)
        .timeout(500)
        .open()
        .with_context(|| {
            format!("capture sur {interface} (droits NET_RAW ou administrateur requis)")
        })?;
    let link = Link(capture.get_datalink().0 as u16);
    if !link.supported() {
        bail!("type de liaison non pris en charge : {}", link.0);
    }
    capture.filter("tcp or udp", true)?;
    Ok(Live { capture, link })
}

#[cfg(feature = "live")]
impl Live {
    /// Écoute jusqu'à une erreur. `half_seen` reçoit le nombre de nouvelles connexions vues d'un
    /// seul côté.
    pub fn run(
        mut self,
        mut found: impl FnMut(Observation),
        mut half_seen: impl FnMut(u64),
    ) -> Result<()> {
        let mut engine = Engine::default();
        let mut reported = 0;
        // Paquets perdus faute de temps : des services peuvent alors manquer, il faut le dire.
        let (mut checked, mut warn_from) = (std::time::Instant::now(), 1u32);
        loop {
            if checked.elapsed().as_secs() >= 10 {
                checked = std::time::Instant::now();
                if let Ok(s) = self.capture.stats() {
                    if s.dropped >= warn_from {
                        eprintln!(
                            "attention : {} paquet(s) perdu(s) par la capture, l'inventaire peut être incomplet (machine trop chargée)",
                            s.dropped
                        );
                        warn_from = s.dropped.saturating_mul(10);
                    }
                }
            }
            if engine.one_sided > reported {
                half_seen(engine.one_sided - reported);
                reported = engine.one_sided;
            }
            match self.capture.next_packet() {
                Ok(p) => {
                    let ts = p.header.ts.tv_sec.max(0) as u64;
                    engine
                        .packet(self.link, p.data, ts)
                        .into_iter()
                        .for_each(&mut found);
                }
                Err(pcap::Error::TimeoutExpired) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
}

#[cfg(not(feature = "live"))]
pub struct Live;

#[cfg(not(feature = "live"))]
pub fn open(_interface: &str) -> Result<Live> {
    bail!("cette version est compilée sans capture en direct (fonctionnalité « live ») : utilisez un fichier pcap")
}

#[cfg(not(feature = "live"))]
impl Live {
    pub fn run(self, _found: impl FnMut(Observation), _half_seen: impl FnMut(u64)) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn pcap(packets: &[Vec<u8>]) -> Vec<u8> {
        let mut f = 0xa1b2_c3d4u32.to_le_bytes().to_vec();
        f.extend([2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        f.extend(65535u32.to_le_bytes());
        f.extend(1u32.to_le_bytes());
        for p in packets {
            f.extend(1_700_000_000u32.to_le_bytes());
            f.extend(0u32.to_le_bytes());
            f.extend((p.len() as u32).to_le_bytes());
            f.extend((p.len() as u32).to_le_bytes());
            f.extend(p);
        }
        f
    }

    fn pcapng(packets: &[Vec<u8>]) -> Vec<u8> {
        fn block(kind: u32, body: &[u8]) -> Vec<u8> {
            let len = (body.len() + 12) as u32;
            [
                &kind.to_le_bytes()[..],
                &len.to_le_bytes(),
                body,
                &len.to_le_bytes(),
            ]
            .concat()
        }
        let mut shb = 0x1a2b_3c4du32.to_le_bytes().to_vec();
        shb.extend([1, 0, 0, 0]);
        shb.extend([0xff; 8]);
        let mut f = block(0x0a0d_0d0a, &shb);
        f.extend(block(1, &[1, 0, 0, 0, 0, 0, 0, 0]));
        for p in packets {
            let ticks = 1_700_000_000u64 * 1_000_000;
            let mut body = 0u32.to_le_bytes().to_vec();
            body.extend(((ticks >> 32) as u32).to_le_bytes());
            body.extend((ticks as u32).to_le_bytes());
            body.extend((p.len() as u32).to_le_bytes());
            body.extend((p.len() as u32).to_le_bytes());
            body.extend(p);
            body.resize(body.len().div_ceil(4) * 4, 0);
            f.extend(block(6, &body));
        }
        f
    }

    #[test]
    fn reads_pcap_and_pcapng() {
        let packets = vec![vec![1, 2, 3], vec![4; 60]];
        for file in [pcap(&packets), pcapng(&packets)] {
            let mut got = Vec::new();
            read_packets(&file[..], |link, ts, data| {
                got.push((link, ts, data.to_vec()))
            })
            .unwrap();
            assert_eq!(got.len(), 2);
            assert_eq!(got[0], (Link::ETHERNET, 1_700_000_000, vec![1, 2, 3]));
            assert_eq!(got[1].2, packets[1]);
        }
    }

    proptest::proptest! {
        #[test]
        fn corrupted_files_never_panic(at in 0usize..300, value: u8, ng: bool) {
            let packets = vec![vec![1; 80], vec![4; 60]];
            let mut file = if ng { pcapng(&packets) } else { pcap(&packets) };
            let i = at % file.len();
            file[i] = value;
            let _ = read_packets(&file[..], |_, _, _| {});
        }
    }
}
