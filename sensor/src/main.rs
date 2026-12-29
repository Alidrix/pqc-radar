//! Capteur PQC Radar : indique, pour chaque connexion TLS vue, si l'échange de clés est
//! post-quantique. Il ne déchiffre rien et ne conserve aucun contenu.

mod tls;

use anyhow::{bail, Context, Result};
use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use pcap::{Capture, Linktype};
use serde::Serialize;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use tls::Hello;

/// Bornes mémoire : un trafic hostile ne doit pas faire grossir le capteur sans limite.
const MAX_FLOWS: usize = 20_000;
const MAX_STREAM: usize = 32 * 1024;

const USAGE: &str = "usage : pqc-radar-sensor (--file capture.pcap | --iface eth0) [--json]";

#[derive(Default)]
struct Stream {
    next_seq: u32,
    data: Vec<u8>,
}

#[derive(Serialize)]
struct Finding {
    client: SocketAddr,
    server: SocketAddr,
    sni: Option<String>,
    tls: &'static str,
    group_id: Option<u16>,
    group: &'static str,
    verdict: &'static str,
}

fn group_name(id: Option<u16>) -> &'static str {
    match id {
        Some(23) => "secp256r1",
        Some(24) => "secp384r1",
        Some(25) => "secp521r1",
        Some(29) => "X25519",
        Some(30) => "X448",
        Some(256..=260) => "FFDHE",
        Some(512) => "MLKEM512",
        Some(513) => "MLKEM768",
        Some(514) => "MLKEM1024",
        Some(4587) => "SecP256r1MLKEM768",
        Some(4588) => "X25519MLKEM768",
        Some(4589) => "SecP384r1MLKEM1024",
        _ => "inconnu",
    }
}

fn verdict(version: u16, group: Option<u16>) -> &'static str {
    match group {
        Some(4587..=4589) => "hybride post-quantique",
        Some(512..=514) => "post-quantique",
        Some(23..=25 | 29 | 30 | 256..=260) => "classique",
        // Avant TLS 1.3, aucun échange de clés post-quantique n'est normalisé.
        _ if version < 0x0304 => "classique",
        _ => "inconnu",
    }
}

#[derive(Default)]
struct Tracker {
    streams: HashMap<(SocketAddr, SocketAddr), Stream>,
    names: HashMap<(SocketAddr, SocketAddr), Option<String>>,
}

impl Tracker {
    fn packet(&mut self, link: Linktype, bytes: &[u8]) -> Option<Finding> {
        let sliced = match link {
            Linktype::ETHERNET => SlicedPacket::from_ethernet(bytes).ok()?,
            Linktype::LINUX_SLL => SlicedPacket::from_linux_sll(bytes).ok()?,
            Linktype::RAW => SlicedPacket::from_ip(bytes).ok()?,
            _ => return None,
        };
        let (src, dst): (IpAddr, IpAddr) = match sliced.net? {
            NetSlice::Ipv4(v4) => (
                v4.header().source_addr().into(),
                v4.header().destination_addr().into(),
            ),
            NetSlice::Ipv6(v6) => (
                v6.header().source_addr().into(),
                v6.header().destination_addr().into(),
            ),
        };
        let TransportSlice::Tcp(tcp) = sliced.transport? else {
            return None;
        };
        let key = (
            SocketAddr::new(src, tcp.source_port()),
            SocketAddr::new(dst, tcp.destination_port()),
        );
        if tcp.syn() || tcp.rst() {
            self.streams.remove(&key);
            self.names.remove(&key);
            return None;
        }
        let payload = tcp.payload();
        if payload.is_empty() {
            return None;
        }
        if !self.streams.contains_key(&key) {
            if !tls::looks_like_tls(payload) {
                return None;
            }
            if self.streams.len() >= MAX_FLOWS {
                self.streams.clear();
            }
            let start = Stream {
                next_seq: tcp.sequence_number(),
                data: Vec::new(),
            };
            self.streams.insert(key, start);
        }
        let stream = self.streams.get_mut(&key)?;
        // Réassemblage en ordre : les doublons et les segments hors séquence sont ignorés.
        if tcp.sequence_number() != stream.next_seq {
            return None;
        }
        stream.next_seq = stream.next_seq.wrapping_add(payload.len() as u32);
        stream.data.extend_from_slice(payload);
        let Some(hello) = tls::find_hello(&stream.data) else {
            if stream.data.len() > MAX_STREAM {
                self.streams.remove(&key);
            }
            return None;
        };
        self.streams.remove(&key);
        match hello {
            Hello::Client { sni } => {
                if self.names.len() >= MAX_FLOWS {
                    self.names.clear();
                }
                self.names.insert(key, sni);
                None
            }
            Hello::Server { version, group } => Some(Finding {
                client: key.1,
                server: key.0,
                sni: self.names.remove(&(key.1, key.0)).flatten(),
                tls: match version {
                    0x0304 => "1.3",
                    0x0303 => "1.2",
                    _ => "< 1.2",
                },
                group_id: group,
                group: group_name(group),
                verdict: verdict(version, group),
            }),
        }
    }
}

fn run<T: pcap::Activated + ?Sized>(mut capture: Capture<T>, json: bool) -> Result<()> {
    let link = capture.get_datalink();
    if ![Linktype::ETHERNET, Linktype::LINUX_SLL, Linktype::RAW].contains(&link) {
        bail!("type de liaison non pris en charge : {}", link.0);
    }
    capture.filter("tcp", true)?;
    let mut tracker = Tracker::default();
    loop {
        let packet = match capture.next_packet() {
            Ok(p) => p,
            Err(pcap::Error::TimeoutExpired) => continue,
            Err(pcap::Error::NoMorePackets) => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let Some(f) = tracker.packet(link, packet.data) else {
            continue;
        };
        if json {
            println!("{}", serde_json::to_string(&f)?);
        } else {
            println!(
                "{} -> {}  nom={}  TLS {}  {}  => {}",
                f.client,
                f.server,
                f.sni.as_deref().unwrap_or("-"),
                f.tls,
                f.group,
                f.verdict.to_uppercase()
            );
        }
    }
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let json = args.iter().any(|a| a == "--json");
    let value = |flag: &str| {
        args.iter()
            .position(|a| a == flag)
            .and_then(|i| args.get(i + 1))
    };
    if let Some(path) = value("--file") {
        run(
            Capture::from_file(path).with_context(|| format!("ouverture de {path}"))?,
            json,
        )
    } else if let Some(iface) = value("--iface") {
        let capture = Capture::from_device(iface.as_str())?
            .promisc(true) // indispensable derrière un port miroir
            .snaplen(65_535)
            .immediate_mode(true)
            .timeout(500)
            .open()
            .with_context(|| format!("capture sur {iface} (droits NET_RAW requis)"))?;
        eprintln!("Écoute sur {iface}. Ctrl+C pour arrêter.");
        run(capture, json)
    } else {
        bail!(USAGE)
    }
}
