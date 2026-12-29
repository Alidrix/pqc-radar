//! Des paquets aux observations : suivi des flux TCP, des connexions QUIC et des requêtes en clair.
//! Toutes les tables et tous les tampons sont bornés : un trafic hostile ne doit pas faire grossir
//! le capteur sans limite.

use crate::algo;
use crate::model::{Blocker, Observation, Protocol, Verdict};
use crate::proto::{dns, http, plain, quic, ssh, tls, vpn};
use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};

pub const MAX_FLOWS: usize = 50_000;
const MAX_STREAM: usize = 64 * 1024;
const MAX_PENDING_SEGMENTS: usize = 64;
const MAX_CRYPTO: usize = 32 * 1024;
/// Texte examiné avant la bascule en TLS : au-delà, un échange à STARTTLS est abandonné. Un vrai
/// client demande le chiffrement ou s'authentifie dans ses premières lignes.
const MAX_PREAMBLE: usize = 8 * 1024;
/// Segments examinés par sens : une poignée de main légitime en demande quelques dizaines.
const MAX_SEGMENTS: u16 = 512;
/// Mémoire totale des tampons de réassemblage (TCP et QUIC).
pub const MAX_BUFFERED: usize = 32 << 20;

/// Type de liaison d'une capture (valeurs DLT / LINKTYPE).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Link(pub u16);

impl Link {
    pub const ETHERNET: Link = Link(1);

    pub fn supported(self) -> bool {
        matches!(self.0, 0 | 1 | 12 | 14 | 101 | 113 | 228 | 229 | 276)
    }

    fn slice(self, data: &[u8]) -> Option<SlicedPacket<'_>> {
        match self.0 {
            1 => SlicedPacket::from_ethernet(data).ok(),
            0 => SlicedPacket::from_ip(data.get(4..)?).ok(),
            113 => SlicedPacket::from_ip(data.get(16..)?).ok(),
            276 => SlicedPacket::from_ip(data.get(20..)?).ok(),
            12 | 14 | 101 | 228 | 229 => SlicedPacket::from_ip(data).ok(),
            _ => None,
        }
    }
}

type Pair = (SocketAddr, SocketAddr);

fn pair(a: SocketAddr, b: SocketAddr) -> Pair {
    if a <= b {
        (a, b)
    } else {
        (b, a)
    }
}

#[derive(PartialEq, Clone, Copy)]
enum Kind {
    Unknown,
    Tls,
    Ssh,
    Http,
    /// Protocole à STARTTLS, sens client → serveur.
    Client(plain::App),
    /// Le même, sens serveur → client.
    Server(plain::App),
    Done,
}

impl Kind {
    fn may_end_in_tls(self) -> bool {
        matches!(self, Kind::Tls | Kind::Client(_) | Kind::Server(_))
    }
}

struct Direction {
    kind: Kind,
    /// Numéro de séquence du premier octet du tampon, une fois connu.
    start: Option<u32>,
    data: Vec<u8>,
    pending: BTreeMap<u32, Vec<u8>>,
    segments: u16,
}

impl Direction {
    fn new(start: Option<u32>) -> Self {
        Direction {
            kind: Kind::Unknown,
            start,
            data: Vec::new(),
            pending: BTreeMap::new(),
            segments: 0,
        }
    }

    fn size(&self) -> usize {
        self.data.len() + self.pending.values().map(Vec::len).sum::<usize>()
    }

    fn done(&mut self) {
        self.kind = Kind::Done;
        self.data = Vec::new();
        self.pending = BTreeMap::new();
    }

    /// Ajoute un segment, en remettant dans l'ordre ceux arrivés trop tôt.
    fn push(&mut self, seq: u32, payload: &[u8]) {
        let start = *self.start.get_or_insert(seq);
        let offset = seq.wrapping_sub(start);
        // Au-delà du tampon : soit une retransmission ancienne (offset « négatif »), soit trop loin.
        if offset as usize > MAX_STREAM {
            return;
        }
        if offset as usize > self.data.len() {
            if self.pending.len() < MAX_PENDING_SEGMENTS {
                self.pending.insert(offset, payload.to_vec());
            }
            return;
        }
        self.append(offset as usize, payload);
        while let Some(entry) = self.pending.first_entry() {
            if *entry.key() as usize > self.data.len() {
                break;
            }
            let (offset, segment) = entry.remove_entry();
            self.append(offset as usize, &segment);
        }
    }

    fn append(&mut self, offset: usize, payload: &[u8]) {
        let skip = self.data.len() - offset;
        if let Some(new) = payload.get(skip..) {
            let room = MAX_STREAM - self.data.len().min(MAX_STREAM);
            self.data.extend_from_slice(&new[..new.len().min(room)]);
        }
    }

    fn full(&self) -> bool {
        self.data.len() >= MAX_STREAM
    }
}

#[derive(Default)]
struct Connection {
    client: Option<SocketAddr>,
    hello: Option<tls::ClientHello>,
    ssh: Vec<(SocketAddr, ssh::KexInit)>,
    /// Au moins un paquet du serveur a été vu.
    answered: bool,
}

impl Connection {
    /// Le client a parlé, et rien n'est jamais venu du serveur.
    fn unanswered(&self) -> bool {
        !self.answered && (self.hello.is_some() || self.ssh.len() == 1)
    }
}

#[derive(Default)]
struct CryptoStream {
    data: Vec<u8>,
    pending: BTreeMap<usize, Vec<u8>>,
}

impl CryptoStream {
    fn size(&self) -> usize {
        self.data.len() + self.pending.values().map(Vec::len).sum::<usize>()
    }

    fn push(&mut self, offset: usize, bytes: &[u8]) {
        if offset >= MAX_CRYPTO || self.pending.len() >= MAX_PENDING_SEGMENTS {
            return;
        }
        self.pending.insert(offset, bytes.to_vec());
        while let Some(entry) = self.pending.first_entry() {
            if *entry.key() > self.data.len() {
                break;
            }
            let (offset, segment) = entry.remove_entry();
            if let Some(new) = segment.get(self.data.len() - offset..) {
                let room = MAX_CRYPTO - self.data.len().min(MAX_CRYPTO);
                self.data.extend_from_slice(&new[..new.len().min(room)]);
            }
        }
    }
}

struct QuicConnection {
    client: SocketAddr,
    /// Identifiant choisi par le client, dont dérivent les clés Initial des deux sens.
    dcid: Vec<u8>,
    from_client: CryptoStream,
    from_server: CryptoStream,
    hello: Option<tls::ClientHello>,
    done: bool,
}

/// Négociation de VPN en cours entre deux extrémités.
#[derive(Default)]
struct Tunnel {
    /// Identifiant choisi par l'initiateur (IKE) ou index d'émetteur (WireGuard).
    id: [u8; 8],
    /// L'initiateur proposait-il le post-quantique ?
    offered: Option<bool>,
    /// Une réponse a déjà été comptée : les suivantes sont des répétitions.
    answered: bool,
    /// Premier répondeur vu (WireGuard) : les rôles peuvent ensuite s'inverser.
    server: Option<SocketAddr>,
}

#[derive(Default)]
pub struct Engine {
    tunnels: HashMap<Pair, Tunnel>,
    directions: HashMap<Pair, Direction>,
    connections: HashMap<Pair, Connection>,
    quic: HashMap<Pair, QuicConnection>,
    /// Octets ajoutés aux tampons depuis le dernier recomptage (majorant de la mémoire utilisée).
    buffered: usize,
    pub packets: u64,
    /// Connexions dont un seul sens a été vu : port miroir incomplet, capteur placé à un point de
    /// traduction d'adresses, ou écoute commencée en cours de route.
    pub one_sided: u64,
}

impl Engine {
    pub fn packet(&mut self, link: Link, bytes: &[u8], ts: u64) -> Vec<Observation> {
        self.packets += 1;
        let mut out = Vec::new();
        let Some(sliced) = link.slice(bytes) else {
            return out;
        };
        let (src, dst): (IpAddr, IpAddr) = match sliced.net {
            Some(NetSlice::Ipv4(v4)) => (
                v4.header().source_addr().into(),
                v4.header().destination_addr().into(),
            ),
            Some(NetSlice::Ipv6(v6)) => (
                v6.header().source_addr().into(),
                v6.header().destination_addr().into(),
            ),
            None => return out,
        };
        match sliced.transport {
            Some(TransportSlice::Tcp(tcp)) => {
                let from = SocketAddr::new(src, tcp.source_port());
                let to = SocketAddr::new(dst, tcp.destination_port());
                if tcp.syn() {
                    self.open(from, to, tcp.ack(), tcp.sequence_number().wrapping_add(1));
                    return out;
                }
                if !tcp.payload().is_empty() {
                    self.segment(from, to, tcp.sequence_number(), tcp.payload(), ts, &mut out);
                }
                if tcp.fin() || tcp.rst() {
                    self.close(from, to, tcp.rst(), ts, &mut out);
                }
            }
            Some(TransportSlice::Udp(udp)) => {
                let from = SocketAddr::new(src, udp.source_port());
                let to = SocketAddr::new(dst, udp.destination_port());
                self.datagram(from, to, udp.payload(), ts, &mut out);
            }
            _ => {}
        }
        out
    }

    /// Fin de capture : rend ce qui était encore en attente.
    pub fn finish(&mut self, ts: u64) -> Vec<Observation> {
        let mut out = Vec::new();
        let waiting: Vec<Pair> = self
            .directions
            .iter()
            .filter(|(_, d)| d.kind.may_end_in_tls())
            .map(|(k, _)| *k)
            .collect();
        for (from, to) in waiting {
            self.inspect(from, to, true, ts, &mut out);
        }
        self.one_sided += self.connections.values().filter(|c| c.unanswered()).count() as u64;
        self.directions.clear();
        self.connections.clear();
        self.quic.clear();
        self.tunnels.clear();
        out
    }

    fn open(&mut self, from: SocketAddr, to: SocketAddr, is_reply: bool, start: u32) {
        self.trim();
        self.directions
            .insert((from, to), Direction::new(Some(start)));
        let client = if is_reply { to } else { from };
        if !is_reply {
            self.connections.remove(&pair(from, to));
        }
        let connection = self.connections.entry(pair(from, to)).or_default();
        connection.client = Some(client);
        connection.answered |= is_reply;
    }

    fn close(
        &mut self,
        from: SocketAddr,
        to: SocketAddr,
        reset: bool,
        ts: u64,
        out: &mut Vec<Observation>,
    ) {
        if self
            .directions
            .get(&(from, to))
            .is_some_and(|d| d.kind.may_end_in_tls())
        {
            self.inspect(from, to, true, ts, out);
        }
        // La fermeture par le serveur prouve, elle aussi, que son sens est visible. Ce repère n'est
        // pas tenu à chaque paquet : le coût se voyait à l'essai de charge.
        if let Some(c) = self.connections.get_mut(&pair(from, to)) {
            c.answered |= c.client != Some(from);
        }
        self.directions.remove(&(from, to));
        if reset {
            self.directions.remove(&(to, from));
        }
        if (reset || !self.directions.contains_key(&(to, from)))
            && self
                .connections
                .remove(&pair(from, to))
                .is_some_and(|c| c.unanswered())
        {
            self.one_sided += 1;
        }
    }

    fn trim(&mut self) {
        if self.directions.len() >= MAX_FLOWS {
            self.directions.retain(|_, d| d.kind != Kind::Done);
            if self.directions.len() >= MAX_FLOWS * 3 / 4 {
                self.directions.clear();
            }
        }
        if self.connections.len() >= MAX_FLOWS {
            self.connections.clear();
        }
    }

    /// Au-delà du budget, on recompte, puis on abandonne les poignées de main incomplètes.
    fn enforce_budget(&mut self) {
        if self.buffered <= MAX_BUFFERED {
            return;
        }
        self.buffered = self.buffered_bytes();
        if self.buffered > MAX_BUFFERED / 2 {
            self.directions.retain(|_, d| d.size() == 0);
            self.quic.clear();
            self.buffered = 0;
        }
    }

    fn buffered_bytes(&self) -> usize {
        let tcp: usize = self.directions.values().map(Direction::size).sum();
        let quic: usize = self
            .quic
            .values()
            .map(|c| c.from_client.size() + c.from_server.size())
            .sum();
        tcp + quic
    }

    fn segment(
        &mut self,
        from: SocketAddr,
        to: SocketAddr,
        seq: u32,
        payload: &[u8],
        ts: u64,
        out: &mut Vec<Observation>,
    ) {
        if to.port() == 53 {
            // DNS sur TCP : chaque message est précédé de sa longueur.
            let name = payload.get(2..).and_then(dns::query_name);
            if let Some(name) = name {
                out.push(clear(Protocol::Dns, from, to, Some(name), ts));
            }
            return;
        }
        if !self.directions.contains_key(&(from, to)) {
            // Sans SYN observé, on ne suit que les flux qui commencent par un début reconnaissable.
            if detect(payload, from, to) == Kind::Unknown {
                return;
            }
            self.trim();
            self.directions.insert((from, to), Direction::new(None));
        }
        let Some(direction) = self.directions.get_mut(&(from, to)) else {
            return;
        };
        if direction.kind == Kind::Done {
            return;
        }
        direction.segments += 1;
        if direction.segments > MAX_SEGMENTS {
            direction.done();
            return;
        }
        direction.push(seq, payload);
        self.buffered += payload.len();
        if direction.kind == Kind::Unknown {
            direction.kind = detect(&direction.data, from, to);
            // Des octets suffisants et aucun protocole reconnu : ce flux ne nous intéresse pas.
            if direction.kind == Kind::Unknown && direction.data.len() >= 64 {
                direction.done();
                return;
            }
        }
        let full = direction.full();
        self.inspect(from, to, full, ts, out);
        self.enforce_budget();
    }

    fn inspect(
        &mut self,
        from: SocketAddr,
        to: SocketAddr,
        last_chance: bool,
        ts: u64,
        out: &mut Vec<Observation>,
    ) {
        let Some(direction) = self.directions.get_mut(&(from, to)) else {
            return;
        };
        let conn = self.connections.entry(pair(from, to)).or_default();
        conn.answered |= conn.client.is_some_and(|c| c != from);
        let mut sent_in_clear = false;
        match direction.kind {
            Kind::Tls => match tls::parse_records(&direction.data, last_chance) {
                Some(tls::Hello::Client(hello)) => {
                    conn.client = Some(from);
                    conn.hello = Some(hello);
                    direction.done();
                }
                Some(tls::Hello::Server(server)) => {
                    // Une réponse sans la demande : l'autre sens n'est pas visible.
                    self.one_sided += u64::from(conn.hello.is_none());
                    out.push(tls_observation(
                        Protocol::Tls,
                        to,
                        from,
                        conn.hello.as_ref(),
                        &server,
                        ts,
                    ));
                    conn.hello = None;
                    direction.done();
                }
                None if last_chance => direction.done(),
                None => {}
            },
            Kind::Ssh => {
                if let Some(kex) = ssh::parse(&direction.data) {
                    direction.done();
                    conn.ssh.retain(|(who, _)| *who != from);
                    conn.ssh.push((from, kex));
                    if conn.ssh.len() == 2 {
                        out.extend(ssh_observation(conn, ts));
                        conn.ssh.clear();
                    }
                } else if last_chance {
                    direction.done();
                }
            }
            Kind::Client(app) => match plain::client(app, &direction.data) {
                plain::Client::Clear => {
                    out.push(clear(app.protocol(), from, to, None, ts));
                    direction.done();
                    sent_in_clear = true;
                }
                plain::Client::Upgrade(records) => match tls::parse_records(records, last_chance) {
                    Some(tls::Hello::Client(hello)) => {
                        conn.client = Some(from);
                        conn.hello = Some(hello);
                        direction.done();
                    }
                    _ if last_chance => direction.done(),
                    _ => {}
                },
                plain::Client::Wait if last_chance || direction.data.len() > MAX_PREAMBLE => {
                    direction.done()
                }
                plain::Client::Wait => {}
            },
            Kind::Server(app) if plain::server_weak(app, &direction.data) => {
                // RDP sans TLS : échange de clés RSA et chiffrement RC4, à la charge du serveur.
                out.push(Observation {
                    kex: Some("RSA".into()),
                    verdict: Verdict::Obsolete,
                    ..clear(app.protocol(), to, from, None, ts)
                });
                direction.done();
                sent_in_clear = true;
            }
            Kind::Server(app) => {
                let records = plain::server_tls(app, &direction.data);
                let hopeless = records.is_none() && direction.data.len() > MAX_PREAMBLE;
                let reply = records.and_then(|records| tls::parse_records(records, last_chance));
                match reply {
                    Some(tls::Hello::Server(server)) => {
                        self.one_sided += u64::from(conn.hello.is_none());
                        out.push(tls_observation(
                            app.protocol(),
                            to,
                            from,
                            conn.hello.as_ref(),
                            &server,
                            ts,
                        ));
                        conn.hello = None;
                        direction.done();
                    }
                    _ if last_chance || hopeless => direction.done(),
                    _ => {}
                }
            }
            Kind::Http => match http::host(&direction.data) {
                Some(host) => {
                    out.push(clear(Protocol::Http, from, to, host, ts));
                    direction.done();
                }
                None if last_chance || direction.data.len() > http::MAX_HEAD => direction.done(),
                None => {}
            },
            Kind::Unknown | Kind::Done => {}
        }
        if sent_in_clear {
            if let Some(reply) = self.directions.get_mut(&(to, from)) {
                reply.done();
            }
        }
    }

    fn datagram(
        &mut self,
        from: SocketAddr,
        to: SocketAddr,
        payload: &[u8],
        ts: u64,
        out: &mut Vec<Observation>,
    ) {
        if to.port() == 53 {
            if let Some(name) = dns::query_name(payload) {
                out.push(clear(Protocol::Dns, from, to, Some(name), ts));
            }
            return;
        }
        if [from.port(), to.port()]
            .iter()
            .any(|p| matches!(p, 500 | 4500))
        {
            let natt = from.port() == 4500 || to.port() == 4500;
            if let Some(message) = vpn::ike(payload, natt) {
                self.ike(from, to, message, ts, out);
                return;
            }
        }
        if let Some(message) = vpn::wireguard(payload) {
            self.wireguard(from, to, message, ts, out);
            return;
        }
        for packet in quic::initials(payload) {
            self.quic_initial(from, to, &packet, ts, out);
        }
    }

    fn tunnel(&mut self, key: Pair, id: [u8; 8]) -> &mut Tunnel {
        if self.tunnels.len() >= MAX_FLOWS / 10 {
            self.tunnels.clear();
        }
        let tunnel = self.tunnels.entry(key).or_default();
        if tunnel.id != id {
            *tunnel = Tunnel {
                id,
                server: tunnel.server,
                ..Tunnel::default()
            };
        }
        tunnel
    }

    fn ike(
        &mut self,
        from: SocketAddr,
        to: SocketAddr,
        message: vpn::Ike,
        ts: u64,
        out: &mut Vec<Observation>,
    ) {
        let (spi, version, kex, cipher, verdict) = match message {
            vpn::Ike::Offer { spi, post_quantum } => {
                self.tunnel(pair(from, to), spi).offered = Some(post_quantum);
                return;
            }
            vpn::Ike::Answer { spi, choice } => (
                spi,
                "2.0",
                Some(choice.kex()),
                choice.encryption.map(|e| format!("ENCR-{e}")),
                choice.verdict(),
            ),
            vpn::Ike::Legacy { spi, method } => (
                spi,
                "1.0",
                vpn::legacy_name(method),
                None,
                Verdict::Obsolete,
            ),
        };
        let tunnel = self.tunnel(pair(from, to), spi);
        if std::mem::replace(&mut tunnel.answered, true) {
            return;
        }
        let blocker = tunnel
            .offered
            .filter(|_| matches!(verdict, Verdict::Classic | Verdict::Obsolete))
            .map(|offered| {
                if offered {
                    Blocker::Serveur
                } else {
                    Blocker::Client
                }
            });
        out.push(Observation {
            protocol: Protocol::Ike,
            client: Some(to),
            server: from,
            name: None,
            version: Some(version.into()),
            kex,
            cipher,
            verdict,
            blocker,
            ts,
        });
    }

    /// Seule une poignée de main complète est comptée : la réponse doit reprendre l'index vu dans
    /// la demande, ce qui écarte les paquets UDP qui ne font que ressembler à WireGuard.
    fn wireguard(
        &mut self,
        from: SocketAddr,
        to: SocketAddr,
        message: vpn::Wireguard,
        ts: u64,
        out: &mut Vec<Observation>,
    ) {
        let widen = |index: u32| u64::from(index).to_le_bytes();
        match message {
            vpn::Wireguard::Initiation { sender } => {
                self.tunnel(pair(from, to), widen(sender)).answered = false;
            }
            vpn::Wireguard::Response { receiver } => {
                let Some(tunnel) = self.tunnels.get_mut(&pair(from, to)) else {
                    return;
                };
                if tunnel.id != widen(receiver) || std::mem::replace(&mut tunnel.answered, true) {
                    return;
                }
                let server = *tunnel.server.get_or_insert(from);
                out.push(Observation {
                    protocol: Protocol::Wireguard,
                    client: Some(if server == from { to } else { from }),
                    server,
                    name: None,
                    version: None,
                    kex: Some("X25519".into()),
                    cipher: None,
                    verdict: Verdict::Classic,
                    blocker: None,
                    ts,
                });
            }
        }
    }

    fn quic_initial(
        &mut self,
        from: SocketAddr,
        to: SocketAddr,
        packet: &quic::Initial<'_>,
        ts: u64,
        out: &mut Vec<Observation>,
    ) {
        let key = pair(from, to);
        let open = |dcid: &[u8], server: bool| {
            quic::initial_keys(packet.version, dcid, server).and_then(|k| quic::open(packet, &k))
        };
        let known = self.quic.get(&key).map(|c| (c.client, c.dcid.clone()));
        let (plain, from_server) = match known {
            Some((client, dcid)) if client != from => match open(&dcid, true) {
                Some(p) => (p, true),
                None => return,
            },
            known => {
                // Même identifiant que la connexion connue, ou nouvelle connexion (y compris après Retry).
                let same = known.and_then(|(_, dcid)| open(&dcid, false));
                match same {
                    Some(p) => (p, false),
                    None => {
                        let Some(p) = open(packet.dcid, false) else {
                            return;
                        };
                        if quic::crypto_frames(&p).is_empty() {
                            return;
                        }
                        if self.quic.len() >= MAX_FLOWS / 10 {
                            self.quic.clear();
                        }
                        self.quic.insert(
                            key,
                            QuicConnection {
                                client: from,
                                dcid: packet.dcid.to_vec(),
                                from_client: CryptoStream::default(),
                                from_server: CryptoStream::default(),
                                hello: None,
                                done: false,
                            },
                        );
                        (p, false)
                    }
                }
            }
        };
        let Some(conn) = self.quic.get_mut(&key) else {
            return;
        };
        if conn.done {
            return;
        }
        let stream = if from_server {
            &mut conn.from_server
        } else {
            &mut conn.from_client
        };
        let before = stream.data.len();
        for (offset, bytes) in quic::crypto_frames(&plain) {
            stream.push(offset, bytes);
            self.buffered += bytes.len();
        }
        // Paquet répété ou sans rien de neuf : inutile de relire la poignée de main.
        if stream.data.len() == before {
            self.enforce_budget();
            return;
        }
        match tls::parse_messages(&stream.data, false) {
            Some(tls::Hello::Client(hello)) if !from_server => conn.hello = Some(hello),
            Some(tls::Hello::Server(server)) if from_server => {
                out.push(tls_observation(
                    Protocol::Quic,
                    conn.client,
                    from,
                    conn.hello.as_ref(),
                    &server,
                    ts,
                ));
                conn.done = true;
                conn.from_client = CryptoStream::default();
                conn.from_server = CryptoStream::default();
            }
            _ => {}
        }
        self.enforce_budget();
    }
}

fn detect(data: &[u8], from: SocketAddr, to: SocketAddr) -> Kind {
    if tls::looks_like_tls(data) {
        Kind::Tls
    } else if ssh::looks_like_ssh(data) {
        Kind::Ssh
    } else if http::looks_like_http(data) {
        Kind::Http
    } else if let Some(app) =
        plain::App::for_port(to.port()).filter(|&a| plain::starts_as_client(a, data))
    {
        Kind::Client(app)
    } else if let Some(app) =
        plain::App::for_port(from.port()).filter(|&a| plain::starts_as_server(a, data))
    {
        Kind::Server(app)
    } else {
        Kind::Unknown
    }
}

fn clear(
    protocol: Protocol,
    client: SocketAddr,
    server: SocketAddr,
    name: Option<String>,
    ts: u64,
) -> Observation {
    Observation {
        protocol,
        client: Some(client),
        server,
        name,
        version: None,
        kex: None,
        cipher: None,
        verdict: Verdict::Clear,
        blocker: None,
        ts,
    }
}

pub fn version_label(version: u16) -> &'static str {
    match version {
        0x0304 => "1.3",
        0x0303 => "1.2",
        0x0302 => "1.1",
        0x0301 => "1.0",
        0x0300 => "SSL 3.0",
        _ => "?",
    }
}

/// Verdict d'un échange TLS négocié.
pub fn tls_verdict(version: u16, suite: u16, group: Option<u16>) -> Verdict {
    if version < 0x0303 || algo::is_rsa_key_exchange(suite) {
        Verdict::Obsolete
    } else if let Some(g) = group {
        algo::group_verdict(g)
    } else if version < 0x0304 {
        // TLS 1.2 ne sait pas négocier d'échange post-quantique.
        Verdict::Classic
    } else {
        Verdict::Unknown
    }
}

fn tls_observation(
    protocol: Protocol,
    client: SocketAddr,
    server: SocketAddr,
    hello: Option<&tls::ClientHello>,
    reply: &tls::ServerHello,
    ts: u64,
) -> Observation {
    let verdict = tls_verdict(reply.version, reply.suite, reply.group);
    let kex = match reply.group {
        Some(g) => Some(algo::group_name(g)),
        None if algo::is_rsa_key_exchange(reply.suite) => Some("RSA".into()),
        None => None,
    };
    let blocker = hello
        .filter(|_| !verdict.is_quantum_safe() && verdict != Verdict::Unknown)
        .map(|c| {
            if c.groups
                .iter()
                .any(|&g| algo::group_verdict(g).is_quantum_safe())
            {
                Blocker::Serveur
            } else {
                Blocker::Client
            }
        });
    Observation {
        protocol,
        client: Some(client),
        server,
        name: hello.and_then(|c| c.sni.clone()),
        version: Some(version_label(reply.version).into()),
        kex,
        cipher: Some(algo::cipher_name(reply.suite)),
        verdict,
        blocker,
        ts,
    }
}

fn ssh_observation(conn: &Connection, ts: u64) -> Option<Observation> {
    let [(a, first), (b, second)] = conn.ssh.as_slice() else {
        return None;
    };
    // Le client est celui qui a ouvert la connexion ; à défaut, celui qui a le port le plus élevé.
    let a_is_client = match conn.client {
        Some(c) => c == *a,
        None => a.port() > b.port(),
    };
    let ((client, ck), (server, sk)) = if a_is_client {
        ((a, first), (b, second))
    } else {
        ((b, second), (a, first))
    };
    let chosen = ssh::negotiate(ck, sk)?;
    let verdict = algo::ssh_verdict(chosen)?;
    // En SSH, c'est l'ordre du client qui décide : le serveur n'est en cause que s'il ne connaît
    // aucun des échanges post-quantiques proposés.
    let blocker = (!verdict.is_quantum_safe()).then(|| {
        let mut offered = ck
            .kex
            .iter()
            .filter(|k| algo::ssh_verdict(k).is_some_and(Verdict::is_quantum_safe))
            .peekable();
        if offered.peek().is_some() && !offered.any(|k| sk.kex.contains(k)) {
            Blocker::Serveur
        } else {
            Blocker::Client
        }
    });
    Some(Observation {
        protocol: Protocol::Ssh,
        client: Some(*client),
        server: *server,
        name: sk.software.clone(),
        version: Some("2.0".into()),
        kex: Some(chosen.to_string()),
        cipher: None,
        verdict,
        blocker,
        ts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testnet::{Net, C, S};

    fn run(packets: &[Vec<u8>]) -> Vec<Observation> {
        let mut engine = Engine::default();
        let mut out: Vec<_> = packets
            .iter()
            .flat_map(|p| engine.packet(Link::ETHERNET, p, 1))
            .collect();
        out.extend(engine.finish(1));
        out
    }

    fn tls_exchange(
        client_groups: &[u16],
        version: u16,
        suite: u16,
        group: Option<u16>,
    ) -> Observation {
        let ch = tls::build::record(&tls::build::client_hello("lab.local", client_groups));
        let sh = tls::build::record(&tls::build::server_hello(version, suite, group));
        let mut net = Net::new(C, S);
        let packets = [net.syn(), net.syn_ack(), net.client(&ch), net.server(&sh)];
        let out = run(&packets);
        assert_eq!(out.len(), 1, "{out:?}");
        out.into_iter().next().unwrap()
    }

    fn exchange(client: &str, server: &str, turns: &[(bool, &[u8])]) -> Vec<Observation> {
        let mut net = Net::new(client, server);
        let mut packets = vec![net.syn(), net.syn_ack()];
        for (from_client, bytes) in turns {
            packets.push(if *from_client {
                net.client(bytes)
            } else {
                net.server(bytes)
            });
        }
        run(&packets)
    }

    #[test]
    fn starttls_is_followed_into_the_handshake() {
        let ch = tls::build::record(&tls::build::client_hello("mail.lab", &[4588, 29]));
        let sh = tls::build::record(&tls::build::server_hello(0x0304, 0x1301, Some(4588)));
        let out = exchange(
            C,
            "10.0.0.2:25",
            &[
                (false, b"220 mail.lab ESMTP\r\n"),
                (true, b"EHLO poste\r\n"),
                (false, b"250-mail.lab\r\n250 STARTTLS\r\n"),
                (true, b"STARTTLS\r\n"),
                (false, b"220 ready\r\n"),
                (true, &ch),
                (false, &sh),
            ],
        );
        assert_eq!(out.len(), 1, "{out:?}");
        let o = &out[0];
        assert_eq!((o.protocol, o.verdict), (Protocol::Smtp, Verdict::Hybrid));
        assert_eq!(o.name.as_deref(), Some("mail.lab"));
        assert_eq!(o.server.port(), 25);
    }

    #[test]
    fn passwords_in_clear_are_reported_once_and_never_kept() {
        for (port, protocol, banner, command) in [
            (
                21,
                Protocol::Ftp,
                &b"220 ftp\r\n"[..],
                &b"USER alice\r\n"[..],
            ),
            (110, Protocol::Pop3, b"+OK pop\r\n", b"USER alice\r\n"),
            (
                143,
                Protocol::Imap,
                b"* OK imap\r\n",
                b"a1 LOGIN alice secret\r\n",
            ),
            (587, Protocol::Smtp, b"220 smtp\r\n", b"EHLO x\r\n"),
        ] {
            let server = format!("10.0.0.2:{port}");
            let mail: &[u8] = b"MAIL FROM:<alice@lab>\r\n";
            let out = exchange(
                C,
                &server,
                &[(false, banner), (true, command), (true, mail), (true, mail)],
            );
            assert_eq!(out.len(), 1, "{protocol:?} {out:?}");
            assert_eq!(
                (out[0].protocol, out[0].verdict),
                (protocol, Verdict::Clear)
            );
            let written = serde_json::to_string(&out[0]).expect("json");
            assert!(
                !written.contains("alice") && !written.contains("secret"),
                "{written}"
            );
        }
        let bind = plain::build::simple_bind("secret");
        let out = exchange(C, "10.0.0.2:389", &[(true, &bind)]);
        assert_eq!(
            (out[0].protocol, out[0].verdict),
            (Protocol::Ldap, Verdict::Clear)
        );
        let out = exchange(C, "10.0.0.2:23", &[(true, b"\xff\xfb\x18")]);
        assert_eq!(out[0].protocol, Protocol::Telnet);
    }

    #[test]
    fn unfinished_handshakes_cannot_exhaust_memory() {
        let mut engine = Engine::default();
        // Un début de ClientHello qui annonce beaucoup de données et n'arrive jamais au bout.
        let mut bait = vec![22, 3, 1, 0x40, 0x00, 1, 0, 0x3f, 0x00];
        bait.resize(16_000, 0);
        for i in 0..6_000u32 {
            let client = format!("10.{}.{}.1:40000", i / 250, i % 250);
            let mut net = Net::new(&client, S);
            for p in [net.syn(), net.client(&bait)] {
                engine.packet(Link::ETHERNET, &p, 1);
            }
            assert!(engine.buffered <= MAX_BUFFERED + bait.len());
        }
        assert!(engine.buffered_bytes() <= MAX_BUFFERED);
    }

    #[test]
    fn a_flood_of_tiny_segments_is_abandoned() {
        let mut engine = Engine::default();
        let mut net = Net::new(C, S);
        engine.packet(Link::ETHERNET, &net.syn(), 1);
        for byte in [22u8, 3, 1, 0x40, 0x00, 1, 0, 0x3f, 0x00]
            .into_iter()
            .chain(std::iter::repeat_n(0, 2_000))
        {
            engine.packet(Link::ETHERNET, &net.client(&[byte]), 1);
        }
        assert_eq!(engine.buffered_bytes(), 0);
    }

    /// Essai de charge : `cargo test --release charge -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn charge() {
        let ch = tls::build::record(&tls::build::client_hello("lab.local", &[4588, 29]));
        let sh = tls::build::record(&tls::build::server_hello(0x0304, 0x1302, Some(4588)));
        let data = vec![23u8; 1400];
        let mut packets = Vec::new();
        const FLOWS: u32 = 100_000;
        for i in 0..FLOWS {
            let client = format!(
                "10.{}.{}.{}:{}",
                i >> 16,
                (i >> 8) & 255,
                i & 255,
                20_000 + i % 40_000
            );
            let mut net = Net::new(&client, S);
            packets.extend([net.syn(), net.syn_ack(), net.client(&ch), net.server(&sh)]);
            packets.extend((0..6).map(|_| net.server(&data)));
        }
        let bytes: usize = packets.iter().map(Vec::len).sum();
        let mut engine = Engine::default();
        let mut found = 0u32;
        let start = std::time::Instant::now();
        for p in &packets {
            found += engine.packet(Link::ETHERNET, p, 1).len() as u32;
        }
        let secs = start.elapsed().as_secs_f64();
        println!(
            "{} paquets, {:.0} Mo en {secs:.2} s : {:.2} M paquets/s, {:.1} Gbit/s, {found}/{FLOWS} connexions",
            packets.len(),
            bytes as f64 / 1e6,
            packets.len() as f64 / secs / 1e6,
            bytes as f64 * 8.0 / secs / 1e9
        );
        assert_eq!(found, FLOWS);
    }

    #[test]
    fn hybrid_connection() {
        let o = tls_exchange(&[4588, 29], 0x0304, 0x1302, Some(4588));
        assert_eq!(o.verdict, Verdict::Hybrid);
        assert_eq!(o.blocker, None);
        assert_eq!(o.name.as_deref(), Some("lab.local"));
        assert_eq!(o.client, Some(C.parse().unwrap()));
    }

    #[test]
    fn blocker_is_identified() {
        assert_eq!(
            tls_exchange(&[4588, 29], 0x0304, 0x1302, Some(29)).blocker,
            Some(Blocker::Serveur)
        );
        assert_eq!(
            tls_exchange(&[29], 0x0304, 0x1302, Some(29)).blocker,
            Some(Blocker::Client)
        );
    }

    #[test]
    fn obsolete_versions_and_rsa() {
        assert_eq!(
            tls_exchange(&[29], 0x0301, 0x002f, None).verdict,
            Verdict::Obsolete
        );
        let rsa = tls_exchange(&[29], 0x0303, 0x009c, None);
        assert_eq!(
            (rsa.verdict, rsa.kex.as_deref()),
            (Verdict::Obsolete, Some("RSA"))
        );
    }

    #[test]
    fn reorders_segments() {
        let ch = tls::build::record(&tls::build::client_hello("lab.local", &[4588]));
        let sh = tls::build::record(&tls::build::server_hello(0x0304, 0x1302, Some(4588)));
        let mut net = Net::new(C, S);
        let (syn, ack) = (net.syn(), net.syn_ack());
        let first = net.client(&ch[..10]);
        let second = net.client(&ch[10..40]);
        let third = net.client(&ch[40..]);
        let reply = net.server(&sh);
        // Ordre mélangé, avec un doublon.
        let out = run(&[syn, ack, third, first.clone(), first, second, reply]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].name.as_deref(), Some("lab.local"));
    }

    #[test]
    fn ssh_negotiation_in_both_orders() {
        let new = ssh::build(
            "SSH-2.0-OpenSSH_10.0",
            &["mlkem768x25519-sha256", "curve25519-sha256"],
        );
        let old = ssh::build("SSH-2.0-OpenSSH_8.9p1", &["curve25519-sha256"]);
        for server_first in [false, true] {
            let mut net = Net::new(C, "10.0.0.2:22");
            let (syn, ack) = (net.syn(), net.syn_ack());
            let c = net.client(&new);
            let s = net.server(&old);
            let data = if server_first { [s, c] } else { [c, s] };
            let out = run(&[vec![syn, ack], data.to_vec()].concat());
            assert_eq!(out.len(), 1);
            assert_eq!(out[0].verdict, Verdict::Classic);
            assert_eq!(out[0].blocker, Some(Blocker::Serveur));
            assert_eq!(out[0].name.as_deref(), Some("OpenSSH_8.9p1"));
        }
    }

    #[test]
    fn connections_seen_from_one_side_are_counted() {
        let ch = tls::build::record(&tls::build::client_hello("lab.local", &[4588, 29]));
        let sh = tls::build::record(&tls::build::server_hello(0x0304, 0x1301, Some(4588)));
        let count = |packets: &[Vec<u8>]| {
            let mut engine = Engine::default();
            for p in packets {
                engine.packet(Link::ETHERNET, p, 1);
            }
            engine.finish(1);
            engine.one_sided
        };
        let mut net = Net::new(C, S);
        let both = [net.syn(), net.syn_ack(), net.client(&ch), net.server(&sh)];
        assert_eq!(count(&both), 0);
        // Port miroir qui ne copie qu'un sens : la demande seule, puis la réponse seule.
        assert_eq!(count(&[both[0].clone(), both[2].clone()]), 1);
        assert_eq!(count(&[both[1].clone(), both[3].clone()]), 1);
        // Serveur qui refuse sans envoyer de ServerHello : les deux sens sont pourtant visibles.
        assert_eq!(
            count(&[both[0].clone(), both[1].clone(), both[2].clone()]),
            0
        );
        // Même sans SYN-ACK observé, une fermeture venue du serveur suffit.
        let reset = net.server_reset();
        assert_eq!(count(&[both[0].clone(), both[2].clone(), reset]), 0);
    }

    #[test]
    fn ssh_client_preference_is_not_blamed_on_the_server() {
        let client = ssh::build(
            "SSH-2.0-OpenSSH_10.0",
            &["curve25519-sha256", "mlkem768x25519-sha256"],
        );
        let server = ssh::build(
            "SSH-2.0-OpenSSH_10.0",
            &["mlkem768x25519-sha256", "curve25519-sha256"],
        );
        let out = exchange(C, "10.0.0.2:22", &[(true, &client), (false, &server)]);
        assert_eq!(out[0].verdict, Verdict::Classic);
        assert_eq!(out[0].blocker, Some(Blocker::Client));
    }

    #[test]
    fn clear_dns_and_http() {
        let mut dns_net = Net::new(C, "10.0.0.53:53");
        let mut web = Net::new(C, "10.0.0.2:80");
        let out = run(&[
            dns_net.udp_client(&dns::build("intra.lab")),
            web.syn(),
            web.client(b"GET /x HTTP/1.1\r\nHost: intra.lab\r\n\r\n"),
        ]);
        let got: Vec<_> = out
            .iter()
            .map(|o| (o.protocol, o.verdict, o.name.as_deref()))
            .collect();
        assert_eq!(
            got,
            [
                (Protocol::Dns, Verdict::Clear, Some("intra.lab")),
                (Protocol::Http, Verdict::Clear, Some("intra.lab"))
            ]
        );
    }

    /// Flux forgés pour coûter cher à chaque analyseur.
    /// `cargo test --release -- --ignored --nocapture hostile`
    #[test]
    #[ignore]
    fn hostile_streams() {
        let repeat = |unit: &[u8], head: &[u8]| -> Vec<u8> {
            let mut v = head.to_vec();
            while v.len() < 65536 {
                v.extend_from_slice(unit);
            }
            v
        };
        let cases: Vec<(&str, &str, bool, Vec<u8>)> = vec![
            (
                "tls enregistrements vides",
                "10.0.0.2:443",
                true,
                repeat(&[22, 3, 3, 0, 0], &[22, 3, 3, 0, 0]),
            ),
            (
                "tls ccs",
                "10.0.0.2:443",
                false,
                repeat(&[20, 3, 3, 0, 0], &[22, 3, 3, 0, 0]),
            ),
            (
                "smtp lignes vides",
                "10.0.0.2:25",
                true,
                repeat(b"\n", b"EHLO a\r\n"),
            ),
            (
                "imap lignes",
                "10.0.0.2:143",
                true,
                repeat(b"a\n", b"a NOOP\r\n"),
            ),
            (
                "ldap messages vides",
                "10.0.0.2:389",
                true,
                repeat(&[0x30, 0], &[0x30, 0]),
            ),
            (
                "ldap serveur",
                "10.0.0.2:389",
                false,
                repeat(&[0x30, 0], &[0x30, 0]),
            ),
            (
                "ftp serveur",
                "10.0.0.2:21",
                false,
                repeat(b"\n", b"220 x\r\n"),
            ),
            (
                "http sans fin",
                "10.0.0.2:80",
                true,
                repeat(b"a: b\r\n", b"GET / HTTP/1.1\r\n"),
            ),
            (
                "ssh lignes",
                "10.0.0.2:22",
                true,
                repeat(b"\n", b"SSH-2.0-a\r\n"),
            ),
        ];
        for (label, server, from_client, stream) in cases {
            for size in [1460, 128] {
                let mut net = Net::new(C, server);
                let mut engine = Engine::default();
                engine.packet(Link::ETHERNET, &net.syn(), 1);
                engine.packet(Link::ETHERNET, &net.syn_ack(), 1);
                let packets: Vec<_> = stream
                    .chunks(size)
                    .map(|c| {
                        if from_client {
                            net.client(c)
                        } else {
                            net.server(c)
                        }
                    })
                    .collect();
                let started = std::time::Instant::now();
                for p in &packets {
                    engine.packet(Link::ETHERNET, p, 1);
                }
                let spent = started.elapsed().as_secs_f64();
                let bytes: usize = packets.iter().take(512).map(Vec::len).sum();
                println!(
                    "{label:28} segments de {size:4} : {:7.1} ms, {:8.1} Mo/s",
                    spent * 1000.0,
                    bytes as f64 / spent / 1e6
                );
            }
        }
    }

    proptest::proptest! {
        #[test]
        fn random_payloads_never_panic(chunks in proptest::collection::vec((0u32..5000, proptest::collection::vec(proptest::num::u8::ANY, 0..300), proptest::bool::ANY), 0..30), head in 0usize..4) {
            let prefix: [&[u8]; 4] = [b"\x16\x03\x03", b"SSH-2.0-x\r\n", b"GET ", b""];
            let mut net = Net::new(C, S);
            let mut engine = Engine::default();
            engine.packet(Link::ETHERNET, &net.syn(), 1);
            engine.packet(Link::ETHERNET, &net.client(prefix[head]), 1);
            for (seq, data, client) in chunks {
                let p = net.raw(client, seq, &data);
                engine.packet(Link::ETHERNET, &p, 1);
            }
            engine.finish(1);
        }
    }

    /// Le serveur peut lui aussi relancer une poignée de main : le service reste le même.
    #[test]
    fn wireguard_rekey_from_the_server_keeps_one_service() {
        let message = |kind: u8, len: usize, at: usize, index: u32| {
            let mut m = vec![0; len];
            m[0] = kind;
            m[at..at + 4].copy_from_slice(&index.to_le_bytes());
            m
        };
        let mut net = Net::new("10.0.0.1:40000", "10.0.0.2:51820");
        let mut engine = Engine::default();
        let mut seen = Vec::new();
        for packet in [
            net.udp_client(&message(1, 148, 4, 7)),
            net.udp_server(&message(2, 92, 8, 7)),
            net.udp_server(&message(1, 148, 4, 9)),
            net.udp_client(&message(2, 92, 8, 9)),
        ] {
            seen.extend(engine.packet(Link::ETHERNET, &packet, 1));
        }
        assert_eq!(seen.len(), 2);
        assert!(seen.iter().all(|o| o.server.port() == 51820));
        assert!(seen
            .iter()
            .all(|o| o.client.is_some_and(|c| c.port() == 40000)));
    }

    const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];

    fn tls_pair() -> (Vec<u8>, Vec<u8>) {
        (
            tls::build::record(&tls::build::client_hello("base.lab", &[4588, 29])),
            tls::build::record(&tls::build::server_hello(0x0304, 0x1302, Some(4588))),
        )
    }

    #[test]
    fn postgres_upgrades_to_tls_or_stays_in_clear() {
        let (hello, reply) = tls_pair();
        let out = exchange(
            C,
            "10.0.0.2:5432",
            &[
                (true, &SSL_REQUEST),
                (false, b"S"),
                (true, &hello),
                (false, &reply),
            ],
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].protocol, Protocol::Postgres);
        assert_eq!(out[0].verdict, Verdict::Hybrid);
        assert_eq!(out[0].name.as_deref(), Some("base.lab"));

        // Le serveur refuse TLS : le message d'ouverture part en clair.
        let startup = b"\0\0\0\x17\0\x03\0\0user\0secretuser\0\0";
        let out = exchange(
            C,
            "10.0.0.2:5432",
            &[(true, &SSL_REQUEST), (false, b"N"), (true, startup)],
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].verdict, Verdict::Clear);
        assert!(!format!("{out:?}").contains("secretuser"));
    }

    /// Demande ou réponse de connexion X.224, comme en envoie RDP.
    fn x224(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut m = vec![
            3,
            0,
            0,
            (11 + body.len()) as u8,
            (6 + body.len()) as u8,
            kind,
            0,
            0,
            0,
            0,
            0,
        ];
        m.extend(body);
        m
    }

    #[test]
    fn rdp_over_tls_and_legacy_security() {
        let (hello, reply) = tls_pair();
        let request = x224(
            0xe0,
            b"Cookie: mstshash=jdupont\r\n\x01\x00\x08\x00\x0b\0\0\0",
        );
        let hybrid = x224(0xd0, &[2, 0, 8, 0, 2, 0, 0, 0]);
        let out = exchange(
            C,
            "10.0.0.2:3389",
            &[
                (true, &request),
                (false, &hybrid),
                (true, &hello),
                (false, &reply),
            ],
        );
        assert_eq!(out.len(), 1);
        assert_eq!(
            (out[0].protocol, out[0].verdict),
            (Protocol::Rdp, Verdict::Hybrid)
        );
        assert!(!format!("{out:?}").contains("jdupont"));

        for answer in [x224(0xd0, &[]), x224(0xd0, &[2, 0, 8, 0, 0, 0, 0, 0])] {
            let out = exchange(C, "10.0.0.2:3389", &[(true, &request), (false, &answer)]);
            assert_eq!(out.len(), 1);
            assert_eq!(
                (out[0].protocol, out[0].verdict),
                (Protocol::Rdp, Verdict::Obsolete)
            );
            assert_eq!(out[0].server.port(), 3389);
            assert!(out[0].version.is_none());
        }
        // Une négociation refusée ne dit rien du chiffrement.
        let failure = x224(0xd0, &[3, 0, 8, 0, 1, 0, 0, 0]);
        assert!(exchange(C, "10.0.0.2:3389", &[(true, &request), (false, &failure)]).is_empty());
    }
}
