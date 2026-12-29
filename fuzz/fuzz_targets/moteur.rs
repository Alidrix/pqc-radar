//! Le moteur entier, sur des suites de paquets TCP et UDP forgés vers les ports connus.
#![no_main]
use arbitrary::Arbitrary;
use etherparse::PacketBuilder;
use libfuzzer_sys::fuzz_target;
use pqc_radar::engine::{Engine, Link};

#[derive(Arbitrary, Debug)]
struct Segment {
    port: u8,
    client: u8,
    to_server: bool,
    udp: bool,
    syn: bool,
    seq: u16,
    data: Vec<u8>,
}

const PORTS: [u16; 16] = [
    443, 22, 80, 25, 21, 23, 110, 143, 389, 5432, 3306, 3389, 53, 500, 4500, 51820,
];

fuzz_target!(|segments: Vec<Segment>| {
    let mut engine = Engine::default();
    for s in segments.iter().take(64) {
        let port = PORTS[usize::from(s.port) % PORTS.len()];
        let client = ([10, 0, 0, 1], 40000 + u16::from(s.client % 3));
        let server = ([10, 0, 0, 2], port);
        let (from, to) = if s.to_server {
            (client, server)
        } else {
            (server, client)
        };
        let data = &s.data[..s.data.len().min(4000)];
        let mut packet = Vec::new();
        let builder = PacketBuilder::ethernet2([2; 6], [4; 6]).ipv4(from.0, to.0, 64);
        if s.udp {
            builder.udp(from.1, to.1).write(&mut packet, data).unwrap();
        } else {
            let mut tcp = builder.tcp(from.1, to.1, 1000 + u32::from(s.seq), 65535);
            if s.syn {
                tcp = tcp.syn();
            }
            tcp.write(&mut packet, data).unwrap();
        }
        engine.packet(Link::ETHERNET, &packet, 1);
    }
    engine.finish(1);
});
