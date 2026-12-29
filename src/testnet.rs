//! Fabrique de paquets Ethernet pour les tests et le test de charge.

use etherparse::PacketBuilder;
use std::net::SocketAddrV4;

pub const C: &str = "10.0.0.1:50000";
pub const S: &str = "10.0.0.2:443";

pub struct Net {
    client: SocketAddrV4,
    server: SocketAddrV4,
    client_seq: u32,
    server_seq: u32,
}

impl Net {
    pub fn new(client: &str, server: &str) -> Net {
        Net {
            client: client.parse().expect("adresse cliente"),
            server: server.parse().expect("adresse serveur"),
            client_seq: 1000,
            server_seq: 9000,
        }
    }

    fn tcp(
        from: SocketAddrV4,
        to: SocketAddrV4,
        seq: u32,
        flags: (bool, bool),
        payload: &[u8],
    ) -> Vec<u8> {
        let mut builder = PacketBuilder::ethernet2([2; 6], [4; 6])
            .ipv4(from.ip().octets(), to.ip().octets(), 64)
            .tcp(from.port(), to.port(), seq, 65535);
        if flags.0 {
            builder = builder.syn();
        }
        if flags.1 {
            builder = builder.ack(1);
        }
        let mut out = Vec::new();
        builder.write(&mut out, payload).expect("paquet");
        out
    }

    pub fn syn(&mut self) -> Vec<u8> {
        let p = Self::tcp(
            self.client,
            self.server,
            self.client_seq,
            (true, false),
            &[],
        );
        self.client_seq = self.client_seq.wrapping_add(1);
        p
    }

    pub fn syn_ack(&mut self) -> Vec<u8> {
        let p = Self::tcp(self.server, self.client, self.server_seq, (true, true), &[]);
        self.server_seq = self.server_seq.wrapping_add(1);
        p
    }

    pub fn client(&mut self, data: &[u8]) -> Vec<u8> {
        let p = Self::tcp(
            self.client,
            self.server,
            self.client_seq,
            (false, true),
            data,
        );
        self.client_seq = self.client_seq.wrapping_add(data.len() as u32);
        p
    }

    pub fn server(&mut self, data: &[u8]) -> Vec<u8> {
        let p = Self::tcp(
            self.server,
            self.client,
            self.server_seq,
            (false, true),
            data,
        );
        self.server_seq = self.server_seq.wrapping_add(data.len() as u32);
        p
    }

    /// Segment à un numéro de séquence arbitraire.
    pub fn server_reset(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        PacketBuilder::ethernet2([2; 6], [4; 6])
            .ipv4(self.server.ip().octets(), self.client.ip().octets(), 64)
            .tcp(
                self.server.port(),
                self.client.port(),
                self.server_seq,
                65535,
            )
            .rst()
            .write(&mut out, &[])
            .expect("paquet");
        out
    }

    pub fn raw(&mut self, from_client: bool, offset: u32, data: &[u8]) -> Vec<u8> {
        let (from, to, base) = if from_client {
            (self.client, self.server, 1001)
        } else {
            (self.server, self.client, 9001)
        };
        Self::tcp(from, to, base + offset, (false, true), data)
    }

    pub fn udp_client(&mut self, data: &[u8]) -> Vec<u8> {
        Self::udp(self.client, self.server, data)
    }

    pub fn udp_server(&mut self, data: &[u8]) -> Vec<u8> {
        Self::udp(self.server, self.client, data)
    }

    fn udp(from: SocketAddrV4, to: SocketAddrV4, data: &[u8]) -> Vec<u8> {
        let builder = PacketBuilder::ethernet2([2; 6], [4; 6])
            .ipv4(from.ip().octets(), to.ip().octets(), 64)
            .udp(from.port(), to.port());
        let mut out = Vec::new();
        builder.write(&mut out, data).expect("paquet");
        out
    }
}
