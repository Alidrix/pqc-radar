//! Échanges réels enregistrés entre deux strongSwan 6.0 (Ubuntu 26.04) et deux wireguard-go.

use pqc_radar::capture::analyze_file;
use pqc_radar::model::{Blocker, Observation, Protocol, Verdict};
use std::path::Path;

fn read(name: &str) -> Vec<Observation> {
    let mut found = Vec::new();
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    analyze_file(&path, |o| found.push(o)).expect("capture lisible");
    found
}

fn summary(found: &[Observation]) -> Vec<(Protocol, &str, Verdict, Option<Blocker>)> {
    found
        .iter()
        .map(|o| {
            (
                o.protocol,
                o.kex.as_deref().unwrap_or("-"),
                o.verdict,
                o.blocker,
            )
        })
        .collect()
}

#[test]
fn ikev2_hybrid_and_classic_responder() {
    assert_eq!(
        summary(&read("ikev2-strongswan.pcap")),
        [
            (Protocol::Ike, "X25519+ML-KEM-768", Verdict::Hybrid, None),
            // Le client proposait l'hybride : c'est la passerelle qui le refuse.
            (
                Protocol::Ike,
                "modp2048",
                Verdict::Classic,
                Some(Blocker::Serveur)
            ),
        ]
    );
}

#[test]
fn ikev1_is_obsolete() {
    assert_eq!(
        summary(&read("ikev1-strongswan.pcap")),
        [(Protocol::Ike, "modp2048", Verdict::Obsolete, None)]
    );
}

#[test]
fn wireguard_handshake() {
    let found = read("wireguard.pcap");
    assert_eq!(
        summary(&found),
        [(Protocol::Wireguard, "X25519", Verdict::Classic, None)]
    );
    assert_eq!(found[0].server.port(), 51820);
}
