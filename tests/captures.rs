//! Non-régression sur de vraies captures prises sur le laboratoire.

use pqc_radar::capture::analyze_file;
use pqc_radar::model::{Protocol, Verdict};
use std::path::Path;

/// Le serveur quinn tire au hasard le « bit fixe » QUIC (RFC 9287) : ses paquets étaient ignorés.
#[test]
fn quic_server_with_greased_fixed_bit() {
    let mut seen = Vec::new();
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/quic_grease.pcap");
    analyze_file(&file, |o| seen.push(o)).expect("capture lisible");
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].protocol, Protocol::Quic);
    assert_eq!(seen[0].name.as_deref(), Some("quic.lab"));
    assert_eq!(seen[0].kex.as_deref(), Some("X25519MLKEM768"));
    assert_eq!(seen[0].verdict, Verdict::Hybrid);
}
