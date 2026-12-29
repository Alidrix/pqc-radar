//! Échanges réels enregistrés : PostgreSQL 18, MariaDB 11.8, xrdp et FreeRDP (Ubuntu 26.04).

use pqc_radar::capture::analyze_file;
use pqc_radar::model::{Observation, Protocol, Verdict};
use std::path::Path;

fn read(name: &str) -> Vec<Observation> {
    let mut found = Vec::new();
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    analyze_file(&path, |o| found.push(o)).expect("capture lisible");
    found
}

/// La requête en clair et le nom d'utilisateur RDP sont dans les captures : jamais dans le résultat.
fn check(name: &str, protocol: Protocol, verdict: Verdict, kex: Option<&str>) {
    let found = read(name);
    assert_eq!(found.len(), 1, "{name}");
    let o = &found[0];
    assert_eq!(
        (o.protocol, o.verdict, o.kex.as_deref()),
        (protocol, verdict, kex),
        "{name}"
    );
    let kept = format!("{o:?}");
    assert!(!kept.contains("jdupont") && !kept.contains("secretenclair"));
}

#[test]
fn postgresql() {
    use Protocol::Postgres;
    check("postgres-clair.pcap", Postgres, Verdict::Clear, None);
    check(
        "postgres-classique.pcap",
        Postgres,
        Verdict::Classic,
        Some("X25519"),
    );
    check(
        "postgres-hybride.pcap",
        Postgres,
        Verdict::Hybrid,
        Some("X25519MLKEM768"),
    );
}

#[test]
fn mariadb() {
    use Protocol::Mysql;
    check("mysql-clair.pcap", Mysql, Verdict::Clear, None);
    check(
        "mysql-tls.pcap",
        Mysql,
        Verdict::Hybrid,
        Some("X25519MLKEM768"),
    );
}

#[test]
fn rdp() {
    use Protocol::Rdp;
    check("rdp-tls.pcap", Rdp, Verdict::Hybrid, Some("X25519MLKEM768"));
    check("rdp-ancien.pcap", Rdp, Verdict::Obsolete, Some("RSA"));
}
