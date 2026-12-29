//! Export CBOM (Cryptography Bill of Materials) au format CycloneDX 1.6.

use crate::inventory::Service;
use crate::model::{Protocol, Verdict};
use crate::report::iso8601;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use serde_json::{json, Value};
use std::collections::BTreeMap;

fn uuid4() -> String {
    let mut b = [0u8; 16];
    SystemRandom::new()
        .fill(&mut b)
        .expect("générateur aléatoire");
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}

fn algorithm(name: &str) -> Value {
    let (verdict, _) = crate::algo::explain(name);
    let lower = name.to_ascii_lowercase();
    let primitive = if ["mlkem", "ml-kem", "sntrup", "kyber"]
        .iter()
        .any(|k| lower.contains(k))
    {
        "kem"
    } else if lower == "rsa" {
        "pke"
    } else if verdict == Verdict::Unknown {
        "unknown"
    } else {
        "key-agree"
    };
    // Catégorie de sécurité NIST du composant post-quantique ; 0 pour un algorithme classique.
    let level = if !verdict.is_quantum_safe() {
        0
    } else if lower.contains("1024") {
        5
    } else if lower.contains("ml-kem-512") || lower.contains("512") && lower.starts_with("mlkem") {
        1
    } else {
        3
    };
    let mut properties = json!({ "primitive": primitive });
    if verdict != Verdict::Unknown {
        properties["nistQuantumSecurityLevel"] = json!(level);
    }
    json!({
        "type": "cryptographic-asset",
        "bom-ref": format!("algorithm:{name}"),
        "name": name,
        "cryptoProperties": { "assetType": "algorithm", "algorithmProperties": properties }
    })
}

pub fn cyclonedx(services: &[Service], now: u64) -> Value {
    let mut algorithms: BTreeMap<String, Value> = BTreeMap::new();
    let mut components = Vec::new();
    let mut services: Vec<&Service> = services.iter().collect();
    services.sort_by(|a, b| (a.server, a.port, &a.name).cmp(&(b.server, b.port, &b.name)));
    for (i, s) in services.iter().enumerate() {
        // Ce qui passe en clair n'a aucun actif cryptographique à déclarer.
        let kind = match s.protocol {
            Protocol::Tls | Protocol::Quic => "tls",
            Protocol::Ssh => "ssh",
            Protocol::Ike => "ike",
            Protocol::Wireguard => "other",
            // Sans version TLS, c'est la sécurité RDP d'origine.
            Protocol::Rdp if s.version.is_none() && s.kex.is_some() => "other",
            Protocol::Dns | Protocol::Http => continue,
            // Messagerie, FTP, annuaire : TLS seulement après un STARTTLS réussi.
            _ if s.kex.is_some() => "tls",
            _ => continue,
        };
        let mut refs = Vec::new();
        if let Some(kex) = &s.kex {
            let entry = algorithms
                .entry(kex.clone())
                .or_insert_with(|| algorithm(kex));
            refs.push(entry["bom-ref"].clone());
        }
        let mut protocol = json!({ "type": kind });
        if let Some(v) = &s.version {
            protocol["version"] = json!(v);
        }
        if let Some(c) = &s.cipher {
            protocol["cipherSuites"] = json!([{ "name": c }]);
        }
        if !refs.is_empty() {
            protocol["cryptoRefArray"] = json!(refs);
        }
        let host = s.name.clone().unwrap_or_else(|| s.server.to_string());
        components.push(json!({
            "type": "cryptographic-asset",
            "bom-ref": format!("service:{i}"),
            "name": format!("{} {host} ({}:{})", s.protocol.label(), s.server, s.port),
            "cryptoProperties": { "assetType": "protocol", "protocolProperties": protocol },
            "properties": [
                { "name": "pqc-radar:verdict", "value": s.verdict.label() },
                { "name": "pqc-radar:connections", "value": s.count.to_string() }
            ]
        }));
    }
    let mut all: Vec<Value> = algorithms.into_values().collect();
    all.extend(components);
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": format!("urn:uuid:{}", uuid4()),
        "version": 1,
        "metadata": {
            "timestamp": iso8601(now),
            "tools": { "components": [{ "type": "application", "name": "pqc-radar", "version": env!("CARGO_PKG_VERSION") }] }
        },
        "components": all
    })
}
