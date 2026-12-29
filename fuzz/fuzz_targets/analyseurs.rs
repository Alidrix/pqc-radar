//! Chaque analyseur seul, sur des octets quelconques ; le premier octet choisit les variantes.
#![no_main]
use libfuzzer_sys::fuzz_target;
use pqc_radar::proto::{dns, http, plain, quic, ssh, tls, vpn};

fuzz_target!(|data: &[u8]| {
    let Some((&selector, data)) = data.split_first() else {
        return;
    };
    let _ = tls::parse_records(data, selector & 1 == 1);
    let _ = tls::parse_messages(data, selector & 1 == 1);
    let _ = ssh::parse(data);
    let _ = dns::query_name(data);
    let _ = http::host(data);
    let _ = vpn::ike(data, selector & 2 == 2);
    let _ = vpn::wireguard(data);
    let _ = quic::crypto_frames(data);
    for packet in quic::initials(data) {
        if let Some(keys) = quic::initial_keys(1, &[1; 8], false) {
            let _ = quic::open(&packet, &keys);
        }
    }
    use plain::App::*;
    for app in [Smtp, Imap, Pop3, Ftp, Ldap, Telnet, Postgres, Mysql, Rdp] {
        let _ = plain::client(app, data);
        let _ = plain::server_tls(app, data);
        let _ = plain::server_weak(app, data);
        let _ = plain::starts_as_client(app, data);
        let _ = plain::starts_as_server(app, data);
    }
    if let Ok(text) = std::str::from_utf8(data) {
        let names = [
            "nginx.conf",
            "sshd_config",
            "httpd.conf",
            "haproxy.cfg",
            "openssl.cnf",
            "x",
        ];
        let name = names[usize::from(selector) % names.len()];
        let _ = pqc_radar::audit::audit(name, text);
        let _ = pqc_radar::algo::explain(text);
        let _ = pqc_radar::probe::split_target(text, 443);
    }
});
