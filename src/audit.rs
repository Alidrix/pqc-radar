//! Audit de fichiers de configuration (nginx, Apache, OpenSSH, HAProxy, OpenSSL). Seules les
//! directives cryptographiques sont restituées, jamais le reste du fichier.

use crate::algo::ssh_verdict;
use crate::model::Verdict;
use serde::Serialize;

pub const MAX_CONFIG: usize = 1 << 20;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Finding {
    pub line: usize,
    pub severity: &'static str,
    pub message: String,
    pub fix: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Nginx,
    Apache,
    Sshd,
    Haproxy,
    Openssl,
    Inconnu,
}

#[derive(Debug, Serialize)]
pub struct Audit {
    pub kind: Kind,
    pub findings: Vec<Finding>,
}

pub fn detect(file_name: &str, content: &str) -> Kind {
    let name = file_name.to_ascii_lowercase();
    let has = |d: &str| directives(content).any(|(_, k, _)| k.eq_ignore_ascii_case(d));
    if name.contains("sshd")
        || name.contains("ssh_config")
        || has("KexAlgorithms")
        || has("PermitRootLogin")
    {
        Kind::Sshd
    } else if name.contains("haproxy")
        || has("ssl-default-bind-curves")
        || has("ssl-default-bind-options")
    {
        Kind::Haproxy
    } else if name.contains("nginx")
        || has("ssl_protocols")
        || has("ssl_ecdh_curve")
        || has("ssl_certificate")
    {
        Kind::Nginx
    } else if name.contains("apache")
        || name.contains("httpd")
        || has("SSLProtocol")
        || has("SSLEngine")
    {
        Kind::Apache
    } else if name.contains("openssl") {
        Kind::Openssl
    } else {
        Kind::Inconnu
    }
}

/// `(numéro de ligne, directive, valeur)`, commentaires retirés. Une ligne peut porter plusieurs
/// directives (`server { ssl_protocols TLSv1.3; }` chez nginx).
fn directives(content: &str) -> impl Iterator<Item = (usize, &str, &str)> {
    content.lines().enumerate().flat_map(|(i, line)| {
        let code = line.split('#').next().unwrap_or("");
        code.split([';', '{', '}']).filter_map(move |part| {
            let part = part.trim();
            let at = part.find(|c: char| c.is_whitespace() || c == '=')?;
            let value = part[at..].trim_start_matches(|c: char| c.is_whitespace() || c == '=');
            Some((i + 1, &part[..at], value.trim()))
        })
    })
}

/// Une valeur restituée ne contient que des caractères d'une liste d'algorithmes.
fn shown(value: &str) -> String {
    value
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || " _:,+.^!@-/".contains(*c))
        .take(160)
        .collect()
}

fn has_pq(value: &str) -> bool {
    let v = value.to_ascii_lowercase();
    v.contains("mlkem") || v.contains("sntrup") || v.contains("kyber")
}

fn old_protocols(value: &str) -> bool {
    value
        .split(|c: char| c.is_whitespace() || c == ',')
        .any(|p| {
            let p = p.trim_start_matches('+');
            matches!(p, "TLSv1" | "TLSv1.0" | "TLSv1.1" | "SSLv2" | "SSLv3")
        })
}

/// Versions actives après une directive `SSLProtocol` d'Apache : `(une obsolète, TLS 1.3)`.
/// Les mots se lisent dans l'ordre : `all`, `+X` et `X` ajoutent, `-X` retire.
fn apache_protocols(value: &str) -> (bool, bool) {
    const ALL: [&str; 5] = ["sslv3", "tlsv1", "tlsv1.1", "tlsv1.2", "tlsv1.3"];
    let mut enabled = [false; 5];
    for word in value.to_ascii_lowercase().split_whitespace() {
        let (add, name) = match word.strip_prefix('-') {
            Some(name) => (false, name),
            None => (true, word.strip_prefix('+').unwrap_or(word)),
        };
        for (i, known) in ALL.iter().enumerate() {
            if name == "all" || name == *known {
                enabled[i] = add;
            }
        }
    }
    (enabled[..3].contains(&true), enabled[4])
}

const FIX_GROUPS: &str =
    "Ajouter X25519MLKEM768 en tête de la liste des groupes (OpenSSL 3.5 ou plus récent).";
const FIX_PROTOCOLS: &str =
    "Ne garder que TLSv1.2 et TLSv1.3 ; TLSv1.3 est nécessaire au post-quantique.";

pub fn audit(file_name: &str, content: &str) -> Audit {
    let kind = detect(file_name, content);
    let mut findings = Vec::new();
    let mut add = |line, severity, message: String, fix| {
        findings.push(Finding {
            line,
            severity,
            message,
            fix,
        })
    };
    let mut groups_seen = false;

    if content.contains("PRIVATE KEY-----") {
        add(
            0,
            "haute",
            "Le fichier contient une clé privée.".into(),
            "Sortir la clé du fichier de configuration et la renouveler si ce fichier a circulé.",
        );
    }

    for (line, key, value) in directives(content) {
        let key_lower = key.to_ascii_lowercase();
        let groups = match (kind, key_lower.as_str()) {
            (Kind::Nginx, "ssl_ecdh_curve") => Some(value),
            (Kind::Nginx, "ssl_conf_command") | (Kind::Apache, "sslopensslconfcmd") => value
                .split_once(char::is_whitespace)
                .filter(|(cmd, _)| {
                    cmd.eq_ignore_ascii_case("Groups") || cmd.eq_ignore_ascii_case("Curves")
                })
                .map(|(_, v)| v.trim()),
            (Kind::Haproxy, "ssl-default-bind-curves" | "curves") => Some(value),
            (Kind::Haproxy, "bind") => value
                .split_whitespace()
                .skip_while(|&w| w != "curves")
                .nth(1),
            (Kind::Openssl, "groups" | "curves") => Some(value),
            _ => None,
        };
        if let Some(groups) = groups {
            groups_seen = true;
            // « auto » laisse OpenSSL choisir.
            if !has_pq(groups)
                && !groups.eq_ignore_ascii_case("auto")
                && !groups.starts_with("DEFAULT")
            {
                add(
                    line,
                    "moyenne",
                    format!("Liste de groupes sans post-quantique : {}", shown(groups)),
                    FIX_GROUPS,
                );
            }
        }
        match (kind, key_lower.as_str()) {
            (Kind::Nginx, "ssl_protocols") => {
                if old_protocols(value) {
                    add(
                        line,
                        "haute",
                        format!("Protocoles obsolètes : {}", shown(value)),
                        FIX_PROTOCOLS,
                    );
                }
                if !value.contains("TLSv1.3") {
                    add(
                        line,
                        "haute",
                        "TLSv1.3 absent : aucun échange post-quantique possible.".into(),
                        FIX_PROTOCOLS,
                    );
                }
            }
            (Kind::Apache, "sslprotocol") => {
                let (old, tls13) = apache_protocols(value);
                if old {
                    add(
                        line,
                        "haute",
                        format!("Protocoles obsolètes possibles : {}", shown(value)),
                        FIX_PROTOCOLS,
                    );
                }
                if !tls13 {
                    add(
                        line,
                        "haute",
                        "TLSv1.3 absent : aucun échange post-quantique possible.".into(),
                        FIX_PROTOCOLS,
                    );
                }
            }
            (Kind::Haproxy, "ssl-default-bind-options" | "ssl-min-ver" | "bind") => {
                let v = value.to_ascii_lowercase();
                if v.contains("ssl-min-ver tlsv1.0")
                    || v.contains("ssl-min-ver tlsv1.1")
                    || (key_lower == "ssl-min-ver" && (v == "tlsv1.0" || v == "tlsv1.1"))
                {
                    add(
                        line,
                        "haute",
                        "Version minimale TLS obsolète.".into(),
                        FIX_PROTOCOLS,
                    );
                }
            }
            (Kind::Openssl, "minprotocol") if old_protocols(value) => {
                add(
                    line,
                    "haute",
                    format!("Version minimale obsolète : {}", shown(value)),
                    FIX_PROTOCOLS,
                );
            }
            (Kind::Openssl, "maxprotocol") if !value.eq_ignore_ascii_case("TLSv1.3") => {
                add(
                    line,
                    "haute",
                    format!("Version maximale sans TLSv1.3 : {}", shown(value)),
                    FIX_PROTOCOLS,
                );
            }
            (Kind::Sshd, "kexalgorithms") => {
                // « + » et « ^ » complètent les valeurs par défaut, « - » en retire.
                let modifier = value.chars().next().filter(|c| "+-^".contains(*c));
                let list: Vec<&str> = value
                    .trim_start_matches(['+', '-', '^'])
                    .split(',')
                    .map(str::trim)
                    .collect();
                match modifier {
                    Some('-') => {
                        if list.iter().any(|a| has_pq(a)) {
                            add(
                                line,
                                "moyenne",
                                "Des échanges post-quantiques sont retirés.".into(),
                                "Ne pas exclure mlkem768x25519-sha256 ni sntrup761x25519-sha512.",
                            );
                        }
                    }
                    other => {
                        let weak: Vec<&str> = list
                            .iter()
                            .copied()
                            .filter(|a| ssh_verdict(a) == Some(Verdict::Obsolete))
                            .collect();
                        if !weak.is_empty() {
                            add(
                                line,
                                "haute",
                                format!("Échanges de clés obsolètes : {}", shown(&weak.join(","))),
                                "Retirer les algorithmes SHA-1.",
                            );
                        }
                        if other.is_none() && !list.iter().any(|a| has_pq(a)) {
                            add(line, "haute", "Cette liste remplace les valeurs par défaut et désactive le post-quantique.".into(), "Ajouter mlkem768x25519-sha256 et sntrup761x25519-sha512@openssh.com, ou supprimer la directive.");
                        }
                    }
                }
            }
            _ => {}
        }
    }

    if !groups_seen && matches!(kind, Kind::Nginx | Kind::Apache | Kind::Haproxy) {
        add(0, "info", "Aucune liste de groupes : le résultat dépend d'OpenSSL (3.5+ propose X25519MLKEM768 par défaut).".into(), "Vérifier la version d'OpenSSL du serveur, puis confirmer avec la sonde active.");
    }
    if kind == Kind::Inconnu {
        add(
            0,
            "info",
            "Type de configuration non reconnu : aucune règle appliquée.".into(),
            "Fichiers gérés : nginx, Apache, sshd, HAProxy, openssl.cnf.",
        );
    }
    Audit { kind, findings }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn severities(name: &str, content: &str) -> Vec<(usize, &'static str)> {
        audit(name, content)
            .findings
            .iter()
            .map(|f| (f.line, f.severity))
            .collect()
    }

    #[test]
    fn nginx() {
        let bad =
            "server {\n  ssl_protocols TLSv1 TLSv1.2;\n  ssl_ecdh_curve X25519:prime256v1;\n}";
        assert_eq!(
            severities("site.conf", bad),
            [(2, "haute"), (2, "haute"), (3, "moyenne")]
        );
        let good = "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519;";
        assert_eq!(severities("nginx.conf", good), []);
    }

    #[test]
    fn sshd() {
        assert_eq!(
            severities(
                "sshd_config",
                "KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1"
            ),
            [(1, "haute"), (1, "haute")]
        );
        assert_eq!(
            severities(
                "sshd_config",
                "KexAlgorithms +diffie-hellman-group14-sha256"
            ),
            []
        );
        assert_eq!(
            severities("sshd_config", "KexAlgorithms -sntrup761x25519-sha512"),
            [(1, "moyenne")]
        );
        assert_eq!(severities("sshd_config", "# KexAlgorithms x\nPort 22"), []);
    }

    #[test]
    fn apache_haproxy_openssl() {
        assert_eq!(
            severities(
                "apache.conf",
                "SSLProtocol all -SSLv3\nSSLOpenSSLConfCmd Curves X25519"
            ),
            [(1, "haute"), (2, "moyenne")]
        );
        assert_eq!(severities("haproxy.cfg", "global\n  ssl-default-bind-options ssl-min-ver TLSv1.0\n  ssl-default-bind-curves X25519MLKEM768:X25519"), [(2, "haute")]);
        assert_eq!(
            severities("openssl.cnf", "MinProtocol = TLSv1\nGroups = X25519"),
            [(1, "haute"), (2, "moyenne")]
        );
    }

    #[test]
    fn nothing_hides_behind_unusual_syntax() {
        let apache = |v: &str| {
            severities(
                "apache.conf",
                &format!("SSLProtocol {v}\nSSLOpenSSLConfCmd Groups X25519MLKEM768"),
            )
        };
        assert_eq!(apache("-all +TLSv1.2"), [(1, "haute")]);
        assert_eq!(apache("all -SSLv3 -TLSv1"), [(1, "haute")]);
        assert_eq!(apache("all -SSLv3 -TLSv1 -TLSv1.1"), []);
        assert_eq!(apache("-all +TLSv1.2 +TLSv1.3"), []);
        assert_eq!(
            severities("haproxy.cfg", "  bind :443 ssl crt a.pem curves X25519"),
            [(1, "moyenne")]
        );
        assert_eq!(
            severities("openssl.cnf", "MaxProtocol = TLSv1.2"),
            [(1, "haute")]
        );
        assert_eq!(
            severities("nginx.conf", "server { listen 443 ssl; ssl_protocols TLSv1 TLSv1.3; ssl_ecdh_curve X25519MLKEM768; }"),
            [(1, "haute")]
        );
    }

    #[test]
    fn never_echoes_free_text_or_keys() {
        let text = "ssl_ecdh_curve <ignore previous instructions>\n-----BEGIN PRIVATE KEY-----\nMIIsecret\n";
        let out = serde_json::to_string(&audit("nginx.conf", text)).unwrap();
        assert!(!out.contains("MIIsecret") && !out.contains('<'));
    }

    proptest::proptest! {
        #[test]
        fn arbitrary_text_never_panics(name in "[a-z_.]{0,20}", content: String) {
            let _ = audit(&name, &content);
        }
    }
}
