//! Messagerie, transfert de fichiers, annuaire, Telnet, PostgreSQL, MySQL, RDP : des protocoles qui
//! commencent en clair et passent parfois en TLS en cours de route (STARTTLS), parfois jamais. Ils sont reconnus par le
//! port du serveur et par leur contenu. Aucun identifiant ni contenu n'est retenu : seulement
//! « chiffré à partir d'ici » ou « envoyé en clair ».

use super::Reader;
use crate::model::Protocol;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum App {
    Smtp,
    Imap,
    Pop3,
    Ftp,
    Ldap,
    Telnet,
    Postgres,
    Mysql,
    Rdp,
}

impl App {
    pub fn for_port(port: u16) -> Option<App> {
        match port {
            21 => Some(App::Ftp),
            23 => Some(App::Telnet),
            25 | 587 => Some(App::Smtp),
            110 => Some(App::Pop3),
            143 => Some(App::Imap),
            389 => Some(App::Ldap),
            3306 => Some(App::Mysql),
            3389 => Some(App::Rdp),
            5432 => Some(App::Postgres),
            _ => None,
        }
    }

    pub fn protocol(self) -> Protocol {
        match self {
            App::Smtp => Protocol::Smtp,
            App::Imap => Protocol::Imap,
            App::Pop3 => Protocol::Pop3,
            App::Ftp => Protocol::Ftp,
            App::Ldap => Protocol::Ldap,
            App::Telnet => Protocol::Telnet,
            App::Postgres => Protocol::Postgres,
            App::Mysql => Protocol::Mysql,
            App::Rdp => Protocol::Rdp,
        }
    }
}

/// Ce que dit, pour l'instant, le sens client → serveur.
#[derive(Debug, PartialEq)]
pub enum Client<'a> {
    Wait,
    /// Passage en TLS demandé : les octets qui suivent la demande.
    Upgrade(&'a [u8]),
    /// Identifiants ou contenu envoyés sans chiffrement.
    Clear,
}

/// Le début du sens client → serveur ressemble-t-il à ce protocole ?
pub fn starts_as_client(app: App, data: &[u8]) -> bool {
    match app {
        App::Smtp => starts_with_any(data, &["EHLO ", "HELO "]),
        App::Pop3 => starts_with_any(data, &["CAPA", "STLS", "USER ", "APOP ", "AUTH"]),
        App::Ftp => starts_with_any(data, &["AUTH ", "USER ", "FEAT", "OPTS "]),
        App::Imap => first_line(data).is_some_and(|line| {
            let verb = word(line, 1);
            [
                "CAPABILITY",
                "STARTTLS",
                "LOGIN",
                "AUTHENTICATE",
                "ID",
                "NOOP",
                "ENABLE",
            ]
            .iter()
            .any(|v| verb.eq_ignore_ascii_case(v.as_bytes()))
        }),
        App::Ldap => data.first() == Some(&0x30),
        App::Telnet => !data.is_empty(),
        App::Postgres => {
            data.starts_with(&SSL_REQUEST)
                || data.starts_with(&GSS_REQUEST)
                || startup_message(data)
        }
        App::Mysql => mysql_login(data).is_some(),
        App::Rdp => x224(data).is_some_and(|(kind, _, _)| kind == X224_REQUEST),
    }
}

/// Le début du sens serveur → client ressemble-t-il à ce protocole ?
pub fn starts_as_server(app: App, data: &[u8]) -> bool {
    match app {
        App::Smtp | App::Ftp => data.starts_with(b"220"),
        App::Pop3 => data.starts_with(b"+OK"),
        App::Imap => data.starts_with(b"* OK"),
        App::Ldap => data.first() == Some(&0x30),
        // Seul le sens client compte pour Telnet.
        App::Telnet => false,
        App::Postgres => matches!(data.first(), Some(b'S' | b'N')),
        // Salutation du serveur : premier paquet, protocole version 10.
        App::Mysql => data.get(3..5) == Some(&[0, 10]),
        App::Rdp => x224(data).is_some_and(|(kind, _, _)| kind == X224_CONFIRM),
    }
}

pub fn client(app: App, data: &[u8]) -> Client<'_> {
    match app {
        App::Ldap => ldap_client(data),
        App::Telnet if data.is_empty() => Client::Wait,
        App::Telnet => Client::Clear,
        App::Postgres => postgres_client(data),
        App::Mysql => mysql_client(data),
        App::Rdp => rdp_client(data),
        _ => text_client(app, data),
    }
}

fn text_client(app: App, data: &[u8]) -> Client<'_> {
    let mut rest = data;
    while let Some(end) = rest.iter().position(|&b| b == b'\n') {
        let line = &rest[..end];
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        rest = &rest[end + 1..];
        let is = |i: usize, w: &str| word(line, i).eq_ignore_ascii_case(w.as_bytes());
        let (upgrade, clear) = match app {
            App::Smtp => (is(0, "STARTTLS"), is(0, "MAIL") || is(0, "AUTH")),
            App::Imap => (is(1, "STARTTLS"), is(1, "LOGIN") || is(1, "AUTHENTICATE")),
            App::Pop3 => (
                is(0, "STLS"),
                is(0, "USER") || is(0, "APOP") || (is(0, "AUTH") && !word(line, 1).is_empty()),
            ),
            App::Ftp => (
                is(0, "AUTH") && (is(1, "TLS") || is(1, "SSL")),
                is(0, "USER"),
            ),
            App::Ldap | App::Telnet | App::Postgres | App::Mysql | App::Rdp => (false, false),
        };
        if upgrade {
            return Client::Upgrade(rest);
        }
        if clear {
            return Client::Clear;
        }
    }
    Client::Wait
}

/// Octets du sens serveur → client à partir du premier enregistrement TLS, s'il y en a un.
pub fn server_tls(app: App, data: &[u8]) -> Option<&[u8]> {
    if app == App::Ldap {
        let mut rest = data;
        while let Some((_, after)) = ber(rest, 0x30) {
            rest = after;
        }
        return rest.starts_with(&[0x16, 0x03]).then_some(rest);
    }
    if app == App::Postgres {
        // Un octet de réponse (« S » ou « N ») précède la poignée de main.
        let at = data.iter().position(|&b| !matches!(b, b'S' | b'N'))?;
        return (at > 0 && data[at..].starts_with(&[0x16, 0x03])).then(|| &data[at..]);
    }
    if app == App::Mysql {
        let rest = data.get(4 + mysql_length(data)?..)?;
        return rest.starts_with(&[0x16, 0x03]).then_some(rest);
    }
    if app == App::Rdp {
        let (_, _, rest) = x224(data)?;
        return rest.starts_with(&[0x16, 0x03]).then_some(rest);
    }
    // Après des lignes de texte : un enregistrement de poignée de main en début de « ligne ».
    let at = data.windows(3).position(|w| w == [b'\n', 0x16, 0x03])?;
    Some(&data[at + 1..])
}

const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];
const GSS_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x30];

/// Message d'ouverture PostgreSQL, version 3 : il part en clair quand TLS n'est pas utilisé.
fn startup_message(data: &[u8]) -> bool {
    data.len() >= 8 && data[..2] == [0, 0] && data[4..6] == [0, 3]
}

fn postgres_client(data: &[u8]) -> Client<'_> {
    let mut rest = data;
    while let Some(after) = rest
        .strip_prefix(&SSL_REQUEST)
        .or_else(|| rest.strip_prefix(&GSS_REQUEST))
    {
        rest = after;
    }
    if rest.len() < data.len() && rest.first() == Some(&0x16) {
        Client::Upgrade(rest)
    } else if startup_message(rest) {
        Client::Clear
    } else {
        Client::Wait
    }
}

/// Longueur d'un paquet MySQL : trois octets, poids faible en tête.
fn mysql_length(data: &[u8]) -> Option<usize> {
    let &[a, b, c] = data.get(..3)? else {
        return None;
    };
    Some(usize::from(a) | usize::from(b) << 8 | usize::from(c) << 16)
}

const CLIENT_SSL: u32 = 0x0800;
const PROTOCOL_41: u32 = 0x0200;

/// Première réponse d'un client MySQL ou MariaDB : la longueur annoncée et ses capacités.
fn mysql_login(data: &[u8]) -> Option<(usize, u32)> {
    let capabilities = u32::from_le_bytes(data.get(4..8)?.try_into().ok()?);
    (data[3] == 1 && capabilities & PROTOCOL_41 != 0).then_some((mysql_length(data)?, capabilities))
}

fn mysql_client(data: &[u8]) -> Client<'_> {
    match mysql_login(data) {
        // Demande de TLS : 32 octets, puis la poignée de main.
        Some((32, capabilities)) if capabilities & CLIENT_SSL != 0 => match data.get(36..) {
            Some(rest) if rest.first() == Some(&0x16) => Client::Upgrade(rest),
            _ => Client::Wait,
        },
        // Sans TLS, le nom d'utilisateur et les requêtes suivent en clair : rien n'en est retenu.
        Some((length, capabilities))
            if capabilities & CLIENT_SSL == 0 && length > 32 && data.len() >= 4 + length =>
        {
            Client::Clear
        }
        _ => Client::Wait,
    }
}

const X224_REQUEST: u8 = 0xe0;
const X224_CONFIRM: u8 = 0xd0;

/// Paquet TPKT portant une demande ou une réponse de connexion X.224 : son type, ses données
/// après l'en-tête X.224, et les octets qui suivent le paquet.
fn x224(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let mut r = Reader(data);
    if r.u16()? != 0x0300 {
        return None;
    }
    let length = usize::from(r.u16()?);
    let mut body = Reader(r.take(length.checked_sub(4)?)?);
    body.u8()?; // longueur X.224
    let kind = body.u8()?;
    body.take(5)?; // références, classe
    Some((kind, body.0, r.0))
}

/// La demande RDP contient souvent le nom de l'utilisateur : elle est sautée, jamais retenue.
fn rdp_client(data: &[u8]) -> Client<'_> {
    match x224(data) {
        Some((X224_REQUEST, _, rest)) if rest.first() == Some(&0x16) => Client::Upgrade(rest),
        _ => Client::Wait,
    }
}

/// Le serveur retient-il la sécurité RDP d'origine (RC4), sans TLS ?
pub fn server_weak(app: App, data: &[u8]) -> bool {
    if app != App::Rdp {
        return false;
    }
    match x224(data) {
        // Pas de réponse de négociation, ou protocole 0 choisi. Un échec (type 3) ne dit rien.
        Some((X224_CONFIRM, answer, _)) => {
            answer.is_empty() || (answer.len() >= 8 && answer[0] == 2 && answer[4..8] == [0; 4])
        }
        _ => false,
    }
}

/// Un élément BER de l'étiquette attendue : son contenu et ce qui le suit. `None` s'il est incomplet.
fn ber(data: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let mut r = Reader(data);
    if r.u8()? != tag {
        return None;
    }
    let first = r.u8()?;
    let length = match first {
        0..=0x7f => usize::from(first),
        0x81..=0x83 => {
            let mut n = 0;
            for _ in 0..first & 0x7f {
                n = n << 8 | usize::from(r.u8()?);
            }
            n
        }
        _ => return None,
    };
    let content = r.take(length)?;
    Some((content, r.0))
}

const START_TLS: &[u8] = b"1.3.6.1.4.1.1466.20037";

fn ldap_client(data: &[u8]) -> Client<'_> {
    let mut rest = data;
    while let Some((message, after)) = ber(rest, 0x30) {
        rest = after;
        let Some((_, operation)) = ber(message, 0x02) else {
            break;
        };
        match operation.first() {
            // Liaison (« bind ») : en clair seulement si un mot de passe l'accompagne.
            Some(0x60) => {
                let password = ber(operation, 0x60)
                    .and_then(|(bind, _)| ber(bind, 0x02))
                    .and_then(|(_, r)| ber(r, 0x04))
                    .and_then(|(_, r)| ber(r, 0x80));
                if password.is_some_and(|(p, _)| !p.is_empty()) {
                    return Client::Clear;
                }
            }
            // Demande étendue : StartTLS.
            Some(0x77) => {
                let name = ber(operation, 0x77).and_then(|(request, _)| ber(request, 0x80));
                if name.is_some_and(|(oid, _)| oid == START_TLS) {
                    return Client::Upgrade(rest);
                }
            }
            // Recherche, modification, ajout : le contenu de l'annuaire est lisible.
            Some(0x63 | 0x66 | 0x68) => return Client::Clear,
            _ => {}
        }
    }
    Client::Wait
}

fn starts_with_any(data: &[u8], prefixes: &[&str]) -> bool {
    prefixes
        .iter()
        .any(|p| data.len() >= p.len() && data[..p.len()].eq_ignore_ascii_case(p.as_bytes()))
}

fn first_line(data: &[u8]) -> Option<&[u8]> {
    let end = data.iter().position(|&b| b == b'\n')?;
    Some(data[..end].strip_suffix(b"\r").unwrap_or(&data[..end]))
}

fn word(line: &[u8], index: usize) -> &[u8] {
    line.split(|&b| b == b' ').nth(index).unwrap_or_default()
}

/// Messages LDAP pour les tests.
#[cfg(test)]
pub mod build {
    fn element(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag, content.len() as u8];
        out.extend_from_slice(content);
        out
    }
    fn message(id: u8, operation: Vec<u8>) -> Vec<u8> {
        element(0x30, &[element(0x02, &[id]), operation].concat())
    }
    pub fn simple_bind(password: &str) -> Vec<u8> {
        let bind = [
            element(0x02, &[3]),
            element(0x04, b"cn=a"),
            element(0x80, password.as_bytes()),
        ]
        .concat();
        message(1, element(0x60, &bind))
    }
    pub fn start_tls() -> Vec<u8> {
        message(1, element(0x77, &element(0x80, super::START_TLS)))
    }
    pub fn extended_ok() -> Vec<u8> {
        let result = [element(0x0a, &[0]), element(0x04, b""), element(0x04, b"")].concat();
        message(1, element(0x78, &result))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn upgrade_and_clear_text_are_told_apart() {
        assert_eq!(
            client(App::Smtp, b"EHLO pc\r\nSTARTTLS\r\n\x16\x03"),
            Client::Upgrade(b"\x16\x03")
        );
        assert_eq!(
            client(App::Smtp, b"EHLO pc\r\nMAIL FROM:<a@b.fr>\r\n"),
            Client::Clear
        );
        assert_eq!(client(App::Smtp, b"EHLO pc\r\n"), Client::Wait);
        assert_eq!(client(App::Imap, b"a1 STARTTLS\r\n"), Client::Upgrade(b""));
        assert_eq!(client(App::Imap, b"a1 login bob x\r\n"), Client::Clear);
        assert_eq!(client(App::Pop3, b"STLS\r\n"), Client::Upgrade(b""));
        assert_eq!(client(App::Pop3, b"CAPA\r\nUSER bob\r\n"), Client::Clear);
        assert_eq!(client(App::Ftp, b"AUTH TLS\r\n"), Client::Upgrade(b""));
        assert_eq!(client(App::Ftp, b"USER bob\r\n"), Client::Clear);
        // Une ligne incomplète n'est pas jugée.
        assert_eq!(client(App::Ftp, b"USER bo"), Client::Wait);
    }

    #[test]
    fn ldap_bind_and_start_tls() {
        assert_eq!(
            client(App::Ldap, &build::simple_bind("secret")),
            Client::Clear
        );
        assert_eq!(client(App::Ldap, &build::simple_bind("")), Client::Wait);
        assert_eq!(client(App::Ldap, &build::start_tls()), Client::Upgrade(b""));
        let server = [build::extended_ok(), vec![0x16, 0x03, 0x03]].concat();
        assert_eq!(
            server_tls(App::Ldap, &server),
            Some(&[0x16, 0x03, 0x03][..])
        );
    }

    #[test]
    fn server_records_are_found_after_the_text() {
        let data = b"220 mail\r\n250 STARTTLS\r\n220 go\r\n\x16\x03\x03rest";
        assert_eq!(server_tls(App::Smtp, data), Some(&b"\x16\x03\x03rest"[..]));
        assert_eq!(server_tls(App::Smtp, b"220 mail\r\n"), None);
    }

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..600)) {
            for app in [App::Smtp, App::Imap, App::Pop3, App::Ftp, App::Ldap, App::Telnet, App::Postgres, App::Mysql, App::Rdp] {
                let _ = client(app, &data);
                let _ = server_tls(app, &data);
                let _ = starts_as_client(app, &data);
                let _ = starts_as_server(app, &data);
                let _ = server_weak(app, &data);
            }
            // Derrière un en-tête TPKT crédible, les longueurs intérieures restent hostiles.
            let mut tpkt = vec![3, 0];
            tpkt.extend(((data.len() + 4) as u16).to_be_bytes());
            tpkt.extend(&data);
            let _ = client(App::Rdp, &tpkt);
            let _ = server_weak(App::Rdp, &tpkt);
            let _ = server_tls(App::Rdp, &tpkt);
        }
    }
}
