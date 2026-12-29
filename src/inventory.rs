//! Inventaire des services observés. La mémoire dépend du nombre de services, pas du nombre de
//! connexions. Les adresses des clients ne sont jamais conservées : seulement une empreinte
//! aléatoire à chaque démarrage, pour les compter (minimisation des données, RGPD).

use crate::model::{Blocker, Observation, Protocol, Verdict};
use aws_lc_rs::{hmac, rand};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::path::Path;

pub const MAX_SERVICES: usize = 10_000;
const MAX_EVENTS: usize = 200;
const RECENT: usize = 32;
const MAX_CLIENTS: usize = 1_000;
const MAX_SAMPLES: usize = 20;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    protocol: Protocol,
    server: IpAddr,
    port: u16,
    name: Option<String>,
}

/// Verdict, blocage, échange de clés, version et suite d'une connexion récente.
type Recent = (
    Verdict,
    Option<Blocker>,
    Option<String>,
    Option<String>,
    Option<String>,
);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Service {
    pub protocol: Protocol,
    pub server: IpAddr,
    pub port: u16,
    /// SNI, en-tête Host ou logiciel SSH. Absent pour un résolveur DNS.
    pub name: Option<String>,
    pub version: Option<String>,
    pub kex: Option<String>,
    pub cipher: Option<String>,
    /// Pire verdict des dernières connexions : une correction fait revenir le service au vert.
    pub verdict: Verdict,
    pub blocker: Option<Blocker>,
    pub count: u64,
    pub first_seen: u64,
    pub last_seen: u64,
    pub clients: usize,
    /// Nombre de fois où un service post-quantique est redevenu classique du fait du serveur.
    pub regressions: u32,
    /// Exemples de noms demandés (résolveurs DNS en clair).
    #[serde(default)]
    pub samples: Vec<String>,
    #[serde(default)]
    recent: VecDeque<Recent>,
    #[serde(default)]
    was_safe: bool,
    #[serde(default)]
    degraded: bool,
    #[serde(skip)]
    clients_before_restart: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Event {
    pub seq: u64,
    pub regression: bool,
    #[serde(flatten)]
    pub observation: Observation,
}

pub struct Inventory {
    services: HashMap<Key, Service>,
    /// Empreintes des clients de chaque service. À part, pour ne pas les recopier à chaque lecture.
    clients: HashMap<Key, HashSet<u64>>,
    events: VecDeque<Event>,
    seq: u64,
    pub observations: u64,
    /// Observations ignorées parce que l'inventaire est plein.
    pub dropped: u64,
    /// Connexions vues d'un seul côté depuis le démarrage (diagnostic de la capture, non conservé).
    pub one_sided: u64,
    salt: hmac::Key,
}

#[derive(Serialize, Deserialize)]
struct Snapshot {
    format: u32,
    observations: u64,
    dropped: u64,
    services: Vec<Service>,
}

impl Default for Inventory {
    fn default() -> Self {
        let rng = rand::SystemRandom::new();
        Inventory {
            services: HashMap::new(),
            clients: HashMap::new(),
            events: VecDeque::new(),
            seq: 0,
            observations: 0,
            dropped: 0,
            one_sided: 0,
            salt: hmac::Key::generate(hmac::HMAC_SHA256, &rng).expect("générateur aléatoire"),
        }
    }
}

impl Inventory {
    pub fn add(&mut self, mut o: Observation) {
        self.observations += 1;
        let client_id = o.client.map(|c| {
            let tag = hmac::sign(&self.salt, c.ip().to_string().as_bytes());
            u64::from_be_bytes(tag.as_ref()[..8].try_into().expect("8 octets"))
        });
        // Au-delà de ce point, l'adresse du client n'existe plus.
        o.client = None;

        let dns = o.protocol == Protocol::Dns;
        let key = Key {
            protocol: o.protocol,
            server: o.server.ip(),
            port: o.server.port(),
            name: if dns { None } else { o.name.clone() },
        };
        if !self.services.contains_key(&key) && self.services.len() >= MAX_SERVICES {
            self.dropped += 1;
            return;
        }
        let ids = client_id.map(|id| {
            let ids = self.clients.entry(key.clone()).or_default();
            if ids.len() < MAX_CLIENTS {
                ids.insert(id);
            }
            ids.len()
        });
        let s = self.services.entry(key).or_insert_with(|| Service {
            protocol: o.protocol,
            server: o.server.ip(),
            port: o.server.port(),
            name: if dns { None } else { o.name.clone() },
            version: None,
            kex: None,
            cipher: None,
            verdict: o.verdict,
            blocker: None,
            count: 0,
            first_seen: o.ts,
            last_seen: o.ts,
            clients: 0,
            regressions: 0,
            samples: Vec::new(),
            recent: VecDeque::new(),
            was_safe: false,
            degraded: false,
            clients_before_restart: 0,
        });
        s.count += 1;
        s.first_seen = s.first_seen.min(o.ts);
        s.last_seen = s.last_seen.max(o.ts);
        if let Some(n) = ids {
            s.clients = n.max(s.clients_before_restart);
        }
        if dns {
            if let Some(name) = &o.name {
                if s.samples.len() < MAX_SAMPLES && !s.samples.contains(name) {
                    s.samples.push(name.clone());
                }
            }
        }

        let mut regression = false;
        if o.verdict.is_quantum_safe() {
            s.was_safe = true;
            s.degraded = false;
        } else if o.blocker == Some(Blocker::Serveur) && s.was_safe && !s.degraded {
            s.degraded = true;
            s.regressions += 1;
            regression = true;
        }

        if s.recent.len() == RECENT {
            s.recent.pop_front();
        }
        s.recent.push_back((
            o.verdict,
            o.blocker,
            o.kex.clone(),
            o.version.clone(),
            o.cipher.clone(),
        ));
        // Le service affiche la connexion récente la plus défavorable ; à égalité, la plus récente.
        // Un blocage côté serveur prime, car c'est lui que l'équipe peut corriger.
        let worst = s
            .recent
            .iter()
            .max_by_key(|(v, b, ..)| (*v, *b == Some(Blocker::Serveur)))
            .expect("au moins un élément");
        // Tout vient de la même connexion : jamais la version de l'une avec la suite d'une autre.
        (s.verdict, s.blocker, s.kex, s.version, s.cipher) = (
            worst.0,
            worst.1,
            worst.2.clone(),
            worst.3.clone(),
            worst.4.clone(),
        );

        self.seq += 1;
        if self.events.len() == MAX_EVENTS {
            self.events.pop_front();
        }
        self.events.push_back(Event {
            seq: self.seq,
            regression,
            observation: o,
        });
    }

    /// Services triés du plus exposé au moins exposé.
    pub fn services(&self) -> Vec<Service> {
        let mut all: Vec<Service> = self.services.values().cloned().collect();
        sort_services(&mut all);
        all
    }

    pub fn events_after(&self, seq: u64) -> Vec<Event> {
        self.events
            .iter()
            .filter(|e| e.seq > seq)
            .cloned()
            .collect()
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let snapshot = Snapshot {
            format: 1,
            observations: self.observations,
            dropped: self.dropped,
            services: self.services(),
        };
        let tmp = path.with_extension("tmp");
        crate::private_file(&tmp, &serde_json::to_vec(&snapshot)?)?;
        std::fs::rename(tmp, path)
    }

    pub fn load(path: &Path) -> anyhow::Result<Inventory> {
        let snapshot: Snapshot = serde_json::from_slice(&std::fs::read(path)?)?;
        anyhow::ensure!(snapshot.format == 1, "format d'inventaire inconnu");
        let mut inv = Inventory {
            observations: snapshot.observations,
            dropped: snapshot.dropped,
            ..Default::default()
        };
        for mut s in snapshot.services.into_iter().take(MAX_SERVICES) {
            s.clients_before_restart = s.clients;
            let key = Key {
                protocol: s.protocol,
                server: s.server,
                port: s.port,
                name: s.name.clone(),
            };
            inv.services.insert(key, s);
        }
        Ok(inv)
    }
}

/// Le plus grave d'abord ; à gravité égale, ce que le serveur peut corriger, puis le plus utilisé.
pub fn sort_services(all: &mut [Service]) {
    let fixable = |s: &Service| s.blocker == Some(Blocker::Serveur);
    all.sort_by(|a, b| {
        (b.verdict.weight(), fixable(b), b.count)
            .cmp(&(a.verdict.weight(), fixable(a), a.count))
            .then_with(|| (a.server, a.port, &a.name).cmp(&(b.server, b.port, &b.name)))
    });
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn obs(verdict: Verdict, blocker: Option<Blocker>, client: &str) -> Observation {
        Observation {
            protocol: Protocol::Tls,
            client: Some(client.parse().unwrap()),
            server: "10.0.0.2:443".parse().unwrap(),
            name: Some("a.lab".into()),
            version: Some("1.3".into()),
            kex: Some(
                if verdict.is_quantum_safe() {
                    "X25519MLKEM768"
                } else {
                    "X25519"
                }
                .into(),
            ),
            cipher: None,
            verdict,
            blocker,
            ts: 10,
        }
    }

    #[test]
    fn detects_a_server_side_regression_once() {
        let mut inv = Inventory::default();
        inv.add(obs(Verdict::Hybrid, None, "10.0.0.1:1"));
        // Un vieux client n'est pas une régression du serveur.
        inv.add(obs(Verdict::Classic, Some(Blocker::Client), "10.0.0.3:1"));
        assert_eq!(inv.services()[0].regressions, 0);
        inv.add(obs(Verdict::Classic, Some(Blocker::Serveur), "10.0.0.1:2"));
        inv.add(obs(Verdict::Classic, Some(Blocker::Serveur), "10.0.0.1:3"));
        let s = &inv.services()[0];
        assert_eq!((s.regressions, s.clients, s.count), (1, 2, 4));
        assert_eq!(
            (s.verdict, s.blocker),
            (Verdict::Classic, Some(Blocker::Serveur))
        );
    }

    #[test]
    fn verdict_recovers_after_a_fix() {
        let mut inv = Inventory::default();
        inv.add(obs(Verdict::Classic, Some(Blocker::Serveur), "10.0.0.1:1"));
        for _ in 0..RECENT {
            inv.add(obs(Verdict::Hybrid, None, "10.0.0.1:1"));
        }
        assert_eq!(inv.services()[0].verdict, Verdict::Hybrid);
    }

    #[test]
    fn client_addresses_are_never_kept() {
        let mut inv = Inventory::default();
        inv.add(obs(Verdict::Classic, None, "192.168.77.66:5000"));
        let dump = serde_json::to_string(&(inv.services(), inv.events_after(0))).unwrap();
        assert!(!dump.contains("192.168.77.66"));
    }

    #[test]
    fn bounded_and_persistent() {
        let mut inv = Inventory::default();
        for i in 0..(MAX_SERVICES + 5) {
            let mut o = obs(Verdict::Classic, None, "10.0.0.1:1");
            o.name = Some(format!("h{i}.lab"));
            inv.add(o);
        }
        assert_eq!((inv.services().len(), inv.dropped), (MAX_SERVICES, 5));
        let dir = std::env::temp_dir().join(format!("pqc-inv-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("inventory.json");
        inv.save(&path).unwrap();
        let back = Inventory::load(&path).unwrap();
        assert_eq!(back.services().len(), MAX_SERVICES);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
