#![forbid(unsafe_code)]
use anyhow::{bail, ensure, Context, Result};
use clap::{Args, Parser, Subcommand};
use pqc_radar::probe::{self, Allow};
use pqc_radar::{
    assess, audit, capture, cbom, demo, ingest, inventory::Inventory, mcp, model, private_file,
    random_token, report, server, shield, tlsconf, tools,
};
use std::io::IsTerminal;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Comme `println!`, mais s'arrête sans bruit si la sortie est fermée (`pqc-radar ... | head`).
macro_rules! out {
    ($($arg:tt)*) => {{
        use std::io::Write;
        if writeln!(std::io::stdout(), $($arg)*).is_err() {
            std::process::exit(0);
        }
    }};
}

#[derive(Parser)]
#[command(
    name = "pqc-radar",
    version,
    about = "Inventaire post-quantique et fuites de métadonnées d'un réseau"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct Source {
    /// Interface à écouter (droits administrateur ou NET_RAW)
    #[arg(long)]
    iface: Option<String>,
    /// Fichier de capture pcap ou pcapng
    #[arg(long)]
    file: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Command {
    /// Console web (avec capture, fichier ou démonstration)
    Run {
        #[command(flatten)]
        source: Source,
        /// Données fictives, pour découvrir la console
        #[arg(long)]
        demo: bool,
        #[arg(long, default_value = "127.0.0.1:8443")]
        listen: SocketAddr,
        /// Dossier du certificat, des jetons et de l'inventaire
        #[arg(long, default_value = "pqc-radar-data", env = "PQC_RADAR_DATA")]
        data: PathBuf,
        /// Nom ou adresse à ajouter au certificat (répétable)
        #[arg(long)]
        san: Vec<String>,
        /// HTTP sans TLS, accepté seulement sur la boucle locale
        #[arg(long)]
        http: bool,
        /// Cibles que la sonde peut contacter (répétable)
        #[arg(long, default_values = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"])]
        allow: Vec<String>,
    },
    /// Capteur seul : affiche, ou envoie à une console distante
    Sensor {
        #[command(flatten)]
        source: Source,
        #[arg(long)]
        json: bool,
        /// Console distante, par exemple https://console:8443
        #[arg(long, requires_all = ["token_file", "ca"])]
        send: Option<String>,
        /// Fichier contenant le jeton de capteur de la console
        #[arg(long)]
        token_file: Option<PathBuf>,
        /// Certificat de la console (cert.pem de son dossier de données)
        #[arg(long)]
        ca: Option<PathBuf>,
    },
    /// Analyse une capture et produit les rapports et le CBOM
    Analyze {
        file: PathBuf,
        /// Dossier où écrire direction.html, technique.html, cbom.json et inventaire.json
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Sonde un serveur : TLS par défaut, SSH avec --ssh
    Probe {
        target: String,
        #[arg(long)]
        ssh: bool,
        #[arg(long)]
        json: bool,
    },
    /// Audite des fichiers de configuration
    Audit { files: Vec<PathBuf> },
    /// Serveur MCP pour les assistants et LLM (entrée et sortie standard)
    Mcp {
        /// Seul dossier lisible par le modèle
        #[arg(long, default_value = ".")]
        data_dir: PathBuf,
        /// Cibles que le modèle peut sonder (répétable ; aucune par défaut)
        #[arg(long)]
        allow: Vec<String>,
        /// Inventaire écrit par la console
        #[arg(long)]
        state: Option<PathBuf>,
    },
    /// Affiche les outils au format « tools » des API compatibles OpenAI
    Tools,
    /// Bouclier : HTTPS post-quantique devant un service local en HTTP (LLM, outil interne)
    Shield {
        /// Service à protéger, par exemple http://127.0.0.1:11434
        #[arg(long)]
        upstream: String,
        #[arg(long, default_value = "127.0.0.1:11443")]
        listen: SocketAddr,
        #[arg(long, default_value = "pqc-radar-data", env = "PQC_RADAR_DATA")]
        data: PathBuf,
        #[arg(long)]
        san: Vec<String>,
        /// Accepte aussi les clients sans post-quantique (ils sont refusés par défaut)
        #[arg(long)]
        allow_classic: bool,
        /// N'exige pas de jeton (déconseillé hors de la boucle locale)
        #[arg(long)]
        no_token: bool,
        /// Serveur de modèles : ne relaie que les routes d'inférence (pas l'administration)
        #[arg(long)]
        inference_only: bool,
        /// Chemin supplémentaire à relayer (répétable) ; les autres sont alors refusés
        #[arg(long)]
        allow_path: Vec<String>,
    },
}

fn main() {
    if let Err(e) = run(Cli::parse().command) {
        eprintln!("erreur : {e:#}");
        std::process::exit(1);
    }
}

/// Jeton lu dans le dossier de données, ou créé au premier lancement.
fn token(data: &Path, name: &str) -> Result<String> {
    let path = data.join(name);
    if let Ok(t) = std::fs::read_to_string(&path) {
        let t = t.trim().to_string();
        ensure!(t.len() >= 32, "jeton trop court dans {}", path.display());
        return Ok(t);
    }
    let t = random_token();
    private_file(&path, t.as_bytes())?;
    Ok(t)
}

fn prepare(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("création de {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn line(o: &model::Observation) -> String {
    format!(
        "{:<4} {}{}  nom={}  {}  {}  => {}",
        o.protocol.label(),
        o.client.map(|c| format!("{c} -> ")).unwrap_or_default(),
        o.server,
        o.name.as_deref().unwrap_or("-"),
        o.version
            .as_deref()
            .map(|v| format!("v{v}"))
            .unwrap_or_default(),
        o.kex.as_deref().unwrap_or("-"),
        o.verdict.label().to_uppercase()
    )
}

/// Avertit quand des connexions ne sont vues que d'un côté, à partir de `threshold` puis à chaque
/// fois que leur nombre décuple.
fn half_seen_warning(mut threshold: u64) -> impl FnMut(u64) {
    let mut total = 0;
    move |n| {
        total += n;
        if total >= threshold {
            eprintln!("attention : {total} {}", capture::ONE_SIDED_HINT);
            threshold = total.saturating_mul(10);
        }
    }
}

fn runtime() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Runtime::new()?)
}

fn run(command: Command) -> Result<()> {
    // Fournisseur cryptographique du processus (console, bouclier).
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    match command {
        Command::Run {
            source,
            demo,
            listen,
            data,
            san,
            http,
            allow,
        } => run_console(source, demo, listen, data, san, http, Allow(allow)),
        Command::Sensor {
            source,
            json,
            send,
            token_file,
            ca,
        } => {
            let show = move |o: model::Observation| {
                if json {
                    out!("{}", serde_json::to_string(&o).unwrap_or_default());
                } else {
                    out!("{}", line(&o));
                }
            };
            let start = move |found: Box<dyn FnMut(model::Observation)>| -> Result<()> {
                if let Some(file) = &source.file {
                    let stats = capture::analyze_file(file, found)?;
                    let mut warn = half_seen_warning(1);
                    warn(stats.one_sided);
                    Ok(())
                } else if let Some(iface) = &source.iface {
                    eprintln!("Écoute sur {iface}. Ctrl+C pour arrêter.");
                    capture::open(iface)?.run(found, half_seen_warning(3))
                } else {
                    bail!("indiquer --iface ou --file")
                }
            };
            let Some(console) = send else {
                return start(Box::new(show));
            };
            let token = std::fs::read_to_string(token_file.expect("exigé par clap"))?
                .trim()
                .to_string();
            let sender = ingest::Sender::new(&console, token, &ca.expect("exigé par clap"))?;
            let (tx, rx) = std::sync::mpsc::sync_channel(10_000);
            let worker = std::thread::spawn(move || sender.run(rx));
            let dropped = Arc::new(AtomicU64::new(0));
            let full = dropped.clone();
            let result = start(Box::new(move |o| {
                // La capture ne doit jamais attendre le réseau : file pleine, observation abandonnée.
                if tx.try_send(o).is_err() {
                    full.fetch_add(1, Ordering::Relaxed);
                }
            }));
            let unsent = worker.join().unwrap_or(0) + dropped.load(Ordering::Relaxed);
            result?;
            ensure!(
                unsent == 0,
                "{unsent} observation(s) non transmise(s) à la console"
            );
            Ok(())
        }
        Command::Analyze { file, out, json } => {
            let mut inventory = Inventory::default();
            let stats = capture::analyze_file(&file, |o| inventory.add(o))?;
            let packets = stats.packets;
            let services = inventory.services();
            let summary = assess::summary(&services);
            if json {
                out!(
                    "{}",
                    serde_json::json!({ "packets": packets, "one_sided": stats.one_sided, "summary": summary, "services": services.iter().map(|s| {
                    let mut v = serde_json::to_value(s).unwrap_or_default();
                    v.as_object_mut().map(|o| o.remove("recent"));
                    v
                }).collect::<Vec<_>>() })
                );
            } else {
                out!(
                    "{packets} paquet(s), {} service(s), indice d'exposition {}",
                    summary.services,
                    summary.index.map_or("—".into(), |i| format!("{i}/100"))
                );
                if stats.one_sided > 0 {
                    out!(
                        "attention : {} {}",
                        stats.one_sided,
                        capture::ONE_SIDED_HINT
                    );
                }
                for s in &services {
                    let a = assess::advise(s.protocol, s.verdict, s.blocker);
                    out!(
                        "  {:<4} {}:{}  {}  {}  [{}] {}",
                        s.protocol.label(),
                        s.server,
                        s.port,
                        s.name.as_deref().unwrap_or("-"),
                        s.kex.as_deref().unwrap_or("-"),
                        s.verdict.label(),
                        a.action
                    );
                }
            }
            if let Some(dir) = out {
                std::fs::create_dir_all(&dir)?;
                let now = model::now();
                std::fs::write(
                    dir.join("direction.html"),
                    report::direction(&services, now),
                )?;
                std::fs::write(
                    dir.join("technique.html"),
                    report::technical(&services, now),
                )?;
                std::fs::write(
                    dir.join("cbom.json"),
                    serde_json::to_vec_pretty(&cbom::cyclonedx(&services, now))?,
                )?;
                inventory.save(&dir.join("inventaire.json"))?;
                eprintln!("Rapports écrits dans {}", dir.display());
            }
            Ok(())
        }
        Command::Probe { target, ssh, json } => {
            // La cible est choisie par la personne qui lance la commande.
            let (host, port) = probe::split_target(&target, if ssh { 22 } else { 443 })?;
            let p = if ssh {
                probe::ssh(&host, port, &Allow::any())?
            } else {
                probe::tls(&host, port, &Allow::any())?
            };
            if json {
                out!("{}", serde_json::to_string_pretty(&p)?);
            } else {
                out!("{}", line(&p.observation));
                if !p.offered.is_empty() {
                    out!("  proposés : {}", p.offered.join(", "));
                }
                if let Some(c) = &p.certificate {
                    out!(
                        "  certificat : signature {}, clé {}, expire le {}{} — {}",
                        c.signature,
                        c.public_key,
                        &c.not_after[..10],
                        if c.expired { " (EXPIRÉ)" } else { "" },
                        if c.quantum_safe {
                            "post-quantique"
                        } else {
                            "classique"
                        }
                    );
                }
                out!("  action : {}", p.advice.action);
            }
            Ok(())
        }
        Command::Audit { files } => {
            ensure!(!files.is_empty(), "indiquer au moins un fichier");
            for file in files {
                ensure!(
                    file.metadata()?.len() as usize <= audit::MAX_CONFIG,
                    "{} : fichier trop gros",
                    file.display()
                );
                let content = String::from_utf8_lossy(&std::fs::read(&file)?).into_owned();
                let result = audit::audit(
                    file.file_name().and_then(|n| n.to_str()).unwrap_or(""),
                    &content,
                );
                out!("{} ({:?})", file.display(), result.kind);
                if result.findings.is_empty() {
                    out!("  rien à signaler sur les directives examinées");
                }
                for f in result.findings {
                    let at = if f.line > 0 {
                        format!("ligne {} : ", f.line)
                    } else {
                        String::new()
                    };
                    out!("  [{}] {at}{}\n      → {}", f.severity, f.message, f.fix);
                }
            }
            Ok(())
        }
        Command::Mcp {
            data_dir,
            allow,
            state,
        } => {
            let ctx = tools::Context_ {
                data_dir,
                allow: Allow(allow),
                state,
            };
            Ok(mcp::run(
                &ctx,
                std::io::stdin().lock(),
                std::io::stdout().lock(),
            )?)
        }
        Command::Tools => {
            out!("{}", serde_json::to_string_pretty(&tools::openai_format())?);
            Ok(())
        }
        Command::Shield {
            upstream,
            listen,
            data,
            san,
            allow_classic,
            no_token,
            inference_only,
            mut allow_path,
        } => {
            ensure!(
                !no_token || listen.ip().is_loopback(),
                "--no-token n'est accepté que sur la boucle locale"
            );
            prepare(&data)?;
            let secret = if no_token {
                None
            } else {
                Some(token(&data, "shield.token")?)
            };
            let (cert, key) = tlsconf::ensure_certificate(&data, &san)?;
            let tls = tlsconf::server(&cert, &key, !allow_classic)?;
            if inference_only {
                allow_path.extend(shield::INFERENCE.iter().map(|p| p.to_string()));
            }
            let mut shield =
                shield::Shield::new(&upstream, secret.clone())?.allow_paths(allow_path);
            if inference_only {
                shield = shield.read_and_generate_only();
            }
            eprintln!("Bouclier actif : https://{listen} → {upstream}");
            eprintln!("Certificat à approuver côté client : {}", cert.display());
            if secret.is_some() {
                eprintln!(
                    "Jeton (à donner comme clé d'API) : dans {}",
                    data.join("shield.token").display()
                );
            }
            if !allow_classic {
                eprintln!("Les clients sans X25519MLKEM768 sont refusés.");
            }
            runtime()?.block_on(async {
                tokio::select! {
                    r = shield::serve(shield, listen, tls) => r,
                    _ = stop_requested() => Ok(()),
                }
            })
        }
    }
}

/// Ctrl+C, ou SIGTERM envoyé par Docker et systemd.
async fn stop_requested() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! { _ = term.recv() => {}, _ = tokio::signal::ctrl_c() => {} }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

fn run_console(
    source: Source,
    demo: bool,
    listen: SocketAddr,
    data: PathBuf,
    san: Vec<String>,
    http: bool,
    allow: Allow,
) -> Result<()> {
    ensure!(
        !http || listen.ip().is_loopback(),
        "--http n'est accepté que sur la boucle locale"
    );
    ensure!(
        !(demo && (source.iface.is_some() || source.file.is_some())),
        "--demo ne se combine pas avec une source réelle"
    );
    prepare(&data)?;
    let state_file = data.join("inventaire.json");
    // La démonstration ne lit ni n'écrit l'inventaire réel.
    let inventory = if !demo && state_file.exists() {
        Inventory::load(&state_file)?
    } else {
        Inventory::default()
    };
    let token_value = token(&data, "console.token")?;
    let app = Arc::new(server::App {
        inventory: Mutex::new(inventory),
        token: token_value.clone(),
        sensor_token: Some(token(&data, "capteur.token")?),
        allow,
        demo,
        source: Mutex::new(if demo {
            "démonstration".into()
        } else {
            "capteurs distants".into()
        }),
    });

    if demo {
        let app = app.clone();
        std::thread::spawn(move || {
            let mut i = 0u64;
            loop {
                app.inventory().add(demo::observation(i, model::now()));
                std::thread::sleep(Duration::from_millis(if i < 60 { 10 } else { 900 }));
                i += 1;
            }
        });
    } else if let Some(file) = source.file.clone() {
        let stats = capture::analyze_file(&file, |o| app.inventory().add(o))?;
        app.inventory().one_sided = stats.one_sided;
        *app.source() = format!("fichier ({} paquets)", stats.packets);
    } else if let Some(iface) = source.iface.clone() {
        let live = capture::open(&iface)?;
        let app = app.clone();
        let state_file = state_file.clone();
        *app.source() = format!("écoute {iface}");
        std::thread::spawn(move || {
            let sink = app.clone();
            let counters = app.clone();
            let mut warn = half_seen_warning(3);
            let half_seen = move |n| {
                counters.inventory().one_sided += n;
                warn(n);
            };
            if let Err(e) = live.run(move |o| sink.inventory().add(o), half_seen) {
                // Une console qui n'écoute plus paraîtrait saine : on s'arrête, pour être relancé.
                eprintln!("capture arrêtée : {e:#}");
                let _ = app.inventory().save(&state_file);
                std::process::exit(1);
            }
        });
    }

    let tls = if http {
        None
    } else {
        let (cert, key) = tlsconf::ensure_certificate(&data, &san)?;
        Some(tlsconf::server(&cert, &key, false)?)
    };
    let scheme = if http { "http" } else { "https" };
    let shown = if listen.ip().is_unspecified() {
        format!("localhost:{}", listen.port())
    } else {
        listen.to_string()
    };
    // Le jeton voyage dans le fragment de l'URL, que le navigateur n'envoie pas au serveur.
    // Sous systemd ou Docker, la sortie finit dans un journal : le jeton n'y est pas écrit.
    if demo || std::io::stderr().is_terminal() {
        eprintln!("Console : {scheme}://{shown}/#{token_value}");
    } else {
        eprintln!("Console : {scheme}://{shown}/");
        eprintln!(
            "Jeton de la console : {}",
            data.join("console.token").display()
        );
    }
    eprintln!(
        "Jeton des capteurs distants : {}",
        data.join("capteur.token").display()
    );

    runtime()?.block_on(async move {
        if !demo {
            let app = app.clone();
            let path = state_file.clone();
            tokio::spawn(async move {
                let mut every = tokio::time::interval(Duration::from_secs(5));
                let mut saved = 0;
                loop {
                    every.tick().await;
                    let inv = app.inventory();
                    if inv.observations != saved {
                        saved = inv.observations;
                        if let Err(e) = inv.save(&path) {
                            eprintln!("enregistrement de l'inventaire impossible : {e}");
                        }
                    }
                }
            });
        }
        tokio::select! {
            r = server::serve(app.clone(), listen, tls) => r,
            _ = stop_requested() => {
                if !demo {
                    app.inventory().save(&state_file)?;
                }
                Ok(())
            }
        }
    })
}
