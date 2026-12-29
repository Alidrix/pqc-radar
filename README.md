# PQC Radar

**Ce que votre réseau laisse lire aujourd'hui et laissera déchiffrer demain, et comment le
fermer, sans qu'une donnée ne sorte.** Pour les entreprises et leurs infogéreurs.

Un trafic chiffré enregistré aujourd'hui pourra être déchiffré par un futur ordinateur quantique
si son échange de clés est classique. PQC Radar écoute une copie du trafic, ne déchiffre rien, et
dit service par service ce qui est protégé, ce qui ne l'est pas, et qui doit agir.

![Console PQC Radar](docs/captures/hud.png)

> Version 0.2 : un prototype fonctionnel, éprouvé en laboratoire, **pas encore sur un réseau de
> production** ni audité.

## Ce qu'il fait

| | |
|---|---|
| **Écouter** | TLS 1.0 à 1.3, QUIC v1 et v2, SSH ; VPN IPsec (IKE) et WireGuard ; STARTTLS (SMTP, IMAP, POP3, FTP, LDAP), PostgreSQL, MySQL et RDP ; en direct ou depuis un fichier |
| **Débusquer** | ce qui passe en clair : DNS, HTTP, mots de passe FTP, POP3, IMAP, SMTP, LDAP, sessions Telnet |
| **Juger** | post-quantique, hybride, classique, obsolète, en clair ; blocage côté client ou serveur ; régressions |
| **Vérifier** | sonde TLS et SSH (vos serveurs et ceux de vos fournisseurs), audit de nginx, Apache, sshd, HAProxy, OpenSSL |
| **Montrer** | console « HUD » pensée pour les écrans OLED transparents, rapports direction et technique (NIS 2), CBOM CycloneDX 1.6 |
| **Protéger** | bouclier : HTTPS post-quantique avec jeton devant un service local, notamment un serveur de LLM |
| **Parler aux IA** | serveur MCP, compétence (skill) pour Claude, assistant pour LLM local |

## Essayer

```bash
# Interface avec des données fictives
docker build -t pqc-radar . && docker run --rm -p 127.0.0.1:8443:8443 pqc-radar

# Laboratoire réel : 13 conteneurs de test, le capteur, puis le trafic
docker compose up -d --build
docker compose --profile test run --rm client
docker compose exec capteur cat /data/console.token   # https://localhost:8443/#<jeton>

# Sans Docker (Rust récent, libpcap-dev, cmake)
cargo build --release
./target/release/pqc-radar run --demo
```

```bash
pqc-radar probe exemple.fr:443            # ce serveur est-il prêt ?
pqc-radar analyze capture.pcapng --out rapports/
pqc-radar audit /etc/nginx/nginx.conf /etc/ssh/sshd_config
sudo pqc-radar run --iface ens19          # console en direct
pqc-radar shield --inference-only --upstream http://127.0.0.1:11434
```

Guide complet, dont Ubuntu Server 22.04 et Windows 11 avec WSL :
[docs/deploiement.md](docs/deploiement.md).

Exemples de rapports produits sur le laboratoire :
[synthèse pour la direction](docs/captures/rapport-direction.png),
[annexe technique](docs/captures/rapport-technique.png).

## Dans une entreprise

![Déploiement type](docs/schemas/1-reseau-entreprise.png)

## Avec l'intelligence artificielle

![IA locale](docs/schemas/3-ia-locale.png)

- **Claude Code, en une extension** (compétence et serveur MCP ; le binaire `pqc-radar` doit
  être dans le `PATH`), une fois cette branche fusionnée :

  ```
  /plugin marketplace add Alidrix/pqc-radar
  /plugin install pqc-radar@pqc-radar
  ```

- [Compétence `pqc-radar`](skills/pqc-radar/SKILL.md) seule : à copier dans `.claude/skills/`.
- [Serveur MCP](integrations/mcp/README.md) : `claude mcp add pqc-radar -- pqc-radar mcp --data-dir .`
- [LLM local](integrations/local-llm/README.md) : assistant avec appel d'outils, et bouclier
  devant le serveur du modèle.

## Documentation

| Document | Contenu |
|---|---|
| [Déploiement](docs/deploiement.md) | laboratoire, port miroir, capteur distant, Windows et WSL, dépannage |
| [Architecture](docs/architecture.md) | modules, verdicts, API, limites de ressources |
| [Sécurité](docs/securite.md) | menaces, protections, ce qui n'est pas protégé |
| [Interface](docs/interface.md) | OLED transparent, commandes |
| [Essais](docs/tests.md) | ce qui a été vérifié, comment, et ce qui ne l'a pas été |
| [NIS 2](docs/nis2.md) | état du texte, correspondance avec l'article 21.2 |
| [Étude de marché](docs/etude-de-marche.md) | concurrence, positionnement, risques |
| [Feuille de route](docs/roadmap.md) | la suite |
| [Schémas](docs/schemas) | réseau d'entreprise, moteur, IA, laboratoire, multi-sites |

## Limites à connaître

- L'écoute passive ne voit ni les certificats TLS 1.3 ni ce qu'un service n'a pas échangé.
- Pas encore d'ECH ni d'OpenVPN. DoT et DoH apparaissent comme du TLS, sans être nommés.
- RDP : seul le transport TCP est suivi ; vérifié avec xrdp, pas avec un serveur Windows.
- VPN : la clé prépartagée de WireGuard ne se voit pas sur le réseau ; une PPK IPsec est
  annoncée mais son usage ne se vérifie pas. ML-KEM dans IKEv2 est encore un brouillon IETF.
- La messagerie, FTP, LDAP, Telnet, les bases de données et RDP ne sont reconnus que sur leurs
  ports habituels ; TLS, QUIC et SSH le sont sur n'importe quel port.
- Les certificats ne sont lus que par la sonde, qui ne vérifie pas la chaîne de confiance.
- L'outil réduit l'exposition ; il n'anonymise pas (les adresses et les volumes restent
  visibles sur le réseau).
- Aucun essai sur un matériel OLED transparent, un port miroir physique ou la capture Windows.

## Licence

Aucune licence n'est encore choisie : en l'état, tous droits réservés.
