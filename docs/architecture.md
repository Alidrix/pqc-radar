# Architecture

Un seul binaire Rust, `pqc-radar`, qui joue plusieurs rôles selon la sous-commande. Pas de base
de données, pas de service externe, pas de dépendance JavaScript dans l'interface.

![Du paquet à la décision](schemas/2-moteur.png)

## Modules

| Fichier | Rôle |
|---|---|
| `src/capture.rs` | libpcap en direct (mode promiscuité) et lecture pcap/pcapng |
| `src/engine.rs` | liaison, IP, TCP (remise en ordre), UDP, aiguillage vers les analyseurs, budgets mémoire |
| `src/proto/` | TLS, QUIC, SSH, IKE et WireGuard, DNS, HTTP, STARTTLS, PostgreSQL, MySQL, RDP et protocoles en clair : des fonctions qui lisent des octets hostiles sans jamais paniquer (tests aléatoires) |
| `src/algo.rs` | la table des groupes TLS et des échanges de clés SSH, avec leur verdict |
| `src/inventory.rs` | agrégation par service, régressions, persistance |
| `src/assess.rs` | indice d'exposition et action conseillée |
| `src/report.rs`, `src/cbom.rs` | rapports HTML, CBOM CycloneDX 1.6 |
| `src/probe.rs` | sonde active TLS et SSH, limitée par une liste d'autorisation |
| `src/audit.rs` | lecture de configurations |
| `src/server.rs` + `web/` | console HTTPS et interface |
| `src/ingest.rs` | envoi des observations d'un capteur vers une console |
| `src/shield.rs` | reverse proxy post-quantique |
| `src/tools.rs`, `src/mcp.rs` | les six outils offerts aux modèles, et le protocole MCP |

## Du paquet au verdict

1. La trame est décodée (Ethernet, VLAN, SLL ; IPv4 ou IPv6).
2. TCP : les segments des premiers 64 Ko de chaque sens sont remis en ordre, assez pour la
   poignée de main. Le reste de la connexion est ignoré.
3. UDP : les paquets QUIC « Initial » sont déchiffrés avec les clés dérivées de valeurs
   publiques (RFC 9001 et 9369) ; les fragments du `ClientHello` sont réassemblés. Aucune autre
   partie d'une connexion QUIC ou TLS n'est déchiffrable, et l'outil n'essaie pas.
4. SMTP, IMAP, POP3, FTP et LDAP sont reconnus par leur port et leur contenu : après une
   demande STARTTLS, la poignée de main est analysée comme en TLS ; une commande
   d'authentification envoyée avant donne le verdict « en clair ».
5. L'analyseur produit une **observation** : protocole, service, algorithme retenu, verdict,
   et qui bloque.
6. L'inventaire remplace l'adresse du client par une empreinte à clé aléatoire (perdue à
   l'arrêt), puis agrège par service.

## Verdicts

| Verdict | Exemples | Poids dans l'indice |
|---|---|---:|
| post-quantique | ML-KEM seul | 0 |
| hybride | `X25519MLKEM768`, `mlkem768x25519-sha256`, `sntrup761x25519` | 0 |
| inconnu | groupe non répertorié | 40 |
| classique | X25519, secp256r1 | 70 |
| obsolète | TLS 1.0/1.1, échange RSA, SSH SHA-1 | 100 |
| clair | HTTP, DNS sans chiffrement | 100 |

- **Indice d'exposition** (0 à 100) : moyenne des poids **par service**, pour qu'un service très
  bavard ne masque pas les autres.
- **Verdict d'un service** : le pire de ses 32 dernières connexions. Un correctif se voit donc
  après quelques connexions, pas instantanément.
- **Qui bloque** : le serveur, si le client proposait un algorithme post-quantique et que le
  serveur a choisi du classique ; le client, s'il n'en proposait aucun.
- **Régression** : un service qui était protégé et dont le **serveur** choisit maintenant du
  classique. Un vieux client ne déclenche pas d'alerte.

### VPN

| Ce qui est vu | Verdict |
|---|---|
| IKEv2 : proposition retenue avec ML-KEM en échange additionnel (RFC 9370) | hybride |
| IKEv2 : groupe classique seul | classique ; côté passerelle si l'initiateur proposait ML-KEM |
| IKEv2 : groupe de moins de 2048 bits, DES ou 3DES ; tout IKEv1 | obsolète |
| IKEv2 : clé prépartagée annoncée (PPK, RFC 8784) | inconnu : à vérifier |
| WireGuard : demande et réponse de même index | classique (X25519) |

## API de la console

Toutes les routes sauf la page et `/api/health` exigent `Authorization: Bearer <jeton>`.

| Route | Jeton | Rôle |
|---|---|---|
| `GET /`, `/app.js`, `/app.css`, `/icon.svg` | — | interface (aucune donnée) |
| `GET /api/health` | — | contrôle de vie |
| `GET /api/state?after=N` | console | synthèse, services, événements après le numéro `N` |
| `GET /api/report/direction`, `/api/report/technique` | console | rapports HTML |
| `GET /api/cbom` | console | CBOM |
| `POST /api/probe` | console | lancer une sonde |
| `POST /api/ingest` | capteur | recevoir des observations (refusé en démonstration) |

## Limites de ressources

| Ressource | Plafond |
|---|---|
| flux TCP suivis | 50 000 |
| tampons de réassemblage | 32 Mo au total, 64 Ko et 512 segments par sens |
| services inventoriés | 10 000 |
| événements gardés | 200 |
| fichier de configuration audité | 1 Mo |
| message MCP | 1 Mo |

## Fichiers du dossier de données

`cert.pem`, `key.pem` (certificat auto-signé), `console.token`, `capteur.token`,
`shield.token`, `inventaire.json`. Sous Linux, les jetons, la clé et l'inventaire sont créés en
`0600` ; sous Windows, ce sont les droits du dossier parent qui s'appliquent.

## Choix assumés

- **Rust** : lit du trafic hostile sans corruption mémoire, un seul fichier à déployer.
- **JSON plutôt qu'une base** : quelques milliers de services tiennent largement. Un historique
  long demandera une base ; ce n'est pas fait.
- **Interface sans framework** : rien à télécharger, politique de sécurité de contenu stricte,
  tout le texte venant du réseau est inséré avec `textContent`.
