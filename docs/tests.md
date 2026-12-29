# Ce qui a été essayé, et ce qui ne l'a pas été

État au 29/12/2026, version 0.2.0. Les essais marqués « CI » sont rejoués à chaque demande de
fusion ; les autres ont été faits à la main dans un conteneur cloud (4 cœurs Xeon 2,1 GHz).

## Automatiques

| Essai | Contenu | Où |
|---|---|---|
| Tests unitaires et d'API | 71 + 8 + 1 + 3 + 3 (les deux derniers lots sur des échanges réels enregistrés : VPN, bases de données, RDP) : analyseurs, moteur, inventaire, droits d'accès, rapports, certificat | CI : Linux, Windows, macOS |
| Essai réel du programme (`tests/smoke.sh`) | la console démarre, refuse sans jeton, rend rapports et CBOM, se sonde en hybride ; analyse d'une capture ; audit | CI : Linux, **Windows** |
| Serveur MCP avec le client officiel | initialisation, 6 outils, appels, refus d'un fichier hors dossier et d'une cible interdite | CI : Linux, Windows |
| Console dans un navigateur (`tests/ui/hud.js`) | 32 contrôles : jeton, radar, détail, filtres, exports, clavier, étiquettes, quatre tailles d'écran, aucune erreur ni requête externe | CI : Linux |
| Laboratoire (`lab/e2e.sh`) | vrais clients contre vrais serveurs, capture sur le pont : 22 services, 22 attendus (dont deux passerelles strongSwan et un WireGuard), aucune connexion vue d'un seul côté | CI : Linux |

## Faits à la main

| Essai | Résultat |
|---|---|
| Trafic lancé hors du réseau Docker, comme depuis un autre PC | 19 services sur 19 (les VPN ne sont pas joués de cette façon) |
| Capture à un point de traduction d'adresses | résultats incomplets, **signalés** (18 connexions vues d'un seul côté) |
| CBOM contre le schéma officiel CycloneDX 1.6 | conforme, VPN compris |
| Ubuntu Server 22.04 (conteneur) | compilation, tests et essai réel réussis |
| Service systemd (dans un conteneur 22.04 privilégié) | actif sous un compte éphémère, fichiers en 0600/0700, capture avec `NET_RAW` seul |
| Capture volontairement bloquée pendant l'écoute | les paquets perdus par le noyau sont **signalés** |
| Interface réseau retirée pendant l'écoute | le programme s'arrête avec un message, pour être relancé |
| Connexions muettes vers la console | fermées (10 s pour la poignée de main, 20 s pour les en-têtes) |
| Bouclier devant un modèle local | OpenSSL 3.5 négocie `X25519MLKEM768` ; OpenSSL 3.0 refusé ; 401 sans jeton ; 403 sur `/api/pull` |
| LLM local (Qwen3 1,7 Md, sans GPU) | llama.cpp : le bon outil appelé, 4 à 15 s ; Ollama : le bon outil, 20 à 50 s, bouclier devant vérifié |
| Plugin Claude Code | installé depuis le dépôt dans une configuration neuve : compétence listée, serveur MCP « Connected » ; depuis une conversation Claude Code, la compétence a appelé `audit_config` et rendu le bon diagnostic sur un nginx.conf (un seul essai) |
| Capteur distant vers la console | observations reçues, certificat auto-signé approuvé par `--ca` |
| Tests aléatoires des analyseurs, un million de cas | aucun plantage |
| Fuzzing guidé (libFuzzer, AddressSanitizer), 3 cibles, 8 min chacune | 11,4 millions d'exécutions : aucun plantage, blocage ni dépassement mémoire |
| Binaire Linux publié par la CI (construit sur Ubuntu 22.04) | démarre sur des Ubuntu 22.04 et 26.04 vierges, avec `libpcap` |
| `cargo audit` | aucune alerte |

## VPN

Vérifié contre **strongSwan 6.0** (IKEv2 hybride, IKEv2 classique, IKEv1) et **wireguard-go**,
avec des échanges enregistrés dans `tests/fixtures/`. Ce que l'écoute ne voit pas ou ne fait pas :

- la clé prépartagée de WireGuard est invisible ; une PPK IPsec est annoncée, son usage non ;
- le verdict IKEv2 vient de la proposition retenue : l'échange `IKE_INTERMEDIATE` qui suit,
  chiffré, n'est pas suivi ; un tunnel qui échoue ensuite est compté quand même ;
- les renouvellements de clés IKE voyagent chiffrés ;
- les numéros de ML-KEM dans IKEv2 viennent d'un **brouillon** IETF enregistré à l'IANA.

## Bases de données et RDP

Vérifiés sur des échanges enregistrés avec **PostgreSQL 18.7** (en clair, X25519, puis
`X25519MLKEM768` après avoir réglé `ssl_groups`), **MariaDB 11.8** (en clair, puis TLS), **xrdp**
et **FreeRDP** (TLS, puis sécurité RDP d'origine). Non essayé : MySQL d'Oracle. Le laboratoire ne les rejoue pas. Non essayé : serveur RDP de Windows, transport RDP
sur UDP.

## Charge

`cargo test --release -- --ignored --nocapture charge`

100 000 connexions TLS, un million de paquets traités en mémoire sur un seul cœur : 2,8 à
3,4 millions de paquets par seconde (21 à 25 Gbit/s), sur sept mesures. **Ce chiffre ne dit pas ce qu'une carte
réseau livrera** : la perte de paquets sur une vraie capture n'a pas été mesurée (le programme la signale).

## Trafic forgé

`cargo test --release -- --ignored --nocapture hostile` envoie à chaque analyseur des flux faits
pour coûter cher. La relecture du 29/12 en avait trouvé un grave : 64 Ko d'enregistrements TLS
minuscules occupaient un cœur une seconde. Depuis la correction, le pire cas mesuré dépasse
9 Mo/s par cœur (TLS en segments de 128 octets), et le texte avant STARTTLS est borné à 8 Ko.

## Relecture du code

Une relecture complète du 29/12, par l'auteur du code (ce n'est **pas** un audit externe), a
corrigé, chaque fois avec un test quand c'est testable :

| Défaut | Effet avant correction |
|---|---|
| lecture TLS en temps quadratique | un flux forgé ralentissait le capteur |
| reprise de session TLS 1.2, nouveau `ClientHello` | connexions mal lues |
| groupes et suites absents des tables | verdicts « inconnu » ou trop favorables |
| responsable désigné en SSH | « serveur » alors que l'ordre du client était en cause |
| échange de clés, version et suite d'un service | pouvaient venir de connexions différentes |
| sonde SSH | un nom d'algorithme inconnu passait devant un algorithme connu |
| bouclier `--inference-only` | `DELETE` sur un chemin autorisé était relayé |
| audit | Apache `-all +TLSv1.2`, `curves` de HAProxy, `MaxProtocol`, nginx sur une ligne : non signalés |
| rapports | une phrase fausse quand tout est protégé ; une preuve NIS 2 annoncée sans sonde faite |

## Pas essayé

- Aucun **écran OLED transparent** réel : le noir pur (plus de 92 % des pixels) a été mesuré sur
  des captures d'écran seulement.
- Aucun **port miroir** physique, aucun réseau d'entreprise.
- Aucun **boîtier VPN du commerce** (Fortinet, Palo Alto, Cisco…), aucun client mobile.
- Capture en direct sous **Windows** (Npcap) et WSL2.
- Aucun **audit de sécurité externe**, pas de fuzzing de longue durée (des heures ou des jours).
- Aucun utilisateur réel : les besoins viennent de [l'étude de marché](etude-de-marche.md), pas
  d'entretiens.

## Refaire les essais

```bash
cargo test                                  # unitaires et API (libpcap-dev requis)
cargo build --release && tests/smoke.sh target/release/pqc-radar
lab/e2e.sh                                  # Docker Engine et Compose v2
PROPTEST_CASES=1000000 cargo test --release --lib -- proto:: random
# Fuzzing : cargo install cargo-fuzz, puis une cible parmi moteur, fichier, analyseurs.
cargo +nightly fuzz run fichier fuzz/corpus/fichier tests/fixtures -- -max_total_time=480
# Si le compilateur nocturne du jour refuse une dépendance : RUSTC_BOOTSTRAP=1 cargo fuzz run …
```
