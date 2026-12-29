# Étude de marché — PQC Radar

État au 29 décembre 2026. Recherche documentaire faite depuis des sources publiques ; aucun
entretien client n'a encore eu lieu. Les chiffres de marché viennent de sources secondaires et
divergent : à citer comme ordres de grandeur.

## En bref

- **Le besoin est réel et daté** : des échéances publiques (2030, 2035) obligent à inventorier la
  cryptographie, et le trafic enregistré aujourd'hui pourra être déchiffré plus tard.
- **« Détecter le post-quantique sur le réseau » est déjà un marché occupé**, par de grands
  éditeurs, par des spécialistes (dont un à Paris) et par de nombreux projets open source.
  Un outil qui ne fait que cela n'a pas d'espace.
- **L'espace défendable** est étroit et doit être prouvé : un outil qu'une PME ou son infogéreur
  installe en une commande, qui réunit quantique et fuites de métadonnées, dit qui bloque, tient
  les données sur place (IA comprise) et corrige une partie du problème (bouclier).
- **Recommandation** : ne pas vendre avant d'avoir testé cet angle auprès de 10 prospects.

> Correction d'un point dit plus tôt dans le projet : une recherche rapide avait laissé penser
> qu'aucun outil ne visait les petites structures. C'est faux, voir les projets open source
> ci-dessous.

## Pourquoi maintenant

| Échéance | Contenu | Portée | Source |
|---|---|---|---|
| fin 2026 | plans nationaux et premiers inventaires | feuille de route coordonnée de l'UE | synthèses publiques de la feuille de route |
| 2030 | systèmes à haut risque migrés | UE ; objectif maintenu par l'ANSSI (avis du 4 décembre 2026, d'après la presse) | [Le Monde Informatique](https://www.lemondeinformatique.fr/cybersecurite-conformite/ia-et-cryptographie-l-anssi-maintient-le-cap-sur-2030) |
| 2027 puis 2028 | la menace quantique entre dans les exigences de qualification ANSSI | fournisseurs de produits qualifiés | [Silicon](https://www.silicon.fr/cybersecurite-1371/anssi-agenda-post-quantique-224010) |
| 1er janvier 2027 | CNSA 2.0 : nouvelles acquisitions des systèmes de sécurité nationale | États-Unis | synthèses publiques NSA |
| 2030 / 2035 | RSA et courbes elliptiques dépréciés puis interdits (NIST IR 8547, statut du document à vérifier) | références techniques mondiales | NIST IR 8547 |
| 2035 | migration complète | UE | feuille de route UE |

## Réglementation qui fait acheter

- **NIS 2 en France** : loi n° 2026-1234 du 23 décembre 2026, publiée au Journal officiel du
  24 décembre, d'après des reproductions tierces
  ([texte reproduit](https://kohenavocats.com/journal-officiel/textes/loi-n-2026-1234-du-23-decembre-2026-relative-a-la-resilience-des-infrastructures-critiques-et-au-renforcement/)) ;
  **à vérifier sur Légifrance avant tout usage commercial**. Environ 15 000 entités concernées
  selon l'étude d'impact, d'autres estimations vont de 12 000 à plus de 25 000. Les décrets
  d'application restent à paraître.
  L'article 21.2 de la directive demande notamment une politique de cryptographie (h), la sécurité
  de la chaîne d'approvisionnement (d) et la gestion des actifs (i).
- **Sous-traitants** : même hors périmètre, un fournisseur d'une entité concernée recevra des
  exigences contractuelles. C'est la cible la plus large et la moins outillée.
- **Cyber Resilience Act** : signalement des vulnérabilités depuis septembre 2026, application
  complète en décembre 2027. Concerne PQC Radar lui-même s'il est commercialisé.

NIS 2 n'impose pas le post-quantique en tant que tel. La promettre comme telle serait faux :
l'outil fournit des éléments de preuve pour la politique de cryptographie et l'inventaire.

## Taille du marché

| Périmètre | Estimation | Source |
|---|---|---|
| migration PQC | 2,41 Md$ en 2026, 5,16 Md$ en 2030 | [Research and Markets](https://www.globenewswire.com/news-release/2026/12/23/3426883/28124/en/post-quantum-cryptography-pqc-migration-market-forecast-to-grow-from-2-41-billion-2026-to-5-16-billion-by-2030-profiling-microsoft-ibm-thales-17-other-key-players.html) |
| cryptographie post-quantique | 2,84 Md$ en 2030 | [MarketsandMarkets](https://www.morningstar.com/news/pr-newswire/20260819ln29474/global-post-quantum-cryptography-market-size-projected-to-reach-284-billion-by-2030) |
| fourchette toutes études | 2,2 à 4,6 Md$ en 2030 | [synthèse](https://softwarestrategiesblog.com/2026/12/10/post-quantum-cryptography-market-forecasts-2030-gartner-firewall-refresh/) |

Gartner place une grande partie de la dépense dans le renouvellement des pare-feu : beaucoup
d'entreprises « achèteront » le post-quantique sans le savoir, avec leur prochain équipement.
C'est le principal risque pour un produit indépendant.

## Concurrence

### Éditeurs et équipementiers

| Acteur | Ce qu'il propose | Prix public |
|---|---|---|
| [ExtraHop](https://www.extrahop.com/blog/check-the-key-exchange-verifying-post-quantum-protection-on-live-traffic) | écoute passive TLS/QUIC/SSH, hybride contre classique, tableau de bord PQC, compétence pour agent IA | non affiché |
| [CryptoNext COMPASS](https://www.cryptonext-security.com/en/products-cryptography-discovery-and-inventory/) (Paris) | sonde passive sur TAP/SPAN, plus de 100 protocoles, CBOM, offre de découverte de deux semaines | non affiché |
| [Gigamon](https://blog.gigamon.com/2026/12/10/post-quantum-readiness-network-edge/) | visibilité PQC pour ses clients d'observabilité réseau | non affiché |
| [Palo Alto](https://www.paloaltonetworks.com/network-security/quantum-safe-security) | application Quantum-Safe Security, CBOM dynamique | non affiché |
| [Fortinet](https://www.fortinet.com/blog/security-architecture/fortios-8-redefining-secure-networking-in-the-ai-and-quantum-era) | ML-KEM/ML-DSA dans FortiOS 8.0 et visibilité | inclus dans la gamme |
| [Cisco](https://blogs.cisco.com/networking/map-the-cryptography-in-your-cisco-network-a-pqc-field-guide) | évaluation de maturité quantique du parc Cisco | non affiché |
| [Darktrace](https://www.darktrace.com/blog/supporting-post-quantum-readiness-with-darktrace) | aide à la préparation PQC dans sa plateforme | non affiché |
| SandboxAQ AQtive Guard | gestion de la posture cryptographique | à partir de 50 000 $/an d'après [un comparatif](https://cybersectools.com/resources/shortlists/best-post-quantum-cryptography-tools) |
| [Cryptagion](https://www.cryptagion.io/cryptographic-inventory) (UE) | inventaire cryptographique | pilote 18 000 €, puis dès 80 000 €/an |
| Keyfactor, IBM, QuSecure, ISARA, AppViewX, Entrust | inventaire, certificats, agilité cryptographique | non affiché |

### Open source (tous récents, non testés ici)

| Projet | Approche |
|---|---|
| [CBOMkit](https://github.com/PQCA/cbomkit) (PQCA), cdxgen | inventaire à partir du code, pas du réseau |
| [open-quantum-secure](https://github.com/jimbo111/open-quantum-secure) | sonde TLS, lit les journaux Zeek et Suricata, CBOM |
| [twinlock](https://github.com/rxberto/twinlock) | analyse passive de captures TLS/SSH/QUIC, sonde TLS, interface locale |
| [sslq](https://github.com/oski02/sslq), [AC-Scanner](https://github.com/qubitac/AC-Scanner), [quantun-quard](https://github.com/Zeeshanunique/quantun-quard), [cbom-audit](https://github.com/koodikiht/cbom-audit) | scanners actifs avec CBOM |
| [ZeroCBOM](https://github.com/Belkins/zerocbom), [pqc-audit](https://github.com/divergentlabsxyz/pqc-audit), [migrate-post-quantum](https://github.com/Factory-AI/migrate-post-quantum), [pqaudit](https://glama.ai/mcp/servers/techwithshadab/pqaudit) | compétences IA et serveurs MCP, surtout sur le code |

**Conséquence** : ni la sonde, ni le CBOM, ni le serveur MCP ne différencient à eux seuls.

## Ce que PQC Radar emprunte ailleurs

| Inspiration | Idée reprise |
|---|---|
| Pi-hole, Uptime Kuma | une commande, un écran, tout chez soi |
| SSL Labs | un verdict que la direction comprend |
| Trivy, Grype | un binaire, une sortie lisible par une chaîne d'intégration |
| Zeek | ne garder que des métadonnées utiles, jamais le contenu |
| Radar aérien, écrans de supervision | la menace proche au centre, l'alerte qui saute aux yeux |

## Positionnement proposé

« Ce que votre réseau laisse lire aujourd'hui et laissera déchiffrer demain, et comment le
fermer, sans qu'une donnée ne sorte. »

| Différenciateur | État dans la version 0.2 |
|---|---|
| Quantique **et** fuites en clair (HTTP, DNS, SNI) dans un même indice | fait ; DoH/DoT non identifiés, ECH non signalé |
| Désigne qui bloque : client ou serveur | fait |
| Détecte les régressions d'un service | fait |
| IA entièrement locale (MCP, skill, LLM local) | fait, éprouvé avec un petit modèle |
| Bouclier post-quantique devant un service en HTTP | fait ; un reverse proxy comme Caddy sait aussi le faire |
| Un binaire, installation en une commande | binaire unique fait ; paquets et installeur à faire |
| Rapports en français reliés à NIS 2 | fait, à faire relire par un juriste |

La couverture dépasse le web et SSH (VPN IPsec et WireGuard, messagerie, annuaire, bases de
données, bureau à distance). Je n'ai pas comparé ce point chez les concurrents : ne pas en faire un
argument avant de l'avoir vérifié.

Aucun de ces points n'est à lui seul une barrière. La valeur, si elle existe, est dans
l'assemblage et dans la simplicité : c'est ce qu'il faut vérifier auprès de clients.

## Cibles

1. **Infogéreurs et MSSP** (20 à 200 clients) : une console par client, rapports à leur nom.
   Un seul accord ouvre de nombreuses PME.
2. **ETI sous-traitantes d'entités NIS 2** (santé, industrie, collectivités).
3. **Équipes qui déploient des LLM locaux** : le bouclier et `--inference-only` répondent à un
   problème immédiat (des dizaines de milliers de serveurs de modèles exposés sans
   authentification selon des relevés publics, voir
   [note de la Cloud Security Alliance](https://labs.cloudsecurityalliance.org/research/csa-research-note-exposed-ollama-third-party-occupation-2026/)).

## Modèle économique (hypothèses à tester, pas des prix validés)

| Offre | Contenu | Hypothèse de prix |
|---|---|---|
| Libre | capteur, sonde, audit, console locale | gratuit |
| Diagnostic | deux semaines de capture, rapports, restitution | 1 500 à 4 000 € |
| Abonnement | multi-sites, historique, alertes, rapports planifiés | 100 à 500 €/mois par client |
| MSP | console multi-clients, marque blanche | par client géré |

Le choix de la licence (libre, « open core » ou propriétaire) conditionne tout le reste et reste
à décider. Le dépôt n'a pas encore de fichier de licence.

## Risques

- Le post-quantique arrive « gratuitement » avec les navigateurs, OpenSSL 3.5 et les pare-feu :
  la partie TLS publique se règle seule, la valeur se déplace vers l'interne, l'ancien et l'OT.
- Un éditeur établi peut offrir l'équivalent dans sa licence.
- Une sonde réseau demande un port miroir : frein réel en PME.
- Une personne seule : support, mises à jour de sécurité et responsabilité à assumer.

## Prochaines validations

1. Dix entretiens (infogéreurs, DSI de PME, un RSSI d'ETI) : ont-ils un inventaire ? Qui le
   leur demande ? Paieraient-ils un diagnostic ?
2. Deux pilotes gratuits sur un vrai port miroir : mesurer ce que l'outil trouve et ce qu'il rate.
3. Faire relire la correspondance NIS 2 quand les décrets paraîtront.
4. Vérifier le nom « PQC Radar » (marques et domaines) avant toute communication.
