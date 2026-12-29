# Sécurité

PQC Radar voit passer le trafic d'une entreprise : il est lui-même une cible. Ce document dit ce
qui est protégé, comment, et ce qui ne l'est pas. Aucun audit externe n'a été réalisé.

## Ce qu'il faut protéger

| Bien | Risque |
|---|---|
| l'inventaire | carte des services faibles : utile à un attaquant |
| les jetons et la clé TLS | accès à la console, faux résultats |
| la carte de capture | lecture de tout le trafic en clair du réseau |
| le serveur protégé par le bouclier | usage ou détournement |

## Données : ce qui est lu, gardé, jeté

| Lu | Gardé |
|---|---|
| poignées de main TLS, QUIC, SSH | algorithme, version, nom du serveur (SNI), adresse et port **du serveur** |
| négociations IKE et WireGuard | méthode d'échange de clés, adresse et port de la passerelle ; les identités sont chiffrées |
| messagerie, FTP, LDAP, Telnet, PostgreSQL, MySQL, RDP | le seul fait qu'une connexion est en clair ou chiffrée : **jamais l'identifiant, le mot de passe ni les requêtes** (le nom d'utilisateur d'une demande RDP est sauté) |
| requêtes DNS en clair | le nom demandé, comme échantillon (20 par service) |
| requêtes HTTP en clair | l'en-tête `Host` seulement : ni chemin, ni corps, ni cookie |
| adresses des clients | remplacées par une empreinte à clé aléatoire, jamais écrites |

Les noms de domaine consultés restent des données sensibles : protégez la console et les
rapports comme tels, et informez les personnes concernées (RGPD, charte informatique, CSE).

## Menaces et protections

| Menace | Protection | Limite |
|---|---|---|
| paquets forgés pour faire planter le capteur | Rust sans `unsafe` dans les analyseurs, tests aléatoires | pas encore de fuzzing long |
| saturation du processeur par des flux forgés | lecture en temps linéaire, texte borné, 512 segments par sens | un attaquant qui envoie beaucoup peut toujours faire perdre des paquets |
| saturation mémoire par de fausses connexions | 50 000 flux, 32 Mo de tampons, 512 segments par sens | un flot massif peut faire manquer de vraies connexions |
| inventaire empoisonné par de faux services | 10 000 services au plus, dépassement signalé à l'écran | **un attaquant présent sur le réseau peut le remplir** ; il faut alors le purger |
| connexions muettes accumulées sans jeton | poignée de main en 10 s, en-têtes en 20 s, puis fermeture | pas de limite du nombre de connexions par adresse : filtrer au pare-feu |
| accès à la console | HTTPS obligatoire hors boucle locale, jeton de 256 bits, comparaison en temps constant | un seul niveau de droits, pas de comptes nominatifs, pas de journal d'accès |
| vol du jeton dans l'URL | il est dans le fragment (`#`), que le navigateur n'envoie pas au serveur | visible à l'écran et dans l'historique local |
| faux résultats envoyés par un tiers | jeton de capteur distinct, champs revérifiés | **un capteur compromis peut inventer des observations** |
| script injecté par un nom observé sur le réseau | `textContent` seulement, politique de contenu stricte, rapports échappés | — |
| sonde utilisée pour balayer un réseau | liste d'autorisation vérifiée sur l'adresse résolue ; par défaut : réseaux privés (console), rien (MCP) | un utilisateur de la console peut sonder tout le réseau privé autorisé |
| instruction cachée dans un nom, une bannière ou un fichier, destinée au LLM | outils en lecture seule, fichiers limités à `--data-dir`, avertissement joint aux résultats | **un modèle peut quand même être trompé** : ne lui donnez pas, à côté, d'outils qui agissent |
| modèle de LLM lisant des secrets | l'audit ne renvoie pas le contenu des clés | un fichier placé dans `--data-dir` est lisible : n'y mettez que le nécessaire |
| détournement d'un serveur de modèle | bouclier : jeton, `--inference-only`, jeton retiré avant relais | le serveur doit n'écouter que sur `127.0.0.1` |
| rétrogradation vers le classique | le bouclier n'offre que `X25519MLKEM768` en TLS 1.3 | `--allow-classic` la permet |

## Ce qui n'est pas protégé

- **Les certificats** restent classiques (auto-signés, ECDSA) : la confidentialité résiste au
  quantique, pas encore l'authentification.
- **La déanonymisation** au sens large : PQC Radar montre des fuites (noms en clair, HTTP,
  DNS) et l'exposition à la lecture différée. Il ne masque ni les adresses IP, ni les horaires,
  ni les volumes. Pour cela : VPN, Tor, DNS chiffré.
- **L'hôte** : un administrateur de la machine lit tout. Sous Linux et macOS, les jetons, la clé
  et l'inventaire ne sont lisibles que par leur propriétaire ; **sous Windows**, ils héritent des
  droits du dossier : placez le dossier de données dans votre profil.
- **La chaîne de publication** : binaires non signés pour l'instant.

## Recommandations de déploiement

1. Console dans un réseau d'administration, jamais exposée à Internet.
2. Carte de capture sans adresse IP.
3. Capteur sous un compte sans privilège avec la seule capacité `NET_RAW`
   (voir [le service systemd](../deploy/pqc-radar.service)).
4. Remplacer le certificat auto-signé par un certificat de votre autorité interne
   (`cert.pem` et `key.pem` du dossier de données). Celui fabriqué au premier lancement vaut
   825 jours ; la console avertit 30 jours avant sa fin.
5. Renouveler un jeton : supprimer son fichier et redémarrer.

## Signaler une faille

Utiliser le signalement privé de GitHub (onglet *Security* du dépôt) s'il est activé, plutôt
qu'un ticket public.
