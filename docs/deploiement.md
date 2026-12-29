# Déploiement et essais sur vos machines

Trois parcours, du plus simple au plus réaliste. Ne capturez que des réseaux que vous êtes
autorisé à observer.

## 1. Voir l'interface en deux minutes (n'importe quelle machine avec Docker)

```bash
docker build -t pqc-radar .
docker run --rm -p 127.0.0.1:8443:8443 pqc-radar
```

Le terminal affiche `Console : https://localhost:8443/#<jeton>`. Ouvrez cette adresse et
acceptez le certificat auto-signé. Les données sont **fictives**.

## 2. Le laboratoire complet, sur le serveur Ubuntu 22.04

Il faut Docker Engine et Compose v2.

Tant que la demande de fusion n° 1 n'est pas acceptée, ajoutez
`--branch claude/pqc-radar-v0.2` à la commande `git clone`.

```bash
git clone https://github.com/Alidrix/pqc-radar && cd pqc-radar
docker compose up -d --build                      # 13 conteneurs de test et le capteur
docker compose --profile test run --rm client     # une connexion de chaque sorte
docker compose exec capteur cat /data/console.token
```

La console écoute sur `127.0.0.1:8443` du serveur. Depuis votre PC, ouvrez un tunnel :

```bash
ssh -L 8443:127.0.0.1:8443 utilisateur@serveur
```

puis `https://localhost:8443/#<jeton>`.

Vérification automatique (reconstruit, génère le trafic, contrôle les 22 services attendus) :

```bash
lab/e2e.sh
```

Les VPN d'essai demandent `/dev/net/tun` et le droit `NET_ADMIN` dans leurs conteneurs.

Les serveurs de test sont volontairement faibles et publient des ports (4433 à 4436, 2201,
2202, 8880, 4443/udp, 53535/udp, 2121, 2323, 2525, 1110, 1143, 1389) : **réseau local de confiance uniquement**, puis
`docker compose down -v`.

### Trafic depuis le PC Windows 11 (WSL)

Dans WSL, avec le dépôt cloné et Docker Engine :

```bash
docker compose build hybride
SERVER=adresse-du-serveur docker compose --profile test run --rm --no-deps client
```

Les connexions apparaissent sur la console du serveur, comme un vrai client du réseau. Les trois
VPN ne sont pas joués depuis un autre PC : leurs ports ne sont pas publiés.

## 3. Sur un vrai réseau : port miroir

![Déploiement dans une entreprise](schemas/1-reseau-entreprise.png)

1. **Matériel** : un serveur ou mini-PC avec deux cartes réseau, 2 cœurs, 2 Go de mémoire,
   quelques centaines de Mo de disque. Estimation non éprouvée au-delà du laboratoire.
2. **Switch** : configurer un port miroir (SPAN) des VLAN à observer vers la carte de capture.
   La syntaxe dépend de la marque. Un port miroir sature avant le reste : des paquets perdus
   signifient des connexions non vues.
3. **Carte de capture** (ici `ens19`), sans adresse IP :

   ```bash
   sudo ip link set ens19 up
   ```

4. **Installer** (Ubuntu 22.04 : les paquets Rust de la distribution sont trop anciens,
   passer par [rustup](https://rustup.rs)) :

   ```bash
   sudo apt install build-essential cmake libpcap-dev
   cargo build --release --locked
   sudo install -m 755 target/release/pqc-radar /usr/local/bin/
   sudo cp deploy/pqc-radar.service /etc/systemd/system/
   sudo systemctl edit pqc-radar
   ```

   Dans l'éditeur, par exemple :

   ```ini
   [Service]
   Environment=IFACE=ens19 LISTEN=0.0.0.0:8443
   ExecStart=
   ExecStart=/usr/local/bin/pqc-radar run --iface ${IFACE} --listen ${LISTEN} --san radar.intra.exemple.fr
   ```

   ```bash
   sudo systemctl enable --now pqc-radar
   sudo cat /var/lib/pqc-radar/console.token
   ```

   **Sans compiler** : prendre l'artefact `pqc-radar-linux-x86_64` de la dernière exécution
   réussie (onglet **Actions**), construit sur Ubuntu 22.04, puis
   `sudo apt install libpcap0.8 && sudo install -m 755 pqc-radar /usr/local/bin/`.

5. Limiter le port 8443 au réseau d'administration (`ufw allow from 10.99.0.0/24 to any port 8443`).

### Capteur distant (autre site)

Sur la console centrale, récupérer `capteur.token` et `cert.pem` du dossier de données, les
copier sur le capteur, puis :

```bash
pqc-radar sensor --iface ens19 --send https://radar.intra.exemple.fr:8443 \
  --token-file capteur.token --ca cert.pem
```

Derrière un proxy d'entreprise, le capteur suit `HTTPS_PROXY` : ajoutez le nom de la console à
`NO_PROXY` pour une liaison directe.

Le nom utilisé doit figurer dans le certificat (option `--san` de la console, **avant** son
premier lancement ; sinon supprimer `cert.pem` et `key.pem` et redémarrer).

## Windows 11 et WSL

**Le plus rapide, sans rien installer** (données fictives) :

1. Sur GitHub, onglet **Actions**, ouvrir la dernière exécution réussie de la branche, puis
   télécharger l'artefact `pqc-radar-windows-x86_64` (compte GitHub requis).
2. Extraire l'archive, ouvrir PowerShell dans le dossier, lancer `.\pqc-radar.exe run --demo`.
3. Ouvrir l'adresse affichée et accepter le certificat auto-signé.

L'exécutable n'est pas signé : Windows SmartScreen peut avertir au premier lancement.

| Besoin | Possible |
|---|---|
| console, analyse de captures, sonde, audit, MCP, bouclier | binaire Windows natif, sans capture en direct (`cargo build --release --no-default-features`, ou l'artefact de l'intégration continue) |
| laboratoire | dans WSL2 avec Docker Engine |
| capturer le trafic de Windows lui-même | exporter un fichier avec Wireshark puis `pqc-radar analyze` |

Deux points non vérifiés par mes essais : WSL2 ne voit que son propre réseau, pas celui de
Windows ; et avec Docker Desktop (au lieu de Docker Engine dans WSL), la console en réseau hôte
peut rester inaccessible depuis Windows tant que « host networking » n'est pas activé.

La capture en direct sous Windows (Npcap) n'a pas été essayée.

## Protéger un serveur de LLM local

Voir [integrations/local-llm](../integrations/local-llm/README.md).

## Dépannage

| Symptôme | Cause probable |
|---|---|
| `Operation not permitted` à la capture | il manque `NET_RAW` (ou `sudo`) |
| console vide | mauvaise interface, ou port miroir absent ; vérifier avec `sudo tcpdump -ni ens19 -c 5` |
| « connexion(s) vue(s) d'un seul côté » | le port miroir ne copie qu'un sens (mettre réception **et** émission), routage asymétrique, ou capteur placé à un point de traduction d'adresses (NAT) |
| « paquet(s) perdu(s) par la capture » | le capteur ne suit pas le débit : lui réserver un cœur, ou ne lui envoyer que les réseaux à inventorier |
| `jeton requis` | ouvrir l'adresse complète avec `#<jeton>`, ou coller le jeton dans le formulaire |
| le capteur distant échoue sur le certificat | le nom de la console n'est pas dans `--san` |
| client refusé par le bouclier | client sans `X25519MLKEM768` (OpenSSL < 3.5) : le mettre à jour, ou `--allow-classic` |
