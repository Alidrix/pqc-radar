# PQC Radar

Repère, sur un réseau d'entreprise, les connexions dont l'échange de clés n'est pas post-quantique.
Prototype : le capteur lit les poignées de main TLS, sans rien déchiffrer.

## Lab (serveur Linux avec Docker et Compose v2)

```bash
docker compose up -d --build          # deux serveurs de test et le capteur
docker compose run --rm client        # génère une connexion hybride et une classique
docker compose logs -f capteur
docker compose down
```

Depuis un second PC (par exemple WSL sous Windows 11), avec le dépôt cloné et Docker :

```bash
SERVER=IP_DU_SERVEUR docker compose run --rm --build --no-deps client
```

Les serveurs de test écoutent sur 4433 et 4434 : à réserver à un réseau local de confiance.

Le capteur écoute par défaut le pont Docker du lab. Pour une autre interface (port miroir) :
`IFACE=ens19 docker compose up -d capteur`.

## Capteur seul

```bash
cd sensor
cargo test
cargo run -- --file capture.pcap --json
```

Il faut `libpcap-dev` pour compiler.

## Limites actuelles

- TLS sur TCP uniquement : pas encore de QUIC, SSH, IKEv2 ni DNS.
- Seul l'échange de clés est évalué, pas les certificats.
- Réassemblage simple : un segment perdu ou désordonné peut faire manquer une connexion.
- Aucun test de charge à ce jour.
- La console et les rapports sont des maquettes (`docs/maquettes`, données fictives).

Ne capturez que des réseaux que vous êtes autorisé à observer.
