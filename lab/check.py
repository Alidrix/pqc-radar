#!/usr/bin/env python3
"""Compare l'inventaire du capteur à ce que le laboratoire a réellement fait."""
import json
import sys

state = json.load(open(sys.argv[1]))
services = state["services"]
failures = 0

# (libellé, protocole, port, nom, verdict, qui bloque, version)
EXPECTED = [
    ("TLS hybride", "tls", 4433, "hybride.lab", "hybride", None, "1.3"),
    ("TLS client ancien", "tls", 4433, "ancien-client.lab", "classique", "client", "1.3"),
    ("TLS serveur classique", "tls", 4434, "classique.lab", "classique", "serveur", "1.3"),
    ("TLS 1.2", "tls", 4435, "tls12.lab", "classique", None, "1.2"),
    ("TLS échange RSA", "tls", 4436, "rsa.lab", "obsolete", None, "1.2"),
    ("SSH hybride", "ssh", 22, None, "hybride", None, "2.0"),
    ("SSH serveur classique", "ssh", 22, None, "classique", "serveur", "2.0"),
    ("DNS en clair", "dns", 53, None, "clair", None, None),
    ("HTTP en clair", "http", 80, "imprimante.lab", "clair", None, None),
    ("SMTP avec STARTTLS", "smtp", 25, "smtp.lab", "hybride", None, "1.3"),
    ("IMAP avec STARTTLS", "imap", 143, "imap.lab", "hybride", None, "1.3"),
    ("LDAP avec StartTLS", "ldap", 389, "annuaire.lab", "hybride", None, "1.3"),
    ("IMAP en clair", "imap", 143, None, "clair", None, None),
    ("POP3 en clair", "pop3", 110, None, "clair", None, None),
    ("FTP en clair", "ftp", 21, None, "clair", None, None),
    ("LDAP en clair", "ldap", 389, None, "clair", None, None),
    ("Telnet", "telnet", 23, None, "clair", None, None),
    ("QUIC hybride", "quic", 4443, "quic.lab", "hybride", None, "1.3"),
    ("QUIC client ancien (aioquic)", "quic", 4443, "quic-ancien.lab", "classique", "client", "1.3"),
    ("IPsec hybride", "ike", 500, None, "hybride", None, "2.0"),
    ("IPsec passerelle classique", "ike", 500, None, "classique", "serveur", "2.0"),
    ("WireGuard", "wireguard", 51820, None, "classique", None, None),
]


def matches(s, protocol, port, name, verdict, blocker, version):
    return (
        s["protocol"] == protocol
        and s["port"] == port
        and (name is None or s["name"] == name)
        and s["verdict"] == verdict
        and (blocker is None or s["blocker"] == blocker)
        and (version is None or s["version"] == version)
    )


for label, *expected in EXPECTED:
    found = [s for s in services if matches(s, *expected)]
    # Le trafic est joué deux fois : chaque service doit compter exactement deux connexions.
    ok = len(found) == 1 and found[0]["count"] == 2
    failures += not ok
    detail = f"{found[0]['kex']}, {found[0]['count']} connexion(s)" if found else "absent ou incorrect"
    print(f"{'OK   ' if ok else 'ÉCHEC'} {label:32} {detail}")

dns = [s for s in services if s["protocol"] == "dns"]
ok = bool(dns) and "paie.exemple.lab" in dns[0]["samples"]
failures += not ok
print(f"{'OK   ' if ok else 'ÉCHEC'} nom demandé en clair visible")
ok = len(services) == len(EXPECTED)
failures += not ok
print(f"{'OK   ' if ok else 'ÉCHEC'} {len(services)} services, {len(EXPECTED)} attendus")
# Le capteur voit les deux sens sur le pont : la moindre demi-connexion trahirait un défaut.
ok = state["one_sided"] == 0
failures += not ok
print(f"{'OK   ' if ok else 'ÉCHEC'} {state['one_sided']} connexion(s) vue(s) d'un seul côté, 0 attendue")
if failures:
    for s in services:
        print("     ", s["protocol"], s["server"], s["port"], s["name"], s["version"], s["kex"], s["verdict"], s["blocker"], s["count"])
    sys.exit(f"{failures} échec(s)")
print(f"Laboratoire conforme : {state['observations']} observations, indice {state['summary']['index']}/100.")
