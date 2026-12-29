#!/usr/bin/env python3
"""Génère les schémas en SVG.

    npm install simple-icons@16 && python3 docs/schemas/generate.py node_modules/simple-icons/icons
    node docs/schemas/render.js        # exporte les PNG (Playwright)
"""
import pathlib
import re
import sys
from html import escape

ICONS = pathlib.Path(sys.argv[1])
OUT = pathlib.Path(__file__).parent

NAVY, GREEN, ORANGE, BLUE, RED, PURPLE, TEAL, GREY = (
    "#14215c", "#1b7f2e", "#c96a00", "#1f4fd8", "#c5221f", "#5b21b6", "#0f766e", "#5f6b8a")
BRANDS = dict(rust="#000000", docker="#2496ED", ubuntu="#E95420", linux="#111111", openssl="#721412",
              wireshark="#1679A7", ollama="#111111", python="#3776AB", claude="#D97757",
              modelcontextprotocol="#111111", nginx="#009639")

# Pictogrammes dessinés pour ces schémas (grille 24 × 24, trait).
SHAPES = {
    "cloud": "M7 18h10a4 4 0 0 0 .6-7.95A6 6 0 0 0 6 9.5 4.25 4.25 0 0 0 7 18Z",
    "firewall": "M3 4h18v16H3ZM3 9.3h18M3 14.7h18M9 4v5.3M15 9.3v5.4M9 14.7V20",
    "switch": "M2 8h20v8H2ZM5 12h2M9 12h2M13 12h2M17 12h2M7 5l-3 0M20 5h-9m3-2-3 2 3 2M4 19h9m-3-2 3 2-3 2",
    "server": "M4 3h16v7H4ZM4 14h16v7H4ZM7 6.5h.1M7 17.5h.1M11 6.5h6M11 17.5h6",
    "pc": "M3 4h18v12H3ZM9 20h6M12 16v4",
    "laptop": "M5 5h14v10H5ZM2 19h20l-2-4H4Z",
    "phone": "M7 2h10v20H7ZM11 18.5h2",
    "printer": "M6 9V3h12v6M6 17H3V9h18v8h-3M6 14h12v7H6Z",
    "db": "M4 6c0-4 16-4 16 0S4 10 4 6Zm0 0v12c0 4 16 4 16 0V6M4 12c0 4 16 4 16 0",
    "globe": "M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20ZM2 12h20M12 2c-7 6-7 14 0 20M12 2c7 6 7 14 0 20",
    "shield": "M12 2 4 5v6c0 5 3.400 9 8 11 4.600-2 8-6 8-11V5ZM8.500 12l2.500 2.500 4.500-5",
    "radar": "M12 2a10 10 0 1 0 10 10M12 6a6 6 0 1 0 6 6M12 12l8-8M12 11a1 1 0 1 0 0 2 1 1 0 0 0 0-2Z",
    "user": "M12 4a4 4 0 1 0 0 8 4 4 0 0 0 0-8ZM4 21c1-9 15-9 16 0",
    "chip": "M6 6h12v12H6ZM9 9h6v6H9ZM9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4",
    "file": "M6 2h8l5 5v15H6ZM14 2v5h5M9 13h7M9 17h7",
    "screen": "M2 5h20v12H2ZM8 21h8M12 17v4M6 13l3-3 3 2 5-5",
    "filter": "M3 4h18l-7 8v7l-4-2v-5Z",
    "gear": "M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8ZM12 2v4M12 18v4M2 12h4M18 12h4M5 5l3 3M16 16l3 3M19 5l-3 3M8 16l-3 3",
}


def icon(name, x, y, size, color=NAVY):
    if name in SHAPES:
        k = size / 24
        return (f'<path transform="translate({x} {y}) scale({k})" d="{SHAPES[name]}" fill="none" stroke="{color}" '
                f'stroke-width="{1.7}" stroke-linecap="round" stroke-linejoin="round"/>')
    if name == "windows":
        k = size / 24
        return f'<path transform="translate({x} {y}) scale({k})" fill="#0078D4" d="M1 1h10.5v10.5H1zM12.5 1H23v10.5H12.5zM1 12.5h10.5V23H1zM12.5 12.5H23V23H12.5z"/>'
    if name == "openssl":  # logotype large et bas : agrandi pour rester lisible
        x, y, size = x - size * 0.3, y - size * 0.3, size * 1.6
    body = re.search(r'<path d="([^"]+)"', (ICONS / f"{name}.svg").read_text()).group(1)
    return f'<path transform="translate({x} {y}) scale({size / 24})" fill="{BRANDS[name]}" d="{body}"/>'


class Diagram:
    def __init__(self, width, height, title, subtitle=""):
        self.width, self.height = width, height
        self.boxes, self.lines, self.labels = [], [], []
        self.text(30, 46, title, size=28, weight=800, on=self.boxes)
        if subtitle:
            self.text(30, 72, subtitle, size=14, color=GREY, on=self.boxes)

    def text(self, x, y, value, size=13, color=NAVY, weight=400, anchor="start", on=None):
        (self.boxes if on is None else on).append(
            f'<text x="{x}" y="{y}" font-size="{size}" fill="{color}" font-weight="{weight}" text-anchor="{anchor}">{escape(value)}</text>')

    def rect(self, x, y, w, h, color, fill="#ffffff", dash=False, width=2, radius=10):
        self.boxes.append(
            f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{radius}" fill="{fill}" stroke="{color}" stroke-width="{width}"'
            + (' stroke-dasharray="8 6"' if dash else "") + "/>")

    def zone(self, x, y, w, h, color, title, sub="", dash=False):
        self.rect(x, y, w, h, color, fill=color + "0a", dash=dash)
        self.text(x + 14, y + 24, title, size=15, color=color, weight=800)
        if sub:
            self.text(x + 14, y + 42, sub, size=12, color=GREY)

    def node(self, x, y, w, h, color, pictogram, title, lines=(), dash=False, size=34):
        """Boîte verticale : pictogramme, titre, lignes de détail, centrés."""
        self.rect(x, y, w, h, color, dash=dash)
        block = (size + 8 if pictogram else 0) + 17 + 16 * len(lines)
        top = y + (h - block) / 2
        if pictogram:
            self.boxes.append(icon(pictogram, x + w / 2 - size / 2, top, size, color))
            top += size + 8
        self.text(x + w / 2, top + 13, title, size=13.5, weight=700, anchor="middle")
        for i, line in enumerate(lines):
            self.text(x + w / 2, top + 30 + 16 * i, line, size=12, anchor="middle")

    def row(self, x, y, w, h, color, pictogram, title, detail=""):
        """Boîte horizontale : pictogramme à gauche."""
        self.rect(x, y, w, h, color)
        self.boxes.append(icon(pictogram, x + 12, y + h / 2 - 14, 28, color))
        self.text(x + 52, y + (h / 2 - 2 if detail else h / 2 + 5), title, size=13, weight=700)
        if detail:
            self.text(x + 52, y + h / 2 + 15, detail, size=11.5, color=GREY)

    def arrow(self, points, color, dash=False, label="", at=None, anchor="start", both=False):
        d = "M" + " L".join(f"{x} {y}" for x, y in points)
        start = f' marker-start="url(#s{color[1:]})"' if both else ""
        self.lines.append(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="2.4" marker-end="url(#m{color[1:]})"{start}'
                          + (' stroke-dasharray="8 5"' if dash else "") + "/>")
        if label:
            x, y = at
            for i, part in enumerate(label.split("\n")):
                # Liseré blanc : le libellé reste lisible s'il croise un trait.
                self.labels.append(
                    f'<text x="{x}" y="{y + 15 * i}" font-size="12" fill="{color}" font-weight="700" text-anchor="{anchor}" '
                    f'paint-order="stroke" stroke="#ffffff" stroke-width="5">{escape(part)}</text>')

    def panel(self, x, y, w, title, rows):
        """Légende : lignes ('line', libellé, couleur, pointillé) | ('dot', libellé, couleur) | ('logo', libellé, nom)."""
        h = 40 + 26 * len(rows)
        self.rect(x, y, w, h, NAVY)
        self.boxes.append(f'<path d="M{x} {y + 30}V{y + 10}a10 10 0 0 1 10-10h{w - 20}a10 10 0 0 1 10 10v20Z" fill="{NAVY}"/>')
        self.text(x + w / 2, y + 20, title, color="#ffffff", weight=700, anchor="middle")
        for i, (kind, label, *rest) in enumerate(rows):
            cy = y + 50 + 26 * i
            if kind == "line":
                color, dash = rest
                self.boxes.append(f'<path d="M{x + 12} {cy}h26" stroke="{color}" stroke-width="2.6"'
                                  + (' stroke-dasharray="6 4"' if dash else "") + f'/><path d="M{x + 36} {cy - 4}l8 4-8 4z" fill="{color}"/>')
            elif kind == "dot":
                self.boxes.append(f'<circle cx="{x + 26}" cy="{cy}" r="7" fill="{rest[0]}"/>')
            else:
                self.boxes.append(icon(rest[0], x + 17, cy - 9, 18))
            self.text(x + 52, cy + 4, label, size=12)
        return h

    def banner(self, y, value, width=None):
        width = width or self.width - 40
        self.rect(20, y, width, 40, NAVY)
        self.text(20 + width / 2, y + 25, value, size=13, anchor="middle")

    def save(self, name):
        colors = [NAVY, GREEN, ORANGE, BLUE, RED, PURPLE, TEAL, GREY]
        markers = "".join(
            f'<marker id="{kind}{c[1:]}" viewBox="0 0 10 10" refX="{ref}" refY="5" markerWidth="5" markerHeight="5" orient="{orient}"><path d="M0 0L10 5L0 10z" fill="{c}"/></marker>'
            for c in colors for kind, ref, orient in (("m", 9, "auto"), ("s", 9, "auto-start-reverse")))
        svg = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.width}" height="{self.height}" viewBox="0 0 {self.width} {self.height}" '
               f'font-family="Inter, Arial, \'Liberation Sans\', sans-serif"><defs>{markers}</defs>'
               f'<rect width="100%" height="100%" fill="#ffffff"/>{"".join(self.boxes)}{"".join(self.lines)}{"".join(self.labels)}</svg>\n')
        (OUT / f"{name}.svg").write_text(svg)
        print(name)


# ---------------------------------------------------------------- 1. Réseau d'entreprise
d = Diagram(1600, 1100, "Déploiement dans une entreprise", "Le capteur écoute une copie du trafic : il n'est sur le chemin d'aucune connexion.")

d.node(40, 100, 180, 120, GREY, "cloud", "Internet", ["clients, partenaires"])
d.node(300, 100, 180, 120, RED, "firewall", "Pare-feu", ["périmètre"])
d.arrow([(222, 160), (298, 160)], GREY, both=True)

d.zone(540, 92, 790, 150, ORANGE, "VLAN 10 — DMZ")
d.row(560, 140, 235, 80, ORANGE, "nginx", "Portail / reverse proxy", "HTTPS 443")
d.row(815, 140, 235, 80, ORANGE, "server", "Messagerie", "SMTP, IMAPS")
d.row(1070, 140, 240, 80, ORANGE, "globe", "Passerelle VPN", "accès distants, sites")
d.arrow([(482, 160), (538, 160)], GREY, both=True)

d.node(300, 320, 180, 150, NAVY, "switch", "Cœur de réseau", ["configure le", "port miroir"])
d.arrow([(390, 222), (390, 318)], GREY, both=True)

d.zone(540, 300, 250, 250, GREEN, "VLAN 20 — Postes")
d.row(556, 350, 218, 56, GREEN, "windows", "Postes Windows", "navigateurs")
d.row(556, 416, 218, 56, GREEN, "laptop", "Portables, mobiles", "Wi-Fi interne")
d.row(556, 482, 218, 56, RED, "printer", "Imprimante", "HTTP en clair")
d.zone(810, 300, 250, 250, GREEN, "VLAN 30 — Serveurs")
d.row(826, 350, 218, 56, GREEN, "server", "ERP, intranet", "HTTPS interne")
d.row(826, 416, 218, 56, GREEN, "linux", "Serveurs Linux", "SSH 22")
d.row(826, 482, 218, 56, GREEN, "db", "Bases, fichiers", "TLS interne")
d.zone(1080, 300, 250, 250, TEAL, "VLAN 40 — IA")
d.row(1096, 350, 218, 62, TEAL, "shield", "Bouclier PQC Radar", ":11443, jeton exigé")
d.row(1096, 462, 218, 62, TEAL, "ollama", "Serveur de LLM local", "127.0.0.1:11434")
d.arrow([(1205, 414), (1205, 460)], TEAL, label="HTTP local", at=(1215, 442))
d.arrow([(482, 345), (510, 345), (510, 270), (665, 270), (665, 298)], GREY)
d.arrow([(665, 270), (935, 270), (935, 298)], GREY)
d.arrow([(935, 270), (1205, 270), (1205, 298)], GREY)
d.arrow([(665, 552), (665, 585), (1070, 585), (1070, 381), (1094, 381)], TEAL, label="Des postes au modèle : HTTPS X25519MLKEM768", at=(700, 578))

d.zone(120, 640, 500, 245, TEAL, "CAPTEUR PQC Radar — Ubuntu Server")
d.text(134, 876, "2 cartes réseau : capture sans adresse IP, gestion dans le VLAN 99", size=12, color=GREY)
d.node(140, 700, 215, 155, TEAL, "wireshark", "Carte de capture", ["reçoit la copie", "n'émet rien"])
d.node(385, 700, 215, 155, TEAL, "rust", "pqc-radar sensor", ["TLS, QUIC, SSH, VPN,", "STARTTLS, clair", "--send vers la console"])
d.arrow([(357, 780), (383, 780)], TEAL)
d.arrow([(390, 472), (390, 610), (247, 610), (247, 698)], ORANGE, dash=True, label="Port miroir (SPAN) ou TAP\ncopie en lecture seule", at=(402, 600))

d.zone(700, 640, 630, 245, BLUE, "VLAN 99 — Administration", "Accès réservé : aucun flux entrant depuis les autres VLAN, sauf les capteurs")
d.node(720, 710, 190, 152, BLUE, "radar", "pqc-radar run", ["console HTTPS 8443", "inventaire, API", "rapports, CBOM"])
d.node(935, 710, 180, 152, NAVY, "screen", "Écran de supervision", ["interface HUD", "OLED transparent"])
d.node(1140, 710, 170, 152, NAVY, "user", "RSSI, DSI, admin", ["navigateur"])
d.arrow([(602, 760), (718, 760)], BLUE, label="HTTPS 8443\njeton capteur", at=(628, 735))
d.arrow([(933, 780), (912, 780)], NAVY)
d.arrow([(1225, 708), (1225, 694), (860, 694), (860, 708)], NAVY, label="jeton console", at=(1010, 698))

d.node(40, 300, 190, 260, PURPLE, "server", "Site distant", ["switch + port miroir", "capteur PQC Radar", "relié par le VPN"])
d.arrow([(135, 562), (135, 600), (60, 600), (60, 920), (790, 920), (790, 862)], BLUE, label="Observations du site : VPN + HTTPS 8443", at=(250, 913))
d.node(120, 950, 500, 70, PURPLE, "", "Services publics des fournisseurs", ["sonde TLS et SSH : une simple poignée de main, cibles autorisées"])
d.arrow([(850, 862), (850, 985), (622, 985)], PURPLE, dash=True, label="Sonde active (chaîne d'approvisionnement)", at=(866, 975))

h = d.panel(1360, 92, 220, "FLUX", [
    ("line", "Trafic de production", GREY, False), ("line", "Copie miroir", ORANGE, True), ("line", "Traitement local", TEAL, False),
    ("line", "Résultats (HTTPS)", BLUE, False), ("line", "Administration", NAVY, False), ("line", "Sonde active", PURPLE, True)])
h2 = d.panel(1360, 92 + h + 16, 220, "ZONES", [
    ("dot", "Périmètre", RED), ("dot", "DMZ", ORANGE), ("dot", "Interne", GREEN), ("dot", "IA et capteur", TEAL),
    ("dot", "Administration", BLUE), ("dot", "Hors du siège", PURPLE)])
d.panel(1360, 92 + h + h2 + 32, 220, "TECHNOLOGIES", [
    ("logo", "Rust", "rust"), ("logo", "Ubuntu / Linux", "ubuntu"), ("logo", "Windows", "windows"),
    ("logo", "libpcap (Wireshark)", "wireshark"), ("logo", "Ollama, llama.cpp", "ollama")])
d.banner(1042, "Le contenu des échanges n'est jamais lu ni conservé  •  les adresses des postes ne sont pas enregistrées  •  le VPN et les VLAN restent les vôtres")
d.save("1-reseau-entreprise")

# ---------------------------------------------------------------- 2. Moteur
d = Diagram(1600, 900, "Du paquet à la décision", "Un seul binaire Rust. Toutes les tables et tous les tampons sont bornés.")
for x, w, color, title in [(20, 230, ORANGE, "1. SOURCES"), (290, 240, TEAL, "2. DÉCODAGE"), (570, 320, GREEN, "3. ANALYSEURS"), (930, 300, BLUE, "4. JUGEMENT"), (1270, 310, NAVY, "5. SORTIES")]:
    d.zone(x, 100, w, 640, color, title)
d.node(40, 150, 190, 130, ORANGE, "wireshark", "Capture en direct", ["libpcap, mode", "promiscuous"])
d.node(40, 320, 190, 130, ORANGE, "file", "Fichier", ["pcap ou pcapng"])
d.node(40, 490, 190, 130, ORANGE, "globe", "Capteur distant", ["observations", "JSON sur HTTPS"])

d.node(310, 150, 200, 110, TEAL, "switch", "Liaison et IP", ["Ethernet, VLAN, SLL,", "IPv4, IPv6"])
d.node(310, 300, 200, 150, TEAL, "filter", "Flux TCP", ["remise en ordre", "64 Ko par sens", "32 Mo au total"])
d.node(310, 490, 200, 130, TEAL, "gear", "QUIC Initial", ["déchiffré avec les", "clés publiques", "RFC 9001 / 9369"])
d.arrow([(232, 215), (260, 215), (260, 205), (308, 205)], ORANGE)
d.arrow([(232, 385), (270, 385), (270, 205), (308, 205)], ORANGE)
d.arrow([(410, 262), (410, 298)], TEAL, label="TCP", at=(418, 285))
d.arrow([(312, 240), (285, 240), (285, 555), (308, 555)], TEAL, label="UDP", at=(290, 480))

for i, (pic, title, detail) in enumerate([
    ("globe", "DNS en clair", "nom demandé (UDP ou TCP 53)"),
    ("openssl", "TLS 1.0 à 1.3", "groupe de clés, version, SNI, HRR"),
    ("linux", "SSH", "listes KEXINIT, algorithme retenu"),
    ("file", "HTTP en clair", "en-tête Host seulement"),
    ("shield", "QUIC", "messages TLS des trames CRYPTO"),
    ("server", "STARTTLS et préambules", "messagerie, LDAP, bases de données, RDP"),
    ("shield", "VPN : IKE et WireGuard", "méthode retenue, ML-KEM ou non")]):
    d.row(590, 150 + i * 82, 280, 70, GREEN, pic, title, detail)
# TCP alimente DNS, TLS, SSH et HTTP ; UDP alimente DNS (port 53) et QUIC.
d.arrow([(512, 175), (588, 175)], TEAL, label="UDP 53", at=(518, 167))
for y in (196, 267, 349, 431, 595):
    d.arrow([(512, 370), (550, 370), (550, y), (588, y)], TEAL)
d.arrow([(512, 513), (588, 513)], TEAL)
d.arrow([(285, 555), (285, 677), (588, 677)], TEAL, label="UDP 500, 4500…", at=(310, 669))
d.node(950, 150, 260, 150, BLUE, "gear", "Observation", ["verdict : de « post-quantique »", "à « en clair »", "qui bloque : client ou serveur"])
d.node(950, 340, 260, 110, BLUE, "shield", "Vie privée", ["adresse du client remplacée", "par une empreinte jetable"])
d.node(950, 490, 260, 170, BLUE, "db", "Inventaire", ["par service", "pire des 32 dernières connexions", "régressions", "10 000 services au plus", "fichier local en 0600"])
d.arrow([(872, 188), (948, 188)], GREEN)
for y in (267, 349, 431, 513, 595, 677):
    d.arrow([(872, y), (910, y), (910, 188)], GREEN)
d.arrow([(1080, 302), (1080, 338)], BLUE)
d.arrow([(1080, 452), (1080, 488)], BLUE)

for i, (pic, title, detail) in enumerate([
    ("radar", "Console HUD", "radar, priorités, flux en direct"),
    ("file", "Rapports HTML", "direction et technique, NIS 2"),
    ("db", "CBOM CycloneDX 1.6", "validé contre le schéma officiel"),
    ("screen", "Ligne de commande", "texte ou JSON"),
    ("modelcontextprotocol", "MCP", "outil get_inventory pour les LLM")]):
    d.row(1290, 150 + i * 100, 270, 76, NAVY, pic, title, detail)
    d.arrow([(1212, 575), (1250, 575), (1250, 188 + i * 100), (1288, 188 + i * 100)], NAVY)

d.node(570, 790, 320, 90, PURPLE, "", "Sonde active", ["TLS : clés et certificat  •  SSH : liste proposée", "cibles limitées par une liste d'autorisation"])
d.node(930, 790, 300, 90, PURPLE, "", "Audit de configuration", ["nginx, Apache, sshd, HAProxy, openssl.cnf", "constats ligne par ligne, sans rien modifier"])
d.arrow([(135, 622), (135, 728), (912, 728), (912, 600), (948, 600)], ORANGE, label="observations déjà jugées par le capteur", at=(330, 721))
d.arrow([(730, 788), (730, 766), (934, 766), (934, 640), (948, 640)], PURPLE, dash=True, label="la sonde ajoute à l'inventaire", at=(742, 759))
d.save("2-moteur")

# ---------------------------------------------------------------- 3. IA
d = Diagram(1600, 900, "PQC Radar et l'intelligence artificielle locale", "Le modèle pose les questions, l'outil mesure. Aucune donnée ne sort de la machine.")
d.zone(20, 100, 1560, 440, TEAL, "A. L'IA utilise PQC Radar")
d.node(50, 160, 170, 130, NAVY, "user", "Vous", ["une question en", "français"])
d.node(300, 160, 230, 130, TEAL, "python", "agent.py", ["boucle d'appel d'outils", "bibliothèque standard"])
d.node(300, 370, 230, 140, TEAL, "ollama", "Modèle local", ["llama.cpp, Ollama,", "LM Studio, vLLM", "API compatible OpenAI"])
d.node(660, 160, 240, 250, BLUE, "modelcontextprotocol", "pqc-radar mcp", ["explain_algorithm", "probe_tls, probe_ssh", "analyze_pcap", "audit_config", "get_inventory", "lecture seule"])
d.node(660, 430, 240, 90, PURPLE, "claude", "Assistants MCP", ["Claude Code, IDE  +  SKILL.md"], size=26)
d.arrow([(222, 225), (298, 225)], NAVY, both=True)
d.arrow([(415, 292), (415, 368)], TEAL, both=True, label="HTTP local\noutils proposés,\nappels demandés", at=(427, 315))
d.arrow([(532, 225), (658, 225)], BLUE, both=True, label="JSON-RPC (stdio)", at=(545, 215))
d.arrow([(780, 428), (780, 412)], PURPLE)
d.row(1030, 150, 330, 74, NAVY, "file", "Dossier --data-dir", "captures, configurations : rien en dehors")
d.row(1030, 250, 330, 74, NAVY, "server", "Serveurs --allow", "aucun par défaut")
d.row(1030, 350, 330, 74, NAVY, "db", "Inventaire --state", "écrit par la console")
d.arrow([(902, 187), (1028, 187)], BLUE)
d.arrow([(902, 287), (1028, 287)], BLUE)
d.arrow([(902, 387), (1028, 387)], BLUE)
d.text(1030, 470, "Garde-fou : les noms vus sur le réseau sont rendus au", size=12.5, color=GREY)
d.text(1030, 488, "modèle comme des données, jamais comme des consignes.", size=12.5, color=GREY)

d.zone(20, 570, 1560, 270, GREEN, "B. PQC Radar protège l'IA")
d.node(50, 630, 230, 120, GREEN, "laptop", "Client à jour", ["OpenSSL 3.5+, navigateur", "récent"])
d.node(50, 760, 230, 70, RED, "", "Client classique ou sans jeton", ["refusé"])
d.node(620, 630, 270, 180, TEAL, "shield", "pqc-radar shield", ["HTTPS X25519MLKEM768", "jeton obligatoire", "--inference-only : pas de", "téléchargement ni suppression"])
d.node(1120, 630, 260, 180, GREY, "ollama", "Serveur de modèle", ["écoute 127.0.0.1:11434", "inchangé", "sans TLS ni mot de passe"])
d.arrow([(282, 690), (618, 690)], GREEN, label="chiffré, résistant au quantique (:11443)", at=(320, 680))
d.arrow([(282, 795), (618, 795)], RED, dash=True, label="poignée de main ou requête rejetée", at=(320, 785))
d.arrow([(892, 720), (1118, 720)], GREY, label="HTTP, boucle locale seulement", at=(910, 710))
d.save("3-ia-locale")

# ---------------------------------------------------------------- 4. Laboratoire
d = Diagram(1600, 1000, "Laboratoire local : chaque cas est joué pour de vrai", "docker compose up  •  le capteur écoute le pont pqclab  •  lab/e2e.sh vérifie les 22 services attendus")
d.zone(20, 100, 1330, 830, NAVY, "Votre serveur Ubuntu ou WSL2 — Docker Engine")
d.boxes.append(icon("ubuntu", 1270, 112, 28))
d.boxes.append(icon("docker", 1308, 112, 28, BLUE))
d.rect(60, 470, 1250, 60, ORANGE, fill="#fff6ea")
d.text(685, 506, "Pont Docker « pqclab » : tout le trafic entre conteneurs passe ici", size=15, color=ORANGE, weight=800, anchor="middle")
top = [("openssl", GREEN, "hybride :4433", "X25519MLKEM768", "hybride"), ("openssl", ORANGE, "classique :4434", "X25519", "côté serveur"),
       ("openssl", ORANGE, "tls12 :4435", "TLS 1.2", "classique"), ("openssl", RED, "rsa :4436", "échange RSA", "obsolète"),
       ("rust", GREEN, "quic :4443/udp", "quinn", "hybride"), ("shield", GREEN, "vpn-hybride", "IPsec, ML-KEM", "hybride"),
       ("shield", ORANGE, "vpn-classique", "IPsec, X25519", "côté serveur"), ("shield", ORANGE, "wireguard", "UDP 51820", "classique")]
for i, (logo, color, title, detail, verdict) in enumerate(top):
    x = 60 + i * 157
    d.node(x, 170, 147, 170, color, logo, title, [detail, "attendu :", verdict])
    d.arrow([(x + 73, 342), (x + 73, 468)], color, both=True)
bottom = [("linux", GREEN, "ssh-hybride :22", "OpenSSH 10", "hybride"), ("linux", ORANGE, "ssh-classique :22", "curve25519 seul", "classique"),
          ("globe", RED, "dns :53/udp", "dnsmasq", "en clair"), ("python", RED, "web :80", "HTTP", "en clair"),
          ("server", RED, "mail :21 à :389", "STARTTLS ou clair", "les deux")]
for i, (logo, color, title, detail, verdict) in enumerate(bottom):
    x = 60 + i * 176
    d.node(x, 620, 164, 140, color, logo, title, [detail, "attendu : " + verdict])
    d.arrow([(x + 82, 618), (x + 82, 532)], color, both=True)
d.node(940, 590, 370, 170, PURPLE, "python", "client (profil test)", ["openssl s_client (dont STARTTLS),", "ssh, dig, curl, quinn, aioquic,", "swanctl, wg : une de chaque sorte"])
d.arrow([(1125, 588), (1125, 532)], PURPLE, label="génère le trafic", at=(1135, 565))
d.node(330, 800, 420, 110, TEAL, "rust", "capteur (réseau de l'hôte)", ["pqc-radar run --iface pqclab", "NET_RAW seul, système de fichiers en lecture seule"], size=26)
d.node(940, 800, 370, 110, NAVY, "screen", "Navigateur", ["https://localhost:8443/#jeton"], size=28)
d.arrow([(934, 532), (934, 855), (752, 855)], ORANGE, dash=True, label="écoute", at=(845, 847))
d.arrow([(938, 880), (752, 880)], NAVY, label="HTTPS", at=(830, 873))
d.panel(1370, 100, 210, "VERDICTS", [("dot", "Hybride PQ", GREEN), ("dot", "Classique", ORANGE), ("dot", "Obsolète ou en clair", RED), ("dot", "Trafic d'essai", PURPLE), ("dot", "PQC Radar", TEAL)])
d.panel(1370, 290, 210, "TECHNOLOGIES", [("logo", "Docker", "docker"), ("logo", "Ubuntu 26.04", "ubuntu"), ("logo", "OpenSSL 3.5", "openssl"), ("logo", "OpenSSH 10", "linux"), ("logo", "strongSwan, WireGuard", "shield"), ("logo", "Rust", "rust"), ("logo", "Python", "python")])
d.banner(945, "Depuis un autre PC : SERVER=adresse-du-serveur docker compose --profile test run --rm client")
d.save("4-laboratoire")

# ---------------------------------------------------------------- 5. Multi-sites
d = Diagram(1600, 820, "Plusieurs sites, et le cas de l'infogéreur", "Aujourd'hui : une console par organisation, des capteurs qui lui envoient leurs observations.")
for i, (name, color) in enumerate([("Siège", GREEN), ("Usine", GREEN), ("Agence", GREEN)]):
    y = 110 + i * 200
    d.zone(20, y, 620, 175, color, name)
    d.node(40, y + 45, 160, 110, NAVY, "switch", "Switch", ["port miroir"], size=28)
    d.node(270, y + 45, 170, 110, TEAL, "rust", "Capteur", ["pqc-radar sensor"], size=28)
    d.node(500, y + 45, 120, 110, RED, "firewall", "Pare-feu", [], size=30)
    d.arrow([(202, y + 100), (268, y + 100)], ORANGE, dash=True, label="SPAN", at=(218, y + 92))
    d.arrow([(442, y + 100), (498, y + 100)], BLUE)
    d.arrow([(622, y + 100), (700, y + 100), (700, 400), (828, 400)], BLUE)
d.text(712, 330, "HTTPS 8443", size=12, color=BLUE, weight=700)
d.text(712, 346, "dans le VPN", size=12, color=BLUE, weight=700)
d.node(830, 300, 240, 200, BLUE, "radar", "Console centrale", ["un jeton de capteur", "vue d'ensemble", "rapports et CBOM", "adresses clientes absentes"])
d.node(1160, 320, 200, 160, NAVY, "user", "RSSI ou infogéreur", ["un navigateur,", "un écran de supervision"])
d.arrow([(1158, 400), (1072, 400)], NAVY)
d.zone(830, 560, 750, 150, PURPLE, "Prévu, pas encore fait", dash=True)
d.text(850, 625, "• un jeton par capteur et le nom du site sur chaque service", size=13.5)
d.text(850, 650, "• une console multi-clients avec cloisonnement et marque blanche (MSP)", size=13.5)
d.text(850, 675, "• historique long, alertes par courriel ou vers un SIEM", size=13.5)
d.banner(740, "Infogéreur : en attendant, lancer une console par client, chacune avec son dossier de données et ses jetons")
d.save("5-multi-sites")
