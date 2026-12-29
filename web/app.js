// @ts-check
// Console PQC Radar. Aucune bibliothèque, aucune ressource externe. Les noms observés sur le
// réseau ne sont jamais interprétés comme du HTML : textContent uniquement.
"use strict";

/**
 * @typedef {{protocol:string, server:string, port:number, name:string|null, version:string|null,
 *   kex:string|null, cipher:string|null, verdict:string, blocker:string|null, count:number,
 *   first_seen:number, last_seen:number, clients:number, regressions:number, samples:string[],
 *   advice:{priority:string, action:string}}} Service
 */

const SVG = "http://www.w3.org/2000/svg";
const NAMES = { obsolete: "obsolète" };
const named = (verdict) => NAMES[verdict] ?? verdict;
const URGENCY = { haute: 0, moyenne: 1, verifier: 2, ok: 3 };

/** Verdicts : classe de couleur, forme (jamais la couleur seule), anneau du radar. */
const VERDICTS = {
  "post-quantique": { cls: "v-safe", group: "safe", ring: [360, 440] },
  hybride: { cls: "v-safe", group: "safe", ring: [360, 440] },
  inconnu: { cls: "v-unknown", group: "unknown", ring: [225, 300] },
  classique: { cls: "v-classic", group: "classic", ring: [225, 300] },
  obsolete: { cls: "v-obsolete", group: "obsolete", ring: [90, 165] },
  clair: { cls: "v-clear", group: "clear", ring: [90, 165] },
};
const GROUPS = [
  ["safe", "Protégés", "v-safe"],
  ["classic", "Classiques", "v-classic"],
  ["obsolete", "Obsolètes", "v-obsolete"],
  ["clear", "En clair", "v-clear"],
  ["unknown", "Inconnus", "v-unknown"],
];
const SHAPES = {
  safe: (r) => `M0 ${-r}A${r} ${r} 0 1 1 0 ${r}A${r} ${r} 0 1 1 0 ${-r}Z`,
  classic: (r) => `M0 ${-1.25 * r}L${1.15 * r} ${0.8 * r}H${-1.15 * r}Z`,
  obsolete: (r) => `M${-r} ${-r}H${r}V${r}H${-r}Z`,
  clear: (r) => `M0 ${-1.35 * r}L${1.35 * r} 0L0 ${1.35 * r}L${-1.35 * r} 0Z`,
  unknown: (r) => SHAPES.safe(r),
};

const $ = (id) => /** @type {HTMLElement} */ (document.getElementById(id));
const el = (tag, text, cls) => {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (cls) node.className = cls;
  return node;
};
const svg = (tag, attributes = {}) => {
  const node = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attributes)) node.setAttribute(k, String(v));
  return node;
};
const glyph = (group, cls) => {
  const s = svg("svg", { viewBox: "-10 -10 20 20", class: `glyph ${cls}`, "aria-hidden": "true" });
  s.append(svg("path", { d: SHAPES[group](6.5), class: "shape" }));
  return s;
};

let token = "";
let lastSeq = 0;
let observations = 0;
/** @type {Service[]} */
let services = [];
let filter = "";
let selected = "";
const trend = [];
/** @type {number|null} Indice au premier relevé : la courbe, elle, ne garde que les 200 derniers. */
let opening = null;
const blips = new Map();

const keyOf = (s) => `${s.protocol}|${s.server}|${s.port}|${s.protocol === "dns" ? "" : s.name ?? ""}`;
const hostPort = (s) => (s.server.includes(":") ? `[${s.server}]:${s.port}` : `${s.server}:${s.port}`);
/** Nom court affiché d'un protocole. */
const proto = (p) => ({ ike: "IPSEC", wireguard: "WG", postgres: "PGSQL" })[p] ?? p.toUpperCase();
const title = (s) => (s.protocol === "dns" ? "Résolveur DNS" : s.name ?? s.server);
const time = (ts) => new Date(ts * 1000).toLocaleTimeString("fr-FR");
const date = (ts) => new Date(ts * 1000).toLocaleString("fr-FR");

/** Entier stable à partir d'une chaîne (FNV-1a). */
function hash(text) {
  let h = 2166136261;
  for (let i = 0; i < text.length; i++) h = Math.imul(h ^ text.charCodeAt(i), 16777619);
  return h >>> 0;
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", ...options.headers },
  });
  if (response.status === 401) {
    askToken();
    throw new Error("jeton refusé");
  }
  return response;
}

/* ---------- Radar ---------- */

function drawGrid() {
  const grid = $("grid");
  const polar = (r, deg) => [r * Math.cos((deg * Math.PI) / 180), r * Math.sin((deg * Math.PI) / 180)];
  for (const r of [195, 330]) grid.append(svg("circle", { r }));
  grid.append(svg("circle", { r: 465, class: "outer" }));
  let ticks = "";
  for (let a = 0; a < 360; a += 3) {
    const [x1, y1] = polar(465, a);
    const [x2, y2] = polar(a % 30 === 0 ? 488 : 475, a);
    ticks += `M${x1.toFixed(1)} ${y1.toFixed(1)}L${x2.toFixed(1)} ${y2.toFixed(1)}`;
  }
  grid.append(svg("path", { d: ticks, class: "ticks decor" }));
  for (let a = 30; a < 360; a += 60) {
    const [x1, y1] = polar(60, a);
    const [x2, y2] = polar(465, a);
    grid.append(svg("line", { x1, y1, x2, y2, class: "decor" }));
  }
  grid.append(svg("circle", { r: 52, class: "decor spin", "stroke-dasharray": "70 30 12 30" }));
  grid.append(svg("circle", { r: 62, class: "decor spin back", "stroke-dasharray": "4 12" }));
  grid.append(svg("path", { d: "M0 -34L29 -17V17L0 34L-29 17V-17Z", class: "outer" }));
  for (const [label, y] of [["exposé", -172], ["classique", -307], ["protégé", -442]]) {
    const text = svg("text", { y });
    text.textContent = label;
    grid.append(text);
  }
  const sweep = $("sweep");
  // Traînée du balayage : secteurs de plus en plus transparents.
  for (let i = 0; i < 24; i++) {
    const [x1, y1] = polar(465, -i * 2);
    const [x2, y2] = polar(465, -(i + 1) * 2);
    sweep.append(svg("path", { d: `M0 0L${x1} ${y1}A465 465 0 0 0 ${x2} ${y2}Z`, opacity: (0.14 * (1 - i / 24)).toFixed(3) }));
  }
  sweep.append(svg("line", { x2: 465, y2: 0 }));
}

function makeBlip(service, key) {
  const group = svg("g", { class: "blip", tabindex: "0", role: "button" });
  group.append(svg("circle", { class: "hit", r: 24 }), svg("circle", { class: "halo", r: 12 }), svg("path", { class: "shape" }), svg("text"), svg("title"));
  group.addEventListener("click", () => select(key));
  group.addEventListener("keydown", (event) => {
    const e = /** @type {KeyboardEvent} */ (event);
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      select(key);
    }
  });
  $("blips").append(group);
  return group;
}

/** Place d'un service : le verdict donne l'anneau, son identité l'angle et la profondeur. */
function position(s) {
  const h = hash(keyOf(s));
  const angle = ((h % 3600) / 3600) * 2 * Math.PI;
  const [from, to] = (VERDICTS[s.verdict] ?? VERDICTS.inconnu).ring;
  const radius = from + ((h >>> 12) % 1000) / 1000 * (to - from);
  return { radius, angle };
}

/** Zones à laisser libres : le centre et le nom des trois anneaux. */
const RESERVED = [[-55, -55, 55, 55], [-60, -192, 60, -158], [-80, -327, 80, -293], [-70, -462, 70, -428]];

/** Point par point, dans l'ordre des identités (un point ne bouge pas quand les priorités
 *  changent) : chacun prend la première place de son anneau où il tient avec son nom. Les noms
 *  restent ainsi lisibles quelles que soient les adresses ; sans place pour le nom, le point est
 *  posé seul.
 *  @param {Service[]} list @param {Map<Service, {width: number, tall: number}>} wanted
 *  @param {number} reach demi-largeur visible */
function layout(list, wanted, reach) {
  const places = new Map();
  /** @type {number[][]} */
  const points = [];
  /** @type {number[][]} */
  const boxes = [...RESERVED];
  for (const s of [...list].sort((a, b) => keyOf(a).localeCompare(keyOf(b)))) {
    const { radius, angle } = position(s);
    const [from, to] = (VERDICTS[s.verdict] ?? VERDICTS.inconnu).ring;
    const size = wanted.get(s);
    let best;
    // D'abord sa propre profondeur ; pour loger un nom, les autres profondeurs de l'anneau.
    search: for (const r of size ? [radius, from, to, (from + to) / 2] : [radius]) {
      for (let tries = 0; tries < 40; tries++) {
        const x = r * Math.cos(angle + tries * 0.16);
        const y = r * Math.sin(angle + tries * 0.16);
        const point = [x - 16, y - 10, x + 16, y + 10];
        const free = RESERVED.every(([a, b, c, d]) => x < a - 10 || x > c + 10 || y < b - 10 || y > d + 10)
          && points.every(([a, b]) => Math.hypot(a + 16 - x, b + 10 - y) >= 30)
          && boxes.slice(RESERVED.length).every((o) => apart(point, o));
        if (!free) continue;
        const label = size && spot(x, y, size, boxes, points, reach);
        best ??= { x, y, point };
        if (!size || label) {
          best = { x, y, point, label };
          break search;
        }
      }
    }
    // Anneau plein : la place d'origine, quitte à se superposer.
    const x = best?.x ?? radius * Math.cos(angle);
    const y = best?.y ?? radius * Math.sin(angle);
    points.push(best?.point ?? [x - 16, y - 10, x + 16, y + 10]);
    if (best?.label) boxes.push(best.label.box);
    places.set(s, { x, y, label: best?.label });
  }
  return { places, points, boxes };
}

const apart = (a, b) => a[2] < b[0] || a[0] > b[2] || a[3] < b[1] || a[1] > b[3];

/** Première place libre pour un nom : à droite ou à gauche du point, sinon au-dessus, en dessous
 *  ou en diagonale. Un nom ne serre pas un point voisin au point de paraître le désigner. */
function spot(x, y, { width, tall }, boxes, points, reach) {
  const sides = x > 250 ? [-1, 1] : [1, -1];
  const beside = (dx, dy) => sides.map((w) => ({ dx: dx * w, dy, anchor: w < 0 ? "end" : "start" }));
  const spots = [...beside(20, 0), { dx: 0, dy: -2 * tall, anchor: "middle" }, { dx: 0, dy: 2 * tall, anchor: "middle" }, ...beside(12, -1.7 * tall), ...beside(12, 1.7 * tall)];
  for (const { dx, dy, anchor } of spots) {
    const left = x + dx - (anchor === "end" ? width : anchor === "middle" ? width / 2 : 0);
    const box = [left, y + dy - tall, left + width, y + dy + tall];
    if (box[0] >= -reach && box[2] <= reach && Math.abs(y + dy) <= 500 && boxes.every((o) => apart(box, o)) && points.every((o) => apart(box, o))) {
      return { dx, dy, anchor, box };
    }
  }
}

function drawRadar() {
  const seen = new Set();
  // Au plus 300 points : au-delà le radar devient illisible, la liste reste complète.
  const shown = services.slice(0, 300);
  // Demi-largeur visible en unités du radar : une étiquette ne déborde pas sur les panneaux.
  const { width: w, height: h } = $("radar").getBoundingClientRect();
  const reach = w && h ? (500 * w) / Math.min(w, h) : 500;
  const names = new Map();
  /** Les 24 services les plus exposés ont leur place réservée pour un nom. */
  const wanted = new Map();
  for (const [i, s] of shown.entries()) {
    const key = keyOf(s);
    seen.add(key);
    let group = blips.get(key);
    if (!group) blips.set(key, (group = makeBlip(s, key)));
    // Sans nom, l'adresse seule ne distingue pas deux services d'une même machine.
    const full = s.name || s.protocol === "dns" ? title(s) : `${proto(s.protocol)} ${s.server}`;
    const name = full.length > 24 ? `${full.slice(0, 23)}…` : full;
    const text = /** @type {SVGTextElement} */ (group.querySelector("text"));
    // Taille réelle : la police change avec l'écran.
    text.textContent = name;
    const size = { width: text.getComputedTextLength() || name.length * 9.5, tall: Math.max(14, parseFloat(getComputedStyle(text).fontSize) * 0.65 || 14) };
    names.set(s, { name, size });
    if (i < 24) wanted.set(s, size);
  }
  const { places, points, boxes } = layout(shown, wanted, reach);
  for (const s of shown) {
    const key = keyOf(s);
    const group = blips.get(key);
    const v = VERDICTS[s.verdict] ?? VERDICTS.inconnu;
    const { x, y, label } = places.get(s);
    group.style.transform = `translate(${x.toFixed(1)}px, ${y.toFixed(1)}px)`;
    group.setAttribute("class", `blip ${v.cls}${filter && filter !== v.group ? " dim" : ""}${key === selected ? " selected" : ""}`);
    const size = Math.min(15, 7 + Math.log2(1 + s.count));
    group.querySelector(".shape")?.setAttribute("d", SHAPES[v.group](size));
    const description = `${title(s)}, ${proto(s.protocol)}, ${named(s.verdict)}`;
    group.setAttribute("aria-label", description);
    const tip = group.querySelector("title");
    if (tip) tip.textContent = `${description}\n${hostPort(s)}${s.kex ? "\n" + s.kex : ""}`;
    // Sous un filtre, les services retenus au-delà des 24 premiers sont nommés s'il reste de la place.
    let shownLabel = !filter || filter === v.group ? label : undefined;
    if (filter === v.group && !shownLabel) {
      shownLabel = spot(x, y, names.get(s).size, boxes, points, reach);
      if (shownLabel) boxes.push(shownLabel.box);
    }
    const text = /** @type {SVGTextElement} */ (group.querySelector("text"));
    text.textContent = shownLabel ? names.get(s).name : "";
    text.setAttribute("x", String(shownLabel?.dx ?? 0));
    text.setAttribute("text-anchor", shownLabel?.anchor ?? "start");
    text.setAttribute("y", String((shownLabel?.dy ?? 0) + 6));
  }
  for (const [key, group] of blips) {
    if (!seen.has(key)) {
      group.remove();
      blips.delete(key);
    }
  }
  $("empty").hidden = services.length > 0;
}

/* ---------- Panneaux ---------- */

function drawSummary(summary) {
  const index = summary.index;
  $("index").textContent = index === null ? "—" : String(index);
  const arc = $("arc");
  arc.setAttribute("stroke-dasharray", `${index ?? 0} 100`);
  arc.style.stroke = index === null ? "" : index >= 60 ? "var(--clear)" : index >= 30 ? "var(--classic)" : "var(--safe)";

  const counts = { safe: summary.quantum_safe, classic: summary.classic, obsolete: summary.obsolete, clear: summary.clear, unknown: summary.unknown };
  const list = $("verdicts");
  if (!list.childElementCount) {
    for (const [group, label, cls] of GROUPS) {
      const button = el("button");
      button.setAttribute("type", "button");
      button.dataset.group = group;
      button.append(glyph(group, cls), el("span", label), el("b", "0"));
      button.addEventListener("click", () => setFilter(filter === group ? "" : group));
      const item = el("li");
      item.append(button);
      list.append(item);
    }
  }
  for (const button of list.querySelectorAll("button")) {
    const group = button.dataset.group ?? "";
    button.setAttribute("aria-pressed", String(filter === group));
    const b = button.querySelector("b");
    if (b) b.textContent = String(counts[group]);
  }

  const regressions = $("regressions");
  regressions.textContent = summary.regressions ? `⚠ ${summary.regressions} régression(s) : un service protégé est redevenu classique` : "Aucune régression";
  regressions.classList.toggle("alert", summary.regressions > 0);

  if (index !== null) {
    trend.push(index);
    if (trend.length > 200) trend.shift();
    const points = trend.map((v, i) => `${i === 0 ? "M" : "L"}${(trend.length === 1 ? 0 : (i / (trend.length - 1)) * 200).toFixed(1)} ${(46 - (v / 100) * 44).toFixed(1)}`);
    $("trend-line").setAttribute("d", trend.length === 1 ? `${points[0]}H200` : points.join(""));
    opening ??= index;
    $("trend-text").textContent = opening === index ? `Indice stable à ${index} depuis l'ouverture` : `Indice passé de ${opening} à ${index} depuis l'ouverture`;
  }
}

let todoSignature = "";
function drawTodo() {
  const todo = services
    .filter((s) => s.advice.priority !== "ok" && (!filter || filter === (VERDICTS[s.verdict] ?? VERDICTS.inconnu).group))
    // Ordre stable : l'urgence puis le nom, et non le trafic qui change à chaque seconde.
    .sort((a, b) => URGENCY[a.advice.priority] - URGENCY[b.advice.priority] || title(a).localeCompare(title(b), "fr"))
    .slice(0, 40);
  // Ne reconstruire que si le contenu change, pour ne pas voler le focus.
  const signature = JSON.stringify(todo.map((s) => [keyOf(s), s.verdict, s.blocker]));
  if (signature === todoSignature) return;
  todoSignature = signature;
  const list = $("todo");
  list.replaceChildren();
  for (const s of todo) {
    const v = VERDICTS[s.verdict] ?? VERDICTS.inconnu;
    const button = el("button", undefined, v.cls);
    button.setAttribute("type", "button");
    const head = el("span", `${title(s)}  ·  ${proto(s.protocol)}  ·  ${named(s.verdict)}`);
    button.append(head, el("small", s.advice.action));
    button.addEventListener("click", () => select(keyOf(s)));
    const item = el("li");
    item.append(button);
    list.append(item);
  }
  if (!todo.length) list.append(el("li", services.length ? "Rien à traiter pour ce filtre." : "Aucun service observé.", "none"));
}

function drawFeed(events) {
  const feed = $("feed");
  for (const e of events.slice(-40)) {
    const v = VERDICTS[e.verdict] ?? VERDICTS.inconnu;
    const item = el("li", undefined, e.regression ? "regression" : "");
    item.append(el("time", time(e.ts)), glyph(v.group, v.cls), el("span", proto(e.protocol), "proto"), el("span", `${e.regression ? "RÉGRESSION " : ""}${e.name ?? e.server} ${e.kex ?? named(e.verdict)}`));
    feed.prepend(item);
  }
  while (feed.childElementCount > 40) feed.lastElementChild?.remove();

  for (const e of events) {
    for (const s of services) {
      const address = e.server.replace(/[[\]]/g, "");
      if (s.protocol === e.protocol && address === `${s.server}:${s.port}` && (s.protocol === "dns" || (s.name ?? null) === e.name)) {
        const blip = blips.get(keyOf(s));
        if (blip) {
          blip.classList.remove("ping");
          void blip.getBoundingClientRect();
          blip.classList.add("ping");
        }
      }
    }
    if (e.regression) say(`Alerte. Régression sur ${e.name ?? "un service"}.`);
  }
}

function setFilter(group) {
  filter = group;
  todoSignature = "";
  drawRadar();
  drawTodo();
  for (const b of $("verdicts").querySelectorAll("button")) b.setAttribute("aria-pressed", String(b.dataset.group === filter));
}

// La place disponible pour les étiquettes change avec la fenêtre.
addEventListener("resize", () => drawRadar());

function select(key) {
  selected = key;
  drawRadar();
  drawDetail();
  if (key) $("close").focus();
}

function drawDetail() {
  const s = services.find((x) => keyOf(x) === selected);
  $("detail").hidden = !s;
  if (!s) return;
  const v = VERDICTS[s.verdict] ?? VERDICTS.inconnu;
  $("d-title").textContent = title(s);
  $("d-badge").replaceChildren(glyph(v.group, v.cls), el("span", `${named(s.verdict)} · priorité ${s.advice.priority}`, v.cls));
  const facts = [
    ["Adresse", hostPort(s)],
    ["Protocole", `${proto(s.protocol)} ${s.version ?? ""}`],
    ["Échange de clés", s.kex],
    ["Chiffrement", s.cipher],
    ["Qui bloque", s.blocker && `le ${s.blocker}`],
    ["Connexions", s.count.toLocaleString("fr-FR")],
    ["Clients distincts", s.clients || null],
    ["Vu la première fois", date(s.first_seen)],
    ["Vu la dernière fois", date(s.last_seen)],
    ["Régressions", s.regressions || null],
    ["Noms demandés", s.samples?.length ? s.samples.join(", ") : null],
  ];
  const dl = $("d-facts");
  dl.replaceChildren();
  for (const [k, value] of facts) if (value) dl.append(el("dt", String(k)), el("dd", String(value)));
  $("d-action").textContent = s.advice.action;
  $("d-probe").hidden = !["tls", "quic", "ssh"].includes(s.protocol);
}

/* ---------- Commandes ---------- */

function answer(text) {
  $("answer").textContent = text;
}

async function probe(target, ssh) {
  answer(`Sonde de ${target}…`);
  try {
    const response = await api("/api/probe", { method: "POST", body: JSON.stringify({ target, ssh }) });
    const result = await response.json().catch(() => ({ error: response.statusText }));
    if (!response.ok) return answer(`Échec : ${result.error}`);
    const certificate = result.certificate ? ` · certificat ${result.certificate.signature} (${result.certificate.quantum_safe ? "post-quantique" : "classique"})` : "";
    const text = `${result.target} : ${named(result.verdict)} · ${result.kex ?? "?"}${certificate} → ${result.advice.action}`;
    answer(text);
    say(`Sonde terminée. Verdict ${named(result.verdict)}.`);
  } catch (error) {
    answer(`Échec : ${error instanceof Error ? error.message : error}`);
  }
}

function command(line) {
  const words = line.trim().split(/\s+/);
  const verb = words[0]?.toLowerCase() ?? "";
  if (!verb) return;
  if (verb === "aide") return answer("sonde hôte[:port] · ssh hôte[:port] · filtre protégés|classiques|obsolètes|clair|inconnus|aucun · T transparent · M miroir · V voix · F plein écran");
  if (verb === "filtre") {
    const wanted = (words[1] ?? "").normalize("NFD").replace(/\p{M}/gu, "").toLowerCase();
    const found = { proteges: "safe", classiques: "classic", obsoletes: "obsolete", clair: "clear", inconnus: "unknown", aucun: "" }[wanted];
    if (found === undefined) return answer("Filtres : protégés, classiques, obsolètes, clair, inconnus, aucun.");
    setFilter(found);
    return answer(found ? `Filtre : ${wanted}` : "Filtre retiré.");
  }
  if (verb === "ssh" && words[1]) return probe(words[1], true);
  if ((verb === "sonde" || verb === "tls") && words[1]) return probe(words[1], false);
  if (words.length === 1 && /[.:]/.test(verb)) return probe(words[0], false);
  answer("Commande inconnue. Tapez « aide ».");
}

async function download(path, name) {
  const response = await api(path);
  if (!response.ok) return answer(`Échec de l'export (${response.status})`);
  const url = URL.createObjectURL(await response.blob());
  const link = /** @type {HTMLAnchorElement} */ (el("a"));
  link.href = url;
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
  answer(`${name} téléchargé.`);
}

/* ---------- Voix (locale uniquement) ---------- */

let voice = false;
function localVoice() {
  if (!("speechSynthesis" in window)) return undefined;
  // Les voix distantes enverraient le texte à un tiers : elles sont exclues.
  return speechSynthesis.getVoices().find((v) => v.localService && v.lang.startsWith("fr"));
}
function say(text) {
  const chosen = voice && localVoice();
  if (!chosen) return;
  const utterance = new SpeechSynthesisUtterance(text);
  utterance.voice = chosen;
  speechSynthesis.speak(utterance);
}
function toggleVoice() {
  if (!voice && !localVoice()) return answer("Aucune voix française locale sur cet appareil.");
  voice = !voice;
  $("b-voice").setAttribute("aria-pressed", String(voice));
  say("Annonces activées.");
}

/* ---------- Affichage ---------- */

function remember(key, value) {
  try {
    localStorage.setItem(`pqc-radar.${key}`, value);
  } catch {
    /* stockage indisponible : la préférence dure le temps de la page */
  }
}
function recall(key) {
  try {
    return localStorage.getItem(`pqc-radar.${key}`);
  } catch {
    return null;
  }
}

function mode(name, on = !document.body.classList.contains(name)) {
  document.body.classList.toggle(name, on);
  $(name === "transparent" ? "b-clear" : "b-mirror").setAttribute("aria-pressed", String(on));
  remember(name, on ? "1" : "");
}

function fullscreen() {
  if (document.fullscreenElement) document.exitFullscreen();
  else document.documentElement.requestFullscreen?.().catch(() => answer("Plein écran refusé par le navigateur."));
}

function brightness(value) {
  $("stage").style.opacity = String(value / 100);
  remember("light", String(value));
}

/** Anti-marquage OLED : léger décalage périodique et atténuation au repos. */
function protectPanel() {
  const offsets = [[0, 0], [4, 2], [2, -3], [-3, -2], [-4, 3], [0, 4]];
  let i = 0;
  setInterval(() => {
    const [x, y] = offsets[++i % offsets.length];
    // Appliqué par la feuille de style, qui ignore le décalage latéral sur un écran étroit.
    $("stage").style.setProperty("--shift-x", `${x}px`);
    $("stage").style.setProperty("--shift-y", `${y}px`);
  }, 45_000);
  let timer = 0;
  const wake = () => {
    document.body.classList.remove("idle");
    clearTimeout(timer);
    timer = window.setTimeout(() => document.body.classList.add("idle"), 90_000);
  };
  for (const event of ["pointermove", "pointerdown", "keydown"]) addEventListener(event, wake, { passive: true });
  wake();
}

/* ---------- Démarrage ---------- */

function askToken() {
  token = "";
  try {
    sessionStorage.removeItem("pqc-radar.token");
  } catch {
    /* rien à effacer */
  }
  $("login").hidden = false;
}

function setToken(value) {
  token = value;
  try {
    sessionStorage.setItem("pqc-radar.token", value);
  } catch {
    /* le jeton reste en mémoire */
  }
  $("login").hidden = true;
}

async function refresh() {
  if (!token) return;
  try {
    const response = await api(`/api/state?after=${lastSeq}`);
    if (!response.ok) throw new Error(String(response.status));
    const state = await response.json();
    // La console a redémarré : la numérotation des événements repart de zéro.
    if (state.observations < observations) {
      lastSeq = 0;
      observations = 0;
      $("feed").replaceChildren();
      return;
    }
    observations = state.observations;
    services = state.services;
    $("offline").hidden = true;
    $("demo").hidden = !state.demo;
    $("source").textContent = `${state.source} · v${state.version}`;
    // Ce qui n'est pas montré est dit : liste coupée à 500, inventaire plein.
    const shown = state.summary.services > state.services.length ? ` (${state.services.length} affichés)` : "";
    const full = state.dropped ? ` · ⚠ inventaire plein, ${state.dropped.toLocaleString("fr-FR")} ignorée(s)` : "";
    // En dessous de trois, ce peut être la seule conséquence d'un démarrage en cours de connexion.
    const half = state.one_sided >= 3 ? ` · ⚠ ${state.one_sided.toLocaleString("fr-FR")} connexion(s) vue(s) d'un seul côté` : "";
    $("count").textContent = `${state.observations.toLocaleString("fr-FR")} observation(s) · ${state.summary.services} service(s)${shown}${full}${half}`;
    $("count").title = half && "Verdicts possiblement incomplets : vérifiez que le port miroir copie réception et émission, et que le capteur n'est pas à un point de traduction d'adresses (NAT).";
    drawSummary(state.summary);
    drawRadar();
    drawTodo();
    drawFeed(state.events);
    if (selected) drawDetail();
    if (state.events.length) lastSeq = state.events[state.events.length - 1].seq;
  } catch {
    if (token) $("offline").hidden = false;
  }
}

async function loop() {
  await refresh();
  setTimeout(loop, document.hidden ? 5000 : 1000);
}

function start() {
  const fragment = location.hash.slice(1).replace(/^token=/, "");
  if (fragment) {
    setToken(fragment);
    // Le jeton disparaît de la barre d'adresse et de l'historique.
    history.replaceState(null, "", location.pathname);
  } else {
    let stored = "";
    try {
      stored = sessionStorage.getItem("pqc-radar.token") ?? "";
    } catch {
      /* pas de stockage */
    }
    if (stored) setToken(stored);
    else askToken();
  }

  drawGrid();
  drawTodo();
  mode("transparent", recall("transparent") === "1");
  mode("mirror", recall("mirror") === "1");
  const light = Number(recall("light") ?? 100) || 100;
  /** @type {HTMLInputElement} */ ($("light")).value = String(light);
  brightness(light);

  $("b-clear").addEventListener("click", () => mode("transparent"));
  $("b-mirror").addEventListener("click", () => mode("mirror"));
  $("b-voice").addEventListener("click", toggleVoice);
  $("b-full").addEventListener("click", fullscreen);
  $("light").addEventListener("input", (e) => brightness(Number(/** @type {HTMLInputElement} */ (e.target).value)));
  $("close").addEventListener("click", () => select(""));
  $("d-probe").addEventListener("click", () => {
    const s = services.find((x) => keyOf(x) === selected);
    if (!s) return;
    select("");
    probe(hostPort(s), s.protocol === "ssh");
  });
  $("command").addEventListener("submit", (e) => {
    e.preventDefault();
    const input = /** @type {HTMLInputElement} */ ($("cmd"));
    command(input.value);
    input.value = "";
  });
  $("login").addEventListener("submit", (e) => {
    e.preventDefault();
    const input = /** @type {HTMLInputElement} */ ($("token"));
    if (input.value.trim()) setToken(input.value.trim());
    input.value = "";
  });
  for (const button of document.querySelectorAll("button[data-get]")) {
    const b = /** @type {HTMLButtonElement} */ (button);
    b.addEventListener("click", () => download(b.dataset.get ?? "", b.dataset.name ?? "export").catch((e) => answer(`Échec : ${e.message}`)));
  }
  addEventListener("keydown", (e) => {
    if (e.key === "Escape") return select("");
    if (e.target instanceof HTMLInputElement || e.ctrlKey || e.metaKey || e.altKey) return;
    const key = e.key.toLowerCase();
    if (key === "t") mode("transparent");
    else if (key === "m") mode("mirror");
    else if (key === "v") toggleVoice();
    else if (key === "f") fullscreen();
    else if (key === "/") {
      e.preventDefault();
      $("cmd").focus();
    }
  });
  const clock = () => ($("clock").textContent = new Date().toLocaleTimeString("fr-FR"));
  clock();
  setInterval(clock, 1000);
  protectPanel();
  loop();
}

start();
