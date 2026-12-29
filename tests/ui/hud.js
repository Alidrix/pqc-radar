// Essai de bout en bout de la console : node tests/ui/hud.js <url> <fichier-jeton> <dossier-captures>
const { chromium } = require("playwright");
const fs = require("fs");
const path = require("path");
const [url, tokenFile, out = "captures"] = process.argv.slice(2);
const token = fs.readFileSync(tokenFile, "utf8").trim();
let failures = 0;
const check = (ok, label) => {
  console.log(`${ok ? "OK  " : "ÉCHEC"} ${label}`);
  if (!ok) failures++;
};

/** Les 22 services du laboratoire. La place d'un point dépend de l'adresse de son conteneur, que
 *  Docker attribue à sa guise : chaque tirage en donne une autre. */
function lab(seed) {
  let state = seed;
  const random = (n) => (state = (state * 48271) % 2147483647) % n;
  const hosts = Array.from({ length: 13 }, (_, i) => i + 2);
  for (let i = hosts.length - 1; i > 0; i--) {
    const j = random(i + 1);
    [hosts[i], hosts[j]] = [hosts[j], hosts[i]];
  }
  const [hybride, classique, tls12, rsa, sshh, sshc, dns, web, mail, quic, vpnh, vpnc, wg] = hosts;
  return [
    ["tls", hybride, 4433, "hybride.lab", "hybride"], ["tls", classique, 4434, "classique.lab", "classique"],
    ["tls", hybride, 4433, "ancien-client.lab", "classique"], ["tls", tls12, 4435, "tls12.lab", "classique"],
    ["tls", rsa, 4436, "rsa.lab", "obsolete"], ["ssh", sshh, 22, "OpenSSH_10.2p1", "hybride"],
    ["ssh", sshc, 22, "OpenSSH_10.2p1", "classique"], ["dns", dns, 53, "paie.exemple.lab", "clair"],
    ["http", web, 80, "imprimante.lab", "clair"], ["smtp", mail, 25, "smtp.lab", "hybride"],
    ["imap", mail, 143, "imap.lab", "hybride"], ["ldap", mail, 389, "annuaire.lab", "hybride"],
    ["imap", mail, 143, null, "clair"], ["pop3", mail, 110, null, "clair"], ["ftp", mail, 21, null, "clair"],
    ["ldap", mail, 389, null, "clair"], ["telnet", mail, 23, null, "clair"], ["quic", quic, 4443, "quic.lab", "hybride"],
    ["quic", quic, 4443, "quic-ancien.lab", "classique"], ["ike", vpnh, 500, null, "hybride"],
    ["ike", vpnc, 500, null, "classique"], ["wireguard", wg, 51820, null, "classique"],
  ];
}

/** Part des pixels noirs (transparents sur OLED), mesurée dans le navigateur lui-même. */
async function blackShare(page) {
  const png = (await page.screenshot()).toString("base64");
  return page.context().browser().newPage().then(async (p) => {
    const share = await p.evaluate(async (data) => {
      const img = new Image();
      img.src = `data:image/png;base64,${data}`;
      await img.decode();
      const c = document.createElement("canvas");
      c.width = img.width;
      c.height = img.height;
      const g = c.getContext("2d");
      g.drawImage(img, 0, 0);
      const px = g.getImageData(0, 0, c.width, c.height).data;
      let black = 0;
      for (let i = 0; i < px.length; i += 4) if (Math.max(px[i], px[i + 1], px[i + 2]) <= 16) black++;
      return black / (px.length / 4);
    }, png);
    await p.close();
    return share;
  });
}

(async () => {
  fs.mkdirSync(out, { recursive: true });
  const browser = await chromium.launch();
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1920, height: 1080 }, acceptDownloads: true, locale: "fr-FR" });
  const page = await context.newPage();
  const errors = [];
  const external = [];
  page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("request", (r) => !r.url().startsWith(url) && !r.url().startsWith("blob:") && !r.url().startsWith("data:") && external.push(r.url()));

  await page.goto(url);
  check(await page.locator("#login").isVisible(), "sans jeton : formulaire de connexion");
  check((await page.locator(".blip").count()) === 0, "sans jeton : aucune donnée");
  await page.goto(`${url}/#${token}`);
  await page.reload();
  await page.locator("#token").fill(token).catch(() => {});
  if (await page.locator("#login").isVisible()) await page.locator("#login button").click();
  await page.waitForFunction(() => document.querySelectorAll(".blip").length >= 10, null, { timeout: 15000 });
  await page.waitForTimeout(2500);
  check(!page.url().includes(token), "le jeton disparaît de l'adresse");
  check(await page.locator("#demo").isVisible(), "la démonstration est signalée");
  check((await page.locator(".blip").count()) === 16, "16 services sur le radar");
  check(/^\d+$/.test(await page.locator("#index").textContent()), "indice affiché");
  check((await page.locator("#todo li button").count()) >= 5, "liste des priorités");
  check((await page.locator("#feed li").count()) > 5, "flux en direct");
  await page.screenshot({ path: path.join(out, "hud.png") });
  const share = await blackShare(page);
  check(share >= 0.85, `pixels noirs : ${(share * 100).toFixed(1)} %`);

  await page.locator("#todo li button").first().click();
  check(await page.locator("#detail").isVisible(), "détail d'un service");
  await page.screenshot({ path: path.join(out, "hud-detail.png") });
  await page.keyboard.press("Escape");
  check(await page.locator("#detail").isHidden(), "Échap ferme le détail");

  await page.locator(".blip").nth(2).focus();
  await page.keyboard.press("Enter");
  check(await page.locator("#detail").isVisible(), "détail au clavier depuis le radar");
  await page.locator("#close").click();

  await page.locator('#verdicts button[data-group="clear"]').click();
  check((await page.locator(".blip:not(.dim)").count()) === 3, "filtre « en clair » : 3 points");
  await page.locator('#verdicts button[data-group="clear"]').click();

  await page.locator("#cmd").fill("aide");
  await page.keyboard.press("Enter");
  check((await page.locator("#answer").textContent()).includes("sonde"), "commande aide");
  await page.locator("#cmd").fill("sonde 127.0.0.1:8443");
  await page.keyboard.press("Enter");
  await page.waitForFunction(() => /→/.test(document.getElementById("answer").textContent), null, { timeout: 15000 });
  const probed = await page.locator("#answer").textContent();
  check(probed.includes("hybride") && probed.includes("X25519MLKEM768"), `sonde de la console elle-même : ${probed.slice(0, 90)}`);
  await page.locator("#cmd").fill("sonde example.com");
  await page.keyboard.press("Enter");
  await page.waitForFunction(() => /Échec/.test(document.getElementById("answer").textContent), null, { timeout: 15000 });
  check((await page.locator("#answer").textContent()).includes("non autorisée") || (await page.locator("#answer").textContent()).includes("résolution"), "sonde hors liste refusée");

  for (const [label, file] of [["Rapport direction", "direction.html"], ["Annexe technique", "technique.html"], ["CBOM", "cbom.json"]]) {
    const [download] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: label }).click()]);
    await download.saveAs(path.join(out, file));
    check(fs.statSync(path.join(out, file)).size > 500, `export ${label}`);
  }

  await page.locator("#light").fill("60");
  await page.locator("#light").fill("100");
  await page.locator("h2").first().click();
  await page.keyboard.press("t");
  await page.waitForTimeout(500);
  await page.screenshot({ path: path.join(out, "hud-transparent.png") });
  const clearShare = await blackShare(page);
  check(clearShare >= 0.85, `mode transparent, pixels noirs : ${(clearShare * 100).toFixed(1)} %`);
  await page.keyboard.press("t");
  await page.keyboard.press("m");
  check((await page.evaluate(() => getComputedStyle(document.getElementById("stage")).scale)) === "-1 1", "mode miroir");
  await page.keyboard.press("m");
  check(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth && document.documentElement.scrollHeight <= innerHeight), "1920×1080 sans défilement");

  const overflowing = () => page.evaluate(() => {
    const area = document.getElementById("radar").getBoundingClientRect();
    return [...document.querySelectorAll("#radar .blip text")]
      .filter((t) => t.textContent)
      .filter((t) => {
        const box = t.getBoundingClientRect();
        return box.left < area.left - 6 || box.right > area.right + 6;
      })
      .map((t) => t.textContent);
  });
  const colliding = () => page.evaluate(() => {
    const labels = [...document.querySelectorAll("#radar .blip text")].filter((t) => t.textContent);
    const boxes = labels.map((t) => [t.textContent, t.getBoundingClientRect()]);
    // Les rectangles du navigateur comptent les jambages : deux pixels de marge.
    return boxes.flatMap(([a, p], i) => boxes.slice(i + 1)
      .filter(([, q]) => Math.min(p.right, q.right) - Math.max(p.left, q.left) > 2 && Math.min(p.bottom, q.bottom) - Math.max(p.top, q.top) > 2)
      .map(([b]) => `${a}/${b}`));
  });
  for (const [name, width, height] of [["1280", 1280, 720], ["portable", 1440, 900]]) {
    await page.setViewportSize({ width, height });
    await page.waitForTimeout(600);
    check(await page.evaluate(() => document.documentElement.scrollHeight <= innerHeight && document.documentElement.scrollWidth <= innerWidth), `${width}×${height} sans défilement`);
    const outside = await overflowing();
    check(outside.length === 0, `${width}×${height} étiquettes dans le radar ${outside.join(", ")}`);
    const crossed = await colliding();
    check(crossed.length === 0, `${width}×${height} étiquettes sans chevauchement ${crossed.join(", ")}`);
    await page.screenshot({ path: path.join(out, `hud-${name}.png`) });
  }
  // DRAWS=300 pour un balayage plus large que celui de l'intégration continue.
  const draws = Number(process.env.DRAWS ?? 20);
  const dense = await context.newPage();
  let seed = 1;
  await dense.route("**/api/state*", async (route) => {
    const response = await route.fetch();
    const state = await response.json();
    state.services = lab(seed).map(([protocol, host, port, name, verdict]) =>
      ({ ...state.services[0], protocol, server: `172.19.0.${host}`, port, name, verdict }));
    await route.fulfill({ response, json: state });
  });
  for (const [width, height] of [[1920, 994], [1440, 820], [1280, 720]]) {
    await dense.setViewportSize({ width, height });
    await dense.goto(`${url}/#${token}`);
    await dense.locator("#radar .blip").nth(21).waitFor({ state: "attached" });
    const bad = [];
    for (seed = 1; seed <= draws; seed++) {
      // Un changement de taille fait redessiner : attendre le relevé suivant, puis mesurer.
      await dense.evaluate(async () => {
        const response = new Promise((done) => new PerformanceObserver((list, observer) => {
          if (list.getEntries().some((e) => e.name.includes("/api/state"))) { observer.disconnect(); done(); }
        }).observe({ entryTypes: ["resource"] }));
        await response;
        await new Promise((done) => setTimeout(done, 50));
        // Les points glissent vers leur place : mesurer sans attendre la fin du glissement.
        for (const b of document.querySelectorAll("#radar .blip")) b.style.transition = "none";
      });
      const result = await dense.evaluate(() => {
        const blips = [...document.querySelectorAll("#radar .blip")];
        const boxes = blips.map((b) => b.querySelector("text")).filter((t) => t.textContent).map((t) => t.getBoundingClientRect());
        const crossed = boxes.some((p, i) => boxes.slice(i + 1).some((q) =>
          Math.min(p.right, q.right) - Math.max(p.left, q.left) > 2 && Math.min(p.bottom, q.bottom) - Math.max(p.top, q.top) > 2));
        return { count: blips.length, unnamed: blips.length - boxes.length, crossed };
      });
      if (result.count !== 22 || result.unnamed || result.crossed) bad.push(`tirage ${seed} : ${JSON.stringify(result)}`);
    }
    check(bad.length === 0, `${width}×${height} ${draws} dispositions du laboratoire, 22 noms sans chevauchement ${bad.slice(0, 3).join(" ; ")}${bad.length > 3 ? ` (+${bad.length - 3})` : ""}`);
  }
  await dense.close();

  await page.setViewportSize({ width: 390, height: 844 });
  // Le décalage anti-marquage, forcé ici pour ne pas dépendre de l'heure à laquelle il survient.
  await page.evaluate(() => document.getElementById("stage").style.setProperty("--shift-x", "4px"));
  await page.waitForTimeout(2600);
  const spill = await page.evaluate(() => [...document.querySelectorAll("body *")]
    .filter((e) => e.getBoundingClientRect().right > innerWidth + 1)
    .map((e) => `${e.tagName}#${e.id}.${e.getAttribute("class")} ${(e.textContent || "").slice(0, 30)} → ${Math.round(e.getBoundingClientRect().right)}`));
  check(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), `téléphone sans défilement horizontal ${spill.slice(0, 4).join(" | ")}`);
  const crowded = await colliding();
  check(crowded.length === 0, `téléphone, étiquettes sans chevauchement ${crowded.join(", ")}`);
  await page.screenshot({ path: path.join(out, "hud-mobile.png"), fullPage: true });

  // La sonde refusée répond 400 : seule erreur attendue en console.
  const unexpected = errors.filter((e) => !e.includes("400") && !e.includes("401"));
  check(unexpected.length === 0, `aucune erreur JavaScript ou CSP ${unexpected.join(" | ")}`);
  check(external.length === 0, `aucune requête externe ${external.join(" ")}`);
  await browser.close();
  console.log(failures ? `${failures} échec(s)` : "Tous les contrôles passent.");
  process.exit(failures ? 1 : 0);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
