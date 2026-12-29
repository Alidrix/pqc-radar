// Exporte chaque SVG du dossier en PNG (deux fois la taille) : node docs/schemas/render.js
const { chromium } = require("playwright");
const fs = require("fs");
const path = require("path");
(async () => {
  const browser = await chromium.launch();
  for (const file of fs.readdirSync(__dirname).filter((f) => f.endsWith(".svg")).sort()) {
    const svg = fs.readFileSync(path.join(__dirname, file), "utf8");
    const [, width, height] = svg.match(/width="(\d+)" height="(\d+)"/).map(Number);
    const page = await browser.newPage({ viewport: { width, height }, deviceScaleFactor: 2 });
    await page.setContent(`<style>body{margin:0}svg{display:block}</style>${svg}`);
    await page.screenshot({ path: path.join(__dirname, file.replace(".svg", ".png")) });
    await page.close();
  }
  await browser.close();
})();
