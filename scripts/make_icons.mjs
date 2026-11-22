// PNG-Icons für die PWA aus app/static/icons/icon.svg erzeugen.
// Benötigt Node mit Playwright (nur zur Entwicklung):  node scripts/make_icons.mjs
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");

const icons = join(dirname(fileURLToPath(import.meta.url)), "..", "app", "static", "icons");
const svg = readFileSync(join(icons, "icon.svg"), "utf8");
// iOS rundet die Ecken selbst ab -> volles Quadrat für apple-touch-icon.
const square = svg.replace('rx="112"', 'rx="0"');
// Maskable: Motiv in der sicheren Zone, Hintergrund vollflächig.
const maskable = square.replace("translate(96 96) scale(13.333)", "translate(141 141) scale(9.583)");

const targets = [
  ["apple-touch-icon.png", square, 180],
  ["icon-192.png", svg, 192],
  ["icon-512.png", svg, 512],
  ["icon-maskable-512.png", maskable, 512],
];

const browser = await chromium.launch();
for (const [name, src, size] of targets) {
  const page = await browser.newPage({ viewport: { width: size, height: size } });
  const sized = src.replace("<svg ", `<svg width="${size}" height="${size}" `);
  await page.setContent(`<html><body style="margin:0;background:transparent">${sized}</body></html>`);
  await page.locator("svg").screenshot({ path: join(icons, name), omitBackground: true });
  await page.close();
  console.log("geschrieben:", name);
}
await browser.close();
