// node shots.mjs [scene ...]: renders the manual's scenes into ../images/ (all when none is named).
// The interface is the real one (Vite dev server), the backend an invention (mock-tauri.js, fixtures.js).
import { chromium } from 'playwright-core';
import { spawn } from 'node:child_process';
import { readFileSync, mkdirSync } from 'node:fs';
import { scenes } from './scenes.mjs';

const only = process.argv.slice(2);
const PORT = 5199;
const UI = new URL('../../../ui/', import.meta.url).pathname;
const OUT = new URL('../images/', import.meta.url).pathname;
mkdirSync(OUT, { recursive: true });
const vite = spawn(UI + 'node_modules/.bin/vite', ['--port', String(PORT), '--strictPort'], { cwd: UI, stdio: 'ignore' });
await new Promise((r) => setTimeout(r, 3500));
const browser = await chromium.launch({
  executablePath: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  headless: true,
});
const mock = readFileSync('mock-tauri.js', 'utf8');
const catalog = `window.__catalog = ${readFileSync('catalog.json', 'utf8')}; window.__carvingTypes = ${JSON.stringify(readFileSync('carving-types.json', 'utf8'))};`;
const fixtures = readFileSync('fixtures.js', 'utf8');

for (const scene of scenes) {
  if (only.length && !only.includes(scene.name)) continue;
  const page = await browser.newPage({ viewport: scene.viewport || { width: 1440, height: 900 }, deviceScaleFactor: 2 });
  page.on('pageerror', (e) => console.log(`[${scene.name}] pageerror:`, String(e.stack || e).slice(0, 500)));
  await page.addInitScript(mock);
  await page.addInitScript(catalog);
  await page.addInitScript(fixtures);
  if (scene.fixtures) await page.addInitScript(scene.fixtures);
  await page.goto(`http://localhost:${PORT}/`);
  await page.waitForTimeout(1800);
  const menu = async (id) => { await page.evaluate((i) => window.__emit('menu://action', i), id); await page.waitForTimeout(900); };
  const click = async (text, opts = {}) => {
    await page.getByText(text, { exact: opts.exact ?? false }).nth(opts.nth ?? 0).click({ timeout: 4000 })
      .catch(() => console.log(`[${scene.name}] click failed: ${text}`));
    await page.waitForTimeout(opts.wait ?? 900);
  };
  // An extra picture of the scene: the whole window, or a `clip` of it (a zoom on one element:
  // `clip` is a locator, or a rectangle, grown by `pad` pixels).
  const save = async (name, opts = {}) => {
    let clip = opts.clip;
    if (clip && typeof clip.boundingBox === 'function') {
      const box = await clip.boundingBox();
      const pad = opts.pad ?? 8;
      clip = { x: Math.max(0, box.x - pad), y: Math.max(0, box.y - pad), width: box.width + 2 * pad, height: box.height + 2 * pad };
    }
    await page.screenshot({ path: `${OUT}${name}.png`, clip });
    console.log(`[${scene.name}] saved ${name}`);
  };
  // Numbered marks over elements (a red outline and a badge), for a legend in the text:
  // `items` are `{ el: locator, n: 1, at: 'tl' | 'tr' | 'bl' | 'br' | 'top' | 'bottom', outline: true, dx: 0 }`.
  const mark = async (items) => {
    const boxes = [];
    for (const it of items) {
      const box = await it.el.boundingBox().catch(() => null);
      if (box) boxes.push({ ...box, n: it.n, at: it.at || 'tl', outline: it.outline !== false, dx: it.dx || 0 });
      else console.log(`[${scene.name}] nothing to mark for ${it.n}`);
    }
    await page.evaluate((list) => {
      const layer = document.createElement('div');
      layer.id = '__marks';
      layer.style.cssText = 'position:fixed;inset:0;pointer-events:none;z-index:2147483647';
      for (const b of list) {
        if (b.outline) {
          const o = document.createElement('div');
          o.style.cssText = `position:absolute;left:${b.x - 2}px;top:${b.y - 2}px;width:${b.width + 4}px;height:${b.height + 4}px;border:2px solid #e11d48;border-radius:5px;box-shadow:0 0 0 2px rgba(255,255,255,.6)`;
          layer.appendChild(o);
        }
        const d = document.createElement('div');
        const cx = b.at.includes('r') ? b.x + b.width : b.at === 'top' || b.at === 'bottom' ? b.x + b.width / 2 : b.x;
        const cy = b.at.includes('b') ? b.y + b.height : b.at === 'bottom' ? b.y + b.height + 14 : b.at === 'top' ? b.y - 14 : b.y;
        d.textContent = String(b.n);
        d.style.cssText = `position:absolute;left:${cx - 11 + b.dx}px;top:${cy - 11}px;width:22px;height:22px;border-radius:50%;background:#e11d48;color:#fff;font:700 13px/22px -apple-system,sans-serif;text-align:center;border:2px solid #fff;box-shadow:0 1px 4px rgba(0,0,0,.4)`;
        layer.appendChild(d);
      }
      document.body.appendChild(layer);
    }, boxes);
  };
  try {
    await scene.run({ page, menu, click, save, mark });
  } catch (e) {
    console.log(`[${scene.name}] failed:`, String(e).slice(0, 200));
  }
  const unknown = await page.evaluate(() => [...window.__unknown]).catch(() => []);
  if (unknown.length) console.log(`[${scene.name}] no fixture:`, unknown.join(', '));
  if (!scene.noDefault) await page.screenshot({ path: `${OUT}${scene.name}.png` });
  console.log(`[${scene.name}] ok`);
  await page.close();
}
await browser.close();
vite.kill();
