// node explore.mjs <out.png> [click text ...]: loads the interface with the fixtures,
// clicks the texts given, prints the commands called and the ones with no fixture.
import { chromium } from 'playwright-core';
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';

const [out = '/tmp/explore.png', ...clicks] = process.argv.slice(2);
const PORT = 5199;
const UI = new URL('../../../ui/', import.meta.url).pathname;
const vite = spawn(UI + 'node_modules/.bin/vite', ['--port', String(PORT), '--strictPort'], { cwd: UI, stdio: 'ignore' });
await new Promise((r) => setTimeout(r, 3500));
const browser = await chromium.launch({
  executablePath: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  headless: true,
});
const page = await browser.newPage({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1 });
page.on('console', (m) => { if (m.type() === 'error') console.log('console error:', m.text().slice(0, 240)); });
page.on('pageerror', (e) => console.log('pageerror:', String(e.stack || e).slice(0, 900)));
await page.addInitScript(readFileSync('mock-tauri.js', 'utf8'));
await page.addInitScript(`window.__catalog = ${readFileSync('catalog.json', 'utf8')};`);
await page.addInitScript(readFileSync('fixtures.js', 'utf8'));
await page.goto(`http://localhost:${PORT}/`);
await page.waitForTimeout(2000);
for (const c of clicks) {
  await page.getByText(c, { exact: false }).first().click({ timeout: 4000 }).catch((e) => console.log('click failed:', c));
  await page.waitForTimeout(1200);
}
const log = await page.evaluate(() => window.__callLog.filter(([c]) => !c.startsWith('plugin:')));
console.log('log', log.map(([c, a]) => c + ' ' + a).slice(-30).join('\n'));
console.log('unknown', await page.evaluate(() => [...window.__unknown]));
await page.screenshot({ path: out });
await browser.close();
vite.kill();
