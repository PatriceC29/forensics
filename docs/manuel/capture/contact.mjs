// node contact.mjs: a contact sheet of ../images/*.png (to look at every capture at once).
import { chromium } from 'playwright-core';
import { readdirSync, writeFileSync } from 'node:fs';
const dir = new URL('../images/', import.meta.url).pathname;
const only = process.argv.slice(3);
const files = readdirSync(dir).filter((f) => f.endsWith('.png') && (only.length === 0 || only.some((o) => f.startsWith(o)))).sort();
const html = `<body style="margin:6px;background:#ddd;font:11px sans-serif"><div style="display:grid;grid-template-columns:repeat(4,1fr);gap:6px">${files
  .map((f) => `<div style="background:#fff;padding:3px"><div>${f}</div><img src="file://${dir}${f}" style="width:100%"></div>`)
  .join('')}</div></body>`;
const browser = await chromium.launch({ executablePath: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', headless: true });
const page = await browser.newPage({ viewport: { width: 1800, height: 1000 } });
writeFileSync('/tmp/contact.html', html);
await page.goto('file:///tmp/contact.html');
await page.waitForTimeout(1500);
await page.screenshot({ path: process.argv[2] || '/tmp/contact.png', fullPage: true });
await browser.close();
