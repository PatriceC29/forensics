// node build-pdf.mjs: ../manuel.html -> ../Forensics-manuel-utilisateur.pdf (A4, headers and page numbers).
import { chromium } from 'playwright-core';

const html = new URL('../manuel.html', import.meta.url).pathname;
const out = new URL('../Forensics-manuel-utilisateur.pdf', import.meta.url).pathname;
const browser = await chromium.launch({
  executablePath: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  headless: true,
});
const page = await browser.newPage();
await page.goto('file://' + html, { waitUntil: 'load' });
await page.waitForTimeout(800);
await page.pdf({
  path: out,
  format: 'A4',
  printBackground: true,
  displayHeaderFooter: true,
  headerTemplate: '<div style="font-size:8px;width:100%;padding:0 16mm;color:#777;text-align:right">Forensics — Manuel d\'utilisation</div>',
  footerTemplate: '<div style="font-size:8px;width:100%;padding:0 16mm;color:#777;text-align:center"><span class="pageNumber"></span> / <span class="totalPages"></span></div>',
  margin: { top: '18mm', bottom: '18mm', left: '16mm', right: '16mm' },
});
await browser.close();
console.log('written', out);
