// Each scene: a name (the image's), optional fixtures to add, and the steps that bring the interface to it.
const noCase = `window.__fixtures.get_current_case = null; window.__fixtures.list_case_sources = [];`;

export const scenes = [
  { name: '01-sans-cas', fixtures: noCase, run: async () => {} },
  {
    name: '02-fenetre-principale',
    run: async ({ page, click }) => {
      await click('Partition 2');
      // the tree on the left: open the folders down to Documents
      await page.getByText('Users', { exact: true }).first().click();
      await page.waitForTimeout(600);
      for (const name of ['Camille', 'Documents']) {
        await page.locator('table, [role=grid], .fs-table').getByText(name, { exact: true }).first().dblclick({ timeout: 4000 }).catch(() => console.log('dblclick failed', name));
        await page.waitForTimeout(800);
      }
      await page.getByText('Rapport-annuel.docx', { exact: true }).first().click().catch(() => console.log('no file'));
      await page.waitForTimeout(600);
      await page.getByRole('button', { name: 'Aperçu' }).click().catch(() => console.log('no preview tab'));
      await page.waitForTimeout(1200);
    },
  },
  { name: '03-nouveau-cas', fixtures: noCase, run: async ({ menu }) => menu('menu-new-case') },
  { name: '04-reglages', run: async ({ menu }) => menu('menu-open-settings') },
  { name: '05-journal', run: async ({ menu }) => menu('menu-open-journal') },
  { name: '06-bases-de-hashs', run: async ({ menu }) => menu('menu-hash-databases') },
  { name: '07-marqueurs', run: async ({ menu }) => menu('menu-manage-tags') },
  { name: '08-secrets-du-cas', run: async ({ menu }) => menu('menu-manage-case-secrets') },
  { name: '09-hotes', run: async ({ menu }) => menu('menu-manage-hosts') },
  { name: '10-a-propos', run: async ({ menu }) => menu('menu-about') },
  { name: '11-carving', run: async ({ menu }) => menu('menu-carving') },
  { name: '12-ajouter-un-disque', run: async ({ menu }) => menu('menu-add-device') },
];

// --- the volume's scenes: the same walk down to a folder, then something of its own ---
async function openDocuments({ page, click }) {
  await click('Partition 2');
  await page.getByText('Users', { exact: true }).first().click();
  await page.waitForTimeout(600);
  for (const name of ['Camille', 'Documents']) {
    await page.locator('table, [role=grid], .fs-table').getByText(name, { exact: true }).first().dblclick({ timeout: 4000 }).catch(() => console.log('dblclick failed', name));
    await page.waitForTimeout(800);
  }
}
async function tab(page, name) {
  await page.getByRole('button', { name }).click().catch(() => console.log('no tab', name));
  await page.waitForTimeout(1000);
}
scenes.push(
  { name: '13-contenu-hexadecimal', run: async (c) => { await openDocuments(c); await c.page.getByText('Notes-perso.txt', { exact: true }).first().click(); await c.page.waitForTimeout(600); await tab(c.page, 'Hexadécimal'); } },
  { name: '14-contenu-texte', run: async (c) => { await openDocuments(c); await c.page.getByText('Notes-perso.txt', { exact: true }).first().click(); await c.page.waitForTimeout(600); await tab(c.page, 'Texte'); } },
  { name: '15-details-fichier', run: async (c) => { await openDocuments(c); await c.page.getByText('Rapport-annuel.docx', { exact: true }).first().click(); await c.page.waitForTimeout(600); await tab(c.page, 'Détails'); } },
  { name: '16-metadonnees-fichier', run: async (c) => { await openDocuments(c); await c.page.getByText('Rapport-annuel.docx', { exact: true }).first().click(); await c.page.waitForTimeout(600); await tab(c.page, 'Métadonnées'); } },
  { name: '17-details-volume', run: async ({ page, click }) => { await click('Partition 2'); await tab(page, 'Détails'); } },
  { name: '19-ouvrir-un-cas', run: async ({ menu }) => menu('menu-open-case') },
  { name: '20-traitement-types', noDefault: true, run: async (c) => { await goTo(c, ['Camille']); await c.menu('menu-identify-file-types'); await c.page.waitForTimeout(700); await c.save('20-traitement-types', { clip: c.page.locator('.modal').last(), pad: 16 }); } },
  { name: '21-traitement-hash', noDefault: true, run: async (c) => { await goTo(c, ['Camille']); await c.menu('menu-hash-files'); await c.page.waitForTimeout(700); await c.save('21-traitement-hash', { clip: c.page.locator('.modal').last(), pad: 16 }); } },
  { name: '22-recherche-simple', run: async ({ menu }) => menu('menu-raw-search') },
  { name: '23-recherche-avancee', run: async ({ menu }) => menu('menu-text-search') },
  { name: '24-extraction', run: async ({ menu }) => menu('menu-extract-files') },
  { name: '25-creer-une-image', run: async ({ menu, click }) => { await menu('menu-create-image'); await click('Clé USB', { exact: true }); } },
  { name: '26-retrouver-partitions', run: async ({ click, menu }) => { await click('Disque-PC-demo.E01', { exact: true }); await menu('menu-recover-partitions'); } },
);

// ---- The toolbar beside the breadcrumb, and what it does ----
const btn = (page, name) => page.getByRole('button', { name, exact: true });
async function goTo(c, names) {
  await c.click('Partition 2');
  await c.page.getByText('Users', { exact: true }).first().click();
  await c.page.waitForTimeout(600);
  for (const name of names) {
    await c.page.locator('table, [role=grid], .fs-table').getByText(name, { exact: true }).first().dblclick({ timeout: 4000 }).catch(() => console.log('dblclick failed', name));
    await c.page.waitForTimeout(800);
  }
}
scenes.push(
  {
    name: '30-barre-de-boutons',
    noDefault: true,
    run: async (c) => {
      await goTo(c, ['Camille', 'Documents']);
      const { page } = c;
      await c.mark([
        { el: btn(page, 'Vue récursive'), n: 1, at: 'bottom' },
        { el: btn(page, 'Sans incorporés'), n: 2, at: 'bottom' },
        { el: btn(page, 'Fichiers seulement'), n: 3, at: 'bottom' },
        { el: btn(page, 'Table'), n: 4, at: 'bottom' },
        { el: btn(page, 'Miniatures'), n: 5, at: 'bottom' },
      ]);
      await c.save('30-barre-de-boutons', { clip: { x: 266, y: 25, width: 1174, height: 95 } });
    },
  },
  {
    name: '31-vue-recursive',
    noDefault: true,
    run: async (c) => {
      await goTo(c, ['Camille']);
      const { page } = c;
      await btn(page, 'Vue récursive').click();
      await page.waitForTimeout(1500);
      await c.mark([{ el: btn(page, 'Vue récursive'), n: 1, at: 'bottom' }, { el: page.getByText('Dossier', { exact: true }).first(), n: 2, at: 'top' }]);
      await c.save('31-vue-recursive', { clip: { x: 266, y: 30, width: 1174, height: 320 } });
    },
  },
  {
    name: '32-recursive-fichiers-seulement',
    noDefault: true,
    run: async (c) => {
      await goTo(c, ['Camille']);
      const { page } = c;
      await btn(page, 'Vue récursive').click();
      await page.waitForTimeout(1200);
      await btn(page, 'Fichiers seulement').click();
      await page.waitForTimeout(1200);
      await c.mark([{ el: btn(page, 'Vue récursive'), n: 1, at: 'bottom' }, { el: btn(page, 'Fichiers seulement'), n: 2, at: 'bottom' }]);
      await c.save('32-recursive-fichiers-seulement', { clip: { x: 266, y: 30, width: 1174, height: 320 } });
    },
  },
  {
    name: '33-miniatures',
    noDefault: true,
    run: async (c) => {
      await goTo(c, ['Camille', 'Images']);
      const { page } = c;
      await btn(page, 'Miniatures').click();
      await page.waitForTimeout(1800);
      await c.mark([{ el: btn(page, 'Miniatures'), n: 1, at: 'bottom' }, { el: btn(page, 'Table'), n: 2, at: 'bottom' }]);
      await c.save('33-miniatures', { clip: { x: 266, y: 30, width: 1174, height: 320 } });
    },
  },
);

// --- the Artefacts tab ---
async function artifacts(c, name) {
  await c.page.getByRole('button', { name: 'Artefacts', exact: true }).first().click();
  await c.page.waitForTimeout(800);
  await c.page.getByText(name, { exact: false }).first().click();
  await c.page.waitForTimeout(1000);
}
scenes.push(
  {
    name: '34-artefacts-prefetch',
    noDefault: true,
    run: async (c) => {
      const { page } = c;
      await artifacts(c, 'Fichiers Prefetch');
      await page.getByText('WINWORD.EXE', { exact: true }).first().click();
      await page.waitForTimeout(1000);
      await c.mark([
        { el: page.getByRole('button', { name: 'Artefacts', exact: true }).first(), n: 1, at: 'bottom' },
        { el: page.getByText('Fichiers Prefetch', { exact: false }).first(), n: 2, at: 'br' },
        { el: page.getByPlaceholder('Filtrer…'), n: 3, at: 'bottom' },
        { el: page.getByText('Application', { exact: true }).first(), n: 4, at: 'bottom' },
        { el: page.getByRole('button', { name: 'Détails', exact: true }).first(), n: 5, at: 'top' },
      ]);
      await c.save('34-artefacts-prefetch');
    },
  },
  {
    name: '35-artefacts-peripheriques',
    noDefault: true,
    run: async (c) => {
      await artifacts(c, 'Périphériques connectés');
      await c.page.getByText('Galaxy A52', { exact: true }).first().click();
      await c.page.waitForTimeout(1000);
      await c.save('35-artefacts-peripheriques');
    },
  },
);

// --- menus, popups, small dialogs on the file list ---
scenes.push(
  {
    name: '36-filtre-de-colonne',
    noDefault: true,
    run: async (c) => {
      await goTo(c, ['Camille', 'Documents']);
      await c.page.locator('button.fs-col-filter').nth(1).click();
      await c.page.waitForTimeout(800);
      await c.mark([{ el: c.page.locator('button.fs-col-filter').nth(1), n: 1, at: 'top' }, { el: c.page.locator('.fs-filter'), n: 2, at: 'tr' }]);
      await c.save('36-filtre-de-colonne', { clip: { x: 266, y: 30, width: 900, height: 400 } });
    },
  },
  {
    name: '37-menu-contextuel',
    noDefault: true,
    run: async (c) => {
      await goTo(c, ['Camille', 'Documents']);
      await c.page.getByText('Rapport-annuel.docx', { exact: true }).first().click({ button: 'right' });
      await c.page.waitForTimeout(800);
      await c.save('37-menu-contextuel', { clip: { x: 266, y: 30, width: 900, height: 700 } });
    },
  },
);

async function ctx(c, item) {
  await goTo(c, ['Camille', 'Documents']);
  await c.page.getByText('Rapport-annuel.docx', { exact: true }).first().click({ button: 'right' });
  await c.page.waitForTimeout(600);
  await c.page.locator('.context-menu, [role=menu]').getByText(item, { exact: true }).first().click();
  await c.page.waitForTimeout(1000);
}
scenes.push(
  { name: '38-etiqueter', noDefault: true, run: async (c) => { await ctx(c, 'Marqueurs'); await c.save('38-etiqueter', { clip: c.page.locator('.modal').last(), pad: 16 }); } },
  { name: '39-exporter-la-liste', noDefault: true, run: async (c) => { await ctx(c, 'Exporter la liste'); await c.save('39-exporter-la-liste', { clip: c.page.locator('.modal').last(), pad: 16 }); } },
  { name: '40-notes', noDefault: true, run: async (c) => { await ctx(c, 'Notes'); await c.save('40-notes', { clip: c.page.locator('.modal').last(), pad: 16 }); } },
);

scenes.push({
  name: '41-progression-hash',
  noDefault: true,
  run: async (c) => {
    await goTo(c, ['Camille']);
    await c.menu('menu-hash-files');
    await c.page.waitForTimeout(800);
    console.log('labels', await c.page.locator('.modal label').allInnerTexts());
    await c.page.locator('.modal tbody tr').filter({ hasText: 'Partition 2' }).locator('input').check();
    await c.page.getByRole('button', { name: 'Lancer', exact: true }).click();
    await c.page.waitForTimeout(600);
    await c.page.evaluate(() => {
      window.__emit('treatment://phase', { jobId: 7001, phase: 'listing', sourceIndex: 0, sourceCount: 1, files: null });
      window.__emit('treatment://progress', {
        jobId: 7001, filesDone: 21480, filesTotal: 58214, bytesDone: 19.6e9, bytesTotal: 54.4e9, sourceIndex: 0, sourceCount: 1, hits: null,
        current: [
          { path: '/Users/Camille/Images/Video-vacances.mp4', done: 612e6, total: 1.4e9, elapsedMs: 9200, items: 0, phase: '', phaseDone: 0, phaseTotal: 0 },
          { path: '/Users/Camille/Téléchargements/archive-2026.zip', done: 88e6, total: 310e6, elapsedMs: 3100, items: 0, phase: '', phaseDone: 0, phaseTotal: 0 },
        ],
      });
    });
    await c.page.waitForTimeout(900);
    await c.save('41-progression-hash', { clip: c.page.locator('.modal').last(), pad: 16 });
  },
});

scenes.push(
  {
    name: '43-arbre-artefacts',
    noDefault: true,
    run: async (c) => {
      await c.page.getByRole('button', { name: 'Artefacts', exact: true }).first().click();
      await c.page.waitForTimeout(800);
      await c.save('43-arbre-artefacts', { clip: { x: 0, y: 0, width: 400, height: 620 } });
    },
  },
  {
    name: '44-messagerie-conversation',
    noDefault: true,
    run: async (c) => {
      await artifacts(c, 'Léa');
      await c.page.getByText('Parfait, merci', { exact: false }).first().click();
      await c.page.waitForTimeout(900);
      await c.save('44-messagerie-conversation');
    },
  },
  {
    name: '45-messagerie-conversations',
    noDefault: true,
    run: async (c) => {
      await c.page.getByRole('button', { name: 'Artefacts', exact: true }).first().click();
      await c.page.waitForTimeout(600);
      await c.page.getByText('Conversations', { exact: false }).first().click();
      await c.page.waitForTimeout(900);
      await c.save('45-messagerie-conversations');
    },
  },
);

scenes.push({
  name: '46-vue-des-marqueurs',
  noDefault: true,
  run: async (c) => {
    await c.page.getByRole('button', { name: 'Artefacts', exact: true }).first().click();
    await c.page.waitForTimeout(600);
    await c.page.locator('.tag-chip, .tree').getByText('Pertinent', { exact: true }).first().click();
    await c.page.waitForTimeout(1000);
    await c.page.getByText('WINWORD.EXE', { exact: true }).first().click().catch(() => {});
    await c.page.waitForTimeout(900);
    await c.save('46-vue-des-marqueurs');
  },
});

scenes.push(
  {
    name: '47-mail-boite',
    noDefault: true,
    run: async (c) => {
      await artifacts(c, 'Courrier entrant');
      await c.save('47-mail-boite');
    },
  },
  {
    name: '48-mail-message',
    noDefault: true,
    run: async (c) => {
      await artifacts(c, 'Courrier entrant');
      await c.page.getByText('Compte rendu de la réunion du 12 octobre', { exact: true }).first().click();
      await c.page.waitForTimeout(2500);
      await c.save('48-mail-message');
    },
  },
);

async function dump(c, label) {
  console.log(label, 'buttons:', JSON.stringify(await c.page.locator('.modal button').allInnerTexts()));
}
scenes.push(
  {
    name: '49-mail-pieces-jointes',
    noDefault: true,
    run: async (c) => {
      await artifacts(c, 'Courrier entrant');
      await c.page.getByText('Compte rendu de la réunion du 12 octobre', { exact: true }).first().click();
      await c.page.waitForTimeout(1500);
      await c.page.getByRole('button', { name: /^Pièces jointes/ }).click();
      await c.page.waitForTimeout(800);
      await c.save('49-mail-pieces-jointes');
    },
  },
  { name: '50-probe', noDefault: true, run: async () => {} },
  ...['Cas', 'Dossiers', 'Traitements'].map((tabName, k) => ({
    name: `65-reglages-${tabName.toLowerCase()}`,
    noDefault: true,
    run: async (c) => { await c.menu('menu-open-settings'); await c.page.waitForTimeout(500); await c.page.locator('.modal').getByRole('tab', { name: tabName, exact: true }).click(); await c.page.waitForTimeout(700); await c.save(`65-reglages-${tabName.toLowerCase()}`, { clip: c.page.locator('.modal').last(), pad: 16 }); },
  })),
  { name: '68-nouvelle-base-de-hashs', noDefault: true, run: async (c) => { await c.menu('menu-hash-databases'); await c.page.waitForTimeout(500); await c.page.getByRole('button', { name: 'Nouvelle base', exact: true }).click(); await c.page.waitForTimeout(700); await c.save('68-nouvelle-base-de-hashs', { clip: c.page.locator('.modal').last(), pad: 16 }); } },
  { name: '71-nouveau-cas-rempli', fixtures: noCase, noDefault: true, run: async (c) => { await c.menu('menu-new-case'); await c.page.waitForTimeout(600); const ins = c.page.locator('.modal input[type=text], .modal input:not([type])'); const n = await ins.count(); const vals = ['Affaire démo 2026', 'AFF-2026-DEMO', 'C. Martin', 'Service démo', 'Dossier de démonstration']; for (let i = 0; i < Math.min(n, vals.length); i++) await ins.nth(i).fill(vals[i]).catch(() => {}); await c.page.waitForTimeout(400); await c.save('71-nouveau-cas-rempli', { clip: c.page.locator('.modal').last(), pad: 16 }); } },
);
async function treatmentDialog(c, id, name) {
  await goTo(c, ['Camille']);
  await c.menu(id);
  await c.page.waitForTimeout(900);
  await c.save(name, { clip: c.page.locator('.modal').last(), pad: 16 });
}
for (const [n, id] of [
  ['51-indexer-le-contenu', 'menu-index-content'], ['52-empreintes-perceptuelles', 'menu-perceptual-hash'], ['53-inclure-les-archives', 'menu-include-archives'],
  ['54-miniatures-traitement', 'menu-generate-thumbnails'], ['55-traitement-mail', 'menu-mail-artifacts'], ['56-traitement-messageries', 'menu-messengers'],
  ['57-inclure-les-incorpores', 'menu-include-embedded'], ['58-comparaison-de-hashs', 'menu-compare-hashes'], ['59-comparaison-perceptuelle', 'menu-compare-perceptual'],
  ['60-artefacts-windows-traitement', 'menu-windows-artifacts'], ['61-artefacts-navigateurs', 'menu-browser-artifacts'], ['62-extractions-mobiles', 'menu-phone'],
  ['63-artefacts-macos', 'menu-macos-artifacts'], ['64-artefacts-memoire', 'menu-memory-artifacts'],
]) scenes.push({ name: n, noDefault: true, run: (c) => treatmentDialog(c, id, n) });

scenes.push({
  name: '72-lecteur-media',
  noDefault: true,
  run: async (c) => {
    await goTo(c, ['Camille', 'Téléchargements']);
    await c.page.getByText('Video-vacances.mp4', { exact: true }).first().click();
    await c.page.waitForTimeout(800);
    await c.page.getByRole('button', { name: 'Aperçu', exact: true }).click();
    await c.page.waitForTimeout(1200);
    await c.page.getByRole('button', { name: /Lecteur/ }).first().click();
    await c.page.waitForTimeout(2500);
    await c.save('72-lecteur-media');
  },
});

scenes.push({
  name: '73-carving-progression',
  noDefault: true,
  run: async (c) => {
    await goTo(c, ['Camille']);
    await c.menu('menu-carving');
    await c.page.waitForTimeout(800);
    console.log('buttons', JSON.stringify(await c.page.locator('.modal button').allInnerTexts()));
    await c.page.locator('.modal tbody tr').filter({ hasText: 'Partition 2' }).locator('input').check().catch(() => console.log('no row'));
    await c.page.waitForTimeout(300);
    await c.page.locator('.modal').getByRole('button', { name: /Lancer|Chercher|Démarrer/ }).first().click();
    await c.page.waitForTimeout(600);
    await c.page.evaluate(() => window.__emit('carving://progress', { jobId: 7002, phase: 'searching', done: 41.2e9, total: 119.1e9, found: 1284 }));
    await c.page.waitForTimeout(800);
    await c.save('73-carving-progression', { clip: c.page.locator('.modal').last(), pad: 16 });
  },
});

scenes.push(
  {
    name: '74-barre-d-etat',
    noDefault: true,
    run: async (c) => {
      const { page } = c;
      await c.mark([
        { el: page.getByText('1 source · 120.00 Go de preuves'), n: 1, at: 'top' },
        { el: page.getByText('0 fichier', { exact: true }), n: 2, at: 'top' },
        { el: page.getByText('Cas : 4.00 Mo'), n: 3, at: 'top' },
        { el: page.getByText('Index : rien à indexer'), n: 4, at: 'top' },
        { el: page.getByText('Mémoire : 412.00 Mo'), n: 5, at: 'top' },
      ]);
      await c.save('74-barre-d-etat', { clip: { x: 0, y: 840, width: 1440, height: 60 } });
    },
  },
  {
    name: '75-arbre-des-sources',
    noDefault: true,
    run: async (c) => {
      const { page } = c;
      await c.click('Partition 2');
      await page.waitForTimeout(800);
      await c.mark([
        { el: page.getByText('AFF-2026-DEMO', { exact: true }).first(), n: 1, at: 'tr' },
        { el: page.getByText('Poste-01 (démo)', { exact: true }), n: 2, at: 'tr' },
        { el: page.getByText('Disque-PC-demo.E01', { exact: true }), n: 3, at: 'tr' },
        { el: page.getByText('Partition 2 – NTFS'), n: 4, at: 'tr' },
        { el: page.getByRole('button', { name: 'Sources', exact: true }).first(), n: 5, at: 'top' },
      ]);
      await c.save('75-arbre-des-sources', { clip: { x: 0, y: 0, width: 270, height: 330 } });
    },
  },
);

// --- the Timeline ---
async function timeline({ page }) {
  await page.getByRole('button', { name: 'Timeline', exact: true }).click();
  await page.waitForTimeout(1000);
}
scenes.push(
  {
    name: '76-timeline',
    noDefault: true,
    run: async (c) => {
      const { page } = c;
      await timeline(c);
      await page.locator('.timeline-mode').nth(1).click();
      await page.waitForTimeout(700);
      await page.locator('.timeline-list tr.directory-browser-row').nth(3).click();
      await page.waitForTimeout(500);
      await c.mark([
        { el: page.locator('.timeline-panel'), n: 1, at: 'tr' },
        { el: page.locator('.timeline-toolbar input').first(), n: 2, at: 'bl' },
        { el: page.locator('.timeline-mode').nth(1), n: 3, at: 'br' },
        { el: page.locator('.timeline-top .timeline-chart'), n: 4, at: 'tr' },
        { el: page.locator('.timeline-range'), n: 5, at: 'tl' },
        { el: page.locator('.timeline-details'), n: 6, at: 'tl' },
      ]);
      await c.save('76-timeline');
    },
  },
  {
    name: '77-timeline-pistes',
    noDefault: true,
    run: async (c) => {
      const { page } = c;
      await timeline(c);
      await page.locator('.timeline-mode').nth(2).click();
      await page.waitForTimeout(600);
      await page.locator('.timeline-list tr.directory-browser-row').nth(3).click();
      await page.getByRole('button', { name: 'Contexte', exact: true }).click();
      await page.waitForTimeout(500);
      await page.getByRole('button', { name: '± 24 h' }).click();
      await page.waitForTimeout(700);
      await c.mark([
        { el: page.locator('.timeline-top .timeline-chart'), n: 1, at: 'tl' },
        { el: page.locator('.timeline-context'), n: 2, at: 'tr' },
      ]);
      await c.save('77-timeline-pistes');
    },
  },
  {
    name: '78-timeline-autour',
    noDefault: true,
    run: async (c) => {
      const { page } = c;
      await openDocuments(c);
      await page.locator('.filesystem-browser tr.directory-browser-row').nth(2).click({ button: 'right' });
      await page.waitForTimeout(300);
      await page.getByText('Afficher dans la Timeline').click();
      await page.waitForTimeout(700);
      await c.save('78-timeline-autour', { clip: page.locator('.modal').last(), pad: 16 });
    },
  },
);

// --- a clock that was wrong: an invented phone, its battery dead on 14 June, right again on 18 June ---
const wrongClock = `(() => {
  const F = window.__fixtures;
  const at = (text) => Date.parse(text.replace(' ', 'T') + 'Z') / 1000;
  const text = (ts) => new Date(ts * 1000).toISOString().slice(0, 19).replace('T', ' ');
  const phone = structuredClone(F.list_case_sources);
  Object.assign(phone[0], { displayName: 'iPhone-demo.zip', backendKind: 'local_file', originPath: '/Cas/Demo/Images/iPhone-demo.zip' });
  F.list_case_sources = phone.slice(0, 1);
  const LATE = 4 * 86400 + 3 * 3600 + 1112;
  F.get_clock_doubts = [{ sourceId: 1, start: at('2026-06-14 08:12:05'), end: at('2026-06-14 19:40:31'), correction: LATE, twice: at('2026-06-14 10:17:40') }];
  const change = (id, event, columns) => ({ id, sourceId: 1, kind: 'ios.clock_changes', occurred: columns.clock_before ?? columns.clock_after, title: event,
    user: null, originFileId: 900, originPath: '/private/var/db/diagnostics/timesync/000000000000000a.timesync', originAddress: 'zip:900', originLocator: 'offset ' + id * 32,
    data: { event, boot_session: '7E1D4C52-0A6B-4F3E-9C1D-2B8A5F60D713', ...columns }, tags: [] });
  const changes = [
    change(1, 'clock lost at start', { clock_before: '2026-06-14 08:17:40', clock_after: '1970-01-01 00:02:41', doubtful_until: '1970-01-01 00:02:55', clock_correction: at('2026-06-14 08:12:05') - 175 + LATE }),
    change(2, 'clock set to the last time known', { clock_before: '1970-01-01 00:02:55', clock_after: '2026-06-14 08:12:05', clock_shift: at('2026-06-14 08:12:05') - 175, doubtful_until: '2026-06-14 19:40:31', clock_correction: LATE, given_twice_until: '2026-06-14 10:17:40' }),
    change(3, 'clock corrected', { clock_before: '2026-06-14 19:40:31', clock_after: text(at('2026-06-14 19:40:31') + LATE), clock_shift: LATE }),
  ];
  const counts = F.get_windows_artifact_counts, query = F.query_windows_artifacts, one = F.get_windows_artifact_row;
  F.get_windows_artifact_counts = { ...counts, 'ios.clock_changes': 3 };
  F.get_source_artifact_counts = ({ prefix }) => (prefix === 'ios' ? [{ sourceId: 1, kind: 'ios.clock_changes', count: 3 }] : []);
  F.query_windows_artifacts = (a) => (a.kind === 'ios.clock_changes' ? { rows: changes, matched: 3, total: 3, state: '' } : query(a));
  F.get_windows_artifact_row = (a) => changes.find((r) => r.id === a.id) || one(a);
  // What the phone noted of its lock and its screen, before, during and after.
  const events = [];
  let id = 0;
  const state = (stream, value, from, to) => {
    for (const [column, ts] of [['start', from], ['end', to]])
      events.push({ key: { eventType: 'ios.knowledgec.' + column, rowId: ++id, local: false, ts, ns: 0 }, id: String(id), utc: ts, fall: null,
        family: 'artifact', category: 'system', sourceId: 1, user: '', title: stream, detail: value, path: '/private/var/mobile/Library/CoreDuet/Knowledge/knowledgeC.db',
        fileId: 901, address: null, locator: 'ZOBJECT ' + id, raw: text(ts), precision: 'second', deleted: false, isDir: false, tags: [], gone: false });
  };
  for (let day = 9; day < 24; day++) {
    if (day > 14 && day < 18) continue;
    for (let n = 0; n < 5; n++) {
      const from = at('2026-06-' + String(day).padStart(2, '0') + ' ' + ['05:41:12', '09:03:44', '12:17:08', '16:52:30', '18:59:16'][n]) + n * 37;
      state('/display/isBacklit', 'screen lit', from - 2, from + 181);
      state('/device/isLocked', 'unlocked', from, from + 180);
      state('/device/isLocked', 'locked', from + 180, from + 5400);
    }
  }
  events.sort((a, b) => a.utc - b.utc);
  const chart = F.get_timeline_chart, take = (q) => events.filter((e) => e.utc >= q.start && e.utc < q.end);
  F.get_timeline_bounds = () => [events[0].utc, events[events.length - 1].utc + 1];
  F.get_timeline_page = ({ query, desc, offset, limit }) => {
    const all = take(query);
    if (desc) all.reverse();
    return { revision: 1, total: all.length, rows: all.slice(offset, offset + limit) };
  };
  F.get_timeline_counts = ({ query }) => ['start', 'end'].map((c) => ({ sourceId: 1, eventType: 'ios.knowledgec.' + c, category: 'system', user: '', count: take(query).filter((e) => e.key.eventType.endsWith(c)).length }));
  F.get_timeline_position = ({ query, desc, event }) => {
    const i = take(query).findIndex((e) => e.key.rowId === event.rowId);
    return i < 0 ? null : desc ? take(query).length - 1 - i : i;
  };
  F.get_timeline_chart = (a) => {
    const all = take(a.query), empty = chart({ ...a, query: { ...a.query, eventTypes: [] } });
    const counts = Array(empty.bounds.length - 1).fill(0);
    for (const e of all) counts[empty.bounds.findIndex((b, i) => e.utc >= b && e.utc < empty.bounds[i + 1])]++;
    return { ...empty, total: all.length, series: [{ key: a.by === 'category' ? 'system' : a.by === 'source' ? '1' : '', counts }] };
  };
  F.get_timeline_state = (_, s) => ({ prepared: true, revision: 1, jobId: null, sizeBytes: 1, parts: [{ sourceId: 1, family: 'artifact', state: 'ready', rows: 1, events: 1, odd: 0, undated: 0, builtOn: null }] });
})();`;
scenes.push(
  {
    name: '79-timeline-horloge',
    noDefault: true,
    fixtures: wrongClock,
    run: async (c) => {
      const { page } = c;
      await timeline(c);
      const bar = await page.locator('.timeline-doubt rect').first().boundingBox();
      await page.mouse.click(bar.x + bar.width / 2, bar.y + 60);
      await page.waitForTimeout(700);
      await page.locator('.timeline-list tr.directory-browser-row').nth(4).click();
      await page.waitForTimeout(600);
      await c.mark([
        { el: page.locator('.timeline-doubt rect').first(), n: 1, at: 'tr' },
        { el: page.locator('.timeline-list .clock-doubt').nth(4), n: 2, at: 'tr' },
        { el: page.locator('.timeline-details .clock-reason'), n: 3, at: 'tr' },
      ]);
      await c.save('79-timeline-horloge');
    },
  },
);

// ---- An iPhone's battery (invented): two weeks, a restart, an evening it went flat ----
const battery = `(() => {
  const F = window.__fixtures;
  const at = (text) => Date.parse(text.replace(' ', 'T') + 'Z') / 1000;
  const text = (ts) => new Date(ts * 1000).toISOString().slice(0, 19).replace('T', ' ');
  let seed = 7;
  const chance = () => ((seed = (seed * 16807) % 2147483647) / 2147483647);
  const phone = structuredClone(F.list_case_sources);
  Object.assign(phone[0], { displayName: 'iPhone-demo.zip', backendKind: 'local_file', originPath: '/Cas/Demo/Images/iPhone-demo.zip' });
  F.list_case_sources = phone.slice(0, 1);
  const chart = { levels: [], charges: [], locks: [], power: [], loose: [] };
  const rows = [];
  // From a level to another, a reading at each point.
  let level = 58;
  const go = (from, to, target) => {
    const step = Math.sign(target - level), n = Math.abs(target - level);
    for (let i = 1; i <= n; i++) chart.levels.push([Math.round(from + ((to - from) * i) / n), (level += step)]);
  };
  const charge = (from, to, target, supply, codes) => {
    const start = level;
    go(from, from + (to - from) * (target === 100 ? 0.55 : 1), target);
    chart.charges.push({ start: from, begun: true, end: to, seen: to, supply });
    rows.push({ id: 5000 + rows.length, sourceId: 1, kind: 'ios.charge_periods', user: null, occurred: text(from), title: supply,
      originFileId: 902, originPath: '/private/var/db/biome/streams/restricted/Device.Power.PluggedIn/local/802417600000000', originAddress: 'zip:902', originLocator: null, tags: [],
      data: { start: text(from), end: text(to), seconds: to - from, level_start: start, level_end: level, power_supply: supply, adapter_codes: codes, stream: 'Device.Power.PluggedIn' } });
  };
  const used = (from, to, n) => {
    for (let i = 0; i < n; i++) {
      const on = Math.round(from + ((to - from) * (i + chance() * 0.7)) / n);
      chart.locks.push([on, true], [Math.min(to, on + 40 + Math.round(chance() * chance() * 2400)), false]);
    }
  };
  for (let day = 9; day < 23; day++) {
    const d = at('2026-06-' + String(day).padStart(2, '0') + ' 00:00:00'), h = (x) => Math.round(d + x * 3600);
    const flat = day === 19, main = day === 17;
    used(h(4.7), h(main ? 13.3 : 20.6), 22);
    go(h(4.7), h(10.2), 64 - Math.round(chance() * 6));
    charge(h(10.2), h(10.9), 79, 'computer or other USB host', '0xE0004003, 0xE0004000');
    if (main) {
      go(h(10.9), h(13.3), 47);
      chart.power.push([h(13.31), 'stop'], [h(13.36), 'start']);
      used(h(13.4), h(20.6), 14);
      go(h(13.4), h(17.05), 14);
    } else go(h(10.9), h(17), flat ? 1 : 20 + Math.round(chance() * 14));
    if (flat) chart.power.push([h(18.9), 'start']);
    charge(h(flat ? 18.92 : 17.1), h(flat ? 19.8 : 18.7), 88, 'USB-C charger', '0xE0004004, 0xE0004009, 0xE000400A');
    go(h(flat ? 19.8 : 18.7), h(21.3), 71);
    charge(h(21.3), h(28.6), 100, 'USB-C charger', '0xE0004004, 0xE0004009, 0xE000400A');
  }
  chart.restarts = chart.power.filter(([, what]) => what === 'start').map(([on]) => chart.levels.find(([ts]) => ts >= on)[0]);
  F.get_battery_chart = chart;
  const n = { 'ios.battery_levels': chart.levels.length, 'ios.charge_periods': rows.length };
  const counts = F.get_windows_artifact_counts, query = F.query_windows_artifacts, one = F.get_windows_artifact_row;
  F.get_windows_artifact_counts = { ...counts, ...n };
  F.get_source_artifact_counts = ({ prefix }) => (prefix === 'ios' ? Object.entries(n).map(([kind, count]) => ({ sourceId: 1, kind, count })) : []);
  F.query_windows_artifacts = (a) => (a.kind === 'ios.charge_periods' ? { rows: rows.slice(18, 40), matched: rows.length, total: rows.length } : query(a));
  F.get_windows_artifact_row = (a) => rows.find((r) => r.id === a.id) || one(a);
  F.list_artifact_previews = [];
})()`;
scenes.push({
  name: '80-batterie',
  noDefault: true,
  fixtures: battery,
  run: async (c) => {
    const { page } = c;
    await artifacts(c, 'Périodes de charge');
    await page.getByText('2026-06-17 17:06:00', { exact: false }).first().click();
    await page.waitForTimeout(500);
    await page.getByRole('button', { name: 'Batterie', exact: true }).click();
    await page.waitForTimeout(700);
    const plot = await page.locator('.battery-plot').boundingBox();
    await page.mouse.move(plot.x + plot.width * 0.83, plot.y + plot.height * 0.12);
    await page.waitForTimeout(300);
    await c.mark([
      { el: page.getByRole('button', { name: 'Batterie', exact: true }), n: 1, at: 'tr' },
      { el: page.locator('.battery-low'), n: 2, at: 'bl', outline: false },
      { el: page.locator('.battery-charge--picked'), n: 3, at: 'br', outline: false },
      { el: page.locator('.battery-plot').getByText('Déverrouillé', { exact: true }), n: 4, at: 'tl', outline: false, dx: -12 },
      { el: page.locator('.battery-plot').getByText('Marche / arrêt', { exact: true }), n: 5, at: 'bl', outline: false, dx: -12 },
      { el: page.locator('.timeline-buttons').first(), n: 6, at: 'tr' },
      { el: page.locator('.battery-track'), n: 7, at: 'top' },
    ]);
    await c.save('80-batterie');
  },
});
