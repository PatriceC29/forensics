// Demo data for the manual: every name, number and file below is invented.
const HOST = { id: 1, name: 'Poste-01 (démo)' };
const NOW = Date.UTC(2026, 10, 3, 9, 30, 0);
const sources = [
  {
    id: 1, parentId: null, hostId: 1, displayName: 'Disque-PC-demo.E01', backendKind: 'e01_image',
    originPath: '/Cas/Demo/Images/Disque-PC-demo.E01', deviceId: null, volumeUuid: null, deviceKind: null,
    isSnapshot: false, sizeBytes: 128849018880, displayTimezone: 'Europe/Paris', partitionOffset: null,
    createdOn: null, modifiedOn: null, accessedOn: null,
  },
  {
    id: 2, parentId: 1, hostId: 1, displayName: 'Partition 2 – NTFS', backendKind: 'partition',
    originPath: null, deviceId: null, volumeUuid: null, deviceKind: null, isSnapshot: false,
    sizeBytes: 127922274304, displayTimezone: null, partitionOffset: 368050176,
    createdOn: null, modifiedOn: null, accessedOn: null,
  },
];


// --- Viewer answers: a u32 LE length, that much JSON, then the rendering -------------
function pack(meta, data) {
  const json = new TextEncoder().encode(JSON.stringify(meta));
  const out = new Uint8Array(4 + json.length + (data ? data.length : 0));
  new DataView(out.buffer).setUint32(0, json.length, true);
  out.set(json, 4);
  if (data) out.set(data, 4 + json.length);
  return out.buffer;
}
async function demoPicture(w, h, hue) {
  const c = document.createElement('canvas');
  c.width = w; c.height = h;
  const g = c.getContext('2d');
  const sky = g.createLinearGradient(0, 0, 0, h);
  sky.addColorStop(0, `hsl(${hue}, 70%, 70%)`); sky.addColorStop(1, `hsl(${hue + 30}, 60%, 88%)`);
  g.fillStyle = sky; g.fillRect(0, 0, w, h);
  g.fillStyle = `hsl(${hue + 150}, 45%, 38%)`;
  g.beginPath(); g.moveTo(0, h); g.lineTo(w * 0.28, h * 0.55); g.lineTo(w * 0.5, h * 0.8); g.lineTo(w * 0.72, h * 0.5); g.lineTo(w, h); g.fill();
  g.fillStyle = '#fde68a'; g.beginPath(); g.arc(w * 0.8, h * 0.22, h * 0.09, 0, 7); g.fill();
  const blob = await new Promise((r) => c.toBlob(r, 'image/png'));
  return new Uint8Array(await blob.arrayBuffer());
}
const NOTES_TXT = [
  'Réunion du bureau — notes personnelles', '',
  '• Revoir le budget de l\'atelier de novembre (tableur Budget-2026).',
  '• Appeler le fournisseur pour la facture 0042.',
  '• Préparer le compte rendu pour jeudi.', '',
  'Rappel : changer le mot de passe de l\'espace partagé avant la fin du mois.',
].join('\n');
const base = { mimeType: '', width: 0, height: 0, originalWidth: 0, originalHeight: 0, page: 0, pages: 1, notes: [] };
async function viewFile(a) {
  const name = (a.name || '').toLowerCase();
  if (name.endsWith('.jpg') || name.endsWith('.png')) {
    const png = await demoPicture(960, 640, name.includes('plage') ? 200 : 20);
    return pack({ ...base, viewer: 'images', mimeType: 'image/png', width: 960, height: 640, originalWidth: 4032, originalHeight: 2688 }, png);
  }
  if (name.endsWith('.docx')) {
    return pack({ ...base, viewer: 'office', content: { kind: 'document', properties: [['author', 'Camille Durand'], ['created', '2026-10-28 09:02:11'], ['modified', '2026-10-28 09:12:48'], ['application', 'Microsoft Office Word']], pageLabels: [], blocks: [
      { kind: 'heading', level: 1, runs: [{ text: 'Compte rendu de la réunion du 27 octobre' }] },
      { kind: 'paragraph', runs: [{ text: 'Présents : ' , bold: true }, { text: 'C. Durand, M. Lefèvre, A. Roux.' }] },
      { kind: 'paragraph', runs: [{ text: 'Le budget de l\'atelier est validé. La prochaine réunion aura lieu le 24 novembre.' }] },
    ] } });
  }
  if (name.endsWith('.xlsx')) {
    return pack({ ...base, viewer: 'office', content: { kind: 'sheet', properties: [['author', 'Camille Durand']], sheetNames: ['Budget', 'Détail'], rows: [
      ['Poste', 'Prévu (€)', 'Réalisé (€)'], ['Matériel', '1 200', '1 134'], ['Location de salle', '600', '600'], ['Communication', '350', '412'], ['Total', '2 150', '2 146']] } });
  }
  if (name.endsWith('.mp4')) {
    const png = await demoPicture(640, 360, 200);
    return pack({ ...base, viewer: 'images', mimeType: 'image/png', width: 640, height: 360, originalWidth: 1920, originalHeight: 1080, notes: [{ kind: 'embeddedPreview', from: 'video' }] }, png);
  }
  return pack({ ...base, viewer: 'text', content: { kind: 'text', text: NOTES_TXT, encoding: 'UTF-8', detected: true, syntax: null, reformatted: false } });
}

// --- A fictitious Windows volume ------------------------------------------------
const T = (d) => d + ' 00:00:00';
const kinds = {
  docx: ['Word (OOXML)', 'documents'], xlsx: ['Excel (OOXML)', 'spreadsheets'], pdf: ['PDF', 'documents'],
  jpg: ['JPEG', 'images'], png: ['PNG', 'images'], txt: ['Texte', 'text'], exe: ['Windows (PE)', 'executable'],
  dll: ['Windows DLL', 'executable'], sqlite: ['SQLite', 'database'], zip: ['ZIP', 'archives'],
  mp3: ['MP3', 'audio'], mp4: ['MPEG-4', 'video'], eml: ['E-mail (EML)', 'email'], lnk: ['Windows shortcut', 'windows_system'],
  evtx: ['Windows event log', 'windows_system'], dat: ['Données', 'other'], ini: ['Configuration', 'text'],
};
let node = 100;
function file(name, size, modified, opts = {}) {
  const ext = name.includes('.') ? name.split('.').pop().toLowerCase() : '';
  const k = kinds[ext];
  return {
    name, isDir: false, logicalSize: size, physicalSize: Math.ceil(size / 4096) * 4096,
    created: opts.created || modified, modified, accessed: opts.accessed || modified,
    attributes: opts.attributes || ['archive'], nodeId: node++, clustersUsed: Math.ceil(size / 4096),
    deleted: !!opts.deleted, recoveryStatus: opts.deleted ? (opts.recovery || 'intact') : null,
    virtualFile: false, address: 'ntfs:' + (node * 7) + '-1', children: null, timeBasis: null,
    fileType: k ? { label: k[0], category: k[1], status: opts.mismatch ? 'mismatch' : 'confirmed' } : null,
    hash1: opts.hash1 || null, hash2: null, hashSets: opts.hashSets || [], hashCategories: opts.hashCategories || [],
  };
}
function dir(name, modified, opts = {}) {
  return {
    name, isDir: true, logicalSize: 0, physicalSize: 0, created: modified, modified, accessed: modified,
    attributes: opts.attributes || [], nodeId: node++, clustersUsed: 0, deleted: false, recoveryStatus: null,
    virtualFile: false, address: 'ntfs:' + (node * 7) + '-1', children: null, timeBasis: null, fileType: null,
    hash1: null, hash2: null, hashSets: [], hashCategories: [],
  };
}
const TREE = {
  '/': [
    dir('$Recycle.Bin', '2026-09-12 08:14:02', { attributes: ['hidden', 'system'] }),
    dir('Program Files', '2026-09-12 08:20:41'),
    dir('ProgramData', '2026-10-02 17:02:19', { attributes: ['hidden'] }),
    dir('Users', '2026-09-12 08:31:07'),
    dir('Windows', '2026-10-30 22:41:55'),
    file('pagefile.sys', 4294967296, '2026-11-03 07:58:12', { attributes: ['hidden', 'system', 'archive'] }),
  ],
  '/Users': [
    dir('Camille', '2026-09-12 08:31:07'),
    dir('Public', '2026-09-12 08:20:02'),
  ],
  '/Users/Camille': [
    dir('Bureau', '2026-11-02 18:40:11'),
    dir('Documents', '2026-11-03 07:12:33'),
    dir('Images', '2026-10-29 21:05:48'),
    dir('Téléchargements', '2026-11-01 13:27:09'),
    file('NTUSER.DAT', 1572864, '2026-11-03 07:55:01', { attributes: ['hidden', 'system', 'archive'] }),
  ],
  '/Users/Camille/Documents': [
    file('Budget-2026.xlsx', 48213, '2026-10-21 16:44:20'),
    file('Compte-rendu-reunion.docx', 36902, '2026-10-28 09:12:48', { hash1: 'e3b0c44298fc1c149afbf4c8996fb924', hashSets: ['Fichiers système connus'], hashCategories: ['ignorable'] }),
    file('Contrat-fournisseur.pdf', 812304, '2026-09-30 14:02:11'),
    file('Notes-perso.txt', 2310, '2026-11-02 22:31:09'),
    file('Plan-de-table.xlsx', 21877, '2026-10-05 10:21:37'),
    file('Rapport-annuel.docx', 129844, '2026-11-01 11:48:23'),
    file('Facture-0042.pdf', 54211, '2026-10-12 08:09:50', { deleted: true, recovery: 'intact' }),
    file('brouillon.docx', 17120, '2026-10-02 12:33:41', { deleted: true, recovery: 'overwritten' }),
  ],
  '/Users/Camille/Images': [
    file('Anniversaire-Lea.jpg', 2411804, '2026-10-17 19:45:02'),
    file('Plage-juillet.jpg', 3120988, '2026-07-24 15:12:31'),
    file('capture-ecran.png', 418222, '2026-11-02 18:40:11'),
    file('logo-association.png', 62310, '2026-09-04 09:15:29'),
  ],
  '/Users/Camille/Téléchargements': [
    file('Video-vacances.mp4', 1503238553, '2026-08-02 20:15:00'),
    file('Installateur-lecteur-pdf.exe', 52428800, '2026-11-01 13:27:09', { hashSets: ['Logiciels courants'], hashCategories: ['ignorable'] }),
    file('archive-photos.zip', 18874368, '2026-10-30 20:02:41'),
    file('musique-demo.mp3', 4194304, '2026-10-11 17:50:00'),
    file('document-recu.pdf', 90412, '2026-11-01 13:20:44', { mismatch: true }),
  ],
};
function listDir(path) {
  const rows = TREE[path] || [];
  return rows.map((r) => ({ ...r }));
}
const FS_INFO = {
  timeBasis: 'utc', fsType: 'NTFS', label: 'Windows', totalBytes: 127922274304, usedBytes: 58412130304, freeBytes: 69510144000,
  properties: [
    { key: 'serialNumber', value: { type: 'text', value: '7A3C-91E4-5B02-D8F6' } },
    { key: 'bytesPerSector', value: { type: 'number', value: 512 } },
    { key: 'clusterSize', value: { type: 'bytes', value: 4096 } },
    { key: 'mftRecordSize', value: { type: 'bytes', value: 1024 } },
  ],
  created: { timestamp: '2026-09-12 08:02:14', source: '$MFT', basis: 'utc' }, missingBytes: 0,
};
const PARTITIONS = [
  { start: 1048576, end: 368050175, size: 367001600, name: 'EFI', partitionType: 'EFI System', identifier: '0f1b…', detectedFilesystem: 'FAT32', volumeLabel: 'SYSTEM', isUnallocated: false },
  { start: 368050176, end: 128290324479, size: 127922274304, name: 'Windows', partitionType: 'Microsoft basic data', identifier: '5c2a…', detectedFilesystem: 'NTFS', volumeLabel: 'Windows', isUnallocated: false },
  { start: 128290324480, end: 128848969727, size: 558645248, name: 'Récupération', partitionType: 'Windows RE', identifier: '9d41…', detectedFilesystem: 'NTFS', volumeLabel: 'Recovery', isUnallocated: false },
];


// --- The recursive view's compact answer -------------------------------------------
function recursiveListing(path, excludeEmbedded, filesOnly) {
  const base = path === '/' ? '' : path;
  const strings = [];
  const si = (v) => { if (v == null) return null; let i = strings.indexOf(v); if (i < 0) { strings.push(v); i = strings.length - 1; } return i; };
  const dirs = [[0, '']];
  const dirIndex = { '/': 0 };
  const types = [];
  const typeIndex = (t) => { if (!t) return null; const k = t.label + '|' + t.status; let i = types.findIndex((x) => x.label + '|' + x.status === k); if (i < 0) { types.push(t); i = types.length - 1; } return i; };
  const attrSets = [''];
  const attrIndex = (a) => { const k = a.join(', '); let i = attrSets.indexOf(k); if (i < 0) { attrSets.push(k); i = attrSets.length - 1; } return i; };
  const matchSets = [];
  const rows = [];
  const dirIdx = (p) => {
    if (dirIndex[p] !== undefined) return dirIndex[p];
    const parent = p.slice(0, p.lastIndexOf('/')) || '/';
    const pi = dirIdx(parent);
    dirs.push([pi, p.split('/').pop()]);
    dirIndex[p] = dirs.length - 1;
    return dirIndex[p];
  };
  const walk = (p) => {
    for (const e of TREE[p] || []) {
      const full = (p === '/' ? '' : p) + '/' + e.name;
      if (!(path === '/' || full === path || full.startsWith(path + '/') || p === path || p.startsWith(path + '/'))) {
        if (e.isDir) walk(full);
        continue;
      }
      if (!(e.isDir && filesOnly)) {
        const m = e.hashSets.length ? matchSets.push([e.hashSets, e.hashCategories]) - 1 : null;
        rows.push([si(e.name), dirIdx(p), (e.isDir ? 1 : 0) | (e.deleted ? 2 : 0) | 16, e.logicalSize, si(e.created), si(e.modified), si(e.accessed), e.address, e.nodeId, typeIndex(e.fileType), attrIndex(e.attributes), e.hash1, e.hash2, m, null]);
      }
      if (e.isDir) walk(full);
    }
  };
  walk('/');
  return { complete: true, strings, dirs, types, attributeSets: attrSets, matchSets, rows };
}

window.__fixtures = {
  get_settings: {
    casesFolder: '/Cas', diskImagesFolder: '/Cas/Images', tempFilesFolder: null, extractedDataFolder: '/Cas/Extractions',
    hashDatabasesFolder: null, recentCases: ['/Cas/Demo/AFF-2026-DEMO', '/Cas/Formation/AFF-2026-FORM'],
    caseFieldDefaults: { examiner: 'C. Martin', service: 'Cellule numérique' }, language: 'fr', theme: 'light',
    defaultTimezone: 'Europe/Paris', imageCacheMb: 256, treatmentThreads: 0, hash1Algorithm: 'SHA-1', hash2Algorithm: null,
    autoSave: true, defaultSizeLimit: { on: false, value: 100, unit: 'MB' },
  },
  get_cpu_count: 8,
  list_hash_algorithms: ['MD5', 'SHA-1', 'SHA-256', 'SHA-512', 'SHA3-256', 'BLAKE3'],
  read_journal: [
    { timestamp: '2026-11-03 09:30:12', level: 'info', event: 'case_opened', details: 'Cas AFF-2026-DEMO ouvert' },
    { timestamp: '2026-11-03 09:31:40', level: 'info', event: 'source_added', details: 'Disque-PC-demo.E01 (image E01, 120 Go)' },
    { timestamp: '2026-11-03 09:48:05', level: 'info', event: 'treatment_done', details: 'Identification des types de fichiers : 58 214 fichiers' },
    { timestamp: '2026-11-03 10:12:51', level: 'info', event: 'treatment_done', details: 'Calcul des hashs des fichiers (SHA-1) : 58 214 fichiers' },
    { timestamp: '2026-11-03 10:40:22', level: 'warn', event: 'hash_mismatch', details: 'Vérification d\'image : somme de contrôle différente (secteur 8 120 064)' },
  ],
  list_hash_databases: {
    folder: '/Users/demo/Library/Application Support/Forensics/hash-databases',
    bases: [
      { id: 'a1', name: 'Fichiers système connus', category: 'irrelevant', algorithms: ['SHA-1'], counts: [2400000], entries: 2400000, createdOn: '2026-09-02 10:00:00', modifiedOn: '2026-09-02 10:12:44', importing: false, comparing: false, perceptual: false },
      { id: 'a2', name: 'Contenus signalés (exemple)', category: 'notable', algorithms: ['SHA-1', 'MD5'], counts: [1840, 1840], entries: 1840, createdOn: '2026-10-14 14:20:00', modifiedOn: '2026-10-14 14:20:31', importing: false, comparing: false, perceptual: false },
      { id: 'a3', name: 'Logiciels courants', category: 'irrelevant', algorithms: ['SHA-256'], counts: [310500], entries: 310500, createdOn: '2026-10-01 08:00:00', modifiedOn: '2026-10-01 08:09:10', importing: false, comparing: false, perceptual: false },
    ],
    conversions: [],
  },
  list_case_secrets: [
    { id: 1, kind: 'password', label: 'Mot de passe de session (Camille)' },
    { id: 2, kind: 'recovery_key', label: 'Clé de récupération BitLocker (volume D:)' },
    { id: 3, kind: 'password', label: 'Phrase secrète de l\'archive' },
  ],
  list_carving_types: JSON.parse(window.__carvingTypes || '[]'),
  get_current_case: { reference: 'AFF-2026-DEMO', path: '/Cas/Demo/AFF-2026-DEMO', displayTimezone: 'Europe/Paris' },
  list_case_sources: sources,
  list_hosts: [HOST],
  get_windows_artifact_catalog: () => window.__catalog,
  get_clock_doubts: [],
  get_sources_tree_state: null,
  set_sources_tree_state: null,
  get_partition_table: { scheme: "GPT", rows: PARTITIONS, missingBytes: 0 },
  get_filesystem_info: FS_INFO,
  list_filesystem_dir: (a) => listDir(a.path),
  list_filesystem_recursive: (a) => recursiveListing(a.path, a.excludeEmbedded, a.filesOnly),
  close_source: null,
  view_file: viewFile,
  get_thumbnails: async (a) => {
    const out = [];
    for (const it of a.items) {
      let h = 0; for (const ch of it.address) h = (h * 31 + ch.charCodeAt(0)) % 360;
      const c = document.createElement('canvas'); c.width = 160; c.height = 110;
      const g = c.getContext('2d');
      const gr = g.createLinearGradient(0, 0, 0, 110); gr.addColorStop(0, `hsl(${h},65%,72%)`); gr.addColorStop(1, `hsl(${h + 40},55%,88%)`);
      g.fillStyle = gr; g.fillRect(0, 0, 160, 110);
      g.fillStyle = `hsl(${h + 160},40%,40%)`; g.beginPath(); g.moveTo(0, 110); g.lineTo(45, 55); g.lineTo(80, 85); g.lineTo(120, 45); g.lineTo(160, 110); g.fill();
      out.push({ address: it.address, state: 'ok', width: 160, height: 110, dataUrl: c.toDataURL('image/jpeg', 0.8) });
    }
    return out;
  },
  get_dir_child_counts: (a) => {
    const byAddress = {};
    for (const [path, rows] of Object.entries(TREE)) for (const r of rows) if (r.isDir) byAddress[r.address] = (path === '/' ? '' : path) + '/' + r.name;
    return (a.addresses || []).map((address) => {
      const kids = TREE[byAddress[address]] || [];
      return { address, total: kids.length, subdirs: kids.filter((k) => k.isDir).length };
    });
  },
  list_file_marks: [],
  start_volume_inventory: null,
  open_filesystem_file: (a) => ({
    sourceId: 201, hostId: 1, sourceRowId: -1, displayName: a.path.split('/').pop(), backendKind: 'file', originPath: null,
    size: 48213, created: null, modified: null, accessed: null, readonlyVerified: true, displayTimezone: null,
    locked: false, volumeFileOrigin: null, bitlockerInfo: null,
  }),
  list_recent_cases: ['/Cas/Demo/AFF-2026-DEMO', '/Cas/Formation/AFF-2026-FORM', '/Cas/Archives/AFF-2025-014'],
  list_treatable_sources: [{ sourceRowId: 2, files: 58214, pending: false, host: false }],
  get_treatment_done_counts: [{ sourceRowId: 2, done: 0 }],
  get_content_index_counts: { files: 48210, mail: 1214, artifacts: 12480, messengers: 3905, journalRows: 1250000, journals: false },
  list_search_encodings: [
    { id: 'utf8', label: 'UTF-8' }, { id: 'utf16le', label: 'UTF-16 (little endian)' }, { id: 'latin1', label: 'Latin-1 (Windows-1252)' },
  ],
  probe_copyable_devices: ['disk4', 'disk4s1'],
  get_filesystem_entry_metadata: { fields: [] },
  list_devices: [
    { deviceId: 'disk0', displayName: 'Disque interne (NVMe)', vendor: 'Exemple', model: 'SSD 512', serial: 'DEMO-0001', busType: 'NVMe', sizeBytes: 512110190592, sectorSize: 512, isRemovable: false, isOsReserved: true, isSnapshot: false, kind: 'physical', parentDeviceId: null, volumeUuid: null, filesystemName: null, usedBytes: null, freeBytes: null },
    { deviceId: 'disk4', displayName: 'Clé USB', vendor: 'Exemple', model: 'USB 3.0 32 Go', serial: 'DEMO-0042', busType: 'USB', sizeBytes: 31914983424, sectorSize: 512, isRemovable: true, isOsReserved: false, isSnapshot: false, kind: 'physical', parentDeviceId: null, volumeUuid: null, filesystemName: null, usedBytes: null, freeBytes: null },
    { deviceId: 'disk4s1', displayName: 'CLE_USB', vendor: null, model: null, serial: null, busType: 'USB', sizeBytes: 31913934848, sectorSize: 512, isRemovable: true, isOsReserved: false, isSnapshot: false, kind: 'logical', parentDeviceId: 'disk4', volumeUuid: null, filesystemName: 'exFAT', usedBytes: 12884901888, freeBytes: 19029032960 },
  ],
  read_window: (a) => {
    const n = Math.min(a.length || 4096, 65536);
    const out = new Array(n).fill(0);
    if (a.sourceId === 201) {
      const t = new TextEncoder().encode(NOTES_TXT);
      for (let i = 0; i < n; i++) out[i] = t[(a.offset + i) % t.length] || 0;
    } else if (a.offset === 0 && n >= 16) {
      [0xeb, 0x52, 0x90, 0x4e, 0x54, 0x46, 0x53, 0x20, 0x20, 0x20, 0x20, 0x00, 0x10, 0x01].forEach((b, i) => { out[i] = b; });
    }
    return out;
  },
  open_partition: (a) => ({
    sourceId: 102, hostId: 1, sourceRowId: 2, displayName: a.displayName, backendKind: 'partition', originPath: null,
    size: a.size, created: null, modified: null, accessed: null, readonlyVerified: true, displayTimezone: 'Europe/Paris',
    locked: false, volumeFileOrigin: null, bitlockerInfo: null,
  }),
  find_missing_sources: [],
  open_image: (a) => ({
    sourceId: 101, hostId: 1, sourceRowId: 1, displayName: 'Disque-PC-demo.E01', backendKind: 'e01_image',
    originPath: '/Cas/Demo/Images/Disque-PC-demo.E01', size: 128849018880, created: NOW, modified: NOW, accessed: NOW,
    readonlyVerified: true, displayTimezone: 'Europe/Paris', locked: false, volumeFileOrigin: null, bitlockerInfo: null,
  }),
  list_tags: [
    { id: 1, name: 'À examiner', color: '#d97706' },
    { id: 2, name: 'Pertinent', color: '#16a34a' },
    { id: 3, name: 'Confidentiel', color: '#dc2626' },
  ],
  list_all_source_tags: [],
  get_case_status: { sources: 1, evidenceBytes: 128849018880, files: 0, caseBytes: 4194304, documents: 0, stale: [] },
  get_memory_usage: 412 * 1024 * 1024,
  list_text_searches: [],
  list_raw_searches: [],
  get_windows_artifact_counts: { prefetch: 6, userassist: 5, connected_devices: 3, user_accounts: 2 },
  query_windows_artifacts: (a) => {
    const D = ARTIFACT_ROWS[a.kind] || [];
    return { rows: D.slice(a.offset, a.offset + a.limit), matched: D.length, total: D.length, state: '' };
  },
  get_windows_artifact_values: {},
  start_file_hashing: 7001,
  list_tagged_items: () => [
    { origin: 'file', id: 501, sourceId: 102, sourceDisplayName: 'Partition 2 – NTFS', name: '/Users/Camille/Documents/Rapport-annuel.docx', detail: '/Users/Camille/Documents/Rapport-annuel.docx', sizeBytes: 129843, when: '2026-11-01 12:48:23', address: 'ntfs:4120-3', artifactKind: null, folderId: null, tags: [{ id: 2, name: 'Pertinent', color: '#16a34a' }], noteCount: 1, searchId: null, termId: null },
    { origin: 'artifact', id: 2, sourceId: 102, sourceDisplayName: 'Partition 2 – NTFS', name: 'WINWORD.EXE', detail: '/Windows/Prefetch/WINWORD.EXE-5B2E90A1.pf', sizeBytes: null, when: '2026-11-02 23:30:12', address: null, artifactKind: 'prefetch', folderId: null, tags: [{ id: 2, name: 'Pertinent', color: '#16a34a' }], noteCount: 0, searchId: null, termId: null },
    { origin: 'messenger', id: 102, sourceId: 102, sourceDisplayName: 'Poste-01 (démo)', name: 'Oui, on se retrouve devant la salle à 14 h.', detail: 'WhatsApp · Léa', sizeBytes: null, when: '2026-10-30 20:43:15', address: null, artifactKind: null, folderId: null, tags: [{ id: 2, name: 'Pertinent', color: '#16a34a' }], noteCount: 0, searchId: null, termId: null },
  ],
  get_windows_artifact_row: (a) => Object.values(ARTIFACT_ROWS).flat().find((r) => r.id === a.id) || null,
  get_ocr_status: { usable: true, helper: true, library: true, languages: ['fra', 'eng'], folder: '/Applications/Forensics.app/Contents/Resources/ocr', sandbox: true },
  case_digest_algorithms: [{ algorithm: 'SHA-1', files: 58214 }],
  case_perceptual_algorithms: [{ algorithm: 'PDQ', files: 1840 }],
  media_player_open: { playerId: 9, format: 'MPEG-4', durationUs: 94_000_000, hasVideo: true, videoCodec: 'H.264', width: 1920, height: 1080, fps: 25, hasAudio: true, audioCodec: 'AAC', sampleRate: 48000, channels: 2, sandboxed: true, title: null, artist: null, album: null },
  media_player_next: async (a) => {
    const w = 640, h = 360, png = await demoPicture(w, h, 200);
    const img = await createImageBitmap(new Blob([png], { type: 'image/png' }));
    const c = document.createElement('canvas'); c.width = w; c.height = h; const g = c.getContext('2d'); g.drawImage(img, 0, 0);
    const px = g.getImageData(0, 0, w, h).data; const rgb = new Uint8Array(w * h * 3);
    for (let i = 0, j = 0; i < px.length; i += 4, j += 3) { rgb[j] = px[i]; rgb[j + 1] = px[i + 1]; rgb[j + 2] = px[i + 2]; }
    const out = new Uint8Array(21 + 16 + rgb.length); const dv = new DataView(out.buffer);
    dv.setUint8(0, 0); dv.setUint32(1, 1, true); dv.setUint32(5, 0, true); dv.setUint32(9, 0, true); dv.setBigUint64(13, 0n, true);
    dv.setBigInt64(21, BigInt(Math.round((a.seekUs || 0) + 12_000_000)), true); dv.setUint32(29, w, true); dv.setUint32(33, h, true);
    out.set(rgb, 37); return out.buffer;
  },
  media_player_close: null,
  start_carving: 7002,
  resolve_file_ref: 501,
  list_file_tags: {},
  list_file_notes: [],
  get_browser_artifact_counts: [],
  get_source_artifact_counts: [],
  get_messenger_summaries: [{ accountId: 1, app: 'whatsapp', sourceId: 102, sourceName: 'Poste-01 (démo)', chats: 3, statuses: 0, messages: 9, contacts: 4, filesPresent: 1, filesAbsent: 1, mediaWithoutFile: 1, calls: 0, databases: [] }],
  get_messenger_chats: () => MESSENGER_CHATS,
  get_messenger_messages: (a) => ({ total: (MESSENGER_MSGS[a.chatId] || []).length, messages: (MESSENGER_MSGS[a.chatId] || []).slice(a.offset, a.offset + a.limit) }),
  get_messenger_members: [],
  get_messenger_contacts: [],
  list_messenger_message_tags: [],
  get_mail_tree: [{ id: 1, sourceId: 102, client: 'thunderbird', root: '/Users/Camille/AppData/Roaming/Thunderbird/Profiles/x1y2z3.default', name: 'x1y2z3.default', accounts: [{ id: 1, name: 'Camille Martin', email: 'camille.martin@exemple.invalid', kind: 'imap', serverDir: 'ImapMail/imap.exemple.invalid', messages: 4, deleted: 1 }] }],
  get_mail_folders: () => [
    { id: 1, accountId: 1, parentId: null, name: 'INBOX', path: 'INBOX', special: 'inbox', messages: 3, deleted: 0 },
    { id: 2, accountId: 1, parentId: null, name: 'Sent', path: 'Sent', special: 'sent', messages: 1, deleted: 1 },
  ],
  get_mail_file_stats: [],
  get_mail_info: { details: null, files: [] },
  get_mail_column_values: {},
  query_mail_messages: () => ({ rows: MAIL_ROWS, matched: MAIL_ROWS.length, total: MAIL_ROWS.length, state: '' }),
  get_mail_message: (a) => MAIL_MSG(a.id),
};

// Invented artefact rows: column id -> value, as the case answers them.
const row = (kind, id, user, occurred, title, data) => ({ id, sourceId: 102, kind, user, occurred, title, data, originFileId: null, originPath: null, originLocator: null, originAddress: null, tags: [], notes: 0 });
const ARTIFACT_ROWS = {
  prefetch: [
    ['CHROME.EXE', '\\PROGRAM FILES\\GOOGLE\\CHROME\\APPLICATION\\CHROME.EXE', 212, '2026-11-02 19:31:07', 'A3F1C2D4'],
    ['WINWORD.EXE', '\\PROGRAM FILES\\MICROSOFT OFFICE\\ROOT\\OFFICE16\\WINWORD.EXE', 87, '2026-11-02 23:30:12', '5B2E90A1'],
    ['EXCEL.EXE', '\\PROGRAM FILES\\MICROSOFT OFFICE\\ROOT\\OFFICE16\\EXCEL.EXE', 41, '2026-10-21 18:44:02', '77C0DE12'],
    ['EXPLORER.EXE', '\\WINDOWS\\EXPLORER.EXE', 640, '2026-11-03 08:11:50', 'D41D8CD9'],
    ['VLC.EXE', '\\PROGRAM FILES\\VIDEOLAN\\VLC\\VLC.EXE', 9, '2026-10-17 21:50:33', '09F7E02F'],
    ['7ZG.EXE', '\\PROGRAM FILES\\7-ZIP\\7ZG.EXE', 3, '2026-10-28 10:15:41', 'E99A18C4'],
  ].map(([e, p, n, t, h], i) => row('prefetch', 1 + i, 'Camille', t, e, { executable: e, path: p, run_count: n, last_run: t, previous_runs: [t], hash: h, version: 30, volumes: ['\\VOLUME{01d9a1b2-5c3e4f10}'], files_loaded: 40 + i * 7, loaded_files: [] })),
  userassist: [
    ['Microsoft.Windows.Explorer', 640, 118, 'Execution'], ['Chrome', 212, 96, 'Execution'], ['Microsoft Word', 87, 52, 'Execution'], ['VLC media player', 9, 6, 'Execution'], ['Microsoft Excel', 41, 30, 'Execution'],
  ].map(([n, r, f, k], i) => row('userassist', 20 + i, 'Camille', '2026-11-0' + (1 + i) + ' 18:2' + i + ':10', n, { name: n, run_count: r, focus_count: f, focus_time: f * 61, last_run: '2026-11-0' + (1 + i) + ' 18:2' + i + ':10', entry_type: k, hive_state: 'Clean' })),
  connected_devices: [
    ['USBSTOR', 'SanDisk Cruzer Blade USB Device', 'SanDisk', '4C530001230712115113', '2026-09-30 15:58:02', '2026-11-01 12:40:19'],
    ['USBSTOR', 'WD My Passport 0820 USB Device', 'WD', '575831314131414E35323131', '2026-10-05 09:12:44', '2026-10-30 20:02:51'],
    ['USB', 'Galaxy A52', 'Samsung', 'RF8N30ABCDE', '2026-10-17 21:44:00', '2026-10-17 22:03:12'],
  ].map(([b, n, v, s, f, l], i) => row('connected_devices', 40 + i, null, l, n, { bus: b, friendly_name: n, vendor: v, product: n.split(' ')[1] || '', revision: '1.00', serial: s, class: 'DiskDrive', hardware_id: 'USBSTOR\\Disk&Ven_' + v, container_id: '{0a1b2c3d-' + i + '000-4000-8000-000000000000}', first_connected: f, last_connected: l, last_removed: l, hive_state: 'Clean' })),
  user_accounts: [
    ['Camille', 'Camille Martin', 1001, 'S-1-5-21-1111111111-2222222222-3333333333-1001', '2026-11-03 08:10:44', 214],
    ['Administrateur', '', 500, 'S-1-5-21-1111111111-2222222222-3333333333-500', null, 0],
  ].map(([u, f, r, sid, ll, n], i) => row('user_accounts', 60 + i, null, ll, u, { username: u, full_name: f, connected_account: false, rid: r, sid, profile_path: 'C:\\Users\\' + u, last_login: ll, password_set: true, last_failed_login: null, account_expires: null, login_count: n, failed_logins: 0 })),
  jump_lists: [],
};

const CH = (id, kind, name, messages, last, unread = 0) => ({ id, accountId: 1, sourceId: 102, sourceName: 'Poste-01 (démo)', app: 'whatsapp', account: '+33 6 00 00 00 01', key: 'chat' + id, kind, name, archived: false, hidden: false, removed: false, unread, lastMessage: last, created: '2026-03-02 09:15:00', creator: null, messages, picture: false });
const MESSENGER_CHATS = [
  CH(11, 'direct', 'Léa', 5, '2026-10-30 21:12:44', 1),
  CH(12, 'group', 'Famille', 3, '2026-10-29 18:03:10'),
  CH(13, 'group', 'Association du quartier', 1, '2026-10-12 11:40:02'),
];
const M = (id, fromMe, sender, t, kind, body, extra = {}) => ({ id, messageId: 'm' + id, fromMe, sender, senderName: fromMe ? null : sender, sent: t, kind, body, status: fromMe ? 3 : null, starred: false, event: null, attPath: null, attUrl: null, attTitle: null, attSize: null, attDuration: null, attLatitude: null, attLongitude: null, attContact: null, quote: null, reactions: null, edits: null, receipts: null, forwarded: null, file: null, thumb: null, thumbDataUrl: null, tags: [], ...extra });
const MESSENGER_MSGS = {
  11: [
    M(101, false, 'Léa', '2026-10-30 20:41:02', 'text', 'Tu as vu le programme de samedi ?'),
    M(102, true, null, '2026-10-30 20:43:15', 'text', 'Oui, on se retrouve devant la salle à 14 h.', { receipts: 'Léa: Lu 2026-10-30 20:44:01 UTC' }),
    M(103, false, 'Léa', '2026-10-30 20:44:30', 'image', null, { attTitle: 'IMG-20261030-0042.jpg', attSize: 2411520, reactions: '👍 Camille' }),
    M(104, true, null, '2026-10-30 20:46:00', 'text', 'Parfait, merci ! Je ramène les gâteaux.', { quote: 'Léa: Tu as vu le programme de samedi ?', edits: '2026-10-30 20:45:40 UTC: Parfait, merci' }),
    M(105, false, 'Léa', '2026-10-30 21:12:44', 'deleted', null),
  ],
  12: [
    M(201, false, 'Maman', '2026-10-29 17:50:12', 'text', 'Qui vient dimanche midi ?'),
    M(202, true, null, '2026-10-29 17:58:40', 'text', 'Nous trois !'),
    M(203, false, 'Paul', '2026-10-29 18:03:10', 'audio', null, { attDuration: 23, attTitle: 'PTT-20261029-WA0007.opus' }),
  ],
  13: [M(301, false, 'Nadia', '2026-10-12 11:40:02', 'text', 'Compte rendu de la réunion en pièce jointe.')],
};

const MR = (id, folder, fromName, fromAddr, to, subject, date, atts, extra = {}) => ({ id, sourceId: 2, fileId: 900 + id, filePath: '/Users/Camille/AppData/Roaming/Thunderbird/Profiles/x1y2z3.default/ImapMail/imap.exemple.invalid/' + folder, fileAddress: null, folderId: folder === 'INBOX' ? 1 : 2, folder, account: 'camille.martin@exemple.invalid', offset: id * 4096, size: 3200 + id * 410, subject, fromName, fromAddr, to, cc: '', date, messageId: '<' + id + '@exemple.invalid>', attachments: atts, flags: 1, status: ['read'], deleted: false, pgp: null, threadId: id, depth: 0, threadCount: 1, tags: [], ...extra });
const MAIL_ROWS = [
  MR(1, 'INBOX', 'Nadia Benali', 'nadia@association-quartier.invalid', 'camille.martin@exemple.invalid', 'Compte rendu de la réunion du 12 octobre', '2026-10-12 11:38:05', 1),
  MR(2, 'INBOX', 'Fournisseur Dupont', 'facturation@dupont-fournitures.invalid', 'camille.martin@exemple.invalid', 'Facture 0042 — échéance 30 novembre', '2026-10-12 09:58:41', 1),
  MR(3, 'INBOX', 'Léa', 'lea@exemple.invalid', 'camille.martin@exemple.invalid', 'Programme de samedi', '2026-10-29 19:20:00', 0),
  MR(4, 'Sent', 'Camille Martin', 'camille.martin@exemple.invalid', 'nadia@association-quartier.invalid', 'Re: Compte rendu de la réunion du 12 octobre', '2026-10-12 14:02:19', 0, { deleted: true, status: ['read', 'answered'] }),
];
const MAIL_MSG = (id) => {
  const row = MAIL_ROWS.find((r) => r.id === id) || MAIL_ROWS[0];
  return { row, error: null, pgp: null, attachmentElements: row.attachments ? [{ fileId: 950, sourceId: 102, path: '/Users/Camille/AppData/.../Compte-rendu-12-octobre.pdf', address: null, size: 87213 }] : [],
    detail: { size: row.size, truncated: false, pgp: { kind: null, form: '', notes: [] }, html: null,
      headers: [{ name: 'From', value: row.fromName + ' <' + row.fromAddr + '>', original: null }, { name: 'To', value: row.to, original: null }, { name: 'Subject', value: row.subject, original: null }, { name: 'Date', value: row.date + ' UTC', original: null }, { name: 'Message-ID', value: row.messageId, original: null }],
      text: 'Bonjour Camille,\n\nVoici le compte rendu de la réunion de mardi. Merci de me dire si je dois corriger quelque chose avant de l\'envoyer aux autres membres.\n\nÀ samedi,\nNadia',
      attachments: row.attachments ? [{ index: 0, name: 'Compte-rendu-12-octobre.pdf', mime: 'application/pdf', size: 87213, contentId: null, inline: false, isMessage: false }] : [] } };
};

// --- Timeline: some thousands of invented events, answered like the application does.
(() => {
  const T = (y, mo, d, h = 0, mi = 0, s = 0) => Date.UTC(y, mo - 1, d, h, mi, s) / 1000;
  let seed = 7;
  const rnd = () => ((seed = (seed * 16807) % 2147483647) - 1) / 2147483646;
  const KINDS = [
    ['file.created', 'files', 5], ['file.modified', 'files', 8], ['file.accessed', 'files', 6],
    ['prefetch.last_run', 'system', 2], ['recycle_bin.deleted', 'files', 0.6],
    ['mail.date', 'mail', 1.6], ['messenger.sent', 'messaging', 2.2], ['messenger.call', 'calls', 0.3],
    ['internet_history.last_visit', 'web', 4],
  ];
  const NAMES = {
    file: ['Contrat-demo.docx', 'photo-demo.jpg', 'budget-demo.xlsx', 'notes.txt', 'archive-demo.zip'],
    prefetch: ['NOTEPAD.EXE', 'EXPLORER.EXE', 'WINWORD.EXE'],
    recycle_bin: ['brouillon-demo.docx', 'ancien-devis.pdf'],
    mail: ['Réunion de lundi', 'Facture de démonstration', 'Re: planning'],
    messenger: ['Tu arrives quand ?', 'Bien reçu, merci', 'Je t’envoie le document'],
    internet_history: ['Moteur de recherche – démo', 'Exemple – accueil', 'Encyclopédie de démonstration'],
  };
  const USERS = ['alice', 'alice', 'bruno'];
  const events = [];
  const from = T(2026, 5, 4), days = 180;
  const weight = KINDS.reduce((n, k) => n + k[2], 0);
  for (let i = 0; i < 9000; i++) {
    let w = rnd() * weight;
    const k = KINDS.find((x) => (w -= x[2]) < 0) ?? KINDS[0];
    const day = Math.floor(days * (rnd() < 0.35 ? 0.72 + rnd() * 0.05 : rnd()));
    const ts = Math.floor(from + day * 86400 + (7 + 13 * (rnd() + rnd()) / 2) * 3600 + rnd() * 3600);
    const family = k[0].split('.')[0];
    const names = NAMES[family];
    const user = USERS[Math.floor(rnd() * 3)];
    const title = names[Math.floor(rnd() * names.length)];
    const local = family === 'recycle_bin' && i % 2 === 0;
    events.push({
      key: { eventType: k[0], rowId: i + 1, local, ts, ns: 0 }, id: String(i), utc: ts, fall: null,
      family: ['file', 'mail', 'messenger'].includes(family) ? family : 'artifact', category: k[1],
      sourceId: 2, user, title, detail: family === 'internet_history' ? 'https://exemple.invalid/' : null,
      path: `/Users/${user}/Documents/${title}`, fileId: i + 1, address: null, locator: null,
      raw: new Date(ts * 1000).toISOString().slice(0, 19).replace('T', ' '), precision: 'second',
      deleted: false, isDir: false, tags: i % 97 === 0 ? [{ id: 1, name: 'À examiner', color: '#d97706' }] : [], gone: false,
    });
  }
  events.sort((a, b) => a.utc - b.utc);
  const STEP = { second: 1, second10: 10, minute: 60, minute5: 300, minute15: 900, hour: 3600, hour6: 21600, day: 86400, week: 604800, month: 2592000, year: 31536000 };
  let matched = null, views = [];
  const take = (q) => events.filter((e) => e.utc >= q.start && e.utc < q.end
    && (!q.sourceIds || q.sourceIds.includes(e.sourceId)) && (!q.eventTypes || q.eventTypes.includes(e.key.eventType))
    && (!q.matched || matched(e)));
  Object.assign(window.__fixtures, {
    get_timeline_state: (_, s) => ({ prepared: s.timeline !== false, revision: s.timeline === false ? 0 : 1, jobId: null, sizeBytes: 1,
      parts: [{ sourceId: 2, family: 'file', state: s.stale ? 'stale' : 'ready', rows: 1, events: 1, odd: 23, undated: 4, builtOn: null }] }),
    start_timeline: () => 1,
    get_timeline_odd_counts: () => [{ reason: 'zero', count: 20 }, { reason: 'future', count: 3 }],
    get_timeline_odd: ({ reason, offset, limit }) => events.slice(0, 23)
      .map((row, i) => ({ reason: i < 20 ? 'zero' : 'future', row: { ...row, raw: i < 20 ? '1601-01-01 00:00:00' : '2107-12-31 23:59:58' } }))
      .filter((r) => !reason || r.reason === reason).slice(offset, offset + limit),
    list_timeline_views: () => views,
    save_timeline_view: ({ id, name, config }) => {
      const v = views.find((x) => x.id === id) ?? { id: views.length + 1, createdOn: '', updatedOn: '' };
      const next = { ...v, name: name ?? v.name, config: config ?? v.config };
      views = [...views.filter((x) => x.id !== next.id), next].sort((a, b) => a.name.localeCompare(b.name));
      return next;
    },
    delete_timeline_view: ({ id }) => { views = views.filter((x) => x.id !== id); return null; },
    cancel_job: null,
    get_timeline_bounds: () => [events[0].utc, events[events.length - 1].utc + 1],
    get_timeline_chart: ({ query: q, unit, bars, by }) => {
      const fits = (u) => (q.end - q.start) / STEP[u] <= bars;
      const asked = unit && (q.end - q.start) / STEP[unit] <= 2000;
      const u = asked ? unit : Object.keys(STEP).find(fits);
      const step = STEP[u], shift = u === 'week' ? 4 * 86400 : step >= 21600 ? -7200 : 0;
      const bounds = [];
      for (let t = Math.floor((q.start - shift) / step) * step + shift; ; t += step) { bounds.push(t); if (t >= q.end) break; }
      const series = {};
      for (const e of take(q)) {
        const key = by === 'category' ? e.category : by === 'source' ? String(e.sourceId) : by === 'type' ? e.key.eventType : '';
        (series[key] ??= Array(bounds.length - 1).fill(0))[Math.floor((e.utc - bounds[0]) / step)]++;
      }
      return { revision: 1, unit: u, tooFine: !!unit && !asked, bounds, total: take(q).length,
        series: Object.entries(series).map(([key, counts]) => ({ key, counts })) };
    },
    get_timeline_counts: ({ query }) => {
      const n = {};
      for (const e of take(query)) (n[e.key.eventType + e.user] ??= { sourceId: 2, eventType: e.key.eventType, category: e.category, user: e.user, count: 0 }).count++;
      return Object.values(n);
    },
    get_timeline_page: ({ query, desc, offset, limit }) => {
      const all = take(query);
      if (desc) all.reverse();
      return { revision: 1, total: all.length, rows: all.slice(offset, offset + limit) };
    },
    list_artifact_tags: () => ({}), list_mail_message_tags: () => ({}), list_messenger_message_tags: () => ({}), list_file_tags: () => ({}),
    get_timeline_dates: ({ family, ids }) => {
      const of = events.filter((e) => e.family === family && ids.includes(e.key.rowId));
      const e = of[0] ?? events[4000];
      return { odd: 0, dates: ['file.created', 'file.modified', 'file.accessed'].map((eventType, i) => ({
        eventType, first: e.utc - i * 7200, last: e.utc - i * 7200, count: 1, key: { ...e.key } })) };
    },
    get_timeline_position: ({ query, desc, event }) => {
      const all = take(query);
      const at = all.findIndex((e) => e.key.rowId === event.rowId && e.key.eventType === event.eventType);
      return at < 0 ? null : desc ? all.length - 1 - at : at;
    },
    prepare_timeline_filter: ({ text, tags }) => {
      const t = text.toLowerCase();
      matched = (e) => (e.title + e.path).toLowerCase().includes(t) && (tags.length === 0 || e.tags.some((x) => tags.includes(x.id)));
      return { name: `${text}|${tags}`, jobId: null };
    },
  });
})();
