# Manuel d'utilisation

- `manuel.html` : le manuel (HTML autonome, les images sont dans `images/`).
- `Forensics-manuel-utilisateur.pdf` : le même manuel en PDF (A4, numéros de page).
- `capture/` : l'outillage qui produit les captures et le PDF.

## Les captures

Elles montrent **la vraie interface** (celle de `ui/`) dans Chrome sans fenêtre, avec les commandes du backend
**simulées** (`mock-tauri.js`) par un jeu de données **entièrement inventé** (`fixtures.js`). Aucune donnée d'un cas
réel ou d'un cas de développement n'y entre, et aucun cas n'est ouvert pour les produire.

```sh
cd docs/manuel/capture
npm install                 # playwright-core ; Google Chrome doit être installé
node shots.mjs              # toutes les scènes de scenes.mjs -> ../images/*.png
node shots.mjs 02-fenetre-principale 11-carving   # seulement certaines
node build-pdf.mjs          # ../manuel.html -> ../Forensics-manuel-utilisateur.pdf
```

- `catalog.json` est le catalogue des artefacts tel que l'interface le reçoit :
  `FORENSICS_CATALOG_OUT=docs/manuel/capture/catalog.json cargo test -p forensics-desktop dump_the_catalogue -- --ignored`.
- `carving-types.json` vient de `crates/forensics-core/src/carving/types.rs`.
- Ajouter une scène : une entrée dans `scenes.mjs` (les menus s'ouvrent par `menu('menu-…')`, les écrans par des clics) ;
  un écran qui reste blanc a une commande sans réponse dans `fixtures.js` (`shots.mjs` imprime les commandes sans réponse).
