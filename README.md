# Forensics

Application de bureau pour examiner des supports numériques (disques, images de disque, dossiers, téléphones, courriers, messageries) **sans jamais les modifier**. Windows, Linux et macOS ; interface en français et en anglais.

*Forensics is a free (GPL) desktop application for digital forensics: it reads disks, disk images, folders and phone extractions strictly read-only, recovers deleted files, extracts artefacts, mail and chats, and searches all of it. It never connects to the network. The interface is in French and English; the manual is in French.*

![La fenêtre principale, sur un cas fictif](docs/manuel/images/02-fenetre-principale.png)

**État : version de test.** Un résultat important se vérifie avec un second outil.

## Ce qu'elle fait

- **Ouvre** les images E01, AFF4, dd et DMG, les disques de machines virtuelles (VMDK, VHD, VHDX, VDI, QCOW2), les disques branchés, les dossiers, les images de mémoire, et les extractions de téléphones (Cellebrite UFED, GrayKey, sauvegardes d'iPhone).
- **Lit** NTFS, FAT, exFAT, ReFS, APFS, HFS et HFS+, ext2/3/4, XFS, Btrfs, UFS, LVM2 ; retrouve les fichiers supprimés, les partitions perdues et les fichiers sans système de fichiers (*carving*).
- **Déchiffre** avec les mots de passe et les clés du cas : BitLocker, LUKS, APFS, EFS, DMG, trousseaux d'accès, archives, documents Office et PDF, S/MIME et OpenPGP.
- **Extrait** plus de 260 sortes d'artefacts de Windows, macOS, Linux, iOS, Android, des navigateurs web et de la mémoire ; le courrier de Thunderbird, d'Apple Mail et des applications de Windows ; les conversations d'une quarantaine de messageries.
- **Cherche** dans les octets comme dans le contenu indexé, avec reconnaissance de texte (OCR) sur les images, et réunit toutes les dates du cas dans une **Timeline**.
- **Compare** les fichiers à des bases de hashs, exactes ou perceptuelles.
- **Crée** des images E01 et dd, exporte les listes en TSV, CSV, JSON, HTML et XML.

Le [manuel d'utilisation](docs/manuel/Forensics-manuel-utilisateur.pdf) (PDF, en français) décrit chaque écran.

## Les principes

- **La preuve est lue, jamais écrite.** Aucune fonction d'écriture n'existe pour une source, et le système l'ouvre en lecture seule. Un export dans un dossier de la preuve est refusé.
- **Aucune connexion réseau.** Seules les données présentes dans le cas sont utilisées ; ce qui manque est dit absent.
- **Un fichier piégé ne doit rien pouvoir faire.** Les formats sont décodés par l'application, en Rust. Les deux moteurs écrits en C (Tesseract pour l'OCR, FFmpeg pour les vidéos) tournent à part, dans un bac à sable sans fichiers ni réseau.
- **Ce qui n'a pas été lu est dit** : page abîmée, limite atteinte, date douteuse.

## Télécharger

Les versions prêtes à l'emploi sont dans les [Releases](https://github.com/PatriceC29/forensics/releases) : un zip par système, rien à installer. La page de chaque version donne les prérequis et la façon de passer les avertissements de Windows et de macOS (les binaires ne sont pas signés).

## Compiler

Il faut [Rust](https://rustup.rs) (la version est fixée par `rust-toolchain.toml`), [Node.js](https://nodejs.org) 24 et les [prérequis de Tauri](https://tauri.app/start/prerequisites/) de votre système.

```sh
npm install && npm install --prefix ui

# Les trois programmes auxiliaires, avant toute construction de l'application
./scripts/build-device-helper-macos.sh   # macOS ; Windows : scripts\build-device-helper-windows.cmd
./scripts/build-ocr-helper.sh            # Windows : scripts\build-ocr-helper-windows.cmd
./scripts/build-media-helper.sh          # Windows : scripts\build-media-helper-windows.cmd

npm run tauri dev                        # développement
npm run tauri build                      # production, sous target/release/ (passer --release aux trois scripts)
```

Sous Linux, l'assistant de lecture des disques se place à la main :

```sh
cargo build --release -p forensics-device-helper
mkdir -p src-tauri/binaries
cp target/release/forensics-device-helper \
   "src-tauri/binaries/forensics-device-helper-$(rustc -vV | sed -n 's/^host: //p')"
```

L'OCR et les images des vidéos ont chacun leur moteur, facultatif : sans lui, l'option est grisée ou l'image absente.

| Moteur | macOS | Linux | Windows |
|---|---|---|---|
| OCR (Tesseract) | `scripts/prepare-ocr-macos.sh` | `scripts/prepare-ocr-linux.sh`, ou les paquets `libtesseract5` et `tesseract-ocr-fra` | `scripts\prepare-ocr-windows.cmd` |
| Vidéos (FFmpeg) | `scripts/media/build-ffmpeg-unix.sh` | `scripts/media/build-ffmpeg-unix.sh` | `scripts\prepare-media-windows.cmd` |

## Vérifier

```sh
cargo test --workspace
cargo clippy --workspace --all-targets
cargo fmt --all --check
ui/node_modules/.bin/tsc -p ui/tsconfig.app.json --noEmit
npm run lint --prefix ui
npm test --prefix ui
```

## Organisation du dépôt

| Dossier | Contenu |
|---|---|
| `crates/forensics-core` | Le noyau : lecture des sources, systèmes de fichiers, artefacts, recherche, cas. Se teste sans interface. |
| `crates/forensics-device-helper` | Le seul programme lancé avec des droits administrateur : il lit les octets d'un disque, rien d'autre. |
| `crates/forensics-ocr-helper`, `crates/forensics-media-helper` | Les programmes isolés qui chargent Tesseract et FFmpeg. |
| `crates/*-protocol`, `crates/forensics-sandbox` | Les échanges avec ces programmes, et leur bac à sable. |
| `src-tauri` | L'application ([Tauri](https://tauri.app)) : commandes, traitements. |
| `ui` | L'interface (React, TypeScript). |
| `docs/manuel` | Le manuel et l'outillage de ses captures, faites sur des données inventées. |

## Contribuer

Voir [CONTRIBUTING.md](CONTRIBUTING.md). **N'envoyez jamais de données d'une affaire**, ni dans un ticket ni dans un test : seulement des données inventées ou publiques.

## Licence

Code : **GPL-3.0-or-later** ([`LICENSE`](LICENSE)). Logo et icônes : **CC BY-SA 4.0** ([`LICENSE-ARTWORK.md`](LICENSE-ARTWORK.md)). Composants tiers : [`THIRD-PARTY-LICENSES.md`](THIRD-PARTY-LICENSES.md) ; le texte de leurs licences accompagne chaque version (dossier `LICENCES` du zip).

Copyright © 2026 PatriceC29.
