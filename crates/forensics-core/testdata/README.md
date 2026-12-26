# Fixtures de test

- `ntfs_basic.img` : image NTFS réelle de 2 Mio (`testdata/testfs1` du dépôt
  [ColinFinck/ntfs](https://github.com/ColinFinck/ntfs), licence MIT OR
  Apache-2.0, générée par `mkntfs`/`ntfs-3g` — voir `create-testfs1.sh` dans
  ce même dépôt). Contient un fichier résident (`file-with-12345`, 5 octets),
  un fichier non-résident (`1000-bytes-file`), un fichier sparse
  (`sparse-file`, données au début et à la fin) et 512 sous-dossiers
  (`many_subdirs/`, force un index `$I30` "large" avec `$INDEX_ALLOCATION`).
- `hfsplus_multileaf.img.gz` / `apfs_multileaf.img.gz` : volumes HFS+ (1 Mio)
  et APFS (2 Mio) créés par macOS (`hdiutil create -layout NONE`), avec un
  dossier `many/` de 60 fichiers vides aux noms longs (assez pour que ses
  enregistrements de catalogue s'étalent sur plusieurs feuilles du B-tree)
  et `many/deep/leaf.txt` (`hello\n`). Non-régression d'un bug où seules
  les entrées de la dernière feuille d'un dossier étaient listées.
- `hfsplus_hardlink.img.gz` : volume HFS+ de 1 Mio créé par macOS
  (`hdiutil create -fs HFS+ -layout NONE`), avec `a/orig.txt` et son lien
  physique `b/link.txt` (`ln`), plus `plain.txt`. Les deux noms sont des
  enregistrements `hlnk` pointant sur `iNode<n>` du dossier privé.
- `apfs_encrypted_macos15.dmg.gz` : image de 16 Mio (GPT, conteneur à 20 480
  blocs) faite par macOS 15.8 -- `diskutil apfs createContainer`, puis
  `diskutil apfs addVolume ... Chiffre -passphrase motdepasse-test
  -passphraseHint "indice de test"` -- avec `hello.txt`, `docs/n.txt` et
  `big.bin` (300 000 octets, MD5 `3f8873b0f85fd1d7a39cdfbee8fcbe0d`). Un volume
  FileVault de macOS actuel : KEK de 256 bits, enveloppes de 40 octets, VEK de
  256 bits. Test : `keybag::tests::a_volume_made_by_macos_15_...`.
- `compressed/` : `sample.txt` (texte de 36 366 octets) compressé par l'outil de
  référence de chaque format (`gzip -n`, `bzip2`, `xz`, `lzma`, `zstd`,
  `compress`, `lz4` Python), une archive `sample.tar` (bsdtar, pax : nom
  long, lien symbolique, lien physique), `sample.tar.gz`, et deux 7z faits
  par py7zr (`sample.7z` solide avec un dossier entre deux fichiers d'un
  même bloc, `encrypted.7z`).
- `archives/` : petits échantillons de la suite de tests de libarchive
  (BSD-2-Clause, `LICENSE-libarchive`) faits par les outils d'origine (RAR
  4/5, 7-Zip, cabarc, LHa, cpio, mkisofs, rpmbuild), et `sample.xar` fait
  par le `xar` de macOS. Valeurs attendues relevées avec `bsdtar`.
  Archives protégées (mot de passe `motdepasse`, texte inventé) :
  `zip_zipcrypto.zip` (`zip -P` de macOS, chiffrement PKWARE),
  `zip_aes256.zip` et `zip_aes128.zip` (`bsdtar --options
  zip:encryption=aes256|aes128`, AES de WinZip).
- `dmg/encrypted_aes128_udzo.dmg`, `dmg/encrypted_aes256_udrw.dmg` : images
  faites par `hdiutil create -encryption AES-128|AES-256 -stdinpass` (mot de
  passe inventé `motdepasse`, format compressé UDZO et lecture/écriture UDRW),
  un volume HFS+ `SECRET`/`RW` contenant `secret.txt` (texte inventé).
- `luks_small.img` : volume LUKS1 de 12 Kio (aes-xts-plain64, sha256, phrase
  `correct horse battery`) écrit par le constructeur des tests de
  `crypto::luks` (`write_the_small_volume_fixture`) ; ouvert par les tests de
  l'application (saisie sur un volume verrouillé).
- `defender/DetectionHistory/` : l'historique de détection du même Windows 11
  (les deux détections du fichier de test EICAR), comparé à
  `Get-MpThreatDetection` sur la machine.
- `ntfs_efs.img.gz` : volume NTFS de 15 Mio (disque virtuel d'un Windows 11
  de test) où l'utilisateur `efstest` (mot de passe inventé `motdepasse`,
  compte supprimé depuis) a chiffré par EFS `Secret/rapport.txt` (un
  secteur) et `Secret/long.txt` (6 372 octets) ; ses dossiers `Crypto`,
  `Protect` et `SystemCertificates` y sont copiés sous
  `Users/efstest/AppData/Roaming/Microsoft`, comme sur le volume système.
- `defender/Quarantine/` : la quarantaine d'un Windows 11 de test après deux
  détections du fichier de test antivirus EICAR (le second avec ses dates
  posées d'avance : création 2001, modification 2002, accès 2003). Le fichier
  y reste chiffré par Defender ; les tests comparent son SHA-1.
- `office/encrypted/` : documents Office protégés par mot de passe de la
  suite de tests de msoffcrypto-tool (MIT, `LICENSE-msoffcrypto-tool`), mot
  de passe `Password1234_` : `example_password.docx` (Agile, SHA-512),
  `ecma376agile_sha1_password.xlsx` (Agile, SHA-1),
  `ecma376standard_password.docx` (Standard, Office 2007),
  `rc4cryptoapi_password.doc`/`.xls` (Word/Excel 97-2003, RC4 CryptoAPI), et le résultat
  attendu de quatre d'entre eux (`example.docx`,
  `ecma376standard_password_plain.docx`, `rc4cryptoapi_password_plain.doc`/`.xls`),
  comparé octet pour octet.
- `zip_sample.zip` / `zip_zip64.zip` : archives créées par le `zip` de
  macOS — `stored.txt` (stocké, date fixée en UTC), `docs/big.txt` (79 500
  octets, deflate), `emptydir/`, `été.txt` (nom UTF-8 sans le drapeau),
  `inner.zip` (ZIP imbriqué contenant `inner.txt`), `a/b/c.txt` (sans
  enregistrements de dossier, `zip -D`), `secret.txt` (chiffré, `zip -P`) ;
  la seconde avec les enregistrements ZIP64 forcés (`zip -fz`).
- `ntfs_orphans_name.img.gz` : volume NTFS de 3 Mio (`mkntfs`/`ntfs-3g`,
  `make-ntfs-orphans-name.sh`, même dossier) dont la racine a un vrai dossier
  `[orphans]` (avec `mine.txt`), un vrai fichier `Free space`, `top.txt`, et
  un dossier `gone` supprimé. Les tests
  (`filesystem::ntfs::tests::a_real_orphans_folder_keeps_its_path`,
  `filesystem::container::tests::a_real_file_named_like_a_virtual_one_keeps_its_path`)
  vérifient que le vrai dossier et le vrai fichier gardent leur chemin, et que
  ceux du lecteur prennent `[orphans] (2)` et `Free space (2)`.
- `fat_root_names.img.gz`, `exfat_root_names.img.gz`, `ext4_root_names.img.gz`,
  `hfsplus_root_names.img.gz` : petits volumes (`make-root-names.sh`, même
  dossier : `mkfs.vfat`, `mkfs.exfat`, `mkfs.ext4`, `mkfs.hfsplus`) dont la
  racine a de vrais fichiers nommés comme les fichiers virtuels que les
  lecteurs y ajoutent : `Free space`, et `Boot sector` (FAT, exFAT),
  `Superblock` (ext4) ou `Volume Header` (HFS+), contenu `real <nom>`.
- `ntfs_wof.vhd.gz` : VHD fixe NTFS de 4 Mio créé sous Windows 11
  (`make-ntfs-wof.ps1`, même dossier) : le même fichier d'environ 64 Kio
  (texte, bloc pseudo-aléatoire incompressible, texte), compressé par
  Windows lui-même en CompactOS/WOF avec chacun des quatre algorithmes
  (`xpress4k.bin`, `xpress8k.bin`, `xpress16k.bin`, `lzx.bin`). Le test
  (`filesystem::ntfs::tests::reads_wof_compressed_files_with_every_algorithm`)
  régénère ce contenu et le compare octet pour octet.
- `certificates/` : une clé RSA 1024 bits et son certificat auto-signé
  (CN « Alice Martin », O « Exemple », alice@example.org ; inventés), faits
  avec OpenSSL 4.1 et ne protégeant rien : `cert.der`, `cert.pem`,
  `key_pkcs1.der`, `key_pkcs8.der`, et des PKCS#12 du même couple --
  `aes.pfx` (mot de passe `Secret123`, défaut d'OpenSSL 3 : PBES2, PBKDF2-SHA256,
  AES-256-CBC, MAC SHA-256), `des3.pfx` (`Secret123`, PBE-SHA1-3DES, MAC SHA-1),
  `empty.pfx` (mot de passe vide), et `rounds.pfx` (`Secret123`, 1 000 001
  tours : un de trop pour être lu). Tests : `crypto::x509`, `crypto::pkcs12`,
  `case::certificates`, et la paire du trousseau iOS
  (`a_keychains_certificate_comes_with_its_private_key`).
  Chiffrés pour ce certificat : par OpenSSL, `aes256.p7m`, `des3.p7m`,
  `oaep.p7m` (AES-128, OAEP), `ber.p7m` (longueurs ouvertes),
  `aes128gcm.p7m`/`aes192gcm.p7m`/`aes256gcm.p7m` (AES-GCM,
  `AuthEnvelopedData`), `other.p7m`
  (pour un autre certificat, « Bob Durand »), `smime.eml` et
  `smime_signed.eml` (signé puis chiffré, à la façon d'Outlook) ; par GnuPG
  2.5.24 (`gpgsm --cipher-algo`), `gpgsm_aes128gcm.p7m` et
  `gpgsm_aes256gcm.p7m` ; de Bouncy Castle (licence MIT,
  `AuthEnvelopedDataTest.Sample1`), `bouncycastle_aes128gcm.p7m` et sa clé
  `bouncycastle_key.der` ; par pyHanko
  0.38 (`PubKeySecurityHandler`), `pubsec_aes256.pdf` et `pubsec_aes128.pdf`
  (texte « Secret page »). Tests : `crypto::cms`, `mail::smime`,
  `viewer::images::pdf::crypt`.
