# Contribuer à Forensics

Merci de votre intérêt. Le code est sous **GPL-3.0-or-later** ; les illustrations sous **CC BY-SA 4.0** (voir `LICENSE-ARTWORK.md`).

## Certificat d'origine du développeur (DCO)

Chaque commit proposé doit comporter une ligne :

```
Signed-off-by: Prénom Nom <adresse@exemple.org>
```

Elle atteste que vous avez le droit de soumettre cette contribution sous la licence du projet (texte ci-dessous). Vous **conservez votre copyright** ; aucun accord de cession n'est demandé.

Ajoutez-la automatiquement avec :

```sh
git commit -s -m "Message"
```

Un commit déjà fait : `git commit --amend -s` (le dernier) ou `git rebase --signoff <base>` (plusieurs). Le nom et l'adresse sont ceux de `git config user.name` / `user.email`.

Une pull request dont un commit n'est pas signé n'est pas acceptée.

Ce dépôt reçoit les fichiers de chaque version en un seul commit : une contribution acceptée y paraît avec la version suivante.

## Règles de référence du projet

- **Aucune donnée d'une affaire**, ni dans un ticket, ni dans un test, ni dans un commentaire ou un message de commit : seulement des données inventées, ou des images d'étude publiques citées comme telles.
- **Aucun code copié depuis un outil tiers** (X-Ways, 7-Zip, GIMP, Inkscape, LibRaw, qemu, ffmpeg…), même sous licence compatible : les formats sont réimplémentés d'après leurs spécifications publiques.
- **La preuve est lue, jamais écrite**, et l'application ne se connecte jamais au réseau.
- **Un fichier lu peut être piégé** : pas de panique, pas de boucle sans fin, pas d'allocation dictée par une taille lue sur le disque. Un nouveau lecteur vient avec son test de troncature et de corruption (`damaged_*_never_panic`).

Certains commentaires du code renvoient à des documents de travail (`CLAUDE.md`, `HISTORY.md`, `TODO*.md`, le cahier des charges, `docs/…`) qui ne sont pas publiés.

## Developer Certificate of Origin, version 1.1

```
Developer Certificate of Origin
Version 1.1

Copyright (C) 2004, 2006 The Linux Foundation and its contributors.

Everyone is permitted to copy and distribute verbatim copies of this
license document, but changing it is not allowed.


Developer's Certificate of Origin 1.1

By making a contribution to this project, I certify that:

(a) The contribution was created in whole or in part by me and I
    have the right to submit it under the open source license
    indicated in the file; or

(b) The contribution is based upon previous work that, to the best
    of my knowledge, is covered under an appropriate open source
    license and I have the right under that license to submit that
    work with modifications, whether created in whole or in part
    by me, under the same open source license (unless I am
    permitted to submit under a different license), as indicated
    in the file; or

(c) The contribution was provided directly to me by some other
    person who certified (a), (b) or (c) and I have not modified
    it.

(d) I understand and agree that this project and the contribution
    are public and that a record of the contribution (including all
    personal information I submit with it, including my sign-off) is
    maintained indefinitely and may be redistributed consistent with
    this project or the open source license(s) involved.
```
