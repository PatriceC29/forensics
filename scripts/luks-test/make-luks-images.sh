#!/bin/bash
# Builds LUKS volumes with cryptsetup, in each header version / cipher / KDF the reader
# supports, each holding an ext4 filesystem with files of every kind, and writes the
# reference manifest (sha256 of every file) the unlocked volume is compared with.
# Run as root on a Linux machine with cryptsetup.
#
#   make-luks-images.sh <output dir>
#
# Pass phrase of every volume: "correct horse battery"; LUKS2 volumes also have a second
# key slot ("second slot phrase"). Then on the Mac:
#   FORENSICS_XFS_IMG=<name>.img FORENSICS_LUKS_PASS=<phrase> FORENSICS_XFS_MANIFEST=<name>.manifest \
#     cargo test -p forensics-core --lib real_xfs_volume -- --ignored --nocapture
# and scripts/xfs-test/compare.py <name>.
set -e
OUT=${1:?output dir}
mkdir -p "$OUT"
PASS="correct horse battery"
PASS2="second slot phrase"
MNT=$(mktemp -d)

populate() {
  d=$1
  mkdir -p "$d/docs" "$d/many" "$d/deep/a/b/c"
  for i in 1 2 3 4 5; do echo "document $i" > "$d/docs/f$i.txt"; done
  (cd "$d/many" && seq -f 'f%04g' 1 800 | xargs touch)
  head -c 3000000 /dev/urandom > "$d/random.bin"
  head -c 70000 /dev/zero | tr '\0' 'z' > "$d/zeros.txt"
  echo bottom > "$d/deep/a/b/c/leaf.txt"
  ln -s docs/f1.txt "$d/link"
  echo "é accents ü" > "$d/accents é.txt"
}

build() { # name, then cryptsetup luksFormat options
  name=$1; shift
  img="$OUT/$name.img"
  rm -f "$img"
  truncate -s 64M "$img"
  printf '%s' "$PASS" | cryptsetup luksFormat -q --batch-mode "$@" "$img" -
  # A second key slot, to try the other pass phrase against (the new key comes from a file).
  printf '%s' "$PASS2" > "$OUT/.k2"
  printf '%s' "$PASS" | cryptsetup luksAddKey -q --pbkdf-force-iterations 1000 --pbkdf-memory 32768 --key-file=- "$img" "$OUT/.k2" 2>/dev/null \
    || printf '%s' "$PASS" | cryptsetup luksAddKey -q --key-file=- "$img" "$OUT/.k2"
  rm -f "$OUT/.k2"
  printf '%s' "$PASS" | cryptsetup open "$img" "t-$name" -
  mkfs.ext4 -q -F "/dev/mapper/t-$name"
  mount "/dev/mapper/t-$name" "$MNT"
  populate "$MNT"
  sync
  (cd "$MNT" && find . -type f -print0 | sort -z | xargs -0 sha256sum > "$OUT/$name.sha"
   find . -type l -printf 'link  %l  %p\n' > "$OUT/$name.links"
   echo "dirs $(find . -type d | wc -l) files $(find . -type f | wc -l) links $(find . -type l | wc -l)" > "$OUT/$name.counts")
  umount "$MNT"
  cryptsetup close "t-$name"
  echo "$name: $(cat "$OUT/$name.counts") $(cryptsetup luksDump "$img" | grep -E 'Version|cipher:|PBKDF:' | tr -s ' \n\t' ' ')"
}

build luks1-xts      --type luks1 --cipher aes-xts-plain64 --key-size 512 --hash sha256 --iter-time 100
build luks1-xts256   --type luks1 --cipher aes-xts-plain64 --key-size 256 --hash sha1 --iter-time 100
build luks1-cbc      --type luks1 --cipher aes-cbc-essiv:sha256 --key-size 256 --hash sha256 --iter-time 100
build luks2-argon2id --type luks2 --cipher aes-xts-plain64 --key-size 512 --pbkdf argon2id --pbkdf-memory 65536 --pbkdf-parallel 2 --iter-time 100
build luks2-argon2i  --type luks2 --cipher aes-xts-plain64 --key-size 256 --pbkdf argon2i --pbkdf-memory 32768 --pbkdf-parallel 1 --iter-time 100
build luks2-pbkdf2-4k --type luks2 --cipher aes-xts-plain64 --key-size 512 --pbkdf pbkdf2 --hash sha512 --sector-size 4096 --iter-time 100
build luks2-cbc      --type luks2 --cipher aes-cbc-essiv:sha256 --key-size 256 --pbkdf pbkdf2 --iter-time 100
rmdir "$MNT"
