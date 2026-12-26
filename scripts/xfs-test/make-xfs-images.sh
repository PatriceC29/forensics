#!/bin/bash
# Builds XFS test volumes with the Linux kernel and writes, for each, the
# reference manifest (sha256 of every regular file, every symlink target) the
# reader is compared with. Run as root on a Linux machine with xfsprogs.
#
#   make-xfs-images.sh <output dir>
#
# Each volume `<name>.raw` comes with `<name>.sha`, `<name>.links` and
# `<name>.counts`. On the Mac:
#   FORENSICS_XFS_IMG=<name>.raw FORENSICS_XFS_MANIFEST=<name>.manifest \
#     cargo test -p forensics-core --lib real_xfs_volume -- --ignored --nocapture
# then compare with scripts/xfs-test/compare.py <name>.
set -e
OUT=${1:?output dir}
mkdir -p "$OUT"
MNT=$(mktemp -d)

populate() {
  d=$1
  mkdir -p "$d/small" "$d/many" "$d/long" "$d/links" "$d/dev"
  for i in 1 2 3 4 5; do echo "file $i" > "$d/small/f$i.txt"; done
  : > "$d/small/empty"
  (cd "$d/many" && seq -f 'file%06g' 1 30000 | xargs touch)
  lname=$(printf 'n%.0s' $(seq 1 240))
  for i in $(seq 1 200); do echo "$i" > "$d/long/${lname}$i"; done
  head -c 3000000 /dev/urandom > "$d/big.bin"
  dd if=/dev/urandom of="$d/frag.bin" bs=4k count=16384 status=none
  for i in $(seq 1 2 16383); do fallocate -p -o $((i * 4096)) -l 4096 "$d/frag.bin"; done
  truncate -s 3G "$d/sparse.bin"
  for at in 4096 1073741824 3221220352; do
    printf 'mark-%s' "$at" | dd of="$d/sparse.bin" bs=1 seek="$at" conv=notrunc status=none
  done
  fallocate -l 1M "$d/pre.bin"
  printf 'hello' | dd of="$d/pre.bin" bs=1 seek=500000 conv=notrunc status=none
  cp --reflink=always "$d/big.bin" "$d/big.reflink" 2>/dev/null || true
  ln -s short-target "$d/links/short"
  ln -s "$(printf 'x%.0s' $(seq 1 1000))" "$d/links/long"
  ln "$d/small/f1.txt" "$d/links/hard"
  mkfifo "$d/dev/fifo"
  mknod "$d/dev/null2" c 1 3
  echo accents > "$d/small/é ü 日本 name.txt"
  echo gone > "$d/small/deleted.txt"; rm "$d/small/deleted.txt"
  p="$d/deep"; for i in $(seq 1 40); do p="$p/d$i"; done; mkdir -p "$p"; echo bottom > "$p/leaf.txt"
}

build() {
  name=$1; shift
  img="$OUT/$name.raw"
  rm -f "$img"
  truncate -s 3G "$img"
  mkfs.xfs -q -f "$@" "$img"
  mount -o loop "$img" "$MNT"
  populate "$MNT"
  sync
  umount "$MNT"
  mount -o loop,ro,norecovery,nouuid "$img" "$MNT"
  (cd "$MNT" && find . -type f -print0 | sort -z | xargs -0 sha256sum > "$OUT/$name.sha"
   find . -type l -printf 'link  %l  %p\n' > "$OUT/$name.links"
   echo "dirs $(find . -type d | wc -l) files $(find . -type f | wc -l) links $(find . -type l | wc -l)" > "$OUT/$name.counts")
  umount "$MNT"
  echo "$name: $(cat "$OUT/$name.counts") $(xfs_db -r -c 'sb 0' -c 'p versionnum dirblklog blocklog inodesize' "$img" | tr '\n' ' ')"
}

build v5-default -m crc=1
build v4-ftype   -m crc=0 -n ftype=1
build v4-noftype -m crc=0 -n ftype=0
build v4-512     -m crc=0 -b size=512 -i size=256 -n size=4096
build v5-64kdir  -m crc=1 -n size=65536
build v4-ci      -m crc=0 -n version=ci
rmdir "$MNT"
