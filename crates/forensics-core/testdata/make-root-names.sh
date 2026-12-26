#!/bin/bash
# Builds fat_root_names.img.gz, exfat_root_names.img.gz,
# ext4_root_names.img.gz and hfsplus_root_names.img.gz (see README.md): small
# volumes whose root holds real files named like the virtual files the readers
# add there -- "Free space", and "Boot sector" (FAT, exFAT), "Superblock"
# (ext4) or "Volume Header" (HFS+). Linux, as root (mkfs.vfat, mkfs.exfat,
# mkfs.ext4, mkfs.hfsplus, mount).
set -e
here="$(cd "$(dirname "$0")" && pwd)"
out="${OUT:-$here}"
work=$(mktemp -d)
cd "$work"
mkdir m
make() { # <kind> <size> <mkfs...>
  kind=$1; size=$2; shift 2
  truncate -s "$size" "$kind.img"
  "$@" "$kind.img" >/dev/null 2>&1
}
fill() { # <extra name>
  echo "real free" > "m/Free space"
  echo "real $1" > "m/$1"
  echo top > m/top.txt
}
make fat 2M mkfs.vfat -n ROOTNAMES
mount -o loop fat.img m; fill "Boot sector"; umount m
make exfat 4M mkfs.exfat
mount -o loop exfat.img m; fill "Boot sector"; umount m
make hfsplus 4M mkfs.hfsplus -v rootnames
modprobe hfsplus
mount -t hfsplus -o loop,rw hfsplus.img m; fill "Volume Header"; umount m
mkdir d
( cd d && echo "real free" > "Free space" && echo "real Superblock" > Superblock && echo top > top.txt )
truncate -s 2M ext4.img
mkfs.ext4 -q -d d -L rootnames ext4.img
for k in fat exfat ext4 hfsplus; do gzip -9 -n -c "$k.img" > "$out/${k}_root_names.img.gz"; done
cd /
rm -rf "$work"
