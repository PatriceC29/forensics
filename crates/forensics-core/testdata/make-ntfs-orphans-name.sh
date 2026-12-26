#!/bin/bash
# Builds ntfs_orphans_name.img.gz (see README.md): a 3 MiB NTFS volume whose
# root holds a real folder named "[orphans]" (with mine.txt), a real file
# named "Free space", top.txt, and a folder "gone" (with inner.txt) deleted. Linux, as root (mkntfs, ntfs-3g).
set -e
out="${OUT:-$(cd "$(dirname "$0")" && pwd)}/ntfs_orphans_name.img.gz"
work=$(mktemp -d)
cd "$work"
truncate -s 3M o.img
mkntfs -F -q -Q o.img >/dev/null 2>&1
mkdir m
ntfs-3g o.img m
mkdir "m/[orphans]"
echo real > "m/[orphans]/mine.txt"
mkdir m/gone
echo bye > m/gone/inner.txt
echo top > m/top.txt
echo "real free" > "m/Free space"
sync
rm -rf m/gone
umount m
gzip -9 -n -c o.img > "$out"
cd /
rm -rf "$work"
