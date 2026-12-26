#!/usr/bin/env python3
"""Reads the same thumbnails as the reader with Python (struct + zlib only) and compares.

  FORENSICS_THUMBS=<copy of ~/.cache/thumbnails> FORENSICS_THUMBS_OUT=out.tsv \
    cargo test -p forensics-core --lib real_linux_thumbnail_dir -- --ignored
  thumbnail-compare.py <copy of ~/.cache/thumbnails> out.tsv
"""
import datetime
import os
import struct
import sys
import urllib.parse
import zlib


def chunks(data):
    at = 8
    while at + 12 <= len(data):
        n, kind = struct.unpack(">I4s", data[at : at + 8])
        yield kind, data[at + 8 : at + 8 + n]
        if kind in (b"IDAT", b"IEND"):
            return
        at += 12 + n


ref = []
root = sys.argv[1]
for dirpath, _, files in os.walk(root):
    for f in files:
        p = os.path.join(dirpath, f)
        rel = os.path.relpath(p, root)
        data = open(p, "rb").read()
        if data[:8] != b"\x89PNG\r\n\x1a\n":
            continue
        text, w, h = {}, 0, 0
        for kind, d in chunks(data):
            if kind == b"IHDR":
                w, h = struct.unpack(">II", d[:8])
            elif kind == b"tEXt":
                k, _, v = d.partition(b"\0")
                text[k.decode()] = v.decode("latin-1")
            elif kind == b"iTXt":
                k, _, rest = d.partition(b"\0")
                comp, rest = rest[0], rest[2:]
                _, _, rest = rest.partition(b"\0")
                _, _, rest = rest.partition(b"\0")
                if comp == 0:
                    text[k.decode()] = rest.decode("utf-8", "replace")
        uri = text.get("Thumb::URI")
        if not uri:
            continue
        path = urllib.parse.unquote(uri[7:]) if uri.startswith("file://") else uri
        mt = text.get("Thumb::MTime")
        when = (
            datetime.datetime.fromtimestamp(int(mt), datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
            if mt
            else ""
        )
        ref.append(f"{rel}\t{path}\t{when}\t{text.get('Thumb::Size', '')}\t{w} x {h}")
ref.sort()
mine = [l for l in open(sys.argv[2], encoding="utf-8").read().split("\n") if l]
print("python", len(ref), "reader", len(mine))
print("only python", len(set(ref) - set(mine)), "only reader", len(set(mine) - set(ref)))
for s in list(set(ref) ^ set(mine))[:4]:
    print("  ", s[:200])
sys.exit(0 if ref == mine else 1)
