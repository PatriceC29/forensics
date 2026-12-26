#!/usr/bin/env python3
"""Compares the messages the reader found in a journal file with journalctl's.

  journalctl --file=F -o json --no-pager > F.json
  FORENSICS_JOURNAL=F FORENSICS_JOURNAL_OUT=F.mine cargo test -p forensics-core --lib real_journal_file -- --ignored
  journal-compare.py F.json F.mine
"""
import json
import sys


def esc(s):
    return s.replace("\\", "\\\\").replace("\n", "\\n").replace("\t", "\\t")


def text(v):
    if v is None:
        return ""
    if isinstance(v, list):
        return bytes(v).decode("utf-8", errors="replace")
    return v


ref = []
for line in open(sys.argv[1], encoding="utf-8", errors="surrogateescape"):
    line = line.strip()
    if not line:
        continue
    e = json.loads(line)
    prog = text(e.get("SYSLOG_IDENTIFIER")) or text(e.get("_COMM"))
    ref.append(f"{int(e['__REALTIME_TIMESTAMP'])}\t{esc(prog)}\t{esc(text(e.get('MESSAGE')))}")
ref.sort()
mine = [l for l in open(sys.argv[2], encoding="utf-8").read().split("\n") if l]
print("journalctl", len(ref), "reader", len(mine))
missing = set(ref) - set(mine)
extra = set(mine) - set(ref)
print("only journalctl", len(missing), "only reader", len(extra))
for s in list(missing)[:3]:
    print("  J:", s[:160])
for s in list(extra)[:3]:
    print("  R:", s[:160])
sys.exit(0 if not missing and not extra and len(ref) == len(mine) else 1)
