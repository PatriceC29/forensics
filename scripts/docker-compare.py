#!/usr/bin/env python3
"""Compares what the reader finds in a copy of /var/lib/docker with `docker inspect`.

  docker inspect $(docker ps -aq) > inspect.json ; docker image inspect <images> > images.json
  FORENSICS_DOCKER=<copy> FORENSICS_DOCKER_OUT=out.tsv cargo test -p forensics-core --lib real_linux_docker_dir -- --ignored
  docker-compare.py inspect.json images.json out.tsv
"""
import datetime
import json
import sys


def utc(s):
    if not s or s.startswith("0001-01-01"):
        return ""
    d = datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
    return d.astimezone(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


ref = []
for c in json.load(open(sys.argv[1])):
    h, st = c["HostConfig"], c["State"]
    ports = sorted(
        f"{(b['HostIp'] + ':') if b['HostIp'] else ''}{b['HostPort']}->{inner}"
        for inner, bs in (h.get("PortBindings") or {}).items()
        for b in bs
    )
    env = c["Config"].get("Env") or []
    pw = next((e.split("=", 1)[1] for e in env if "PASSWORD" in e.split("=", 1)[0].upper() or "PASSWD" in e.split("=", 1)[0].upper()), "")
    status = "running" if st["Running"] else f"exited ({st['ExitCode']})"
    ref.append(
        "\t".join(
            [
                "C",
                c["Name"].lstrip("/"),
                c["Id"],
                c["Config"]["Image"],
                " ".join([c["Path"]] + (c.get("Args") or [])).strip(),
                utc(c["Created"]),
                utc(st["StartedAt"]),
                utc(st["FinishedAt"]),
                status,
                c["Config"].get("User") or "",
                pw,
                "|".join(ports),
                "|".join(h.get("Binds") or []),
                "yes" if h.get("Privileged") else "",
            ]
        )
    )
for i in json.load(open(sys.argv[2])):
    tags = sorted(t for t in (i.get("RepoTags") or []))
    plat = f"{i['Os']}/{i['Architecture']}"
    ref.append("\t".join(["I", i["Id"].split(":")[1], "|".join(tags), utc(i["Created"]), plat]))
import glob
import os
names = {x["Id"]: x["Name"].lstrip("/") for x in json.load(open(sys.argv[1]))}
for log in glob.glob(os.path.join(os.path.dirname(sys.argv[1]), "containers", "*", "*-json.log")):
    cid = os.path.basename(log)[: -len("-json.log")]
    for line in open(log, encoding="utf-8"):
        e = json.loads(line)
        ref.append("\t".join(["L", names[cid], utc(e["time"]), e["stream"], e["log"].rstrip("\r\n")]))
ref.sort()
mine = [l for l in open(sys.argv[3], encoding="utf-8").read().split("\n") if l]
print("docker", len(ref), "reader", len(mine))
for l in sorted(set(ref) ^ set(mine))[:6]:
    print(("  D: " if l in ref else "  R: ") + l[:240])
sys.exit(0 if ref == mine else 1)
