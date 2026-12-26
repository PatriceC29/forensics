#!/bin/bash
# Makes systemd journals in each compression (XZ, LZ4, ZSTD) and layout (regular, compact) with the
# machine's own journald (a temporary drop-in sets SYSTEMD_JOURNAL_COMPRESS / SYSTEMD_JOURNAL_COMPACT,
# removed at the end), with journalctl's own JSON of each for scripts/journal-compare.py. Run as root on a
# Linux machine with a persistent journal; OUT below is where the files go.
OUT=/media/psf/Home/xfs_work/journals
D=/etc/systemd/system/systemd-journald.service.d
J=$(ls -d /var/log/journal/*/)
gen() { # name, env lines...
  name=$1; shift
  mkdir -p $D
  { echo "[Service]"; for e in "$@"; do echo "Environment=$e"; done; } > $D/zz-test.conf
  systemctl daemon-reload; systemctl restart systemd-journald
  journalctl --rotate; sleep 1
  before=$(ls $J | md5sum)
  big=$(head -c 3000 /dev/zero | tr '\0' 'x')
  for i in $(seq 1 400); do logger -t jtest-$name "line $i $big é\"quote\\ back"; done
  logger -t jtest-$name -p auth.info "sshd test: Accepted password for alice from 10.0.0.9 port 22 ssh2"
  sync; journalctl --rotate; sleep 1
  f=$(ls -t $J*.journal | grep -v "user-" | head -2 | tail -1)
  # the archived file that holds our lines
  for c in $(ls -t ${J}system@*.journal | head -3); do
    if journalctl --file=$c -t jtest-$name -o cat --no-pager 2>/dev/null | grep -q "line 400"; then f=$c; break; fi
  done
  cp "$f" $OUT/gen-$name.journal
  journalctl --file=$OUT/gen-$name.journal -o json --no-pager > $OUT/gen-$name.json 2>/dev/null
  echo "$name: $(journalctl --file=$OUT/gen-$name.journal --header | grep Incompatible)"
}
gen xz-compact SYSTEMD_JOURNAL_COMPRESS=XZ
gen lz4-compact SYSTEMD_JOURNAL_COMPRESS=LZ4
gen zstd-regular SYSTEMD_JOURNAL_COMPRESS=ZSTD SYSTEMD_JOURNAL_COMPACT=0
gen xz-regular SYSTEMD_JOURNAL_COMPRESS=XZ SYSTEMD_JOURNAL_COMPACT=0
rm -f $D/zz-test.conf; rmdir $D 2>/dev/null
systemctl daemon-reload; systemctl restart systemd-journald
echo restored
