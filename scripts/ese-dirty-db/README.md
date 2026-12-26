# Dirty ESE databases for testing the log replay

`gen.cs` (C#, the engine's own API, `esent.dll`) makes a database the way a crash leaves one: `phase1` creates a table of 1 200 rows and shuts down cleanly, `phase2` attaches it, inserts, updates, deletes, re-inserts and adds to a counter in committed transactions, leaves one open and **kills itself** (no `JetTerm`). `light` keeps the pages from splitting (rows only), `heavy` (the default) splits pages, `merge` deletes whole runs of rows so that pages are merged, `ddl`/`ddl2`/`ddl3` make, change and drop tables and indexes and roll transactions back, `stress` (with `ESE_SMALL_CACHE=1`) leaves a big transaction open in a tiny cache so that pages are written with its changes, `shrink` (with `ESE_SHRINK=1`) asks the file to shrink.

In a Windows VM, with `csc.exe` of .NET Framework 4:

```
csc /out:gen.exe gen.cs
gen.exe phase1 C:\dir 8192 8
gen.exe phase2 C:\dir 8192 8 light
```

(`8192` the page size, the last number of `phase1`/`phase2` the byte count of the index key description, 8.) Then `esentutl /r edb /i /d <a copy of dir>` recovers a copy: the oracle. `stage.cmd <dir> <page size> <mode> [small|shrink]` does it all (paths of the author's VM: edit them).

Check (core crate, `ignored` test): `FORENSICS_ESE_DIR=<dir of the logs> FORENSICS_ESE_DB=<dir>/data.edb FORENSICS_ESE_ORACLE=<recovered data.edb> cargo test -p forensics-core --lib real_replay_changes_rows -- --ignored --nocapture`.
