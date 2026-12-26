# ReFS test volume

Windows 11 Pro formats ReFS only as a Dev Drive (4 KiB clusters, ≥ 50 GB, sparse VHDX).
Run in the Windows VM, in this order (`powershell -ExecutionPolicy Bypass -File …`):

1. `refs-make.ps1` – a 60 GB expandable VHDX at `C:\refs-test`, mounted as `R:`, formatted as a Dev Drive.
2. `refs-fill.ps1` – fragmented files, a directory of 12 000 files, odd names, streams, links, a sparse file, a block clone, a deleted file; writes `C:\refs-test\manifest.txt` (`path|size|SHA-256`).
3. `refs-export.ps1` – dismounts and copies the VHDX and the manifest to `\\Mac\Home\refs-test-tmp\`.

Then, on the Mac:

```sh
FORENSICS_REFS_IMG=~/refs-test-tmp/devdrive.vhdx FORENSICS_REFS_MANIFEST=~/refs-test-tmp/manifest.txt \
  cargo test -p forensics-core --lib real_refs_manifest -- --ignored --nocapture
```
