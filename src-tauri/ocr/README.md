# OCR engine (bundled as the app's `ocr/` resource)

`lib/` (Tesseract's libraries) and `tessdata/` (the `<language>.traineddata`
files) are staged here by `scripts/prepare-ocr-macos.sh` (macOS) or
`scripts/prepare-ocr-windows.cmd` (Windows) before `npm run tauri build`; they
are build artefacts, not source, and ignored by git. Linux uses the
distribution's packages instead (declared in `tauri.conf.json`). Without them
the app builds and runs, with OCR greyed out.
