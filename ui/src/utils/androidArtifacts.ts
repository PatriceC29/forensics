// The catalogue's artefacts the **Artefacts Android** treatment reads (the
// `android_*` groups and their `android.*` children): a platform's catalogue of
// its own, shown under its own node in the Artefacts tab and kept out of the
// other treatments (see `artifacts::is_android_kind`).
export function isAndroidArtifact(id: string): boolean {
  return id.startsWith('android')
}
