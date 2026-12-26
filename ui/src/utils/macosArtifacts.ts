// The catalogue's artefacts the **Artefacts macOS** treatment reads (the
// `macos_*` groups and their `macos.*` children): shown under their own node in
// the Artefacts tab and kept out of "Artefacts Windows…" (see
// `artifacts::is_macos_kind`).
export function isMacosArtifact(id: string): boolean {
  return id.startsWith('macos')
}
