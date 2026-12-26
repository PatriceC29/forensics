// The catalogue's artefacts the **Artefacts iOS** treatment reads (the `ios_*`
// groups and their `ios.*` children): a platform's catalogue of its own, shown
// under its own node in the Artefacts tab and kept out of the other treatments
// (see `artifacts::is_ios_kind`).
export function isIosArtifact(id: string): boolean {
  return id.startsWith('ios')
}
