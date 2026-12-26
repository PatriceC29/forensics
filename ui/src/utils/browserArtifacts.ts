// The catalogue's artefacts the **Navigateurs web** treatment reads (the
// `browsers` group and its children): shown under their own node in the
// Artefacts tab and kept out of "Artefacts Windows…" (see
// `artifacts::is_browser_kind`).
export function isBrowserArtifact(id: string): boolean {
  return id === 'browsers' || id.startsWith('browsers.')
}
