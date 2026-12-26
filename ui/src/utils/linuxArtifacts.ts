// The catalogue's artefacts the **Artefacts Linux** treatment reads (the
// `linux_*` groups and their `linux.*` children): a platform's catalogue of its
// own, shown under its own node in the Artefacts tab and kept out of the other
// treatments (see `artifacts::is_linux_kind`).
export function isLinuxArtifact(id: string): boolean {
  return id.startsWith('linux')
}
