// The catalogue's artefacts the **Artefacts mémoire** treatment reads (the
// `memory_*` groups and their `memory.*` children): a memory image's own
// catalogue, shown under its own node in the Artefacts tab and kept out of the
// other treatments (see `artifacts::is_memory_kind`).
export function isMemoryArtifact(id: string): boolean {
  return id.startsWith('memory')
}
