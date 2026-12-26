// The artefacts of the "Enregistreur vidéo" treatment (a video recorder's own records: `dvr.*`,
// see `artifacts::is_dvr_kind`), shown under their own node, never under "Windows".
export function isDvrArtifact(id: string): boolean {
  return id === 'dvr' || id.startsWith('dvr.')
}
