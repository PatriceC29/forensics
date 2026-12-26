// The artefacts the Messageries treatment reads beside a messenger's store
// (`forensics_core::artifacts::MESSENGER_KINDS`: qTox's log), shown under that
// messenger in the Artefacts tab, never under "Windows".
export function messengerArtifactApp(id: string): string | null {
  for (const app of ['qtox']) {
    if (id === app || id.startsWith(`${app}.`)) return app
  }
  return null
}

export function isMessengerArtifact(id: string): boolean {
  return messengerArtifactApp(id) !== null
}
