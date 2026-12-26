// The catalogue's artefacts the **Mail** treatment reads (Windows 10 Mail's
// contacts, calendar, calls..., Thunderbird's calendar and tasks): shown under "Mail" in the Artefacts tab and
// kept out of the "Windows" node and of "Artefacts Windows…" (see
// `artifacts::is_mail_kind`).
export function isMailArtifact(id: string): boolean {
  return mailArtifactClient(id) !== null
}

// The mail client whose profiles an artefact is shown under: Windows 10's
// Mail app (`windows_mail.*`), Thunderbird's calendar (`thunderbird.*`) or Apple Mail's
// index (`apple_mail.*`).
export function mailArtifactClient(id: string): string | null {
  for (const client of ['windows_mail', 'thunderbird', 'apple_mail']) {
    if (id === client || id.startsWith(`${client}.`)) return client
  }
  return null
}
