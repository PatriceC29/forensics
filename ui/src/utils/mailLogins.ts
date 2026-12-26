type Rec = Record<string, unknown>

const text = (v: unknown): string => (v == null ? '' : String(v))

// The saved login of the profile an account signs in with: its host (the
// logins are keyed `imap://host`, `pop3://host`, `news://host`), the same
// user name when several share a host, never an outgoing (`smtp://`) one.
export function accountLogin(
  logins: Rec[],
  account: { kind: string; hostname: string; username: string },
): Rec | undefined {
  const host = account.hostname.trim().toLowerCase()
  if (!host) return undefined
  const scheme = account.kind === 'nntp' ? 'news' : account.kind.toLowerCase()
  const onHost = logins.filter((l) => {
    const h = text(l.hostname).toLowerCase()
    return h.endsWith(`://${host}`) && !h.startsWith('smtp://') && text(l.password) !== ''
  })
  const score = (l: Rec) =>
    (text(l.hostname).toLowerCase().startsWith(`${scheme}://`) ? 2 : 0) +
    (account.username && text(l.username) === account.username ? 1 : 0)
  return onHost.sort((a, b) => score(b) - score(a))[0]
}
