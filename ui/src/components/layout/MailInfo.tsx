import { useQueryClient, useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { decryptMailLogins, getMailInfo } from '../../api/tauri'
import { accountLogin } from '../../utils/mailLogins'
import type { MailFileStat, MailScope } from '../../types/bindings'
import { formatBytes } from '../../utils/format'

type Rec = Record<string, unknown>
const str = (v: unknown): string => (v == null || v === '' ? '' : String(v))
const rec = (v: unknown): Rec => (v && typeof v === 'object' ? (v as Rec) : {})
const list = (v: unknown): Rec[] => (Array.isArray(v) ? (v as Rec[]) : [])

// How Thunderbird numbers the authentication of a server (`authMethod`).
const AUTH: Record<string, string> = {
  '1': 'none',
  '2': 'oldPassword',
  '3': 'password',
  '4': 'encrypted',
  '5': 'kerberos',
  '6': 'ntlm',
  '7': 'certificate',
  '8': 'secure',
  '10': 'oauth2',
}

// An outgoing server's connection security (`try_ssl`).
const SMTP_SECURITY: Record<string, string> = {
  '0': 'none',
  '1': 'startTlsIfAvailable',
  '2': 'startTls',
  '3': 'ssl',
}

function Table({ head, rows }: { head?: [string, string]; rows: [string, string][] }) {
  return (
    <div className="partition-table">
      <div className="partition-table-scroll">
        <table>
          {head && (
            <thead>
              <tr>
                <th>{head[0]}</th>
                <th>{head[1]}</th>
              </tr>
            </thead>
          )}
          <tbody>
            {rows.map(([k, v], i) => (
              <tr key={i}>
                <td>{k}</td>
                <td>{v}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}

interface MailInfoProps {
  // The profile or account picked in the tree.
  scope: MailScope
  // The file picked in the table above, if any: its statistics replace the
  // scope's own settings.
  file: MailFileStat | null
  onShowFile: (f: MailFileStat) => void
}

// The "Informations" tab of the Mail view for a profile, an account or one
// of their files: what the client's settings say (servers, identities,
// outgoing servers, the connections it recorded) or, for a mailbox, the
// counts of its messages.
export function MailInfo({ scope, file, onShowFile }: MailInfoProps) {
  const { t } = useTranslation()
  const queryClient = useQueryClient()
  const [masterPassword, setMasterPassword] = useState('')
  const [remember, setRemember] = useState(true)
  const [decryptError, setDecryptError] = useState<string | null>(null)
  const { data: info } = useQuery({
    queryKey: ['mail', 'info', scope.kind, scope.id],
    queryFn: () => getMailInfo(scope),
    enabled: scope.kind === 'profile' || scope.kind === 'account',
  })
  const label = (key: string) => t(`mail.setting.${key}`, key)
  const heading = (key: string) => (
    <h4 className="modal-subheading">{t(`mail.info.sections.${key}`, key)}</h4>
  )

  if (file) {
    const count = (n: number) => String(n)
    const rows: [string, string][] = [
      [t('mail.files.columns.path'), file.path],
      [t('mail.files.columns.role'), t(`mail.files.role.${file.role}`)],
      [t('mail.files.columns.account'), file.account],
      [t('mail.files.columns.folder'), file.folder],
      [t('mail.files.columns.size'), file.size != null ? formatBytes(file.size) : ''],
    ]
    if (file.role === 'mailbox') {
      rows.push(
        [t('mail.stats.messages'), count(file.messages)],
        [t('mail.stats.unread'), count(file.unread)],
        [t('mail.stats.read'), count(file.messages - file.unread)],
        [t('mail.stats.replied'), count(file.replied)],
        [t('mail.stats.forwarded'), count(file.forwarded)],
        [t('mail.stats.starred'), count(file.starred)],
        [t('mail.stats.deleted'), count(file.deleted)],
        [t('mail.stats.attachments'), count(file.withAttachments)],
        [t('mail.stats.encrypted'), count(file.encrypted)],
        [t('mail.stats.signed'), count(file.signed)],
        [t('mail.stats.threads'), count(file.threads)],
        [t('mail.stats.first'), str(file.first)],
        [t('mail.stats.last'), str(file.last)],
      )
    }
    return (
      <div className="mail-info">
        <Table head={[t('mainPanel.metadataField'), t('mainPanel.metadataValue')]} rows={rows} />
        <button type="button" onClick={() => onShowFile(file)}>
          {t('mail.showInBrowser')}
        </button>
      </div>
    )
  }

  if (scope.kind !== 'profile' && scope.kind !== 'account') {
    return (
      <div className="mail-info">
        <p className="modal-note">{t('mail.infoPick')}</p>
      </div>
    )
  }
  if (!info?.details) return <div className="mail-info" />
  const d = rec(info.details)
  const data = rec(d.data)
  const field = t('mainPanel.metadataField')
  const value = t('mainPanel.metadataValue')

  const logins = (all: Rec[]) =>
    all.length === 0 ? (
      <p className="modal-note">{t('mail.info.noLogins')}</p>
    ) : (
      <div className="partition-table">
        <div className="partition-table-scroll">
          <table>
            <thead>
              <tr>
                {['host', 'username', 'password', 'created', 'lastUsed', 'passwordChanged', 'timesUsed'].map((k) => (
                  <th key={k}>{t(`mail.info.login.${k}`, k)}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {all.map((l, i) => (
                <tr key={i}>
                  <td>{str(l.hostname)}</td>
                  <td>{str(l.username)}</td>
                  <td>{str(l.password)}</td>
                  <td>{str(l.created)}</td>
                  <td>{str(l.lastUsed)}</td>
                  <td>{str(l.passwordChanged)}</td>
                  <td className="windows-artifact-number">{str(l.timesUsed)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    )

  // The state of the saved logins' decryption, and the master password form
  // when the profile has one the case's secrets do not match.
  const decryptPanel = (profileId: number, status: Rec) => {
    const state = str(status.state)
    if (state === 'decrypted') {
      return (
        <p className="modal-note">
          {t('mail.info.decrypt.done', { with: t(`mail.info.decrypt.with.${str(status.with)}`, str(status.with)) })}
        </p>
      )
    }
    if (state !== 'locked') return <p className="modal-note">{t('mail.info.decrypt.noKey')}</p>
    const submit = async () => {
      setDecryptError(null)
      try {
        const r = await decryptMailLogins(profileId, masterPassword, remember)
        if (r.state === 'locked') setDecryptError(t('mail.info.decrypt.wrong'))
        else setMasterPassword('')
        await queryClient.invalidateQueries({ queryKey: ['mail', 'info'] })
      } catch (e) {
        setDecryptError(String(e))
      }
    }
    return (
      <div className="mail-info-decrypt">
        <p className="modal-note">{t('mail.info.decrypt.locked')}</p>
        <input
          type="text"
          value={masterPassword}
          placeholder={t('mail.info.decrypt.placeholder')}
          onChange={(e) => setMasterPassword(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && masterPassword && void submit()}
        />{' '}
        <label>
          <input type="checkbox" checked={remember} onChange={(e) => setRemember(e.target.checked)} />{' '}
          {t('mail.info.decrypt.remember')}
        </label>{' '}
        <button type="button" disabled={!masterPassword} onClick={() => void submit()}>
          {t('mail.info.decrypt.button')}
        </button>
        {decryptError && <p className="modal-error">{decryptError}</p>}
      </div>
    )
  }

  if (scope.kind === 'profile') {
    return (
      <div className="mail-info">
        {heading('profile')}
        <Table
          head={[field, value]}
          rows={[
            [t('mail.info.client'), t(`mail.clients.${str(d.client)}`, str(d.client))],
            [t('mail.info.name'), str(d.name)],
            [t('mail.info.root'), str(d.root)],
          ]}
        />
        {heading('logins')}
        {logins(list(data.logins))}
        {decryptPanel(scope.id, rec(data.loginsDecryption))}
        {list(data.pgpKeys).length > 0 && (
          <>
            {heading('pgpKeys')}
            <div className="partition-table">
              <div className="partition-table-scroll">
                <table>
                  <thead>
                    <tr>
                      {['identity', 'fingerprint', 'kind', 'file'].map((k) => (
                        <th key={k}>{t(`mail.info.pgp.${k}`, k)}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {list(data.pgpKeys).map((k, i) => (
                      <tr key={i} title={str(k.file)}>
                        <td>{(Array.isArray(k.userIds) ? (k.userIds as string[]) : []).join(', ')}</td>
                        <td>{str(k.fingerprint)}</td>
                        <td>{k.secret === true ? t('mail.info.pgp.secret') : t('mail.info.pgp.public')}</td>
                        <td>{str(k.file).split('/').pop() ?? ''}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </>
        )}
      </div>
    )
  }

  // An account.
  const settings = rec(data.settings)
  const known = new Set([
    'hostname',
    'port',
    'userName',
    'type',
    'socketType',
    'authMethod',
    'name',
    'directory',
    'directory-rel',
    'storeContractID',
    'password',
  ])
  const auth = str(settings.authMethod)
  const identities = list(data.identities)
  const smtps = identities.filter((i) => Object.keys(rec(i.smtpSettings)).length > 0)
  const seen = new Set<string>()
  const outgoing = smtps.filter((i) => {
    const k = str(i.smtpKey)
    if (seen.has(k)) return false
    seen.add(k)
    return true
  })
  const others = Object.entries(settings).filter(([k]) => !known.has(k))
  const plainPassword = str(settings.password)
  // The profile's saved login for this server, decrypted when the key opened.
  const saved = accountLogin(list(d.logins), {
    kind: str(d.kind),
    hostname: str(d.hostname),
    username: str(d.username),
  })

  return (
    <div className="mail-info">
      {heading('account')}
      <Table
        head={[field, value]}
        rows={[
          [t('mail.info.name'), str(d.name)],
          [
            t('mail.info.email'),
            identities
              .map((i) => str(i.email))
              .filter(Boolean)
              .join(', '),
          ],
          [t('mail.info.kind'), str(d.kind)],
          [t('mail.info.store'), str(d.store)],
          [t('mail.info.serverDir'), str(d.serverDir)],
        ]}
      />
      {str(d.hostname) && (
        <>
          {heading('server')}
          <Table
            head={[field, value]}
            rows={[
              [t('mail.info.hostname'), str(d.hostname)],
              [t('mail.info.port'), str(data.port)],
              [t('mail.info.security'), str(data.security)],
              [
                t('mail.info.authMethod'),
                auth ? `${t(`mail.info.auth.${AUTH[auth] ?? 'other'}`, auth)} (${auth})` : '',
              ],
              [t('mail.info.username'), str(d.username)],
              [
                t('mail.info.password'),
                plainPassword
                  ? `${plainPassword} (${t('mail.info.passwordInPrefs')})`
                  : saved
                    ? `${str(saved.password)} (${t(saved.from === 'keychain' ? 'mail.info.passwordInKeychain' : 'mail.info.passwordInLogins')})`
                    : t('mail.info.passwordNotRecovered'),
              ],
            ]}
          />
        </>
      )}
      {identities.length > 0 && (
        <>
          {heading('identities')}
          <div className="partition-table">
            <div className="partition-table-scroll">
              <table>
                <thead>
                  <tr>
                    {['name', 'email', 'replyTo', 'organization', 'smtp'].map((k) => (
                      <th key={k}>{t(`mail.info.identity.${k}`, k)}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {identities.map((i, n) => (
                    <tr key={n}>
                      <td>{str(i.name)}</td>
                      <td>{str(i.email)}</td>
                      <td>{str(i.replyTo)}</td>
                      <td>{str(i.organization)}</td>
                      <td>{str(i.smtp)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
      {outgoing.map((i, n) => {
        const s = rec(i.smtpSettings)
        const sec = str(s.try_ssl)
        const sa = str(s.authMethod)
        return (
          <div key={n}>
            {heading('smtp')}
            <Table
              head={[field, value]}
              rows={[
                [t('mail.info.hostname'), str(s.hostname)],
                [t('mail.info.port'), str(s.port)],
                [
                  t('mail.info.security'),
                  sec ? t(`mail.info.smtpSecurity.${SMTP_SECURITY[sec] ?? 'other'}`, sec) : '',
                ],
                [
                  t('mail.info.authMethod'),
                  sa ? `${t(`mail.info.auth.${AUTH[sa] ?? 'other'}`, sa)} (${sa})` : '',
                ],
                [t('mail.info.username'), str(s.username)],
                [t('mail.info.name'), str(s.description)],
              ]}
            />
          </div>
        )
      })}
      {heading('logins')}
      {logins(list(d.logins))}
      <p className="modal-note">{t('mail.info.passwordNote')}</p>
      {others.length > 0 && (
        <>
          {heading('other')}
          <Table
            head={[field, value]}
            rows={others.map(([k, v]) => [label(k), str(v)] as [string, string])}
          />
        </>
      )}
    </div>
  )
}
