import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { deleteCaseCertificate, importCaseCertificate, listCaseCertificates, pickFile } from '../../api/tauri'
import type { CaseCertificateDto } from '../../types/bindings'

// The "Certificats" tab of "Secrets du cas…": the case's certificates and their
// private keys (`case::certificates`), imported here (`.cer`, `.crt`, `.pem`,
// `.pfx`, `.p12`) or found by a treatment (an iPhone's keychain). A `.pfx` none of
// the case's passwords opens asks for its own; the password row is always drawn
// (greyed out until then), so nothing moves when it is needed.
export function CaseCertificatesSection() {
  const { t } = useTranslation()
  const [rows, setRows] = useState<CaseCertificateDto[]>([])
  const [selected, setSelected] = useState<Set<number>>(new Set())
  const [busy, setBusy] = useState(false)
  const [status, setStatus] = useState<string | null>(null)
  // A PKCS#12 file waiting for its password.
  const [pending, setPending] = useState<string | null>(null)
  const [password, setPassword] = useState('')
  const [remember, setRemember] = useState(true)

  async function reload() {
    setRows(await listCaseCertificates())
  }

  useEffect(() => {
    reload().catch((e) => setStatus(t('common.error', { detail: String(e) })))
    // Loaded once on mount.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  async function importFile(path: string, typed: string | null) {
    setBusy(true)
    setStatus(t('caseSecretsModal.certificateReading'))
    try {
      const done = await importCaseCertificate(path, typed, typed !== null && remember)
      if (done.outcome === 'needsPassword') {
        setPending(path)
        setStatus(
          typed === null ? t('caseSecretsModal.certificateNeedsPassword') : t('caseSecretsModal.certificateWrongPassword'),
        )
        return
      }
      setPending(null)
      setPassword('')
      setStatus(
        done.outcome === 'notACertificate'
          ? t('caseSecretsModal.notACertificate')
          : done.outcome === 'unsupported'
            ? t('caseSecretsModal.certificateUnsupported')
            : [
                t('caseSecretsModal.certificatesImported', {
                  count: done.certificates,
                  withKey: done.withKey,
                  new: done.new,
                }),
                done.unread > 0 && t('caseSecretsModal.certificateUnread', { n: done.unread }),
              ]
                .filter(Boolean)
                .join(' '),
      )
      await reload()
    } catch (e) {
      setStatus(t('common.error', { detail: String(e) }))
    } finally {
      setBusy(false)
    }
  }

  async function handleImport() {
    const path = await pickFile()
    if (path) await importFile(path, null)
  }

  async function handleDelete() {
    const ids = rows.map((r) => r.id).filter((id) => selected.has(id))
    setBusy(true)
    try {
      for (const id of ids) await deleteCaseCertificate(id)
      setSelected(new Set())
      await reload()
    } catch (e) {
      setStatus(t('common.error', { detail: String(e) }))
    } finally {
      setBusy(false)
    }
  }

  function toggle(id: number) {
    setSelected((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  return (
    <div className="bitlocker-secrets-section bitlocker-secrets-section--certificates">
      <div className="bitlocker-secrets-section-header">
        <span className="bitlocker-secrets-icon" aria-hidden="true">
          📄
        </span>
        <h4>{t('caseSecretsModal.certificatesHeading')}</h4>
      </div>
      <p className="modal-note">{t('caseSecretsModal.certificatesIntro')}</p>
      <div className="bitlocker-secrets-body">
        <div className="bitlocker-secrets-controls">
          <button type="button" disabled={busy} onClick={() => void handleImport()}>
            {t('caseSecretsModal.importCertificate')}
          </button>
          <div className="settings-row-input">
            <input
              type="password"
              value={password}
              disabled={busy || pending === null}
              placeholder={t('caseSecretsModal.certificatePasswordPlaceholder')}
              title={pending ?? t('caseSecretsModal.certificatePasswordIdle')}
              onChange={(e) => setPassword(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && pending && password !== '') void importFile(pending, password)
              }}
            />
            <button
              type="button"
              disabled={busy || pending === null || password === ''}
              title={pending === null ? t('caseSecretsModal.certificatePasswordIdle') : undefined}
              onClick={() => pending && void importFile(pending, password)}
            >
              {t('caseSecretsModal.openCertificate')}
            </button>
          </div>
          <label>
            <input
              type="checkbox"
              checked={remember}
              disabled={busy || pending === null}
              onChange={(e) => setRemember(e.target.checked)}
            />{' '}
            {t('caseSecretsModal.rememberCertificatePassword')}
          </label>
          <p className="modal-note" style={{ visibility: status ? 'visible' : 'hidden' }}>
            {status ?? ' '}
          </p>
        </div>
        <div className="bitlocker-secrets-table-wrap">
          {rows.length === 0 ? (
            <p className="modal-note">{t('caseSecretsModal.none')}</p>
          ) : (
            <div className="partition-table bitlocker-secrets-table">
              <div className="partition-table-scroll">
                <table>
                  <thead>
                    <tr>
                      <th />
                      <th>{t('caseSecretsModal.certificateSubject')}</th>
                      <th>{t('caseSecretsModal.certificateIssuer')}</th>
                      <th>{t('caseSecretsModal.certificateValidity')}</th>
                      <th>{t('caseSecretsModal.certificateKey')}</th>
                      <th>{t('caseSecretsModal.certificateThumbprint')}</th>
                      <th>{t('caseSecretsModal.certificateOrigin')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map((row) => (
                      <tr key={row.id}>
                        <td>
                          <input type="checkbox" checked={selected.has(row.id)} onChange={() => toggle(row.id)} />
                        </td>
                        <td>{row.subject}</td>
                        <td>{row.issuer}</td>
                        <td>
                          {row.notBefore} → {row.notAfter} UTC
                        </td>
                        <td>
                          {row.keyBits === null
                            ? t('caseSecretsModal.certificateNoKey')
                            : t('caseSecretsModal.certificateKeyBits', { bits: row.keyBits })}
                        </td>
                        <td>
                          <code>{row.thumbprint}</code>
                        </td>
                        <td>{row.origin}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
        <div className="bitlocker-secrets-delete">
          <button
            type="button"
            className="modal-action-danger bitlocker-secrets-delete-btn"
            disabled={busy || !rows.some((r) => selected.has(r.id))}
            title={t('caseSecretsModal.deleteSelected')}
            aria-label={t('caseSecretsModal.deleteSelected')}
            onClick={() => void handleDelete()}
          >
            🗑
          </button>
        </div>
      </div>
    </div>
  )
}
