import { useEffect, useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import {
  addCaseSecretBekFile,
  addCaseSecretKeyfile,
  addCaseSecretPassword,
  addCaseSecretRecoveryKey,
  deleteCaseSecret,
  exportCaseSecretPasswordList,
  importCaseSecretPasswordList,
  listCaseSecrets,
  pickFile,
  pickPasswordListDestination,
} from '../../api/tauri'
import type { CaseSecretDto } from '../../types/bindings'
import { CaseCertificatesSection } from './CaseCertificatesSection'

interface CaseSecretsModalProps {
  onClose: () => void
}

type TabKey = 'password' | 'bitlocker' | 'certificates'

// "Secrets du cas…" (Source menu, §17) -- a case-wide trousseau, not a
// BitLocker-only one: a plain password is reusable against a protected
// archive or a LUKS passphrase prompt once those modules exist, which is
// why it gets its own tab rather than living under a "BitLocker" heading.
// `open_partition` tries every password/recovery-key/BEK row here
// automatically against any locked BitLocker volume it opens; every module
// that needs a password reads the same list. Three-column layout per section
// (input/import controls, item list, delete action), after the mock-up
// the user supplied.
export function CaseSecretsModal({ onClose }: CaseSecretsModalProps) {
  const { t } = useTranslation()
  const [activeTab, setActiveTab] = useState<TabKey>('password')
  const [secrets, setSecrets] = useState<CaseSecretDto[]>([])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [selected, setSelected] = useState<Set<number>>(new Set())
  // What the last export said (its place is always drawn: nothing moves when it appears).
  const [exported, setExported] = useState<string | null>(null)

  const [newPassword, setNewPassword] = useState('')
  const [newRecoveryKey, setNewRecoveryKey] = useState('')
  const [newBekPath, setNewBekPath] = useState('')
  const [newKeyfilePath, setNewKeyfilePath] = useState('')

  async function reload() {
    setSecrets(await listCaseSecrets())
  }

  useEffect(() => {
    void run(reload)
    // Loaded once on mount -- `run` itself is stable enough (defined
    // below, closes over nothing that changes across renders).
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  async function run(action: () => Promise<unknown>) {
    setBusy(true)
    setError(null)
    try {
      await action()
      await reload()
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  function toggleSelected(id: number) {
    setSelected((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  async function handleAddPassword() {
    const value = newPassword
    if (value === '') return
    await run(() => addCaseSecretPassword(value))
    setNewPassword('')
  }

  async function handleImportPasswordList() {
    const path = await pickFile()
    if (!path) return
    await run(() => importCaseSecretPasswordList(path))
  }

  async function handleExportPasswordList() {
    const path = await pickPasswordListDestination()
    if (!path) return
    setBusy(true)
    setError(null)
    setExported(null)
    try {
      const done = await exportCaseSecretPasswordList(path)
      setExported(
        t('caseSecretsModal.exported', { count: done.count, path: done.path }) +
          (done.skipped > 0 ? ' ' + t('caseSecretsModal.exportSkipped', { count: done.skipped }) : ''),
      )
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  async function handleAddRecoveryKey() {
    const value = newRecoveryKey.trim()
    if (value === '') return
    await run(() => addCaseSecretRecoveryKey(value))
    setNewRecoveryKey('')
  }

  async function handleBrowseBek() {
    const path = await pickFile()
    if (path) setNewBekPath(path)
  }

  async function handleAddBek() {
    const path = newBekPath.trim()
    if (path === '') return
    await run(() => addCaseSecretBekFile(path))
    setNewBekPath('')
  }

  async function handleBrowseKeyfile() {
    const path = await pickFile()
    if (path) setNewKeyfilePath(path)
  }

  async function handleAddKeyfile() {
    const path = newKeyfilePath.trim()
    if (path === '') return
    await run(() => addCaseSecretKeyfile(path))
    setNewKeyfilePath('')
  }

  async function handleDeleteSelected(rows: CaseSecretDto[]) {
    const ids = rows.map((r) => r.id).filter((id) => selected.has(id))
    if (ids.length === 0) return
    await run(async () => {
      for (const id of ids) await deleteCaseSecret(id)
    })
    setSelected((prev) => {
      const next = new Set(prev)
      for (const id of ids) next.delete(id)
      return next
    })
  }

  // Three columns, after the mock-up: the input/import controls on the
  // left, the item list just right of centre, and the delete action on
  // the far right.
  function section(
    modifier: 'password' | 'recovery' | 'bek' | 'keyfile',
    icon: string,
    heading: string,
    intro: string,
    valueHeading: string,
    kind: CaseSecretDto['kind'],
    controls: ReactNode,
  ) {
    const rows = secrets.filter((s) => s.kind === kind)
    const anySelected = rows.some((r) => selected.has(r.id))
    return (
      <div className={`bitlocker-secrets-section bitlocker-secrets-section--${modifier}`}>
        <div className="bitlocker-secrets-section-header">
          <span className="bitlocker-secrets-icon" aria-hidden="true">
            {icon}
          </span>
          <h4>{heading}</h4>
        </div>
        <p className="modal-note">{intro}</p>
        <div className="bitlocker-secrets-body">
          <div className="bitlocker-secrets-controls">{controls}</div>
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
                        <th>#</th>
                        <th>{valueHeading}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {rows.map((row, index) => (
                        <tr key={row.id}>
                          <td>
                            <input
                              type="checkbox"
                              checked={selected.has(row.id)}
                              onChange={() => toggleSelected(row.id)}
                            />
                          </td>
                          <td>{index + 1}</td>
                          <td>{row.label}</td>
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
              disabled={busy || !anySelected}
              title={t('caseSecretsModal.deleteSelected')}
              aria-label={t('caseSecretsModal.deleteSelected')}
              onClick={() => void handleDeleteSelected(rows)}
            >
              🗑
            </button>
          </div>
        </div>
      </div>
    )
  }

  const passwordSection = section(
    'password',
    '🔑',
    t('caseSecretsModal.passwordsHeading'),
    t('caseSecretsModal.passwordsIntro'),
    t('caseSecretsModal.passwordColumn'),
    'password',
    <>
      <div className="settings-row-input">
        <input
          type="text"
          value={newPassword}
          placeholder={t('caseSecretsModal.passwordPlaceholder')}
          onChange={(e) => setNewPassword(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter') void handleAddPassword()
          }}
        />
        <button
          type="button"
          disabled={busy || newPassword === ''}
          onClick={() => void handleAddPassword()}
        >
          {t('common.add')}
        </button>
      </div>
      <button type="button" disabled={busy} onClick={() => void handleImportPasswordList()}>
        {t('caseSecretsModal.importPasswordList')}
      </button>
      <button
        type="button"
        disabled={busy || !secrets.some((s) => s.kind === 'password')}
        title={
          secrets.some((s) => s.kind === 'password')
            ? t('caseSecretsModal.exportPasswordListHint')
            : t('caseSecretsModal.exportNone')
        }
        onClick={() => void handleExportPasswordList()}
      >
        {t('caseSecretsModal.exportPasswordList')}
      </button>
    </>,
  )

  const recoveryKeySection = section(
    'recovery',
    '🔑',
    t('caseSecretsModal.recoveryKeysHeading'),
    t('caseSecretsModal.recoveryKeysIntro'),
    t('caseSecretsModal.recoveryKeyColumn'),
    'recovery_key',
    <div className="settings-row-input">
      <input
        type="text"
        value={newRecoveryKey}
        placeholder={t('caseSecretsModal.recoveryKeyPlaceholder')}
        onChange={(e) => setNewRecoveryKey(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === 'Enter') void handleAddRecoveryKey()
        }}
      />
      <button
        type="button"
        disabled={busy || newRecoveryKey.trim() === ''}
        onClick={() => void handleAddRecoveryKey()}
      >
        {t('common.add')}
      </button>
    </div>,
  )

  const bekSection = section(
    'bek',
    '📄',
    t('caseSecretsModal.bekHeading'),
    t('caseSecretsModal.bekIntro'),
    t('caseSecretsModal.bekColumn'),
    'bek',
    <div className="settings-row-input">
      <input
        type="text"
        value={newBekPath}
        placeholder={t('caseSecretsModal.bekPlaceholder')}
        onChange={(e) => setNewBekPath(e.target.value)}
      />
      <button type="button" disabled={busy} onClick={() => void handleBrowseBek()}>
        {t('common.browse')}
      </button>
      <button type="button" disabled={busy || newBekPath.trim() === ''} onClick={() => void handleAddBek()}>
        {t('common.add')}
      </button>
    </div>,
  )

  // Key files of LUKS volumes: picked here, or found on a volume by the Linux
  // artefacts (`/etc/crypttab`).
  const keyfileSection = section(
    'keyfile',
    '🗝',
    t('caseSecretsModal.keyfileHeading'),
    t('caseSecretsModal.keyfileIntro'),
    t('caseSecretsModal.keyfileColumn'),
    'keyfile',
    <div className="settings-row-input">
      <input
        type="text"
        value={newKeyfilePath}
        placeholder={t('caseSecretsModal.keyfilePlaceholder')}
        onChange={(e) => setNewKeyfilePath(e.target.value)}
      />
      <button type="button" disabled={busy} onClick={() => void handleBrowseKeyfile()}>
        {t('common.browse')}
      </button>
      <button
        type="button"
        disabled={busy || newKeyfilePath.trim() === ''}
        onClick={() => void handleAddKeyfile()}
      >
        {t('common.add')}
      </button>
    </div>,
  )

  return (
    <div className="modal-backdrop">
      <div className="modal modal--xwide" data-size-key="CaseSecretsModal" role="dialog" aria-modal="true">
        <h3>
          <span aria-hidden="true">🔒 </span>
          {t('caseSecretsModal.heading')}
        </h3>
        <p className="modal-note">{t('caseSecretsModal.intro')}</p>

        <div className="tab-bar">
          <button
            type="button"
            className={activeTab === 'password' ? 'active' : ''}
            onClick={() => setActiveTab('password')}
          >
            🔑 {t('caseSecretsModal.passwordsTab')}
          </button>
          <button
            type="button"
            className={activeTab === 'bitlocker' ? 'active' : ''}
            onClick={() => setActiveTab('bitlocker')}
          >
            🔒 {t('caseSecretsModal.bitlockerTab')}
          </button>
          <button
            type="button"
            className={activeTab === 'certificates' ? 'active' : ''}
            onClick={() => setActiveTab('certificates')}
          >
            📄 {t('caseSecretsModal.certificatesTab')}
          </button>
        </div>

        <div hidden={activeTab !== 'password'}>{passwordSection}</div>
        <div hidden={activeTab !== 'bitlocker'}>
          {recoveryKeySection}
          {bekSection}
          {keyfileSection}
        </div>
        <div hidden={activeTab !== 'certificates'}>
          <CaseCertificatesSection />
        </div>

        {error && <div className="modal-error">{t('common.error', { detail: error })}</div>}
        <p className="modal-note" style={{ visibility: exported ? 'visible' : 'hidden' }}>
          {exported ?? '\u00a0'}
        </p>

        <div className="bitlocker-secrets-info-banner">
          <span aria-hidden="true">ℹ️</span>
          <span>{t('caseSecretsModal.footerNote')}</span>
        </div>

        <div className="modal-actions">
          <button type="button" onClick={onClose}>
            {t('common.close')}
          </button>
        </div>
      </div>
    </div>
  )
}
