import { useState } from 'react'
import { useTranslation } from 'react-i18next'

interface LockedVolumeNoticeProps {
  // The refusal as the backend wrote it (it carries the volume's own hint).
  message: string
  // Tries a password (kept in the case's secrets with `remember`): whether it opens.
  tryPassword: (password: string, remember: boolean) => Promise<boolean>
  // The volume opened with the password: look at it again.
  onUnlocked: () => void
}

// An encrypted volume no secret of the case opens (APFS, an iPhone backup,
// BitLocker, LUKS; an encrypted disk image being added): asks for the password
// (or recovery key) right here. A wrong one is kept nowhere; a right one joins
// the case's secrets when ticked, else lasts until the case is closed.
export function LockedVolumeNotice({ message, tryPassword, onUnlocked }: LockedVolumeNoticeProps) {
  const { t } = useTranslation()
  const [password, setPassword] = useState('')
  const [remember, setRemember] = useState(true)
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState<'wrong' | { error: string } | null>(null)

  async function submit() {
    if (password === '' || busy) return
    setBusy(true)
    setResult(null)
    try {
      if (await tryPassword(password, remember)) {
        setPassword('')
        onUnlocked()
      } else {
        setResult('wrong')
      }
    } catch (e) {
      setResult({ error: String(e) })
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="locked-volume">
      <div className="locked-volume-title">{t('lockedVolume.title')}</div>
      <p className="locked-volume-message">{message}</p>
      <form
        className="locked-volume-form"
        onSubmit={(e) => {
          e.preventDefault()
          void submit()
        }}
      >
        <input
          type="password"
          value={password}
          placeholder={t('lockedVolume.placeholder')}
          onChange={(e) => setPassword(e.target.value)}
          autoFocus
        />
        <button type="submit" disabled={busy || password === ''}>
          {t('lockedVolume.open')}
        </button>
      </form>
      <label className="locked-volume-remember">
        <input type="checkbox" checked={remember} onChange={(e) => setRemember(e.target.checked)} />
        {t('lockedVolume.remember')}
      </label>
      <div className="locked-volume-status" aria-live="polite">
        {result === 'wrong' && t('lockedVolume.wrong')}
        {result !== null && result !== 'wrong' && result.error}
      </div>
    </div>
  )
}
