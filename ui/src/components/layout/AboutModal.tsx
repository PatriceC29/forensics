import { getVersion } from '@tauri-apps/api/app'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import logo from '../../assets/forensics-logo.png'

// The project's repository, and who holds the rights on the application.
const REPOSITORY = 'https://github.com/PatriceC29/forensics'
const OWNER = 'PatriceC29'

interface AboutModalProps {
  onClose: () => void
}

// "À propos": the logo (on a light panel: its lettering is dark), the
// version, the copyright, the repository's address (selectable, with a
// copy button -- no link opened from here) and the license.
export function AboutModal({ onClose }: AboutModalProps) {
  const { t } = useTranslation()
  const [version, setVersion] = useState<string | null>(null)
  const [copied, setCopied] = useState(false)
  useEffect(() => {
    void getVersion()
      .then(setVersion)
      .catch(() => setVersion(null))
  }, [])
  const copy = () => {
    void navigator.clipboard
      .writeText(REPOSITORY)
      .then(() => setCopied(true))
      .catch(() => setCopied(false))
  }
  return (
    <div className="modal-backdrop">
      <div className="modal about-modal" data-size-key="AboutModal" role="dialog" aria-modal="true">
        <div className="about-logo">
          <img src={logo} alt="Forensics" width={360} />
        </div>
        <h3 className="about-title">
          {t('about.title')}
          {version && (
            <span className="about-version">
              {' '}
              {t('about.version', { version })}
              {__BUILD_COMMIT__ && ` (commit ${__BUILD_COMMIT__})`}
            </span>
          )}
        </h3>
        <dl className="about-list">
          <dt>{t('about.copyright')}</dt>
          <dd>© {new Date().getFullYear()} {OWNER}</dd>
          <dt>{t('about.repository')}</dt>
          <dd>
            <span className="about-url">{REPOSITORY}</span>{' '}
            <button type="button" className="about-copy" onClick={copy}>
              {copied ? t('about.copied') : t('about.copy')}
            </button>
          </dd>
          <dt>{t('about.license')}</dt>
          <dd>{t('about.licenseValue')}</dd>
          <dt>{t('about.artwork')}</dt>
          <dd>{t('about.artworkValue')}</dd>
        </dl>
        <div className="modal-actions">
          <button type="button" onClick={onClose} autoFocus>
            {t('common.close')}
          </button>
        </div>
      </div>
    </div>
  )
}
