import { useQuery } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getCpuCount, getSettings, listHashAlgorithms, pickFolder, saveSettings } from '../../api/tauri'
import { queryClient } from '../../api/queryClient'
import type { TranslationKey } from '../../i18n'
import type { AppSettings } from '../../types/bindings'
import { CASE_FIELDS } from '../../utils/caseFields'
import { resetModalSizes } from '../../utils/modalSizes'
import { applyTheme, THEMES } from '../../utils/theme'
import { TIMEZONE_OPTIONS } from '../../utils/timezones'

interface SettingsModalProps {
  onClose: () => void
}

type Tab = 'general' | 'case' | 'folders' | 'treatments'

const TABS: { id: Tab; labelKey: TranslationKey }[] = [
  { id: 'general', labelKey: 'settingsModal.tabGeneral' },
  { id: 'case', labelKey: 'settingsModal.tabCase' },
  { id: 'folders', labelKey: 'settingsModal.tabFolders' },
  { id: 'treatments', labelKey: 'settingsModal.tabTreatments' },
]

type FolderFieldKey =
  | 'casesFolder'
  | 'diskImagesFolder'
  | 'tempFilesFolder'
  | 'extractedDataFolder'
  | 'hashDatabasesFolder'

const FOLDER_FIELDS: {
  key: FolderFieldKey
  labelKey: TranslationKey
  // Shown while unset: what an empty field means.
  placeholderKey?: TranslationKey
}[] = [
  { key: 'casesFolder', labelKey: 'settingsModal.folderCases' },
  { key: 'diskImagesFolder', labelKey: 'settingsModal.folderImages' },
  { key: 'extractedDataFolder', labelKey: 'settingsModal.folderExtracted' },
  {
    key: 'hashDatabasesFolder',
    labelKey: 'settingsModal.folderHashDatabases',
    placeholderKey: 'settingsModal.hashDatabasesFolderDefault',
  },
  { key: 'tempFilesFolder', labelKey: 'settingsModal.folderTemp' },
]

// Memory one open disk image may spend on decompressed chunks. Measured on
// a real 118 GB E01 (a full deleted/orphan scan): 1.53 s at 128 MB, 1.32 s
// at 256 MB, 0.94 s at 512 MB -- worth real memory on a machine that has
// it, which is exactly why this is the analyst's call and not a constant.
const IMAGE_CACHE_OPTIONS = [64, 128, 256, 512, 1024, 2048]

// Each language's own name in itself (endonym) -- deliberately NOT run
// through t(), same convention every OS/app language picker follows (an
// English UI still lists "Français", not "French" translated back). Kept
// open to more than 'fr'/'en' at the type level (AppSettings.language is a
// plain string on the wire too) -- adding a language later only needs a
// new catalog + a new <option>, never a type change here.
const LANGUAGE_OPTIONS: { value: string; label: string }[] = [
  { value: 'fr', label: 'Français' },
  { value: 'en', label: 'English' },
]

const THEME_LABEL: Record<string, TranslationKey> = {
  system: 'settingsModal.themeSystem',
  light: 'settingsModal.themeLight',
  dark: 'settingsModal.themeDark',
}

const EMPTY_SETTINGS: AppSettings = {
  casesFolder: null,
  diskImagesFolder: null,
  tempFilesFolder: null,
  extractedDataFolder: null,
  hashDatabasesFolder: null,
  recentCases: [],
  caseFieldDefaults: {},
  language: 'fr',
  theme: 'system',
  defaultTimezone: null,
  imageCacheMb: 256,
  treatmentThreads: 0,
  hash1Algorithm: 'SHA-1',
  hash2Algorithm: 'SHA-256',
  autoSave: true,
  defaultSizeLimit: { on: false, value: 1, unit: 'GB' },
}

export function SettingsModal({ onClose }: SettingsModalProps) {
  const { t, i18n } = useTranslation()
  const { data, isLoading, error } = useQuery({
    queryKey: ['settings'],
    queryFn: getSettings,
  })
  const { data: cpuCount } = useQuery({
    queryKey: ['cpuCount'],
    queryFn: getCpuCount,
    staleTime: Infinity,
  })
  const { data: hashAlgorithms } = useQuery({
    queryKey: ['hashAlgorithms'],
    queryFn: listHashAlgorithms,
    staleTime: Infinity,
  })
  const [values, setValues] = useState<AppSettings>(EMPTY_SETTINGS)
  const [tab, setTab] = useState<Tab>('general')
  const [isSaving, setIsSaving] = useState(false)
  const [sizesReset, setSizesReset] = useState(false)

  useEffect(() => {
    if (data) setValues(data)
  }, [data])

  async function handleBrowse(key: FolderFieldKey) {
    const folder = await pickFolder()
    if (folder) setValues((v) => ({ ...v, [key]: folder }))
  }

  async function handleSave() {
    setIsSaving(true)
    try {
      await saveSettings(values)
      // The browser's Hash 1/Hash 2 columns (headings and digests) follow
      // these settings: refresh them, and every open listing's overlay.
      void queryClient.invalidateQueries({ queryKey: ['settings'] })
      void queryClient.invalidateQueries({ queryKey: ['fsDir'] })
      // Applied on save, not on change, to match the Annuler/Enregistrer
      // contract every other field here already has.
      applyTheme(values.theme)
      await i18n.changeLanguage(values.language)
      onClose()
    } finally {
      setIsSaving(false)
    }
  }

  // Threads: "every core" (0), then each count up to the machine's -- and a
  // saved count above it (settings from a bigger machine) kept selectable.
  const cores = cpuCount ?? 1
  const threadCounts = Array.from({ length: cores }, (_, i) => i + 1)
  if (values.treatmentThreads > cores) threadCounts.push(values.treatmentThreads)

  return (
    <div className="modal-backdrop">
      <div className="modal modal--wide" data-size-key="SettingsModal" role="dialog" aria-modal="true">
        <h3>{t('settingsModal.title')}</h3>

        <div className="tab-bar settings-tabs" role="tablist">
          {TABS.map(({ id, labelKey }) => (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={tab === id}
              className={tab === id ? 'active' : ''}
              onClick={() => setTab(id)}
            >
              {t(labelKey)}
            </button>
          ))}
        </div>

        {isLoading && <div className="partition-table-status">{t('common.loading')}</div>}
        {error && (
          <div className="modal-error">
            {t('settingsModal.loadError', { detail: String(error) })}
          </div>
        )}

        {!isLoading && (
          <div className="settings-tab" role="tabpanel">
            {tab === 'general' && (
              <>
                <div className="settings-row">
                  <label htmlFor="settings-language">{t('settingsModal.language')}</label>
                  <select
                    id="settings-language"
                    value={values.language}
                    onChange={(e) => setValues((v) => ({ ...v, language: e.target.value }))}
                  >
                    {LANGUAGE_OPTIONS.map(({ value, label }) => (
                      <option key={value} value={value}>
                        {label}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="settings-row">
                  <label htmlFor="settings-theme">{t('settingsModal.theme')}</label>
                  <select
                    id="settings-theme"
                    value={values.theme}
                    onChange={(e) => setValues((v) => ({ ...v, theme: e.target.value }))}
                  >
                    {THEMES.map((theme) => (
                      <option key={theme} value={theme}>
                        {t(THEME_LABEL[theme])}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="settings-row">
                  <label htmlFor="settings-default-timezone">
                    {t('settingsModal.defaultTimezone')}
                  </label>
                  <select
                    id="settings-default-timezone"
                    value={values.defaultTimezone ?? ''}
                    onChange={(e) =>
                      setValues((v) => ({ ...v, defaultTimezone: e.target.value || null }))
                    }
                  >
                    <option value="">{t('settingsModal.noDefaultTimezone')}</option>
                    {TIMEZONE_OPTIONS.map(({ value, label }) => (
                      <option key={value} value={value}>
                        {label}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="settings-row">
                  <label htmlFor="settings-image-cache">{t('settingsModal.imageCache')}</label>
                  <select
                    id="settings-image-cache"
                    value={values.imageCacheMb}
                    onChange={(e) =>
                      setValues((v) => ({ ...v, imageCacheMb: Number(e.target.value) }))
                    }
                  >
                    {IMAGE_CACHE_OPTIONS.map((mb) => (
                      <option key={mb} value={mb}>
                        {mb >= 1024 ? `${mb / 1024} Go` : `${mb} Mo`}
                      </option>
                    ))}
                  </select>
                  <p className="modal-note">{t('settingsModal.imageCacheHint')}</p>
                </div>

                <div className="settings-row">
                  <span>{t('settingsModal.windowSizes')}</span>
                  <button
                    type="button"
                    onClick={() => {
                      resetModalSizes()
                      setSizesReset(true)
                    }}
                  >
                    {t('settingsModal.resetWindowSizes')}
                  </button>
                  <p className="modal-note">
                    {sizesReset
                      ? t('settingsModal.windowSizesReset')
                      : t('settingsModal.windowSizesHint')}
                  </p>
                </div>
              </>
            )}

            {tab === 'case' && (
              <>
                <p className="modal-note">{t('settingsModal.caseDefaultsHeading')}</p>
                {CASE_FIELDS.filter((f) => f.defaultable).map(({ key, labelKey }) => (
                  <div className="settings-row" key={key}>
                    <label htmlFor={`case-field-default-${key}`}>{t(labelKey)}</label>
                    <input
                      id={`case-field-default-${key}`}
                      type="text"
                      value={values.caseFieldDefaults[key] ?? ''}
                      onChange={(e) =>
                        setValues((v) => ({
                          ...v,
                          caseFieldDefaults: { ...v.caseFieldDefaults, [key]: e.target.value },
                        }))
                      }
                    />
                  </div>
                ))}
              </>
            )}

            {tab === 'folders' &&
              FOLDER_FIELDS.map(({ key, labelKey, placeholderKey }) => (
                <div className="settings-row" key={key}>
                  <label htmlFor={`settings-${key}`}>{t(labelKey)}</label>
                  <div className="settings-row-input">
                    <input
                      id={`settings-${key}`}
                      type="text"
                      value={values[key] ?? ''}
                      placeholder={placeholderKey ? t(placeholderKey) : undefined}
                      onChange={(e) =>
                        setValues((v) => ({ ...v, [key]: e.target.value || null }))
                      }
                    />
                    <button type="button" onClick={() => void handleBrowse(key)}>
                      {t('common.browse')}
                    </button>
                  </div>
                </div>
              ))}

            {tab === 'treatments' && (
              <>
                <div className="settings-row">
                  <label htmlFor="settings-treatment-threads">
                    {t('settingsModal.treatmentThreads')}
                  </label>
                  <select
                    id="settings-treatment-threads"
                    value={values.treatmentThreads}
                    onChange={(e) =>
                      setValues((v) => ({ ...v, treatmentThreads: Number(e.target.value) }))
                    }
                  >
                    <option value={0}>{t('settingsModal.threadsAll', { count: cores })}</option>
                    {threadCounts.map((n) => (
                      <option key={n} value={n}>
                        {t('settingsModal.threadsN', { count: n })}
                      </option>
                    ))}
                  </select>
                  <p className="modal-note">
                    {t('settingsModal.treatmentThreadsHint', { count: cores })}
                  </p>
                </div>

                <div className="settings-row">
                  <label htmlFor="settings-auto-save">
                    <input
                      id="settings-auto-save"
                      type="checkbox"
                      checked={values.autoSave}
                      onChange={(e) => setValues((v) => ({ ...v, autoSave: e.target.checked }))}
                    />{' '}
                    {t('settingsModal.autoSave')}
                  </label>
                  <p className="modal-note">{t('settingsModal.autoSaveHint')}</p>
                </div>

                <div className="settings-row">
                  <label htmlFor="settings-size-limit">
                    <input
                      id="settings-size-limit"
                      type="checkbox"
                      checked={values.defaultSizeLimit.on}
                      onChange={(e) =>
                        setValues((v) => ({
                          ...v,
                          defaultSizeLimit: { ...v.defaultSizeLimit, on: e.target.checked },
                        }))
                      }
                    />{' '}
                    {t('settingsModal.sizeLimit')}
                  </label>{' '}
                  <input
                    type="number"
                    min={1}
                    step={1}
                    value={values.defaultSizeLimit.value}
                    disabled={!values.defaultSizeLimit.on}
                    aria-label={t('treatmentSources.sizeLimitValue')}
                    onChange={(e) =>
                      setValues((v) => ({
                        ...v,
                        defaultSizeLimit: {
                          ...v.defaultSizeLimit,
                          value: Math.max(1, Math.floor(Number(e.target.value) || 1)),
                        },
                      }))
                    }
                  />{' '}
                  <select
                    value={values.defaultSizeLimit.unit}
                    disabled={!values.defaultSizeLimit.on}
                    aria-label={t('treatmentSources.sizeLimitUnit')}
                    onChange={(e) =>
                      setValues((v) => ({
                        ...v,
                        defaultSizeLimit: {
                          ...v.defaultSizeLimit,
                          unit: e.target.value as 'MB' | 'GB',
                        },
                      }))
                    }
                  >
                    <option value="MB">{t('treatmentSources.sizeMB')}</option>
                    <option value="GB">{t('treatmentSources.sizeGB')}</option>
                  </select>
                  <p className="modal-note">{t('settingsModal.sizeLimitHint')}</p>
                </div>

                <div className="settings-row settings-row--hashes">
                  <span className="settings-row-heading">{t('settingsModal.hashHeading')}</span>
                  <label htmlFor="settings-hash1">{t('settingsModal.hash1')}</label>
                  <select
                    id="settings-hash1"
                    value={values.hash1Algorithm}
                    onChange={(e) => setValues((v) => ({ ...v, hash1Algorithm: e.target.value }))}
                  >
                    {(hashAlgorithms ?? [values.hash1Algorithm]).map((a) => (
                      // Taken by Hash 2: shown, not selectable (and vice versa).
                      <option key={a} value={a} disabled={a === values.hash2Algorithm}>
                        {a}
                      </option>
                    ))}
                  </select>
                  <label htmlFor="settings-hash2">{t('settingsModal.hash2')}</label>
                  <select
                    id="settings-hash2"
                    value={values.hash2Algorithm ?? ''}
                    onChange={(e) =>
                      setValues((v) => ({ ...v, hash2Algorithm: e.target.value || null }))
                    }
                  >
                    <option value="">{t('settingsModal.hashNone')}</option>
                    {(hashAlgorithms ?? []).map((a) => (
                      <option key={a} value={a} disabled={a === values.hash1Algorithm}>
                        {a}
                      </option>
                    ))}
                  </select>
                  <p className="modal-note">{t('settingsModal.hashHint')}</p>
                </div>
              </>
            )}
          </div>
        )}

        <div className="modal-actions">
          <button type="button" onClick={onClose} disabled={isSaving}>
            {t('common.cancel')}
          </button>
          <button type="button" onClick={() => void handleSave()} disabled={isSaving}>
            {t('common.save')}
          </button>
        </div>
      </div>
    </div>
  )
}
