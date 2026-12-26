import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import {
  closeSource,
  getMailMessage,
  getMailSource,
  getSettings,
  openMailAttachment,
  pickFolder,
  saveMailAttachment,
  unlockMailPgp,
} from '../../api/tauri'
import { useAppStore } from '../../store/useAppStore'
import type { MailAttachmentElement, MailRow, SourceInfo } from '../../types/bindings'
import { openVolumeOrHostByCaseRowId } from '../../utils/addedSources'
import { formatBytes } from '../../utils/format'
import { rowNavigationTarget } from '../../utils/rowNavigation'
import { FileViewer } from './FileViewer'

type Tab = 'info' | 'html' | 'text' | 'headers' | 'source' | 'attachments'

interface MailMessagePaneProps {
  // The message picked in the list (none: the scope's information).
  row: MailRow | null
  // The "Informations" tab: the profile/account/folder shown.
  info: ReactNode
  // Shows the message's mailbox file in the file browser.
  onShowFile: (row: MailRow) => void
  // Shows an attachment's element (a row of the file table) in the file browser.
  onShowElement: (element: MailAttachmentElement) => void
}

// The headers an examiner looks at first.
const KEY_HEADERS = [
  'from',
  'to',
  'cc',
  'bcc',
  'subject',
  'date',
  'message-id',
  'in-reply-to',
  'references',
  'reply-to',
  'return-path',
  'received',
  'content-type',
  'user-agent',
  'x-mailer',
  'authentication-results',
  'received-spf',
  'dkim-signature',
  'arc-authentication-results',
  'delivered-to',
]

// The bottom pane of the Mail view, Thunderbird's message pane: the message
// as HTML (default when it has one; sanitized by the application, no remote
// resource, in a sandboxed frame with no network), as text, its decoded
// headers (the originals one click away), its raw source with where it was
// found, its attachments (viewable) and what OpenPGP content it carries.
export function MailMessagePane({ row, info, onShowFile, onShowElement }: MailMessagePaneProps) {
  const { t } = useTranslation()
  const addedSources = useAppStore((s) => s.addedSources)
  const markOpened = useAppStore((s) => s.markPersistedSourceOpened)
  const [picked, setTab] = useState<Tab | null>(null)
  const [allHeaders, setAllHeaders] = useState(false)
  const [originals, setOriginals] = useState(false)
  const [attachment, setAttachment] = useState<{
    info: SourceInfo
    name: string
    index: number
    // An OpenPGP file the profile's keys opened: the name it had.
    decryptedFrom: string | null
  } | null>(null)
  const [attachmentError, setAttachmentError] = useState<string | null>(null)
  // What "Extraire…" last did: where the file went, or why not.
  const [extracted, setExtracted] = useState<{ ok: boolean; text: string } | null>(null)
  // An attachment belongs to the message it was opened from: another message
  // (or none) shows none, and the transient source it made is closed.
  const shown = useRef(attachment)
  shown.current = attachment
  const messageId = row?.id ?? null
  // The last attachment asked for: an answer to an earlier request (another
  // message chosen meanwhile, or another attachment) is closed, never shown.
  const viewRequest = useRef(0)
  // A passphrase typed for a key of the profile that no known one opens.
  const [typedPass, setTypedPass] = useState('')
  const [passResult, setPassResult] = useState<'wrong' | { error: string } | null>(null)
  useEffect(() => {
    viewRequest.current += 1
    setAttachment(null)
    setAttachmentError(null)
    // A passphrase typed for one message is not left in the field for the next.
    setTypedPass('')
    setPassResult(null)
    return () => {
      if (shown.current) void closeSource(shown.current.info.sourceId).catch(() => {})
    }
  }, [messageId])

  // The volume holding the message, opened by the application on demand.
  const { data: volume, error: volumeError } = useQuery({
    queryKey: ['mail', 'volume', row?.sourceId],
    queryFn: async () =>
      (await openVolumeOrHostByCaseRowId(addedSources, row!.sourceId, markOpened, row!.fileAddress))
        .sourceId,
    enabled: row != null,
    staleTime: 30_000,
  })
  const {
    data: message,
    error: messageError,
    isLoading,
  } = useQuery({
    queryKey: ['mail', 'message', row?.id, volume],
    queryFn: () => getMailMessage(volume!, row!.id),
    enabled: row != null && volume != null,
  })
  const detail = message?.detail ?? null
  // The HTML body when it shows something (a text, a picture): a message whose HTML is
  // an empty shell (`<div></div>`) opens on its text.
  const htmlShows = detail?.html ? /<img\b/i.test(detail.html) || detail.html.replace(/<[^>]*>/g, '').trim() !== '' : false
  const tab: Tab = row == null ? 'info' : (picked ?? (htmlShows ? 'html' : 'text'))
  const { data: source, error: sourceError } = useQuery({
    queryKey: ['mail', 'source', row?.id, volume],
    queryFn: () => getMailSource(volume!, row!.id),
    enabled: row != null && volume != null && tab === 'source',
  })

  const headers = useMemo(() => {
    const all = detail?.headers ?? []
    return allHeaders ? all : all.filter((h) => KEY_HEADERS.includes(h.name.toLowerCase()))
  }, [detail, allHeaders])

  const tabs: Tab[] = ['info', 'html', 'text', 'headers', 'source', 'attachments']
  const disabled = (k: Tab) => k !== 'info' && row == null
  const pgp = detail?.pgp.kind ? detail.pgp : null
  // An encrypted message the reader tried to open.
  const opened = message?.pgp ?? null
  const queryClient = useQueryClient()
  // Offered, not imposed: a passphrase that works joins the case's secrets
  // when ticked, else it is kept until the case is closed.
  const [rememberPass, setRememberPass] = useState(true)
  async function tryPassphrase() {
    if (!row || volume == null || typedPass === '') return
    try {
      const opens = await unlockMailPgp(volume, row.id, typedPass, rememberPass)
      setPassResult(opens ? null : 'wrong')
      if (opens) {
        setTypedPass('')
        await queryClient.invalidateQueries({ queryKey: ['mail', 'message'] })
      }
    } catch (e) {
      setPassResult({ error: String(e) })
    }
  }
  const pgpKind = detail?.pgp.kind === 'signed' ? 'signed' : 'encrypted'

  async function extract(index: number) {
    if (!row || volume == null) return
    setExtracted(null)
    try {
      const settings = await getSettings().catch(() => null)
      const folder = await pickFolder(settings?.extractedDataFolder)
      if (!folder) return
      const path = await saveMailAttachment(volume, row.id, index, folder)
      setExtracted({ ok: true, text: t('mail.attachment.extracted', { path }) })
    } catch (e) {
      setExtracted({ ok: false, text: String(e) })
    }
  }

  async function view(index: number) {
    if (!row || volume == null) return
    setAttachmentError(null)
    const request = ++viewRequest.current
    try {
      const opened = await openMailAttachment(volume, row.id, index)
      if (request !== viewRequest.current) {
        void closeSource(opened.source.sourceId).catch(() => {})
        return
      }
      // The previous attachment's transient source is no longer shown.
      if (shown.current) void closeSource(shown.current.info.sourceId).catch(() => {})
      setAttachment({
        info: opened.source,
        name: opened.name,
        index,
        decryptedFrom: opened.decryptedFrom,
      })
    } catch (e) {
      if (request === viewRequest.current) setAttachmentError(String(e))
    }
  }

  // The attachments table: arrows, Page and Home/End pick the row, kept in view.
  const attachmentsRef = useRef<HTMLDivElement | null>(null)
  useEffect(() => {
    attachmentsRef.current
      ?.querySelector('.directory-browser-row--selected')
      ?.scrollIntoView({ block: 'nearest' })
  }, [attachment?.index])

  const summary = (name: string, value: string) =>
    value ? (
      <div className="mail-summary-line" key={name}>
        <span>{t(`mail.headers.${name}`, name)}</span>
        <div>{value}</div>
      </div>
    ) : null

  return (
    <div className="mail-pane">
      <div className="tab-bar">
        {tabs.map((k) => (
          <button
            key={k}
            className={tab === k ? 'active' : ''}
            disabled={disabled(k)}
            onClick={() => setTab(k)}
          >
            {t(`mail.tabs.${k}`)}
            {k === 'attachments' && (
              // The count's room is kept while unknown/zero: the tabs after it never move.
              <span
                className="mail-tab-count"
                style={{ visibility: detail && detail.attachments.length > 0 ? 'visible' : 'hidden' }}
              >
                {' '}
                ({detail?.attachments.length ?? 0})
              </span>
            )}
          </button>
        ))}
      </div>
      {row && tab === 'html' && (
        <div className="mail-summary">
          {summary('subject', row.subject || t('mail.noSubject'))}
          {summary('from', row.fromName ? `${row.fromName} <${row.fromAddr}>` : row.fromAddr)}
          {summary('to', row.to)}
          {summary('cc', row.cc)}
          {summary('date', row.date ? `${row.date} UTC` : '')}
          {row.deleted && <div className="mail-banner">{t('mail.deletedBanner')}</div>}
          {opened && (
            <div className={'mail-banner' + (opened.state === 'decrypted' ? ' mail-banner--ok' : '')}>
              {opened.scheme === 'smime'
                ? t(`mail.smime.${opened.state === 'decrypted' ? 'decrypted' : opened.state === 'noKey' ? 'noKey' : 'failed'}`, {
                    key: opened.key?.userIds[0] ?? '',
                  })
                : opened.state === 'decrypted'
                ? opened.key
                  ? t('mail.pgp.decrypted', {
                      key: opened.key.userIds[0] ?? opened.key.fingerprint,
                      from: t(`mail.pgp.from.${opened.passphraseFrom ?? 'empty'}`),
                    })
                  : t('mail.pgp.decryptedSymmetric', {
                      from: t(`mail.pgp.from.${opened.passphraseFrom ?? 'empty'}`),
                    })
                : opened.state === 'passphrase' && opened.symmetric
                  ? t('mail.pgp.passphraseSymmetric')
                  : t(`mail.pgp.${opened.state}`)}
              {opened.signature && (
                <div className="modal-note">
                  {t(
                    opened.signature.autocrypt && opened.signature.verdict === 'valid'
                      ? 'mail.pgp.sig.validAutocrypt'
                      : opened.signature.autocrypt && opened.signature.verdict === 'invalid'
                        ? 'mail.pgp.sig.invalidAutocrypt'
                        : `mail.pgp.sig.${opened.signature.verdict}`,
                    { who: opened.signature.signer ?? opened.signature.keyId ?? '' },
                  )}
                </div>
              )}
              {opened.state === 'decrypted' && opened.key && (
                <div className="modal-note" title={opened.key.origin}>
                  {t(opened.scheme === 'smime' ? 'mail.smime.keyDetail' : 'mail.pgp.keyDetail', {
                    fingerprint: opened.key.fingerprint,
                  })}
                </div>
              )}
              {opened.scheme === 'smime' && opened.signed && (
                <div className="modal-note">{t('mail.smime.signed')}</div>
              )}
              {opened.state !== 'decrypted' && opened.state !== 'signed' && opened.recipients.length > 0 && (
                <div className="modal-note">
                  {t('mail.pgp.recipients', {
                    list: opened.recipients
                      .map((r) => `${r.name ?? r.keyId}${r.held ? '' : ' ' + t('mail.pgp.notHeld')}`)
                      .join(', '),
                  })}
                </div>
              )}
              {opened.detail && <div className="modal-note">{opened.detail}</div>}
              {opened.state === 'passphrase' && (
                <div className="mail-pgp-passphrase">
                  <input
                    type="password"
                    value={typedPass}
                    placeholder={t('mail.pgp.passphrasePlaceholder')}
                    onChange={(e) => {
                      setTypedPass(e.target.value)
                      setPassResult(null)
                    }}
                    onKeyDown={(e) => e.key === 'Enter' && void tryPassphrase()}
                  />
                  <button type="button" disabled={typedPass === ''} onClick={() => void tryPassphrase()}>
                    {t('mail.pgp.passphraseTry')}
                  </button>
                  <label title={t('mail.pgp.passphraseRememberHint')}>
                    <input
                      type="checkbox"
                      checked={rememberPass}
                      onChange={(e) => setRememberPass(e.target.checked)}
                    />{' '}
                    {t('mail.pgp.passphraseRemember')}
                  </label>
                  <span className="mail-pgp-passphrase-result">
                    {passResult === 'wrong'
                      ? t('mail.pgp.passphraseWrong')
                      : passResult
                        ? t('common.error', { detail: passResult.error })
                        : ''}
                  </span>
                </div>
              )}
            </div>
          )}
          {pgp && !opened && (
            <div className="mail-banner">
              {pgp.form === 'smime' ? t('mail.smime.encrypted') : t(`mail.pgp.${pgpKind}`, { form: pgp.form })}
              {pgp.notes.length > 0 && ` — ${pgp.notes.join(', ')}`}
              <div className="modal-note">{t('mail.pgpNote')}</div>
            </div>
          )}
        </div>
      )}
      {detail?.truncated && tab !== 'info' && tab !== 'source' && (
        <p className="modal-note mail-truncated">
          {t('mail.truncated', { size: formatBytes(detail.size) })}
        </p>
      )}
      <div className="tab-content mail-tab-content">
        {tab === 'info' ? (
          info
        ) : volumeError || messageError ? (
          <div className="modal-error">{String(volumeError ?? messageError)}</div>
        ) : isLoading || !message ? (
          <p className="modal-note">{t('common.loading')}</p>
        ) : !detail ? (
          <div className="modal-error">{message.error ?? t('mail.unreadable')}</div>
        ) : tab === 'html' ? (
          detail.html ? (
            <iframe
              className="mail-html"
              title={t('mail.tabs.html')}
              // No script, no same-origin, no navigation: the sanitized
              // markup is only drawn. The page's CSP forbids any network.
              sandbox=""
              srcDoc={`<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'"><style>body{font-family:sans-serif;font-size:14px;margin:8px;word-wrap:break-word}</style>${detail.html}`}
            />
          ) : (
            <p className="modal-note">{t('mail.noHtml')}</p>
          )
        ) : tab === 'text' ? (
          detail.text ? (
            <pre className="mail-text">{detail.text}</pre>
          ) : (
            <p className="modal-note">{t('mail.noText')}</p>
          )
        ) : tab === 'headers' ? (
          <>
            <div className="fs-filter-bar">
              <label>
                <input
                  type="checkbox"
                  checked={allHeaders}
                  onChange={(e) => setAllHeaders(e.target.checked)}
                />{' '}
                {t('mail.allHeaders')}
              </label>
              <label>
                <input
                  type="checkbox"
                  checked={originals}
                  onChange={(e) => setOriginals(e.target.checked)}
                />{' '}
                {t('mail.originalHeaders')}
              </label>
            </div>
            <div className="partition-table">
              <div className="partition-table-scroll">
                <table>
                  <thead>
                    <tr>
                      <th>{t('mainPanel.metadataField')}</th>
                      <th>{t('mainPanel.metadataValue')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {headers.map((h, i) => (
                      <tr key={i}>
                        <td>{h.name}</td>
                        <td>{originals && h.original != null ? h.original : h.value}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </>
        ) : tab === 'source' ? (
          <>
            <div className="partition-table mail-source-table">
              <div className="partition-table-scroll">
                <table>
                  <tbody>
                    {(
                      [
                        ['account', row?.account ?? ''],
                        ['folder', row?.folder ?? ''],
                        ['file', row?.filePath ?? ''],
                        ['offset', row ? `${row.offset} (${formatBytes(row.size)})` : ''],
                        ['messageId', row?.messageId ?? ''],
                      ] as [string, string][]
                    ).map(([k, v]) => (
                      <tr key={k}>
                        <td>{t(`mail.source.${k}`, k)}</td>
                        <td>{v}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
            {row && (
              <button type="button" onClick={() => onShowFile(row)}>
                {t('mail.showInBrowser')}
              </button>
            )}
            {sourceError ? (
              <div className="modal-error">{String(sourceError)}</div>
            ) : source ? (
              <>
                {source.truncated && (
                  <p className="modal-note">
                    {t('mail.sourceTruncated', {
                      size: formatBytes(source.size),
                    })}
                  </p>
                )}
                <pre className="mail-text">{source.text}</pre>
              </>
            ) : (
              <p className="modal-note">{t('common.loading')}</p>
            )}
          </>
        ) : (
          <>
            {detail.attachments.length === 0 ? (
              <p className="modal-note">{t('mail.noAttachments')}</p>
            ) : (
              <div className="mail-attachments">
                <div className="mail-attachments-list partition-table">
                  <div className="mail-attachment-actions">
                    <button
                      type="button"
                      disabled={attachment == null}
                      onClick={() => attachment && void extract(attachment.index)}
                    >
                      {t('mail.attachment.extract')}
                    </button>
                    <button
                      type="button"
                      disabled={
                        attachment == null || !message?.attachmentElements[attachment.index]
                      }
                      title={
                        attachment != null && !message?.attachmentElements[attachment.index]
                          ? t('mail.attachment.notTreated')
                          : undefined
                      }
                      onClick={() => {
                        const element = attachment && message?.attachmentElements[attachment.index]
                        if (element) onShowElement(element)
                      }}
                    >
                      {t('mail.attachment.showInBrowser')}
                    </button>
                    {extracted && (
                      <span className={extracted.ok ? 'modal-note' : 'modal-error'}>
                        {extracted.text}
                      </span>
                    )}
                  </div>
                  <div
                    className="partition-table-scroll"
                    ref={attachmentsRef}
                    tabIndex={0}
                    onKeyDown={(e) => {
                      const target = rowNavigationTarget(
                        e,
                        detail.attachments.findIndex((a) => a.index === attachment?.index),
                        detail.attachments.length,
                      )
                      if (target != null) void view(detail.attachments[target].index)
                    }}
                  >
                    <table>
                      <thead>
                        <tr>
                          <th>{t('mail.attachment.name')}</th>
                          <th>{t('mail.attachment.type')}</th>
                          <th>{t('mail.attachment.size')}</th>
                          <th>{t('mail.attachment.contentId')}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {detail.attachments.map((a) => (
                          <tr
                            key={a.index}
                            className={
                              'directory-browser-row' +
                              (attachment?.index === a.index
                                ? ' directory-browser-row--selected'
                                : '')
                            }
                            title={t('mail.attachment.view')}
                            onClick={() => void view(a.index)}
                          >
                            <td>
                              {a.name || t('mail.attachment.unnamed')}
                              {a.inline && ` (${t('mail.attachment.inline')})`}
                              {a.isMessage && ` (${t('mail.attachment.message')})`}
                            </td>
                            <td>{a.mime}</td>
                            <td>{formatBytes(a.size)}</td>
                            <td>{a.contentId ?? ''}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
                <div className="mail-attachments-view">
                  {attachmentError ? (
                    <div className="modal-error">{attachmentError}</div>
                  ) : attachment ? (
                    <>
                      {attachment.decryptedFrom != null && (
                        <div className="mail-banner mail-banner--ok">
                          {t('mail.attachment.decryptedFrom', { name: attachment.decryptedFrom })}
                        </div>
                      )}
                      <FileViewer
                        key={attachment.info.sourceId}
                        sourceId={attachment.info.sourceId}
                        name={attachment.name}
                      />
                    </>
                  ) : (
                    <p className="modal-note">{t('mail.attachment.pick')}</p>
                  )}
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  )
}
