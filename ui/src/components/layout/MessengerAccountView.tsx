import { useQuery } from '@tanstack/react-query'
import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import i18n from '../../i18n'
import { getMessengerAccount, getMessengerPictures } from '../../api/tauri'
import type { ArtifactFile, MessengerDatabase } from '../../types/bindings'
import { formatBytes } from '../../utils/format'
import { useCaseDate } from '../../utils/fsTime'
import { avatarKey, useAvatars } from '../../utils/messengerAvatars'
import { toArtifactFile } from '../../utils/messengerScope'
import { useCaseVolume } from '../../utils/openCaseFile'
import { useClock } from './useClock'

// An account's page: who the store belongs to (what it says of its owner), the
// databases it was read from, and what it holds, counted.
export function AccountView({
  account,
  onFileOpen,
}: {
  account: number
  onFileOpen: (f: ArtifactFile) => void
}) {
  const { t } = useTranslation()
  const shown = useCaseDate()
  const clock = useClock()
  const { data, isLoading } = useQuery({
    queryKey: ['messenger', 'account', account],
    queryFn: () => getMessengerAccount(account),
  })
  const pictureFile = data?.picture
  const volume = useCaseVolume(pictureFile)
  const { data: pictures, isPending } = useQuery({
    queryKey: ['messenger', 'accountPicture', pictureFile?.fileId, volume],
    queryFn: () => getMessengerPictures([pictureFile!.fileId]),
    enabled: pictureFile != null && volume !== undefined,
    staleTime: Infinity,
  })
  const pictureLoading = pictureFile != null && isPending
  // The picture the store itself keeps of its owner (a miniature): asked for
  // only when the volume gives no file of it to draw.
  const ownRef = { accountId: account, owner: 'account', key: '' }
  const fileDrawn = pictures?.[0]?.state === 'ok'
  const kept = useAvatars(
    [ownRef],
    data !== undefined && !fileDrawn && !pictureLoading,
  ).get(avatarKey(ownRef))
  if (isLoading) return <p className="modal-note">{t('common.loading')}</p>
  if (!data) return <div className="tab-content-empty">{t('messenger.account.none')}</div>
  const { stats, summary } = data
  const fact = (key: string) => data.facts.find((f) => f.key === key)?.value
  const picture = pictures?.[0]
  const row = (label: string, value: ReactNode, hint?: string) =>
    value === null || value === undefined || value === '' ? null : (
      <tr key={label}>
        <th scope="row">{label}</th>
        <td>{value}</td>
        <td className="messenger-hint">{hint}</td>
      </tr>
    )
  const n = (v: number) => v.toLocaleString(i18n.language)
  const date = (d: MessengerDatabase, ts: string | null) =>
    clock.date(d.file.sourceId, d.timeBasis === 'local' ? null : ts, shown(ts, d.timeBasis))
  return (
    <div className="messenger-overview messenger-account">
      <h3>
        {t(`messenger.apps.${summary.app}`, summary.app)}{' '}
        <span className="messenger-hint">{t('messenger.account.title')}</span>
      </h3>
      <div className="messenger-account-head">
        <div className="messenger-picture messenger-picture--profile">
          {picture?.state === 'ok' && picture.dataUrl ? (
            <img src={picture.dataUrl} alt={t('messenger.account.profilePicture')} />
          ) : kept ? (
            <img src={kept} alt={t('messenger.account.profilePicture')} />
          ) : (
            <span className="messenger-hint">
              {data.picture
                ? t('messenger.account.pictureUnreadable')
                : t('messenger.account.noPicture')}
            </span>
          )}
        </div>
        <table>
          <tbody>
            {row(
              t('messenger.account.facts.phone'),
              fact('phone'),
              t('messenger.account.readInSent'),
            )}
            {row(t('messenger.account.facts.username'), fact('username'))}
            {row(t('messenger.account.facts.jid'), fact('jid'))}
            {row(t('messenger.account.facts.lid'), fact('lid'))}
            {row(
              t('messenger.account.facts.devices'),
              fact('devices'),
              t('messenger.account.devicesHint'),
            )}
            {row(t('messenger.account.facts.blocked'), fact('blocked'))}
            {row(t('messenger.account.facts.serviceId'), fact('serviceId'))}
            {row(t('messenger.account.facts.pni'), fact('pni'))}
            {row(t('messenger.account.facts.deviceName'), fact('deviceName'))}
            {row(t('messenger.account.facts.device'), fact('device'))}
            {row(t('messenger.account.facts.version'), fact('version'))}
            {row(t('messenger.account.facts.email'), fact('email'))}
            {row(t('messenger.account.facts.workspace'), fact('workspace'))}
            {row(t('messenger.account.facts.toxId'), fact('toxId'))}
            {row(t('messenger.account.facts.statusMessage'), fact('statusMessage'))}
            {row(
              t('messenger.account.facts.thumbnailsLeftOut'),
              fact('thumbnailsLeftOut'),
              t('messenger.account.thumbnailsLeftOutHint'),
            )}
            {row(t('messenger.account.source'), summary.sourceName)}
            {data.picture &&
              row(
                t('messenger.account.facts.profilePicture'),
                <button
                  type="button"
                  className="messenger-link"
                  title={data.picture.path}
                  onClick={() => data.picture && onFileOpen(toArtifactFile(data.picture))}
                >
                  {data.picture.path.split('/').pop()}
                </button>,
              )}
          </tbody>
        </table>
      </div>
      {fact('locked') && (
        <p className="modal-note">
          {t(`messenger.account.locked.${fact('locked')}` as 'messenger.account.locked.noKey')}
        </p>
      )}
      {fact('textsLocked') && (
        <p className="modal-note">
          {t('messenger.account.textsLocked', {
            reason: t(
              `messenger.account.locked.${fact('textsLocked')}` as 'messenger.account.locked.noKey',
            ),
          })}
        </p>
      )}
      {fact('platform') === 'windowsDesktop' && !fact('locked') && (
        <p className="modal-note">{t('messenger.account.windowsDesktopIndex')}</p>
      )}
      {!data.identifier && !fact('locked') && fact('platform') !== 'windowsDesktop' && (
        <p className="modal-note">{t('messenger.account.noIdentity')}</p>
      )}

      <h4>{t('messenger.account.activity')}</h4>
      <table>
        <tbody>
          {row(t('messenger.account.messages'), n(stats.messages))}
          {row(t('messenger.account.sent'), n(stats.sent))}
          {row(t('messenger.account.received'), n(stats.received))}
          {row(t('messenger.account.first'), stats.firstMessage && `${stats.firstMessage} UTC`)}
          {row(t('messenger.account.last'), stats.lastMessage && `${stats.lastMessage} UTC`)}
          {row(t('messenger.account.direct'), n(stats.direct))}
          {row(
            t('messenger.account.groups'),
            n(stats.groups),
            stats.adminOf > 0
              ? t('messenger.account.adminOf', { count: stats.adminOf })
              : undefined,
          )}
          {stats.otherChats > 0 && row(t('messenger.account.otherChats'), n(stats.otherChats))}
          {row(t('messenger.nodes.statuses'), n(summary.statuses))}
          {row(t('messenger.account.archived'), n(stats.archived))}
          {row(t('messenger.account.hidden'), n(stats.hidden))}
          {row(t('messenger.account.removed'), n(stats.removed))}
          {row(
            t('messenger.nodes.contacts'),
            n(summary.contacts),
            t('messenger.account.addressBook', { count: stats.addressBook }),
          )}
        </tbody>
      </table>

      <h4>{t('messenger.overview.databases')}</h4>
      <table className="messenger-databases">
        <thead>
          <tr>
            <th>{t('messenger.appFiles.columns.path')}</th>
            <th>{t('messenger.appFiles.columns.size')}</th>
            <th>{t('messenger.appFiles.columns.modified')}</th>
            <th>{t('messenger.appFiles.columns.created')}</th>
          </tr>
        </thead>
        <tbody>
          {data.databases.map((d) => (
            <tr key={d.file.fileId}>
              <td>
                <button
                  type="button"
                  className="messenger-link"
                  title={d.file.path}
                  onClick={() => onFileOpen(toArtifactFile(d.file))}
                >
                  {d.file.path.split('/').pop()}
                </button>
              </td>
              <td className="windows-artifact-number">
                {d.file.size != null ? formatBytes(d.file.size) : ''}
              </td>
              <td>{date(d, d.modified)}</td>
              <td>{date(d, d.created)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {data.databases[0] && <p className="messenger-hint">{data.databases[0].file.path}</p>}
    </div>
  )
}
