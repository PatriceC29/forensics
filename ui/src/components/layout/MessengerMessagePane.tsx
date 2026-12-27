import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getMessengerPictures } from '../../api/tauri'
import type { ArtifactFile, MessengerMessage, MessengerMessageDetail } from '../../types/bindings'
import { chatNumber, pictureFile } from '../../utils/messengerScope'
import { useCaseVolume } from '../../utils/openCaseFile'
import { openMessengerMessage } from '../../utils/openMessengerMessage'
import { AttachmentModal } from './AttachmentModal'
import { Facts } from './MessengerDetails'
import { Bubble } from './MessengerView'
import { useClock } from './useClock'
import { TagChips } from './TagChips'

// The bottom half of the tags view for an instant message picked there: the
// message as its conversation draws it, what it is, and the way to its place
// in the conversation.
export function MessengerMessagePane({
  detail,
  onFileOpen,
}: {
  detail: MessengerMessageDetail | null
  onFileOpen: (f: ArtifactFile) => void
}) {
  const { t } = useTranslation()
  const clock = useClock()
  const [shown, setShown] = useState<MessengerMessage | null>(null)
  const file = detail && pictureFile(detail.message)
  const volume = useCaseVolume(file)
  const { data: pictures } = useQuery({
    queryKey: ['messenger', 'picture', file?.fileId, volume],
    queryFn: () => getMessengerPictures([file!.fileId]),
    enabled: file !== null && volume !== undefined,
    staleTime: Infinity,
  })
  if (!detail) return <div className="tab-content-empty">{t('messenger.messagePane.gone')}</div>
  const { chat, message } = detail
  return (
    <>
      <div className="tab-bar">
        <button className="active">{t('messenger.messagePane.tab')}</button>
      </div>
      <div className="tab-content messenger-detail">
        <div className="messenger-detail-body">
          <div className="messenger-pane-bubble">
            <Bubble
              message={message}
              sourceId={chat.sourceId}
              group={chat.kind === 'group'}
              picture={pictures?.[0]}
              onOpen={setShown}
            />
          </div>
          <div className="messenger-detail-fields">
            <Facts
              rows={[
                [
                  t('messenger.messagePane.conversation'),
                  chat.name ?? chatNumber(chat) ?? chat.key,
                ],
                [
                  t('messenger.messagePane.sender'),
                  message.fromMe ? t('messenger.me') : (message.senderName ?? message.sender),
                ],
                [
                  t('messenger.messagePane.sent'),
                  message.sent &&
                    clock.date(chat.sourceId, message.fromMe ? message.sent : null, `${message.sent} UTC`, null, true),
                ],
                [t('messenger.messagePane.kind'), message.kind],
                [t('messenger.account.source'), chat.sourceName],
                [t('messenger.messagePane.tags'), <TagChips key="tags" tags={message.tags} />],
              ]}
            />
            <p className="messenger-detail-actions">
              <button type="button" onClick={() => void openMessengerMessage(message.id)}>
                {t('messenger.messagePane.goTo')}
              </button>
            </p>
          </div>
        </div>
      </div>
      {shown && (
        <AttachmentModal message={shown} onClose={() => setShown(null)} onShowInBrowser={onFileOpen} />
      )}
    </>
  )
}
