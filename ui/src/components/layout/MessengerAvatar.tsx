import type { MessengerAvatarRef } from '../../types/bindings'
import { avatarKey, useAvatars } from '../../utils/messengerAvatars'

// A round profile picture in a frame of fixed size (the frame is drawn while the
// picture is fetched, so nothing moves when it arrives). The first of `refs`
// that has a picture is drawn: a group's own, else a person's.
export function Avatar({
  refs,
  size = 'normal',
}: {
  refs: MessengerAvatarRef[]
  size?: 'normal' | 'small'
}) {
  const pictures = useAvatars(refs)
  const url = refs.map((r) => pictures.get(avatarKey(r))).find((u) => u !== undefined)
  return (
    <span className={`messenger-avatar messenger-avatar--${size}`}>
      {url && <img src={url} alt="" />}
    </span>
  )
}
