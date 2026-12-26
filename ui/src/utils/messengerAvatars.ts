import { useQuery } from '@tanstack/react-query'

import { getMessengerAvatars } from '../api/tauri'
import type { MessengerAvatarRef } from '../types/bindings'

// What names a profile picture in the maps below.
export const avatarKey = (r: MessengerAvatarRef) => `${r.accountId}:${r.owner}:${r.key}`

// The profile pictures of `refs` (those that have one), by `avatarKey`.
// `enabled` false asks for none (nothing is fetched).
export function useAvatars(refs: MessengerAvatarRef[], enabled = true): Map<string, string> {
  const id = refs.map((r) => avatarKey(r)).join('\u0001')
  const { data } = useQuery({
    queryKey: ['messenger', 'avatars', id],
    queryFn: () => getMessengerAvatars(refs),
    enabled: enabled && refs.length > 0,
    staleTime: Infinity,
  })
  return new Map((data ?? []).map((a) => [avatarKey(a), a.dataUrl]))
}
