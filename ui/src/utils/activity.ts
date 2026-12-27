import { onPurgeProgress } from '../api/tauri'
import type { ActivityPatch } from '../store/useAppStore'
// Read lazily, inside the function only: the store imports helpers that import
// this module's neighbours at load time.
import { useAppStore } from '../store/useAppStore'

// Runs `run` as a visible operation: `ActivityModal` says what it is -- its
// `title`, then what `update` reports (a step, a name, how far) -- from the
// moment it has lasted a moment until it ends, however it ends. A failure goes
// on to the caller, the operation's mark removed first.
export async function withActivity<T>(
  title: string,
  detail: string | null,
  run: (update: (patch: ActivityPatch) => void) => Promise<T>,
): Promise<T> {
  const store = useAppStore.getState()
  const id = store.beginActivity(title, detail)
  try {
    return await run((patch) => useAppStore.getState().updateActivity(id, patch))
  } finally {
    useAppStore.getState().endActivity(id)
  }
}

// `run` erases what sources left in the case (a removal, a reset), minutes for the
// largest: how far it is comes by event.
export function withPurge<T>(title: string, run: () => Promise<T>): Promise<T> {
  return withActivity(title, null, async (update) => {
    const stop = await onPurgeProgress((step) => update({ step }))
    try {
      return await run()
    } finally {
      stop()
    }
  })
}
