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
