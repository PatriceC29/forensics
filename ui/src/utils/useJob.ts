import { useCallback, useEffect, useRef, useState } from 'react'
import type { UnlistenFn } from '@tauri-apps/api/event'
import { cancelJob } from '../api/tauri'

interface JobProgress {
  jobId: number
  done: number
  total: number
}

interface JobDone {
  jobId: number
  error: string | null
}

// A background job that reports progress and ends with one event: its
// listeners (put in place before the job starts: a small one can finish before
// the command that started it returns), its percentage, its error, and its
// cancellation when the component goes away while it runs.
export function useJob<P extends JobProgress, D extends JobDone>(
  onProgress: (handler: (payload: P) => void) => Promise<UnlistenFn>,
  onDone: (handler: (payload: D) => void) => Promise<UnlistenFn>,
) {
  const [running, setRunning] = useState(false)
  const [percent, setPercent] = useState<number | null>(null)
  const [error, setError] = useState<string | null>(null)
  const listeners = useRef<UnlistenFn[]>([])
  const jobId = useRef<number | null>(null)
  // The event functions never change (module functions): kept off the
  // dependencies of `start`.
  const events = useRef({ onProgress, onDone })

  useEffect(
    () => () => {
      listeners.current.forEach((f) => f())
      if (jobId.current !== null) void cancelJob(jobId.current).catch(() => {})
    },
    [],
  )

  // `begin` starts the job and returns its id; `finished` gets the outcome of
  // a job that ended without an error (the error is this hook's).
  const start = useCallback(async (begin: () => Promise<number>, finished: (done: D) => void) => {
    setRunning(true)
    setError(null)
    setPercent(null)
    const box: { current: number | null } = { current: null }
    const release = () => listeners.current.forEach((f) => f())
    const stopProgress = await events.current.onProgress((p) => {
      if (box.current !== null && p.jobId !== box.current) return
      setPercent(Math.min(100, Math.round((p.done / Math.max(1, p.total)) * 100)))
    })
    const stopDone = await events.current.onDone((d) => {
      if (box.current !== null && d.jobId !== box.current) return
      setRunning(false)
      jobId.current = null
      release()
      if (d.error) setError(d.error)
      else finished(d)
    })
    listeners.current = [stopProgress, stopDone]
    try {
      box.current = await begin()
      jobId.current = box.current
    } catch (e) {
      release()
      setRunning(false)
      setError(String(e))
    }
  }, [])

  return { running, percent, error, start }
}
