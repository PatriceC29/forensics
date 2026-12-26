import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { addVolumeFile, detectVolumeFile } from '../../api/tauri'
import { useAppStore } from '../../store/useAppStore'
import type { VolumeFileDetection, VolumeFileKind } from '../../types/bindings'
import { withActivity } from '../../utils/activity'
import { formatBytes } from '../../utils/format'

const KINDS: VolumeFileKind[] = ['disk', 'virtual_disk', 'memory', 'archive']

interface AddFileAsSourceModalProps {
  // The volume the file is in, open as `volumeSourceId` (a runtime handle).
  volumeSourceId: number
  // The file: its address in the volume, its path.
  address: string
  path: string
  onClose: () => void
  onError: (message: string) => void
}

// File browser's context menu > "Ajouter comme source…": a file of a volume --
// a virtual machine's disk the examiner found, a memory dump, an archive, a file
// nothing recognises -- becomes a source of its own, **of the volume's host** (a root
// beside the image the volume is in, never under the volume). What it is
// comes from its content; when nothing tells, the examiner says.
export function AddFileAsSourceModal({
  volumeSourceId,
  address,
  path,
  onClose,
  onError,
}: AddFileAsSourceModalProps) {
  const { t } = useTranslation()
  const [detection, setDetection] = useState<VolumeFileDetection | null>(null)
  const [chosen, setChosen] = useState<VolumeFileKind | null>(null)
  const [busy, setBusy] = useState(false)
  const [failure, setFailure] = useState<string | null>(null)

  useEffect(() => {
    let cancelled = false
    detectVolumeFile(volumeSourceId, address, path)
      .then((d) => {
        if (cancelled) return
        setDetection(d)
        // What the content says is preselected; unknown: the examiner chooses.
        setChosen(d.kind)
      })
      .catch((e) => !cancelled && setFailure(String(e)))
    return () => {
      cancelled = true
    }
  }, [volumeSourceId, address, path])

  async function add() {
    if (!chosen || !detection) return
    setBusy(true)
    try {
      await withActivity(
        t('addFileAsSource.activity', { name: detection.name }),
        null,
        async (update) => {
          const added = await addVolumeFile(volumeSourceId, address, path, chosen)
          update({ detail: t('activity.addSourceParts') })
          await useAppStore.getState().volumeFileAdded?.(added)
        },
      )
      onClose()
    } catch (e) {
      setBusy(false)
      onError(String(e))
    }
  }

  const name = detection?.name ?? path.split('/').filter(Boolean).pop() ?? path
  const detected =
    detection === null
      ? failure === null
        ? t('addFileAsSource.analysing')
        : t('addFileAsSource.failed', { detail: failure })
      : detection.kind === null
        ? t('addFileAsSource.unknown')
        : t('addFileAsSource.detected', {
            kind: t(`addFileAsSource.kinds.${detection.kind}.title`),
            label: detection.label ? ` (${detection.label})` : '',
          })

  return (
    <div className="modal-backdrop">
      <div className="modal modal--wide" role="dialog" aria-modal="true">
        <h3>{t('addFileAsSource.heading')}</h3>
        <p className="modal-note" title={path}>
          <strong>{name}</strong>
          {detection ? ` — ${formatBytes(detection.size)}` : ''}
        </p>
        <p className="modal-note">{detected}</p>
        <div className="add-file-kinds" role="radiogroup">
          {KINDS.map((kind) => (
            <label key={kind} className="add-file-kind">
              <input
                type="radio"
                name="add-file-kind"
                checked={chosen === kind}
                disabled={busy || detection === null}
                onChange={() => setChosen(kind)}
              />
              <span>
                <strong>{t(`addFileAsSource.kinds.${kind}.title`)}</strong>
                <br />
                <span className="add-file-kind-note">
                  {t(`addFileAsSource.kinds.${kind}.note`)}
                </span>
              </span>
            </label>
          ))}
        </div>
        <div className="modal-actions">
          <button type="button" onClick={onClose} disabled={busy}>
            {t('common.cancel')}
          </button>
          <button type="button" onClick={() => void add()} disabled={!chosen || busy}>
            {busy ? t('addFileAsSource.adding') : t('addFileAsSource.add')}
          </button>
        </div>
      </div>
    </div>
  )
}
