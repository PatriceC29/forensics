import { useQuery } from '@tanstack/react-query'
import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  cancelJob,
  getSettings,
  onAcquireDone,
  onAcquireProgress,
  onAcquireVerifyProgress,
  pickSaveDestination,
  probeCopyableDevices,
  startAcquisition,
} from '../../api/tauri'
import type {
  AcquireDonePayload,
  AcquisitionSourceDto,
  DeviceInfo,
  SourceInfo,
} from '../../types/bindings'
import { formatDuration, formatRate, remainingSeconds } from '../../utils/format'
import { DeviceList } from './DeviceList'

interface AcquisitionModalProps {
  onClose: () => void
  onDone: (payload: AcquireDonePayload) => void
  // Exporting a source already open in the app (a disk image, a
  // partition, a device opened from the tree...) as an image (§18): no
  // device picker, the copy reads it as the app does.
  openSource?: SourceInfo | null
}

// What is being copied, whichever way it was chosen.
interface Target {
  name: string
  size: number
  vendor: string | null
  model: string | null
  serial: string | null
  source: AcquisitionSourceDto
}

function deviceTarget(d: DeviceInfo): Target {
  return {
    name: d.displayName,
    size: d.sizeBytes,
    vendor: d.vendor,
    model: d.model,
    serial: d.serial,
    source: {
      deviceId: d.deviceId,
      partitionOffset: null,
      partitionSize: null,
      vendor: d.vendor,
      model: d.model,
      serial: d.serial,
    },
  }
}

function openTarget(info: SourceInfo): Target {
  return {
    name: info.displayName,
    size: info.size,
    vendor: null,
    model: null,
    serial: null,
    source: {
      openSourceId: info.sourceId,
      deviceId: '',
      partitionOffset: null,
      partitionSize: null,
      vendor: null,
      model: null,
      serial: null,
    },
  }
}

type Step = 'source' | 'config' | 'progress'

// "Créer une image disque…" (§19). Three steps in one modal rather than
// three separate ones -- each only makes sense once the previous is
// settled (no destination without a source, no progress without a
// destination), so there's nothing to gain from independent modal
// lifecycles. Deliberately never checks `currentCase`: usable with or
// without a case open (see `start_acquisition`'s own doc comment) -- the
// only place a case matters is the *report* modal afterward, which offers
// to add the finished image as a source if one happens to be open.
export function AcquisitionModal({ onClose, onDone, openSource }: AcquisitionModalProps) {
  const { t } = useTranslation()
  const { data: settings } = useQuery({ queryKey: ['settings'], queryFn: getSettings })
  const [step, setStep] = useState<Step>(openSource ? 'config' : 'source')
  const [device, setDevice] = useState<Target | null>(openSource ? openTarget(openSource) : null)
  const [destPath, setDestPath] = useState('')
  const [format, setFormat] = useState<'dd_raw' | 'e01'>('dd_raw')
  const [compression, setCompression] = useState<'none' | 'fast' | 'best'>('fast')
  const [sha1, setSha1] = useState(true)
  const [md5, setMd5] = useState(true)
  const [verify, setVerify] = useState(true)
  const [operator, setOperator] = useState('')
  const [caseNumber, setCaseNumber] = useState('')
  const [evidenceId, setEvidenceId] = useState('')
  const [description, setDescription] = useState('')
  const [notes, setNotes] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [isStarting, setIsStarting] = useState(false)
  const [job, setJob] = useState<
    { jobId: number; done: number; total: number; speedBps: number } | null
  >(null)
  const [verifyJob, setVerifyJob] = useState<{ done: number; total: number; speedBps: number } | null>(
    null,
  )
  // Phase start timestamps -- average speed is `bytes done / seconds
  // elapsed since the phase began`, steadier than an instantaneous
  // sample-to-sample rate given progress events arrive in coarse bursts
  // (one per 8 MiB copied / hashed).
  const copyStartedAt = useRef<number | null>(null)
  const verifyStartedAt = useRef<number | null>(null)
  const [copyableIds, setCopyableIds] = useState<Set<string> | null>(null)
  const [probeError, setProbeError] = useState<string | null>(null)

  // `isOsReserved` can't tell whether a device will actually raw-read (see
  // `probeCopyableDevices`'s own doc comment), so the picker only shows
  // what a real open+read just confirmed works -- probed once when the
  // modal opens, not per render. Costs one elevation prompt total (the
  // helper connection stays authorized afterward) but briefly unmounts
  // every volume it probes.
  useEffect(() => {
    if (openSource) return
    let cancelled = false
    probeCopyableDevices()
      .then((ids) => {
        if (!cancelled) setCopyableIds(new Set(ids))
      })
      .catch((e) => {
        if (!cancelled) setProbeError(String(e))
      })
    return () => {
      cancelled = true
    }
  }, [openSource])

  async function handlePickDestination() {
    setError(null)
    const ext = format === 'e01' ? 'E01' : 'dd'
    const base = device ? device.name.replace(/[^\w.-]+/g, '_') : 'image'
    try {
      const path = await pickSaveDestination(`${base}.${ext}`, format, settings?.diskImagesFolder)
      if (path) setDestPath(path)
    } catch (e) {
      setError(String(e))
    }
  }

  async function handleStart() {
    if (!device || !destPath) return
    setError(null)
    setIsStarting(true)

    const algorithms = [...(md5 ? ['MD5'] : []), ...(sha1 ? ['SHA-1'] : [])]

    // Listeners registered before the job starts -- the same race a fast
    // job can lose that `InfoPanel.handleComputeHash` already guards
    // against (see its own comment): a tiny source could finish before a
    // listener attached afterward ever saw the events.
    const jobIdBox: { current: number | null } = { current: null }
    const unlistenProgress = await onAcquireProgress((payload) => {
      if (jobIdBox.current !== null && payload.jobId !== jobIdBox.current) return
      if (copyStartedAt.current === null) copyStartedAt.current = Date.now()
      const elapsed = (Date.now() - copyStartedAt.current) / 1000
      const speedBps = elapsed > 0 ? payload.done / elapsed : 0
      setJob({ jobId: payload.jobId, done: payload.done, total: payload.total, speedBps })
    })
    const unlistenVerifyProgress = await onAcquireVerifyProgress((payload) => {
      if (jobIdBox.current !== null && payload.jobId !== jobIdBox.current) return
      if (verifyStartedAt.current === null) verifyStartedAt.current = Date.now()
      const elapsed = (Date.now() - verifyStartedAt.current) / 1000
      const speedBps = elapsed > 0 ? payload.done / elapsed : 0
      setVerifyJob({ done: payload.done, total: payload.total, speedBps })
    })
    const unlistenDone = await onAcquireDone((payload) => {
      if (jobIdBox.current !== null && payload.jobId !== jobIdBox.current) return
      unlistenProgress()
      unlistenVerifyProgress()
      unlistenDone()
      onDone(payload)
    })

    try {
      const jobId = await startAcquisition({
        source: device.source,
        destPath,
        algorithms,
        verify,
        operator,
        caseNumber,
        evidenceId,
        description,
        notes,
        format,
        compression,
      })
      jobIdBox.current = jobId
      setJob({ jobId, done: 0, total: device.size, speedBps: 0 })
      setStep('progress')
    } catch (e) {
      unlistenProgress()
      unlistenVerifyProgress()
      unlistenDone()
      setError(String(e))
    } finally {
      setIsStarting(false)
    }
  }

  const percent = job && job.total > 0 ? Math.round((job.done / job.total) * 100) : 0
  // " · about 4 min 12 s left" once a pace is known.
  const remaining = (done: number, total: number, speedBps: number) => {
    const left = remainingSeconds(done, total, speedBps)
    return left === null
      ? ''
      : ` · ${t('acquisitionModal.remaining', { time: formatDuration(left) })}`
  }
  const verifyPercent =
    verifyJob && verifyJob.total > 0 ? Math.round((verifyJob.done / verifyJob.total) * 100) : 0

  return (
    <div className="modal-backdrop">
      <div className="modal modal--wide" data-size-key="AcquisitionModal" role="dialog" aria-modal="true">
        <h3>{t('acquisitionModal.heading')}</h3>

        {step === 'source' && (
          <>
            <p className="modal-note">{t('acquisitionModal.sourceHint')}</p>
            {probeError && (
              <div className="modal-error">{t('common.error', { detail: probeError })}</div>
            )}
            {copyableIds === null ? (
              <div className="device-list-status">{t('acquisitionModal.probingDevices')}</div>
            ) : (
              <>
                <DeviceList
                  copyableIds={copyableIds}
                  onAdd={(d) => {
                    setDevice(deviceTarget(d))
                    setStep('config')
                  }}
                />
                <p className="modal-note">{t('acquisitionModal.greyedHint')}</p>
              </>
            )}
            <div className="modal-actions">
              <button type="button" onClick={onClose}>
                {t('common.close')}
              </button>
            </div>
          </>
        )}

        {step === 'config' && device && (
          <>
            <div className="settings-row">
              <label>{t('acquisitionModal.sourceLabel')}</label>
              <p className="modal-note">
                {device.name}
                {(device.vendor || device.model) && (
                  <>
                    <br />
                    {t('acquisitionModal.modelLabel')} :{' '}
                    {[device.vendor, device.model].filter(Boolean).join(' ')}
                  </>
                )}
                {device.serial && (
                  <>
                    <br />
                    {t('acquisitionModal.serialLabel')} : {device.serial}
                  </>
                )}
              </p>
            </div>

            <div className="settings-row">
              <label htmlFor="acq-dest">{t('acquisitionModal.destinationLabel')}</label>
              <div className="settings-row-input">
                <input id="acq-dest" type="text" value={destPath} readOnly />
                <button type="button" onClick={() => void handlePickDestination()}>
                  {t('common.browse')}
                </button>
              </div>
            </div>

            <div className="acquisition-config-row">
              <div className="settings-row">
                <label>{t('acquisitionModal.formatLabel')}</label>
                <label className="acquisition-radio">
                  <input
                    type="radio"
                    name="acq-format"
                    checked={format === 'dd_raw'}
                    onChange={() => {
                      setFormat('dd_raw')
                      setDestPath('')
                    }}
                  />
                  {t('acquisitionModal.formatDdRaw')}
                </label>
                <label className="acquisition-radio">
                  <input
                    type="radio"
                    name="acq-format"
                    checked={format === 'e01'}
                    onChange={() => {
                      setFormat('e01')
                      setDestPath('')
                    }}
                  />
                  {t('acquisitionModal.formatE01')}
                </label>
              </div>

              <div className="settings-row">
                <label htmlFor="acq-compression">{t('acquisitionModal.compressionLabel')}</label>
                <select
                  id="acq-compression"
                  disabled={format !== 'e01'}
                  value={compression}
                  onChange={(e) => setCompression(e.target.value as 'none' | 'fast' | 'best')}
                >
                  <option value="none">{t('acquisitionModal.compressionNone')}</option>
                  <option value="fast">{t('acquisitionModal.compressionFast')}</option>
                  <option value="best">{t('acquisitionModal.compressionBest')}</option>
                </select>
              </div>

              <div className="settings-row">
                <label>{t('acquisitionModal.hashesLabel')}</label>
                <label className="acquisition-checkbox">
                  <input type="checkbox" checked={sha1} onChange={(e) => setSha1(e.target.checked)} />
                  SHA-1
                </label>
                <label className="acquisition-checkbox">
                  <input type="checkbox" checked={md5} onChange={(e) => setMd5(e.target.checked)} />
                  MD5
                </label>
                <label className="acquisition-checkbox">
                  <input type="checkbox" checked={verify} onChange={(e) => setVerify(e.target.checked)} />
                  {t('acquisitionModal.verifyLabel')}
                </label>
              </div>
            </div>

            <div className="modal-subheading">{t('acquisitionModal.informationsHeading')}</div>

            <div className="settings-row">
              <label htmlFor="acq-operator">{t('acquisitionModal.operatorLabel')}</label>
              <input id="acq-operator" type="text" value={operator} onChange={(e) => setOperator(e.target.value)} />
            </div>
            <div className="settings-row">
              <label htmlFor="acq-case-number">{t('acquisitionModal.caseNumberLabel')}</label>
              <input
                id="acq-case-number"
                type="text"
                value={caseNumber}
                onChange={(e) => setCaseNumber(e.target.value)}
              />
            </div>
            <div className="settings-row">
              <label htmlFor="acq-evidence-id">{t('acquisitionModal.evidenceIdLabel')}</label>
              <input
                id="acq-evidence-id"
                type="text"
                value={evidenceId}
                onChange={(e) => setEvidenceId(e.target.value)}
              />
            </div>
            <div className="settings-row">
              <label htmlFor="acq-description">{t('acquisitionModal.descriptionLabel')}</label>
              <textarea
                id="acq-description"
                className="acquisition-textarea"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
              />
            </div>
            <div className="settings-row">
              <label htmlFor="acq-notes">{t('acquisitionModal.notesLabel')}</label>
              <textarea
                id="acq-notes"
                className="acquisition-textarea"
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
              />
            </div>

            {error && <div className="modal-error">{t('common.error', { detail: error })}</div>}

            <div className="modal-actions">
              <button
                type="button"
                onClick={() => (openSource ? onClose() : setStep('source'))}
                disabled={isStarting}
              >
                {openSource ? t('common.cancel') : t('common.back')}
              </button>
              <button
                type="button"
                onClick={() => void handleStart()}
                disabled={!destPath || isStarting}
              >
                {t('acquisitionModal.start')}
              </button>
            </div>
          </>
        )}

        {step === 'progress' && job && (
          <>
            <p className="modal-note">{destPath}</p>
            <div className="modal-subheading">{t('acquisitionModal.copyPhaseLabel')}</div>
            <div className="progress-bar">
              <div className="progress-bar-fill" style={{ width: `${percent}%` }} />
            </div>
            <p>
              {t('acquisitionModal.progressPercent', { percent })}
              {job.speedBps > 0 && ` · ${formatRate(job.speedBps)}`}
              {remaining(job.done, job.total, job.speedBps)}
            </p>

            {verifyJob && (
              <>
                <div className="modal-subheading">{t('acquisitionModal.verifyPhaseLabel')}</div>
                <div className="progress-bar">
                  <div className="progress-bar-fill" style={{ width: `${verifyPercent}%` }} />
                </div>
                <p>
                  {t('acquisitionModal.progressPercent', { percent: verifyPercent })}
                  {verifyJob.speedBps > 0 && ` · ${formatRate(verifyJob.speedBps)}`}
                  {remaining(verifyJob.done, verifyJob.total, verifyJob.speedBps)}
                </p>
              </>
            )}

            <div className="modal-actions">
              <button type="button" onClick={() => void cancelJob(job.jobId)}>
                {t('common.cancel')}
              </button>
            </div>
          </>
        )}
      </div>
    </div>
  )
}
