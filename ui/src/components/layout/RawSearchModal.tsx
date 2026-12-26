import { useQuery } from '@tanstack/react-query'
import { useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  listSearchEncodings,
  listTreatableSources,
  startRawSearch,
} from '../../api/tauri'
import { useAppStore } from '../../store/useAppStore'
import type { OpenSource, SourceInfo } from '../../types/bindings'
import { ensureSourceOpen, nodeRowId, type AddedSourceNode } from '../../utils/addedSources'
import { formatBytes } from '../../utils/format'
import { SourceSelectionTree } from './SourceSelectionTree'
import { Told } from '../../utils/told'

interface RawSearchModalProps {
  onClose: () => void
  // The job started: its search appears with its first progress event.
  onStarted: (jobId: number) => void
}

// Sources whose bytes can be read as such (an APFS volume or snapshot is
// reached only through its container; a folder has no bytes of its own).
const UNREADABLE = new Set(['apfs_volume', 'apfs_snapshot', 'folder'])

function backendKind(node: AddedSourceNode): string | null {
  if (node.kind === 'persisted') return node.source.backendKind
  return node.sourceInfo?.backendKind ?? (node.kind === 'device' ? 'physical_device' : null)
}

function sizeOf(node: AddedSourceNode): number {
  if (node.kind === 'persisted') return node.sourceInfo?.size ?? node.source.sizeBytes ?? 0
  return node.sourceInfo?.size ?? 0
}

// Volumes whose files a hit can be given: partitions and APFS volumes (laid
// out as such in what contains them) -- see `raw_search::volume_bases`.
const MAPPABLE = new Set(['partition', 'apfs_volume'])

// Keeps only hex digits and spaces, as `parse_hex_pattern` accepts.
function sanitizeHex(value: string): string {
  return value.replace(/[^0-9a-fA-F\s]/g, '')
}

// "Recherche › Recherche simple…": a text (in each encoding ticked, with or
// without case) or a byte sequence, looked for in the bytes of the chosen
// sources -- an image, a disk, a partition, a volume -- whatever they belong
// to. Each hit is given its file when it lies in an inventoried volume.
export function RawSearchModal({ onClose, onStarted }: RawSearchModalProps) {
  const { t } = useTranslation()
  const addedSources = useAppStore((s) => s.addedSources)
  const [mode, setMode] = useState<'text' | 'hex'>('text')
  const [text, setText] = useState('')
  const [hex, setHex] = useState('')
  const [caseSensitive, setCaseSensitive] = useState(false)
  const [encodings, setEncodings] = useState<Set<string> | null>(null)
  const [selected, setSelected] = useState<Set<number>>(new Set())
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const { data: offered } = useQuery({
    queryKey: ['searchEncodings'],
    queryFn: listSearchEncodings,
    staleTime: Infinity,
  })
  const { data: treatable } = useQuery({
    queryKey: ['treatableSources'],
    queryFn: listTreatableSources,
    refetchOnMount: 'always',
  })
  useEffect(() => {
    if (offered && encodings === null) {
      setEncodings(new Set(offered.filter((e) => e.default).map((e) => e.id)))
    }
  }, [offered, encodings])

  // Every readable source of the case, by row id, with its size.
  const { readable, nodes } = useMemo(() => {
    const readable = new Map<number, number>()
    const nodes = new Map<number, AddedSourceNode>()
    const walk = (node: AddedSourceNode) => {
      const rowId = nodeRowId(node)
      const kind = backendKind(node)
      if (rowId != null) {
        nodes.set(rowId, node)
        if (kind && !UNREADABLE.has(kind)) readable.set(rowId, sizeOf(node))
      }
      node.children.forEach(walk)
    }
    addedSources.forEach(walk)
    return { readable, nodes }
  }, [addedSources])

  async function open(node: AddedSourceNode): Promise<SourceInfo> {
    if (node.kind === 'persisted') {
      const { addedSources: roots, recordPersistedSourceOpened } = useAppStore.getState()
      return ensureSourceOpen(node, roots, recordPersistedSourceOpened)
    }
    if (node.sourceInfo) return node.sourceInfo
    throw new Told(t('treatmentSources.openFirst'))
  }

  const query = mode === 'text' ? text : hex
  const ready =
    query.trim() !== '' &&
    selected.size > 0 &&
    (mode === 'hex' ? hex.replace(/\s/g, '').length % 2 === 0 : (encodings?.size ?? 0) > 0)

  async function start() {
    setBusy(true)
    setError(null)
    try {
      const inventoried = new Set((treatable ?? []).map((s) => s.sourceRowId))
      const sources: OpenSource[] = []
      const volumes: OpenSource[] = []
      for (const rowId of selected) {
        const node = nodes.get(rowId)
        if (!node) continue
        const info = await open(node)
        sources.push({ rowId, sourceId: info.sourceId })
        // The inventoried volumes under it, to give hits their files, and
        // every partition (opening one unlocks a BitLocker volume with the
        // case's secrets: its plain content is searched too). One that will
        // not open just leaves its hits without a file.
        const under = (n: AddedSourceNode): AddedSourceNode[] =>
          n.children.flatMap((c) => [c, ...under(c)])
        for (const child of under(node)) {
          const childRow = nodeRowId(child)
          const kind = backendKind(child)
          if (
            childRow == null ||
            !kind ||
            !MAPPABLE.has(kind) ||
            (!inventoried.has(childRow) && kind !== 'partition')
          ) {
            continue
          }
          try {
            const childInfo = await open(child)
            volumes.push({ rowId: childRow, sourceId: childInfo.sourceId })
          } catch {
            // left without files
          }
        }
      }
      const jobId = await startRawSearch(
        {
          kind: mode,
          query: mode === 'text' ? text : hex.trim(),
          caseSensitive,
          encodings: mode === 'text' ? [...(encodings ?? [])] : [],
        },
        sources,
        volumes,
      )
      onStarted(jobId)
      onClose()
    } catch (e) {
      setError(String(e))
      setBusy(false)
    }
  }

  return (
    <div className="modal-backdrop">
      <div
        className="modal modal--wide modal--grow"
        data-size-key="RawSearchModal"
        role="dialog"
        aria-modal="true"
      >
        <h3>{t('rawSearch.title')}</h3>
        <div className="raw-search-query">
          <div className="raw-search-mode">
            <label>
              <input type="radio" checked={mode === 'text'} onChange={() => setMode('text')} />{' '}
              {t('rawSearch.text')}
            </label>
            <label>
              <input type="radio" checked={mode === 'hex'} onChange={() => setMode('hex')} />{' '}
              {t('rawSearch.hex')}
            </label>
          </div>
          {mode === 'text' ? (
            <input
              type="text"
              autoFocus
              value={text}
              placeholder={t('rawSearch.textPlaceholder')}
              onChange={(e) => setText(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && ready && !busy) void start()
              }}
              spellCheck={false}
            />
          ) : (
            <input
              type="text"
              autoFocus
              value={hex}
              placeholder="4D 5A 90 00"
              onChange={(e) => setHex(sanitizeHex(e.target.value))}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && ready && !busy) void start()
              }}
              spellCheck={false}
            />
          )}
        </div>
        {mode === 'text' && (
          <>
            <label className="treatment-free-space">
              <input
                type="checkbox"
                checked={caseSensitive}
                onChange={(e) => setCaseSensitive(e.target.checked)}
              />{' '}
              {t('rawSearch.caseSensitive')}
            </label>
            <h4 className="modal-subheading">{t('rawSearch.encodings')}</h4>
            <div className="raw-search-encodings">
              {(offered ?? []).map((e) => (
                <label key={e.id} title={t(`rawSearch.encodingHints.${e.id}`, '')}>
                  <input
                    type="checkbox"
                    checked={encodings?.has(e.id) ?? false}
                    onChange={(ev) =>
                      setEncodings((prev) => {
                        const next = new Set(prev ?? [])
                        if (ev.target.checked) next.add(e.id)
                        else next.delete(e.id)
                        return next
                      })
                    }
                  />{' '}
                  {e.label}
                  <span className="raw-search-encoding-hint">
                    {t(`rawSearch.encodingHints.${e.id}`, '')}
                  </span>
                </label>
              ))}
            </div>
          </>
        )}
        <h4 className="modal-subheading">{t('rawSearch.sources')}</h4>
        <p className="modal-note">{t('rawSearch.sourcesNote')}</p>
        {readable.size === 0 ? (
          <p className="modal-note">{t('rawSearch.noSource')}</p>
        ) : (
          <SourceSelectionTree
            treatable={readable}
            selected={selected}
            onChange={setSelected}
            describe={(size) => (size > 0 ? formatBytes(size) : '')}
          />
        )}
        {error && <div className="modal-error">{t('common.error', { detail: error })}</div>}
        <div className="modal-actions">
          <button type="button" onClick={onClose} disabled={busy}>
            {t('common.cancel')}
          </button>
          <button type="button" onClick={() => void start()} disabled={busy || !ready}>
            {t('rawSearch.start')}
          </button>
        </div>
      </div>
    </div>
  )
}
