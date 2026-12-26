import { useQuery } from '@tanstack/react-query'
import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getPartitionTable, listDevicesQuery, openDevice } from '../../api/tauri'
import { useAppStore } from '../../store/useAppStore'
import type { PartitionRow, SourceInfo } from '../../types/bindings'
import {
  deviceIdentity,
  ensureSourceOpen,
  findNodeBySourceId,
  partitionChildNode,
  type AddedSourceNode,
} from '../../utils/addedSources'
import { formatBytes } from '../../utils/format'
import { buildLayout, loadExportSettings, memoryRows } from '../../utils/exportList'
import * as indexSel from '../../utils/indexSelection'
import { ContextMenu } from './ContextMenu'
import { ExportListModal } from './ExportListModal'
import { IncompleteImageLine } from './IncompleteImageLine'
import {
  deviceVolumeFieldRows,
  gptDiskLine,
  imageVolumeFieldRows,
  lvFieldRows,
  partitionFieldRows,
} from '../../utils/partitionFields'

// A container's own children arrive either as a live `DeviceInfo` (a
// `'device'` node, added this session) or as a `CaseSourceSummary` (a
// `'persisted'` node, recovered after a case reopen). Normalized to this
// shape so the table below doesn't branch on the parent node's kind;
// filesystem/used/free space aren't here at all because the case DB never
// stores them (they'd go stale) -- those come from the live
// `listDevices()` join instead, keyed by `deviceId`.
interface ContainerChild {
  deviceId: string | null
  displayName: string
  sizeBytes: number | null
}

// `null` for anything that isn't one of a container's own sibling volumes:
// a snapshot child (an ordinary volume can have one, a container never
// does -- that's what distinguishes the two here), or a node kind that
// carries no device identity at all.
function containerChild(node: AddedSourceNode): ContainerChild | null {
  const d = node.kind === 'device' ? node.device : node.kind === 'persisted' ? node.source : null
  if (!d || d.isSnapshot) return null
  return {
    deviceId: d.deviceId,
    displayName: d.displayName,
    sizeBytes: d.sizeBytes,
  }
}

// What a selected row shows in the bottom half: its "Détails" fields, the
// source to show ("Hexadécimal" of its bytes when `raw`; `null` for
// unallocated space or nothing to open). A volume of a container has no
// contiguous bytes of its own: `raw` is false.
export interface PartitionSelection {
  fields: Array<[string, string]>
  info: SourceInfo | null
  raw: boolean
}

// "Exporter la liste…": the columns of the table, all of them to begin with.
const EXPORT_KEY = 'partitionTable.exportList'
const EXPORT_COLUMNS = ['name', 'type', 'filesystem', 'identifier', 'start', 'end', 'size'] as const

interface PartitionTableProps {
  sourceId: number
  // A row selected; `null` when the table goes away.
  onSelect: (sel: PartitionSelection | null) => void
  // A row double-clicked: make the partition the active source, as a click on
  // its node in the Sources tree does.
  onOpen: (info: SourceInfo) => void
  onError: (message: string) => void
}

/// Raw MBR/GPT partition table for the currently open source (spec §6) —
/// deliberately not a file/folder browser: no filesystem is parsed here,
/// just what the partition table itself says (name, type, sectors, and
/// synthesized unallocated-space gaps). Works identically on a physical
/// device or a raw/dd image file, since it reads through the same
/// `get_partition_table` command regardless of backend.
export function PartitionTable({ sourceId, onSelect, onOpen, onError }: PartitionTableProps) {
  const { t, i18n } = useTranslation()
  const [selected, setSelected] = useState<string | null>(null)
  // The rows of the main table taken for a list (by position), the one last
  // clicked being the one whose details show; Cmd/Ctrl-click and Shift-click as
  // in the other tables.
  const [sel, setSel] = useState<indexSel.Ranges>(indexSel.NONE)
  const anchor = useRef<number | null>(null)
  const [menu, setMenu] = useState<{ x: number; y: number; rows: indexSel.Ranges } | null>(null)
  const [exportRows, setExportRows] = useState<PartitionRow[] | null>(null)
  const markOpened = useAppStore((s) => s.markPersistedSourceOpened)
  const recordOpened = useAppStore((s) => s.recordPersistedSourceOpened)
  const markDeviceOpened = useAppStore((s) => s.markDeviceOpened)
  // The selection belongs to this table: gone with it.
  // oxlint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => () => onSelect(null), [])
  const { data, isLoading, error } = useQuery({
    queryKey: ['partitionTable', sourceId],
    queryFn: () => getPartitionTable(sourceId),
  })
  const addedSources = useAppStore((s) => s.addedSources)
  const node = findNodeBySourceId(addedSources, sourceId)
  const { data: liveDevices } = useQuery(listDevicesQuery)
  const liveByDeviceId = new Map((liveDevices ?? []).map((d) => [d.deviceId, d]))
  const deviceKind =
    node?.kind === 'device'
      ? node.device.kind
      : node?.kind === 'persisted'
        ? node.source.deviceKind
        : null

  // Selects a row, opening its partition/volume node (a no-op once open)
  // without making it active for a single click -- only its details are
  // shown; a double click makes it the active source.
  async function openRow(
    key: string,
    child: AddedSourceNode | null,
    fields: Array<[string, string]>,
    raw: boolean,
    activate: boolean,
  ) {
    setSelected(key)
    if (!child) return onSelect({ fields, info: null, raw })
    try {
      let info: SourceInfo
      if (child.kind === 'persisted') {
        info = await ensureSourceOpen(
          child,
          useAppStore.getState().addedSources,
          activate ? markOpened : recordOpened,
        )
      } else if (child.kind === 'device') {
        // Sets the active source too (the store's only device-open update):
        // a single click only needs the details, so the active one is put back.
        const active = useAppStore.getState().activeSourceInfo
        info = child.sourceInfo ?? (await openDevice(child.device.deviceId))
        markDeviceOpened(deviceIdentity(child.device), info)
        if (!activate) useAppStore.setState({ activeSourceInfo: active })
      } else {
        return onSelect({ fields, info: null, raw })
      }
      if (activate) onOpen(info)
      else onSelect({ fields, info, raw })
    } catch (e) {
      onError(String(e))
    }
  }

  const partitionFields = (row: PartitionRow) => partitionFieldRows(t, i18n.language, row)

  // A click on row `i`: it alone; Cmd/Ctrl adds or removes it; Shift takes
  // everything from the anchor to it. The details follow the row clicked.
  function pick(
    i: number,
    row: PartitionRow,
    e: { metaKey: boolean; ctrlKey: boolean; shiftKey: boolean },
  ) {
    if (e.shiftKey && anchor.current != null) {
      setSel(indexSel.span(anchor.current, i))
    } else if (indexSel.isToggleClick(e)) {
      anchor.current = i
      const next = indexSel.toggle(sel, i)
      setSel(next)
      // Taken out: the details stay on whatever they showed.
      if (!indexSel.has(next, i)) return
    } else {
      anchor.current = i
      setSel(indexSel.single(i))
    }
    void openRow(String(i), partitionChildNode(node, row), partitionFields(row), true, false)
  }

  const rowsOf = (r: indexSel.Ranges) => (data?.rows ?? []).filter((_, i) => indexSel.has(r, i))
  const exportLabel = (id: string) =>
    id === 'name'
      ? t('partitionTable.name')
      : id === 'type'
        ? t('infoPanel.type')
        : id === 'filesystem'
          ? t('infoPanel.filesystem')
          : id === 'identifier'
            ? t('partitionTable.identifier')
            : id === 'start'
              ? t('partitionTable.start')
              : id === 'end'
                ? t('partitionTable.end')
                : t('common.size')
  // A cell as a spreadsheet wants it: numbers plain, sizes in bytes when asked.
  const exportCell = (row: PartitionRow, id: string, bytes: boolean): string => {
    switch (id) {
      case 'name':
        return row.volumeLabel ?? row.name ?? ''
      case 'type':
        return row.isUnallocated ? t('partitionTable.unallocated') : (row.partitionType ?? '')
      case 'filesystem':
        return row.isUnallocated ? '' : (row.detectedFilesystem ?? '')
      case 'identifier':
        return row.identifier ?? ''
      case 'start':
        return String(row.start)
      case 'end':
        return String(row.end)
      default:
        return bytes ? String(row.size) : formatBytes(row.size)
    }
  }

  if (isLoading) {
    return <div className="partition-table-status">{t('partitionTable.analyzing')}</div>
  }
  if (error) {
    return (
      <div className="partition-table-status partition-table-status--error">
        {t('common.error', { detail: String(error) })}
      </div>
    )
  }
  if (!data || data.scheme === null) {
    // An APFS container has no MBR/GPT of its own (its raw bytes are an
    // NX superblock, not a partition table) — but its volumes are already
    // known as this node's own children in the Sources tree. Two ways they
    // got there:
    //  - a live/persisted physical DEVICE (`deviceKind === 'logical'`),
    //    where filesystem/used/free come from a fresh `listDevices()` join
    //    (the case DB never stores those);
    //  - a disk IMAGE's `Apple APFS` partition, whose volumes were
    //    enumerated by `crate::apfs` and recorded as `apfs_volume` rows
    //    (`used_bytes` in `sizeBytes`, no live device to join against).
    // A container's children are sibling volumes, never snapshots.
    // An LVM partition: its logical volumes are the node's children too.
    const lvChildren = (node?.children ?? []).flatMap((n) =>
      n.kind === 'persisted' && n.source.backendKind === 'lv' ? [{ node: n, source: n.source }] : [],
    )
    if (lvChildren.length > 0) {
      return (
        <div className="partition-table">
          <div className="partition-table-scheme">{t('partitionTable.lvmVolumes')}</div>
          <div className="partition-table-scroll">
            <table>
              <thead>
                <tr>
                  <th>{t('partitionTable.name')}</th>
                  <th>{t('partitionTable.uuid')}</th>
                  <th>{t('common.size')}</th>
                </tr>
              </thead>
              <tbody>
                {lvChildren.map(({ node: child, source }) => {
                  const key = `lv:${source.id}`
                  const fields = lvFieldRows(
                    t,
                    i18n.language,
                    source.displayName,
                    source.volumeUuid,
                    source.sizeBytes,
                  )
                  return (
                    <tr
                      key={key}
                      className={selected === key ? 'partition-row--selected' : ''}
                      onClick={() => void openRow(key, child, fields, true, false)}
                      onDoubleClick={() => void openRow(key, child, fields, true, true)}
                    >
                      <td>{source.displayName}</td>
                      <td>{source.volumeUuid ?? '—'}</td>
                      <td>{source.sizeBytes !== null ? formatBytes(source.sizeBytes) : '—'}</td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        </div>
      )
    }
    // An image that is itself an APFS container (no partition table) was
    // recorded as one whole-image partition holding the volumes: they are
    // shown here, on the image, rather than one click deeper.
    const wholeImageContainer = (node?.children ?? []).find(
      (c) =>
        c.kind === 'persisted' &&
        c.source.backendKind === 'partition' &&
        c.source.partitionOffset === 0 &&
        c.children.some((v) => v.kind === 'persisted' && v.source.backendKind === 'apfs_volume'),
    )
    const holder = wholeImageContainer ?? node
    const volumeChildren = (holder?.children ?? []).flatMap((n) => {
      const c = containerChild(n)
      return c ? [{ node: n, c }] : []
    })
    const isImageContainer = (holder?.children ?? []).some(
      (c) => c.kind === 'persisted' && c.source.backendKind === 'apfs_volume',
    )
    const isContainer = volumeChildren.length > 0 && (deviceKind === 'logical' || isImageContainer)
    if (isContainer) {
      return (
        <div className="partition-table">
          <div className="partition-table-scheme">{t('partitionTable.apfsContainer')}</div>
          <div className="partition-table-scroll">
            <table>
              <thead>
                <tr>
                  <th>{t('partitionTable.name')}</th>
                  <th>{t('infoPanel.filesystem')}</th>
                  {isImageContainer ? (
                    <th>{t('infoPanel.usedSpace')}</th>
                  ) : (
                    <>
                      <th>{t('common.size')}</th>
                      <th>{t('infoPanel.usedSpace')}</th>
                      <th>{t('infoPanel.freeSpace')}</th>
                    </>
                  )}
                </tr>
              </thead>
              <tbody>
                {volumeChildren.map(({ node: child, c }) => {
                  const live = c.deviceId !== null ? liveByDeviceId.get(c.deviceId) : undefined
                  const key = c.deviceId ?? c.displayName
                  const fields: Array<[string, string]> = isImageContainer
                    ? imageVolumeFieldRows(t, i18n.language, c.displayName, c.sizeBytes)
                    : deviceVolumeFieldRows(t, i18n.language, c.displayName, live, c.sizeBytes)
                  return (
                    <tr
                      key={key}
                      className={selected === key ? 'partition-row--selected' : ''}
                      onClick={() => void openRow(key, child, fields, false, false)}
                      onDoubleClick={() => void openRow(key, child, fields, false, true)}
                    >
                      <td>{c.displayName}</td>
                      <td>{live?.filesystemName ?? (isImageContainer ? 'APFS' : '—')}</td>
                      {isImageContainer ? (
                        <td>{c.sizeBytes !== null ? formatBytes(c.sizeBytes) : '—'}</td>
                      ) : (
                        <>
                          <td>{c.sizeBytes !== null ? formatBytes(c.sizeBytes) : '—'}</td>
                          <td>{live?.usedBytes != null ? formatBytes(live.usedBytes) : '—'}</td>
                          <td>{live?.freeBytes != null ? formatBytes(live.freeBytes) : '—'}</td>
                        </>
                      )}
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        </div>
      )
    }
    return <div className="partition-table-status">{t('partitionTable.noneRecognized')}</div>
  }

  return (
    <div className="partition-table">
      <div className="partition-table-scheme">
        {t('partitionTable.schemeDetected', { scheme: data.scheme })}
      </div>
      {data.diskIdentifier && (
        <div className="partition-table-scheme">{gptDiskLine(t, data.diskIdentifier, data.backupMatches)}</div>
      )}
      <IncompleteImageLine
        text={
          data.missingBytes > 0
            ? t('partitionTable.incomplete', { missing: formatBytes(data.missingBytes) })
            : null
        }
      />
      <div
        className="partition-table-scroll"
        tabIndex={0}
        onKeyDown={(e) => {
          if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'a') {
            e.preventDefault()
            setSel(indexSel.all(data.rows.length))
          }
        }}
      >
        <table>
          <thead>
            <tr>
              <th>{t('partitionTable.name')}</th>
              <th>{t('infoPanel.type')}</th>
              <th>{t('infoPanel.filesystem')}</th>
              <th>{t('partitionTable.identifier')}</th>
              <th>{t('partitionTable.start')}</th>
              <th>{t('partitionTable.end')}</th>
              <th>{t('common.size')}</th>
            </tr>
          </thead>
          <tbody>
            {data.rows.map((row, i) => (
              <tr
                key={i}
                className={
                  (row.isUnallocated ? 'partition-row--unallocated' : '') +
                  (indexSel.has(sel, i) ? ' partition-row--selected' : '')
                }
                // Shift-click extends the selection, not the browser's text selection.
                onMouseDown={(e) => {
                  if (e.shiftKey) e.preventDefault()
                }}
                onClick={(e) => pick(i, row, e)}
                onDoubleClick={() => {
                  setSel(indexSel.single(i))
                  void openRow(String(i), partitionChildNode(node, row), partitionFields(row), true, true)
                }}
                onContextMenu={(e) => {
                  e.preventDefault()
                  // Inside the selection the menu acts on all of it; outside, on that row.
                  const inside = indexSel.has(sel, i)
                  if (!inside) pick(i, row, { metaKey: false, ctrlKey: false, shiftKey: false })
                  setMenu({ x: e.clientX, y: e.clientY, rows: inside ? sel : indexSel.single(i) })
                }}
              >
                {/* The filesystem's own label (what the content calls itself)
                    first, GPT's partition-table `name` otherwise -- see
                    `PartitionEntry`'s doc comment for why they're distinct
                    fields, not one. */}
                <td>{row.volumeLabel ?? row.name ?? '—'}</td>
                <td>
                  {row.isUnallocated ? t('partitionTable.unallocated') : (row.partitionType ?? '—')}
                </td>
                <td>{row.isUnallocated ? '—' : (row.detectedFilesystem ?? '—')}</td>
                <td>{row.identifier ?? '—'}</td>
                <td>{row.start.toLocaleString(i18n.language)}</td>
                <td>{row.end.toLocaleString(i18n.language)}</td>
                <td>{formatBytes(row.size)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {menu && (
        <ContextMenu
          x={menu.x}
          y={menu.y}
          onClose={() => setMenu(null)}
          items={[
            {
              label:
                indexSel.count(menu.rows) > 1
                  ? t('partitionTable.exportSelection', { count: indexSel.count(menu.rows) })
                  : t('partitionTable.exportList'),
              onSelect: () => setExportRows(rowsOf(menu.rows)),
            },
            {
              label: t('partitionTable.exportAll'),
              onSelect: () => setExportRows(data.rows),
            },
          ]}
        />
      )}
      {exportRows && (
        <ExportListModal
          count={exportRows.length}
          available={EXPORT_COLUMNS}
          label={exportLabel}
          source={(n) => ({
            layout: buildLayout({
              columns: n.columns,
              label: exportLabel,
              title: t('partitionTable.schemeDetected', { scheme: data.scheme }),
            }),
            rows: memoryRows(
              exportRows,
              (row, c) => exportCell(row, n.columns[c], n.sizes === 'bytes'),
              n.columns.length,
              () => 0,
            ),
          })}
          storageKey={EXPORT_KEY}
          initial={loadExportSettings(EXPORT_KEY, EXPORT_COLUMNS, EXPORT_COLUMNS)}
          notation={{ dates: false, sizes: true }}
          canIndent={false}
          onClose={() => setExportRows(null)}
          onError={onError}
        />
      )}
    </div>
  )
}
