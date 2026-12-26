import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { listDevicesQuery } from '../../api/tauri'
import { useAppStore } from '../../store/useAppStore'
import type { DeviceInfo } from '../../types/bindings'
import {
  collectCoveredDeviceIds,
  deviceIdentity,
  deviceKindIcon,
  deviceKindTitle,
} from '../../utils/addedSources'
import { formatBytes } from '../../utils/format'
import { FsIcon } from '../icons/FsIcon'

interface DeviceListProps {
  onAdd: (device: DeviceInfo, allDevices: DeviceInfo[]) => void
  // Restricts the tree to exactly these device ids (§19's acquisition
  // picker, populated via `probeCopyableDevices` — see its own doc comment
  // for why `isOsReserved` can't be used for this instead). `undefined`
  // (every other caller) shows the full unprivileged list, unfiltered, as
  // before. A device not in the set is dropped along with its whole
  // subtree, even if some descendant would itself be in the set: a child
  // living inside a container/volume this session already found
  // unreadable is never shown as reachable on its own.
  copyableIds?: Set<string>
}

// Picker for the "Ajouter un disque/partition" modal — lists every system
// device (unprivileged, no elevation prompt here) so the user can pick one
// to pin into the left "Sources" panel. Opening/reading a device no longer
// happens from this component; see AddedSourcesTree for that (the lock
// icon and click-to-open handling moved there along with it).
export function DeviceList({ onAdd, copyableIds }: DeviceListProps) {
  const { t } = useTranslation()
  const { data: allDevices, isLoading, error } = useQuery(listDevicesQuery)
  const addedSources = useAppStore((s) => s.addedSources)
  const covered = useMemo(() => collectCoveredDeviceIds(addedSources), [addedSources])
  const [collapsedIds, setCollapsedIds] = useState<Set<string>>(new Set())

  // The acquisition picker (`copyableIds` set) shows *every* device, same
  // as any other caller -- a device the probe just found un-raw-readable
  // renders disabled with a reason (see `renderRow`) rather than vanishing.
  // Hiding them was worse: on Apple Silicon the whole internal disk is
  // never raw-readable, and a USB volume needs the helper to have Full
  // Disk Access -- filtering those out left the user staring at an empty
  // or near-empty list with nothing explaining why.
  const devices = allDevices

  const physicalDevices = useMemo(
    () => devices?.filter((d) => d.kind === 'physical') ?? [],
    [devices],
  )
  const childrenByParent = useMemo(() => {
    const map = new Map<string, DeviceInfo[]>()
    for (const device of devices ?? []) {
      if (device.parentDeviceId === null) continue
      const siblings = map.get(device.parentDeviceId) ?? []
      siblings.push(device)
      map.set(device.parentDeviceId, siblings)
    }
    return map
  }, [devices])

  function renderRow(device: DeviceInfo, hasChildren: boolean) {
    // "Already added" only matters when adding: a disk of the case is still
    // imaged from the acquisition picker.
    const isAdded = copyableIds == null && covered.has(deviceIdentity(device))
    const isPhysical = device.kind === 'physical'
    // In the acquisition picker, a probe already found this device can't be
    // raw-read right now (busy, or the helper lacks Full Disk Access) --
    // shown, but not selectable as an acquisition source.
    const notCopyable = copyableIds != null && !copyableIds.has(device.deviceId)
    const icon = deviceKindIcon(device.isSnapshot, hasChildren, isPhysical)
    const kindTitle = isAdded
      ? t('deviceList.alreadyAdded')
      : notCopyable
        ? t('deviceList.notCopyable')
        : deviceKindTitle(t, device.isSnapshot, hasChildren, isPhysical)
    return (
      <button
        type="button"
        className={'device-row' + (isAdded || notCopyable ? ' device-row--added' : '')}
        disabled={isAdded || notCopyable}
        title={kindTitle}
        onClick={() => onAdd(device, devices ?? [])}
      >
        <span className="device-row-kind" aria-hidden="true">
          <FsIcon kind={icon} />
        </span>
        <span className="device-row-name">{device.displayName}</span>
        {device.isOsReserved && (
          <span
            className="device-row-warning"
            aria-hidden="true"
            title={t('addedSourcesTree.osReservedTitle')}
          >
            <FsIcon kind="warning" />
          </span>
        )}
        <span className="device-row-size">{formatBytes(device.sizeBytes)}</span>
      </button>
    )
  }

  // Recursive tree renderer (X-Ways/Win32-style): `ancestorIsLast[i]` is
  // whether the ancestor at depth `i` was the last child of its own
  // parent — that decides whether the guide column at that same index
  // keeps drawing a vertical line past this row (more siblings still to
  // connect to below) or stays blank (nothing left at that level). Column
  // index == depth is "owned" by this row: it's drawn here as the
  // tee/elbow branch connector, then continued by every descendant as a
  // plain guide line at that exact same position.
  function renderNode(
    device: DeviceInfo,
    depth: number,
    ancestorIsLast: boolean[],
    isLast: boolean,
  ) {
    const children = childrenByParent.get(device.deviceId) ?? []
    const collapsed = collapsedIds.has(device.deviceId)
    return (
      <div key={device.deviceId} className="device-tree-group">
        <div className="device-row-with-toggle">
          {ancestorIsLast.map((last, i) => (
            <span
              key={i}
              className={'device-tree-guide' + (last ? ' device-tree-guide--blank' : '')}
            />
          ))}
          {depth > 0 && (
            <span
              className={'device-tree-branch' + (isLast ? ' device-tree-branch--last' : '')}
            />
          )}
          {children.length > 0 ? (
            <button
              type="button"
              className="device-row-toggle"
              aria-label={collapsed ? t('addedSourcesTree.expand') : t('addedSourcesTree.collapse')}
              onClick={() =>
                setCollapsedIds((prev) => {
                  const next = new Set(prev)
                  if (next.has(device.deviceId)) next.delete(device.deviceId)
                  else next.add(device.deviceId)
                  return next
                })
              }
            >
              {collapsed ? '+' : '−'}
            </button>
          ) : (
            <span className="device-row-toggle device-row-toggle--empty" />
          )}
          {renderRow(device, children.length > 0)}
        </div>
        {!collapsed &&
          children.map((child, i) =>
            renderNode(child, depth + 1, [...ancestorIsLast, isLast], i === children.length - 1),
          )}
      </div>
    )
  }

  return (
    <div className="device-list">
      {isLoading && <div className="device-list-status">{t('deviceList.searching')}</div>}
      {error && (
        <div className="device-list-status device-list-status--error">
          {t('common.error', { detail: String(error) })}
        </div>
      )}
      {devices?.length === 0 && !isLoading && (
        <div className="device-list-status">{t('deviceList.noneFound')}</div>
      )}
      {physicalDevices.map((disk, i) =>
        renderNode(disk, 0, [], i === physicalDevices.length - 1),
      )}
    </div>
  )
}
