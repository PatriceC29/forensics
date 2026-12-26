import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { listDevicesQuery } from '../../api/tauri'
import { useAppStore } from '../../store/useAppStore'
import type { DeviceInfo, HostChoiceDto } from '../../types/bindings'
import { DeviceList } from './DeviceList'
import { HostPicker } from './HostPicker'

interface AddDeviceSourceModalProps {
  onClose: () => void
  onAdd: (device: DeviceInfo, allDevices: DeviceInfo[], host: HostChoiceDto) => void
}

// Stays open after each add — unlike the old single-source flow, adding a
// source no longer means "open and switch to it," so there's no reason to
// close after one pick; the user can add several in a row and close via
// "Fermer" when done.
export function AddDeviceSourceModal({ onClose, onAdd }: AddDeviceSourceModalProps) {
  const { t } = useTranslation()
  // Same query (and key) as DeviceList's own `useQuery` — react-query dedups
  // by key, so this shares that one cached list rather than triggering a
  // second fetch; calling `refetch` here refreshes what DeviceList shows.
  // Useful mainly for a USB device plugged in after the modal was opened.
  const { refetch, isFetching } = useQuery(listDevicesQuery)
  const hosts = useAppStore((s) => s.hosts)
  const lastUsedHostId = useAppStore((s) => s.lastUsedHostId)
  // One host choice for the whole modal session (not per-row) — picking a
  // host, then adding several devices under it in a row, matches how a
  // real acquisition normally goes (§6.4).
  const [hostChoice, setHostChoice] = useState<HostChoiceDto>(() =>
    lastUsedHostId != null
      ? { kind: 'existing', hostId: lastUsedHostId }
      : hosts.length > 0
        ? { kind: 'existing', hostId: hosts[0].id }
        : { kind: 'new', name: '' },
  )

  return (
    <div className="modal-backdrop">
      <div className="modal modal--wide" data-size-key="AddDeviceSourceModal" role="dialog" aria-modal="true">
        <h3>{t('addDeviceSourceModal.heading')}</h3>
        <HostPicker hosts={hosts} value={hostChoice} onChange={setHostChoice} />
        <DeviceList
          onAdd={(device, allDevices) => {
            // An empty new-host name falls back to the device's own name --
            // the same auto-naming the silent path used before this picker
            // existed, so leaving the field blank isn't a dead end.
            const effectiveChoice: HostChoiceDto =
              hostChoice.kind === 'new' && hostChoice.name.trim() === ''
                ? { kind: 'new', name: device.displayName }
                : hostChoice
            onAdd(device, allDevices, effectiveChoice)
          }}
        />
        <div className="modal-actions">
          <button type="button" onClick={() => void refetch()} disabled={isFetching}>
            {t('common.refresh')}
          </button>
          <button type="button" onClick={onClose}>
            {t('common.close')}
          </button>
        </div>
      </div>
    </div>
  )
}
