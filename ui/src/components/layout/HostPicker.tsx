import { useTranslation } from 'react-i18next'
import type { HostChoiceDto, HostSummary } from '../../types/bindings'

interface HostPickerProps {
  hosts: HostSummary[]
  value: HostChoiceDto
  onChange: (choice: HostChoiceDto) => void
}

// Explicit host choice for "Ajouter un disque" (§6.4) -- unlike a file add,
// which stays silent (see `AppShell.tsx::handleOpenFile`), a device is more
// often a genuinely different machine, so this is shown up front in
// `AddDeviceSourceModal` rather than resolved automatically.
export function HostPicker({ hosts, value, onChange }: HostPickerProps) {
  const { t } = useTranslation()
  const NEW_HOST_VALUE = 'new'

  return (
    <div className="host-picker">
      <label htmlFor="host-picker-select">{t('hostPicker.label')}</label>
      <select
        id="host-picker-select"
        value={value.kind === 'existing' ? String(value.hostId) : NEW_HOST_VALUE}
        onChange={(e) => {
          if (e.target.value === NEW_HOST_VALUE) onChange({ kind: 'new', name: '' })
          else onChange({ kind: 'existing', hostId: Number(e.target.value) })
        }}
      >
        {hosts.map((h) => (
          <option key={h.id} value={h.id}>
            {h.name}
          </option>
        ))}
        <option value={NEW_HOST_VALUE}>{t('hostPicker.newHost')}</option>
      </select>
      {value.kind === 'new' && (
        <input
          type="text"
          placeholder={t('hostPicker.newHostNamePlaceholder')}
          value={value.name}
          onChange={(e) => onChange({ kind: 'new', name: e.target.value })}
        />
      )}
    </div>
  )
}
