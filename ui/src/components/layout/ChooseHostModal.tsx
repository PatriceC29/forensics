import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useAppStore } from '../../store/useAppStore'
import type { HostChoiceDto } from '../../types/bindings'
import { HostPicker } from './HostPicker'

interface ChooseHostModalProps {
  heading: string
  confirmLabel: string
  // A "new host" choice with an empty name falls back to this (the file's
  // own name, a device's...) -- same fallback `AddDeviceSourceModal` uses,
  // so leaving the field blank while a sensible name is already implied
  // isn't a dead end.
  fallbackName: string
  initialChoice?: HostChoiceDto
  onConfirm: (choice: HostChoiceDto) => void
  onCancel: () => void
}

// A one-shot host choice (§6.4) -- shared by "Ajouter une image disque…"
// (a disk image is more often a genuinely different machine than a
// repeated file add, same reasoning `HostPicker`'s own doc comment already
// gives for devices) and "Déplacer vers un hôte…" on an existing source.
// Unlike `AddDeviceSourceModal` (stays open, adds several devices under one
// picked host in a row), this is for exactly one source, so it closes on
// confirm.
export function ChooseHostModal({
  heading,
  confirmLabel,
  fallbackName,
  initialChoice,
  onConfirm,
  onCancel,
}: ChooseHostModalProps) {
  const { t } = useTranslation()
  const hosts = useAppStore((s) => s.hosts)
  const [choice, setChoice] = useState<HostChoiceDto>(
    initialChoice ?? { kind: 'new', name: fallbackName },
  )

  function handleConfirm() {
    const effective: HostChoiceDto =
      choice.kind === 'new' && choice.name.trim() === ''
        ? { kind: 'new', name: fallbackName }
        : choice
    onConfirm(effective)
  }

  return (
    <div className="modal-backdrop">
      <div className="modal" data-size-key="ChooseHostModal" role="dialog" aria-modal="true">
        <h3>{heading}</h3>
        <HostPicker hosts={hosts} value={choice} onChange={setChoice} />
        <div className="modal-actions">
          <button type="button" onClick={onCancel}>
            {t('common.cancel')}
          </button>
          <button type="button" onClick={handleConfirm}>
            {confirmLabel}
          </button>
        </div>
      </div>
    </div>
  )
}
