import { useEffect, useRef } from 'react'
import { useTranslation } from 'react-i18next'
import type { WindowsArtifactDef } from '../../types/bindings'

interface WindowsArtifactPickerProps {
  catalog: WindowsArtifactDef[]
  // The selected artefacts: leaf ids only (a group is derived from them).
  selected: Set<string>
  onChange: (next: Set<string>) => void
}

// A checkbox that can show the intermediate state.
function TriCheckbox({
  checked,
  indeterminate,
  disabled,
  onChange,
  label,
}: {
  checked: boolean
  indeterminate: boolean
  disabled?: boolean
  onChange: (checked: boolean) => void
  label: string
}) {
  const ref = useRef<HTMLInputElement>(null)
  // At every drawing: a click clears it in the page, even where it stays.
  useEffect(() => {
    if (ref.current) ref.current.indeterminate = indeterminate
  })
  return (
    <input
      ref={ref}
      type="checkbox"
      aria-label={label}
      checked={checked}
      disabled={disabled}
      onChange={(e) => onChange(e.target.checked)}
    />
  )
}

// "Artefacts Windows": which artefacts to read, as the catalogue's tree --
// a group (MRU, SRUM) selects all its children and shows the intermediate
// state when only some are; an artefact with no reader yet is listed,
// greyed. "Tout sélectionner" toggles every artefact that can be read.
// A file system's journal (FSEvents) is left out of both, and says so: only
// its own box ticks it.
export function WindowsArtifactPicker({ catalog, selected, onChange }: WindowsArtifactPickerProps) {
  const { t } = useTranslation()
  const leaves = catalog.filter((d) => d.implemented)
  const childrenOf = (id: string) => catalog.filter((d) => d.parent === id)
  const name = (id: string) => t(`windowsArtifacts.names.${id}`, id)

  // What a box standing for several artefacts ticks; once all of it is, it unticks them all.
  const toggleAll = (defs: WindowsArtifactDef[]) => {
    const bulk = defs.filter((d) => !d.journal).map((d) => d.id)
    if (bulk.every((id) => selected.has(id))) toggle(defs.map((d) => d.id), false)
    else toggle(bulk, true)
  }
  const toggle = (ids: string[], on: boolean) => {
    const next = new Set(selected)
    for (const id of ids) {
      if (on) next.add(id)
      else next.delete(id)
    }
    onChange(next)
  }

  const allChecked = leaves.length > 0 && leaves.every((d) => selected.has(d.id))
  const someChecked = leaves.some((d) => selected.has(d.id))

  return (
    <div className="windows-artifact-picker">
      <label className="windows-artifact-all">
        <TriCheckbox
          checked={allChecked}
          indeterminate={someChecked && !allChecked}
          disabled={leaves.length === 0}
          label={t('windowsArtifacts.selectAll')}
          onChange={() => toggleAll(leaves)}
        />{' '}
        {t('windowsArtifacts.selectAll')}
      </label>
      <div className="partition-table-scroll windows-artifact-scroll">
        {catalog
          .filter((d) => d.parent === null)
          .map((d) => {
            const kids = childrenOf(d.id)
            if (kids.length === 0) {
              return (
                <label
                  key={d.id}
                  className={'windows-artifact-row' + (d.implemented ? '' : ' windows-artifact-row--off')}
                >
                  <input
                    type="checkbox"
                    checked={selected.has(d.id)}
                    disabled={!d.implemented}
                    onChange={(e) => toggle([d.id], e.target.checked)}
                  />{' '}
                  {name(d.id)}
                  {!d.implemented && (
                    <span className="windows-artifact-soon"> — {t('windowsArtifacts.soon')}</span>
                  )}
                </label>
              )
            }
            const usable = kids.filter((k) => k.implemented)
            const on = usable.filter((k) => selected.has(k.id)).length
            return (
              <div key={d.id}>
                <label
                  className={
                    'windows-artifact-row' + (usable.length === 0 ? ' windows-artifact-row--off' : '')
                  }
                >
                  <TriCheckbox
                    checked={usable.length > 0 && on === usable.length}
                    indeterminate={on > 0 && on < usable.length}
                    disabled={usable.length === 0}
                    label={name(d.id)}
                    onChange={() => toggleAll(usable)}
                  />{' '}
                  {name(d.id)}
                  {usable.length === 0 && (
                    <span className="windows-artifact-soon"> — {t('windowsArtifacts.soon')}</span>
                  )}
                </label>
                {kids.map((k) => (
                  <label
                    key={k.id}
                    className={
                      'windows-artifact-row windows-artifact-row--child' +
                      (k.implemented ? '' : ' windows-artifact-row--off')
                    }
                  >
                    <input
                      type="checkbox"
                      checked={selected.has(k.id)}
                      disabled={!k.implemented}
                      onChange={(e) => toggle([k.id], e.target.checked)}
                    />{' '}
                    {name(k.id)}
                    {k.journal && (
                      <span className="windows-artifact-soon" title={t('windowsArtifacts.journalHint')}>
                        {' '}
                        — {t('windowsArtifacts.journal')}
                      </span>
                    )}
                  </label>
                ))}
              </div>
            )
          })}
      </div>
    </div>
  )
}
