import { useCallback, useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useDismissable } from '../../utils/useDismissable'

interface CaseMenuProps {
  caseName: string
  onSave: () => void
  onClose: () => void
  onCloseWithoutSaving: () => void
  onAddFile: () => void
  onAddFolder: () => void
  onAddImage: () => void
  onAddDevice: () => void
}

// Replaces the case banner's old fixed "Enregistrer"/"Fermer" buttons
// (§6.5 requires save/close *and* add-source actions here, which two
// buttons can't hold without crowding this narrow banner) with a single
// trigger, named after the case itself, opening a dropdown for both
// groups. `itemRefs`/`onKeyDown` give arrow-key navigation between items
// once open, matching native menu behavior since this stands in for the
// per-case actions a menu bar would otherwise carry.
export function CaseMenu({
  caseName,
  onSave,
  onClose,
  onCloseWithoutSaving,
  onAddFile,
  onAddFolder,
  onAddImage,
  onAddDevice,
}: CaseMenuProps) {
  const { t } = useTranslation()
  const [isOpen, setIsOpen] = useState(false)
  const containerRef = useRef<HTMLDivElement | null>(null)
  const itemRefs = useRef<(HTMLButtonElement | null)[]>([])

  const close = useCallback(() => setIsOpen(false), [])
  useDismissable(containerRef, close, isOpen)

  useEffect(() => {
    if (isOpen) itemRefs.current[0]?.focus()
  }, [isOpen])

  function runAndClose(action: () => void) {
    setIsOpen(false)
    action()
  }

  // `index` here is the item's position in `allItems` below, never in a
  // list that also counts the separator -- the separator sits between
  // `caseItems` and `sourceItems` in the DOM but out of this numbering
  // entirely, so wrap-around math over `allItems.length` stays correct.
  function onItemKeyDown(e: React.KeyboardEvent, index: number) {
    if (e.key === 'ArrowDown') {
      e.preventDefault()
      itemRefs.current[(index + 1) % allItems.length]?.focus()
    } else if (e.key === 'ArrowUp') {
      e.preventDefault()
      itemRefs.current[(index - 1 + allItems.length) % allItems.length]?.focus()
    }
  }

  const caseItems = [
    { label: t('caseMenu.save'), action: onSave },
    { label: t('caseMenu.close'), action: onClose },
    { label: t('caseMenu.closeWithoutSaving'), action: onCloseWithoutSaving },
  ]
  const sourceItems = [
    { label: t('caseMenu.addFile'), action: onAddFile },
    { label: t('caseMenu.addFolder'), action: onAddFolder },
    { label: t('caseMenu.addImage'), action: onAddImage },
    { label: t('caseMenu.addDevice'), action: onAddDevice },
  ]
  const allItems = [...caseItems, ...sourceItems]

  function renderItem(item: { label: string; action: () => void }, index: number) {
    return (
      <button
        key={item.label}
        type="button"
        role="menuitem"
        ref={(el) => {
          itemRefs.current[index] = el
        }}
        className="case-menu-item"
        onClick={() => runAndClose(item.action)}
        onKeyDown={(e) => onItemKeyDown(e, index)}
      >
        {item.label}
      </button>
    )
  }

  return (
    <div className="case-menu" ref={containerRef}>
      <button
        type="button"
        className="case-menu-trigger"
        title={caseName}
        aria-haspopup="menu"
        aria-expanded={isOpen}
        onClick={() => setIsOpen((v) => !v)}
      >
        <span className="case-menu-trigger-name">{caseName}</span>
        <span className="case-menu-trigger-caret" aria-hidden="true">
          ▾
        </span>
      </button>
      {isOpen && (
        <div className="case-menu-dropdown" role="menu">
          {caseItems.map((item, index) => renderItem(item, index))}
          <div className="case-menu-separator" role="separator" />
          {sourceItems.map((item, index) => renderItem(item, caseItems.length + index))}
        </div>
      )}
    </div>
  )
}
