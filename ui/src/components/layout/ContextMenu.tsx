import { useLayoutEffect, useRef, useState } from 'react'
import { useDismissable } from '../../utils/useDismissable'

export interface ContextMenuItem {
  label: string
  onSelect: () => void
  danger?: boolean
  // Why it does not apply here: greyed out, never taken out of the menu.
  disabled?: string
  // A divider above it, starting a group.
  separator?: boolean
}

interface ContextMenuProps {
  x: number
  y: number
  items: ContextMenuItem[]
  onClose: () => void
}

// Generic right-click menu, positioned at the cursor rather than anchored
// below a trigger (see `CaseMenu` for that variant) -- a single instance
// rendered by whichever list needs one, at the (x, y) it captured from the
// triggering `onContextMenu` event. Closes on an outside click or Escape,
// same mechanism as `CaseMenu`.
export function ContextMenu({ x, y, items, onClose }: ContextMenuProps) {
  const ref = useRef<HTMLDivElement | null>(null)
  useDismissable(ref, onClose)
  const [pos, setPos] = useState({ left: x, top: y })

  // Opened near the window's bottom or right edge, the menu is moved back
  // inside it (upward/leftward) once its real size is known.
  useLayoutEffect(() => {
    const el = ref.current
    if (!el) return
    const { width, height } = el.getBoundingClientRect()
    setPos({
      left: Math.max(0, Math.min(x, window.innerWidth - width - 4)),
      top: Math.max(0, Math.min(y, window.innerHeight - height - 4)),
    })
  }, [x, y, items.length])

  return (
    <div className="context-menu" role="menu" ref={ref} style={pos}>
      {items.map((item) => [
        item.separator && <hr key={`${item.label}-sep`} className="context-menu-separator" />,
        <button
          key={item.label}
          type="button"
          role="menuitem"
          className={'context-menu-item' + (item.danger ? ' context-menu-item--danger' : '')}
          disabled={item.disabled != null}
          title={item.disabled}
          onClick={() => {
            onClose()
            item.onSelect()
          }}
        >
          {item.label}
        </button>,
      ])}
    </div>
  )
}
