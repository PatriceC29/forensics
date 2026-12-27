import { useEffect, type RefObject } from 'react'

// Closes a transient overlay (a dropdown, a right-click menu) on a pointer
// press anywhere outside `ref`, or on Escape. Shared by `CaseMenu` (which
// stays mounted and passes `active: isOpen`) and `ContextMenu` (mounted
// only while open, so it leaves `active` at its default) -- both had this
// exact effect written out separately before. `AttachmentModal` closes that way
// too: a file glanced at over its conversation.
//
// `pointerdown`, not `click`: the menu must close as the press starts, so
// a press that lands on something else doesn't leave the menu briefly
// covering it. Listeners live on `window` rather than the element, since
// the whole point is catching events the overlay itself never receives.
export function useDismissable(
  ref: RefObject<HTMLElement | null>,
  onDismiss: () => void,
  active = true,
) {
  useEffect(() => {
    if (!active) return
    function onPointerDown(e: PointerEvent) {
      if (ref.current && !ref.current.contains(e.target as Node)) onDismiss()
    }
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') onDismiss()
    }
    window.addEventListener('pointerdown', onPointerDown)
    window.addEventListener('keydown', onKeyDown)
    return () => {
      window.removeEventListener('pointerdown', onPointerDown)
      window.removeEventListener('keydown', onKeyDown)
    }
  }, [ref, onDismiss, active])
}
