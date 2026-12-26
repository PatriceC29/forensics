import type { ReactNode } from 'react'
import { useTopSplit } from './useTopSplit'

// A list of the "Messageries" node as the other artefact tables show theirs:
// the list above, a draggable split, and below -- under a tab bar -- the item
// picked in it.
export function MessengerSplit({
  top,
  tab,
  children,
}: {
  top: ReactNode
  // The bottom pane's tab.
  tab: string
  children: ReactNode
}) {
  const { mainRef, topRef, topHeight, onSplitPointerDown } = useTopSplit()
  return (
    <div className="mail-view">
      <div className="mail-main" ref={mainRef}>
        <div
          className="mail-top"
          ref={topRef}
          style={topHeight != null ? { flex: `0 0 ${topHeight}px` } : undefined}
        >
          {top}
        </div>
        <div
          className="main-panel-split"
          onPointerDown={onSplitPointerDown}
          role="separator"
          aria-orientation="horizontal"
        />
        <div className="mail-bottom">
          <div className="tab-bar">
            <button className="active">{tab}</button>
          </div>
          <div className="tab-content messenger-detail">{children}</div>
        </div>
      </div>
    </div>
  )
}
