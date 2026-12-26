import { memo } from 'react'
import type { FsIconKind } from '../../utils/fsIcons'

// The file and folder icons of the file lists: drawn here as small SVGs
// (16 x 16, one tint per kind, light and dark through `--fi-*`), the same on
// every system -- emojis differ from one OS to the next, and some are drawn
// smaller than others. A paperclip over the corner marks a file that carries
// embedded files.

// The page every document-like kind is drawn on (its corner folded).
const PAGE = (
  <>
    <path className="fi-body" d="M3.5 1.5h5.8l3.2 3.2v9.8h-9z" />
    <path className="fi-line" d="M9.3 1.5v3.2h3.2" />
  </>
)

function Glyph({ kind }: { kind: FsIconKind }) {
  switch (kind) {
    case 'folder':
      return (
        <path
          className="fi-body"
          d="M1.5 4a1 1 0 0 1 1-1h3.3l1.4 1.6h6.3a1 1 0 0 1 1 1v6.9a1 1 0 0 1-1 1h-11a1 1 0 0 1-1-1z"
        />
      )
    case 'virtual':
      // Layers: a part of the volume that isn't a file.
      return (
        <>
          <path className="fi-body" d="M8 2 14 5 8 8 2 5z" />
          <path className="fi-line" d="M2 8l6 3 6-3M2 11l6 3 6-3" />
        </>
      )
    case 'document':
      return (
        <>
          {PAGE}
          <path className="fi-line" d="M5.5 8h5M5.5 10h5M5.5 12h3" />
        </>
      )
    case 'spreadsheet':
      return (
        <>
          {PAGE}
          <path className="fi-line" d="M5.3 7.5h5.4v5H5.3zM5.3 10h5.4M8 7.5v5" />
        </>
      )
    case 'presentation':
      return (
        <>
          {PAGE}
          <path className="fi-line" d="M5.5 12V9.5M8 12V7.8M10.5 12v-3" />
        </>
      )
    case 'code':
      return (
        <>
          {PAGE}
          <path className="fi-line" d="M7 8l-1.7 1.8L7 11.6M9.2 8l1.7 1.8-1.7 1.8" />
        </>
      )
    case 'file':
      return PAGE
    case 'image':
      return (
        <>
          <rect className="fi-body" x="1.5" y="2.5" width="13" height="11" rx="1.5" />
          <circle className="fi-solid" cx="5.3" cy="6" r="1.2" />
          <path className="fi-line" d="M2.2 12.4l3.8-3.8 2.8 2.8 2-2 3.2 3.2" />
        </>
      )
    case 'video':
      return (
        <>
          <rect className="fi-body" x="1.5" y="3" width="13" height="10" rx="1.5" />
          <path className="fi-solid" d="M6.6 5.9v4.2l3.6-2.1z" />
        </>
      )
    case 'audio':
      return (
        <>
          <path className="fi-line" d="M6 11.6V3.8l7-1.4v7.6" />
          <circle className="fi-body" cx="4.6" cy="11.8" r="1.7" />
          <circle className="fi-body" cx="11.6" cy="10.2" r="1.7" />
        </>
      )
    case 'archive':
      return (
        <>
          <rect className="fi-body" x="2.5" y="1.5" width="11" height="13" rx="1" />
          <path className="fi-line" d="M8 1.5v7" />
          <rect className="fi-solid" x="6.4" y="8.5" width="3.2" height="3" rx="0.6" />
        </>
      )
    case 'database':
      return (
        <>
          <ellipse className="fi-body" cx="8" cy="4" rx="5" ry="2" />
          <path className="fi-body" d="M3 4v8c0 1.1 2.2 2 5 2s5-.9 5-2V4" />
          <path className="fi-line" d="M3 8c0 1.1 2.2 2 5 2s5-.9 5-2" />
        </>
      )
    case 'executable':
      return (
        <>
          <rect className="fi-body" x="2" y="2.5" width="12" height="11" rx="1.5" />
          <path className="fi-line" d="M2 5.5h12" />
          <path className="fi-line" d="M5.3 8.3L7 10l-1.7 1.7M8.2 11.7h2.5" />
        </>
      )
    case 'email':
      return (
        <>
          <rect className="fi-body" x="1.5" y="3.5" width="13" height="9" rx="1.2" />
          <path className="fi-line" d="M2 4.5l6 4.5 6-4.5" />
        </>
      )
    case 'diskimage':
      return (
        <>
          <circle className="fi-body" cx="8" cy="8" r="6" />
          <circle className="fi-line" cx="8" cy="8" r="1.6" />
        </>
      )
    case 'case':
      return (
        <>
          <rect className="fi-body" x="1.5" y="5" width="13" height="8.5" rx="1.5" />
          <path className="fi-line" d="M6 5V3.8a1 1 0 0 1 1-1h2a1 1 0 0 1 1 1V5M1.5 9h13" />
        </>
      )
    case 'host':
      return (
        <>
          <rect className="fi-body" x="2" y="2.5" width="12" height="8" rx="1" />
          <path className="fi-line" d="M5.8 13.5h4.4M8 10.5v3" />
        </>
      )
    case 'harddisk':
      return (
        <>
          <rect className="fi-body" x="1.5" y="5" width="13" height="6" rx="1.5" />
          <path className="fi-line" d="M4 8h3.5" />
          <circle className="fi-solid" cx="11.7" cy="8" r="0.9" />
        </>
      )
    case 'volume':
      // A slice of a disk.
      return (
        <>
          <circle className="fi-body" cx="8" cy="8" r="6" />
          <path className="fi-solid" d="M8 8V2a6 6 0 0 1 6 6z" />
        </>
      )
    case 'snapshot':
      // A camera: the state of something at one moment.
      return (
        <>
          <rect className="fi-body" x="1.5" y="4.5" width="13" height="9" rx="1.5" />
          <path className="fi-line" d="M5.5 4.5 6.3 3h3.4l.8 1.5" />
          <circle className="fi-line" cx="8" cy="9" r="2.5" />
        </>
      )
    case 'phone':
      // A phone, seen from the front: a mobile device's backup.
      return (
        <>
          <rect className="fi-body" x="4.3" y="1.5" width="7.4" height="13" rx="1.7" />
          <path className="fi-line" d="M7 3.3h2" />
          <circle className="fi-solid" cx="8" cy="12.4" r="0.75" />
        </>
      )
    case 'vmSnapshot':
      // A screen with a lens: a virtual machine's state at one moment.
      return (
        <>
          <rect className="fi-body" x="1.5" y="2.5" width="13" height="8.5" rx="1.2" />
          <path className="fi-line" d="M5.5 13.5h5M8 11v2.5" />
          <circle className="fi-line" cx="8" cy="6.7" r="2" />
        </>
      )
    case 'lock':
      return (
        <>
          <rect className="fi-body" x="3.5" y="7" width="9" height="7" rx="1.2" />
          <path className="fi-line" d="M5.5 7V5a2.5 2.5 0 0 1 5 0v2" />
        </>
      )
    case 'warning':
      return (
        <>
          <path className="fi-body" d="M8 2.2l6.5 11.3h-13z" />
          <path className="fi-line" d="M8 6.5v3.2" />
          <circle className="fi-solid" cx="8" cy="11.6" r="0.8" />
        </>
      )
    case 'dormant':
      // A source not opened in this session: paused.
      return (
        <>
          <circle className="fi-body" cx="8" cy="8" r="6" />
          <path className="fi-line" d="M6.4 5.7v4.6M9.6 5.7v4.6" />
        </>
      )
    case 'note':
      return (
        <>
          <path className="fi-body" d="M2.5 2.5h11v7.6l-3.4 3.4H2.5z" />
          <path className="fi-line" d="M10.1 13.5v-3.4h3.4M5 6h6M5 8.4h3.5" />
        </>
      )
    case 'tag':
      return (
        <>
          <path className="fi-body" d="M2 2.5h5.6l6.4 6.4-4.8 4.8L2 7.3z" />
          <circle className="fi-solid" cx="5" cy="5.3" r="1" />
        </>
      )
    case 'mailAccount':
      // An envelope with a status dot: an account of a mail client.
      return (
        <>
          <rect className="fi-body" x="1.5" y="3.5" width="13" height="9" rx="1.2" />
          <path className="fi-line" d="M2 4.5l6 4.5 6-4.5" />
          <circle className="fi-solid" cx="13" cy="4" r="2" />
        </>
      )
    case 'mailFeed':
      return (
        <>
          <circle className="fi-solid" cx="4" cy="12" r="1.5" />
          <path className="fi-line" d="M2.5 7.3a6.2 6.2 0 0 1 6.2 6.2M2.5 2.8a10.7 10.7 0 0 1 10.7 10.7" />
        </>
      )
    case 'mailInbox':
      return (
        <>
          <path className="fi-body" d="M2 10l2-3.5h8L14 10v3.5H2z" />
          <path className="fi-line" d="M2 10h3.5l.8 1.6h3.4l.8-1.6H14M8 1.8v4M6.3 4.4 8 6.1l1.7-1.7" />
        </>
      )
    case 'mailOutbox':
      return (
        <>
          <path className="fi-body" d="M2 10l2-3.5h8L14 10v3.5H2z" />
          <path className="fi-line" d="M2 10h3.5l.8 1.6h3.4l.8-1.6H14M8 6V2M6.3 3.6 8 1.9l1.7 1.7" />
        </>
      )
    case 'mailSent':
      return (
        <>
          <path className="fi-body" d="M14 2.5 2 7.2l4.2 1.9L8 13.5z" />
          <path className="fi-line" d="M14 2.5 6.2 9.1" />
        </>
      )
    case 'mailDrafts':
      return (
        <>
          {PAGE}
          <path className="fi-line" d="M5.5 7.5h3M8.6 12.5l.4-1.8 3-3 1.4 1.4-3 3z" />
        </>
      )
    case 'mailTrash':
      return (
        <>
          <path className="fi-line" d="M2.5 4.5h11M6 4.5V3h4v1.5" />
          <path className="fi-body" d="M3.8 4.5l.7 9h7l.7-9z" />
          <path className="fi-line" d="M6.7 7v4.5M9.3 7v4.5" />
        </>
      )
    case 'mailJunk':
      return (
        <>
          <path className="fi-body" d="M8 1.8l5 1.8v4c0 3-2.2 5-5 6.2C5.2 12.6 3 10.6 3 7.6v-4z" />
          <path className="fi-line" d="M6 6l4 4M10 6l-4 4" />
        </>
      )
    case 'mailTemplates':
      return (
        <>
          {PAGE}
          <path className="fi-line" d="M8 7.5v4M6 9.5h4" />
        </>
      )
    case 'mailArchives':
      return (
        <>
          <rect className="fi-body" x="2" y="2.5" width="12" height="3.2" rx="0.8" />
          <path className="fi-body" d="M3 5.7h10v7.8H3z" />
          <path className="fi-line" d="M6.3 8.6h3.4" />
        </>
      )
    case 'profile':
      return (
        <>
          <circle className="fi-body" cx="8" cy="5.2" r="2.7" />
          <path className="fi-body" d="M2.8 14c.4-3 2.6-4.6 5.2-4.6s4.8 1.6 5.2 4.6z" />
        </>
      )
    case 'network':
      // A globe.
      return (
        <>
          <circle className="fi-body" cx="8" cy="8" r="6" />
          <path className="fi-line" d="M2 8h12M8 2c-2.4 1.8-2.4 10.2 0 12M8 2c2.4 1.8 2.4 10.2 0 12" />
        </>
      )
    case 'clock':
      return (
        <>
          <circle className="fi-body" cx="8" cy="8" r="6" />
          <path className="fi-line" d="M8 4.5V8l2.6 1.6" />
        </>
      )
    case 'battery':
      return (
        <>
          <rect className="fi-body" x="1.5" y="4.5" width="11.5" height="7" rx="1.5" />
          <path className="fi-line" d="M14.5 6.8v2.4" />
          <rect className="fi-solid" x="3.2" y="6.2" width="5" height="3.6" rx="0.4" />
        </>
      )
    case 'gear':
      return (
        <>
          <circle className="fi-body" cx="8" cy="8" r="4.3" />
          <path className="fi-line" d="M8 1.5v2.2M8 12.3v2.2M1.5 8h2.2M12.3 8h2.2M3.4 3.4l1.5 1.5M11.1 11.1l1.5 1.5M12.6 3.4l-1.5 1.5M4.9 11.1l-1.5 1.5" />
          <circle className="fi-solid" cx="8" cy="8" r="1.3" />
        </>
      )
    case 'search':
      return (
        <>
          <circle className="fi-body" cx="6.8" cy="6.8" r="4.3" />
          <path className="fi-line" d="M10 10l4 4" />
        </>
      )
    case 'system':
      return (
        <>
          <rect className="fi-body" x="2" y="2" width="12" height="12" rx="1.5" />
          <path className="fi-line" d="M8 2v12M2 8h12" />
        </>
      )
  }
}

// `embedded`: the paperclip laid over the corner.
export const FsIcon = memo(function FsIcon({
  kind,
  embedded = false,
  deleted = false,
}: {
  kind: FsIconKind
  embedded?: boolean
  // A deleted entry: its colour is greyed (`.fi--deleted`).
  deleted?: boolean
}) {
  return (
    <span className={`fs-icon fi fi--${kind}${deleted ? ' fi--deleted' : ''}`} aria-hidden="true">
      <svg viewBox="0 0 16 16" width="1.15em" height="1.15em">
        <Glyph kind={kind} />
      </svg>
      {embedded && (
        <svg className="fs-icon-badge" viewBox="0 0 16 16" width="0.8em" height="0.8em">
          <circle cx="8" cy="8" r="8" className="fi-badge-bg" />
          <path
            className="fi-clip"
            d="M10.6 5 6.2 9.4a1.3 1.3 0 0 0 1.9 1.9l4.6-4.6a2.6 2.6 0 0 0-3.7-3.7L4.3 7.7a3.9 3.9 0 0 0 5.5 5.5l2.4-2.4"
          />
        </svg>
      )}
    </span>
  )
})
