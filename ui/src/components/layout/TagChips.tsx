import type { Tag } from '../../types/bindings'

interface TagChipsProps {
  tags: Tag[]
  // `true` shows only the coloured dot (name in a native `title` tooltip
  // on hover) rather than the dot + name pill -- for a column meant to
  // stay narrow (`FilesystemBrowser`'s Tags column), where the name isn't
  // needed at a glance the way it is in the source tree or a filtered
  // artefact list.
  compact?: boolean
}

// Read-only tag display: a coloured dot + name per tag (or, in `compact`
// mode, just the dot). Used in the source tree rows, the InfoPanel, and
// wherever a file/source's tags need to be shown outside the tag picker
// itself. `color` is a value from `TAG_COLORS` (or null for an
// older/uncoloured tag).
export function TagChips({ tags, compact = false }: TagChipsProps) {
  if (tags.length === 0) return null
  return (
    <span className="tag-chip-list">
      {tags.map((tag) => (
        <span
          key={tag.id}
          className={'tag-chip' + (compact ? ' tag-chip--compact' : '')}
          title={tag.name}
        >
          <span
            className="tag-chip-dot"
            style={{ background: tag.color ?? 'var(--border)' }}
            aria-hidden="true"
          />
          {!compact && tag.name}
        </span>
      ))}
    </span>
  )
}
