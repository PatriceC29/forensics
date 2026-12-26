// The one line "image incomplète" takes: always there (hidden when the image is
// whole), so the file list never moves when it is not -- cut with an ellipsis,
// the whole text in the tooltip.
export function IncompleteImageLine({ text }: { text: string | null }) {
  return (
    <div
      className={'volume-incomplete' + (text === null ? ' volume-incomplete--none' : '')}
      role="note"
      title={text ?? undefined}
    >
      {text ?? '\u00a0'}
    </div>
  )
}

