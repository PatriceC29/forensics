import { QueryClient } from '@tanstack/react-query'

// One app-wide client, exported (not just provided through context) so the
// store can drop the whole cache on a case switch -- file marks, tagged/
// noted file lists and the journal are keyed on case-DB row ids that the
// next case reuses, and every runtime source they were read from is closed
// by then anyway.
export const queryClient = new QueryClient()

// Everything showing a file's tags or notes (§9) -- invalidated after any
// tag or note change, wherever it was made (the browser's context menu,
// the Artefacts list's note badge, tag management), rather than each modal
// guessing which of these lists happens to be on screen.
export function invalidateFileMarks() {
  for (const key of ['fileMarks', 'filesByTag', 'notedFiles', 'fileNotes']) {
    void queryClient.invalidateQueries({ queryKey: [key] })
  }
}
