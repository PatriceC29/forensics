import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { ArtifactFile, MailFileStat, MailRow, MailScope } from '../../types/bindings'
import { MailFilesTable } from './MailFilesTable'
import { MailInfo } from './MailInfo'
import { MailList } from './MailList'
import { MailMessagePane } from './MailMessagePane'
import { useTopSplit } from './useTopSplit'

interface MailViewProps {
  // The node of the Artefacts tree being shown.
  scope: MailScope
  // Reopens a file of the case in the file browser (by its entry address).
  onArtifactFileOpen: (f: ArtifactFile) => void
}

// "Mail" of the Artefacts tab, for the node picked in the Artefacts tree
// (Mail › client › profile › account › folder):
// - a folder (or the whole of Mail): its messages above, the picked message
//   below;
// - a profile or an account: the files behind it above -- mailboxes and
//   configuration files, each with its message counts -- and below, its
//   settings (servers, identities, connections) or, for the file picked, the
//   statistics of its messages.
export function MailView({ scope, onArtifactFileOpen }: MailViewProps) {
  const { t } = useTranslation()
  const [selected, setSelected] = useState<MailRow | null>(null)
  const [selectedFile, setSelectedFile] = useState<MailFileStat | null>(null)
  // Another node: nothing stays picked from the old one.
  const scopeKey = `${scope.kind}:${scope.id}`
  const [seen, setSeen] = useState(scopeKey)
  if (seen !== scopeKey) {
    setSeen(scopeKey)
    setSelected(null)
    setSelectedFile(null)
  }
  const filesMode = scope.kind === 'profile' || scope.kind === 'account'

  // The split between the list and the bottom pane (message, information).
  const { mainRef, topRef, topHeight, onSplitPointerDown } = useTopSplit()

  const showFile = (f: {
    fileId: number
    sourceId: number
    path: string
    address: string | null
    size: number | null
  }) =>
    onArtifactFileOpen({
      fileId: f.fileId,
      sourceId: f.sourceId,
      sourceDisplayName: '',
      path: f.path,
      address: f.address,
      sizeBytes: f.size,
      tags: [],
      noteCount: 0,
    })

  return (
    <div className="mail-view">
      <div className="mail-main" ref={mainRef}>
        <div
          className="mail-top"
          ref={topRef}
          style={topHeight != null ? { flex: `0 0 ${topHeight}px` } : undefined}
        >
          {filesMode ? (
            <MailFilesTable
              scope={scope}
              selectedId={selectedFile?.fileId ?? null}
              onSelect={setSelectedFile}
              onOpen={showFile}
            />
          ) : (
            <MailList
              scope={scope}
              selectedId={selected?.id ?? null}
              onSelect={setSelected}
              onOpen={(r) =>
                showFile({
                  fileId: r.fileId,
                  sourceId: r.sourceId,
                  path: r.filePath,
                  address: r.fileAddress,
                  size: null,
                })
              }
            />
          )}
        </div>
        <div
          className="main-panel-split"
          onPointerDown={onSplitPointerDown}
          role="separator"
          aria-orientation="horizontal"
        />
        <div className="mail-bottom">
          {filesMode ? (
            <>
              <div className="tab-bar">
                <button className="active">{t('mail.tabs.info')}</button>
              </div>
              <div className="tab-content mail-tab-content">
                <MailInfo scope={scope} file={selectedFile} onShowFile={showFile} />
              </div>
            </>
          ) : (
            <MailMessagePane
              row={selected}
              info={<MailInfo scope={scope} file={null} onShowFile={showFile} />}
              onShowFile={(r) =>
                showFile({
                  fileId: r.fileId,
                  sourceId: r.sourceId,
                  path: r.filePath,
                  address: r.fileAddress,
                  size: null,
                })
              }
              onShowElement={(e) =>
                showFile({
                  fileId: e.fileId,
                  sourceId: e.sourceId,
                  path: e.path,
                  address: e.address,
                  size: e.size,
                })
              }
            />
          )}
        </div>
      </div>
    </div>
  )
}
