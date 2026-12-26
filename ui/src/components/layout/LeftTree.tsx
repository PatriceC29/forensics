import { useTranslation } from 'react-i18next'
import type { MailScope, MessengerScope, SourceInfo } from '../../types/bindings'
import type { AddedSourceNode } from '../../utils/addedSources'
import { AddedSourcesTree } from './AddedSourcesTree'
import type { ArtifactView } from './ArtifactFilesList'
import { SearchTreePanel } from './SearchTreePanel'
import { TraitementsPanel } from './TraitementsPanel'
import { TimelinePanel } from './timeline/TimelinePanel'

interface LeftTreeProps {
  onSourceSelected: (info: SourceInfo) => void
  onFolderSelected: (node: Extract<AddedSourceNode, { kind: 'persisted' }>) => void
  onFsDirSelected: (volume: SourceInfo, path: string) => void
  onTagSelected: (tagId: number, tagName: string) => void
  onNotesSelected: () => void
  onRawSearchSelected: (searchId: number) => void
  onTextSearchSelected: (searchId: number, termId: number) => void
  onWindowsArtifactSelected: (artifactId: string, browser?: string, source?: number) => void
  onMailSelected: (scope: MailScope) => void
  onMessengerSelected: (scope: MessengerScope) => void
  activeArtifactView: ArtifactView | { kind: 'empty' } | null
  // Which tab is showing -- lifted to `AppShell` (`leftTab`) rather than
  // local state, so a central-panel action that needs to land the user back
  // on the Sources tab (e.g. "Aller à la source" from the Artefacts table,
  // or a double click there) can drive this panel too, not just `MainPanel`.
  tab: 'sources' | 'artifacts' | 'search' | 'timeline'
  // Clicking back onto the Sources tab must drop whatever Artefacts view
  // was active, so the central panel reverts to the current real source
  // (the `FilesystemBrowser`/volume) instead of staying stuck on a tag's
  // filtered file list.
  onSourcesTabSelected: () => void
  // Clicking onto the Artefacts tab, when nothing in it is selected yet,
  // must make the central panel show its own "choose an artefact" invite
  // instead of leaving whatever source/folder view was already showing --
  // see `MainPanel`'s handling of `{ kind: 'empty' }`. A no-op if a tag or
  // "Notes" is already active, so switching tabs and back doesn't lose it.
  onArtefactsTabSelected: () => void
  onSearchTabSelected: () => void
  onTimelineTabSelected: () => void
  onError: (message: string) => void
}

export function LeftTree({
  onSourceSelected,
  onFolderSelected,
  onFsDirSelected,
  onTagSelected,
  onNotesSelected,
  onRawSearchSelected,
  onTextSearchSelected,
  onWindowsArtifactSelected,
  onMailSelected,
  onMessengerSelected,
  activeArtifactView,
  tab,
  onSourcesTabSelected,
  onArtefactsTabSelected,
  onSearchTabSelected,
  onTimelineTabSelected,
  onError,
}: LeftTreeProps) {
  const { t } = useTranslation()

  return (
    <div className="left-tree">
      <div className="tab-bar">
        <button
          type="button"
          className={tab === 'sources' ? 'active' : ''}
          onClick={onSourcesTabSelected}
        >
          {t('leftTree.sourcesTab')}
        </button>
        <button
          type="button"
          className={tab === 'artifacts' ? 'active' : ''}
          onClick={onArtefactsTabSelected}
        >
          {t('leftTree.traitementsTab')}
        </button>
        <button
          type="button"
          className={tab === 'search' ? 'active' : ''}
          onClick={onSearchTabSelected}
        >
          {t('leftTree.searchTab')}
        </button>
        <button
          type="button"
          className={tab === 'timeline' ? 'active' : ''}
          onClick={onTimelineTabSelected}
        >
          {t('leftTree.timelineTab')}
        </button>
      </div>
      {/* The only scrollable region in the left column -- the case banner
          above (in `AppShell`'s `.app-left`) and the tab bar above stay
          fixed. Both tabs stay mounted, toggled with `hidden` rather than
          an `if`/`:` that would unmount the losing side -- `AddedSourcesTree`
          carries its own navigation state (which nodes are expanded, the
          filesystem subtree deployed under each volume) in local React
          state, which switching to Artefacts and back must not reset. */}
      <div className="left-tree-body">
        <div hidden={tab !== 'sources'}>
          <AddedSourcesTree
            onSourceSelected={onSourceSelected}
            onFolderSelected={onFolderSelected}
            onFsDirSelected={onFsDirSelected}
            onError={onError}
          />
        </div>
        <div hidden={tab !== 'artifacts'}>
          <TraitementsPanel
            onTagSelected={onTagSelected}
            onNotesSelected={onNotesSelected}
            onWindowsArtifactSelected={onWindowsArtifactSelected}
            onMailSelected={onMailSelected}
            onMessengerSelected={onMessengerSelected}
            activeView={activeArtifactView}
          />
        </div>
        <div hidden={tab !== 'search'}>
          <SearchTreePanel
            onRawSelected={onRawSearchSelected}
            onTextSelected={onTextSearchSelected}
          />
        </div>
        <div hidden={tab !== 'timeline'}>
          <TimelinePanel visible={tab === 'timeline'} />
        </div>
      </div>
    </div>
  )
}
