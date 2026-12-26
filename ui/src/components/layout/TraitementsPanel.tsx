import { useQuery } from '@tanstack/react-query'
import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import i18n from '../../i18n'
import {
  getMailFolders,
  getMailTree,
  getMessengerChats,
  getMessengerSummaries,
  getWindowsArtifactCatalog,
  getBrowserArtifactCounts,
  getSourceArtifactCounts,
  getWindowsArtifactCounts,
} from '../../api/tauri'
import type {
  MailFolder,
  MailScope,
  MessengerChat,
  MessengerScope,
  MessengerSummary,
} from '../../types/bindings'
import { useAppStore } from '../../store/useAppStore'
import { TagChips } from './TagChips'
import { NodeTree, type TreeNodeSpec } from './NodeTree'
import type { ArtifactView } from './ArtifactFilesList'
import { FsIcon } from '../icons/FsIcon'
import type { FsIconKind } from '../../utils/fsIcons'
import { mailAccountIcon, mailFolderIcon } from '../../utils/mailIcons'
import {
  accountLabel,
  chatNumber,
  differentSources,
  isStatusChat,
  messengerChatIcon,
  PHONE_APPS,
  sameMessengerScope,
} from '../../utils/messengerScope'
import { isBrowserArtifact } from '../../utils/browserArtifacts'
import { isAndroidArtifact } from '../../utils/androidArtifacts'
import { isLinuxArtifact } from '../../utils/linuxArtifacts'
import { isDvrArtifact } from '../../utils/dvrArtifacts'
import { isMemoryArtifact } from '../../utils/memoryArtifacts'
import { isIosArtifact } from '../../utils/iosArtifacts'
import { isMacosArtifact } from '../../utils/macosArtifacts'
import { isMailArtifact, mailArtifactClient } from '../../utils/mailArtifacts'
import { isMessengerArtifact, messengerArtifactApp } from '../../utils/messengerArtifacts'
import { windowsArtifactIcon } from '../../utils/windowsArtifactIcons'
import { findNodeByCaseRowId, nodeDisplayName } from '../../utils/addedSources'

interface TraitementsPanelProps {
  onTagSelected: (tagId: number, tagName: string) => void
  onNotesSelected: () => void
  onWindowsArtifactSelected: (artifactId: string, browser?: string, source?: number) => void
  onMailSelected: (scope: MailScope) => void
  onMessengerSelected: (scope: MessengerScope) => void
  activeView: ArtifactView | { kind: 'empty' } | null
}


// The "Artefacts" tab (§6.5, §9): a tree drawn like `AddedSourcesTree`'s --
// dotted guide and branch lines (`device-tree-guide`/`device-tree-branch`,
// the last child's branch cut short), a [+]/[−] toggle on every node that
// has children (also a double click on its row), selection by a click on
// the row. "Tags" lists the case's tag vocabulary (`store.allTags`),
// "Windows" the artefacts the "Artefacts Windows" treatment found, with
// MRU and SRUM as groups of their own; "Notes" is a leaf. Collapse state is
// local, ephemeral UI state, not case data -- no store field needed, same
// rationale as the Sources/Artefacts tab selection in `LeftTree`.
export function TraitementsPanel({
  onTagSelected,
  onNotesSelected,
  onWindowsArtifactSelected,
  onMailSelected,
  onMessengerSelected,
  activeView,
}: TraitementsPanelProps) {
  const { t } = useTranslation()
  const allTags = useAppStore((s) => s.allTags)
  const addedSources = useAppStore((s) => s.addedSources)
  const { data: catalog } = useQuery({
    queryKey: ['windowsArtifactCatalog'],
    queryFn: getWindowsArtifactCatalog,
    staleTime: Infinity,
  })
  const { data: browserCounts } = useQuery({
    queryKey: ['windowsArtifactCounts', 'byBrowser'],
    queryFn: getBrowserArtifactCounts,
    refetchOnMount: 'always',
  })
  // The phone backups' (and extractions') iOS rows, per source.
  const { data: iosCounts } = useQuery({
    queryKey: ['windowsArtifactCounts', 'bySource', 'ios'],
    queryFn: () => getSourceArtifactCounts('ios'),
    refetchOnMount: 'always',
  })
  const { data: counts } = useQuery({
    queryKey: ['windowsArtifactCounts'],
    queryFn: getWindowsArtifactCounts,
    refetchOnMount: 'always',
  })

  const { data: mailProfiles } = useQuery({
    queryKey: ['mail', 'tree'],
    queryFn: getMailTree,
    refetchOnMount: 'always',
  })
  const { data: mailFolders } = useQuery({
    queryKey: ['mail', 'folders'],
    queryFn: () => getMailFolders({ kind: 'all', id: 0 }),
    refetchOnMount: 'always',
  })
  const { data: messengerChats } = useQuery({
    queryKey: ['messenger', 'chats'],
    queryFn: getMessengerChats,
    refetchOnMount: 'always',
  })
  const { data: messengerSummaries } = useQuery({
    queryKey: ['messenger', 'summaries'],
    queryFn: getMessengerSummaries,
    refetchOnMount: 'always',
  })
  const messengerScope = activeView?.kind === 'messenger' ? activeView.scope : undefined
  const messengerActive = (scope: MessengerScope) => sameMessengerScope(messengerScope, scope)
  // Messageries > application > Conversations (and, apart, Statuts) / Contacts /
  // Fichiers. A contact's "status" (their stories) carries their name, like
  // their conversation: it is listed under its own node, so no conversation
  // seems to be there twice. An application read from several sources (a
  // volume and its snapshot) has an account per source, each its own nodes:
  // the same conversations are not mixed into one list.
  // The Téléphone node holds the phone's own applications, the same tables.
  // A phone backup holds its own applications' accounts and its own mail: they are
  // listed under the backup's node of "iOS", not in the case's general lists.
  const isBackup = (sourceId: number) => {
    const node = findNodeByCaseRowId(addedSources, sourceId)
    return node?.kind === 'persisted' && node.source.backendKind === 'ios_backup'
  }
  const allAccounts = (messengerSummaries ?? []).filter((s) => !isBackup(s.sourceId))
  const backupAccounts = (messengerSummaries ?? []).filter((s) => isBackup(s.sourceId))
  const messengerAccounts = allAccounts.filter((s) => !PHONE_APPS.has(s.app))
  const phoneAccounts = allAccounts.filter((s) => PHONE_APPS.has(s.app))
  const messengerApps = [...new Set(messengerAccounts.map((s) => s.app))]
  const phoneApps = [...new Set(phoneAccounts.map((s) => s.app))]
  const messengerTotal = messengerAccounts.reduce((n, s) => n + s.messages, 0)
  const phoneTotal = phoneAccounts.reduce((n, s) => n + s.messages, 0)
  const countLabel = (label: string, n: number) => (
    <>
      {label} <span className="fs-children-count">({n.toLocaleString(i18n.language)})</span>
    </>
  )
  const chatNode = (c: MessengerChat): TreeNodeSpec => {
    const number = chatNumber(c)
    return {
      id: `messenger:chat:${c.id}`,
      icon: <FsIcon kind={messengerChatIcon(c.kind)} />,
      content: (
        <span title={c.key}>
          {c.name ?? number ?? c.key} <span className="fs-children-count">({c.messages})</span>
        </span>
      ),
      active: messengerActive({ kind: 'chat', id: c.id }),
      onSelect: () => onMessengerSelected({ kind: 'chat', id: c.id }),
    }
  }
  const accountNodes = (sum: MessengerSummary): TreeNodeSpec[] => {
    const mine = (messengerChats ?? []).filter((c) => c.accountId === sum.accountId)
    const node = (
      kind: 'info' | 'chats' | 'statuses' | 'contacts' | 'media' | 'calls',
      icon: FsIconKind,
      label: ReactNode,
      children?: TreeNodeSpec[],
    ): TreeNodeSpec => ({
      id: `messenger:${kind}:${sum.accountId}`,
      icon: <FsIcon kind={icon} />,
      content: label,
      active: messengerActive({ kind, account: sum.accountId }),
      onSelect: () => onMessengerSelected({ kind, account: sum.accountId }),
      children,
    })
    const counted = (kind: 'chats' | 'statuses' | 'contacts' | 'media' | 'calls', n: number) =>
      countLabel(t(`messenger.nodes.${kind}`), n)
    return [
      node('info', 'host', t('messenger.nodes.info')),
      node(
        'chats',
        'email',
        counted('chats', sum.chats),
        mine.filter((c) => !isStatusChat(c)).map(chatNode),
      ),
      node(
        'statuses',
        'clock',
        counted('statuses', sum.statuses),
        mine.filter(isStatusChat).map(chatNode),
      ),
      node('contacts', 'profile', counted('contacts', sum.contacts)),
      node('calls', 'audio', counted('calls', sum.calls)),
      node('media', 'image', counted('media', sum.filesPresent + sum.filesAbsent)),
    ]
  }
  const appNodes = (
    apps: string[],
    pool: MessengerSummary[],
    idPrefix = '',
  ): TreeNodeSpec[] => apps.map((app) => {
    const accounts = pool.filter((s) => s.app === app)
    const only = accounts.length === 1 ? accounts[0] : null
    // What the application keeps beside its stores, read as artefacts (qTox's log).
    const artifactLeaves: TreeNodeSpec[] = (catalog ?? [])
      .filter((d) => d.parent !== null && messengerArtifactApp(d.id) === app && (counts?.[d.id] ?? 0) > 0)
      .map((d) => ({
        id: `${idPrefix}messenger:artifact:${d.id}`,
        icon: <FsIcon kind={windowsArtifactIcon(d.id)} />,
        content: countLabel(t(`windowsArtifacts.names.${d.id}`, d.id), counts?.[d.id] ?? 0),
        active:
          activeView?.kind === 'windows' &&
          activeView.artifactId === d.id &&
          activeView.source === undefined,
        onSelect: () => onWindowsArtifactSelected(d.id),
      }))
    // The application's own files, whichever account they belong to.
    const files: TreeNodeSpec = {
      id: `${idPrefix}messenger:files:${app}`,
      icon: <FsIcon kind="folder" />,
      content: t('messenger.nodes.files'),
      active: messengerActive({ kind: 'files', app }),
      onSelect: () => onMessengerSelected({ kind: 'files', app }),
    }
    return {
      id: `${idPrefix}messenger:app:${app}`,
      icon: <FsIcon kind="email" />,
      content: t(`messenger.apps.${app}`, app),
      active: only ? messengerActive({ kind: 'account', account: only.accountId }) : false,
      onSelect: () =>
        onMessengerSelected(only ? { kind: 'account', account: only.accountId } : { kind: 'all' }),
      children: [
        ...(only
          ? accountNodes(only)
          : accounts.map((sum) => ({
              id: `messenger:account:${sum.accountId}`,
              icon: <FsIcon kind="volume" />,
              content: (
                <span title={sum.databases[0]?.path ?? sum.sourceName}>
                  {accountLabel(sum, differentSources(accounts))}
                </span>
              ),
              active: messengerActive({ kind: 'account', account: sum.accountId }),
              onSelect: () => onMessengerSelected({ kind: 'account', account: sum.accountId }),
              children: accountNodes(sum),
            }))),
        ...artifactLeaves,
        files,
      ],
    }
  })
  const messengerChildren = appNodes(messengerApps, messengerAccounts)
  const phoneChildren = appNodes(phoneApps, phoneAccounts)
  const phoneOnly = phoneAccounts.length === 1 ? phoneAccounts[0] : null
  const mailActive = activeView?.kind === 'mail' ? activeView.scope : null
  const sameMail = (s: MailScope) => mailActive?.kind === s.kind && mailActive.id === s.id
  const mailLabel = (name: string, messages: number, deleted: number) => (
    <>
      {name}{' '}
      <span className="fs-children-count">
        ({messages}
        {deleted > 0 ? `, ${t('mail.deletedCount', { count: deleted })}` : ''})
      </span>
    </>
  )
  // Mail > client > profile > account > folders, as the client shows them
  // (a folder's subfolders under it). Every profile, account and folder
  // the treatment found, a folder with no message included.
  // A folder's subfolders, by parent: built once rather than filtered again
  // at every level (an account can have thousands of folders).
  const folderChildren = new Map<number | null, MailFolder[]>()
  for (const f of mailFolders ?? []) {
    const list = folderChildren.get(f.parentId)
    if (list) list.push(f)
    else folderChildren.set(f.parentId, [f])
  }
  const folderNodes = (all: MailFolder[], parent: number | null): TreeNodeSpec[] =>
    all
      .filter((f) => f.parentId === parent)
      .map((f) => {
        const scope: MailScope = { kind: 'folder', id: f.id }
        const kids = folderNodes(folderChildren.get(f.id) ?? [], f.id)
        return {
          id: `mail:folder:${f.id}`,
          icon: <FsIcon kind={mailFolderIcon(f.special)} />,
          // A top-level folder with a role is named as the client names it
          // (Courrier entrant, Corbeille...); the name it is stored under
          // stays in the tooltip.
          content: (
            <span title={f.name}>
              {mailLabel(
                f.special && f.parentId === null ? t(`mail.special.${f.special}`, f.name) : f.name,
                f.messages,
                f.deleted,
              )}
            </span>
          ),
          active: sameMail(scope),
          onSelect: () => onMailSelected(scope),
          children: kids.length > 0 ? kids : undefined,
        }
      })
  // A profile with no name of its own: its folder -- or, when the profile is
  // the source itself (a folder added as the profile), that source's name.
  const profileName = (p: { name: string; root: string; sourceId: number }) => {
    if (p.name) return p.name
    if (p.root !== '/') return p.root
    const node = findNodeByCaseRowId(addedSources, p.sourceId)
    return node ? nodeDisplayName(node) : p.root
  }
  // A Windows artefact (no browser) or a browser's, told apart by the view's `browser`.
  const windowsActive =
    activeView?.kind === 'windows' && !activeView.browser && activeView.source === undefined
      ? activeView.artifactId
      : null
  const browserActive = activeView?.kind === 'windows' ? activeView.browser : undefined
  const count = (id: string) => counts?.[id] ?? 0
  // The artefacts that have results, in the catalogue's order; a group
  // appears when one of its children has.
  // `source`: the leaf is one source's (a phone backup), counted as such.
  const windowsLeaf = (
    id: string,
    of: (id: string) => number = count,
    source?: number,
  ): TreeNodeSpec => ({
    id: source === undefined ? id : `source:${source}:${id}`,
    icon: <FsIcon kind={windowsArtifactIcon(id)} />,
    content: (
      <>
        {t(`windowsArtifacts.names.${id}`, id)}{' '}
        <span className="fs-children-count">({of(id)})</span>
      </>
    ),
    active:
      source === undefined
        ? windowsActive === id
        : activeView?.kind === 'windows' &&
          activeView.artifactId === id &&
          activeView.source === source,
    onSelect: () =>
      source === undefined
        ? onWindowsArtifactSelected(id)
        : onWindowsArtifactSelected(id, undefined, source),
  })
  // What the Mail treatment reads of a client's own databases (Windows 10 Mail's
  // contacts and calendar, Thunderbird's calendar) sits under that client's
  // profiles, not under "Windows".
  const mailArtifactLeaves = (client: string) =>
    (catalog ?? [])
      .filter(
        (d) => mailArtifactClient(d.id) === client && d.parent !== null && count(d.id) > 0,
      )
      .map((d) => windowsLeaf(d.id))
  const generalProfiles = (mailProfiles ?? []).filter((p) => !isBackup(p.sourceId))
  const mailTotal = generalProfiles.reduce(
    (n, p) => n + p.accounts.reduce((m, a) => m + a.messages, 0),
    0,
  )
  // The mail clients' nodes over some profiles: the case's, or one backup's.
  const mailClientNodes = (
    profiles: typeof generalProfiles,
    idPrefix = '',
    withArtifacts = true,
  ): TreeNodeSpec[] => [...new Set(profiles.map((p) => p.client))].map((client) => ({
    id: `${idPrefix}mail:client:${client}`,
    icon: <FsIcon kind="email" />,
    content: t(`mail.clients.${client}`, client),
    children: profiles
      .filter((p) => p.client === client)
      .map((p) => {
        const scope: MailScope = { kind: 'profile', id: p.id }
        return {
          id: `mail:profile:${p.id}`,
          icon: <FsIcon kind="profile" />,
          content: mailLabel(
            `${t('mail.profile')} ${profileName(p)}`,
            p.accounts.reduce((n, a) => n + a.messages, 0),
            p.accounts.reduce((n, a) => n + a.deleted, 0),
          ),
          active: sameMail(scope),
          onSelect: () => onMailSelected(scope),
          children: [
            ...p.accounts.map((a) => {
            const accountScope: MailScope = { kind: 'account', id: a.id }
            const own = (mailFolders ?? []).filter((f) => f.accountId === a.id)
            return {
              id: `mail:account:${a.id}`,
              icon: <FsIcon kind={mailAccountIcon(a.kind)} />,
              content: mailLabel(a.email ? `${a.name} (${a.email})` : a.name, a.messages, a.deleted),
              active: sameMail(accountScope),
              onSelect: () => onMailSelected(accountScope),
              children: own.length > 0 ? folderNodes(own, null) : undefined,
            }
            }),
            ...(withArtifacts ? mailArtifactLeaves(client) : []),
          ],
        }
      }),
  }))
  const mailChildren = mailClientNodes(generalProfiles)

  // The artefacts of one family (Windows, browsers) that have results.
  const familyChildren = (
    keep: (id: string) => boolean,
    of: (id: string) => number = count,
    source?: number,
  ): TreeNodeSpec[] => (catalog ?? [])
    .filter((d) => d.parent === null && keep(d.id))
    .flatMap((d): TreeNodeSpec[] => {
      const kids = (catalog ?? []).filter((c) => c.parent === d.id && of(c.id) > 0)
      if ((catalog ?? []).some((c) => c.parent === d.id)) {
        return kids.length === 0
          ? []
          : [
              {
                id: source === undefined ? d.id : `source:${source}:${d.id}`,
                icon: <FsIcon kind={windowsArtifactIcon(d.id)} />,
                content: t(`windowsArtifacts.names.${d.id}`, d.id),
                children: kids.map((k) => windowsLeaf(k.id, of, source)),
              },
            ]
      }
      return of(d.id) > 0 ? [windowsLeaf(d.id, of, source)] : []
    })
  const windowsChildren = familyChildren(
    (id) =>
      !isMailArtifact(id) &&
      !isMessengerArtifact(id) &&
      !isBrowserArtifact(id) &&
      !isMacosArtifact(id) &&
      !isIosArtifact(id) &&
      !isAndroidArtifact(id) &&
      !isLinuxArtifact(id) &&
      !isDvrArtifact(id) &&
      !isMemoryArtifact(id),
  )
  const macosChildren = familyChildren(isMacosArtifact)
  // The browsers' node: one sub-node per browser found (Chrome, Edge, Firefox...),
  // each with its own artefacts (history, downloads...), as Mail has one per profile.
  // A phone backup's browsers are under the backup's own node (`source`), as its
  // messengers and its mail are, not in the case's list.
  const browserNodes = (source?: number): TreeNodeSpec[] => {
    const byBrowser = new Map<string, Map<string, number>>()
    for (const c of browserCounts ?? []) {
      if (source === undefined ? isBackup(c.sourceId) : c.sourceId !== source) continue
      const kinds = byBrowser.get(c.browser) ?? new Map<string, number>()
      kinds.set(c.kind, (kinds.get(c.kind) ?? 0) + c.count)
      byBrowser.set(c.browser, kinds)
    }
    const prefix = source === undefined ? '' : `source:${source}:`
    return [...byBrowser.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([browser, kinds]) => ({
        id: `${prefix}browser:${browser}`,
        icon: <FsIcon kind="network" />,
        content: (
          <>
            {browser || t('windowsArtifacts.unknownBrowser')}{' '}
            <span className="fs-children-count">
              ({[...kinds.values()].reduce((a, b) => a + b, 0)})
            </span>
          </>
        ),
        children: (catalog ?? [])
          .filter((d) => d.parent === 'browsers' && (kinds.get(d.id) ?? 0) > 0)
          .map((d) => ({
            id: `${prefix}browser:${browser}:${d.id}`,
            icon: <FsIcon kind={windowsArtifactIcon(d.id)} />,
            content: (
              <>
                {t(`windowsArtifacts.names.${d.id}`, d.id)}{' '}
                <span className="fs-children-count">({kinds.get(d.id)})</span>
              </>
            ),
            active:
              browserActive === browser &&
              activeView?.kind === 'windows' &&
              activeView.artifactId === d.id &&
              activeView.source === source,
            onSelect: () => onWindowsArtifactSelected(d.id, browser, source),
          })),
      }))
  }
  const browserLeaves = browserNodes()

  // iOS: one sub-node per source that has iOS rows (a phone backup, an
  // extraction), holding that source's artefacts.
  // A backup's node also holds its messengers' accounts and its mail.
  const iosSources = [
    ...new Set([
      ...(iosCounts ?? []).map((c) => c.sourceId),
      ...backupAccounts.map((s) => s.sourceId),
      ...(mailProfiles ?? []).filter((p) => isBackup(p.sourceId)).map((p) => p.sourceId),
      ...(browserCounts ?? []).filter((c) => isBackup(c.sourceId)).map((c) => c.sourceId),
    ]),
  ]
  const iosChildren: TreeNodeSpec[] = iosSources.map((sourceId) => {
    const mine = new Map(
      (iosCounts ?? []).filter((c) => c.sourceId === sourceId).map((c) => [c.kind, c.count]),
    )
    const node = findNodeByCaseRowId(addedSources, sourceId)
    const accounts = backupAccounts.filter((s) => s.sourceId === sourceId)
    const apps = [...new Set(accounts.map((s) => s.app))]
    const prefix = `source:${sourceId}:`
    const profiles = (mailProfiles ?? []).filter((p) => p.sourceId === sourceId)
    const browsers = isBackup(sourceId) ? browserNodes(sourceId) : []
    return {
      id: `ios:source:${sourceId}`,
      icon: <FsIcon kind="phone" />,
      content: node ? nodeDisplayName(node) : `#${sourceId}`,
      children: [
        ...familyChildren(isIosArtifact, (id) => mine.get(id) ?? 0, sourceId),
        ...appNodes(apps, accounts, prefix),
        ...mailClientNodes(profiles, prefix, false),
        ...(browsers.length > 0
          ? [
              {
                id: `${prefix}browsers`,
                icon: <FsIcon kind="network" />,
                content: t('windowsArtifacts.names.browsers'),
                children: browsers,
              },
            ]
          : []),
      ],
    }
  })
  const androidChildren = familyChildren(isAndroidArtifact)
  const linuxChildren = familyChildren(isLinuxArtifact)
  const dvrChildren = familyChildren(isDvrArtifact)
  const memoryChildren = familyChildren(isMemoryArtifact)

  const roots: TreeNodeSpec[] = [
    {
      id: 'tags',
      heading: true,
      icon: <FsIcon kind="tag" />,
      content: t('traitementsPanel.tagsHeading'),
      emptyNote: t('traitementsPanel.noTags'),
      children: allTags.map((tag) => ({
        id: `tag:${tag.id}`,
        content: <TagChips tags={[tag]} />,
        active: activeView?.kind === 'tag' && activeView.tagId === tag.id,
        onSelect: () => onTagSelected(tag.id, tag.name),
      })),
    },
    {
      id: 'windows',
      heading: true,
      icon: <FsIcon kind="system" />,
      content: t('windowsArtifacts.heading'),
      emptyNote: t('windowsArtifacts.noneYet'),
      children: windowsChildren,
    },
    {
      id: 'macos',
      heading: true,
      icon: <FsIcon kind="system" />,
      content: t('windowsArtifacts.names.macos'),
      emptyNote: t('windowsArtifacts.macosNoneYet'),
      children: macosChildren,
    },
    {
      id: 'ios',
      heading: true,
      icon: <FsIcon kind="system" />,
      content: t('windowsArtifacts.names.ios'),
      emptyNote: t('windowsArtifacts.iosNoneYet'),
      children: iosChildren,
    },
    {
      id: 'android',
      heading: true,
      icon: <FsIcon kind="system" />,
      content: t('windowsArtifacts.names.android'),
      emptyNote: t('windowsArtifacts.androidNoneYet'),
      children: androidChildren,
    },
    {
      id: 'linux',
      heading: true,
      icon: <FsIcon kind="system" />,
      content: t('windowsArtifacts.names.linux'),
      emptyNote: t('windowsArtifacts.linuxNoneYet'),
      children: linuxChildren,
    },
    {
      id: 'dvr',
      heading: true,
      icon: <FsIcon kind="video" />,
      content: t('windowsArtifacts.names.dvr'),
      emptyNote: t('windowsArtifacts.dvrNoneYet'),
      children: dvrChildren,
    },
    {
      id: 'memory',
      heading: true,
      icon: <FsIcon kind="system" />,
      content: t('windowsArtifacts.names.memory'),
      emptyNote: t('windowsArtifacts.memoryNoneYet'),
      children: memoryChildren,
    },
    {
      id: 'browsers',
      heading: true,
      icon: <FsIcon kind="network" />,
      content: t('windowsArtifacts.names.browsers'),
      emptyNote: t('windowsArtifacts.browsersNoneYet'),
      children: browserLeaves,
    },
    {
      id: 'mail',
      heading: true,
      icon: <FsIcon kind="email" />,
      content: (
        <>
          {t('mail.heading')} <span className="fs-children-count">({mailTotal})</span>
        </>
      ),
      active: mailActive?.kind === 'all',
      onSelect: () => onMailSelected({ kind: 'all', id: 0 }),
      emptyNote: t('mail.noneYet'),
      children: mailChildren,
    },
    {
      id: 'messengers',
      heading: true,
      icon: <FsIcon kind="email" />,
      content: (
        <>
          {t('messenger.heading')} <span className="fs-children-count">({messengerTotal})</span>
        </>
      ),
      active: messengerActive({ kind: 'all' }),
      onSelect: () => onMessengerSelected({ kind: 'all' }),
      emptyNote: t('messenger.noneYet'),
      children: messengerChildren,
    },
    {
      id: 'phone',
      heading: true,
      icon: <FsIcon kind="host" />,
      content: (
        <>
          {t('phone.heading')} <span className="fs-children-count">({phoneTotal})</span>
        </>
      ),
      active: phoneOnly
        ? messengerActive({ kind: 'account', account: phoneOnly.accountId })
        : messengerActive({ kind: 'all', phone: true }),
      onSelect: () =>
        onMessengerSelected(
          phoneOnly
            ? { kind: 'account', account: phoneOnly.accountId }
            : { kind: 'all', phone: true },
        ),
      emptyNote: t('phone.noneYet'),
      children: phoneChildren,
    },
    {
      id: 'notes',
      heading: true,
      icon: <FsIcon kind="note" />,
      content: t('traitementsPanel.notesHeading'),
      active: activeView?.kind === 'notes',
      onSelect: onNotesSelected,
    },
  ]

  // A treatment that has not been run (or found nothing) has no node: the tree shows
  // what there is. The tags and the notes are the examiner's own, always there.
  const shown = roots.filter(
    (r) => r.id === 'tags' || r.id === 'notes' || (r.children?.length ?? 0) > 0,
  )
  return <NodeTree roots={shown} />
}
