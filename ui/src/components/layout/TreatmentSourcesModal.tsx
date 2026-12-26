import { useQuery } from '@tanstack/react-query'
import { isBrowserArtifact } from '../../utils/browserArtifacts'
import { isAndroidArtifact } from '../../utils/androidArtifacts'
import { isLinuxArtifact } from '../../utils/linuxArtifacts'
import { isDvrArtifact } from '../../utils/dvrArtifacts'
import { isMemoryArtifact } from '../../utils/memoryArtifacts'
import { isIosArtifact } from '../../utils/iosArtifacts'
import { isMacosArtifact } from '../../utils/macosArtifacts'
import { isMailArtifact } from '../../utils/mailArtifacts'
import { isMessengerArtifact } from '../../utils/messengerArtifacts'
import { useEffect, useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  cancelJob,
  caseDigestAlgorithms,
  casePerceptualAlgorithms,
  getSettings,
  getWindowsArtifactCatalog,
  listHashDatabases,
  getTreatmentDoneCounts,
  listTreatableSources,
  pickArchiveDestination,
  pickFolder,
  startArchiveInclusion,
  startEmbeddedInclusion,
  startThumbnails,
  startExtraction,
  startFileHashing,
  startHashComparison,
  startPerceptualComparison,
  startPerceptualHashing,
  startTypeIdentification,
  getOcrStatus,
  startContentIndexing,
  startTextSearch,
  getContentIndexCounts,
  startMailArtifacts,
  startMessengers,
  startPhone,
  openHostSource,
  startVolumeInventory,
  startBrowserArtifacts,
  startAndroidArtifacts,
  startLinuxArtifacts,
  startDvrArtifacts,
  startMemoryArtifacts,
  startIosArtifacts,
  startMacosArtifacts,
  startWindowsArtifacts,
} from '../../api/tauri'
import { useAppStore, type TreatmentKind, type TreatmentSelection } from '../../store/useAppStore'
import type { SourceInfo } from '../../types/bindings'
import {
  ensureSourceOpen,
  findNodeByCaseRowId,
  isHostSourceNode,
  nodeDisplayName,
  type AddedSourceNode,
} from '../../utils/addedSources'
import { categoryLabel } from '../../utils/hashDb'
import {
  hasStoredSizeLimit,
  limitBytes,
  loadSizeLimit,
  saveSizeLimit,
  type SizeLimit,
  type SizeUnit,
} from '../../utils/sizeLimit'
import {
  loadCompare,
  loadParams,
  saveCompare,
  saveParams,
  thresholdsFor,
  type CompareParams,
  type PerceptualParams,
} from '../../utils/perceptual'
import { PerceptualCompareOptions, PerceptualOptions } from './PerceptualOptions'
import { SourceSelectionTree } from './SourceSelectionTree'
import { WindowsArtifactPicker } from './WindowsArtifactPicker'
import { Told } from '../../utils/told'

interface TreatmentSourcesModalProps {
  kind: TreatmentKind
  // Run from the browser's context menu: on these entries only, and no
  // choice of sources to make.
  selection?: TreatmentSelection | null
  onClose: () => void
}

type HashChoice = 'hash1' | 'hash2' | 'both'


// "Traitements" > a treatment: which of the case's sources to run it on
// (those with an inventoried file table -- `list_treatable_sources`), each
// with a checkbox, plus "Tout sélectionner". An unavailable source (missing
// at case open) or one that can't be opened from here is shown, not
// selectable. For hashing, also which configured digests to compute.
export function TreatmentSourcesModal({ kind, selection, onClose }: TreatmentSourcesModalProps) {
  const { t, i18n } = useTranslation()
  const { data: treatable, isLoading } = useQuery({
    queryKey: ['treatableSources'],
    queryFn: listTreatableSources,
    // The file table grows as volumes get inventoried: always fresh here.
    refetchOnMount: 'always',
    enabled: !selection,
  })
  const { data: settings } = useQuery({ queryKey: ['settings'], queryFn: getSettings })
  const hash1 = settings?.hash1Algorithm ?? 'SHA-1'
  const hash2 = settings?.hash2Algorithm ?? null
  const [hashChoice, setHashChoice] = useState<HashChoice>('both')
  const [freeSpace, setFreeSpace] = useState(false)
  // Hashing and the two inclusions can leave the big files alone.
  const limited =
    kind === 'hashing' || kind === 'archives' || kind === 'embedded' || kind === 'perceptual'
  const [sizeLimit, setSizeLimit] = useState<SizeLimit>(() =>
    loadSizeLimit(kind, settings?.defaultSizeLimit),
  )
  // Réglages arriving after the window opened: a window never set takes its default.
  const defaultApplied = useRef(false)
  useEffect(() => {
    if (defaultApplied.current || !settings) return
    defaultApplied.current = true
    if (!hasStoredSizeLimit(kind)) setSizeLimit(settings.defaultSizeLimit)
  }, [settings, kind])
  const maxSize = limited ? limitBytes(sizeLimit) : null
  // Only what the examiner sets is kept: a window never touched follows Réglages.
  const touched = useRef(false)
  const editSizeLimit = (change: (l: SizeLimit) => SizeLimit) => {
    touched.current = true
    setSizeLimit(change)
  }
  useEffect(() => {
    if (limited && touched.current) saveSizeLimit(kind, sizeLimit)
  }, [limited, kind, sizeLimit])
  // Files that already have a result are skipped unless this is set.
  const [recompute, setRecompute] = useState(false)
  // Extraction: where, with which tree, what to include.
  const extracting = kind === 'extraction'
  const [destination, setDestination] = useState('')
  // A folder, or one ZIP/7z archive.
  const [format, setFormat] = useState<'folder' | 'zip' | '7z'>('folder')
  const [layout, setLayout] = useState<'selection' | 'full' | 'flat'>(
    selection ? 'selection' : 'full',
  )
  const [includeDeleted, setIncludeDeleted] = useState(true)
  const [includeElements, setIncludeElements] = useState(true)
  const [selected, setSelected] = useState<Set<number>>(
    () => new Set(useAppStore.getState().treatmentPreset ?? []),
  )
  // "Empreintes perceptuelles": what to hash, as the examiner last set it.
  const [perceptual, setPerceptual] = useState<PerceptualParams>(loadParams)
  const [compareParams, setCompareParams] = useState<CompareParams>(loadCompare)
  // "Comparaison de hash" (digests) and "Comparaison d'empreintes
  // perceptuelles": the hash bases to compare with -- each kind its own.
  const perceptualCompare = kind === 'perceptualCompare'
  const comparing = kind === 'hashCompare' || perceptualCompare
  const { data: hashDbs } = useQuery({
    queryKey: ['hashDatabases'],
    queryFn: listHashDatabases,
    enabled: comparing,
    refetchOnMount: 'always',
  })
  const { data: digestAlgorithms, error: digestsError } = useQuery({
    queryKey: [perceptualCompare ? 'casePerceptualAlgorithms' : 'caseDigestAlgorithms'],
    queryFn: perceptualCompare ? casePerceptualAlgorithms : caseDigestAlgorithms,
    enabled: comparing,
    // Counted at each opening: the last one's answer is not shown meanwhile.
    gcTime: 0,
  })
  const [selectedBases, setSelectedBases] = useState<Set<string>>(new Set())
  const available = new Set((digestAlgorithms ?? []).map((d) => d.algorithm))
  const bases = (hashDbs?.bases ?? []).filter((b) => b.perceptual === perceptualCompare)
  // The algorithms of the bases checked: a threshold each.
  const comparedAlgorithms = [
    ...new Set(bases.filter((b) => selectedBases.has(b.id)).flatMap((b) => b.algorithms)),
  ]
  // A base is usable when the case has digests of one of its algorithms --
  // and no import is changing it.
  const usable = bases.filter(
    (b) => !b.importing && b.algorithms.some((a) => available.has(a)),
  )
  // "Artefacts Windows": which artefacts to read (leaf ids).
  const windowsOnly = kind === 'windowsArtifacts'
  // "Navigateurs web" is the same engine and the same picker over the browsers' group.
  const browsersKind = kind === 'browsers'
  // ... and "Artefacts macOS" over the macOS groups.
  const macosKind = kind === 'macos'
  // ... and "Artefacts iOS" over the iOS groups.
  const iosKind = kind === 'ios'
  // ... and "Artefacts Android" over the Android groups.
  const androidKind = kind === 'android'
  // ... and "Artefacts Linux" over the Linux groups.
  const linuxKind = kind === 'linux'
  // ... and "Enregistreur vidéo" over a recorder's records.
  const dvrKind = kind === 'dvr'
  // ... and "Artefacts mémoire" over the memory groups.
  const memoryKind = kind === 'memory'
  const windowsKind =
    windowsOnly ||
    browsersKind ||
    macosKind ||
    iosKind ||
    androidKind ||
    linuxKind ||
    dvrKind ||
    memoryKind
  const { data: artifactCatalog } = useQuery({
    queryKey: ['windowsArtifactCatalog'],
    queryFn: getWindowsArtifactCatalog,
    staleTime: Infinity,
    enabled: windowsKind,
  })
  const [selectedArtifacts, setSelectedArtifacts] = useState<Set<string>>(new Set())
  // Event logs: which channels / event ids to keep (empty = all).
  const [eventChannels, setEventChannels] = useState('')
  const [eventIds, setEventIds] = useState('')
  // "Indexer le contenu": what to index.
  const indexing = kind === 'indexing'
  const [indexFiles, setIndexFiles] = useState(true)
  const [indexMail, setIndexMail] = useState(true)
  const [indexArtifacts, setIndexArtifacts] = useState(true)
  const [indexMessages, setIndexMessages] = useState(true)
  // The file systems' journals (FSEvents), by the hundred million rows: only
  // when asked for -- in a search (null: not said), when the index has them.
  const [indexJournals, setIndexJournals] = useState(false)
  const [searchJournals, setSearchJournals] = useState<boolean | null>(null)
  const [indexDecrypt, setIndexDecrypt] = useState(true)
  // "Mail": whether the OpenPGP messages are opened for their subject.
  const [mailDecrypt, setMailDecrypt] = useState(true)
  // "Navigateurs web": include the elements of its files (pictures, cache bodies).
  const [browsersEmbed, setBrowsersEmbed] = useState(false)
  // OCR of pictures: off unless asked for, with the languages it reads.
  const { data: ocrStatus } = useQuery({
    queryKey: ['ocrStatus'],
    queryFn: getOcrStatus,
    enabled: indexing,
    refetchOnMount: 'always',
  })
  const [indexOcr, setIndexOcr] = useState(false)
  const [ocrLanguages, setOcrLanguages] = useState<Set<string> | null>(null)
  // By default French and English, whichever are installed.
  const chosenLanguages =
    ocrLanguages ?? new Set((ocrStatus?.languages ?? []).filter((l) => l === 'fra' || l === 'eng'))
  // "Recherche avancée": the terms (one per line), where to look (the three
  // checkboxes above), whether the index spares reading.
  const textSearching = kind === 'textSearch'
  const [searchTerms, setSearchTerms] = useState('')
  // Which lines are regular expressions: all of them, and/or those after `re:`.
  const [regexAll, setRegexAll] = useState(false)
  const [regexPrefixed, setRegexPrefixed] = useState(true)
  const [useIndex, setUseIndex] = useState(true)
  const { data: indexCounts } = useQuery({
    queryKey: ['contentIndexCounts'],
    queryFn: getContentIndexCounts,
    enabled: textSearching || indexing,
    refetchOnMount: 'always',
  })
  const journalRows = indexCounts?.journalRows ?? 0
  const indexed = indexCounts
    ? indexCounts.files + indexCounts.mail + indexCounts.artifacts + indexCounts.messengers
    : 0
  // A search with the index offers what the index holds; without it
  // everything is read, so everything is offered.
  const byIndex = useIndex && indexed > 0
  const offered = {
    files: !byIndex || indexCounts!.files > 0,
    mail: !byIndex || indexCounts!.mail > 0,
    artifacts: !selection && (!byIndex || indexCounts!.artifacts > 0),
    messages: !selection && (!byIndex || indexCounts!.messengers > 0),
    journals: !selection && journalRows > 0 && (!byIndex || indexCounts!.journals),
  }
  // What the run looks into (the search) or indexes.
  const chosen = {
    files: indexFiles && (indexing || offered.files),
    mail: indexMail && (indexing || offered.mail),
    artifacts: indexArtifacts && !selection && (indexing || offered.artifacts),
    messages: indexMessages && !selection && (indexing || offered.messages),
  }
  const journals =
    chosen.artifacts &&
    (indexing
      ? indexJournals && journalRows > 0
      : offered.journals && (searchJournals ?? byIndex))
  const nothingChosen = !Object.values(chosen).some(Boolean)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const treatableMap = useMemo(
    // -1: inventoried when the run starts.
    () => new Map((treatable ?? []).map((t) => [t.sourceRowId, t.pending ? -1 : t.files])),
    [treatable],
  )
  // Which are read through this machine's own filesystem (never a file
  // mounted as its own volume: a ZIP or an image added as a file).
  const hostRows = useMemo(
    () => new Set((treatable ?? []).filter((t) => t.host).map((t) => t.sourceRowId)),
    [treatable],
  )

  // Without a Hash 2 configured, Hash 1 is the only possible choice.
  const choice: HashChoice = hash2 ? hashChoice : 'hash1'
  const algorithms =
    kind !== 'hashing' && kind !== 'extraction'
      ? []
      : choice === 'hash1' || !hash2
        ? [hash1]
        : choice === 'hash2'
          ? [hash2]
          : [hash1, hash2]

  // Files each source already has a result for (skipped unless recomputed).
  const { data: doneCounts } = useQuery({
    queryKey: ['treatmentDone', kind, algorithms, kind === 'perceptual' ? perceptual : null],
    queryFn: () =>
      getTreatmentDoneCounts(kind, algorithms, kind === 'perceptual' ? perceptual : null),
    enabled: !selection,
    refetchOnMount: 'always',
  })
  const doneMap = useMemo(
    () => new Map((doneCounts ?? []).map((d) => [d.sourceRowId, d.done])),
    [doneCounts],
  )

  async function openNode(node: AddedSourceNode): Promise<SourceInfo> {
    if (node.kind === 'persisted') {
      // Opened, never activated: the browser must stay on its own volume.
      const { addedSources: roots, recordPersistedSourceOpened } = useAppStore.getState()
      return ensureSourceOpen(node, roots, recordPersistedSourceOpened)
    }
    if (node.sourceInfo) return node.sourceInfo
    throw new Told(t('treatmentSources.openFirst'))
  }

  // A folder or file of this machine is opened as a volume of its own, and
  // inventoried (its progress shows in the inventory window) before the run:
  // a treatment works from the file table.
  async function openAndInventory(
    open: () => Promise<SourceInfo>,
    rowId: number,
  ): Promise<SourceInfo> {
    const info = await open()
    const { setInventory } = useAppStore.getState()
    setInventory(rowId, { jobId: null, found: 0, done: false, cancelled: false, error: null })
    const jobId = await startVolumeInventory(info.sourceId, false)
    const current = useAppStore.getState().inventories[rowId]
    if (jobId === null) {
      if (current) setInventory(rowId, { ...current, done: true })
      return info
    }
    if (current && !current.done) setInventory(rowId, { ...current, jobId })
    // Until `AppShell`'s `inventory://done` listener marks it finished.
    await new Promise<void>((resolve) => {
      const check = () => useAppStore.getState().inventories[rowId]?.done ?? true
      if (check()) return resolve()
      const stop = useAppStore.subscribe(() => {
        if (check()) {
          stop()
          resolve()
        }
      })
    })
    const end = useAppStore.getState().inventories[rowId]
    if (end?.error) throw new Told(end.error)
    if (end?.cancelled) throw new Told(t('treatmentSources.inventoryCancelled'))
    return info
  }

  async function start() {
    setBusy(true)
    setError(null)
    const sourceIds: number[] = selection ? [selection.sourceId] : []
    const addresses = selection?.addresses ?? null
    try {
      for (const rowId of selection ? [] : selected) {
        // Re-read each time: opening one selected source can open another
        // as its parent, which must then not be opened a second time.
        const node = findNodeByCaseRowId(useAppStore.getState().addedSources, rowId)
        if (!node) continue
        try {
          // Not inventoried yet, or to be again (-1): opened and inventoried
          // before the run.
          const pending = treatableMap.get(rowId) === -1
          sourceIds.push(
            (hostRows.has(rowId) && isHostSourceNode(node)
              ? await openAndInventory(() => openHostSource(node.source.originPath, rowId), rowId)
              : pending
                ? await openAndInventory(() => openNode(node), rowId)
                : await openNode(node)
            ).sourceId,
          )
        } catch (e) {
          throw new Told(`${nodeDisplayName(node)} : ${String(e)}`)
        }
      }
      // What the examiner set is kept for next time.
      if (kind === 'perceptual') saveParams(perceptual)
      if (perceptualCompare) saveCompare(compareParams)
      useAppStore.getState().setTreatmentJob({
        kind,
        jobId: null,
        filesDone: 0,
        filesTotal: 0,
        bytesDone: 0,
        bytesTotal: 0,
        sourceIndex: 0,
        sourceCount: sourceIds.length,
        current: [],
        finished: false,
        cancelled: false,
        error: null,
      })
      onClose()
    } catch (e) {
      setError(String(e))
      setBusy(false)
      return
    }
    // This dialog is closed from here on: a failure to start shows in the
    // progress modal, never in it.
    try {
      const jobId = await (memoryKind
        ? startMemoryArtifacts(sourceIds, [...selectedArtifacts])
        : dvrKind
        ? startDvrArtifacts(sourceIds, [...selectedArtifacts])
        : linuxKind
        ? startLinuxArtifacts(sourceIds, [...selectedArtifacts])
        : androidKind
        ? startAndroidArtifacts(sourceIds, [...selectedArtifacts])
        : iosKind
        ? startIosArtifacts(sourceIds, [...selectedArtifacts])
        : macosKind
        ? startMacosArtifacts(sourceIds, [...selectedArtifacts])
        : browsersKind
        ? startBrowserArtifacts(sourceIds, [...selectedArtifacts], browsersEmbed)
        : windowsOnly
        ? startWindowsArtifacts(sourceIds, [...selectedArtifacts], eventChannels, eventIds)
        : kind === 'mail'
        ? startMailArtifacts(sourceIds, mailDecrypt)
        : kind === 'messengers'
        ? startMessengers(sourceIds)
        : kind === 'phone'
        ? startPhone(sourceIds)
        : textSearching
        ? startTextSearch(
            sourceIds,
            searchTerms,
            { ...chosen, journals },
            byIndex,
            addresses,
            { all: regexAll, prefixed: regexPrefixed },
          )
        : indexing
        ? startContentIndexing(
            sourceIds,
            { ...chosen, journals },
            recompute,
            addresses ?? undefined,
            indexOcr && ocrStatus?.usable ? [...chosenLanguages] : undefined,
            indexMail && indexDecrypt,
          )
        : extracting
        ? startExtraction(
            sourceIds,
            destination,
            layout,
            includeDeleted,
            includeElements,
            algorithms,
            i18n.language,
            addresses,
            format,
          )
        : kind === 'perceptual'
        ? startPerceptualHashing(sourceIds, perceptual, recompute, addresses, maxSize)
        : perceptualCompare
        ? startPerceptualComparison(
            sourceIds,
            [...selectedBases],
            thresholdsFor(comparedAlgorithms, compareParams),
            compareParams.minQuality,
            addresses,
          )
        : kind === 'hashing'
        ? startFileHashing(sourceIds, algorithms, freeSpace, recompute, addresses, maxSize)
        : kind === 'thumbnails'
          ? startThumbnails(sourceIds, recompute, addresses ?? undefined)
          : kind === 'embedded'
          ? startEmbeddedInclusion(sourceIds, recompute, addresses, maxSize)
          : kind === 'archives'
          ? startArchiveInclusion(sourceIds, recompute, addresses, maxSize)
          : comparing
            ? startHashComparison(sourceIds, [...selectedBases], addresses)
            : startTypeIdentification(sourceIds, recompute, addresses))
      const current = useAppStore.getState().treatmentJob
      if (current && current.jobId === null) {
        useAppStore.getState().setTreatmentJob({ ...current, jobId })
      } else if (current?.jobId !== jobId) {
        // "Annuler" was clicked before the id came back: stop the job now,
        // or it would run to the end and keep its volumes refusing any
        // other treatment meanwhile. (A refused job is already over: its
        // unknown id is fine to ignore.)
        cancelJob(jobId).catch(() => {})
      }
    } catch (e) {
      const current = useAppStore.getState().treatmentJob
      if (current) {
        useAppStore.getState().setTreatmentJob({ ...current, finished: true, error: String(e) })
      }
    }
  }

  const heading = t(`treatmentSources.${kind}Heading`)

  return (
    <div className="modal-backdrop">
      <div
        // On a selection there's no source tree: sized by what each kind
        // shows (only a comparison has a table, its bases), and remembered
        // apart from the full window's size.
        className={
          selection
            ? comparing
              ? 'modal modal--wide modal--grow'
              : extracting
                ? 'modal modal--wide'
                : 'modal'
            : 'modal modal--wide modal--grow'
        }
        data-size-key={selection ? `TreatmentSelection-${kind}` : 'TreatmentSourcesModal'}
        role="dialog"
        aria-modal="true"
      >
        <h3>{heading}</h3>

        {extracting && (
          <div className="treatment-extraction">
            <fieldset>
              <legend>{t('treatmentSources.exportTo')}</legend>
              {(
                [
                  ['folder', t('treatmentSources.exportFolder')],
                  ['zip', t('treatmentSources.exportZip')],
                  ['7z', t('treatmentSources.export7z')],
                ] as const
              ).map(([value, label]) => (
                <label key={value}>
                  <input
                    type="radio"
                    name="extraction-format"
                    checked={format === value}
                    onChange={() => {
                      setFormat(value)
                      setDestination('')
                    }}
                  />{' '}
                  {label}
                </label>
              ))}
            </fieldset>
            <label className="treatment-destination">
              {t('treatmentSources.destination')}
              <input
                type="text"
                value={destination}
                onChange={(e) => setDestination(e.target.value)}
                spellCheck={false}
              />
              <button
                type="button"
                onClick={() =>
                  void (format === 'folder'
                    ? pickFolder(settings?.extractedDataFolder)
                    : pickArchiveDestination(format, settings?.extractedDataFolder)
                  ).then((p) => {
                    if (p) setDestination(p)
                  })
                }
              >
                {t('treatmentSources.chooseDestination')}
              </button>
            </label>
            <fieldset>
              <legend>{t('treatmentSources.layout')}</legend>
              {(
                [
                  ['selection', t('treatmentSources.layoutSelection')],
                  ['full', t('treatmentSources.layoutFull')],
                  ['flat', t('treatmentSources.layoutFlat')],
                ] as const
              )
                // From a selection only when there is one.
                .filter(([value]) => value !== 'selection' || selection)
                .map(([value, label]) => (
                  <label key={value}>
                    <input
                      type="radio"
                      name="extraction-layout"
                      checked={layout === value}
                      onChange={() => setLayout(value)}
                    />{' '}
                    {label}
                  </label>
                ))}
            </fieldset>
            <label>
              <input
                type="checkbox"
                checked={includeDeleted}
                onChange={(e) => setIncludeDeleted(e.target.checked)}
              />{' '}
              {t('treatmentSources.includeDeleted')}
            </label>
            <label>
              <input
                type="checkbox"
                checked={includeElements}
                onChange={(e) => setIncludeElements(e.target.checked)}
              />{' '}
              {t('treatmentSources.includeElements')}
            </label>
            <p className="modal-note">{t('treatmentSources.extractionNote')}</p>
          </div>
        )}

        {(kind === 'hashing' || extracting) && (
          <fieldset className="treatment-hash-choice">
            <legend>
              {extracting ? t('treatmentSources.extractionHashes') : t('treatmentSources.hashChoice')}
            </legend>
            {(
              [
                ['hash1', t('treatmentSources.hash1', { algorithm: hash1 })],
                ['hash2', t('treatmentSources.hash2', { algorithm: hash2 ?? '—' })],
                ['both', t('treatmentSources.both')],
              ] as const
            ).map(([value, label]) => (
              <label key={value}>
                <input
                  type="radio"
                  name="hash-choice"
                  value={value}
                  checked={choice === value}
                  disabled={!hash2 && value !== 'hash1'}
                  onChange={() => setHashChoice(value)}
                />{' '}
                {label}
              </label>
            ))}
            {!hash2 && <p className="modal-note">{t('treatmentSources.noHash2')}</p>}
          </fieldset>
        )}
        {kind === 'hashing' && !selection && (
          <label className="treatment-free-space">
            <input
              type="checkbox"
              checked={freeSpace}
              onChange={(e) => setFreeSpace(e.target.checked)}
            />{' '}
            {t('treatmentSources.freeSpace')}
          </label>
        )}

        {limited && (
          <div className="treatment-size-limit">
            <label>
              <input
                type="checkbox"
                checked={sizeLimit.on}
                onChange={(e) => editSizeLimit((l) => ({ ...l, on: e.target.checked }))}
              />{' '}
              {t('treatmentSources.sizeLimit')}
            </label>{' '}
            <input
              type="number"
              min={1}
              step={1}
              value={sizeLimit.value}
              disabled={!sizeLimit.on}
              aria-label={t('treatmentSources.sizeLimitValue')}
              onChange={(e) => editSizeLimit((l) => ({ ...l, value: Number(e.target.value) }))}
            />{' '}
            <select
              value={sizeLimit.unit}
              disabled={!sizeLimit.on}
              aria-label={t('treatmentSources.sizeLimitUnit')}
              onChange={(e) => editSizeLimit((l) => ({ ...l, unit: e.target.value as SizeUnit }))}
            >
              <option value="MB">{t('treatmentSources.sizeMB')}</option>
              <option value="GB">{t('treatmentSources.sizeGB')}</option>
            </select>
          </div>
        )}

        {kind === 'archives' && <p className="modal-note">{t('treatmentSources.archivesNote')}</p>}
        {kind === 'embedded' && <p className="modal-note">{t('treatmentSources.embeddedNote')}</p>}
        {kind === 'thumbnails' && <p className="modal-note">{t('treatmentSources.thumbnailsNote')}</p>}
        {kind === 'perceptual' && <PerceptualOptions value={perceptual} onChange={setPerceptual} />}
        {kind === 'messengers' && (
          <p className="modal-note">{t('treatmentSources.messengersNote')}</p>
        )}
        {kind === 'phone' && <p className="modal-note">{t('treatmentSources.phoneNote')}</p>}
        {kind === 'mail' && (
          <fieldset className="treatment-hash-choice">
            <p className="modal-note">{t('treatmentSources.mailNote')}</p>
            <label title={t('treatmentSources.mailDecryptHint')}>
              <input
                type="checkbox"
                checked={mailDecrypt}
                onChange={(e) => setMailDecrypt(e.target.checked)}
              />{' '}
              {t('treatmentSources.mailDecrypt')}
            </label>
          </fieldset>
        )}
        {indexing && (
          <fieldset className="treatment-hash-choice">
            <p className="modal-note">{t('treatmentSources.indexingNote')}</p>
            <label>
              <input type="checkbox" checked={indexFiles} onChange={(e) => setIndexFiles(e.target.checked)} />{' '}
              {t('treatmentSources.indexFiles')}
            </label>
            <label>
              <input type="checkbox" checked={indexMail} onChange={(e) => setIndexMail(e.target.checked)} />{' '}
              {t('treatmentSources.indexMail')}
            </label>
            <label title={t('treatmentSources.indexDecryptHint')}>
              <input
                type="checkbox"
                checked={indexMail && indexDecrypt}
                disabled={!indexMail}
                onChange={(e) => setIndexDecrypt(e.target.checked)}
              />{' '}
              {t('treatmentSources.indexDecrypt')}
            </label>
            <label title={ocrStatus?.usable ? undefined : t('treatmentSources.ocrMissing', { folder: ocrStatus?.folder ?? '' })}>
              <input
                type="checkbox"
                checked={indexOcr && !!ocrStatus?.usable}
                disabled={!ocrStatus?.usable}
                onChange={(e) => setIndexOcr(e.target.checked)}
              />{' '}
              {t('treatmentSources.indexOcr')}
            </label>
            {indexOcr && ocrStatus?.usable && (
              <div className="treatment-ocr-languages">
                {ocrStatus.languages.map((l) => (
                  <label key={l}>
                    <input
                      type="checkbox"
                      checked={chosenLanguages.has(l)}
                      onChange={(e) => {
                        const next = new Set(chosenLanguages)
                        if (e.target.checked) next.add(l)
                        else next.delete(l)
                        setOcrLanguages(next)
                      }}
                    />{' '}
                    {l}{' '}
                  </label>
                ))}
              </div>
            )}
            {ocrStatus && !ocrStatus.usable && (
              <p className="modal-note">
                {t(ocrStatus.sandbox ? 'treatmentSources.ocrMissing' : 'treatmentSources.ocrNoSandbox', {
                  folder: ocrStatus.folder,
                })}
              </p>
            )}
            {!selection && (
              <>
                <label>
                  <input
                    type="checkbox"
                    checked={indexArtifacts}
                    onChange={(e) => setIndexArtifacts(e.target.checked)}
                  />{' '}
                  {t('treatmentSources.indexArtifacts')}
                </label>
                <label
                  title={t(
                    journalRows > 0
                      ? 'treatmentSources.indexJournalsHint'
                      : 'treatmentSources.indexJournalsNone',
                  )}
                >
                  <input
                    type="checkbox"
                    checked={journals}
                    disabled={!indexArtifacts || journalRows === 0}
                    onChange={(e) => setIndexJournals(e.target.checked)}
                  />{' '}
                  {t('treatmentSources.journals', {
                    count: journalRows,
                    n: journalRows.toLocaleString(i18n.language),
                  })}
                </label>
                <label>
                  <input
                    type="checkbox"
                    checked={indexMessages}
                    onChange={(e) => setIndexMessages(e.target.checked)}
                  />{' '}
                  {t('treatmentSources.indexMessages')}
                </label>
              </>
            )}
          </fieldset>
        )}
        {textSearching && (
          <fieldset className="treatment-hash-choice">
            <p className="modal-note">{t('treatmentSources.textSearchNote')}</p>
            <textarea
              className="treatment-search-terms"
              rows={5}
              autoFocus
              value={searchTerms}
              placeholder={t('treatmentSources.textSearchPlaceholder')}
              onChange={(e) => setSearchTerms(e.target.value)}
              spellCheck={false}
            />
            <label title={t('treatmentSources.regexAllHint')}>
              <input
                type="checkbox"
                checked={regexAll}
                onChange={(e) => setRegexAll(e.target.checked)}
              />{' '}
              {t('treatmentSources.regexAll')}
            </label>
            <label title={t('treatmentSources.regexPrefixedHint')}>
              <input
                type="checkbox"
                checked={regexPrefixed}
                onChange={(e) => setRegexPrefixed(e.target.checked)}
              />{' '}
              {t('treatmentSources.regexPrefixed')}
            </label>
            {offered.files && (
              <label>
                <input type="checkbox" checked={indexFiles} onChange={(e) => setIndexFiles(e.target.checked)} />{' '}
                {t('treatmentSources.indexFiles')}
              </label>
            )}
            {offered.mail && (
              <label>
                <input type="checkbox" checked={indexMail} onChange={(e) => setIndexMail(e.target.checked)} />{' '}
                {t('treatmentSources.indexMail')}
              </label>
            )}
            {offered.artifacts && (
              <label>
                <input
                  type="checkbox"
                  checked={indexArtifacts}
                  onChange={(e) => setIndexArtifacts(e.target.checked)}
                />{' '}
                {t('treatmentSources.indexArtifacts')}
              </label>
            )}
            {offered.journals && (
              <label title={t('treatmentSources.searchJournalsHint')}>
                <input
                  type="checkbox"
                  checked={journals}
                  disabled={!indexArtifacts}
                  onChange={(e) => setSearchJournals(e.target.checked)}
                />{' '}
                {t('treatmentSources.journals', {
                  count: journalRows,
                  n: journalRows.toLocaleString(i18n.language),
                })}
              </label>
            )}
            {offered.messages && (
              <label>
                <input
                  type="checkbox"
                  checked={indexMessages}
                  onChange={(e) => setIndexMessages(e.target.checked)}
                />{' '}
                {t('treatmentSources.indexMessages')}
              </label>
            )}
            <label>
              <input
                type="checkbox"
                checked={byIndex}
                disabled={indexed === 0}
                onChange={(e) => setUseIndex(e.target.checked)}
              />{' '}
              {t('treatmentSources.useIndex', { count: indexed })}
            </label>
            {!selection && byIndex && (
              <p className="modal-note">
                {t('treatmentSources.indexedOnly')}
                {journalRows > 0 &&
                  !offered.journals &&
                  ` ${t('treatmentSources.journalsNotIndexed')}`}
              </p>
            )}
            {indexCounts && indexed === 0 && (
              <p className="modal-note">
                {t('treatmentSources.noIndex')}{' '}
                <button
                  type="button"
                  onClick={() => useAppStore.getState().setTreatmentDialog('indexing', selection ?? null)}
                >
                  {t('treatmentSources.indexFirst')}
                </button>
              </p>
            )}
          </fieldset>
        )}
        {windowsKind && (
          <div className="treatment-windows-artifacts">
            <p className="modal-note">
              {t(
                memoryKind
                  ? 'treatmentSources.memoryNote'
                  : dvrKind
                  ? 'treatmentSources.dvrNote'
                  : linuxKind
                  ? 'treatmentSources.linuxNote'
                  : androidKind
                  ? 'treatmentSources.androidNote'
                  : iosKind
                  ? 'treatmentSources.iosNote'
                  : macosKind
                  ? 'treatmentSources.macosNote'
                  : browsersKind
                    ? 'treatmentSources.browsersNote'
                    : 'treatmentSources.windowsArtifactsNote',
              )}
            </p>
            <WindowsArtifactPicker
              catalog={(artifactCatalog ?? []).filter((d) =>
                memoryKind
                  ? isMemoryArtifact(d.id)
                  : dvrKind
                  ? isDvrArtifact(d.id)
                  : linuxKind
                  ? isLinuxArtifact(d.id)
                  : androidKind
                  ? isAndroidArtifact(d.id)
                  : iosKind
                  ? isIosArtifact(d.id)
                  : macosKind
                  ? isMacosArtifact(d.id)
                  : browsersKind
                    ? isBrowserArtifact(d.id)
                    : !isMailArtifact(d.id) &&
                      !isMessengerArtifact(d.id) &&
                      !isBrowserArtifact(d.id) &&
                      !isMacosArtifact(d.id) &&
                      !isIosArtifact(d.id) &&
                      !isAndroidArtifact(d.id) &&
                      !isLinuxArtifact(d.id) &&
                      !isDvrArtifact(d.id) &&
                      !isMemoryArtifact(d.id),
              )}
              selected={selectedArtifacts}
              onChange={setSelectedArtifacts}
            />
            {browsersKind && (
              <label title={t('treatmentSources.browsersEmbedHint')}>
                <input
                  type="checkbox"
                  checked={browsersEmbed}
                  onChange={(e) => setBrowsersEmbed(e.target.checked)}
                />{' '}
                {t('treatmentSources.browsersEmbed')}
              </label>
            )}
            {windowsOnly && selectedArtifacts.has('event_logs') && (
              <div className="treatment-event-filter">
                <h4 className="modal-subheading">{t('treatmentSources.eventsHeading')}</h4>
                <p className="modal-note">{t('treatmentSources.eventsNote')}</p>
                <label>
                  {t('treatmentSources.eventChannels')}{' '}
                  <input
                    type="text"
                    value={eventChannels}
                    placeholder={t('treatmentSources.eventChannelsHint')}
                    onChange={(e) => setEventChannels(e.target.value)}
                    spellCheck={false}
                  />
                </label>
                <label>
                  {t('treatmentSources.eventIds')}{' '}
                  <input
                    type="text"
                    value={eventIds}
                    placeholder={t('treatmentSources.eventIdsHint')}
                    onChange={(e) => setEventIds(e.target.value)}
                    spellCheck={false}
                  />
                </label>
              </div>
            )}
          </div>
        )}
        {comparing && (
          <div className="treatment-bases">
            <p className="modal-note">
              {t(
                perceptualCompare
                  ? 'treatmentSources.perceptualCompareNote'
                  : 'treatmentSources.hashCompareNote',
              )}
            </p>
            <h4 className="modal-subheading">{t('treatmentSources.basesHeading')}</h4>
            <p className="modal-note">
              {digestsError
                ? t('common.error', { detail: String(digestsError) })
                : !digestAlgorithms
                  ? t('common.loading')
                  : digestAlgorithms.length === 0
                    ? t(perceptualCompare ? 'treatmentSources.noPerceptual' : 'treatmentSources.noDigests')
                    : t(perceptualCompare ? 'treatmentSources.perceptualAvailable' : 'treatmentSources.digestsAvailable', {
                        list: digestAlgorithms
                          .map((d) => `${d.algorithm} (${d.files.toLocaleString(i18n.language)})`)
                          .join(', '),
                      })}
            </p>
            {bases.length === 0 ? (
              <p className="modal-note">
                {t(perceptualCompare ? 'treatmentSources.perceptualBasesNone' : 'treatmentSources.basesNone')}
              </p>
            ) : (
              <div className="partition-table-scroll hashdb-table-scroll">
                <table className="source-selection-table">
                  <thead>
                    <tr>
                      <th className="source-selection-check">
                        <input
                          type="checkbox"
                          aria-label={t('treatmentSources.selectAllBases')}
                          title={t('treatmentSources.selectAllBases')}
                          disabled={usable.length === 0}
                          checked={usable.length > 0 && selectedBases.size === usable.length}
                          onChange={(e) =>
                            setSelectedBases(
                              e.target.checked ? new Set(usable.map((b) => b.id)) : new Set(),
                            )
                          }
                        />
                      </th>
                      <th>{t('hashDb.name')}</th>
                      <th>{t('hashDb.algorithms')}</th>
                      <th>{t('hashDb.category')}</th>
                      <th>{t('hashDb.counts')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {bases.map((b) => {
                      const ok = usable.includes(b)
                      return (
                        <tr
                          key={b.id}
                          className={ok ? undefined : 'treatment-base-unusable'}
                          title={
                            ok
                              ? undefined
                              : b.importing
                                ? t('hashDb.importing')
                                : !digestAlgorithms
                                  ? t('common.loading')
                                  : t('treatmentSources.baseUnusable', {
                                      algorithms: b.algorithms.join(' / '),
                                    })
                          }
                        >
                          <td className="source-selection-check">
                            <input
                              type="checkbox"
                              disabled={!ok}
                              checked={selectedBases.has(b.id)}
                              onChange={(e) =>
                                setSelectedBases((prev) => {
                                  const next = new Set(prev)
                                  if (e.target.checked) next.add(b.id)
                                  else next.delete(b.id)
                                  return next
                                })
                              }
                            />
                          </td>
                          <td>{b.name}</td>
                          <td>{b.algorithms.join(' + ')}</td>
                          <td>{categoryLabel(t, b.category)}</td>
                          <td className="hashdb-counts">
                            {b.algorithms
                              .map(
                                (a, i) =>
                                  `${a} : ${(b.counts[i] ?? 0).toLocaleString(i18n.language)}`,
                              )
                              .join(' · ')}
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
        {perceptualCompare && (
          <PerceptualCompareOptions
            algorithms={comparedAlgorithms}
            value={compareParams}
            onChange={setCompareParams}
          />
        )}
        {selection ? (
          <p className="modal-note">
            {t('treatmentSources.onSelection', { count: selection.addresses.length })}
          </p>
        ) : (
          <>
            <p className="modal-note">{t('treatmentSources.intro')}</p>
            {isLoading ? (
              <p>{t('common.loading')}</p>
            ) : treatableMap.size === 0 ? (
              <p className="modal-note">{t('treatmentSources.none')}</p>
            ) : (
              <SourceSelectionTree
                treatable={treatableMap}
                selected={selected}
                onChange={setSelected}
                done={doneMap}
              />
            )}
          </>
        )}

        {/* A comparison always redoes everything: its result depends on
            the bases chosen, it's no cache. */}
        {!comparing && !extracting && !windowsKind && !textSearching && (
          <label className="treatment-free-space">
            <input
              type="checkbox"
              checked={recompute}
              onChange={(e) => setRecompute(e.target.checked)}
            />{' '}
            {t('treatmentSources.recompute')}
          </label>
        )}

        {error && <div className="modal-error">{t('common.error', { detail: error })}</div>}
        <div className="modal-actions">
          <button type="button" onClick={onClose} disabled={busy}>
            {t('common.cancel')}
          </button>
          <button
            type="button"
            onClick={() => void start()}
            disabled={
              busy ||
              (!selection && selected.size === 0) ||
              (comparing && selectedBases.size === 0) ||
              (kind === 'perceptual' &&
                (perceptual.algorithms.length === 0 || (!perceptual.images && !perceptual.videos))) ||
              (windowsKind && selectedArtifacts.size === 0 && !(browsersKind && browsersEmbed)) ||
              (indexing && nothingChosen) ||
              (indexing && indexOcr && chosenLanguages.size === 0) ||
              (textSearching &&
                (searchTerms.trim() === '' || nothingChosen)) ||
              (extracting && destination.trim() === '')
            }
          >
            {t('treatmentSources.start')}
          </button>
        </div>
      </div>
    </div>
  )
}
