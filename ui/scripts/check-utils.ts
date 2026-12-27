// The interface's pure helpers, checked without a test runner:
// `npm test --prefix ui` (Node runs the TypeScript as is).
import assert from 'node:assert/strict'
import type { TFunction } from 'i18next'
import en from '../src/i18n/locales/en.json' with { type: 'json' }
import fr from '../src/i18n/locales/fr.json' with { type: 'json' }
import {
  artifactText,
  artifactTitle,
  cellText,
  describedEvent,
  deviceDate,
  wordsSaying,
} from '../src/utils/artifactCells.ts'
import * as battery from '../src/utils/battery.ts'
import { doubtAt, spanText } from '../src/utils/clock.ts'
import { compareValues, distinctValues, isActive, matches, textMatches } from '../src/utils/fsColumns.ts'
import * as sel from '../src/utils/indexSelection.ts'
import type { BatteryChart, ClockDoubt, TimelineRow } from '../src/types/bindings.ts'
import { isPlayableName } from '../src/utils/mediaFormats.ts'
import {
  SPEEDS,
  clock,
  lastAtOrBefore,
  parseSlab,
  pcmToChannels,
  rgbToRgba,
} from '../src/utils/mediaPlayback.ts'
import {
  buildLayout,
  clipboardContent,
  clipboardWeight,
  isoDate,
  formerColumnId,
  loadExportSettings,
  memoryRows,
  readAll,
  renderExport,
  wellFormed,
  writeExport,
} from '../src/utils/exportList.ts'
import { decodeRecursiveListing } from '../src/utils/fsRecursive.ts'
import * as tl from '../src/utils/timeline.ts'
import { decodeRow } from '../src/utils/hexEncodings.ts'
import { accountLogin } from '../src/utils/mailLogins.ts'
import { isMailArtifact, mailArtifactClient } from '../src/utils/mailArtifacts.ts'
import { artifactOriginGroup } from '../src/utils/artifactOrigin.ts'
import { groupRawSearches } from '../src/utils/rawSearch.ts'
import { splitTagFilter, tagIdsOfFilter } from '../src/utils/tagFilter.ts'
import { rowNavigationTarget } from '../src/utils/rowNavigation.ts'
import { limitBytes } from '../src/utils/sizeLimit.ts'
import { groupIdsContaining, splitSourceGroups, sourceGroupId, sourceGroupOf } from '../src/utils/sourceGroups.ts'
import { isLockedVolumeError } from '../src/utils/lockedVolume.ts'
import {
  accountLabel,
  chatNumber,
  differentSources,
  isStatusChat,
  messengerChatIcon,
  sameMessengerScope,
  pictureFile,
} from '../src/utils/messengerScope.ts'
import { isDigest } from '../src/utils/hashDb.ts'
import { Told } from '../src/utils/told.ts'
import { uuidV1 } from '../src/utils/uuidV1.ts'
import {
  clampMinSide,
  clampQuality,
  clampThreshold,
  DEFAULT_PARAMS,
  defaultThreshold,
  isPerceptual,
  normalizeParams,
  perceptualBits,
  thresholdsFor,
} from '../src/utils/perceptual.ts'
import { clampPic, columnsFor, gridTarget, PIC_DEFAULT, PIC_MAX, PIC_MIN, tileSize, visibleRows } from '../src/utils/thumbGrid.ts'

// Text filters: contains, starts with, exactly; wildcards cover the whole value.
assert.equal(textMatches('abc', 'xxABCxx'), true)
assert.equal(textMatches('abc', 'abcxx', 'starts'), true)
assert.equal(textMatches('abc', 'xabc', 'starts'), false)
assert.equal(textMatches('abc', 'ABC', 'exact'), true)
assert.equal(textMatches('abc', 'abcd', 'exact'), false)
assert.equal(textMatches('a*d', 'abcd'), true)
assert.equal(textMatches('a*c', 'abcd'), false)
assert.equal(textMatches('*.docx', 'Report.DOCX'), true)
// Several terms, one per line: OR by default, AND with 'all'; `re:` is a regular expression.
assert.equal(textMatches('invoice\nlunch', 'Lunch?'), true)
assert.equal(textMatches('invoice\nlunch', 'Sent'), false)
assert.equal(textMatches('inv\n\noice', 'Invoice', 'contains', 'all'), true)
assert.equal(textMatches('inv\nlunch', 'Invoice', 'contains', 'all'), false)
assert.equal(textMatches('re:^inv\\w+e$', 'INVOICE'), true)
assert.equal(textMatches('re:\\D\\d{2}$', '42'), false)
assert.equal(textMatches('re:(', 'x'), false)
assert.equal(textMatches('a*c\nre:xyz', '1xyz', 'starts'), true)
assert.equal(textMatches('a*c\nre:xyz', '1abc', 'starts'), false)

// Numbers, sizes, dates, value lists, NOT.
assert.equal(matches({ kind: 'number', min: 4624, max: 4624 }, 4624), true)
assert.equal(matches({ kind: 'number', min: 4625, max: null }, 4624), false)
assert.equal(matches({ kind: 'number', min: 1, max: null }, null), false)
assert.equal(matches({ kind: 'number', min: null, max: 10, not: true }, 4624), true)
assert.equal(matches({ kind: 'size', min: 1024, max: null }, 2048), true)
assert.equal(matches({ kind: 'date', from: '2023-11-14', to: '2023-11-14' }, '2023-11-14 22:13:20.1234567'), true)
assert.equal(matches({ kind: 'date', from: '2023-11-15', to: '' }, '2023-11-14 22:13:20'), false)
assert.equal(matches({ kind: 'set', excluded: ['System'] }, 'System'), false)
assert.equal(matches({ kind: 'set', excluded: [''] }, null), false)
// A list is hidden as soon as one of its values is excluded (OR).
assert.equal(matches({ kind: 'set', excluded: ['a'] }, ['a', 'b']), false)
assert.equal(matches({ kind: 'set', excluded: ['c'] }, ['a', 'b']), true)
assert.equal(matches({ kind: 'set', excluded: ['b', 'c'] }, ['a', 'b']), false)
assert.equal(matches({ kind: 'set', excluded: ['directory'] }, ['directory', 'hidden']), false)
// A filter that keeps some values hides a value it never saw (the recursive view
// meets "unknown" after "uncheck all, then check images").
assert.equal(matches({ kind: 'set', excluded: [], included: ['images'] }, 'images'), true)
assert.equal(matches({ kind: 'set', excluded: [], included: ['images'] }, 'unknown'), false)
assert.equal(matches({ kind: 'set', excluded: [], included: ['images'] }, null), false)
assert.equal(matches({ kind: 'set', excluded: [], included: ['images', ''] }, null), true)
assert.equal(matches({ kind: 'set', excluded: [], included: ['b'] }, ['a', 'b']), true)
assert.equal(matches({ kind: 'set', excluded: [], included: [] }, 'images'), false)
assert.equal(isActive({ kind: 'set', excluded: [], included: [] }), true)
assert.equal(isActive({ kind: 'set', excluded: [] }), false)
assert.equal(isActive({ kind: 'text', text: '  ' }), false)
assert.equal(isActive({ kind: 'number', min: 0, max: null }), true)

// Sorting: natural, case-insensitive, empty cells last either way.
assert.ok(compareValues('file10', 'file9') > 0)
assert.ok(compareValues('B', 'a') > 0)
assert.ok(compareValues(null, 'a') > 0)
assert.ok(compareValues(null, 'a', true) > 0)
assert.ok(compareValues(9, 10, true) > 0)
assert.deepEqual(distinctValues(['b', null, ['a', 'b']]), ['', 'a', 'b'])

// An artefact cell: lists joined, dates marked with their basis.
assert.equal(cellText({ id: 'x', kind: 'list', local: false }, ['a', 'b']), 'a ; b')
assert.equal(cellText({ id: 'x', kind: 'date', local: true }, '2024-01-02 03:04:05'), '2024-01-02 03:04:05 LT')
assert.equal(cellText({ id: 'x', kind: 'date', local: false }, '2024-01-02 03:04:05'), '2024-01-02 03:04:05 UTC')

// A wrong clock: what to add to a date it gave, when that is known.
{
  const doubt = (start: number, end: number, correction: number | null, twice: number | null = null): ClockDoubt => ({
    sourceId: 7,
    start,
    end,
    correction,
    twice,
  })
  const doubts = [doubt(100, 200, 50, 120), doubt(150, 300, null)]
  assert.equal(doubtAt(doubts, 7, 99), null)
  assert.equal(doubtAt(doubts, 8, 120), null)
  assert.deepEqual(doubtAt(doubts, 7, 120), { correction: 50, twice: true })
  assert.deepEqual(doubtAt(doubts, 7, 121), { correction: 50, twice: false })
  assert.deepEqual(doubtAt(doubts, 7, 300), { correction: null, twice: false })
  // Wrong by 50 s once, and once by nobody knows what.
  assert.deepEqual(doubtAt(doubts, 7, 200), { correction: null, twice: false })
  assert.equal(spanText(509_072, 'j'), '5 j 21 h 24 min 32 s')
  assert.equal(spanText(-3600, 'j'), '1 h')
  assert.equal(spanText(0, 'j'), '0 s')
}

// This application's own words are translated, never the evidence's.
{
  const t = ((key: string, values: Record<string, string> = {}) => {
    const said = key.split('.').reduce((at: unknown, k) => (at as Record<string, unknown>)[k], fr)
    return typeof said === 'string' ? said.replace(/{{(\w+)}}/g, (_, k: string) => values[k]) : said
  }) as TFunction
  assert.deepEqual(Object.keys(en.windowsArtifacts.values), Object.keys(fr.windowsArtifacts.values))
  const text = (kind: string, id: string, value: unknown) =>
    artifactText(kind, { id, kind: typeof value === 'number' ? 'number' : 'text', local: false }, value, t)
  assert.equal(text('ios.knowledgec', 'state', 'unlocked'), 'déverrouillé')
  assert.equal(text('ios.knowledgec', 'value', 'unlocked'), 'unlocked')
  assert.equal(text('linux.services', 'state', 'started'), 'started')
  assert.equal(text('ios.lock_events', 'event', 'constructor'), 'constructor')
  assert.equal(text('ios.clock_changes', 'clock_shift', -1850), '−30 min 50 s')
  assert.equal(text('android.clock_changes', 'event', 'clock already wrong'), 'horloge déjà fausse')
  assert.equal(text('android.clock_changes', 'how_set', 'probably by hand'), 'probablement à la main')
  assert.equal(artifactTitle('ios.unlocks', 'unlocked', t), 'déverrouillé')
  assert.equal(artifactTitle('ios.charge_periods', 'USB-C charger', t), 'chargeur USB-C')
  assert.equal(artifactTitle('android.charge_periods', 'AC charger', t), 'chargeur secteur')
  assert.equal(text('android.battery_levels', 'power_supply', 'dock'), "station d'accueil")
  assert.equal(artifactTitle('ios.knowledgec', 'unlocked', t), 'unlocked')
  assert.deepEqual(wordsSaying(' DEVERR', t), ['unlocked', 'screen unlocked', 'keys unlocked'])
  assert.deepEqual(wordsSaying(' ', t), [])

  const event = (eventType: string, title: string, detail: string | null) => {
    const r = describedEvent({ family: 'artifact', key: { eventType }, title, detail } as TimelineRow, t)
    return [r.title, r.detail]
  }
  assert.deepEqual(event('ios.knowledgec.start', '/device/isLocked', 'unlocked'), ['/device/isLocked', 'déverrouillé'])
  assert.deepEqual(event('ios.knowledgec.end', '/device/isLocked', 'locked'), ['/device/isLocked', 'verrouillé (fin)'])
  assert.deepEqual(event('ios.knowledgec.recorded', 'com.apple.x', null), ['com.apple.x', null])
  assert.deepEqual(event('ios.clock_changes.clock_after', 'clock corrected', '183845'), ['horloge corrigée', '+2 j 3 h 4 min 5 s'])
  assert.deepEqual(event('android.clock_changes.clock_after', 'clock changed', '-3600'), ['horloge changée', '−1 h'])
  assert.deepEqual(event('ios.charge_periods.end', 'USB charger', '14 % → 100 %'), ['chargeur USB', '14 % → 100 %'])
  assert.deepEqual(event('android.charge_periods.start', 'USB port', '9 % → 80 %'), ['port USB', '9 % → 80 %'])
  assert.deepEqual(event('bam.last_execution', 'locked', 'locked'), ['locked', 'locked'])
}

// What the device's clock dated: not a local time, nor a message received.
{
  const at = '2026-01-02 03:04:05'
  const date = (id: string, data: Record<string, unknown>, local = false, kind: 'date' | 'text' = 'date') =>
    deviceDate({ [id]: at, ...data }, { id, kind, local })
  assert.equal(date('start', {}), at)
  assert.equal(date('start', {}, true), null)
  assert.equal(date('start', {}, false, 'text'), null)
  assert.equal(date('start', { start: null }), null)
  assert.equal(date('timestamp', { direction: 'sent' }), at)
  assert.equal(date('timestamp', { direction: 'received' }), null)
  assert.equal(date('read', { direction: 'received' }), at)
}

// Keyboard moves: a row, a page (the rows the area shows), the ends.
const key = (k: string, extra: Record<string, unknown> = {}) => {
  let prevented = false
  const event = {
    key: k,
    altKey: false,
    ctrlKey: false,
    metaKey: false,
    target: { tagName: 'DIV' },
    currentTarget: {
      clientHeight: 290,
      querySelector: (sel: string) => ({ offsetHeight: sel === 'thead' ? 30 : 26 }),
    },
    preventDefault: () => {
      prevented = true
    },
    ...extra,
  }
  return { event: event as never, prevented: () => prevented }
}
assert.equal(rowNavigationTarget(key('ArrowDown').event, 3, 100), 4)
assert.equal(rowNavigationTarget(key('ArrowUp').event, 0, 100), 0)
assert.equal(rowNavigationTarget(key('ArrowDown').event, -1, 100), 0)
assert.equal(rowNavigationTarget(key('ArrowUp').event, -1, 100), 99)
// (290 - 30) / 26 = 10 rows a page.
assert.equal(rowNavigationTarget(key('PageDown').event, 5, 100), 15)
assert.equal(rowNavigationTarget(key('PageUp').event, 5, 100), 0)
assert.equal(rowNavigationTarget(key('End').event, 5, 100), 99)
assert.equal(rowNavigationTarget(key('Home').event, 5, 100), 0)
assert.equal(rowNavigationTarget(key('ArrowDown').event, 3, 0), null)
// Keys typed in a field, or with a modifier, are left alone.
assert.equal(rowNavigationTarget(key('ArrowDown', { target: { tagName: 'INPUT' } }).event, 3, 100), null)
assert.equal(rowNavigationTarget(key('ArrowDown', { metaKey: true }).event, 3, 100), null)
const moved = key('PageDown')
rowNavigationTarget(moved.event, 0, 100)
assert.equal(moved.prevented(), true)

// A tagged artefact says which treatment it comes from.
assert.equal(artifactOriginGroup('browsers.logins'), 'browsers')
assert.equal(artifactOriginGroup('android.wifi_networks'), 'android')
assert.equal(artifactOriginGroup('android_system'), 'android')
assert.equal(artifactOriginGroup('ios.contacts'), 'ios')
assert.equal(artifactOriginGroup('windows_mail.contacts'), 'mail')
assert.equal(artifactOriginGroup('thunderbird.calendar'), 'mail')
assert.equal(artifactOriginGroup('macos.quarantine'), 'macos')
assert.equal(artifactOriginGroup('macos_system'), 'macos')
assert.equal(artifactOriginGroup('prefetch'), 'windows')
assert.equal(artifactOriginGroup(null), 'windows')

// Snapshots and phone backups are grouped under their volume once there are two.
{
  const node = (id: string, backendKind: string, children: any[] = [], isSnapshot = false): any => ({
    kind: 'persisted',
    id,
    hostId: 1,
    source: { backendKind, isSnapshot },
    sourceInfo: null,
    children,
  })
  assert.equal(sourceGroupOf(node('a', 'vss_snapshot')), 'snapshots')
  assert.equal(sourceGroupOf(node('a', 'apfs_snapshot')), 'snapshots')
  assert.equal(sourceGroupOf(node('a', 'vm_snapshot')), 'snapshots')
  assert.equal(sourceGroupOf(node('a', 'x', [], true)), 'snapshots')
  assert.equal(sourceGroupOf(node('a', 'ios_backup')), 'backups')
  assert.equal(sourceGroupOf(node('a', 'partition')), null)
  const part = node('p', 'partition', [
    node('s1', 'vss_snapshot'),
    node('b1', 'ios_backup'),
    node('s2', 'vss_snapshot'),
    node('o', 'apfs_volume'),
    node('b2', 'ios_backup'),
    node('b3', 'ios_backup'),
  ])
  const split = splitSourceGroups(part.children)
  assert.deepEqual(split.plain.map((n: any) => n.id), ['o'])
  assert.deepEqual(split.groups.map((g) => [g.kind, g.nodes.map((n: any) => n.id)]), [
    ['snapshots', ['s1', 's2']],
    ['backups', ['b1', 'b2', 'b3']],
  ])
  // One alone stays where it is.
  const one = splitSourceGroups([node('s', 'vss_snapshot'), node('b', 'ios_backup'), node('b2', 'ios_backup')])
  assert.deepEqual(one.plain.map((n: any) => n.id), ['s'])
  assert.deepEqual(one.groups.map((g) => g.kind), ['backups'])
  assert.equal(sourceGroupId('p', 'backups'), 'group-backups-p')
  // The group holding the active source is found, at any depth.
  const deep = node('img', 'e01_image', [
    node('p', 'partition', [
      node('s1', 'vss_snapshot', [node('v', 'partition')]),
      node('s2', 'vss_snapshot'),
    ]),
  ])
  assert.deepEqual(groupIdsContaining([deep], (n) => n.id === 'v'), ['group-snapshots-p'])
  assert.deepEqual(groupIdsContaining([deep], (n) => n.id === 'p'), [])
  assert.deepEqual(groupIdsContaining([deep], () => false), [])
}

// The media player's pure parts.
{
  // A slab as the application packs it: one picture of 2 x 1, one block of stereo sound.
  const bytes: number[] = []
  const u32 = (n: number) => bytes.push(n & 255, (n >> 8) & 255, (n >> 16) & 255, (n >> 24) & 255)
  const i64 = (n: number) => {
    u32(n)
    u32(Math.floor(n / 2 ** 32))
  }
  bytes.push(1)
  u32(1)
  u32(1)
  u32(3)
  i64(8192)
  i64(40_000)
  u32(2)
  u32(1)
  bytes.push(1, 2, 3, 4, 5, 6)
  i64(0)
  u32(44_100)
  bytes.push(2)
  u32(8)
  // Samples: 1, -1, 16384, -32768 (little endian).
  bytes.push(1, 0, 255, 255, 0, 64, 0, 128)
  const body = new Uint8Array(bytes).buffer
  const slab = parseSlab(body)!
  assert.equal(slab.end, true)
  assert.equal(slab.damaged, 3)
  assert.equal(slab.unreadableBytes, 8192)
  assert.equal(slab.pictures[0].timeUs, 40_000)
  assert.deepEqual([...slab.pictures[0].rgb], [1, 2, 3, 4, 5, 6])
  assert.equal(slab.sounds[0].sampleRate, 44_100)
  assert.equal(slab.sounds[0].channels, 2)
  const channels = pcmToChannels(slab.sounds[0])
  assert.equal(channels.length, 2)
  assert.deepEqual([...channels[0]], [1 / 32768, 16384 / 32768])
  assert.deepEqual([...channels[1]], [-1 / 32768, -1])
  assert.deepEqual([...rgbToRgba(slab.pictures[0].rgb)], [1, 2, 3, 255, 4, 5, 6, 255])
  // A body that does not add up is refused, never read past its end.
  assert.equal(parseSlab(body.slice(0, body.byteLength - 1)), null)
  assert.equal(parseSlab(body.slice(0, 30)), null)
  assert.equal(parseSlab(new ArrayBuffer(3)), null)
  const lie = new Uint8Array(body.slice(0))
  new DataView(lie.buffer).setUint32(1, 0xffffffff, true)
  assert.equal(parseSlab(lie.buffer), null)
  assert.deepEqual(parseSlab(new Uint8Array(21).buffer), {
    end: false,
    damaged: 0,
    unreadableBytes: 0,
    pictures: [],
    sounds: [],
  })
  // The picture to show at a time: the last one at or before it.
  const queue = [{ timeUs: 0 }, { timeUs: 40_000 }, { timeUs: 80_000 }]
  assert.equal(lastAtOrBefore(queue, -1), -1)
  assert.equal(lastAtOrBefore(queue, 0), 0)
  assert.equal(lastAtOrBefore(queue, 79_999), 1)
  assert.equal(lastAtOrBefore(queue, 1_000_000), 2)
  assert.equal(lastAtOrBefore([], 5), -1)
  assert.equal(clock(0), '0:00.0')
  assert.equal(clock(65_400_000), '1:05.4')
  assert.equal(clock(3_725_000_000), '1:02:05')
  // Up to x8 everything is decoded and one picture in `factor` shown; past it, key pictures.
  assert.deepEqual(
    SPEEDS.map((v) => [v.factor, v.every, v.keyframesOnly]),
    [[1, 1, false], [2, 2, false], [4, 4, false], [8, 8, false], [16, 1, true], [32, 1, true]],
  )
}

// The recordings the player is offered for, by extension.
{
  for (const n of ['a.MP4', 'x.wmv', 'film.m2ts', 'clip.FLV', 'song.mp3', 'dir/old.rmvb', 'v.vob'])
    assert.equal(isPlayableName(n), true, n)
  for (const n of ['photo.jpg', 'doc.pdf', 'noext', 'archive.zip', '.mp4x', 'mp4'])
    assert.equal(isPlayableName(n), false, n)
}

// Hex view text column: one cell per byte, a wide character in its first byte's cell.
const cells = (bytes: number[], enc: Parameters<typeof decodeRow>[1]) => decodeRow(bytes, enc, bytes.length).join('')
assert.equal(cells([0x41, 0x00, 0xe9, 0x7f], 'ascii'), 'A...')
assert.equal(cells([0x41, 0xe9, 0x80, 0x81], 'windows-1252'), 'Aé€.')
assert.equal(cells([0x90, 0xb0, 0xe0], 'cp437'), 'É░α')
assert.equal(cells([0x41, 0xc3, 0xa9, 0xe2, 0x82, 0xac, 0xff, 0xc3], 'utf-8'), 'Aé €  ..')
assert.equal(cells([0x41, 0x00, 0xe9, 0x00, 0x00, 0x00], 'utf-16le'), 'A é . ')
assert.equal(cells([0x00, 0x41, 0x20, 0xac], 'utf-16be'), 'A € ')
assert.equal(cells([0x41], 'utf-16le'), '.')

// Size limit of a treatment: bytes, or none.
assert.equal(limitBytes({ on: false, value: 5, unit: 'GB' }), null)
assert.equal(limitBytes({ on: true, value: 0, unit: 'MB' }), null)
assert.equal(limitBytes({ on: true, value: Number.NaN, unit: 'MB' }), null)
assert.equal(limitBytes({ on: true, value: 500, unit: 'MB' }), 500 * 1024 * 1024)
assert.equal(limitBytes({ on: true, value: 1.5, unit: 'GB' }), 1.5 * 1024 ** 3)

// An account's saved login: its host, never an outgoing server, its own user name first.
const saved = [
  { hostname: 'smtp://mail.x.org', username: 'a', password: 'smtp-pw' },
  { hostname: 'imap://mail.x.org', username: 'b', password: 'b-pw' },
  { hostname: 'imap://MAIL.x.org', username: 'a', password: 'a-pw' },
  { hostname: 'imap://other.org', username: 'a', password: 'o-pw' },
  { hostname: 'imap://nopw.org', username: 'a', password: '' },
]
assert.equal(accountLogin(saved, { kind: 'imap', hostname: 'mail.x.org', username: 'a' })?.password, 'a-pw')
assert.equal(accountLogin(saved, { kind: 'imap', hostname: 'mail.x.org', username: 'zz' })?.password, 'b-pw')
assert.equal(accountLogin(saved, { kind: 'pop3', hostname: 'mail.x.org', username: 'b' })?.password, 'b-pw')
assert.equal(accountLogin(saved, { kind: 'imap', hostname: 'nopw.org', username: 'a' }), undefined)
assert.equal(accountLogin(saved, { kind: 'imap', hostname: '', username: 'a' }), undefined)

// The Mail treatment's artefacts are kept out of the Windows tree.
assert.equal(isMailArtifact('windows_mail'), true)
assert.equal(isMailArtifact('windows_mail.contacts'), true)
assert.equal(isMailArtifact('mru.folder_access'), false)
assert.equal(isMailArtifact('windows_search'), false)

// Raw searches for the same term are grouped, in the order of their newest.
const search = (id: number, query: string, kind: 'text' | 'hex' = 'text') =>
  ({ id, query, kind }) as Parameters<typeof groupRawSearches>[0][number]
const grouped = groupRawSearches([
  search(5, 'Alpha'),
  search(4, 'beta'),
  search(3, 'alpha'),
  search(2, 'ALPHA', 'hex'),
  search(1, 'Alpha'),
])
assert.deepEqual(
  grouped.map((g) => g.map((s) => s.id)),
  [[5, 3, 1], [4], [2]],
)

// Thunderbird's calendar artefacts sit under Thunderbird's profiles.
assert.equal(isMailArtifact('thunderbird.calendar'), true)
assert.equal(mailArtifactClient('thunderbird.tasks'), 'thunderbird')
assert.equal(mailArtifactClient('windows_mail.calendar'), 'windows_mail')
assert.equal(mailArtifactClient('thunderbirdish'), null)
assert.equal(mailArtifactClient('shellbags'), null)

// The tags column's filter is the tags to keep, apart from the others'.
const tagList = [1, 2, 3].map((id) => ({ id, name: `t${id}`, color: '#000' }))
assert.deepEqual(tagIdsOfFilter(undefined, tagList), [])
assert.deepEqual(tagIdsOfFilter({ kind: 'set', excluded: [] }, tagList), [])
assert.deepEqual(tagIdsOfFilter({ kind: 'set', excluded: ['2'] }, tagList), [1, 3])
assert.deepEqual(tagIdsOfFilter({ kind: 'set', excluded: ['1', '2', '3'] }, tagList), [-1])
assert.deepEqual(tagIdsOfFilter({ kind: 'set', excluded: [], included: ['2'] }, tagList), [2])
assert.deepEqual(tagIdsOfFilter({ kind: 'set', excluded: [], included: [] }, tagList), [-1])
const split = splitTagFilter(
  { tags: { kind: 'set', excluded: ['1'] }, subject: { kind: 'text', text: 'x' }, from: undefined },
  tagList,
)
assert.deepEqual(split.tags, [2, 3])
assert.deepEqual(split.columns, [{ column: 'subject', kind: 'text', text: 'x' }])

// The thumbnail grid: columns, keyboard moves, windowing.
const { w: TILE_W, h: TILE_H } = tileSize(PIC_DEFAULT)
assert.deepEqual([TILE_W, TILE_H], [148, 150])
assert.equal(columnsFor(0, TILE_W), 1)
assert.equal(columnsFor(TILE_W * 5 + 3, TILE_W), 5)
assert.equal(columnsFor(TILE_W * 5 + 3, tileSize(PIC_MIN).w) > 5, true) // smaller tiles, more columns
assert.equal(clampPic(5), PIC_MIN)
assert.equal(clampPic(9999), PIC_MAX)
assert.equal(clampPic(Number.NaN), PIC_DEFAULT)
assert.equal(clampPic(100.4), 100)
assert.equal(gridTarget('ArrowRight', 3, 10, 4, 3), 4)
assert.equal(gridTarget('ArrowDown', 3, 10, 4, 3), 7)
assert.equal(gridTarget('ArrowDown', 8, 10, 4, 3), 9) // clamped to the last tile
assert.equal(gridTarget('ArrowUp', 1, 10, 4, 3), 0)
assert.equal(gridTarget('PageDown', 0, 100, 4, 3), 12)
assert.equal(gridTarget('End', 0, 10, 4, 3), 9)
assert.equal(gridTarget('ArrowDown', -1, 10, 4, 3), 0)
assert.equal(gridTarget('ArrowUp', -1, 10, 4, 3), 9)
assert.equal(gridTarget('a', 2, 10, 4, 3), null)
assert.equal(gridTarget('Home', 5, 0, 4, 3), null)
assert.deepEqual(visibleRows(0, TILE_H * 3, 100, TILE_H), [0, 4])
assert.deepEqual(visibleRows(TILE_H * 10, TILE_H * 3, 100, TILE_H), [9, 14])
assert.deepEqual(visibleRows(TILE_H * 500, TILE_H * 3, 20, TILE_H), [20, 20]) // scrolled past a shrunk list

// Perceptual hashes: the algorithms, their thresholds and what a window keeps.
assert.equal(isPerceptual('PDQ') && isPerceptual('aHash') && !isPerceptual('SHA-1'), true)
assert.equal(perceptualBits('PDQ'), 256)
assert.equal(perceptualBits('dHash'), 64)
assert.equal(defaultThreshold('PDQ'), 31)
assert.equal(defaultThreshold('pHash'), 10)
assert.equal(clampThreshold('dHash', 99), 64)
assert.equal(clampThreshold('PDQ', -3), 0)
assert.equal(clampThreshold('PDQ', Number.NaN), 31)
assert.equal(clampQuality(150), 100)
assert.equal(clampMinSide(-1), 0)
assert.equal(clampMinSide(99999), 4096)
// A hash typed by hand: hex of the algorithm's own length.
assert.equal(isDigest('PDQ', '0f'.repeat(32)), true)
assert.equal(isDigest('PDQ', '0f'.repeat(8)), false)
assert.equal(isDigest('aHash', '0f'.repeat(8)), true)
// What was kept is made valid again, whatever is found in storage.
assert.deepEqual(normalizeParams(null), DEFAULT_PARAMS)
assert.deepEqual(
  normalizeParams({ algorithms: ['aHash', 'nope', 'PDQ'], frames: 4, minSide: 99999, videos: 'x' }),
  { ...DEFAULT_PARAMS, algorithms: ['PDQ', 'aHash'], minSide: 4096 },
)
assert.deepEqual(thresholdsFor(['PDQ', 'dHash'], { thresholds: { dHash: 4 }, minQuality: 50 }), {
  PDQ: 31,
  dHash: 4,
})
// The recursive view's compact rows: the Recycle Bin's original name is read
// from the string pool, absent otherwise.
{
  const row = (name: number, original: number | null): any => [
    name, 0, 0, 1, null, null, null, 'a', 1, null, null, null, null, null, original,
  ]
  const listing = decodeRecursiveListing({
    complete: true,
    strings: ['$RAB.txt', 'notes.txt', 'plain.txt'],
    dirs: [[0, '']],
    types: [],
    attributeSets: [],
    matchSets: [],
    rows: [row(0, 1), row(2, null)],
  })
  assert.equal(listing.entries[0].originalName, 'notes.txt')
  assert.equal(listing.entries[1].originalName, undefined)
}

// A locked encrypted volume is told by its refusal; any other error is not one.
assert.equal(
  isLockedVolumeError("APFS container error: volume APFS chiffré : aucun des 2 secrets du cas ne l'ouvre."),
  true,
)
assert.equal(isLockedVolumeError('APFS container error: no NXSB magic'), false)

// "Messageries": which part of the node is the active one, and what tells
// conversations of the same name apart.
assert.equal(sameMessengerScope({ kind: 'all' }, { kind: 'all' }), true)
assert.equal(sameMessengerScope({ kind: 'chats', account: 1 }, { kind: 'chats', account: 1 }), true)
assert.equal(sameMessengerScope({ kind: 'chats', account: 1 }, { kind: 'statuses', account: 1 }), false)
assert.equal(sameMessengerScope({ kind: 'chats', account: 1 }, { kind: 'chats', account: 2 }), false)
assert.equal(sameMessengerScope({ kind: 'chat', id: 4 }, { kind: 'chat', id: 4 }), true)
assert.equal(sameMessengerScope({ kind: 'chat', id: 4 }, { kind: 'chat', id: 5 }), false)
assert.equal(sameMessengerScope(undefined, { kind: 'all' }), false)
assert.equal(sameMessengerScope({ kind: 'all' }, { kind: 'account', account: 1 }), false)
assert.equal(sameMessengerScope({ kind: 'files', app: 'whatsapp' }, { kind: 'files', app: 'whatsapp' }), true)
assert.equal(sameMessengerScope({ kind: 'files', app: 'whatsapp' }, { kind: 'files', app: 'signal' }), false)
assert.equal(sameMessengerScope({ kind: 'info', account: 1 }, { kind: 'media', account: 1 }), false)
assert.equal(isStatusChat({ kind: 'status' }), true)
assert.equal(isStatusChat({ kind: 'direct' }), false)
assert.equal(chatNumber({ key: '33600000004@s.whatsapp.net', kind: 'direct' }), '+33600000004')
assert.equal(chatNumber({ key: '33600000004@status', kind: 'status' }), null)
assert.equal(chatNumber({ key: '120363@g.us', kind: 'group' }), null)
assert.equal(chatNumber({ key: '33600000003@lid', kind: 'direct' }), null)
assert.equal(messengerChatIcon('group'), 'network')
assert.equal(messengerChatIcon('direct'), 'profile')
// Three copies of one database in a volume are told apart by the folder they are in.
const copy = (path: string) => ({
  sourceName: 'Données',
  databases: [{ fileId: 1, sourceId: 1, path, address: null, size: null }],
})
assert.equal(
  accountLabel(copy('/Users/camille/Library/Group Containers/g.net.whatsapp/ChatStorage.sqlite'), false),
  '/Users/camille',
)
assert.equal(
  accountLabel(copy('/Volumes/mac/Users/Users/camille/Library/Group Containers/g/ChatStorage.sqlite'), true),
  'Données — /Volumes/mac/Users/Users/camille',
)
assert.equal(accountLabel(copy('/data/ChatStorage.sqlite'), false), '/data')
assert.equal(accountLabel({ sourceName: 'Snap', databases: [] }, false), 'Snap')
assert.equal(differentSources([{ sourceId: 1 }, { sourceId: 1 }]), false)
assert.equal(differentSources([{ sourceId: 1 }, { sourceId: 2 }]), true)

// A message whose miniature the case kept asks for no decode of its file.
{
  const m = { kind: 'image', file: { fileId: 7 }, thumb: null, thumbDataUrl: null }
  assert.equal(pictureFile(m as never)?.fileId, 7)
  assert.equal(pictureFile({ ...m, thumbDataUrl: 'data:image/jpeg;base64,' } as never), null)
}

// "Exporter la liste…": escaping, indentation, splitting, dates.
{
  const table = {
    headers: ['Nom', 'Taille'],
    ids: ['name', 'size'],
    rows: [['a\tb\n"<c>"', '1'], ['d', '2'], ['e\ud800', '3']],
    depths: [0, 1, 0],
    nameColumn: 0,
    title: 'T & <U>',
  }
  const [tsv] = renderExport('tsv', table, { header: true, splitRows: 0 })
  // A text of several lines stays whole in its cell, quoted; the others are bare.
  assert.equal(tsv, '\uFEFFNom\tTaille\r\n"a\tb\n""<c>"""\t1\r\n    d\t2\r\ne\uFFFD\t3\r\n')
  const [html] = renderExport('html', table, { header: true, splitRows: 0 })
  assert.ok(html.includes('>a\tb\n&quot;&lt;c&gt;&quot;</td>'))
  assert.ok(html.includes('padding-left:1.5em">d</td>'))
  // A file's look is a style sheet (not repeated in every cell); the clipboard's is inline.
  assert.ok(html.includes('<td>e\uFFFD</td>'))
  assert.ok(html.includes('<style>'))
  assert.ok(clipboardContent('html', table, true).html?.includes('<td style="border:'))
  const clip = clipboardContent('html', table, true)
  assert.ok(clip.html?.startsWith('<table'))
  assert.ok(!clip.html?.includes('<html'))
  assert.equal(clip.text.startsWith('\uFEFF'), false)
  assert.ok(clip.text.startsWith('Nom\tTaille'))
  assert.equal(clipboardContent('tsv', table, true).html, null)
  assert.ok(html.includes('<title>T &amp; &lt;U&gt;</title>'))
  const [xml] = renderExport('xml', table, { header: true, splitRows: 0 })
  assert.ok(xml.includes('<item depth="1"><name>d</name><size>2</size></item>'))
  assert.ok(xml.includes('title="T &amp; &lt;U&gt;"'))
  // A name is never a formula; the comma and the quotes stay in their cell.
  const cells = { ...table, rows: [['=cmd|x', '-3'], ['a,"b"\nc', '+x']], depths: [0, 0] }
  assert.equal(
    renderExport('csv', cells, { header: true, splitRows: 0 })[0],
    '\uFEFF"Nom","Taille"\r\n"\'=cmd|x","-3"\r\n"a,""b""\nc","\'+x"\r\n',
  )
  assert.equal(
    renderExport('tsv', { ...cells, rows: [...cells.rows, ['"q" z', 'a "b"']], depths: [1, 0, 0] }, { header: false, splitRows: 0 })[0],
    '\uFEFF    \'=cmd|x\t-3\r\n"a,""b""\nc"\t\'+x\r\n"""q"" z"\ta "b"\r\n',
  )
  const json = JSON.parse(renderExport('json', { ...cells, manifest: { zone: 'UTC' } }, { header: true, splitRows: 0 })[0])
  assert.deepEqual(json, {
    title: 'T & <U>',
    manifest: { zone: 'UTC' },
    columns: { name: 'Nom', size: 'Taille' },
    rows: [{ name: '=cmd|x', size: '-3' }, { name: 'a,"b"\nc', size: '+x' }],
    complete: true,
  })
  // Written in several chunks, then cut short: not a JSON file.
  const written: string[] = []
  const sink = {
    begin: async (): Promise<[number, string]> => [1, 'f'],
    append: async (_: number, s: string) => void written.push(s),
    finish: async () => {},
  }
  const many = memoryRows(Array.from({ length: 2500 }, (_, i) => i), (e) => String(e), 2, () => 0)
  const job = { format: 'json' as const, layout: table, rows: many, header: true, splitRows: 0, sink, progress: () => {} }
  await writeExport({ ...job, cancelled: () => false })
  assert.equal(JSON.parse(written.join('')).rows.length, 2500)
  written.length = 0
  let asked = 0
  assert.equal((await writeExport({ ...job, cancelled: () => ++asked > 1 })).interrupted, true)
  assert.throws(() => JSON.parse(written.join('')))
  // Split: the header again in each part, nothing lost, an empty list still a file.
  const parts = renderExport('tsv', table, { header: true, splitRows: 2 })
  assert.equal(parts.length, 2)
  assert.ok(parts.every((p) => p.startsWith('\uFEFFNom')))
  assert.equal(renderExport('tsv', { ...table, rows: [], depths: [] }, { header: false, splitRows: 0 }).length, 1)
  assert.equal(wellFormed('a\ud83d\ude00\udc00'), 'a\ud83d\ude00\uFFFD')
  assert.equal(isoDate('2024-01-02 03:04:05', 'utc'), '2024-01-02T03:04:05Z')
  assert.equal(isoDate('2024-01-02 03:04:05', 'local'), '2024-01-02T03:04:05')
  assert.equal(isoDate(null, 'utc'), '')
}

// The export's settings: what is saved is read back, what is no longer there dropped.
{
  const all = ['name', 'size', 'hash2'] as const
  // No storage in Node: the defaults, in the list's order.
  const s = loadExportSettings('k', all, ['size', 'name'])
  assert.deepEqual(s.columns, ['name', 'size'])
  assert.equal(s.format, 'tsv')
  assert.equal(s.splitRows, 0)
  // What was chosen before the common columns had their prefix, unless the artefact has its own of that name.
  const kept = loadExportSettings('k', ['event_id', 'row.user', 'row.source'], ['event_id', 'user', 'source'])
  assert.deepEqual(kept.columns, ['event_id', 'row.user', 'row.source'])
  assert.deepEqual(loadExportSettings('k', ['source', 'row.source'], ['source']).columns, ['source'])
  assert.equal(formerColumnId('row.origin', ['level', 'row.origin']), 'origin')
  const layout = buildLayout({ columns: ['name', 'size'], label: (id) => id.toUpperCase(), title: 'x' })
  assert.deepEqual(layout.headers, ['NAME', 'SIZE'])
  assert.equal(layout.nameColumn, 0)
  assert.equal(isoDate('2024-01-02T03:04:05Z', 'utc'), '2024-01-02T03:04:05Z')
}

// A clipboard is given only so much text: what is too heavy is refused before it is all read.
{
  const long = 'x'.repeat(1_000_000)
  let reads = 0
  const heavy = { count: 200_000, read: async () => (reads++, { rows: Array.from({ length: 10 }, () => [long]), depths: Array(10).fill(0) }) }
  assert.equal(await readAll(heavy, 'tsv'), null)
  assert.equal(reads, 7)
  const held = memoryRows(Array(65).fill(long), (e) => e, 1, () => 0)
  assert.equal(await readAll(held, 'tsv'), null)
  assert.equal((await readAll(memoryRows(['a', 'b'], (e) => e, 1, () => 0), 'html'))?.rows.length, 2)
  assert.ok(clipboardWeight('html', [['a']]) > clipboardWeight('tsv', [['a']]))
}

// A list is written a page at a time, split into files, interruptible.
{
  const layout = buildLayout({ columns: ['name'], label: (id) => id, title: 't' })
  const rows = memoryRows(Array.from({ length: 2500 }, (_, i) => `r${i}`), (e) => e, 1, () => 0)
  const files = new Map<number, string>()
  const closed: [number, number][] = []
  const sink = {
    begin: async (index: number, parts: number): Promise<[number, string]> => {
      files.set(index, '')
      assert.ok(parts >= 1)
      return [index, `file${index}`]
    },
    append: async (h: number, text: string) => void files.set(h, files.get(h)! + text),
    finish: async (h: number, n: number) => void closed.push([h, n]),
  }
  const out = await writeExport({
    format: 'tsv', layout, rows, header: true, splitRows: 2000, sink,
    progress: () => {}, cancelled: () => false,
  })
  assert.deepEqual(out, { files: ['file0', 'file1'], interrupted: false })
  assert.equal(files.get(0)!.split('\r\n').length, 2000 + 2) // header + rows + the empty tail
  assert.equal(files.get(1)!.split('\r\n').length, 500 + 2)
  assert.ok(files.get(1)!.startsWith('\uFEFFname\r\nr2000\r\n'))
  // Interrupted after the first page: the file is closed as it stands.
  files.clear()
  let asked = 0
  const cut = await writeExport({
    format: 'xml', layout, rows, header: true, splitRows: 0, sink,
    progress: () => {}, cancelled: () => ++asked > 1,
  })
  assert.equal(cut.interrupted, true)
  assert.equal(cut.files.length, 1)
  assert.ok(!files.get(0)!.endsWith('</list>\n'))
  // The list fails in the second file: both are told, each closed once, and why.
  closed.length = 0
  const failing = {
    count: rows.count,
    read: (at: number, n: number) => (at < 2000 ? rows.read(at, n) : Promise.reject(new Error('gone'))),
  }
  const args = { format: 'tsv' as const, layout, header: true, progress: () => {}, cancelled: () => false }
  const half = await writeExport({ ...args, rows: failing, splitRows: 2000, sink })
  assert.deepEqual([half.files, half.interrupted, String(half.error)], [['file0', 'file1'], true, 'Error: gone'])
  assert.deepEqual(closed, [[0, 2000], [1, 0]])
  // Nothing on the disk: the failure is the caller's.
  const full = { ...sink, begin: () => Promise.reject(new Error('full')) }
  await assert.rejects(writeExport({ ...args, rows, splitRows: 0, sink: full }), /full/)
  // An empty list still makes one file with its start and end.
  files.clear()
  const none = memoryRows([] as string[], (e) => e, 1, () => 0)
  const empty = await writeExport({
    format: 'html', layout, rows: none, header: true, splitRows: 0, sink,
    progress: () => {}, cancelled: () => false,
  })
  assert.equal(empty.files.length, 1)
  assert.ok(files.get(0)!.includes('</tbody></table>'))
}

// A selection of rows by position: intervals, never one entry per row.
{
  assert.deepEqual(sel.span(5, 2), [[2, 6]])
  assert.equal(sel.count(sel.all(1_000_000)), 1_000_000)
  assert.equal(sel.has(sel.single(3), 3), true)
  assert.equal(sel.has(sel.single(3), 4), false)
  // Toggle adds, merges touching intervals, and splits one it takes a row out of.
  let r = sel.toggle(sel.toggle(sel.single(1), 5), 2)
  assert.deepEqual(r, [[1, 3], [5, 6]])
  r = sel.toggle(r, 4)
  r = sel.toggle(r, 3)
  assert.deepEqual(r, [[1, 6]])
  assert.deepEqual(sel.toggle(r, 3), [[1, 3], [4, 6]])
  assert.deepEqual(sel.toggle(sel.single(7), 7), [])
  // Reading: in table order, `limit` at a time, across intervals.
  const fetched: [number, number][] = []
  const read = async (from: number, n: number) => {
    fetched.push([from, n])
    return Array.from({ length: n }, (_, i) => from + i)
  }
  const ranges: sel.Ranges = [[2, 5], [10, 12]]
  assert.deepEqual(await sel.readRanges(ranges, 0, 100, read), [2, 3, 4, 10, 11])
  assert.deepEqual(await sel.readRanges(ranges, 2, 2, read), [4, 10])
  assert.deepEqual(await sel.readRanges(ranges, 4, 5, read), [11])
  assert.deepEqual(await sel.readRanges(ranges, 5, 5, read), [])
  assert.deepEqual(fetched.slice(0, 2), [[2, 3], [10, 2]])
}

// A disk's identifier made from a clock and a network card (version 1).
assert.deepEqual(uuidV1('896E5812-2D0C-11EA-9234-001A2B3C4D5E'), {
  created: '2020-01-02 03:04:05.678901',
  node: '00:1A:2B:3C:4D:5E',
  randomNode: false,
})
assert.equal(uuidV1('00000001-0000-4000-8000-000000000001'), null) // version 4
assert.equal(uuidV1('not a uuid'), null)
assert.equal(uuidV1('896E5812-2D0C-11EA-9234-011A2B3C4D5E')?.randomNode, true)

// The Timeline's windows, axis and ticks.
{
  const paris = 'Europe/Paris'
  const at = (s: string) => Date.parse(`${s}Z`) / 1000
  assert.equal(tl.wall(at('2026-07-01T10:00:00'), paris), '2026-07-01 12:00:00')
  assert.equal(tl.wall(at('2026-07-01T10:00:00'), null), '2026-07-01 10:00:00')
  assert.equal(tl.fromWall('2026-07-01T12:00', paris), at('2026-07-01T10:00:00'))
  assert.equal(tl.fromWall('2026-01-01 12:00:05', paris), at('2026-01-01T11:00:05'))
  assert.equal(tl.fromWall('2026-10-25 02:30:00', paris), at('2026-10-25T00:30:00'))
  assert.equal(tl.fromWall('2026-10-25 03:00:00', paris), at('2026-10-25T02:00:00'))
  assert.equal(tl.fromWall('2026-03-29 03:00:00', paris), at('2026-03-29T01:00:00'))
  assert.equal(tl.fromWall('hier', paris), null)
  // A day whose midnight never was, or that never was at all: each one is after the one before.
  for (const [zone, from] of [
    ['Africa/Cairo', '2026-04-20'],
    ['Asia/Beirut', '2026-03-25'],
    ['America/Santiago', '2026-09-01'],
    ['America/Havana', '2026-03-05'],
    ['Pacific/Apia', '2011-12-27'],
  ]) {
    const days = Array.from({ length: 9 }, (_, i) => at(`${from}T12:00:00`) + i * 86_400)
    for (const noon of days) {
      const { start, end } = battery.daysAround(noon, 1, zone)
      assert.ok(start <= noon && noon < end && end - start <= 90_000, `${zone} ${noon}`)
    }
    const month = { start: days[0], end: days[0] + 40 * 86_400 }
    const { ticks } = battery.axis(month, zone, 1300, 90)
    assert.ok(ticks.length > 3 && ticks.every((ts, i) => i === 0 || ts > ticks[i - 1]), zone)
  }

  const all = { start: 0, end: 1000 }
  assert.deepEqual(tl.zoom(all, 0.5, all), { start: 250, end: 750 })
  assert.deepEqual(tl.zoom({ start: 250, end: 750 }, 4, all), all)
  assert.deepEqual(tl.zoom({ start: 0, end: 12 }, 0.5, all), { start: 3, end: 13 })
  assert.deepEqual(tl.shift({ start: 0, end: 100 }, 1, all), { start: 50, end: 150 })
  assert.deepEqual(tl.shift({ start: 0, end: 100 }, -1, all), { start: 0, end: 100 })
  assert.deepEqual(tl.lastOf({ start: 0, end: 500 }, 100, all), { start: 400, end: 500 })
  assert.equal(tl.clipSelection({ start: 0, end: 10 }, { start: 10, end: 20 }), null)
  assert.deepEqual(tl.clipSelection({ start: 0, end: 15 }, { start: 10, end: 20 }), { start: 10, end: 15 })

  const bars = [0, 10, 20, 30]
  assert.deepEqual([-5, 0, 9, 10, 29, 30, 99].map((t) => tl.barAt(bars, t)), [0, 0, 0, 1, 2, 2, 2])
  assert.deepEqual(tl.barsWindow(bars, 2, 1, { start: 0, end: 25 }), { start: 10, end: 25 })
  assert.deepEqual([0, 3, 5, 11, 41, 100].map(tl.niceMax), [4, 4, 5, 20, 50, 100])
  // Labels: midnights of Paris, whatever the first bar; one in two when tight.
  const midnight = tl.fromWall('2026-09-05 00:00:00', paris)!
  const six = Array.from({ length: 13 }, (_, i) => midnight - 21_600 + i * 21_600)
  assert.deepEqual(tl.labelled(six, 'hour6', paris, 400, 100), [1, 5, 9])
  assert.deepEqual(tl.labelled(six, 'hour6', paris, 200, 100), [1, 9])
  assert.deepEqual(tl.labelled([0, 1, 2, 3, 4], 'month', null, 200, 100), [0, 2])

  assert.equal(tl.toggle([1, 2, 3], new Set([1, 2]), [3]), null)
  assert.deepEqual(tl.toggle([1, 2, 3], null, [1, 2]), new Set([3]))
  assert.deepEqual(tl.toggle([1, 2], null, [1, 2]), new Set())
  // Marks 12 px apart at least; the simultaneous ones are one, counted.
  assert.deepEqual(
    tl.clusters([{ x: 40 }, { x: 10 }, { x: 10 }, { x: 21 }], 12).map((c) => [c.x, c.items.length]),
    [[15.5, 3], [40, 1]],
  )
  const marks = tl.clusters(Array.from({ length: 60 }, (_, i) => ({ x: (i * i * 7) % 500 })), 24)
  assert.ok(marks.every((m, i) => i === 0 || m.x - marks[i - 1].x >= 24))
  assert.equal(marks.reduce((n, m) => n + m.items.length, 0), 60)
  assert.equal(tl.tickState(null, [1]), 'all')
  assert.equal(tl.tickState(new Set([1]), [1, 2]), 'some')
  assert.equal(tl.tickState(new Set(), [1]), 'none')
  // A saved chronology comes back as it was; one that can't be read whole is not
  // shown with fewer filters.
  const view = {
    window: { start: 5, end: 9 },
    selection: null,
    unit: 'auto',
    zone: 'case',
    sources: new Set([3, 1]),
    types: null,
    users: new Set<string>(),
    mode: 'lanes' as const,
    laneBy: 'source' as const,
    text: ' x ',
    tags: [2],
    desc: false,
  }
  const kept = JSON.stringify(tl.configOf(view, 4))
  const back = tl.shownOf(kept)!
  assert.deepEqual([back.sources, back.types, back.users, back.revision], [new Set([1, 3]), null, new Set(), 4])
  assert.ok(tl.sameConfig({ ...view, sources: new Set([1, 3]) }, kept))
  assert.ok(!tl.sameConfig({ ...view, users: null }, kept))
  assert.ok(!tl.sameConfig({ ...view, desc: true }, kept))
  for (const broken of ['', 'null', '{}', kept.replace('"version":1', '"version":2'), kept.replace('[1,3]', '["1"]')])
    assert.equal(tl.shownOf(broken), null)
  const facets = tl.facetCounts(
    [
      { sourceId: 1, eventType: 'a', user: 'u', count: 5 },
      { sourceId: 1, eventType: 'b', user: 'u', count: 2 },
      { sourceId: 2, eventType: 'a', user: '', count: 1 },
    ],
    new Set([1]),
    new Set(['a']),
  )
  assert.deepEqual([...facets.bySource], [[1, 5], [2, 1]])
  assert.deepEqual([...facets.byType], [['a', 5], ['b', 2]])
  assert.equal(facets.total, 5)

  const row = (raw: string, precision: string, local = false) => ({
    utc: at('2026-07-01T10:00:00'),
    key: { local },
    raw,
    precision,
  })
  assert.equal(tl.eventDate(row('2026-07-01 10:00:00.1234567', 'fraction'), paris), '2026-07-01 12:00:00.1234567')
  assert.equal(tl.eventDate(row('2026-07-01 12:00:00', 'second', true), paris), '2026-07-01 12:00:00 LT')
  assert.equal(tl.eventDate(row('2026-07-01', 'day', true), paris), '2026-07-01')
}

// A phone's battery: what its chart draws.
{
  assert.deepEqual(
    ['/A/private/var/mobile/x', '/A/data/data/x', '/data/system/x', '/B/splash2/x', '/x', null].map(battery.phoneFolder),
    ['/A/', '/A/', '/', '/B/', '', ''],
  )
  const at = (text: string) => Date.parse(text.replace(' ', 'T') + 'Z') / 1000
  const paris = 'Europe/Paris'
  const chart = (part: Partial<BatteryChart>): BatteryChart => ({
    levels: [],
    restarts: [],
    charges: [],
    locks: [],
    power: [],
    loose: [],
    ...part,
  })

  // Whole days of the zone; the one the clocks change has 25 hours.
  assert.deepEqual(battery.daysAround(at('2026-07-01 22:30:00'), 1, paris), {
    start: at('2026-07-01 22:00:00'),
    end: at('2026-07-02 22:00:00'),
  })
  const long = battery.daysAround(at('2026-10-25 12:00:00'), 1, paris)
  assert.equal(long.end - long.start, 25 * 3600)
  assert.deepEqual(battery.daysAround(at('2026-07-10 12:00:00'), 7, null), {
    start: at('2026-07-07 00:00:00'),
    end: at('2026-07-14 00:00:00'),
  })
  // Another row: the same window while it holds it, else as wide a one around it.
  assert.deepEqual(battery.following({ start: 100, end: 200 }, 150), { start: 100, end: 200 })
  assert.deepEqual(battery.following({ start: 100, end: 200 }, 200), { start: 150, end: 250 })

  assert.deepEqual([-1, 0, 1, 1, 2], [0, 1, 2, 3, 9].map((ts) => battery.lastAt([[1, 0], [2, 0], [4, 0]], ts)))

  // The axis: every two hours of the local day, whatever the change of time; the day that begins.
  const axis = battery.axis({ start: long.start, end: long.end + 3600 }, paris, 1300, 90)
  assert.equal(axis.step, 7200)
  assert.deepEqual(
    axis.ticks.slice(0, 3).map((ts) => tl.wall(ts, paris)),
    // 02:00 comes twice that night.
    ['2026-10-25 00:00:00', '2026-10-25 02:00:00', '2026-10-25 02:00:00'],
  )
  assert.deepEqual(axis.dates, [long.end])
  const month = battery.axis({ start: at('2026-06-20 00:00:00'), end: at('2026-08-10 00:00:00') }, null, 800, 58)
  assert.deepEqual([month.days, month.step], [false, 7 * 86_400])
  assert.deepEqual(month.dates, [at('2026-07-01 00:00:00'), at('2026-08-01 00:00:00')])

  // Unlocked at 100, off at some time after 150, started at 900: never said unlocked until 900.
  // The stop at 2000 is known.
  const phone = chart({
    levels: [[90, 50], [150, 49], [950, 20], [1500, 19]],
    restarts: [950],
    locks: [[100, true], [1000, true], [2500, false], [3000, null]],
    power: [[900, 'start'], [2000, 'stop'], [2400, 'start']],
    charges: [
      { start: 80, begun: true, end: 120, seen: 120, supply: 'a' },
      { start: 110, begun: true, end: null, seen: null, supply: 'b' },
    ],
  })
  assert.deepEqual(battery.unlockedSpans(phone), [{ start: 100, end: 150 }, { start: 1000, end: 2000 }])
  assert.deepEqual([...battery.unseenStops(phone)], [900])
  assert.deepEqual(battery.levelLines(phone, { start: 0, end: 5000 }, []), [
    { points: [[90, 50], [150, 49]], gap: false },
    { points: [[150, 49], [950, 20]], gap: true },
    { points: [[950, 20], [1500, 19]], gap: false },
  ])
  // Only what is seen, and what the lines at its edges go to.
  assert.deepEqual(battery.levelLines(phone, { start: 1000, end: 1100 }, []), [
    { points: [[950, 20], [1500, 19]], gap: false },
  ])
  const moment = (ts: number) => battery.momentAt(phone, ts)
  assert.deepEqual([moment(130).level, moment(130).gap, moment(130).lock], [[90, 50], null, [100, true]])
  // Nobody knows whether it was still on, then.
  assert.deepEqual([moment(500).gap, moment(500).lock], [{ from: 150, to: 950, off: true }, null])
  assert.deepEqual([moment(115).charge?.supply, moment(85).charge?.supply, moment(10).charge], ['b', 'a', null])
  assert.deepEqual([moment(2600).lock, moment(2450).lock], [[2500, false], null])
  // Unplugged, it charges no more.
  assert.equal(moment(120).charge?.supply, 'b')
  assert.equal(battery.momentAt({ ...phone, charges: phone.charges.slice(0, 1) }, 120).charge, null)
  // An Android phone went off at 200 at the earliest, was on at 400, then started before 900:
  // after 200, nobody knows how its lock was.
  const loose = chart({
    levels: [[0, 96], [400, 97], [900, 100], [1800, 100]],
    restarts: [900],
    locks: [[100, true], [1290, false]],
    power: [[200, 'stop'], [900, 'start']],
  })
  assert.deepEqual(battery.levelLines(loose, { start: 0, end: 2000 }, []).map((l) => [l.points[0][0], l.gap]), [
    [0, false],
    [400, true],
    [900, false],
  ])
  const lock = (ts: number) => battery.momentAt(loose, ts).lock?.[0]
  assert.deepEqual([lock(150), lock(300), lock(500), lock(1500)], [100, undefined, undefined, 1290])
  assert.deepEqual(battery.unlockedSpans(loose), [{ start: 100, end: 200 }])
  // Its stop unseen, it was on until the last level before the start, and not at the start itself.
  assert.deepEqual(battery.unlockedSpans({ ...loose, power: [[900, 'start']] }), [{ start: 100, end: 400 }])
  // Two points lost in more than an hour, and nothing written: not known. One point is; so is a
  // level that stays.
  const holed = chart({ levels: [[0, 50], [4000, 48], [9000, 47], [90_000, 47]], locks: [[10, true]] })
  assert.deepEqual(battery.levelLines(holed, { start: 0, end: 99_000 }, []).map((l) => [l.points.length, l.gap]), [
    [1, false],
    [2, true],
    [3, false],
  ])
  assert.deepEqual(battery.momentAt(holed, 2000), { level: [0, 50], gap: { from: 0, to: 4000, off: false }, charge: null, lock: null })
  assert.equal(battery.momentAt(holed, 5000).gap, null)
  // One whose end is not known goes on for as long as it was seen, not until the next ones.
  const cut = chart({ charges: [{ start: 100, begun: false, end: null, seen: 200, supply: 'c' }] })
  assert.deepEqual([150, 200, 201].map((ts) => battery.momentAt(cut, ts).charge?.supply), ['c', 'c', undefined])

  // Put right, the clock went over 1000 to 1500: hours that never were. Not those a clock lost
  // at start goes over, where the phone has a past.
  const doubt = (end: number, correction: number | null) => ({ sourceId: 1, start: 0, end, correction, twice: null })
  const leap = chart({ levels: [[900, 34], [1500, 33], [1600, 32]], locks: [[950, true], [1550, false]] })
  const skipped = battery.skippedHours(leap, [doubt(1000, 500), doubt(10, 940), doubt(1200, null), doubt(1520, -20)])
  assert.deepEqual(skipped, [{ start: 1000, end: 1500 }])
  assert.deepEqual(battery.levelLines(leap, { start: 0, end: 2000 }, skipped).map((l) => [l.points.length, l.gap]), [
    [1, false],
    [2, false],
  ])
  assert.deepEqual(battery.outside(battery.unlockedSpans(leap), skipped), [
    { start: 950, end: 1000 },
    { start: 1500, end: 1550 },
  ])
}

// What the application says itself is shown without "Error: ".
assert.equal(String(new Told('a message')), 'a message')

console.log('ui utils: ok')
