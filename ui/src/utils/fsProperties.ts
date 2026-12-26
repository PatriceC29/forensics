import type { TFunction } from 'i18next'
import type { TranslationKey } from '../i18n'
import i18n from '../i18n'
import type { FsCreated, FsInfo, FsPropertyValue, StoredUsagePeriod, TimeBasis, UsageExtremum, UsagePeriod } from '../types/bindings'
import { formatBytes } from './format'
import { formatFsTimestamp } from './fsTime'
import { formatTimestamp } from './timezones'

export interface FsPropertyRow {
  label: string
  value: string
}

// `NotApplicable` rows explain themselves per key (a FAT32 root has no
// fixed capacity, ...); the two dirty-flag rows share one explanation.
const NOT_APPLICABLE_KEY: Record<string, string> = {
  cleanShutdown: 'dirtyFlagsNotApplicable',
  ioErrorFree: 'dirtyFlagsNotApplicable',
}

// How the dates of the volume being described are shown (see `fsTime.ts`).
export interface FsTimeContext {
  basis: TimeBasis
  timeZone: string | null
}

function propertyValue(
  value: FsPropertyValue,
  key: string,
  t: TFunction,
  language: string,
  time: FsTimeContext,
): string {
  const num = (n: number) => n.toLocaleString(language)
  switch (value.type) {
    case 'text':
      return value.value
    case 'timestamp':
      return formatFsTimestamp(value.value, time.basis, time.timeZone)
    case 'number':
      return num(value.value)
    case 'bytes':
      return formatBytes(value.value)
    case 'byteCount':
      return `${t('infoPanel.bytesCount', { count: num(value.value) })} = ${formatBytes(value.value)}`
    case 'bool':
      return value.value ? t('common.yes') : t('common.no')
    case 'ratio':
      return t('fsProperties.freePercent', {
        count: num(value.part),
        percent: value.of > 0 ? Math.round((value.part / value.of) * 100) : 0,
      })
    case 'notApplicable': {
      const na = `fsProperties.${NOT_APPLICABLE_KEY[key] ?? `${key}NotApplicable`}`
      return i18n.exists(na) ? t(na as TranslationKey) : '—'
    }
  }
}

// The field list itself, as plain `{label, value}` strings rather than
// JSX -- shared by `FsProperties`' own rendering and the "Copier" button
// in `FsPropertiesModal` (§8, point 6), so the two can never drift apart.
// The rows are the ones the mounted filesystem module itself lists
// (`FsInfo.properties`): a FAT volume gets its BPB geometry (mirroring
// what X-Ways reports), an APFS one its seal/role/counts, and so on --
// never another format's fields.
export function fsPropertyRows(
  fsInfo: FsInfo,
  t: TFunction,
  language: string,
  timeZone: string | null,
): FsPropertyRow[] {
  const time = { basis: fsInfo.timeBasis, timeZone }
  return [
    { label: t('infoPanel.type'), value: fsInfo.fsType },
    { label: t('fsProperties.label'), value: fsInfo.label ?? '—' },
    ...fsInfo.properties.map((p) => {
      const labelKey = `fsProperties.${p.key}`
      return {
        // An unknown key (a module newer than this catalog) shows itself.
        label: i18n.exists(labelKey) ? t(labelKey as TranslationKey) : p.key,
        value: propertyValue(p.value, p.key, t, language, time),
      }
    }),
  ]
}

// The window's start: an element can be dated before the filesystem existed
// (copied or restored with its original dates -- an ASR image is all of
// that), but the filesystem itself was never in use before its creation, so
// the period starts there. Timestamps are zero-padded big-endian strings,
// which compare correctly as plain strings.
export function usagePeriodBounds(
  period: UsagePeriod,
  created: FsCreated | null,
  volumeBasis: TimeBasis,
): { from: string; fromBasis: TimeBasis; to: string; predatesCreation: boolean } | null {
  if (!period.oldestCreated || !period.newestModified) return null
  const oldest = period.oldestCreated.timestamp
  const predatesCreation = created != null && oldest < created.timestamp
  return {
    from: predatesCreation ? created.timestamp : oldest,
    fromBasis: predatesCreation ? created.basis : volumeBasis,
    to: period.newestModified.timestamp,
    predatesCreation,
  }
}

// "Période d'usage estimée : from → to" (+ the pre-creation note), with each
// end marked like every other date (`LT` / `UTC…`).
export function usagePeriodRangeText(
  bounds: NonNullable<ReturnType<typeof usagePeriodBounds>>,
  time: FsTimeContext,
  t: TFunction,
): string {
  const range = t('fsProperties.usagePeriodRange', {
    from: formatFsTimestamp(bounds.from, bounds.fromBasis, time.timeZone),
    to: formatFsTimestamp(bounds.to, time.basis, time.timeZone),
  })
  return bounds.predatesCreation ? `${range} ${t('fsProperties.usagePeriodPredatesCreation')}` : range
}

// The note on the dates left out for being far in the future (null when none).
export function usagePeriodFarFutureText(
  period: UsagePeriod,
  t: TFunction,
  time: FsTimeContext,
): string | null {
  const far = period.farFuture
  if (!far) return null
  return t('fsProperties.usagePeriodFarFutureNote', {
    n: far.count,
    path: far.latest.path,
    date: formatFsTimestamp(far.latest.timestamp, time.basis, time.timeZone),
  })
}

// "Calculée le … — à l'inventaire / par scan manuel": when and how the
// stored period was found (the instant is UTC, shown in the display timezone).
export function usagePeriodComputedText(
  stored: StoredUsagePeriod,
  t: TFunction,
  language: string,
  timeZone: string | null,
): string {
  return t('fsProperties.usagePeriodComputedOn', {
    date: formatTimestamp(Date.parse(stored.computedOn), language, timeZone),
    origin: t(
      stored.origin === 'inventory'
        ? 'fsProperties.usagePeriodOriginInventory'
        : 'fsProperties.usagePeriodOriginScan',
    ),
  })
}

export function fsCreatedText(created: FsCreated, time: FsTimeContext): string {
  return `${formatFsTimestamp(created.timestamp, created.basis, time.timeZone)} (${created.source})`
}

function extremumLine(
  labelKey: TranslationKey,
  extremum: UsageExtremum | null,
  t: TFunction,
  time: FsTimeContext,
): string {
  const label = t(labelKey)
  if (!extremum) return `${label}: —`
  const size = extremum.isDir ? '—' : formatBytes(extremum.sizeBytes)
  return `${label}: ${extremum.path} (${formatFsTimestamp(extremum.timestamp, time.basis, time.timeZone)}, ${size})`
}

// Plain-text rendering of a scan result -- shared by `FsUsagePeriod`'s own
// table and `FsPropertiesModal`'s "Copier" button, same reasoning as
// `fsPropertyRows` above.
export function usagePeriodCopyLines(
  stored: StoredUsagePeriod | null,
  created: FsCreated | null,
  t: TFunction,
  time: FsTimeContext,
  language: string,
): string[] {
  const period = stored?.period ?? null
  const lines = [t('fsProperties.usagePeriodHeading')]
  if (created) {
    lines.push(`${t('fsProperties.usagePeriodFsCreated')}: ${fsCreatedText(created, time)}`)
  }
  if (!stored || !period) return lines
  lines.push(usagePeriodComputedText(stored, t, language, time.timeZone))
  lines.push(
    extremumLine('fsProperties.usagePeriodOldestCreated', period.oldestCreated, t, time),
    extremumLine('fsProperties.usagePeriodNewestModified', period.newestModified, t, time),
  )
  const bounds = usagePeriodBounds(period, created, time.basis)
  if (bounds) lines.push(usagePeriodRangeText(bounds, time, t))
  const far = usagePeriodFarFutureText(period, t, time)
  if (far) lines.push(far)
  return lines
}
