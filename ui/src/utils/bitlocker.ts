import type { TFunction } from 'i18next'
import type { BitLockerInfo } from '../types/bindings'

// What the case secret's kind is called in "Secrets du cas".
const SECRET_KIND_LABEL = {
  password: 'caseSecretsModal.passwordColumn',
  recovery_key: 'caseSecretsModal.recoveryKeyColumn',
  bek: 'caseSecretsModal.bekColumn',
  clear_key: 'infoPanel.bitlockerClearKey',
} as const

// A BitLocker volume's facts as (label, value) pairs -- what the rows below
// show and what "Copier" in "Propriétés" copies.
export function bitlockerRows(
  info: BitLockerInfo,
  t: TFunction,
  language: string,
): { label: string; value: string }[] {
  const kindLabel = (kind: string) =>
    kind in SECRET_KIND_LABEL ? t(SECRET_KIND_LABEL[kind as keyof typeof SECRET_KIND_LABEL]) : kind
  const unlock = info.unlockedWith
  return [
    { label: t('infoPanel.bitlockerVersion'), value: String(info.version) },
    { label: t('infoPanel.bitlockerEncryptionMethod'), value: info.encryptionMethod },
    { label: t('infoPanel.bitlockerVolumeId'), value: info.volumeIdentifier },
    {
      label: t('infoPanel.bitlockerCreationTime'),
      value: info.creationTime ?? t('infoPanel.unknown'),
    },
    {
      label: t('infoPanel.bitlockerSectorCount'),
      value: `${info.sectorCount.toLocaleString(language)} (${t('infoPanel.bitlockerBytesPerSector', { count: info.bytesPerSector })})`,
    },
    ...info.keyProtectors.map((p, i) => ({
      label: t('infoPanel.bitlockerKeyProtector', { index: i + 1 }),
      value: `${p.protectionType} — ${p.identifier}${p.lastModificationTime ? ` (${p.lastModificationTime})` : ''}`,
    })),
    {
      label: t('infoPanel.bitlockerUnlockedWith'),
      value: unlock
        ? `${kindLabel(unlock.kind)}${unlock.label ? ` : ${unlock.label}` : ''}` +
          (unlock.recordedOn
            ? ` (${t('infoPanel.bitlockerRecordedOn', { date: unlock.recordedOn.slice(0, 19).replace('T', ' ') })})`
            : '')
        : t('infoPanel.bitlockerLocked'),
    },
  ]
}
