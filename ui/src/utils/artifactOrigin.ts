import type { TFunction } from 'i18next'
import { isBrowserArtifact } from './browserArtifacts.ts'
import { isAndroidArtifact } from './androidArtifacts.ts'
import { isLinuxArtifact } from './linuxArtifacts.ts'
import { isMemoryArtifact } from './memoryArtifacts.ts'
import { isIosArtifact } from './iosArtifacts.ts'
import { isMacosArtifact } from './macosArtifacts.ts'
import { isMailArtifact } from './mailArtifacts.ts'
import { isMessengerArtifact } from './messengerArtifacts.ts'
import { isDvrArtifact } from './dvrArtifacts.ts'

// Which treatment an artefact's kind comes from: the browsers', Mail's (Windows
// 10's Mail app, Thunderbird's calendar) or "Artefacts Windows…".
export function artifactOriginGroup(
  kind: string | null,
): 'android' | 'browsers' | 'ios' | 'linux' | 'macos' | 'mail' | 'memory' | 'messenger' | 'dvr' | 'windows' {
  if (kind && isBrowserArtifact(kind)) return 'browsers'
  if (kind && isMacosArtifact(kind)) return 'macos'
  if (kind && isIosArtifact(kind)) return 'ios'
  if (kind && isAndroidArtifact(kind)) return 'android'
  if (kind && isLinuxArtifact(kind)) return 'linux'
  if (kind && isMemoryArtifact(kind)) return 'memory'
  if (kind && isMailArtifact(kind)) return 'mail'
  if (kind && isMessengerArtifact(kind)) return 'messenger'
  if (kind && isDvrArtifact(kind)) return 'dvr'
  return 'windows'
}

// "Navigateurs web › Identifiants enregistrés", "Mail › Calendrier", "Artefacts
// Windows › Prefetch": what the "Origine" column of a tag's list says.
export function artifactOriginLabel(t: TFunction, kind: string | null): string {
  const group = {
    browsers: t('artifactFilesList.origins.browsers'),
    android: t('artifactFilesList.origins.android'),
    linux: t('artifactFilesList.origins.linux'),
    memory: t('artifactFilesList.origins.memory'),
    ios: t('artifactFilesList.origins.ios'),
    macos: t('artifactFilesList.origins.macos'),
    mail: t('artifactFilesList.origins.mail'),
    messenger: t('artifactFilesList.origins.messenger'),
    dvr: t('artifactFilesList.origins.dvr'),
    windows: t('artifactFilesList.origins.artifact'),
  }[artifactOriginGroup(kind)]
  return `${group} › ${t(`windowsArtifacts.names.${kind ?? ''}`, kind ?? '')}`
}
