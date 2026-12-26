import type { TFunction } from 'i18next'

// A raw `apfs_role` bitfield -> a localized label ("" for no specific role
// or an unrecognized one). APFS role values are single bits; only the
// common ones get a label.
export function apfsRoleLabel(t: TFunction, role: number): string {
  switch (role) {
    case 1:
      return t('apfsRole.system')
    case 2:
      return t('apfsRole.user')
    case 4:
      return t('apfsRole.recovery')
    case 8:
      return t('apfsRole.vm')
    case 16:
      return t('apfsRole.preboot')
    case 32:
      return t('apfsRole.installer')
    case 64:
      return t('apfsRole.data')
    default:
      return ''
  }
}
