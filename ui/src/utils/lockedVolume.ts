// The refusal of an encrypted volume no secret of the case opens (an APFS one:
// `apfs::is_locked_error`; an iPhone backup: `filesystem::ios_backup`; same
// text; BitLocker and LUKS: `filesystem_commands::LOCKED`): the view then asks for one instead of showing a partition table with
// nothing in it.
export function isLockedVolumeError(message: string): boolean {
  return (
    message.includes('volume APFS chiffré : aucun des') ||
    message.includes('sauvegarde iOS chiffrée : aucun des') ||
    message.includes('ce volume chiffré (BitLocker ou LUKS) est verrouillé')
  )
}

// The refusal of an encrypted disk image (DMG) no password of the case opens
// (`datasource::encrypted_dmg::LOCKED`): adding it asks for the password.
export function isLockedImageError(message: string): boolean {
  return message.includes('image disque (DMG) chiffrée : aucun des')
}
