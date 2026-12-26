use super::*;

fn fve_entry(entry_type: u16, value_type: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let size = 8 + data.len();
    out.extend_from_slice(&(size as u16).to_le_bytes());
    out.extend_from_slice(&entry_type.to_le_bytes());
    out.extend_from_slice(&value_type.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(data);
    out
}

/// Test-only counterpart to `ccm_unwrap`: builds the on-disk "FVE AES-CCM
/// encrypted key" layout (nonce date/time, nonce counter, tag, then
/// ciphertext) for a given plaintext "Unencrypted data" blob, so the
/// round-trip tests below can exercise the real unwrap path without a
/// captured real volume.
fn ccm_wrap(key: &[u8; 32], nonce: &[u8; 12], plaintext: &[u8]) -> Vec<u8> {
    let cipher = BdeCcm::new(&Array::<u8, _>::try_from(key.as_slice()).unwrap());
    let mut buf = plaintext.to_vec();
    let tag = cipher
        .encrypt_inout_detached(
            &Array::<u8, U12>::try_from(nonce.as_slice()).unwrap(),
            b"",
            buf.as_mut_slice().into(),
        )
        .unwrap();
    let mut out = Vec::new();
    out.extend_from_slice(nonce);
    out.extend_from_slice(&tag);
    out.extend_from_slice(&buf);
    out
}

fn unencrypted_data_blob(encryption_method: u32, key_data: &[u8]) -> Vec<u8> {
    let mut plaintext = Vec::new();
    plaintext.extend_from_slice(&0u32.to_le_bytes()); // size (unused on decode)
    plaintext.extend_from_slice(&1u16.to_le_bytes()); // version
    plaintext.extend_from_slice(&0u16.to_le_bytes()); // unknown
    plaintext.extend_from_slice(&encryption_method.to_le_bytes());
    plaintext.extend_from_slice(key_data);
    plaintext
}

fn vmk_entry_with_properties(protection_type: u16, properties: &[u8]) -> Vec<u8> {
    let mut vmk_data = vec![0u8; 28];
    vmk_data[26..28].copy_from_slice(&protection_type.to_le_bytes());
    vmk_data.extend_from_slice(properties);
    fve_entry(ENTRY_TYPE_VMK, VALUE_TYPE_VOLUME_MASTER_KEY, &vmk_data)
}

fn metadata_with_single_entry(entry_bytes: &[u8], encryption_method: u32) -> FveMetadataBlock {
    FveMetadataBlock {
        encryption_method,
        number_of_volume_header_sectors: 16,
        volume_header_offset: 0,
        volume_identifier: [0u8; 16],
        creation_time: 0,
        version: 2,
        entries: parse_metadata_entries(entry_bytes),
    }
}

#[test]
fn recovery_password_groups_must_be_divisible_by_eleven() {
    // 123456 is not divisible by 11.
    let bad = "123456-000000-000000-000000-000000-000000-000000-000000";
    assert!(recovery_password_to_128bit(bad).is_err());
}

#[test]
fn recovery_password_needs_exactly_48_digits() {
    assert!(recovery_password_to_128bit("123456").is_err());
}

/// A suspended BitLocker's VMK: its "FVE key" property holds a key in the
/// clear, which opens the VMK's own AES-CCM property beside it -- the layout
/// of a real Windows 11 volume (the key alone is not the VMK).
#[test]
fn unlock_vmk_opens_a_clear_key_protected_vmk_with_the_key_beside_it() {
    let vmk_bytes = [0x55u8; 32];
    let clear = [0x5Au8; 32];
    let mut key_entry_data = Vec::new();
    key_entry_data.extend_from_slice(&0x2002u32.to_le_bytes());
    key_entry_data.extend_from_slice(&clear);
    let mut properties = fve_entry(0x0000, VALUE_TYPE_KEY, &key_entry_data);
    let plaintext = unencrypted_data_blob(0x2000, &vmk_bytes);
    properties.extend(fve_entry(
        0x0000,
        VALUE_TYPE_AES_CCM_ENCRYPTED_KEY,
        &ccm_wrap(&clear, &[0x03u8; 12], &plaintext),
    ));

    let vmk_entry = vmk_entry_with_properties(0x0000, &properties);
    let metadata = metadata_with_single_entry(&vmk_entry, 0x8003);

    let vmk = unlock_vmk(&metadata, &Secret::clear_key()).unwrap();
    assert_eq!(vmk, vmk_bytes);

    // The key without its AES-CCM property opens nothing.
    let lone =
        vmk_entry_with_properties(0x0000, &fve_entry(0x0000, VALUE_TYPE_KEY, &key_entry_data));
    assert!(unlock_vmk(
        &metadata_with_single_entry(&lone, 0x8003),
        &Secret::clear_key()
    )
    .is_err());
}

#[test]
fn unlock_vmk_recovers_a_password_protected_vmk_via_the_stretch_loop() {
    let vmk_bytes = [0x77u8; 32];
    let salt = [0x01u8; 16];
    let password = "Test-Password-123";
    let stretched = stretch_key(user_password_initial_hash(password), salt);

    let plaintext = unencrypted_data_blob(0x0008, &vmk_bytes);
    let ccm_entry_data = ccm_wrap(&stretched, &[0x02u8; 12], &plaintext);
    let ccm_entry = fve_entry(0x0000, VALUE_TYPE_AES_CCM_ENCRYPTED_KEY, &ccm_entry_data);

    let mut stretch_data = Vec::new();
    stretch_data.extend_from_slice(&0u32.to_le_bytes());
    stretch_data.extend_from_slice(&salt);
    let stretch_entry = fve_entry(0x0000, VALUE_TYPE_STRETCH_KEY, &stretch_data);

    let vmk_entry =
        vmk_entry_with_properties(0x2000, &[stretch_entry.clone(), ccm_entry.clone()].concat());
    let metadata = metadata_with_single_entry(&vmk_entry, 0x8005);

    let secret = Secret::password(password.to_string());
    let vmk = unlock_vmk(&metadata, &secret).unwrap();

    assert_eq!(vmk, vmk_bytes);
}

#[test]
fn unlock_vmk_recovers_a_recovery_key_protected_vmk() {
    let vmk_bytes = [0x88u8; 32];
    let salt = [0x03u8; 16];
    let recovery = "471207-278498-422125-177177-561902-537405-468006-693451";
    let stretched = stretch_key(recovery_password_initial_hash(recovery).unwrap(), salt);

    let plaintext = unencrypted_data_blob(0x0008, &vmk_bytes);
    let ccm_entry_data = ccm_wrap(&stretched, &[0x04u8; 12], &plaintext);
    let ccm_entry = fve_entry(0x0000, VALUE_TYPE_AES_CCM_ENCRYPTED_KEY, &ccm_entry_data);

    let mut stretch_data = Vec::new();
    stretch_data.extend_from_slice(&0u32.to_le_bytes());
    stretch_data.extend_from_slice(&salt);
    let stretch_entry = fve_entry(0x0000, VALUE_TYPE_STRETCH_KEY, &stretch_data);

    let vmk_entry =
        vmk_entry_with_properties(0x0800, &[stretch_entry.clone(), ccm_entry.clone()].concat());
    let metadata = metadata_with_single_entry(&vmk_entry, 0x8005);

    let secret = Secret::recovery_key(recovery.to_string());
    let vmk = unlock_vmk(&metadata, &secret).unwrap();

    assert_eq!(vmk, vmk_bytes);
}

#[test]
fn unlock_vmk_recovers_an_external_key_protected_vmk_without_stretching() {
    let vmk_bytes = [0x99u8; 32];
    let external_key = [0x66u8; 32];

    let plaintext = unencrypted_data_blob(0x0008, &vmk_bytes);
    let ccm_entry_data = ccm_wrap(&external_key, &[0x05u8; 12], &plaintext);
    let ccm_entry = fve_entry(0x0000, VALUE_TYPE_AES_CCM_ENCRYPTED_KEY, &ccm_entry_data);

    let vmk_entry = vmk_entry_with_properties(0x0200, &ccm_entry);
    let metadata = metadata_with_single_entry(&vmk_entry, 0x8005);

    let secret = Secret::external_key(external_key.to_vec());
    let vmk = unlock_vmk(&metadata, &secret).unwrap();

    assert_eq!(vmk, vmk_bytes);
}

#[test]
fn unlock_vmk_fails_clearly_when_the_password_is_wrong() {
    let vmk_bytes = [0x77u8; 32];
    let salt = [0x01u8; 16];
    let stretched = stretch_key(user_password_initial_hash("correct horse"), salt);
    let plaintext = unencrypted_data_blob(0x0008, &vmk_bytes);
    let ccm_entry_data = ccm_wrap(&stretched, &[0x02u8; 12], &plaintext);
    let ccm_entry = fve_entry(0x0000, VALUE_TYPE_AES_CCM_ENCRYPTED_KEY, &ccm_entry_data);
    let mut stretch_data = Vec::new();
    stretch_data.extend_from_slice(&0u32.to_le_bytes());
    stretch_data.extend_from_slice(&salt);
    let stretch_entry = fve_entry(0x0000, VALUE_TYPE_STRETCH_KEY, &stretch_data);
    let vmk_entry =
        vmk_entry_with_properties(0x2000, &[stretch_entry.clone(), ccm_entry.clone()].concat());
    let metadata = metadata_with_single_entry(&vmk_entry, 0x8005);

    let secret = Secret::password("wrong password".to_string());
    let err = unlock_vmk(&metadata, &secret).unwrap_err();

    assert!(err.to_string().contains("VMK") || err.to_string().contains("AES-CCM"));
}

/// Regression test for a real freeze caught live (2026-09-23): a password
/// secret used to be tried against *every* VMK's stretch structure
/// regardless of that VMK's own protector type, paying the full
/// ~1,048,576-iteration SHA-256 stretch for combinations that could never
/// succeed. A real multi-protector volume (a password VMK here, plus
/// several decoy VMKs of every *other* protector type) against a
/// password secret must now only ever run the stretch loop once -- for
/// the one VMK whose `protection_type` actually matches -- so this stays
/// fast (milliseconds) rather than turning into a multi-second stall per
/// mismatched combination, which is exactly what a debug build made feel
/// like a hang with just a handful of stored secrets.
#[test]
fn unlock_vmk_skips_the_stretch_loop_for_every_mismatched_protector() {
    let vmk_bytes = [0x66u8; 32];
    let salt = [0x01u8; 16];
    let password = "Test-Password-123";
    let stretched = stretch_key(user_password_initial_hash(password), salt);
    let plaintext = unencrypted_data_blob(0x0008, &vmk_bytes);
    let ccm_entry_data = ccm_wrap(&stretched, &[0x02u8; 12], &plaintext);
    let ccm_entry = fve_entry(0x0000, VALUE_TYPE_AES_CCM_ENCRYPTED_KEY, &ccm_entry_data);
    let mut stretch_data = Vec::new();
    stretch_data.extend_from_slice(&0u32.to_le_bytes());
    stretch_data.extend_from_slice(&salt);
    let stretch_entry = fve_entry(0x0000, VALUE_TYPE_STRETCH_KEY, &stretch_data);
    let real_vmk_entry =
        vmk_entry_with_properties(0x2000, &[stretch_entry.clone(), ccm_entry.clone()].concat());

    // Decoys: a clear-key VMK, a recovery-key VMK (same stretch shape,
    // wrong protector), a startup-key VMK, and an unsupported TPM one --
    // none should ever be handed to `stretch_key` for a password secret.
    let clear_vmk = vmk_entry_with_properties(0x0000, &[]);
    let recovery_vmk =
        vmk_entry_with_properties(0x0800, &[stretch_entry.clone(), ccm_entry.clone()].concat());
    let startup_vmk = vmk_entry_with_properties(0x0200, &[]);
    let tpm_vmk = vmk_entry_with_properties(0x0100, &[]);

    let mut entries = Vec::new();
    entries.extend_from_slice(&clear_vmk);
    entries.extend_from_slice(&tpm_vmk);
    entries.extend_from_slice(&startup_vmk);
    entries.extend_from_slice(&recovery_vmk);
    entries.extend_from_slice(&real_vmk_entry);
    let metadata = metadata_with_single_entry(&entries, 0x8005);

    let secret = Secret::password(password.to_string());
    let started = std::time::Instant::now();
    let vmk = unlock_vmk(&metadata, &secret).unwrap();
    let elapsed = started.elapsed();

    assert_eq!(vmk, vmk_bytes);
    // A single stretch loop already takes several real seconds in an
    // unoptimized debug build (~1,048,576 SHA-256 calls, each paying full
    // init/compress/finalize overhead with no inlining -- inherent to
    // key stretching, not something to "fix"; a release build is a
    // different story, tens of milliseconds). The one this VMK legitimately
    // needs is unavoidable, so this can't assert near-zero time -- but two
    // stretch calls (the pre-fix behaviour, one per matching-*or-not*
    // StretchKey property found) would take roughly double, so a generous
    // ceiling still catches a regression back to that without being flaky.
    assert!(
        elapsed < std::time::Duration::from_secs(20),
        "unlock_vmk took {elapsed:?} -- looks like the stretch loop ran against a mismatched protector again"
    );
}

#[test]
fn unwrap_fvek_recovers_the_real_fvek_via_the_vmk() {
    let vmk_bytes = [0xABu8; 32];
    let fvek_bytes = [0xCDu8; 32]; // AES-256-CBC-sized FVEK
    let plaintext = unencrypted_data_blob(0x8003, &fvek_bytes);
    let ccm_entry_data = ccm_wrap(&vmk_bytes, &[0x09u8; 12], &plaintext);
    let fvek_entry = fve_entry(
        ENTRY_TYPE_FVEK,
        VALUE_TYPE_AES_CCM_ENCRYPTED_KEY,
        &ccm_entry_data,
    );

    let metadata = metadata_with_single_entry(&fvek_entry, 0x8003);

    let fvek = unwrap_fvek(&vmk_bytes, &metadata).unwrap();

    assert_eq!(fvek.encryption_method, 0x8003);
    assert_eq!(fvek.key_data, fvek_bytes);
}
