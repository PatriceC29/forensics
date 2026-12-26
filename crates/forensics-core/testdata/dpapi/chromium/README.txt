Chromium's own `Local State` encryption key, real Windows DPAPI output from
the same throwaway account as ../README.txt (SID and password there):

  key.bin           : the raw 32-byte AES-256-GCM key `Local State` protects
                       (generated locally, kept here only so the test can
                       check the unwrap byte-for-byte)
  local_state.json  : a `Local State` with a real `os_crypt.encrypted_key`
                       ("DPAPI" + ProtectedData.Protect(key.bin, no entropy),
                       under the dpapitest account) -- the actual byte layout
                       Chrome writes, Windows-made

Uses the same master key file as ../masterkey-9bcd0f80-...; the AES-GCM value
layer itself (`v10`/`v11` + nonce + ciphertext + tag) is a standard primitive,
not Windows-specific, and is exercised with a self-made ciphertext in the test.
