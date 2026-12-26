Real Windows DPAPI data, made on 2026-10-25 in a Windows 11 VM with a throwaway
local account (deleted afterwards),:

  net user dpapitest Dpapi-Test1! /add
  ... as that user: ProtectedData.Protect(bytes, entropy, CurrentUser)

  SID                : S-1-5-21-3345648576-684554976-2149614977-1002
  password           : Dpapi-Test1!
  master key file    : masterkey-9bcd0f80-907f-4c50-9824-d94d2be57fce
                       (%APPDATA%\Microsoft\Protect\<SID>\<GUID>, AES-256 / SHA-512, 8000 rounds)
  blob.b64           : Protect("Forensics DPAPI ground truth 2026", no entropy)
  blob_entropy.b64   : same plain text, entropy "entropy"

Nothing here protects anything real.
