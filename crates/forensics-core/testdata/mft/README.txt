Six real 1 024-byte MFT records (fixups intact) of a 64 MB NTFS volume made on
2026-10-25 on a Windows 11 VM (diskpart VHD), in this order: normal.txt,
stomp_created.txt, stomp_both.txt, stomp_future.txt, src.txt, copied.txt.

  normal.txt         created and left alone
  stomp_created.txt  CreationTime set to 2015-05-05 12:00:00 (local, +2) afterwards
  stomp_both.txt     CreationTime 2010-01-01 and LastWriteTime 2010-01-02
  stomp_future.txt   CreationTime 2030-01-01, LastWriteTime 2011-02-03 04:05:06
  src.txt            LastWriteTime set to 2012-03-04 05:06:07 (a source file)
  copied.txt         Copy-Item of src.txt: it keeps the old modification time

The times were set with PowerShell (SetFileTime), which only changes
$STANDARD_INFORMATION: $FILE_NAME keeps the real creation time.
