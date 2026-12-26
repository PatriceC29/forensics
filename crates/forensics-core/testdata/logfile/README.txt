The $LogFile (2 MB, gzip) of a 64 MB NTFS volume made on 2026-10-25 on a Windows 11
VM (diskpart VHD) and left alone but for these operations, run from PowerShell two
seconds apart (UTC; the volume was formatted at 18:45:10):

  18:45:14  create created_a.txt
  18:45:16  create to_rename.txt
  18:45:18  rename to_rename.txt -> renamed_b.txt
  18:45:20  create to_delete.txt
  18:45:22  delete to_delete.txt
  18:45:24  mkdir folder_c            (reuses the MFT record of to_delete.txt: sequence 2)
  18:45:26  create folder_c\inside.txt
  18:45:28  move created_a.txt -> folder_c\moved_a.txt
  18:45:30  write folder_c\inside.txt (not read: no file name changes)

The volume was dismounted cleanly, which resets the log's restart area: the records
of the operations above are still in the log pages (stale), found by their LSN.
