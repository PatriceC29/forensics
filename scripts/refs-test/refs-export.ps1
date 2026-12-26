Get-DiskImage -ImagePath C:\refs-test\refs64k.vhdx | Dismount-DiskImage
(Get-Item C:\refs-test\refs64k.vhdx).Length / 1MB
New-Item -ItemType Directory -Force \\Mac\Home\refs-test-tmp | Out-Null
Copy-Item C:\refs-test\refs64k.vhdx \\Mac\Home\refs-test-tmp\devdrive.vhdx -Force
Copy-Item C:\refs-test\manifest.txt \\Mac\Home\refs-test-tmp\manifest.txt -Force
"copied"
