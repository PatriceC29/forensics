$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force C:\refs-test | Out-Null
$vhd = 'C:\refs-test\refs64k.vhdx'
if (Test-Path $vhd) { Remove-Item $vhd -Force }
@"
create vdisk file=$vhd maximum=61440 type=expandable
attach vdisk
convert gpt
create partition primary
"@ | Set-Content C:\refs-test\dp1.txt
diskpart /s C:\refs-test\dp1.txt
$disk = Get-DiskImage -ImagePath $vhd | Get-Disk
$part = Get-Partition -DiskNumber $disk.Number | Where-Object Type -eq Basic
$vol = Format-Volume -Partition $part -DevDrive -NewFileSystemLabel REFSDEV -Force
$part | Add-PartitionAccessPath -AccessPath R:\
Get-Volume -DriveLetter R | Format-List *
fsutil fsinfo refsinfo R:\
