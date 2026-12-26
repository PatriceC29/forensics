# Builds testdata/ntfs_wof.vhd.gz: a 4 MiB NTFS VHD with the same ~64 KiB
# file WOF-compressed by Windows itself with each algorithm. Run elevated
# on Windows 10/11 (diskpart). Note: WofSetFileDataLocation takes
# WOF_FILE_COMPRESSION_INFO_V1 {Algorithm, Flags} -- no Version field.
$ErrorActionPreference = 'Stop'
$dir = 'C:\wof-test'
New-Item -ItemType Directory -Force $dir | Out-Null
$vhd = "$dir\wof-small.vhd"
if (Test-Path $vhd) { Remove-Item $vhd }
$dp = "$dir\dp.txt"
"create vdisk file=$vhd maximum=4 type=fixed`r`nselect vdisk file=$vhd`r`nattach vdisk`r`ncreate partition primary`r`nformat fs=ntfs quick label=WOF`r`nassign letter=V" | Set-Content -Encoding ascii $dp
diskpart /s $dp | Out-Null
Start-Sleep 2
Add-Type -TypeDefinition @"
using System; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles;
public static class Wof3 {
  [DllImport("wofutil.dll")] public static extern int WofSetFileDataLocation(SafeFileHandle h, uint provider, byte[] info, uint len);
}
"@
# Same generator as the Rust test (filesystem/ntfs/wof/tests.rs).
$sb = New-Object System.Text.StringBuilder
for ($i = 0; $i -lt 500; $i++) { [void]$sb.Append("line $i : the quick brown fox jumps over the lazy dog`r`n") }
$text = [System.Text.Encoding]::ASCII.GetBytes($sb.ToString())
$rand = New-Object byte[] 10000
$x = [uint32]12345
for ($i = 0; $i -lt $rand.Length; $i++) { $x = [uint32](([uint64]$x * 1103515245 + 12345) % 4294967296); $rand[$i] = [byte](($x -shr 16) -band 0xFF) }
$all = New-Object System.Collections.Generic.List[byte]
$all.AddRange($text); $all.AddRange($rand); $all.AddRange($text)
$bytes = $all.ToArray()
foreach ($pair in @(@('xpress4k', 0), @('lzx', 1), @('xpress8k', 2), @('xpress16k', 3))) {
  [System.IO.File]::WriteAllBytes("V:\$($pair[0]).bin", $bytes)
  $fs = [System.IO.File]::Open("V:\$($pair[0]).bin", 'Open', 'ReadWrite', 'None')
  [byte[]]$info = $pair[1],0,0,0, 0,0,0,0
  $hr = [Wof3]::WofSetFileDataLocation($fs.SafeFileHandle, 2, $info, 8)
  $fs.Close()
  "{0}: hr=0x{1:X8}" -f $pair[0], $hr
}
"size=$($bytes.Length) sha=$((Get-FileHash -Algorithm SHA256 V:\lzx.bin).Hash)"
"select vdisk file=$vhd`r`ndetach vdisk" | Set-Content -Encoding ascii $dp
diskpart /s $dp | Out-Null
# Then: copy the VHD out and gzip -9 it as testdata/ntfs_wof.vhd.gz.
'done'
