$ErrorActionPreference = 'Continue'
$root = 'R:\'
$rng = New-Object Random 42
function Rand($n) { $b = New-Object byte[] $n; $rng.NextBytes($b); ,$b }
# 1. fragmented files: four files grown in turn, flushed each time
New-Item -ItemType Directory -Force R:\frag | Out-Null
$streams = 1..4 | ForEach-Object { [IO.File]::Open("R:\frag\f$_.bin", 'Create', 'Write', 'None') }
$chunk = Rand 4096
for ($i = 0; $i -lt 6000; $i++) {
  foreach ($s in $streams) { $chunk[0] = $i -band 255; $s.Write($chunk, 0, 4096); $s.Flush($true) }
}
$streams | ForEach-Object { $_.Close() }
# 2. a big directory
New-Item -ItemType Directory -Force R:\many | Out-Null
1..12000 | ForEach-Object { [IO.File]::WriteAllText("R:\many\file_{0:D6}.txt" -f $_, "content $_") }
# 3. names
New-Item -ItemType Directory -Force R:\names | Out-Null
[IO.File]::WriteAllText("R:\names\" + ('a' * 200) + ".txt", 'long')
[IO.File]::WriteAllText("R:\names\accentu" + [char]0xE9 + [char]0xE8 + ".txt", 'accents')
[IO.File]::WriteAllText("R:\names\emoji_" + [char]0xD83D + [char]0xDE00 + ".txt", 'emoji')
[IO.File]::WriteAllText("R:\names\with space & more.txt", 'space')
[IO.File]::WriteAllBytes("R:\names\empty.bin", @())
# 4. streams
[IO.File]::WriteAllText("R:\names\host.txt", 'host')
cmd /c "echo small stream> R:\names\host.txt:small"
$big = Rand 300000
[IO.File]::WriteAllBytes("R:\big.tmp", $big)
Get-Content R:\big.tmp -Encoding Byte -ReadCount 0 | Set-Content R:\names\host.txt -Stream bigstream -Encoding Byte
Remove-Item R:\big.tmp
# 5. links
cmd /c "mklink /H R:\names\hardlink.txt R:\names\host.txt"
cmd /c "mklink R:\names\symlink.txt R:\names\host.txt"
cmd /c "mklink /J R:\names\junction R:\names"
# 6. sparse
fsutil file createnew R:\sparse.bin 100000000 | Out-Null
fsutil sparse setflag R:\sparse.bin | Out-Null
$fs = [IO.File]::Open('R:\sparse.bin', 'Open', 'Write'); $fs.Position = 50000000; $fs.Write((Rand 8192), 0, 8192); $fs.Close()
# 7. block clone
[IO.File]::WriteAllBytes('R:\clone_src.bin', (Rand 2000000))
Copy-Item R:\clone_src.bin R:\clone_copy.bin
# 8. deleted
[IO.File]::WriteAllText('R:\deleted_one.txt', 'deleted'); Remove-Item R:\deleted_one.txt
# 9. mid-size nested
New-Item -ItemType Directory -Force R:\a\b\c\d | Out-Null
[IO.File]::WriteAllBytes('R:\a\b\c\d\deep.bin', (Rand 70000))
[IO.File]::WriteAllBytes('R:\exact_cluster.bin', (Rand 4096))
[IO.File]::WriteAllBytes('R:\one_byte.bin', @(7))
[IO.File]::WriteAllBytes('R:\resident_like.txt', (Rand 100))
# manifest
$out = New-Object System.Collections.Generic.List[string]
Get-ChildItem R:\ -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notlike 'R:\System Volume Information*' -and $_.FullName -notlike 'R:\names\junction*' } | ForEach-Object {
  $h = (Get-FileHash $_.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
  $out.Add(($_.FullName.Substring(2).Replace('\','/')) + '|' + $_.Length + '|' + $h)
  Get-Item $_.FullName -Stream * -ErrorAction SilentlyContinue | Where-Object Stream -ne ':$DATA' | ForEach-Object {
    $bytes = Get-Content $_.FileName -Stream $_.Stream -Encoding Byte -ReadCount 0
    $sha = [Security.Cryptography.SHA256]::Create().ComputeHash([byte[]]$bytes)
    $out.Add(($_.FileName.Substring(2).Replace('\','/')) + ':' + $_.Stream + '|' + $_.Length + '|' + (($sha | ForEach-Object { $_.ToString('X2') }) -join ''))
  }
}
$out | Set-Content C:\refs-test\manifest.txt -Encoding UTF8
"manifest lines: " + $out.Count
fsutil file queryextents R:\frag\f1.bin | Select-Object -First 3
(fsutil file queryextents R:\frag\f1.bin | Measure-Object -Line).Lines
fsutil volume diskfree R:
