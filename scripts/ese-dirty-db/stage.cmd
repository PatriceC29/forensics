@echo off
cd /d C:\ese-oracle
copy /Y \\Mac\Home\tmp-ese-oracle\gen.cs C:\ese-oracle\ >nul
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /nologo /out:C:\ese-oracle\gen.exe C:\ese-oracle\gen.cs
if exist %1 rmdir /S /Q %1
mkdir %1
gen.exe phase1 C:\ese-oracle\%1 %2 8
if "%4"=="small" set ESE_SMALL_CACHE=1
if "%4"=="shrink" set ESE_SHRINK=1
gen.exe phase2 C:\ese-oracle\%1 %2 8 %3
if exist rec rmdir /S /Q rec
mkdir rec
robocopy %1 rec /E /NFL /NDL /NJH /NJS /NP >nul
cd rec
esentutl /r edb /i /d C:\ese-oracle\rec | findstr /i "completed error"
cd ..
if exist \\Mac\Home\tmp-ese-oracle\%1 rmdir /S /Q \\Mac\Home\tmp-ese-oracle\%1
robocopy %1 \\Mac\Home\tmp-ese-oracle\%1 /E /NFL /NDL /NJH /NJS /NP >nul
copy /Y rec\data.edb \\Mac\Home\tmp-ese-oracle\%1_recovered.edb
