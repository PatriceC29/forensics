@echo off
rem Builds forensics-media-helper and stages it for Tauri's `externalBin` as
rem src-tauri\binaries\forensics-media-helper-<host triple>.exe, beside the
rem device helper's -- without it any build of forensics-desktop fails in its
rem build script. Extra arguments go to cargo (`--release`).
rem
rem For `npm run tauri dev` the helper must also sit next to the running
rem program (target\debug), which a plain `cargo build -p forensics-media-helper`
rem does. Stop a running helper/app first (its .exe is locked while it runs).
setlocal

cd /d "%~dp0.."

cargo build -p forensics-media-helper %*
if errorlevel 1 exit /b 1

set PROFILE=debug
echo %* | findstr /c:"--release" >nul && set PROFILE=release

set TRIPLE=
for /f "tokens=2" %%t in ('rustc -vV ^| findstr /b /c:"host:"') do set TRIPLE=%%t
if "%TRIPLE%"=="" (
    echo error: could not read the host triple from rustc -vV 1>&2
    exit /b 1
)

if not exist src-tauri\binaries mkdir src-tauri\binaries
copy /y target\%PROFILE%\forensics-media-helper.exe src-tauri\binaries\forensics-media-helper-%TRIPLE%.exe >nul
if errorlevel 1 exit /b 1
echo staged src-tauri\binaries\forensics-media-helper-%TRIPLE%.exe
