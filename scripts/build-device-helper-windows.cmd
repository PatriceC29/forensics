@echo off
rem Windows counterpart of build-device-helper-macos.sh: builds
rem forensics-device-helper, then stages it for Tauri's `externalBin`
rem (`tauri.conf.json`'s `bundle.externalBin`) as
rem src-tauri\binaries\forensics-device-helper-<host triple>.exe -- without
rem it, *any* build of forensics-desktop (`cargo build`, `npm run tauri dev`
rem or `build`) fails in its build script ("resource path ... doesn't
rem exist"). Run it before the first build, and again whenever the helper's
rem own source changed. Extra arguments go to cargo (`--release`).
rem
rem No signing step, unlike macOS: Windows has no Full Disk Access to keep;
rem the helper runs elevated through UAC each time it is launched.
setlocal

cd /d "%~dp0.."

cargo build -p forensics-device-helper %*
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
copy /Y "target\%PROFILE%\forensics-device-helper.exe" "src-tauri\binaries\forensics-device-helper-%TRIPLE%.exe" >nul
if errorlevel 1 exit /b 1
echo Staged src-tauri\binaries\forensics-device-helper-%TRIPLE%.exe for Tauri's externalBin.
