@echo off
rem Stages the OCR engine for the Windows bundle in src-tauri\ocr: Tesseract
rem built by vcpkg as one DLL (`scripts\vcpkg`: the port without curl and
rem libarchive, every library linked in statically, so that nothing imports
rem user32.dll -- its initialisation fails inside the helper's AppContainer)
rem and the language data from the project's `tessdata_fast`. Tauri bundles
rem the folder as the app's `ocr` resource.
rem
rem Usage: scripts\prepare-ocr-windows.cmd [vcpkg root] [more languages: deu spa...]
setlocal enabledelayedexpansion

cd /d "%~dp0.."

set VCPKG=%~1
if "%VCPKG%"=="" set VCPKG=C:\vcpkg
rem Manifest mode (scripts\vcpkg\vcpkg.json): rebuilt whenever the port or
rem the triplet changes, which classic mode does not notice.
"%VCPKG%\vcpkg.exe" install --x-manifest-root=scripts\vcpkg --x-install-root=target\vcpkg-ocr --overlay-ports=scripts\vcpkg\ports --overlay-triplets=scripts\vcpkg\triplets --triplet=x64-windows-ocr --host-triplet=x64-windows-ocr
if errorlevel 1 exit /b 1
set BIN=target\vcpkg-ocr\x64-windows-ocr\bin
if not exist "%BIN%\*tesseract*.dll" (
    echo error: no Tesseract DLL in %BIN% 1>&2
    exit /b 1
)

if not exist src-tauri\ocr\lib mkdir src-tauri\ocr\lib
if not exist src-tauri\ocr\tessdata mkdir src-tauri\ocr\tessdata
del /q src-tauri\ocr\lib\*.dll 2>nul
copy /y "%BIN%\*.dll" src-tauri\ocr\lib >nul
rem The licence of each library linked in it (vcpkg-*: its own build scripts).
del /q src-tauri\ocr\COPYING.* 2>nul
for /d %%p in (target\vcpkg-ocr\x64-windows-ocr\share\*) do if exist "%%p\copyright" copy /y "%%p\copyright" "src-tauri\ocr\COPYING.%%~nxp" >nul
del /q src-tauri\ocr\COPYING.vcpkg-* 2>nul

set LANGS=eng osd fra
shift
:more
if "%~1"=="" goto fetch
set LANGS=%LANGS% %~1
shift
goto more

:fetch
for %%l in (%LANGS%) do (
    if not exist "src-tauri\ocr\tessdata\%%l.traineddata" (
        curl -fsSL -o "src-tauri\ocr\tessdata\%%l.traineddata" "https://raw.githubusercontent.com/tesseract-ocr/tessdata_fast/main/%%l.traineddata"
        if errorlevel 1 exit /b 1
    )
)
echo OCR engine staged in src-tauri\ocr
dir /b src-tauri\ocr\lib src-tauri\ocr\tessdata
