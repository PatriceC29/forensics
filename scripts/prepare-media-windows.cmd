@echo off
rem Stages the video engine for the Windows bundle in src-tauri\media: FFmpeg
rem (LGPL, decode only: vcpkg's `ffmpeg` port with avcodec, avformat and
rem swscale, static, `scripts\vcpkg-media`) linked with the shim
rem `scripts\media\forensics_media.c` into one DLL, forensics_media.dll, which
rem imports only system libraries. Tauri bundles the folder as the app's
rem `media` resource.
rem
rem Usage: scripts\prepare-media-windows.cmd [vcpkg root]
setlocal enabledelayedexpansion

cd /d "%~dp0.."

set VCPKG=%~1
if "%VCPKG%"=="" set VCPKG=C:\vcpkg
"%VCPKG%\vcpkg.exe" install --x-manifest-root=scripts\vcpkg-media --x-install-root=target\vcpkg-media --overlay-triplets=scripts\vcpkg\triplets --triplet=x64-windows-media --host-triplet=x64-windows-media
if errorlevel 1 exit /b 1
set ROOT=target\vcpkg-media\x64-windows-media

rem The C compiler: the Visual Studio build tools' x64 environment.
set VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe
for /f "usebackq delims=" %%i in (`"%VSWHERE%" -products * -latest -property installationPath`) do set VS=%%i
if "%VS%"=="" (
    echo error: Visual Studio build tools not found 1>&2
    exit /b 1
)
call "%VS%\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1

if not exist src-tauri\media\lib mkdir src-tauri\media\lib
del /q src-tauri\media\lib\*.dll 2>nul
cl /nologo /O2 /MT /LD /W3 /I "%ROOT%\include" scripts\media\forensics_media.c scripts\media\win_stubs.c /Fo"target\vcpkg-media\\" /Fe"src-tauri\media\lib\forensics_media.dll" /link /LIBPATH:"%ROOT%\lib" avformat.lib avcodec.lib swscale.lib swresample.lib avutil.lib dav1d.lib zs.lib bcrypt.lib
if errorlevel 1 exit /b 1

copy /y "%ROOT%\share\ffmpeg\copyright" src-tauri\media\COPYING.LGPLv2.1 >nul
copy /y "%ROOT%\share\dav1d\copyright" src-tauri\media\COPYING.dav1d >nul
for /f %%v in ('powershell -nop -c "(Get-Content '%VCPKG%\ports\ffmpeg\vcpkg.json' | ConvertFrom-Json).version"') do set FFV=%%v
>src-tauri\media\FFMPEG-VERSION.txt echo FFmpeg %FFV%, LGPL 2.1 or later, decoding only (vcpkg port: avcodec avformat swscale swresample zlib dav1d). Source: https://github.com/FFmpeg/FFmpeg/tree/n%FFV%
echo video engine staged in src-tauri\media
dumpbin /dependents src-tauri\media\lib\forensics_media.dll | findstr /i "\.dll"
dir /b src-tauri\media\lib
