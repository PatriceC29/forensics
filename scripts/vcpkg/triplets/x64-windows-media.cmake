# Forensics' video engine (`scripts\prepare-media-windows.cmd`): FFmpeg's
# libraries built static, release only, with the C runtime linked in like the
# application's own (`crt-static`); the script then links them, with the shim
# `scripts\media\forensics_media.c`, into one DLL that the media helper loads.
set(VCPKG_TARGET_ARCHITECTURE x64)
set(VCPKG_CRT_LINKAGE static)
set(VCPKG_LIBRARY_LINKAGE static)
set(VCPKG_BUILD_TYPE release)
