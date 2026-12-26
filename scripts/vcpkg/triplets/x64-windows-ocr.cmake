# Forensics' OCR engine (`scripts\prepare-ocr-windows.cmd`): one DLL,
# tesseract55.dll, with every library it needs linked in statically -- the
# linker then keeps only the code Tesseract calls, so not leptonica's display
# functions and the user32.dll they import (its initialisation fails inside
# the helper's AppContainer). The C and C++ runtimes are linked in too, like
# the application's own (`crt-static`): no Visual C++ redistributable needed.
set(VCPKG_TARGET_ARCHITECTURE x64)
set(VCPKG_CRT_LINKAGE static)
set(VCPKG_LIBRARY_LINKAGE static)
set(VCPKG_BUILD_TYPE release)
if(PORT STREQUAL "tesseract")
    set(VCPKG_LIBRARY_LINKAGE dynamic)
endif()
