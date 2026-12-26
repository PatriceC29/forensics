/* Windows only: linked into forensics_media.dll beside the shim.
 *
 * vcpkg's FFmpeg is built with network protocols (sockets, Schannel TLS),
 * Media Foundation and Direct3D/DXVA2 hardware contexts. The shim reads only
 * through the caller's byte ranges and asks for no hardware decoder, so none of
 * that code is ever reached -- but it is in the static libraries, and its
 * imports would make the DLL depend on user32, ws2_32, secur32, crypt32, ncrypt
 * and ole32. user32 cannot initialise inside the media helper's AppContainer
 * (the reason the OCR engine is built the same way), and a DLL that does not
 * initialise is not loaded at all: the helper then says "a dynamic-link library
 * initialisation routine failed". So the imports are answered here, with
 * functions that end the process at once if one is ever called, and the DLL
 * imports bcrypt (random numbers) and kernel32 only.
 *
 * The list is what the linker asked for with FFmpeg 9.0.2 (vcpkg) and
 * avcodec/avformat/swscale: a different build that asks for more fails to link
 * with the names to add. */
#include <intrin.h>

#define FAST_FAIL_FATAL_APP_EXIT 7
static void unreachable(void) { __fastfail(FAST_FAIL_FATAL_APP_EXIT); }

/* A function the code calls by its name (no `dllimport`). */
#define FUNC(name) void name(void) { unreachable(); }
/* One it calls through the import table. */
#define IMPORT(name) void (*__imp_##name)(void) = unreachable;
/* A GUID. */
#define GUID_DATA(name) const unsigned char name[16] = {0};

FUNC(AcquireCredentialsHandleA)
FUNC(DecryptMessage)
FUNC(EncryptMessage)
FUNC(FreeContextBuffer)
FUNC(InitializeSecurityContextA)
FUNC(NCryptCreatePersistedKey)
FUNC(NCryptDeleteKey)
FUNC(NCryptExportKey)
FUNC(NCryptFinalizeKey)
FUNC(NCryptFreeObject)
FUNC(NCryptImportKey)
FUNC(NCryptOpenStorageProvider)
FUNC(NCryptSetProperty)
FUNC(QueryContextAttributesA)
FUNC(SetContextAttributesA)
FUNC(__WSAFDIsSet)
IMPORT(AcceptSecurityContext)
IMPORT(ApplyControlToken)
IMPORT(CertCloseStore)
IMPORT(CertCreateCertificateContext)
IMPORT(CertCreateSelfSignCertificate)
IMPORT(CertFindCertificateInStore)
IMPORT(CertFreeCertificateContext)
IMPORT(CertOpenStore)
IMPORT(CertSetCertificateContextProperty)
IMPORT(CertStrToNameA)
IMPORT(CoInitializeEx)
IMPORT(CoTaskMemFree)
IMPORT(CoUninitialize)
IMPORT(CryptBinaryToStringA)
IMPORT(CryptEncodeObjectEx)
IMPORT(CryptHashCertificate2)
IMPORT(CryptStringToBinaryA)
IMPORT(DeleteSecurityContext)
IMPORT(FreeCredentialsHandle)
IMPORT(WSACleanup)
IMPORT(WSAGetLastError)
IMPORT(WSAStartup)
IMPORT(accept)
IMPORT(bind)
IMPORT(closesocket)
IMPORT(connect)
IMPORT(freeaddrinfo)
IMPORT(getaddrinfo)
IMPORT(gethostname)
IMPORT(getnameinfo)
IMPORT(getpeername)
IMPORT(getsockname)
IMPORT(getsockopt)
IMPORT(htons)
IMPORT(ioctlsocket)
IMPORT(listen)
IMPORT(ntohl)
IMPORT(ntohs)
IMPORT(recv)
IMPORT(recvfrom)
IMPORT(select)
IMPORT(send)
IMPORT(sendto)
IMPORT(setsockopt)
IMPORT(shutdown)
IMPORT(socket)
IMPORT(GetDesktopWindow)
GUID_DATA(IID_ICodecAPI)
GUID_DATA(IID_IMFMediaEventGenerator)
GUID_DATA(IID_IMFTransform)
