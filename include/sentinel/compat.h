#ifndef COMPAT_H
#define COMPAT_H

#ifdef _WIN32

#ifndef WINVER
#define WINVER 0x0400
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0400
#endif
#ifndef _WIN32_WINDOWS
#define _WIN32_WINDOWS 0x0400
#endif
#ifndef _WIN32_IE
#define _WIN32_IE 0x0400
#endif

#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <shellapi.h>
#include <shlobj.h>
#include <iphlpapi.h>
#include <tlhelp32.h>

#ifndef CALG_SHA_256
#define CALG_SHA_256 0x0000800e
#endif
#ifndef CALG_SHA1
#define CALG_SHA1 0x00008004
#endif
#ifndef PROV_RSA_AES
#define PROV_RSA_AES 24
#endif
#ifndef HP_HASHVAL
#define HP_HASHVAL 0x0002
#endif

#ifndef VER_PLATFORM_WIN32_WINDOWS
#define VER_PLATFORM_WIN32_WINDOWS 1
#endif

#ifndef CSIDL_INTERNET_CACHE
#define CSIDL_INTERNET_CACHE 0x0020
#endif

#ifndef MIB_TCP_STATE_ESTAB
#define MIB_TCP_STATE_ESTAB 4
#endif

struct OSVersion {
    DWORD major;
    DWORD minor;
    DWORD platform;
    bool is_nt;
    bool is_win95;
    bool is_win98;
    bool is_winme;
    bool is_win2000;
    bool is_xp;
    bool is_xp_sp2_or_later;
    bool is_vista_or_later;
    bool is_win2k_or_later;
    bool is_nt4_or_later;

    OSVersion() {
        major = 0;
        minor = 0;
        platform = 0;
        is_nt = false;
        is_win95 = false;
        is_win98 = false;
        is_winme = false;
        is_win2000 = false;
        is_xp = false;
        is_xp_sp2_or_later = false;
        is_vista_or_later = false;
        is_win2k_or_later = false;
        is_nt4_or_later = false;
        detect();
    }

    void detect() {
        OSVERSIONINFOA osvi;
        ZeroMemory(&osvi, sizeof(osvi));
        osvi.dwOSVersionInfoSize = sizeof(OSVERSIONINFOA);

        if (GetVersionExA(&osvi)) {
            major = osvi.dwMajorVersion;
            minor = osvi.dwMinorVersion;
            platform = osvi.dwPlatformId;
        }

        is_nt = (platform == VER_PLATFORM_WIN32_NT);

        if (is_nt) {
            is_nt4_or_later = (major >= 4);
            is_win2000 = (major == 5 && minor == 0);
            is_xp = (major == 5 && minor == 1);
            is_win2k_or_later = (major >= 5);
            is_vista_or_later = (major >= 6);
            is_xp_sp2_or_later = check_xp_sp2();
        } else {
            is_win95 = (major == 4 && minor == 0);
            is_win98 = (major == 4 && minor == 10);
            is_winme = (major == 4 && minor == 90);
        }
    }

private:
    bool check_xp_sp2() {
        typedef BOOL (WINAPI *PGPI)(DWORD, DWORD, DWORD, DWORD, PDWORD);
        HINSTANCE hKernel = GetModuleHandleA("kernel32.dll");
        if (!hKernel) return false;

        PGPI pGPI = (PGPI)GetProcAddress(hKernel, "GetProductInfo");
        if (pGPI) return true;

        typedef LONG (WINAPI *RtlGetVersionPtr)(PRTL_OSVERSIONINFOEXW);
        HINSTANCE hNtdll = GetModuleHandleA("ntdll.dll");
        if (hNtdll) {
            RtlGetVersionPtr pRtlGetVersion = (RtlGetVersionPtr)
                GetProcAddress(hNtdll, "RtlGetVersion");
            if (pRtlGetVersion) {
                RTL_OSVERSIONINFOEXW osvi;
                ZeroMemory(&osvi, sizeof(osvi));
                osvi.dwOSVersionInfoSize = sizeof(osvi);
                if (pRtlGetVersion(&osvi) == 0) {
                    if (osvi.dwMajorVersion == 5 && osvi.dwMinorVersion == 1) {
                        return (osvi.wServicePackMajor >= 2);
                    }
                }
            }
        }
        return false;
    }
};

static OSVersion g_os;

inline bool os_is_win9x() { return !g_os.is_nt; }
inline bool os_supports_sha256() { return g_os.is_vista_or_later; }
inline bool os_supports_read_dir_changes() { return g_os.is_nt; }
inline bool os_supports_folder_path() { return g_os.is_win2k_or_later; }
// The INetFwPolicy2 COM firewall API exists only on Vista and later; XP and
// earlier must use the `netsh firewall` command instead.
inline bool os_supports_firewall_api() { return g_os.is_vista_or_later; }
inline bool os_supports_coinitialize_ex() { return !g_os.is_win95; }
inline bool os_supports_file_attr_ex() { return g_os.is_nt || g_os.is_win98 || g_os.is_winme; }

typedef BOOL (WINAPI *SHGetFolderPathAFunc)(HWND, int, HANDLE, DWORD, LPSTR);
typedef BOOL (WINAPI *SHGetSpecialFolderPathAFunc)(HWND, LPSTR, int, BOOL);

inline BOOL compat_SHGetFolderPathA(HWND hwnd, int csidl, HANDLE hToken, DWORD dwFlags, LPSTR pszPath) {
    if (os_supports_folder_path()) {
        return SHGetFolderPathA(hwnd, csidl, hToken, dwFlags, pszPath);
    }

    HINSTANCE hShell = LoadLibraryA("SHFOLDER.DLL");
    if (hShell) {
        SHGetFolderPathAFunc pFunc = (SHGetFolderPathAFunc)
            GetProcAddress(hShell, "SHGetFolderPathA");
        if (pFunc) {
            BOOL result = pFunc(hwnd, csidl, hToken, dwFlags, pszPath);
            FreeLibrary(hShell);
            return result;
        }
        FreeLibrary(hShell);
    }

    HINSTANCE hShell32 = LoadLibraryA("SHELL32.DLL");
    if (hShell32) {
        SHGetSpecialFolderPathAFunc pFunc = (SHGetSpecialFolderPathAFunc)
            GetProcAddress(hShell32, "SHGetSpecialFolderPathA");
        if (pFunc) {
            BOOL result = pFunc(hwnd, pszPath, csidl, FALSE);
            FreeLibrary(hShell32);
            return result;
        }
        FreeLibrary(hShell32);
    }

    HKEY hKey;
    const char* regKey = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders";
    const char* regValue = NULL;

    switch (csidl) {
        case CSIDL_APPDATA: regValue = "AppData"; break;
        case CSIDL_DESKTOP: regValue = "Desktop"; break;
        case CSIDL_INTERNET_CACHE: regValue = "Cache"; break;
        case CSIDL_RECENT: regValue = "Recent"; break;
        case CSIDL_PROGRAM_FILES:
            regKey = "Software\\Microsoft\\Windows\\CurrentVersion";
            regValue = "ProgramFilesDir";
            break;
    }

    if (regValue && RegOpenKeyExA(HKEY_CURRENT_USER, regKey, 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        DWORD type, size = MAX_PATH;
        if (RegQueryValueExA(hKey, regValue, NULL, &type, (LPBYTE)pszPath, &size) == ERROR_SUCCESS) {
            RegCloseKey(hKey);
            return TRUE;
        }
        RegCloseKey(hKey);
    }

    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, regKey, 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        DWORD type, size = MAX_PATH;
        if (RegQueryValueExA(hKey, regValue ? regValue : "ProgramFilesDir", NULL, &type, (LPBYTE)pszPath, &size) == ERROR_SUCCESS) {
            RegCloseKey(hKey);
            return TRUE;
        }
        RegCloseKey(hKey);
    }

    pszPath[0] = 'C';
    pszPath[1] = ':';
    pszPath[2] = '\\';
    pszPath[3] = '\0';
    return FALSE;
}

inline size_t compat_GetFileSize(const char* filepath) {
    if (os_supports_file_attr_ex()) {
        WIN32_FILE_ATTRIBUTE_DATA fad;
        if (GetFileAttributesExA(filepath, GetFileExInfoStandard, &fad)) {
            LARGE_INTEGER size;
            size.HighPart = fad.nFileSizeHigh;
            size.LowPart = fad.nFileSizeLow;
            return (size_t)size.QuadPart;
        }
    }
    HANDLE h = CreateFileA(filepath, GENERIC_READ, FILE_SHARE_READ, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD size = GetFileSize(h, NULL);
    CloseHandle(h);
    return (size == INVALID_FILE_SIZE) ? 0 : (size_t)size;
}

typedef DWORD (WINAPI *GetTcpTableFunc)(PMIB_TCPTABLE, PDWORD, BOOL);

inline DWORD compat_GetTcpTable(PMIB_TCPTABLE pTcpTable, PDWORD pdwSize, BOOL bOrder) {
    HINSTANCE hIpHlp = LoadLibraryA("IPHLPAPI.DLL");
    if (!hIpHlp) return ERROR_NOT_SUPPORTED;

    GetTcpTableFunc pFunc = (GetTcpTableFunc)
        GetProcAddress(hIpHlp, "GetTcpTable");
    DWORD result = ERROR_NOT_SUPPORTED;

    if (pFunc) {
        result = pFunc(pTcpTable, pdwSize, bOrder);
    }

    FreeLibrary(hIpHlp);
    return result;
}

#else

#include <sys/stat.h>
#include <unistd.h>

inline size_t compat_GetFileSize(const char* filepath) {
    struct stat st;
    if (stat(filepath, &st) != 0) return 0;
    return (size_t)st.st_size;
}

#endif

#endif
