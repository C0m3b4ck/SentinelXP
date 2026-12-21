#include "sentinel/platform.h"
#include "sentinel/util.h"

#include <cstdlib>
#include <cstring>
#include <cstdio>

#ifdef _WIN32
#include <windows.h>
#include <direct.h>
#else
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <dirent.h>
#include <limits.h>
#endif

/* ------------------------------------------------------------------ */
/* OS detection                                                        */
/* ------------------------------------------------------------------ */

static Platform::OsInfo detect_os() {
    Platform::OsInfo info;
    info.is_windows = false;
    info.is_win9x = false;
    info.is_nt = false;
    info.is_nt4 = false;
    info.is_2000 = false;
    info.is_xp = false;
    info.is_xp_sp2_or_later = false;
    info.is_vista_or_later = false;
    info.is_64bit = (sizeof(void*) == 8);
    info.major = 0;
    info.minor = 0;

#ifdef _WIN32
    info.is_windows = true;
    info.is_nt = g_os.is_nt;
    info.is_win9x = !g_os.is_nt;
    info.is_nt4 = (g_os.major == 4 && g_os.is_nt);
    info.is_2000 = g_os.is_win2000;
    info.is_xp = g_os.is_xp;
    info.is_xp_sp2_or_later = g_os.is_xp_sp2_or_later;
    info.is_vista_or_later = g_os.is_vista_or_later;
    info.major = g_os.major;
    info.minor = g_os.minor;

    if (g_os.is_win95) info.name = "Windows 95";
    else if (g_os.major == 4 && g_os.minor == 10) info.name = "Windows 98";
    else if (g_os.is_winme) info.name = "Windows ME";
    else if (info.is_nt4) info.name = "Windows NT 4.0";
    else if (info.is_2000) info.name = "Windows 2000";
    else if (info.is_xp) info.name = "Windows XP";
    else if (g_os.major == 5 && g_os.minor == 2) info.name = "Windows XP x64 / Server 2003";
    else if (g_os.major == 6 && g_os.minor == 0) info.name = "Windows Vista";
    else if (g_os.major == 6 && g_os.minor == 1) info.name = "Windows 7";
    else if (g_os.major == 6 && g_os.minor == 2) info.name = "Windows 8";
    else if (g_os.major == 6 && g_os.minor == 3) info.name = "Windows 8.1";
    else if (g_os.major == 10) info.name = "Windows 10/11";
    else if (info.is_win9x) info.name = "Windows 9x";
    else info.name = "Windows (unknown)";
#else
    info.name = "POSIX (Linux)";
#endif
    return info;
}

const Platform::OsInfo& Platform::os() {
    static OsInfo info = detect_os();
    return info;
}

std::string Platform::os_name() { return os().name; }
bool Platform::is_windows() { return os().is_windows; }
bool Platform::is_win9x() { return os().is_win9x; }
bool Platform::is_xp_or_later() { return os().is_xp || os().is_vista_or_later; }

bool Platform::supports_sha256_cryptoapi() {
#ifdef _WIN32
    return os().is_vista_or_later;
#else
    return false;
#endif
}
bool Platform::supports_directory_watch() {
#ifdef _WIN32
    return os().is_nt;
#else
    return true;
#endif
}
bool Platform::supports_firewall_api() {
#ifdef _WIN32
    return os().is_xp_sp2_or_later || os().is_vista_or_later;
#else
    return false;
#endif
}
bool Platform::supports_tcp_table() {
#ifdef _WIN32
    return os().is_2000 || os().is_xp || os().is_vista_or_later;
#else
    return true;
#endif
}
bool Platform::supports_extended_tcp_table() {
#ifdef _WIN32
    return os().is_vista_or_later;
#else
    return true;
#endif
}

/* ------------------------------------------------------------------ */
/* paths                                                               */
/* ------------------------------------------------------------------ */

std::string Platform::join(const std::string& a, const std::string& b) {
    if (a.empty()) return b;
    if (b.empty()) return a;
#ifdef _WIN32
    char sep = '\\';
#else
    char sep = '/';
#endif
    std::string r = a;
    if (r[r.size() - 1] != '/' && r[r.size() - 1] != '\\') r += sep;
    if (b[0] == '/' || b[0] == '\\') r += b.substr(1);
    else r += b;
    return r;
}

std::string Platform::basename(const std::string& path) {
    size_t pos = path.find_last_of("/\\");
    return (pos == std::string::npos) ? path : path.substr(pos + 1);
}

std::string Platform::dirname(const std::string& path) {
    size_t pos = path.find_last_of("/\\");
    return (pos == std::string::npos) ? std::string(".") : path.substr(0, pos);
}

std::string Platform::extension(const std::string& path) {
    std::string base = basename(path);
    size_t pos = base.find_last_of('.');
    if (pos == std::string::npos) return "";
    return Str::lower(base.substr(pos));
}

std::string Platform::exe_dir() {
#ifdef _WIN32
    char buf[MAX_PATH];
    DWORD n = GetModuleFileNameA(NULL, buf, MAX_PATH);
    if (n == 0) return ".";
    std::string s(buf, n);
    return dirname(s);
#else
    char buf[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n > 0) { buf[n] = '\0'; return dirname(std::string(buf)); }
    return cwd();
#endif
}

std::string Platform::home_dir() {
#ifdef _WIN32
    char buf[MAX_PATH];
    if (GetEnvironmentVariableA("USERPROFILE", buf, MAX_PATH) > 0) return std::string(buf);
    std::string drive, path;
    char d[8], p[MAX_PATH];
    if (GetEnvironmentVariableA("HOMEDRIVE", d, sizeof(d)) > 0 &&
        GetEnvironmentVariableA("HOMEPATH", p, MAX_PATH) > 0)
        return std::string(d) + std::string(p);
    return exe_dir();
#else
    const char* h = getenv("HOME");
    return h ? std::string(h) : std::string("/");
#endif
}

std::string Platform::temp_dir() {
#ifdef _WIN32
    char buf[MAX_PATH];
    DWORD n = GetTempPathA(MAX_PATH, buf);
    if (n > 0) return std::string(buf);
    return exe_dir();
#else
    const char* t = getenv("TMPDIR");
    return t ? std::string(t) : std::string("/tmp");
#endif
}

std::string Platform::appdata_dir() {
#ifdef _WIN32
    char buf[MAX_PATH];
    if (compat_SHGetFolderPathA(NULL, CSIDL_APPDATA, NULL, 0, buf) == S_OK)
        return std::string(buf);
    return home_dir();
#else
    return std::string(home_dir()) + "/.config";
#endif
}

std::string Platform::config_dir() { return join(exe_dir(), "settings"); }
std::string Platform::data_dir()   { return join(exe_dir(), "data"); }
std::string Platform::logs_dir()   { return join(exe_dir(), "logs"); }
std::string Platform::quarantine_dir() { return join(exe_dir(), "quarantine"); }

std::string Platform::cwd() {
#ifdef _WIN32
    char buf[MAX_PATH];
    if (GetCurrentDirectoryA(MAX_PATH, buf)) return std::string(buf);
    return ".";
#else
    char buf[PATH_MAX];
    if (getcwd(buf, sizeof(buf))) return std::string(buf);
    return ".";
#endif
}

std::string Platform::expand_env(const std::string& s) {
    std::string out;
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] == '%') {
            size_t end = s.find('%', i + 1);
            if (end != std::string::npos) {
                std::string name = s.substr(i + 1, end - i - 1);
                char buf[1024];
#ifdef _WIN32
                DWORD n = GetEnvironmentVariableA(name.c_str(), buf, sizeof(buf));
                if (n > 0) { out += std::string(buf, n); i = end; continue; }
#else
                const char* v = getenv(name.c_str());
                if (v) { out += v; i = end; continue; }
#endif
                (void)buf;
            }
        } else if (s[i] == '$' && i + 1 < s.size() && s[i + 1] == '{') {
            size_t end = s.find('}', i + 2);
            if (end != std::string::npos) {
                std::string name = s.substr(i + 2, end - i - 2);
                const char* v = getenv(name.c_str());
                if (v) { out += v; i = end; continue; }
            }
        }
        out += s[i];
    }
    return out;
}

/* ------------------------------------------------------------------ */
/* filesystem                                                          */
/* ------------------------------------------------------------------ */

bool Platform::exists(const std::string& path) {
#ifdef _WIN32
    return GetFileAttributesA(path.c_str()) != INVALID_FILE_ATTRIBUTES;
#else
    struct stat st;
    return stat(path.c_str(), &st) == 0;
#endif
}

bool Platform::is_dir(const std::string& path) {
#ifdef _WIN32
    DWORD a = GetFileAttributesA(path.c_str());
    return (a != INVALID_FILE_ATTRIBUTES) && (a & FILE_ATTRIBUTE_DIRECTORY);
#else
    struct stat st;
    return stat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
#endif
}

bool Platform::is_file(const std::string& path) {
#ifdef _WIN32
    DWORD a = GetFileAttributesA(path.c_str());
    return (a != INVALID_FILE_ATTRIBUTES) && !(a & FILE_ATTRIBUTE_DIRECTORY);
#else
    struct stat st;
    return stat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode);
#endif
}

bool Platform::is_symlink(const std::string& path) {
#ifdef _WIN32
    DWORD a = GetFileAttributesA(path.c_str());
    return (a != INVALID_FILE_ATTRIBUTES) &&
           (a & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
#else
    struct stat st;
    return lstat(path.c_str(), &st) == 0 && S_ISLNK(st.st_mode);
#endif
}

bool Platform::make_dir(const std::string& path) {
    if (path.empty()) return false;
    if (is_dir(path)) return true;

    std::string parent = dirname(path);
    if (!parent.empty() && parent != path && parent != "." && !is_dir(parent))
        make_dir(parent);

#ifdef _WIN32
    if (CreateDirectoryA(path.c_str(), NULL)) return true;
    return GetLastError() == ERROR_ALREADY_EXISTS;
#else
    if (mkdir(path.c_str(), 0755) == 0) return true;
    return is_dir(path);
#endif
}

bool Platform::delete_file(const std::string& path) {
#ifdef _WIN32
    return DeleteFileA(path.c_str()) == TRUE;
#else
    return unlink(path.c_str()) == 0;
#endif
}

bool Platform::move_file(const std::string& from, const std::string& to) {
#ifdef _WIN32
    if (MoveFileA(from.c_str(), to.c_str())) return true;
    if (CopyFileA(from.c_str(), to.c_str(), FALSE)) { DeleteFileA(from.c_str()); return true; }
    return false;
#else
    if (rename(from.c_str(), to.c_str()) == 0) return true;
    return false;
#endif
}

bool Platform::replace_file(const std::string& from, const std::string& to) {
#ifdef _WIN32
    return MoveFileExA(from.c_str(), to.c_str(),
                       MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) == TRUE;
#else
    return rename(from.c_str(), to.c_str()) == 0;
#endif
}

bool Platform::copy_file(const std::string& from, const std::string& to) {
    FILE* in = fopen(from.c_str(), "rb");
    if (!in) return false;
    FILE* out = fopen(to.c_str(), "wb");
    if (!out) { fclose(in); return false; }
    char buf[65536];
    size_t n;
    bool ok = true;
    while ((n = fread(buf, 1, sizeof(buf), in)) > 0) {
        if (fwrite(buf, 1, n, out) != n) { ok = false; break; }
    }
    fclose(in);
    fclose(out);
    return ok;
}

long long Platform::file_size(const std::string& path) {
#ifdef _WIN32
    return (long long)compat_GetFileSize(path.c_str());
#else
    struct stat st;
    if (stat(path.c_str(), &st) != 0) return 0;
    return (long long)st.st_size;
#endif
}

long long Platform::file_mtime(const std::string& path) {
#ifdef _WIN32
    WIN32_FILE_ATTRIBUTE_DATA fad;
    if (GetFileAttributesExA(path.c_str(), GetFileExInfoStandard, &fad)) {
        ULARGE_INTEGER li;
        li.LowPart = fad.ftLastWriteTime.dwLowDateTime;
        li.HighPart = fad.ftLastWriteTime.dwHighDateTime;
        return (long long)(li.QuadPart / 10000000ULL);
    }
    return 0;
#else
    struct stat st;
    if (stat(path.c_str(), &st) != 0) return 0;
    return (long long)st.st_mtime;
#endif
}

std::vector<std::string> Platform::list_dir(const std::string& path) {
    std::vector<std::string> out;
#ifdef _WIN32
    WIN32_FIND_DATAA fd;
    std::string search = join(path, "*");
    HANDLE h = FindFirstFileA(search.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return out;
    do {
        std::string name = fd.cFileName;
        if (name == "." || name == "..") continue;
        out.push_back(join(path, name));
    } while (FindNextFileA(h, &fd));
    FindClose(h);
#else
    DIR* d = opendir(path.c_str());
    if (!d) return out;
    struct dirent* e;
    while ((e = readdir(d)) != NULL) {
        std::string name = e->d_name;
        if (name == "." || name == "..") continue;
        out.push_back(join(path, name));
    }
    closedir(d);
#endif
    return out;
}

/* ------------------------------------------------------------------ */
/* path safety                                                         */
/* ------------------------------------------------------------------ */

#ifdef _WIN32
namespace {

/* Case-sensitive component test on an already-normalized path. */
bool has_component(const std::string& p, const std::string& comp) {
    size_t start = 0;
    while (start <= p.size()) {
        size_t end = p.find('/', start);
        if (end == std::string::npos) end = p.size();
        if (end > start && p.compare(start, end - start, comp) == 0) return true;
        if (end == p.size()) break;
        start = end + 1;
    }
    return false;
}

/* True when `a/b` appears as adjacent components in an already-lowercased path. */
bool has_component_pair(const std::string& p, const char* a, const char* b) {
    std::string needle = std::string("/") + a + "/" + b;
    return p.find(needle) != std::string::npos;
}

}  /* namespace */
#endif

std::string Platform::normalize_path(const std::string& path) {
    if (path.empty()) return std::string();

    std::string p = path;
    for (size_t i = 0; i < p.size(); i++)
        if (p[i] == '\\') p[i] = '/';

    std::string prefix;
    bool absolute = false;
#ifdef _WIN32
    if (p.size() >= 2 && p[1] == ':') {
        prefix = p.substr(0, 2);
        absolute = true;
        p = p.substr(2);
    } else if (!p.empty() && p[0] == '/') {
        absolute = true;
    }
#else
    if (!p.empty() && p[0] == '/') absolute = true;
#endif

    if (!absolute) {
        std::string base = cwd();
        for (size_t i = 0; i < base.size(); i++)
            if (base[i] == '\\') base[i] = '/';
        if (!p.empty()) base += "/" + p;
#ifdef _WIN32
        if (base.size() >= 2 && base[1] == ':') {
            prefix = base.substr(0, 2);
            p = base.substr(2);
        } else {
            p = base;
        }
#else
        p = base;
#endif
    }

    std::vector<std::string> parts;
    size_t start = 0;
    while (start <= p.size()) {
        size_t end = p.find('/', start);
        if (end == std::string::npos) end = p.size();
        std::string comp = p.substr(start, end - start);
        if (!comp.empty() && comp != ".") {
            if (comp == "..") {
                if (!parts.empty()) parts.pop_back();
            } else {
                parts.push_back(comp);
            }
        }
        if (end == p.size()) break;
        start = end + 1;
    }

    std::string out = prefix;
    out += "/";
    for (size_t i = 0; i < parts.size(); i++) {
        if (i) out += "/";
        out += parts[i];
    }
    return out;
}

bool Platform::is_within(const std::string& path, const std::string& parent) {
    std::string c = normalize_path(path);
    std::string p = normalize_path(parent);
    if (c.empty() || p.empty()) return false;
#ifdef _WIN32
    c = Str::lower(c);
    p = Str::lower(p);
#endif
    if (c == p) return true;
    if (p[p.size() - 1] != '/') p += '/';
    if (c.size() <= p.size()) return false;
    return c.compare(0, p.size(), p) == 0;
}

bool Platform::is_sensitive_path(const std::string& path) {
    if (path.empty()) return true;
    std::string p = normalize_path(path);
    if (p.empty()) return true;

#ifdef _WIN32
    p = Str::lower(p);

    /* Drive roots ("c:" / "c:/"). */
    if (p.size() == 2 && p[1] == ':') return true;
    if (p.size() == 3 && p[1] == ':' && p[2] == '/') return true;

    if (has_component(p, "system volume information")) return true;
    if (has_component(p, "$recycle.bin")) return true;
    if (has_component(p, "recovery")) return true;
    if (has_component(p, "program files")) return true;
    if (has_component(p, "program files (x86)")) return true;
    if (has_component(p, "programdata")) return true;
    if (has_component(p, "documents and settings")) return true;
    if (has_component(p, "users")) return true;

    if (has_component(p, "windows") || has_component(p, "winnt")) {
        /* The OS temp directory is an explicitly supported cache source. */
        if (has_component_pair(p, "windows", "temp")) return false;
        if (has_component_pair(p, "winnt", "temp")) return false;
        return true;
    }

    std::string home = Str::lower(normalize_path(home_dir()));
    return p == home;
#else
    static const char* kRoots[] = {
        "/", "/bin", "/boot", "/dev", "/etc", "/lib", "/lib32", "/lib64",
        "/libx32", "/proc", "/root", "/sbin", "/sys", "/usr", "/var",
        "/home", "/media", "/mnt", "/opt", "/srv", "/run", NULL
    };
    for (int i = 0; kRoots[i] != NULL; i++)
        if (p == kRoots[i]) return true;

    static const char* kPrefixes[] = {
        "/bin/", "/boot/", "/dev/", "/etc/", "/lib/", "/lib32/", "/lib64/",
        "/libx32/", "/proc/", "/root/", "/sbin/", "/sys/", "/usr/",
        "/home/", "/media/", "/mnt/", "/opt/", "/srv/", "/run/",
        "/var/lib/", "/var/log/", "/var/spool/", "/var/run/", "/var/lock/",
        "/var/cache/", "/var/db/", "/var/backups/", "/var/mail/", "/var/www/",
        NULL
    };
    for (int i = 0; kPrefixes[i] != NULL; i++) {
        size_t n = strlen(kPrefixes[i]);
        if (p.size() >= n && p.compare(0, n, kPrefixes[i]) == 0) return true;
    }

    /* The user's home directory itself must never be a delete root. Note
       /var/tmp and /tmp are intentionally allowed: they are OS temp areas. */
    return p == normalize_path(home_dir());
#endif
}

namespace {

/* Depth/entry bounded walk; skips symlinks so a link can never pull an
   unrelated tree into a cleanup/snapshot operation. */
void list_recursive_impl(const std::string& path, std::vector<std::string>& out,
                         int depth, size_t& budget) {
    if (depth > 64 || budget == 0) return;
    std::vector<std::string> items = Platform::list_dir(path);
    for (size_t i = 0; i < items.size() && budget > 0; i++) {
        if (Platform::is_symlink(items[i])) continue;
        if (Platform::is_dir(items[i])) {
            list_recursive_impl(items[i], out, depth + 1, budget);
        } else {
            out.push_back(items[i]);
            budget--;
        }
    }
}

}  /* namespace */

std::vector<std::string> Platform::list_dir_recursive(const std::string& path) {
    return list_dir_recursive(path, 0);
}

std::vector<std::string> Platform::list_dir_recursive(const std::string& path,
                                                      size_t max_entries) {
    std::vector<std::string> out;
    size_t budget = (max_entries == 0) ? 200000 : max_entries;
    list_recursive_impl(path, out, 0, budget);
    return out;
}
