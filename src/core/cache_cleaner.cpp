#include "sentinel/cache_cleaner.h"
#include "sentinel/platform.h"
#include "sentinel/util.h"

#include <time.h>
#include <cstdlib>

#ifdef _WIN32
#include <windows.h>
#endif

namespace {

/* Hard cap on enumerated files per source dir, keeps analyze/clean bounded. */
const size_t kMaxEntries = 50000;

/* One directory to walk, with its source tag. */
struct ScanRoot {
    std::string path;
    std::string source;
    bool thumbnail_filter;   /* only thumbcache/iconcache/ehthumbs DB files */
    ScanRoot() : thumbnail_filter(false) {}
    ScanRoot(const std::string& p, const std::string& s, bool tf)
        : path(p), source(s), thumbnail_filter(tf) {}
};

/*
 * is_system_protected() token check. The path has already been uppercased.
 * Both Windows-style and POSIX-style tokens are always tested so the pure
 * static function behaves identically on every branch (unit tests run on
 * POSIX but exercise Windows paths too).
 *
 * Deliberately does NOT contain a plain "\WINDOWS\" token: the windows_temp
 * source is a legitimate sub-path of \WINDOWS (e.g. C:\Windows\Temp).
 */
bool path_hits_protected_token(const std::string& upper) {
    if (upper.find("\\SYSTEM32\\") != std::string::npos) return true;
    if (upper.size() >= 9 && upper.compare(upper.size() - 9, 9, "\\SYSTEM32") == 0)
        return true;
    if (upper.find("\\SYSTEM\\") != std::string::npos) return true;
    if (upper.find("\\PROGRAM FILES\\") != std::string::npos) return true;
    if (upper.find("\\PROGRAMDATA\\") != std::string::npos) return true;
    if (upper.find("\\WINNT\\") != std::string::npos) return true;

    if (upper.find("/USR/") != std::string::npos) return true;
    if (upper.find("/BIN/") != std::string::npos) return true;
    if (upper.find("/SBIN/") != std::string::npos) return true;
    if (upper.find("/ETC/") != std::string::npos) return true;
    if (upper.find("/LIB") != std::string::npos) return true;
    if (upper.find("/BOOT/") != std::string::npos) return true;
    if (upper.find("/VAR/") != std::string::npos) return true;
    return false;
}

/* Thumbnail cache databases only (never arbitrary files in Explorer folders). */
bool is_thumbnail_db_name(const std::string& lower_name) {
    if (lower_name == "ehthumbs.db" || lower_name == "ehthumbs_vista.db") return true;
    if ((Str::starts_with(lower_name, "thumbcache") ||
         Str::starts_with(lower_name, "iconcache")) &&
        Str::ends_with(lower_name, ".db")) return true;
    return false;
}

/* Nonexistent source dirs are skipped silently. */
void add_root(std::vector<ScanRoot>& roots, const std::string& path,
              const std::string& source, bool thumbnail_filter) {
    if (path.empty()) return;
    if (Platform::is_dir(path))
        roots.push_back(ScanRoot(path, source, thumbnail_filter));
}

}  /* namespace */

CacheCleaner::CacheCleaner()
    : m_clean_ie_cache(false),
      m_clean_user_temp(false),
      m_clean_windows_temp(false),
      m_clean_thumbnails(false),
      m_min_age_days(1) {
}

void CacheCleaner::set_clean_ie_cache(bool on)      { m_clean_ie_cache = on; }
void CacheCleaner::set_clean_user_temp(bool on)     { m_clean_user_temp = on; }
void CacheCleaner::set_clean_windows_temp(bool on)  { m_clean_windows_temp = on; }
void CacheCleaner::set_clean_thumbnails(bool on)    { m_clean_thumbnails = on; }

void CacheCleaner::set_min_age_days(int days) {
    m_min_age_days = (days < 0) ? 0 : days;
}

void CacheCleaner::add_extra_dir(const std::string& path) {
    m_extra_dirs.push_back(path);
}

void CacheCleaner::clear_extra_dirs() {
    m_extra_dirs.clear();
}

bool CacheCleaner::is_system_protected(const std::string& path) {
    if (path.empty()) return false;
    return path_hits_protected_token(Str::upper(path));
}

bool CacheCleaner::is_safe_to_delete(const std::string& path) {
    if (path.empty()) return false;
    if (is_system_protected(path)) return false;

    std::string base = Str::lower(Platform::basename(path));
    if (base == "boot.ini" || base == "ntldr" || base == "ntdetect.com" ||
        base == "pagefile.sys" || base == "hiberfil.sys" ||
        base == "win.ini" || base == "system.ini") {
        return false;
    }
    if (Str::starts_with(base, "~$")) return false;  /* office lock files */
    return true;
}

CacheCleanReport CacheCleaner::analyze() const {
    return run_scan(false);
}

CacheCleanReport CacheCleaner::clean() {
    return run_scan(true);
}

CacheCleanReport CacheCleaner::run_scan(bool do_delete) const {
    CacheCleanReport report;
    const long long now = (long long)time(NULL);

    std::vector<ScanRoot> roots;

    if (m_clean_ie_cache) {
#ifdef _WIN32
        char buf[MAX_PATH];
        buf[0] = '\0';
        std::string ie_cache;
        if (compat_SHGetFolderPathA(NULL, CSIDL_INTERNET_CACHE, NULL, 0, buf) &&
            buf[0] != '\0') {
            ie_cache = std::string(buf);
        } else {
            ie_cache = Platform::expand_env(
                "%USERPROFILE%\\Local Settings\\Temporary Internet Files");
        }
        add_root(roots, ie_cache, "ie_cache", false);
#else
        const char* xdg = getenv("XDG_CACHE_HOME");
        std::string ie_cache;
        if (xdg && xdg[0] != '\0') {
            ie_cache = std::string(xdg);
        } else {
            ie_cache = Platform::join(Platform::home_dir(), ".cache");
        }
        add_root(roots, ie_cache, "ie_cache", false);
#endif
    }

    if (m_clean_user_temp) {
        add_root(roots, Platform::temp_dir(), "user_temp", false);
    }

    if (m_clean_windows_temp) {
#ifdef _WIN32
        add_root(roots, Platform::expand_env("%WINDIR%\\Temp"),
                 "windows_temp", false);
#endif
    }

    if (m_clean_thumbnails) {
#ifdef _WIN32
        add_root(roots,
                 Platform::expand_env("%USERPROFILE%\\Local Settings\\"
                                      "Application Data\\Microsoft\\Windows\\"
                                      "Explorer"),
                 "thumbnails", true);
        add_root(roots,
                 Platform::expand_env("%LOCALAPPDATA%\\Microsoft\\Windows\\"
                                      "Explorer"),
                 "thumbnails", true);
#endif
    }

    for (size_t i = 0; i < m_extra_dirs.size(); i++) {
        add_root(roots, m_extra_dirs[i], "extra", false);
    }

    for (size_t r = 0; r < roots.size(); r++) {
        std::vector<std::string> entries =
            Platform::list_dir_recursive(roots[r].path);
        size_t scanned = 0;
        for (size_t i = 0; i < entries.size(); i++) {
            if (scanned >= kMaxEntries) break;
            const std::string& path = entries[i];

            if (!Platform::is_file(path)) continue;   /* regular files only */
            scanned++;

            /* Thumbnail sources: cache DB files only. */
            if (roots[r].thumbnail_filter) {
                if (!is_thumbnail_db_name(Str::lower(Platform::basename(path))))
                    continue;
            }

            /* Min-age filter: younger files are skipped, not counted. */
            if (m_min_age_days > 0) {
                long long age_days = (now - Platform::file_mtime(path)) / 86400LL;
                if (age_days < (long long)m_min_age_days) continue;
            }

            /* Safety net: protected files are skipped entirely. */
            if (!is_safe_to_delete(path)) continue;

            CacheItem item;
            item.path = path;
            item.source = roots[r].source;
            item.bytes = Platform::file_size(path);
            item.will_delete = true;
            report.items.push_back(item);
            report.files_found++;
        }
    }

    if (do_delete) {
        for (size_t i = 0; i < report.items.size(); i++) {
            CacheItem& item = report.items[i];

            /* Defense in depth: re-check immediately before deleting. */
            if (!is_safe_to_delete(item.path) || is_system_protected(item.path)) {
                item.deleted = false;
                item.error = "delete failed (in use or access denied)";
                report.failed++;
                report.errors.push_back(item.source + ": " + item.path +
                                        ": " + item.error);
                continue;
            }

            if (Platform::delete_file(item.path)) {
                item.deleted = true;
                report.files_deleted++;
                report.freed_bytes += item.bytes;
            } else {
                item.deleted = false;
                item.error = "delete failed (in use or access denied)";
                report.failed++;
                report.errors.push_back(item.source + ": " + item.path +
                                        ": " + item.error);
            }
        }
    }

    return report;
}