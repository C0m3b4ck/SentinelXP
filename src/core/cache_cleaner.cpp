#include "sentinel/cache_cleaner.h"
#include "sentinel/platform.h"
#include "sentinel/util.h"

#include <time.h>
#include <cstdlib>
#include <cstring>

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
 * Path component test used by is_system_protected(). The input has already
 * been lowercased and '\\' normalized to '/'. This is deliberately strict:
 * when in doubt, protect. Extra roots are also screened separately by
 * Platform::is_sensitive_path(), so over-protecting a user folder only makes
 * the cleaner more conservative.
 */
bool has_component(const std::string& p, const char* component) {
    size_t clen = strlen(component);
    size_t start = 0;
    while (start <= p.size()) {
        size_t end = p.find('/', start);
        if (end == std::string::npos) end = p.size();
        if (end - start == clen && p.compare(start, clen, component) == 0)
            return true;
        if (end == p.size()) break;
        start = end + 1;
    }
    return false;
}

/* True when "a/b" appears as adjacent components. */
bool has_component_pair(const std::string& p, const char* a, const char* b) {
    std::string needle = std::string("/") + a + "/" + b;
    return p.find(needle) != std::string::npos;
}

bool path_hits_protected_token(const std::string& path) {
    std::string p = Str::lower(path);
    for (size_t i = 0; i < p.size(); i++)
        if (p[i] == '\\') p[i] = '/';

    /* Windows critical trees. \WINDOWS\Temp (and \WINNT\Temp) is a supported
       cache source, so it is explicitly allowed. */
    if (has_component(p, "system32") || has_component(p, "syswow64")) return true;
    if (has_component(p, "program files") ||
        has_component(p, "program files (x86)") ||
        has_component(p, "programdata")) return true;
    if (has_component(p, "system volume information") ||
        has_component(p, "$recycle.bin") ||
        has_component(p, "recovery")) return true;
    if (has_component(p, "windows") || has_component(p, "winnt")) {
        if (has_component_pair(p, "windows", "temp")) return false;
        if (has_component_pair(p, "winnt", "temp")) return false;
        return true;
    }

    /* POSIX/Unix critical trees (tested even on Windows so the static helper
       behaves identically everywhere). */
    if (has_component(p, "usr") || has_component(p, "bin") ||
        has_component(p, "sbin") || has_component(p, "etc") ||
        has_component(p, "lib") || has_component(p, "lib32") ||
        has_component(p, "lib64") || has_component(p, "boot") ||
        has_component(p, "proc") || has_component(p, "sys") ||
        has_component(p, "dev") || has_component(p, "root")) {
        return true;
    }
    if (has_component_pair(p, "var", "lib") ||
        has_component_pair(p, "var", "log") ||
        has_component_pair(p, "var", "spool") ||
        has_component_pair(p, "var", "run") ||
        has_component_pair(p, "var", "lock") ||
        has_component_pair(p, "var", "cache") ||
        has_component_pair(p, "var", "db") ||
        has_component_pair(p, "var", "backups") ||
        has_component_pair(p, "var", "mail") ||
        has_component_pair(p, "var", "www")) {
        return true;
    }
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

/* Nonexistent source dirs are skipped silently. Extra (user-supplied) roots
   must additionally be real directories, not symlinks, and not OS/user
   locations that must never be treated as a delete root. */
void add_root(std::vector<ScanRoot>& roots, const std::string& path,
              const std::string& source, bool thumbnail_filter, bool extra) {
    if (path.empty()) return;
    if (!Platform::is_dir(path)) return;
    if (extra) {
        if (Platform::is_symlink(path)) return;
        if (Platform::is_sensitive_path(path)) return;
    }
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

bool CacheCleaner::add_extra_dir(const std::string& path) {
    std::string p = Str::trim(path);
    if (p.empty()) return false;
    if (Platform::is_symlink(p)) return false;
    if (!Platform::is_dir(p)) return false;
    if (Platform::is_sensitive_path(p)) return false;

    std::string norm = Platform::normalize_path(p);
    for (size_t i = 0; i < m_extra_dirs.size(); i++) {
        if (Platform::normalize_path(m_extra_dirs[i]) == norm)
            return true;   /* already present: harmless no-op */
    }
    m_extra_dirs.push_back(p);
    return true;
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
    if (Platform::is_symlink(path)) return false;
    if (is_system_protected(path)) return false;

    std::string base = Str::lower(Platform::basename(path));
    if (base == "boot.ini" || base == "bootmgr" || base == "ntldr" ||
        base == "ntdetect.com" || base == "pagefile.sys" ||
        base == "hiberfil.sys" || base == "swapfile.sys" ||
        base == "win.ini" || base == "system.ini" ||
        base == "desktop.ini" || base == "autorun.inf" ||
        base == "config.sys" || base == "autoexec.bat" ||
        base == "io.sys" || base == "msdos.sys") {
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
        add_root(roots, ie_cache, "ie_cache", false, false);
#else
        const char* xdg = getenv("XDG_CACHE_HOME");
        std::string ie_cache;
        if (xdg && xdg[0] != '\0') {
            ie_cache = std::string(xdg);
        } else {
            ie_cache = Platform::join(Platform::home_dir(), ".cache");
        }
        add_root(roots, ie_cache, "ie_cache", false, false);
#endif
    }

    if (m_clean_user_temp) {
        add_root(roots, Platform::temp_dir(), "user_temp", false, false);
    }

    if (m_clean_windows_temp) {
#ifdef _WIN32
        add_root(roots, Platform::expand_env("%WINDIR%\\Temp"),
                 "windows_temp", false, false);
#endif
    }

    if (m_clean_thumbnails) {
#ifdef _WIN32
        add_root(roots,
                 Platform::expand_env("%USERPROFILE%\\Local Settings\\"
                                      "Application Data\\Microsoft\\Windows\\"
                                      "Explorer"),
                 "thumbnails", true, false);
        add_root(roots,
                 Platform::expand_env("%LOCALAPPDATA%\\Microsoft\\Windows\\"
                                      "Explorer"),
                 "thumbnails", true, false);
#endif
    }

    for (size_t i = 0; i < m_extra_dirs.size(); i++) {
        add_root(roots, m_extra_dirs[i], "extra", false, true);
    }

    for (size_t r = 0; r < roots.size(); r++) {
        std::vector<std::string> entries =
            Platform::list_dir_recursive(roots[r].path);
        size_t scanned = 0;
        for (size_t i = 0; i < entries.size(); i++) {
            if (scanned >= kMaxEntries) break;
            const std::string& path = entries[i];

            /* Never act through a symlink and never escape the scan root. */
            if (Platform::is_symlink(path)) continue;
            if (!Platform::is_within(path, roots[r].path)) continue;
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
            item.root = roots[r].path;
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
            if (item.root.empty() ||
                !Platform::is_within(item.path, item.root) ||
                Platform::is_symlink(item.path) ||
                !is_safe_to_delete(item.path) || is_system_protected(item.path)) {
                item.deleted = false;
                item.error = "refused (unsafe path)";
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