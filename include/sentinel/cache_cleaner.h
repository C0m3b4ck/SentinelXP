#ifndef SENTINEL_CACHE_CLEANER_H
#define SENTINEL_CACHE_CLEANER_H

#include <string>
#include <vector>

/*
 * Simple, SAFE cache cleaner: reclaims space from known cache locations
 * (IE/WinINET Temporary Internet Files, user temp, Windows temp, thumbnail
 * caches) plus user-supplied extra folders.
 *
 * Two-phase design:
 *   analyze() enumerates and qualifies files, deleting nothing.
 *   clean()   re-enumerates with the SAME source set and then deletes.
 *
 * Safety is layered:
 *   1. only files under explicitly resolved source directories are ever
 *      considered (we never walk system roots);
 *   2. is_system_protected() blocks well-known OS regions;
 *   3. is_safe_to_delete() additionally blocks boot/swap/system files and
 *      office lock files;
 *   4. clean() re-checks safety immediately before every delete.
 *
 * XP-safe: Windows special-folder lookups go through runtime resolution
 * (compat_SHGetFolderPathA). No C++11 features are used.
 */

struct CacheItem {
    std::string path;
    std::string source;   /* "ie_cache","user_temp","windows_temp","thumbnails","extra" */
    std::string root;     /* source directory this item was enumerated under */
    long long bytes;      /* file size in bytes, 0 if unknown */
    bool will_delete;     /* set by analyze()/clean() for qualifying items */
    bool deleted;         /* set by clean() */
    std::string error;    /* delete failure detail */
    CacheItem() : bytes(0), will_delete(false), deleted(false) {}
};

struct CacheCleanReport {
    std::vector<CacheItem> items;
    int files_found;      /* qualifying files (would delete / deleted) */
    int files_deleted;
    int failed;
    long long freed_bytes;
    std::vector<std::string> errors;
    CacheCleanReport() : files_found(0), files_deleted(0), failed(0), freed_bytes(0) {}
};

class CacheCleaner {
public:
    CacheCleaner();

    void set_clean_ie_cache(bool on);      /* default false */
    void set_clean_user_temp(bool on);     /* default false */
    void set_clean_windows_temp(bool on);  /* default false */
    void set_clean_thumbnails(bool on);    /* default false */
    void set_min_age_days(int days);       /* only files older than this qualify; 0 = any age; default 1 */
    bool add_extra_dir(const std::string& path);  /* extra source; false = rejected as unsafe */
    void clear_extra_dirs();

    CacheCleanReport analyze() const;      /* enumerate + qualify; NEVER deletes */
    CacheCleanReport clean();              /* enumerate + qualify + delete files */

    static bool is_safe_to_delete(const std::string& path);
    static bool is_system_protected(const std::string& path);

private:
    /* Enumerate + qualify every active source dir. When do_delete is true the
       qualifying files are deleted as well (this is what clean() uses). */
    CacheCleanReport run_scan(bool do_delete) const;

    bool m_clean_ie_cache;
    bool m_clean_user_temp;
    bool m_clean_windows_temp;
    bool m_clean_thumbnails;
    int  m_min_age_days;
    std::vector<std::string> m_extra_dirs;
};

#endif /* SENTINEL_CACHE_CLEANER_H */