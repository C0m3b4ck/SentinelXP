#ifndef SENTINEL_PLATFORM_H
#define SENTINEL_PLATFORM_H

#include <string>
#include <vector>
#include "sentinel/compat.h"

/*
 * Platform abstraction: OS identification, capability queries and all
 * filesystem/path work.  Everything OS-specific lives here so the modules stay
 * portable and never accidentally pull in a Vista+ import on XP.
 */

class Platform {
public:
    struct OsInfo {
        std::string name;      /* "Windows XP", "Windows 95", "Linux" ... */
        bool is_windows;
        bool is_win9x;
        bool is_nt;
        bool is_nt4;
        bool is_2000;
        bool is_xp;
        bool is_xp_sp2_or_later;
        bool is_vista_or_later;
        bool is_64bit;
        unsigned int major;
        unsigned int minor;
    };

    /* ---- OS ---- */
    static const OsInfo& os();
    static std::string os_name();
    static bool is_windows();
    static bool is_win9x();
    static bool is_xp_or_later();

    /* Capability flags resolved at runtime (never link-time). */
    static bool supports_sha256_cryptoapi();      /* Vista+ */
    static bool supports_directory_watch();       /* NT-based */
    static bool supports_firewall_api();          /* XP SP2+ */
    static bool supports_tcp_table();             /* 2000+ */
    static bool supports_extended_tcp_table();    /* Vista+ */

    /* ---- paths ---- */
    static std::string join(const std::string& a, const std::string& b);
    static std::string basename(const std::string& path);
    static std::string dirname(const std::string& path);
    static std::string extension(const std::string& path);   /* ".exe", lowercase */
    static std::string exe_dir();
    static std::string home_dir();
    static std::string temp_dir();
    static std::string appdata_dir();
    static std::string config_dir();   /* <exe>/settings */
    static std::string data_dir();     /* <exe>/data */
    static std::string logs_dir();     /* <exe>/logs */
    static std::string quarantine_dir();
    static std::string cwd();
    static std::string expand_env(const std::string& s);

    /* ---- filesystem ---- */
    static bool exists(const std::string& path);
    static bool is_dir(const std::string& path);
    static bool is_file(const std::string& path);
    static bool is_symlink(const std::string& path);
    static bool make_dir(const std::string& path);            /* recursive */
    static bool delete_file(const std::string& path);
    static bool move_file(const std::string& from, const std::string& to);
    static bool copy_file(const std::string& from, const std::string& to);
    /* Replace `to` with `from` in one step where the OS allows it. Callers
       must only pass files they own. */
    static bool replace_file(const std::string& from, const std::string& to);
    static long long file_size(const std::string& path);
    static long long file_mtime(const std::string& path);
    static std::vector<std::string> list_dir(const std::string& path);
    /* Recursive walk that never follows symlinks and is depth/entry bounded.
       The overload takes an explicit entry budget (0 = built-in default), so
       callers that only need a preview can keep the result set small. */
    static std::vector<std::string> list_dir_recursive(const std::string& path);
    static std::vector<std::string> list_dir_recursive(const std::string& path,
                                                       size_t max_entries);

    /* ---- path safety helpers ----
       normalize_path() is a lexical (no filesystem access) canonical form used
       only for comparisons: absolute, '/'-separated, no "." or ".." segments.
       is_within() is a parent/child containment test. is_sensitive_path()
       identifies OS/user locations that must never be used as a delete root. */
    static std::string normalize_path(const std::string& path);
    static bool is_within(const std::string& path, const std::string& parent);
    static bool is_sensitive_path(const std::string& path);
};

#endif /* SENTINEL_PLATFORM_H */
