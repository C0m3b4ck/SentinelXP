#include "sentinel/pup_scanner.h"
#include "sentinel/platform.h"
#include "sentinel/util.h"

#include <cstdio>
#include <cstring>

#ifdef _WIN32
#include <windows.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

/* =====================================================================
 * Rule storage.
 *
 * Rules are process-wide configuration (see the header comment).  The built-in
 * table is compiled in; load_rules() replaces the custom list; every scanner
 * construction restores the built-in table so classifiers and scans always see
 * a consistent rule set.  classify_name() is a pure function over these lists.
 * ===================================================================== */

struct BuiltinRule {
    const char* pattern;
    const char* kind;
    int confidence;
};

static const BuiltinRule k_builtin_rules[] = {
    { "toolbar",          "toolbar",         55 },
    { "coupon printer",   "adware",          75 },
    { "coupon",           "adware",          70 },
    { "deals",            "adware",          60 },
    { "savings",          "adware",          60 },
    { "gift",             "adware",          50 },
    { "top sites",        "adware",          55 },
    { "searchprotect",    "browser_hijack",  85 },
    { "conduit",          "browser_hijack",  80 },
    { "funmoods",         "browser_hijack",  80 },
    { "ilyrics",          "adware",          75 },
    { "dealply",          "adware",          75 },
    { "delta-homes",      "browser_hijack",  80 },
    { "sweetim",          "adware",          75 },
    { "snap.do",          "browser_hijack",  80 },
    { "trovi",            "browser_hijack",  75 },
    { "gomezpeer",        "adware",          70 },
    { "optimizer",        "fake_optimizer",  55 },
    { "speedup",          "fake_optimizer",  55 },
    { "speed up",         "fake_optimizer",  60 },
    { "booster",          "fake_optimizer",  55 },
    { "registry cleaner", "fake_optimizer",  60 },
    { "pc cleaner",       "fake_optimizer",  55 },
    { "driver updater",   "fake_optimizer",  55 },
    { "mysearchdial",     "browser_hijack",  85 },
    { "open candy",       "bundleware",      70 },
    { "bundle",           "bundleware",      50 },
    { "ilib",             "spam",            70 }
};
static const size_t k_builtin_rule_count =
    sizeof(k_builtin_rules) / sizeof(k_builtin_rules[0]);

struct CustomRule {
    std::string pattern;
    std::string kind;
    int confidence;
    CustomRule() : confidence(0) {}
};

static std::vector<CustomRule> g_custom_rules;

static void reset_to_builtins() {
    g_custom_rules.clear();
}

/* =====================================================================
 * Constructor / configuration
 * ===================================================================== */

PupScanner::PupScanner()
    : threshold_(50),
      scan_startup_(true),
      scan_installed_(true),
      scan_browser_(true),
      scan_scheduled_tasks_(false),
      scan_files_(true) {
    reset_to_builtins();
}

void PupScanner::set_threshold(int confidence) { threshold_ = confidence; }
int PupScanner::threshold() const { return threshold_; }
void PupScanner::set_scan_startup(bool on) { scan_startup_ = on; }
void PupScanner::set_scan_installed(bool on) { scan_installed_ = on; }
void PupScanner::set_scan_browser(bool on) { scan_browser_ = on; }
void PupScanner::set_scan_scheduled_tasks(bool on) { scan_scheduled_tasks_ = on; }
void PupScanner::set_scan_files(bool on) { scan_files_ = on; }

void PupScanner::add_scan_dir(const std::string& path) {
    extra_dirs_.push_back(path);
}

void PupScanner::clear_scan_dirs() {
    extra_dirs_.clear();
}

/* =====================================================================
 * Pure classifiers
 * ===================================================================== */

bool PupScanner::looks_like_fake_security(const std::string& name) {
    std::string n = Str::lower(name);
    static const char* tokens_first[] = {
        "antivirus", " security", "defender", "removal tool", "total security"
    };
    static const char* tokens_second[] = {
        "2010", "2011", "2012", "2013", "2014", "2015",
        "pro", "live", "xp", "tool"
    };
    static const char* legit[] = {
        "windows defender", "microsoft security essentials", "avast", "avg",
        "avira", "bitdefender", "kaspersky", "malwarebytes", "norton",
        "mcafee", "eset", "sophos"
    };
    bool first = false, second = false;
    for (size_t i = 0; i < sizeof(tokens_first) / sizeof(tokens_first[0]); i++) {
        if (Str::contains(n, tokens_first[i])) { first = true; break; }
    }
    if (!first) return false;
    for (size_t i = 0; i < sizeof(tokens_second) / sizeof(tokens_second[0]); i++) {
        if (Str::contains(n, tokens_second[i])) { second = true; break; }
    }
    if (!second) return false;
    for (size_t i = 0; i < sizeof(legit) / sizeof(legit[0]); i++) {
        if (Str::contains(n, legit[i])) return false;
    }
    return true;
}

bool PupScanner::looks_like_adware(const std::string& name) {
    std::string n = Str::lower(name);
    static const char* tokens[] = {
        "coupon", "deals", "savings", "gift card", "free gift",
        "top sites", "horoscope", "earn points"
    };
    for (size_t i = 0; i < sizeof(tokens) / sizeof(tokens[0]); i++) {
        if (Str::contains(n, tokens[i])) return true;
    }
    return false;
}

bool PupScanner::is_known_pup_name(const std::string& name) {
    std::string kind;
    int confidence = 0;
    return classify_name(name, kind, confidence);
}

bool PupScanner::classify_name(const std::string& name, std::string& kind,
                               int& confidence) {
    std::string n = Str::lower(name);
    kind = "";
    confidence = 0;

    /* Built-in behaviour detectors first (they set a floor). */
    if (looks_like_fake_security(n)) {
        kind = "fake_optimizer";
        confidence = 80;
    } else if (looks_like_adware(n)) {
        kind = "adware";
        confidence = 65;
    }

    /* Built-in substring rules. */
    for (size_t i = 0; i < k_builtin_rule_count; i++) {
        if (!Str::contains(n, k_builtin_rules[i].pattern)) continue;
        if (k_builtin_rules[i].confidence > confidence) {
            kind = k_builtin_rules[i].kind;
            confidence = k_builtin_rules[i].confidence;
        }
    }

    /* Custom rules loaded from a file. */
    for (size_t i = 0; i < g_custom_rules.size(); i++) {
        if (!Str::contains(n, g_custom_rules[i].pattern)) continue;
        if (g_custom_rules[i].confidence > confidence) {
            kind = g_custom_rules[i].kind;
            confidence = g_custom_rules[i].confidence;
        }
    }
    return confidence > 0;
}

bool PupScanner::is_suspicious_homepage(const std::string& url) {
    std::string u = Str::lower(url);
    /* Real search engines are always fine. */
    if (Str::contains(u, "google.com/search") ||
        Str::contains(u, "bing.com/search") ||
        Str::contains(u, "search.yahoo.com") ||
        Str::contains(u, "duckduckgo.com")) {
        return false;
    }
    static const char* hijack_hosts[] = {
        "search.conduit", "search.mysearch", "funmoods", "searchprotect",
        "delta-homes", "sweetim", "snap.do", "trovi", "gomezpeer",
        "mysearchdial", "ilib", "search.loadone", "home.1t3tb"
    };
    for (size_t i = 0; i < sizeof(hijack_hosts) / sizeof(hijack_hosts[0]); i++) {
        if (Str::contains(u, hijack_hosts[i])) return true;
    }
    return false;
}

/* =====================================================================
 * Rules file persistence
 * ===================================================================== */

void PupScanner::load_default_rules() {
    reset_to_builtins();
}

bool PupScanner::load_rules(const std::string& path) {
    FILE* f = std::fopen(path.c_str(), "r");
    if (!f) return false;
    std::vector<CustomRule> loaded;
    char line[1024];
    while (std::fgets(line, sizeof(line), f)) {
        std::string s = Str::trim(line);
        if (s.empty() || s[0] == '#') continue;
        std::vector<std::string> parts = Str::split(s, '|');
        if (parts.size() != 3) continue;
        std::string pattern = Str::trim(parts[0]);
        std::string kind = Str::trim(parts[1]);
        int conf = (int)Str::atol_(Str::trim(parts[2]));
        if (pattern.empty() || conf <= 0 || conf > 100) continue;
        CustomRule r;
        r.pattern = Str::lower(pattern);
        r.kind = kind;
        r.confidence = conf;
        loaded.push_back(r);
    }
    std::fclose(f);
    if (loaded.empty()) return false;
    g_custom_rules = loaded;
    return true;
}

bool PupScanner::save_rules(const std::string& path) const {
    FILE* f = std::fopen(path.c_str(), "w");
    if (!f) return false;
    bool ok = true;
    for (size_t i = 0; i < g_custom_rules.size(); i++) {
        if (std::fprintf(f, "%s|%s|%d\n", g_custom_rules[i].pattern.c_str(),
                         g_custom_rules[i].kind.c_str(),
                         g_custom_rules[i].confidence) < 0) {
            ok = false;
            break;
        }
    }
    std::fclose(f);
    return ok;
}

/* =====================================================================
 * Scanning
 * ===================================================================== */

bool PupScanner::location_contains_startup(const std::string& dir) const {
    std::string u = Str::upper(Platform::basename(dir));
    if (u == "STARTUP") return true;
    if (Str::contains(u, "START MENU")) return true;
    return false;
}

void PupScanner::scan_file_name(PupScanReport& rep,
                                const std::string& dir,
                                const std::string& full_path,
                                bool is_startup) const {
    std::string name = Platform::basename(full_path);
    std::string kind;
    int confidence = 0;
    if (!classify_name(name, kind, confidence)) return;
    if (confidence < threshold_) return;

    PupFinding f;
    f.location = full_path;
    f.kind = kind;
    f.confidence = confidence;
    f.auto_start = is_startup || location_contains_startup(dir);
    f.evidence = "name matches PUP pattern (kind '" + kind + "')";
    rep.findings.push_back(f);
}

void PupScanner::scan_directory_for_files(PupScanReport& rep,
                                          const std::string& dir,
                                          bool is_startup) const {
    rep.dirs_scanned++;
    std::vector<std::string> items = Platform::list_dir(dir);
    for (size_t i = 0; i < items.size(); i++) {
        if (rep.files_scanned >= 20000) return;   /* bounded scan */
        if (Platform::is_dir(items[i])) {
            scan_directory_for_files(rep, items[i], is_startup);
        } else if (Platform::is_file(items[i])) {
            rep.files_scanned++;
            scan_file_name(rep, dir, items[i], is_startup);
        }
    }
}

#ifdef _WIN32

static void classify_registry_value(PupScanReport& rep, const PupScanner& scanner,
                                    const std::string& location,
                                    const std::string& value_name,
                                    const std::string& value_data) {
    std::string kind;
    int confidence = 0;
    bool matched = false;

    if (scanner.classify_name(value_name, kind, confidence) &&
        confidence >= scanner.threshold()) {
        matched = true;
    }
    if (!matched) {
        std::string data_name = Platform::basename(value_data);
        if (!data_name.empty() &&
            scanner.classify_name(data_name, kind, confidence) &&
            confidence >= scanner.threshold()) {
            matched = true;
        }
    }
    if (!matched) return;

    PupFinding f;
    f.location = location.empty() ? value_name : location + "\\" + value_name;
    f.kind = kind;
    f.confidence = confidence;
    f.auto_start = true;
    f.evidence = "registry auto-start value matches PUP pattern";
    rep.findings.push_back(f);
}

void PupScanner::scan_registry_run_keys(PupScanReport& rep) const {
    struct RunKey {
        HKEY root;
        const char* sub;
    };
    static const RunKey keys[] = {
        { HKEY_CURRENT_USER,  "Software\\Microsoft\\Windows\\CurrentVersion\\Run" },
        { HKEY_CURRENT_USER,  "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" },
        { HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\Run" },
        { HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" }
    };
    for (size_t k = 0; k < sizeof(keys) / sizeof(keys[0]); k++) {
        HKEY hkey = NULL;
        if (RegOpenKeyExA(keys[k].root, keys[k].sub, 0, KEY_READ, &hkey) != ERROR_SUCCESS)
            continue;
        char value_name[512];
        unsigned char value_data[1024];
        DWORD idx = 0;
        while (true) {
            DWORD vn = sizeof(value_name);
            DWORD vd = sizeof(value_data);
            DWORD type = 0;
            LONG rc = RegEnumValueA(hkey, idx, value_name, &vn, NULL, &type,
                                    value_data, &vd);
            if (rc == ERROR_NO_MORE_ITEMS) break;
            if (rc != ERROR_SUCCESS) { if (rc == ERROR_MORE_DATA) { idx++; continue; } break; }
            rep.registry_entries_scanned++;
            std::string data;
            if (vd > 0) data.assign(reinterpret_cast<char*>(value_data), vd);
            while (!data.empty() && data[data.size() - 1] == '\0')
                data.erase(data.size() - 1, 1);
            std::string loc = std::string(keys[k].root == HKEY_CURRENT_USER
                                              ? "HKCU\\" : "HKLM\\")
                              + keys[k].sub;
            classify_registry_value(rep, *this, loc, value_name, data);
            idx++;
        }
        RegCloseKey(hkey);
    }
}

void PupScanner::scan_registry_installed(PupScanReport& rep) const {
    struct UninstKey {
        HKEY root;
        const char* sub;
    };
    static const UninstKey keys[] = {
        { HKEY_LOCAL_MACHINE,
          "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall" },
        { HKEY_CURRENT_USER,
          "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall" },
        { HKEY_LOCAL_MACHINE,
          "Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall" }
    };
    for (size_t k = 0; k < sizeof(keys) / sizeof(keys[0]); k++) {
        HKEY hkey = NULL;
        if (RegOpenKeyExA(keys[k].root, keys[k].sub, 0, KEY_READ, &hkey) != ERROR_SUCCESS)
            continue;
        char sub_name[512];
        DWORD idx = 0;
        while (true) {
            DWORD sn = sizeof(sub_name);
            LONG rc = RegEnumKeyExA(hkey, idx, sub_name, &sn, NULL, NULL, NULL, NULL);
            if (rc == ERROR_NO_MORE_ITEMS) break;
            if (rc != ERROR_SUCCESS) break;
            rep.registry_entries_scanned++;

            HKEY app_key = NULL;
            std::string app_sub = std::string(keys[k].sub) + "\\" + sub_name;
            if (RegOpenKeyExA(keys[k].root, app_sub.c_str(), 0, KEY_READ,
                              &app_key) == ERROR_SUCCESS) {
                char display[1024];
                DWORD dn = sizeof(display);
                DWORD type = 0;
                if (RegQueryValueExA(app_key, "DisplayName", NULL, &type,
                                     reinterpret_cast<unsigned char*>(display),
                                     &dn) == ERROR_SUCCESS && type == REG_SZ) {
                    std::string product(display, dn > 0 ? dn : 0);
                    while (!product.empty() && product[product.size() - 1] == '\0')
                        product.erase(product.size() - 1, 1);
                    std::string kind;
                    int confidence = 0;
                    if (classify_name(product, kind, confidence) &&
                        confidence >= threshold_) {
                        PupFinding f;
                        f.location = std::string(keys[k].root == HKEY_CURRENT_USER
                                                     ? "HKCU\\" : "HKLM\\")
                                     + app_sub;
                        f.kind = kind;
                        f.confidence = confidence;
                        f.auto_start = false;
                        f.evidence = "installed product name matches PUP pattern";
                        rep.findings.push_back(f);
                    }
                }
                RegCloseKey(app_key);
            }
            idx++;
        }
        RegCloseKey(hkey);
    }
}

void PupScanner::scan_registry_browser(PupScanReport& rep) const {
    static const HKEY roots[] = { HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER };
    static const char* sub = "Software\\Microsoft\\Internet Explorer\\Main";
    for (size_t k = 0; k < sizeof(roots) / sizeof(roots[0]); k++) {
        HKEY hkey = NULL;
        if (RegOpenKeyExA(roots[k], sub, 0, KEY_READ, &hkey) != ERROR_SUCCESS)
            continue;
        char start_page[4096];
        DWORD len = sizeof(start_page);
        DWORD type = 0;
        if (RegQueryValueExA(hkey, "Start Page", NULL, &type,
                             reinterpret_cast<unsigned char*>(start_page),
                             &len) == ERROR_SUCCESS) {
            std::string page(start_page, len > 0 ? len : 0);
            while (!page.empty() && page[page.size() - 1] == '\0')
                page.erase(page.size() - 1, 1);
            rep.registry_entries_scanned++;
            if (is_suspicious_homepage(page)) {
                PupFinding f;
                f.location = std::string(roots[k] == HKEY_CURRENT_USER
                                             ? "HKCU\\" : "HKLM\\")
                             + std::string(sub) + "\\Start Page";
                f.kind = "browser_hijack";
                f.confidence = 75;
                f.auto_start = false;
                f.evidence = "homepage hijack: " + page;
                rep.findings.push_back(f);
            }
        }
        RegCloseKey(hkey);
    }
}

void PupScanner::scan_scheduled_tasks(PupScanReport& rep) const {
    FILE* p = _popen("schtasks /query /fo csv /v", "r");
    if (!p) return;
    char line[4096];
    int emitted = 0;
    while (emitted < 50 && std::fgets(line, sizeof(line), p)) {
        std::string s = Str::lower(line);
        std::string kind;
        int confidence = 0;
        if (!classify_name(s, kind, confidence)) continue;
        if (confidence < threshold_) continue;
        PupFinding f;
        f.location = "scheduled task: " + std::string(Str::trim(line));
        f.kind = kind;
        f.confidence = confidence;
        f.auto_start = true;
        f.evidence = "scheduled task references PUP pattern";
        rep.findings.push_back(f);
        emitted++;
    }
    _pclose(p);
}

#endif /* _WIN32 */

PupScanReport PupScanner::scan() const {
    PupScanReport rep;

    if (scan_files_) {
        /* Startup folders come first so their files get auto_start=true. */
        std::vector<std::string> startup_dirs;
#ifdef _WIN32
        std::string user_startup = Platform::expand_env(
            "%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup");
        std::string all_user_startup = Platform::expand_env(
            "%ALLUSERSPROFILE%\\Start Menu\\Programs\\Startup");
        if (!user_startup.empty() && Platform::is_dir(user_startup))
            startup_dirs.push_back(user_startup);
        if (!all_user_startup.empty() && Platform::is_dir(all_user_startup))
            startup_dirs.push_back(all_user_startup);
#else
        std::string home = Platform::home_dir();
        if (!home.empty()) {
            std::string d1 = Platform::join(home, ".config/autostart");
            std::string d2 = Platform::join(home, ".local/share/autostart");
            if (Platform::is_dir(d1)) startup_dirs.push_back(d1);
            if (Platform::is_dir(d2)) startup_dirs.push_back(d2);
        }
#endif
        for (size_t i = 0; i < startup_dirs.size(); i++) {
            if (Platform::is_dir(startup_dirs[i])) {
                scan_directory_for_files(rep, startup_dirs[i], true);
            }
        }
        for (size_t i = 0; i < extra_dirs_.size(); i++) {
            if (Platform::is_dir(extra_dirs_[i])) {
                scan_directory_for_files(rep, extra_dirs_[i],
                                         location_contains_startup(extra_dirs_[i]));
            }
        }
    }

#ifdef _WIN32
    if (scan_startup_) scan_registry_run_keys(rep);
    if (scan_installed_) scan_registry_installed(rep);
    if (scan_browser_) scan_registry_browser(rep);
    if (scan_scheduled_tasks_) scan_scheduled_tasks(rep);
#endif

    return rep;
}