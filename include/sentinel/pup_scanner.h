#ifndef SENTINEL_PUP_SCANNER_H
#define SENTINEL_PUP_SCANNER_H

#include <string>
#include <vector>

/*
 * Behavior-based PUP / adware scanner.
 *
 * Finds *potentially unwanted programs* by behaviour rather than by hash:
 *
 *   - ad-serving toolbars, coupon/deals/savings adware,
 *   - fake "optimizers"/"boosters"/"registry cleaners",
 *   - fake security tools ("XP Antivirus 2012", "Windows Security Tool"),
 *   - browser-homepage hijacks to known PUP domains,
 *   - silent auto-start entries (registry Run keys, Startup folders).
 *
 * Scanned surfaces (Windows): registry Run/RunOnce keys, Uninstall product
 * names, IE Start Page, Startup folders, user-supplied scan dirs, optional
 * best-effort scheduled-task scan.  On POSIX the registry surfaces are skipped
 * and autostart folders (~/.config/autostart, ~/.local/share/autostart) plus
 * user-supplied dirs are scanned, so the module is fully unit-testable on any
 * host.
 *
 * The classifiers (classify_name, is_known_pup_name, looks_like_adware,
 * looks_like_fake_security, is_suspicious_homepage) are pure functions with no
 * OS calls.  A configurable confidence threshold (default 50) keeps reports
 * quiet.  Rules are substring patterns loaded from a simple text file:
 *
 *     pattern|kind|confidence
 *
 * Rule configuration is PROCESS-WIDE (loaded at startup or from a rules file)
 * so the pure classifiers reflect the currently loaded rules even when they
 * are called without a scanner instance.  Every PupScanner refreshes the
 * process rules from the built-in table on construction.
 *
 * This module intentionally replaces the old hash-only PUP check: a PUP is
 * recognised by where it lives and what it is called, not by a known hash.
 * XP-safe: registry/folder access happens through Win32 APIs available on XP.
 */

struct PupFinding {
    std::string location;    /* path or registry key\value */
    std::string kind;        /* "adware","toolbar","fake_optimizer",
                                "browser_hijack","bundleware","spam","generic" */
    std::string evidence;    /* short human-readable trigger */
    int confidence;          /* 0..100 */
    bool auto_start;         /* persists across reboot */

    PupFinding() : confidence(0), auto_start(false) {}
};

struct PupScanReport {
    std::vector<PupFinding> findings;
    int dirs_scanned;
    int files_scanned;
    int registry_entries_scanned;

    PupScanReport() : dirs_scanned(0), files_scanned(0),
                      registry_entries_scanned(0) {}
};

class PupScanner {
public:
    PupScanner();

    void set_threshold(int confidence);        /* findings below threshold are dropped */
    int threshold() const;
    void set_scan_startup(bool on);            /* Run keys + startup folders (default true) */
    void set_scan_installed(bool on);          /* Uninstall registry keys (default true) */
    void set_scan_browser(bool on);            /* IE start page (default true) */
    void set_scan_scheduled_tasks(bool on);    /* best-effort (default false) */
    void set_scan_files(bool on);              /* filename scan of dirs (default true) */
    void add_scan_dir(const std::string& path);
    void clear_scan_dirs();

    void load_default_rules();
    bool load_rules(const std::string& path);  /* replaces the rule list */
    bool save_rules(const std::string& path) const;

    PupScanReport scan() const;

    /* Pure classifiers - no OS calls, unit-testable on any host. */
    static bool classify_name(const std::string& name, std::string& kind,
                              int& confidence);
    static bool is_known_pup_name(const std::string& name);
    static bool looks_like_adware(const std::string& name);
    static bool looks_like_fake_security(const std::string& name);
    static bool is_suspicious_homepage(const std::string& url);

private:
    void scan_directory_for_files(PupScanReport& rep,
                                  const std::string& dir,
                                  bool is_startup) const;
    void scan_file_name(PupScanReport& rep,
                        const std::string& dir,
                        const std::string& full_path,
                        bool is_startup) const;
    bool location_contains_startup(const std::string& dir) const;

#ifdef _WIN32
    void scan_registry_run_keys(PupScanReport& rep) const;
    void scan_registry_installed(PupScanReport& rep) const;
    void scan_registry_browser(PupScanReport& rep) const;
    void scan_scheduled_tasks(PupScanReport& rep) const;
#endif

    int threshold_;
    bool scan_startup_;
    bool scan_installed_;
    bool scan_browser_;
    bool scan_scheduled_tasks_;
    bool scan_files_;
    std::vector<std::string> extra_dirs_;
};

#endif /* SENTINEL_PUP_SCANNER_H */