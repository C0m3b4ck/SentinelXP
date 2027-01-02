#ifndef SENTINEL_ENGINE_H
#define SENTINEL_ENGINE_H

#include <string>
#include <vector>

#include "sentinel/app_state.h"
#include "sentinel/settings.h"
#include "sentinel/hash_db.h"
#include "sentinel/scanner.h"
#include "sentinel/quarantine.h"
#include "sentinel/integrity.h"
#include "sentinel/realtime.h"
#include "sentinel/network.h"
#include "sentinel/fortifier.h"
#include "sentinel/telemetry.h"
#include "sentinel/hardening_survey.h"
#include "sentinel/yara.h"
#include "sentinel/sandbox.h"
#include "sentinel/pe_parser.h"
#include "sentinel/filename_analyzer.h"
#include "sentinel/pup_scanner.h"
#include "sentinel/cache_cleaner.h"
#include "sentinel/sysdir_monitor.h"
#include "sentinel/tools.h"

/*
 * SentinelEngine - the single engine facade.
 *
 * The UI rule of this project: there is no GUI in the core, and there is no
 * "CLI-only" API either.  SentinelEngine is THE interface.  The command-line
 * front-end (src/cli) and any future user-made GUI both construct engine
 * objects, call the same methods, and receive the same plain structs
 * (std::string / std::vector / plain C++ types).  A GUI never needs to know
 * the CLI exists and vice versa.
 *
 * Ownership: the engine owns one instance of every engine module.  Front-ends
 * go through `engine.<module>()` accessors OR through the thin convenience
 * wrappers below.  Both styles surface exactly the same data.
 *
 * Lifecycle:
 *   SentinelEngine e;
 *   if (!e.init()) return;      // creates dirs, loads settings + hash db
 *   ... use ...
 *   e.shutdown();               // saves state, stops monitors, closes log
 */

class SentinelEngine {
public:
    SentinelEngine();
    ~SentinelEngine();

    /* ---- lifecycle ---- */
    bool init(const std::string& app_dir = "");   /* "" = defaults under the exe dir */
    void shutdown();
    bool initialized() const;

    /* ---- front-end / identity ---- */
    static std::string version();                 /* "0.3.0"        */
    static std::string codename();                /* "Detection"       */
    static std::string platform_name();           /* "Windows XP" / "Linux" ... */
    std::string status_summary() const;           /* multi-line plain-text status */

    /* ---- persistent state ---- */
    AppState& state();
    const AppState& state() const;
    bool save_settings();
    bool load_settings();
    void reset_settings();                        /* defaults + save */

    /* ---- module accessors (the same API a GUI would use) ---- */
    Settings& settings();
    HashDatabase& hash_db();
    Scanner& scanner();
    QuarantineManager& quarantine();
    IntegrityChecker& integrity();
    RealtimeMonitor& realtime();
    NetworkMonitor& network();
    ClipboardProtector& clipboard();
    PacketInspector& packet_inspector();
    Fortifier& fortifier();
    Telemetry& telemetry();
    HardeningSurvey& survey();
    PupScanner& pup_scanner();
    CacheCleaner& cache_cleaner();
    SysDirMonitor& sysdir_monitor();
    MetadataWiper& metadata_wiper();
    TempCleaner& temp_cleaner();
    ExeInspector& exe_inspector();
    ActivityWiper& activity_wiper();
    RootkitScanner& rootkit_scanner();
    Sandbox& sandbox();
    YaraEngine& yara();

    /* ---- scanning conveniences ---- */
    void scan_file(const std::string& path);
    void scan_directory(const std::string& path, bool recursive);
    void scan_custom(const std::string& path, bool recursive);
    void scan_quick();
    void scan_full();
    void stop_scan();
    bool scan_in_progress() const;
    int  scan_progress() const;
    std::string scan_current_file() const;
    int  threats_found() const;
    int  files_scanned() const;
    const std::vector<ScanResult>& scan_results() const;
    bool check_file(const std::string& path, ScanResult& out);  /* single-file check, no scan log */

    /* ---- quarantine conveniences ---- */
    const std::vector<QuarantineEntry>& quarantine_list() const;
    bool quarantine_file(const std::string& path, const std::string& threat_name);
    bool quarantine_restore(int index);
    bool quarantine_delete(int index);
    bool quarantine_delete_all();

    /* ---- shields conveniences ---- */
    bool realtime_start(const std::string& watch_dir);
    bool realtime_stop();
    bool realtime_running() const;
    bool network_start();
    bool network_stop();
    bool network_running() const;

    /* ---- clipboard conveniences ---- */
    bool clipboard_start();
    bool clipboard_stop();
    bool clipboard_running() const;

    /* ---- packet capture conveniences ---- */
    bool packet_start(const std::string& interface_name = "");
    bool packet_stop();
    bool packet_capturing() const;

    /* ---- network list management conveniences ---- */
    std::string blacklist_path() const;
    std::string phishing_path() const;
    bool blacklist_add(const std::string& ip,
                       const std::string& country = "",
                       const std::string& reason = "");
    bool blacklist_remove(const std::string& ip);
    bool blacklist_save();
    bool blacklist_reload();
    bool phishing_add(const std::string& domain,
                      const std::string& target_site = "",
                      int severity = 1);
    bool phishing_remove(const std::string& domain);
    bool phishing_save();
    bool phishing_reload();

    /* ---- fortifier conveniences ---- */
    std::vector<PortRule> port_rules() const;
    bool port_block(unsigned short port);
    bool port_unblock(unsigned short port);
    bool port_is_blocked(unsigned short port) const;
    bool fortify_apply_all();
    bool fortify_restore_all();

    /* ---- hardening conveniences ---- */
    HardeningReport hardening_report() const;            /* pure analysis */
    ApplyResult hardening_apply(const HardeningReport& r,
                                bool dry_run = true);    /* dry-run default: SAFE */
    std::vector<LocalServiceState> hardening_service_states() const;

    /* ---- startup registration conveniences ----
     * Logon auto-start via the HKCU Run key.  The GUI mirrors these to the
     * "start with Windows" setting; init() keeps them in sync on launch. */
    bool add_to_startup();
    bool remove_from_startup();
    bool in_startup() const;

    /* ---- telemetry conveniences ---- */
    void telemetry_begin_session();
    TelemetrySnapshot telemetry_snapshot() const;

private:
    SentinelEngine(const SentinelEngine&);
    SentinelEngine& operator=(const SentinelEngine&);

    AppState state_;
    HashDatabase db_;
    Settings settings_;
    Scanner scanner_;
    QuarantineManager quarantine_;
    IntegrityChecker integrity_;
    RealtimeMonitor realtime_;
    NetworkMonitor network_;
    Fortifier fortifier_;
    Telemetry telemetry_;
    HardeningSurvey survey_;
    PupScanner pup_scanner_;
    CacheCleaner cache_cleaner_;
    SysDirMonitor sysdir_monitor_;
    MetadataWiper metadata_wiper_;
    TempCleaner temp_cleaner_;
    ExeInspector exe_inspector_;
    ActivityWiper activity_wiper_;
    RootkitScanner rootkit_scanner_;
    Sandbox sandbox_;
    YaraEngine yara_;
    ClipboardProtector clipboard_;
    PacketInspector packet_;
    bool initialized_;
};

#endif /* SENTINEL_ENGINE_H */