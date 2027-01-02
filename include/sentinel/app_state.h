#ifndef APP_STATE_H
#define APP_STATE_H

#include <string>
#include <vector>
#include <ctime>

struct ScanResult {
    std::string filepath;
    std::string hash;
    bool is_threat;
    std::string threat_name;
    std::string action_taken;
    /* True for fuzzy/heuristic matches.  Such results may be shown to the
       user but must never be auto-quarantined. */
    bool low_confidence;
    /* True once the file has actually been moved into the quarantine folder
       (auto-quarantine or a manual "Quarantine..." action).  A detected threat
       with this flag still false is sitting on disk untouched - the results
       list labels it "pending move" so the user knows it was not quarantined
       (e.g. while auto-quarantine is disabled). */
    bool quarantined;

    ScanResult() : is_threat(false), low_confidence(false), quarantined(false) {}
};

struct QuarantineEntry {
    std::string original_path;
    std::string quarantine_path;
    std::string hash;
    std::string threat_name;
    std::string timestamp;
};

struct ConnectionInfo {
    unsigned long pid;
    std::string process_name;
    std::string local_addr;
    unsigned short local_port;
    std::string remote_addr;
    unsigned short remote_port;
    std::string state;
    unsigned long socket_inode;   /* POSIX: socket inode for pid resolution */
};

struct IntegrityResult {
    std::string filepath;
    bool exists;
    bool readable;
    bool is_correct_size;
    std::string expected_hash;
    std::string actual_hash;
};

class AppState {
public:
    AppState();

    bool real_time_protection;
    bool file_monitor;
    bool behaviour_blocker;
    bool clipboard_protector;
    bool network_monitor;
    bool anti_phishing;
    bool mitm_detector;
    bool packet_inspector;
    bool download_prevention;
    bool port_fortifier;
    bool auto_quarantine;
    bool scan_hidden_files;
    bool scan_archives;
    bool inspect_executables;
    bool fuzzy_hash;
    bool play_alert_sound;
    bool vigilant_mode;
    bool anti_lockout;
    bool start_with_windows;
    bool minimize_to_tray;
    /* Startup module toggles (Settings > Startup): which protections arm
       themselves automatically when the app launches.  Real-time and network
       reuse the real_time_protection / network_monitor flags above. */
    bool watchdog_on_startup;
    bool quick_scan_on_startup;
    bool check_updates;
    bool block_suspicious_countries;
    bool enable_blacklist;

    /* PUP scanner scope (Tools > PUP page).  Defaults mirror PupScanner's
       own defaults: everything on except scheduled tasks. */
    bool pup_scan_startup;
    bool pup_scan_installed;
    bool pup_scan_browser;
    bool pup_scan_scheduled;
    bool pup_scan_files;

    bool scan_in_progress;
    bool scan_cancelled;
    int scan_progress;
    std::string scan_current_file;
    std::vector<ScanResult> scan_results;
    int total_files_scanned;
    int threats_found;
    int files_quarantined;

    std::vector<QuarantineEntry> quarantine_entries;
    std::vector<ConnectionInfo> active_connections;

    /* Persisted main-window geometry (GUI).  win_w/win_h == 0 means
       "not saved yet": the window keeps its built-in default size. */
    int win_x;
    int win_y;
    int win_w;
    int win_h;

    std::string settings_path;
    std::string quarantine_dir;
    std::string log_path;
    std::string hash_db_path;

    void reset_stats();
};

#endif
