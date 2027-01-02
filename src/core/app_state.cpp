#include "sentinel/app_state.h"

AppState::AppState()
    : real_time_protection(true)
    , file_monitor(true)
    , behaviour_blocker(true)
    , clipboard_protector(true)
    , network_monitor(true)
    , anti_phishing(true)
    , mitm_detector(true)
    , packet_inspector(true)
    , download_prevention(false)
    , port_fortifier(true)
    , auto_quarantine(false)
    , scan_hidden_files(true)
    , scan_archives(false)
    , inspect_executables(true)
    , fuzzy_hash(true)
    , play_alert_sound(true)
    , vigilant_mode(false)
    , anti_lockout(true)
    , start_with_windows(true)
    , minimize_to_tray(true)
    , watchdog_on_startup(false)
    , quick_scan_on_startup(false)
    , check_updates(true)
    , block_suspicious_countries(false)
    , enable_blacklist(true)
    , pup_scan_startup(true)
    , pup_scan_installed(true)
    , pup_scan_browser(true)
    , pup_scan_scheduled(false)
    , pup_scan_files(true)
    , scan_in_progress(false)
    , scan_cancelled(false)
    , scan_progress(0)
    , total_files_scanned(0)
    , threats_found(0)
    , files_quarantined(0)
    , win_x(0)
    , win_y(0)
    , win_w(980)
    , win_h(680)
    , settings_path("settings/sentinel.cfg")
    , quarantine_dir("quarantine/")
    , log_path("logs/sentinel.log")
    , hash_db_path("data/malware_hashes.db")
{
}

void AppState::reset_stats() {
    total_files_scanned = 0;
    threats_found = 0;
    files_quarantined = 0;
    scan_results.clear();
}
