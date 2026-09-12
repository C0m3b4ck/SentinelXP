#include "test_framework.h"
#include "../src/gui/app_state.h"

TEST(app_state_defaults) {
    AppState state;
    ASSERT_TRUE(state.real_time_protection);
    ASSERT_TRUE(state.file_monitor);
    ASSERT_TRUE(state.behaviour_blocker);
    ASSERT_TRUE(state.clipboard_protector);
    ASSERT_TRUE(state.network_monitor);
    ASSERT_TRUE(state.anti_phishing);
    ASSERT_TRUE(state.mitm_detector);
    ASSERT_TRUE(state.packet_inspector);
    ASSERT_FALSE(state.download_prevention);
    ASSERT_TRUE(state.port_fortifier);
    ASSERT_TRUE(state.auto_quarantine);
    ASSERT_TRUE(state.scan_hidden_files);
    ASSERT_FALSE(state.scan_archives);
    ASSERT_TRUE(state.inspect_executables);
    ASSERT_TRUE(state.fuzzy_hash);
    ASSERT_TRUE(state.play_alert_sound);
    ASSERT_FALSE(state.vigilant_mode);
    ASSERT_TRUE(state.anti_lockout);
    ASSERT_TRUE(state.start_with_windows);
    ASSERT_TRUE(state.minimize_to_tray);
    ASSERT_TRUE(state.check_updates);
    ASSERT_FALSE(state.block_suspicious_countries);
    ASSERT_TRUE(state.enable_blacklist);
}

TEST(app_state_scan_defaults) {
    AppState state;
    ASSERT_FALSE(state.scan_in_progress);
    ASSERT_FALSE(state.scan_cancelled);
    ASSERT_EQ(state.scan_progress, 0);
    ASSERT_EQ(state.total_files_scanned, 0);
    ASSERT_EQ(state.threats_found, 0);
    ASSERT_EQ(state.files_quarantined, 0);
}

TEST(app_state_panel_default) {
    AppState state;
    ASSERT_EQ(state.current_panel, AppState::PANEL_HOME);
}

TEST(app_state_reset_stats) {
    AppState state;
    state.total_files_scanned = 100;
    state.threats_found = 5;
    state.files_quarantined = 3;
    ScanResult result;
    result.filepath = "/test/file.exe";
    result.hash = "abc123";
    result.is_threat = true;
    result.threat_name = "TestThreat";
    state.scan_results.push_back(result);
    state.reset_stats();
    ASSERT_EQ(state.total_files_scanned, 0);
    ASSERT_EQ(state.threats_found, 0);
    ASSERT_EQ(state.files_quarantined, 0);
    ASSERT_EQ(state.scan_results.size(), (size_t)0);
}

TEST(app_state_paths) {
    AppState state;
    ASSERT_STREQ(state.settings_path.c_str(), "settings/sentinel.cfg");
    ASSERT_STREQ(state.quarantine_dir.c_str(), "quarantine/");
    ASSERT_STREQ(state.log_path.c_str(), "logs/sentinel.log");
    ASSERT_STREQ(state.hash_db_path.c_str(), "data/malware_hashes.db");
}

TEST(app_state_panel_enum) {
    ASSERT_EQ(AppState::PANEL_HOME, 0);
    ASSERT_EQ(AppState::PANEL_SCAN, 1);
    ASSERT_EQ(AppState::PANEL_SHIELDS, 2);
    ASSERT_EQ(AppState::PANEL_TOOLS, 3);
    ASSERT_EQ(AppState::PANEL_SETTINGS, 4);
    ASSERT_EQ(AppState::PANEL_ABOUT, 5);
    ASSERT_EQ(AppState::PANEL_PASSWORD, 6);
}

RUN_ALL_TESTS()
