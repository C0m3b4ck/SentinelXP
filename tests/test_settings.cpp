#include "test_framework.h"
#include "../src/gui/settings.h"
#include "../src/gui/app_state.h"
#include <fstream>
#include <cstdio>

TEST(settings_load_nonexistent) {
    Settings settings;
    AppState state;
    bool loaded = settings.load("/nonexistent/path.cfg", state);
    ASSERT_FALSE(loaded);
}

TEST(settings_set_defaults) {
    Settings settings;
    AppState state;
    state.real_time_protection = false;
    state.scan_archives = true;
    state.vigilant_mode = true;
    settings.set_defaults(state);
    ASSERT_TRUE(state.real_time_protection);
    ASSERT_FALSE(state.scan_archives);
    ASSERT_FALSE(state.vigilant_mode);
    ASSERT_TRUE(state.file_monitor);
    ASSERT_TRUE(state.behaviour_blocker);
    ASSERT_TRUE(state.network_monitor);
}

TEST(settings_save_and_load) {
    const char* path = "/tmp/sentinelxp_test_settings.cfg";
    {
        Settings settings;
        AppState state;
        state.real_time_protection = false;
        state.file_monitor = true;
        state.behaviour_blocker = false;
        state.clipboard_protector = true;
        state.network_monitor = false;
        state.anti_phishing = true;
        state.mitm_detector = false;
        state.packet_inspector = true;
        state.download_prevention = true;
        state.port_fortifier = false;
        state.auto_quarantine = true;
        state.scan_hidden_files = false;
        state.scan_archives = true;
        state.inspect_executables = false;
        state.fuzzy_hash = true;
        state.play_alert_sound = false;
        state.vigilant_mode = true;
        state.anti_lockout = false;
        state.start_with_windows = true;
        state.minimize_to_tray = false;
        state.check_updates = true;
        state.block_suspicious_countries = true;
        state.enable_blacklist = false;
        ASSERT_TRUE(settings.save(path, state));
    }
    {
        Settings settings;
        AppState state;
        ASSERT_TRUE(settings.load(path, state));
        ASSERT_FALSE(state.real_time_protection);
        ASSERT_TRUE(state.file_monitor);
        ASSERT_FALSE(state.behaviour_blocker);
        ASSERT_TRUE(state.clipboard_protector);
        ASSERT_FALSE(state.network_monitor);
        ASSERT_TRUE(state.anti_phishing);
        ASSERT_FALSE(state.mitm_detector);
        ASSERT_TRUE(state.packet_inspector);
        ASSERT_TRUE(state.download_prevention);
        ASSERT_FALSE(state.port_fortifier);
        ASSERT_TRUE(state.auto_quarantine);
        ASSERT_FALSE(state.scan_hidden_files);
        ASSERT_TRUE(state.scan_archives);
        ASSERT_FALSE(state.inspect_executables);
        ASSERT_TRUE(state.fuzzy_hash);
        ASSERT_FALSE(state.play_alert_sound);
        ASSERT_TRUE(state.vigilant_mode);
        ASSERT_FALSE(state.anti_lockout);
        ASSERT_TRUE(state.start_with_windows);
        ASSERT_FALSE(state.minimize_to_tray);
        ASSERT_TRUE(state.check_updates);
        ASSERT_TRUE(state.block_suspicious_countries);
        ASSERT_FALSE(state.enable_blacklist);
    }
    std::remove(path);
}

TEST(settings_load_with_comments) {
    const char* path = "/tmp/sentinelxp_test_comments.cfg";
    {
        std::ofstream f(path);
        f << "# SentinelXP Configuration\n";
        f << "# This is a comment\n";
        f << "[Protection]\n";
        f << "real_time_protection=0\n";
        f << "file_monitor=1\n";
        f << "\n";
        f << "# Another comment\n";
        f << "behaviour_blocker=true\n";
        f << "clipboard_protector=false\n";
    }
    {
        Settings settings;
        AppState state;
        ASSERT_TRUE(settings.load(path, state));
        ASSERT_FALSE(state.real_time_protection);
        ASSERT_TRUE(state.file_monitor);
        ASSERT_TRUE(state.behaviour_blocker);
        ASSERT_FALSE(state.clipboard_protector);
    }
    std::remove(path);
}

TEST(settings_save_empty) {
    const char* path = "/tmp/sentinelxp_test_empty.cfg";
    Settings settings;
    AppState state;
    ASSERT_TRUE(settings.save(path, state));
    std::remove(path);
}

TEST(settings_parse_bool_variations) {
    const char* path = "/tmp/sentinelxp_test_bool.cfg";
    {
        std::ofstream f(path);
        f << "real_time_protection=1\n";
        f << "file_monitor=true\n";
        f << "behaviour_blocker=yes\n";
        f << "clipboard_protector=0\n";
        f << "network_monitor=false\n";
        f << "anti_phishing=no\n";
    }
    Settings settings;
    AppState state;
    ASSERT_TRUE(settings.load(path, state));
    ASSERT_TRUE(state.real_time_protection);
    ASSERT_TRUE(state.file_monitor);
    ASSERT_TRUE(state.behaviour_blocker);
    ASSERT_FALSE(state.clipboard_protector);
    ASSERT_FALSE(state.network_monitor);
    ASSERT_FALSE(state.anti_phishing);
    std::remove(path);
}

TEST(settings_load_invalid_lines) {
    const char* path = "/tmp/sentinelxp_test_invalid.cfg";
    {
        std::ofstream f(path);
        f << "this has no equals sign\n";
        f << "real_time_protection=1\n";
        f << "\n";
        f << "=no_key\n";
        f << "file_monitor=1\n";
    }
    Settings settings;
    AppState state;
    ASSERT_TRUE(settings.load(path, state));
    ASSERT_TRUE(state.real_time_protection);
    ASSERT_TRUE(state.file_monitor);
    std::remove(path);
}

RUN_ALL_TESTS()
