#include "sentinel/settings.h"
#include <fstream>
#include <sstream>
#include <algorithm>

Settings::Settings() {}

std::string Settings::trim(const std::string& s) {
    size_t start = s.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) return "";
    size_t end = s.find_last_not_of(" \t\r\n");
    return s.substr(start, end - start + 1);
}

bool Settings::parse_bool(const std::string& val) {
    std::string v = trim(val);
    return (v == "1" || v == "true" || v == "yes");
}

int Settings::parse_int(const std::string& val) {
    std::string v = trim(val);
    if (v.empty()) return 0;
    return std::atoi(v.c_str());
}

void Settings::set_defaults(AppState& state) {
    state.real_time_protection = true;
    state.file_monitor = true;
    state.behaviour_blocker = true;
    state.clipboard_protector = true;
    state.network_monitor = true;
    state.anti_phishing = true;
    state.mitm_detector = true;
    state.packet_inspector = true;
    state.download_prevention = false;
    state.port_fortifier = true;
    state.auto_quarantine = false;   /* destructive: opt-in only */
    state.scan_hidden_files = true;
    state.scan_archives = false;
    state.inspect_executables = true;
    state.fuzzy_hash = true;
    state.play_alert_sound = true;
    state.vigilant_mode = false;
    state.anti_lockout = true;
    state.start_with_windows = true;
    state.minimize_to_tray = true;
    state.watchdog_on_startup = false;
    state.quick_scan_on_startup = false;
    state.check_updates = true;
    state.block_suspicious_countries = false;
    state.enable_blacklist = true;
    state.pup_scan_startup = true;
    state.pup_scan_installed = true;
    state.pup_scan_browser = true;
    state.pup_scan_scheduled = false;
    state.pup_scan_files = true;
}

bool Settings::load(const std::string& path, AppState& state) {
    std::ifstream f(path.c_str());
    if (!f.is_open()) {
        set_defaults(state);
        return false;
    }

    std::string line;
    while (std::getline(f, line)) {
        line = trim(line);
        if (line.empty() || line[0] == '#' || line[0] == '[') continue;

        size_t eq = line.find('=');
        if (eq == std::string::npos) continue;

        std::string key = trim(line.substr(0, eq));
        std::string val = trim(line.substr(eq + 1));

        if (key == "real_time_protection") state.real_time_protection = parse_bool(val);
        else if (key == "file_monitor") state.file_monitor = parse_bool(val);
        else if (key == "behaviour_blocker") state.behaviour_blocker = parse_bool(val);
        else if (key == "clipboard_protector") state.clipboard_protector = parse_bool(val);
        else if (key == "network_monitor") state.network_monitor = parse_bool(val);
        else if (key == "anti_phishing") state.anti_phishing = parse_bool(val);
        else if (key == "mitm_detector") state.mitm_detector = parse_bool(val);
        else if (key == "packet_inspector") state.packet_inspector = parse_bool(val);
        else if (key == "download_prevention") state.download_prevention = parse_bool(val);
        else if (key == "port_fortifier") state.port_fortifier = parse_bool(val);
        else if (key == "auto_quarantine") state.auto_quarantine = parse_bool(val);
        else if (key == "scan_hidden_files") state.scan_hidden_files = parse_bool(val);
        else if (key == "scan_archives") state.scan_archives = parse_bool(val);
        else if (key == "inspect_executables") state.inspect_executables = parse_bool(val);
        else if (key == "fuzzy_hash") state.fuzzy_hash = parse_bool(val);
        else if (key == "play_alert_sound") state.play_alert_sound = parse_bool(val);
        else if (key == "vigilant_mode") state.vigilant_mode = parse_bool(val);
        else if (key == "anti_lockout") state.anti_lockout = parse_bool(val);
        else if (key == "start_with_windows") state.start_with_windows = parse_bool(val);
        else if (key == "minimize_to_tray") state.minimize_to_tray = parse_bool(val);
        else if (key == "watchdog_on_startup") state.watchdog_on_startup = parse_bool(val);
        else if (key == "quick_scan_on_startup") state.quick_scan_on_startup = parse_bool(val);
        else if (key == "check_updates") state.check_updates = parse_bool(val);
        else if (key == "block_suspicious_countries") state.block_suspicious_countries = parse_bool(val);
        else if (key == "enable_blacklist") state.enable_blacklist = parse_bool(val);
        else if (key == "pup_scan_startup") state.pup_scan_startup = parse_bool(val);
        else if (key == "pup_scan_installed") state.pup_scan_installed = parse_bool(val);
        else if (key == "pup_scan_browser") state.pup_scan_browser = parse_bool(val);
        else if (key == "pup_scan_scheduled") state.pup_scan_scheduled = parse_bool(val);
        else if (key == "pup_scan_files") state.pup_scan_files = parse_bool(val);
        else if (key == "win_x") state.win_x = parse_int(val);
        else if (key == "win_y") state.win_y = parse_int(val);
        else if (key == "win_w") state.win_w = parse_int(val);
        else if (key == "win_h") state.win_h = parse_int(val);
    }
    f.close();
    return true;
}

bool Settings::save(const std::string& path, const AppState& state) {
    std::ofstream f(path.c_str());
    if (!f.is_open()) return false;

    f << "# SentinelXP Configuration\n";
    f << "# Auto-generated settings file\n\n";

    f << "[Protection]\n";
    f << "real_time_protection=" << (state.real_time_protection ? "1" : "0") << "\n";
    f << "file_monitor=" << (state.file_monitor ? "1" : "0") << "\n";
    f << "behaviour_blocker=" << (state.behaviour_blocker ? "1" : "0") << "\n";
    f << "clipboard_protector=" << (state.clipboard_protector ? "1" : "0") << "\n";
    f << "port_fortifier=" << (state.port_fortifier ? "1" : "0") << "\n";
    f << "auto_quarantine=" << (state.auto_quarantine ? "1" : "0") << "\n";
    f << "vigilant_mode=" << (state.vigilant_mode ? "1" : "0") << "\n";
    f << "anti_lockout=" << (state.anti_lockout ? "1" : "0") << "\n";
    f << "watchdog_on_startup=" << (state.watchdog_on_startup ? "1" : "0") << "\n";

    f << "\n[Network]\n";
    f << "network_monitor=" << (state.network_monitor ? "1" : "0") << "\n";
    f << "anti_phishing=" << (state.anti_phishing ? "1" : "0") << "\n";
    f << "mitm_detector=" << (state.mitm_detector ? "1" : "0") << "\n";
    f << "packet_inspector=" << (state.packet_inspector ? "1" : "0") << "\n";
    f << "download_prevention=" << (state.download_prevention ? "1" : "0") << "\n";
    f << "enable_blacklist=" << (state.enable_blacklist ? "1" : "0") << "\n";
    f << "block_suspicious_countries=" << (state.block_suspicious_countries ? "1" : "0") << "\n";

    f << "\n[Scan]\n";
    f << "scan_hidden_files=" << (state.scan_hidden_files ? "1" : "0") << "\n";
    f << "scan_archives=" << (state.scan_archives ? "1" : "0") << "\n";
    f << "inspect_executables=" << (state.inspect_executables ? "1" : "0") << "\n";
    f << "fuzzy_hash=" << (state.fuzzy_hash ? "1" : "0") << "\n";
    f << "quick_scan_on_startup=" << (state.quick_scan_on_startup ? "1" : "0") << "\n";

    f << "\n[PUP]\n";
    f << "pup_scan_startup=" << (state.pup_scan_startup ? "1" : "0") << "\n";
    f << "pup_scan_installed=" << (state.pup_scan_installed ? "1" : "0") << "\n";
    f << "pup_scan_browser=" << (state.pup_scan_browser ? "1" : "0") << "\n";
    f << "pup_scan_scheduled=" << (state.pup_scan_scheduled ? "1" : "0") << "\n";
    f << "pup_scan_files=" << (state.pup_scan_files ? "1" : "0") << "\n";

    f << "\n[Interface]\n";
    f << "play_alert_sound=" << (state.play_alert_sound ? "1" : "0") << "\n";
    f << "start_with_windows=" << (state.start_with_windows ? "1" : "0") << "\n";
    f << "minimize_to_tray=" << (state.minimize_to_tray ? "1" : "0") << "\n";
    f << "check_updates=" << (state.check_updates ? "1" : "0") << "\n";

    f << "\n[Window]\n";
    f << "win_x=" << state.win_x << "\n";
    f << "win_y=" << state.win_y << "\n";
    f << "win_w=" << state.win_w << "\n";
    f << "win_h=" << state.win_h << "\n";

    f.close();
    return true;
}
