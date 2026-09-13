#include "gui.h"
#include <sstream>
#include <fstream>
#include <ctime>
#include <cstdlib>
#include <cstring>
#include <cmath>

#ifdef _WIN32
#include <windows.h>
#include <mmsystem.h>
#pragma comment(lib, "winmm.lib")
#endif

static SentinelUI* g_ui = NULL;

/* ---- Content area origin (right of sidebar) ---- */
static int CX = SIDEBAR_W;
static int CY = TITLE_BAR_H;
static int CW = 0;  /* set in build_ui */
static int CH = 0;

static std::string gui_timestamp() {
    time_t now = time(NULL);
    char buf[64];
    struct tm* t = localtime(&now);
    strftime(buf, sizeof(buf), "%H:%M:%S", t);
    return std::string(buf);
}

/* ---- Password strength helpers ---- */

static int count_upper(const char* s) { int n=0; while(*s){if(*s>='A'&&*s<='Z')n++;s++;} return n; }
static int count_lower(const char* s) { int n=0; while(*s){if(*s>='a'&&*s<='z')n++;s++;} return n; }
static int count_digits(const char* s) { int n=0; while(*s){if(*s>='0'&&*s<='9')n++;s++;} return n; }
static int count_special(const char* s) { int n=0; while(*s){if(!(*s>='A'&&*s<='Z')&&!(*s>='a'&&*s<='z')&&!(*s>='0'&&*s<='9')&&*s!=' ')n++;s++;} return n; }

static int calc_password_score(const char* pw) {
    int len = (int)strlen(pw);
    if (len == 0) return 0;
    int score = 0;
    int upper = count_upper(pw);
    int lower = count_lower(pw);
    int digits = count_digits(pw);
    int special = count_special(pw);
    if (len >= 8) score += 20;
    if (len >= 12) score += 15;
    if (len >= 16) score += 10;
    if (len >= 20) score += 10;
    if (upper > 0) score += 10;
    if (lower > 0) score += 10;
    if (digits > 0) score += 10;
    if (special > 0) score += 15;
    int classes = 0;
    if (upper > 0) classes++;
    if (lower > 0) classes++;
    if (digits > 0) classes++;
    if (special > 0) classes++;
    if (classes >= 3) score += 10;
    if (score > 100) score = 100;
    return score;
}

static const char* strength_label(int score) {
    if (score == 0) return "";
    if (score < 25) return "Very Weak";
    if (score < 50) return "Weak";
    if (score < 70) return "Fair";
    if (score < 85) return "Strong";
    return "Very Strong";
}

static unsigned long strength_color(int score) {
    if (score < 25) return 0xCC000000;
    if (score < 50) return 0xCC660000;
    if (score < 70) return 0xC0A00000;
    if (score < 85) return 0x00800000;
    return 0x00660000;
}

static unsigned long check_color(int val) { return val ? 0x00800000 : 0xCC000000; }

/* ---- Scan timer ---- */

static void scan_timer_cb(void*) {
    if (!g_ui) return;
    if (g_ui->app_state.scan_in_progress) {
        g_ui->update_scan_progress();
        Fl::repeat_timeout(0.1, scan_timer_cb);
    }
}

/* ---- Navigation ---- */

static void cb_nav(Fl_Widget*, void* data) {
    if (g_ui) g_ui->switch_panel((int)(long)data);
}

/* ---- Scan callbacks ---- */

static void cb_start_quick_scan(Fl_Widget*, void*) {
    if (!g_ui) return;
    g_ui->app_state.scan_cancelled = false;
    g_ui->app_state.scan_in_progress = true;
    g_ui->app_state.reset_stats();
    g_ui->log_scan_message("Starting Quick Scan...");
    Fl::add_timeout(0.01, scan_timer_cb);
    g_ui->scanner->scan_quick();
    g_ui->app_state.scan_in_progress = false;
    g_ui->update_scan_progress();
    std::ostringstream oss;
    oss << "========================================\n"
        << "Scan Complete\n"
        << "========================================\n"
        << "Files scanned:  " << g_ui->app_state.total_files_scanned << "\n"
        << "Threats found:  " << g_ui->app_state.threats_found << "\n"
        << "Quarantined:    " << g_ui->app_state.files_quarantined << "\n";
    g_ui->log_scan_message(oss.str());
    g_ui->update_home_status();
}

static void cb_start_full_scan(Fl_Widget*, void*) {
    if (!g_ui) return;
    g_ui->app_state.scan_cancelled = false;
    g_ui->app_state.scan_in_progress = true;
    g_ui->app_state.reset_stats();
    g_ui->log_scan_message("Starting Full System Scan...");
    Fl::add_timeout(0.01, scan_timer_cb);
    g_ui->scanner->scan_full();
    g_ui->app_state.scan_in_progress = false;
    g_ui->update_scan_progress();
    std::ostringstream oss;
    oss << "========================================\n"
        << "Full Scan Complete\n"
        << "========================================\n"
        << "Files scanned:  " << g_ui->app_state.total_files_scanned << "\n"
        << "Threats found:  " << g_ui->app_state.threats_found << "\n"
        << "Quarantined:    " << g_ui->app_state.files_quarantined << "\n";
    g_ui->log_scan_message(oss.str());
    g_ui->update_home_status();
}

static void cb_start_custom_scan(Fl_Widget*, void*) {
    if (!g_ui) return;
    char* dir = fl_dir_chooser("Select Directory to Scan", NULL);
    if (!dir) return;
    g_ui->app_state.scan_cancelled = false;
    g_ui->app_state.scan_in_progress = true;
    g_ui->app_state.reset_stats();
    g_ui->log_scan_message(std::string("Starting Custom Scan: ") + dir);
    Fl::add_timeout(0.01, scan_timer_cb);
    g_ui->scanner->scan_directory(dir, true);
    g_ui->app_state.scan_in_progress = false;
    g_ui->update_scan_progress();
    std::ostringstream oss;
    oss << "========================================\n"
        << "Custom Scan Complete\n"
        << "========================================\n"
        << "Directory:      " << dir << "\n"
        << "Files scanned:  " << g_ui->app_state.total_files_scanned << "\n"
        << "Threats found:  " << g_ui->app_state.threats_found << "\n";
    g_ui->log_scan_message(oss.str());
    g_ui->update_home_status();
}

static void cb_stop_scan(Fl_Widget*, void*) {
    if (!g_ui) return;
    g_ui->scanner->stop_scan();
    g_ui->log_scan_message("========================================\nScan stopped by user.\n========================================");
}

/* ---- Shield toggles ---- */

static void cb_toggle_rt(Fl_Widget*, void*) {
    if (!g_ui) return;
    g_ui->app_state.real_time_protection = g_ui->sh_rt->value();
    if (g_ui->app_state.real_time_protection) g_ui->realtime_monitor->start_monitoring("C:\\");
    else g_ui->realtime_monitor->stop_monitoring();
    g_ui->update_home_status();
}
static void cb_toggle_filemon(Fl_Widget*, void*) { if (g_ui) g_ui->app_state.file_monitor = g_ui->sh_filemon->value(); }
static void cb_toggle_behaviour(Fl_Widget*, void*) { if (g_ui) g_ui->app_state.behaviour_blocker = g_ui->sh_behaviour->value(); }
static void cb_toggle_clipboard(Fl_Widget*, void*) {
    if (!g_ui) return;
    g_ui->app_state.clipboard_protector = g_ui->sh_clipboard->value();
    if (g_ui->app_state.clipboard_protector) g_ui->clipboard_protector->start();
    else g_ui->clipboard_protector->stop();
}
static void cb_toggle_netmon(Fl_Widget*, void*) {
    if (!g_ui) return;
    g_ui->app_state.network_monitor = g_ui->sh_netmon->value();
    if (g_ui->app_state.network_monitor) g_ui->network_monitor->start();
    else g_ui->network_monitor->stop();
}
static void cb_toggle_phishing(Fl_Widget*, void*) { if (g_ui) g_ui->app_state.anti_phishing = g_ui->sh_phishing->value(); }
static void cb_toggle_mitm(Fl_Widget*, void*) { if (g_ui) g_ui->app_state.mitm_detector = g_ui->sh_mitm->value(); }
static void cb_toggle_packet(Fl_Widget*, void*) { if (g_ui) g_ui->app_state.packet_inspector = g_ui->sh_packet->value(); }
static void cb_toggle_download(Fl_Widget*, void*) { if (g_ui) g_ui->app_state.download_prevention = g_ui->sh_download->value(); }
static void cb_toggle_ports(Fl_Widget*, void*) {
    if (!g_ui) return;
    g_ui->app_state.port_fortifier = g_ui->sh_ports->value();
    if (g_ui->app_state.port_fortifier) g_ui->fortifier->apply_all_rules();
    else g_ui->fortifier->restore_all_rules();
}

/* ---- Tool callbacks (all show message panel) ---- */

static void cb_metadata_wipe(Fl_Widget*, void*) {
    if (!g_ui) return;
    char* dir = fl_dir_chooser("Select Directory to Wipe Metadata", NULL);
    if (!dir) return;
    std::vector<MetadataResult> results = g_ui->metadata_wiper->wipe_directory(dir, true);
    int wiped = 0;
    for (size_t i = 0; i < results.size(); i++)
        if (results[i].success) wiped++;
    std::ostringstream oss;
    oss << "Directory: " << dir << "\n\n"
        << "Processed: " << results.size() << " files\n"
        << "Wiped:     " << wiped << " files\n\n"
        << "Metadata (EXIF, ID3, etc.) has been removed from all\n"
        << "supported files in the selected directory.";
    g_ui->show_message("Metadata Wipe Complete", oss.str().c_str(),
                       CLR_MSG_SUCCESS, AppState::PANEL_TOOLS);
}

static void cb_temp_clean(Fl_Widget*, void*) {
    if (!g_ui) return;
    int count = g_ui->temp_cleaner->clean_temp_files();
    std::ostringstream oss;
    oss << "Temporary files cleaned: " << count << "\n\n"
        << "All temporary file caches, browser caches, and\n"
        << "recycle bin contents have been purged.";
    g_ui->show_message("Temp Cleaner", oss.str().c_str(),
                       CLR_MSG_SUCCESS, AppState::PANEL_TOOLS);
}

static void cb_integrity_check(Fl_Widget*, void*) {
    if (!g_ui) return;
    g_ui->integrity_checker->run_check();
    double score = g_ui->integrity_checker->get_score();
    int pass = g_ui->integrity_checker->get_pass_count();
    int fail = g_ui->integrity_checker->get_fail_count();
    std::ostringstream oss;
    oss << "System integrity score: " << (int)score << "%\n\n"
        << "Passed: " << pass << " checks\n"
        << "Failed: " << fail << " checks\n\n";
    if (fail == 0) {
        oss << "All system integrity checks passed.\n"
            << "No unauthorized modifications detected.";
        g_ui->show_message("Integrity Check", oss.str().c_str(),
                           CLR_MSG_SUCCESS, AppState::PANEL_TOOLS);
    } else {
        oss << "Some integrity checks failed.\n"
            << "This may indicate modified system files or\n"
            << "unauthorized configuration changes.\n\n"
            << "Review the failed checks and investigate as needed.";
        g_ui->show_message("Integrity Check - Issues Found", oss.str().c_str(),
                           CLR_MSG_WARN, AppState::PANEL_TOOLS);
    }
}

static void cb_hash_lookup(Fl_Widget*, void*) {
    if (!g_ui) return;
    char* file = fl_file_chooser("Select File to Check", "All Files (*)", NULL);
    if (!file) return;
    std::string sha256 = HashDatabase::compute_sha256_file(file);
    HashEntry entry;
    if (g_ui->hash_db.lookup_sha256(sha256, entry)) {
        std::ostringstream oss;
        oss << "File: " << file << "\n\n"
            << "STATUS: THREAT DETECTED\n\n"
            << "Threat name:  " << entry.name << "\n"
            << "Category:     " << entry.category << "\n"
            << "Severity:     " << entry.severity << "\n"
            << "SHA256:       " << sha256 << "\n\n"
            << "This file matches a known malware signature.\n"
            << "It is strongly recommended to quarantine this file.";
        g_ui->show_message("Threat Detected", oss.str().c_str(),
                           CLR_MSG_ERROR, AppState::PANEL_TOOLS);
    } else {
        std::ostringstream oss;
        oss << "File: " << file << "\n\n"
            << "STATUS: CLEAN\n\n"
            << "No match found in the malware signature database.\n\n"
            << "SHA256: " << sha256;
        g_ui->show_message("Hash Lookup Result", oss.str().c_str(),
                           CLR_MSG_SUCCESS, AppState::PANEL_TOOLS);
    }
}

static void cb_hash_generate(Fl_Widget*, void*) {
    if (!g_ui) return;
    char* file = fl_file_chooser("Select File to Hash", "All Files (*)", NULL);
    if (!file) return;
    std::string sha256 = HashDatabase::compute_sha256_file(file);
    std::string md5 = HashDatabase::compute_md5_file(file);
    std::ostringstream oss;
    oss << "File: " << file << "\n\n"
        << "SHA256:\n" << sha256 << "\n\n"
        << "MD5:\n" << md5;
    g_ui->show_message("Hash Generator", oss.str().c_str(),
                       CLR_MSG_INFO, AppState::PANEL_TOOLS);
}

static void cb_pup_scan(Fl_Widget*, void*) {
    if (!g_ui) return;
    std::vector<PUPScanner::PUPResult> results = g_ui->pup_scanner->scan();
    std::ostringstream oss;
    if (results.empty()) {
        oss << "Scan complete. No potentially unwanted programs found.\n\n"
            << "Your system looks clean. No adware, toolbars, or\n"
            << "bloatware was detected in common installation locations.";
        g_ui->show_message("PUP Scanner - Clean", oss.str().c_str(),
                           CLR_MSG_SUCCESS, AppState::PANEL_TOOLS);
    } else {
        oss << results.size() << " potentially unwanted program(s) found.\n\n";
        for (size_t i = 0; i < results.size() && i < 10; i++) {
            oss << "  - " << results[i].name;
            if (!results[i].filepath.empty())
                oss << "\n    " << results[i].filepath;
            oss << "\n";
        }
        if (results.size() > 10)
            oss << "\n  ...and " << (results.size() - 10) << " more.\n";
        oss << "\nThese are advisory detections, not confirmed malware.\n"
            << "Review them at your discretion.";
        g_ui->show_message("PUP Scanner - Results", oss.str().c_str(),
                           CLR_MSG_WARN, AppState::PANEL_TOOLS);
    }
}

static void cb_rootkit_scan(Fl_Widget*, void*) {
    if (!g_ui) return;
    std::vector<RootkitScanner::RootkitResult> results = g_ui->rootkit_scanner->scan();
    int detected = 0;
    for (size_t i = 0; i < results.size(); i++)
        if (results[i].detected) detected++;
    std::ostringstream oss;
    if (detected == 0) {
        oss << results.size() << " checks performed.\n\n"
            << "No rootkit indicators found.\n"
            << "Your system appears clean of known rootkit signatures\n"
            << "and suspicious system modifications.";
        g_ui->show_message("Rootkit Scanner - Clean", oss.str().c_str(),
                           CLR_MSG_SUCCESS, AppState::PANEL_TOOLS);
    } else {
        oss << detected << " of " << results.size() << " checks flagged.\n\n"
            << "Flagged items:\n";
        for (size_t i = 0; i < results.size(); i++) {
            if (results[i].detected) {
                oss << "  ! " << results[i].name << "\n";
                if (!results[i].description.empty())
                    oss << "    " << results[i].description << "\n";
            }
        }
        oss << "\nThese are indicators, not confirmed infections.\n"
            << "Further investigation is recommended before taking action.";
        g_ui->show_message("Rootkit Scanner - Indicators Found", oss.str().c_str(),
                           CLR_MSG_WARN, AppState::PANEL_TOOLS);
    }
}

static void cb_security_tip(Fl_Widget*, void*) {
    if (!g_ui) return;
    static const char* tips[] = {
        "Always verify the sender before opening email attachments.",
        "Use strong, unique passwords for each online account.",
        "Keep your operating system and software up to date.",
        "Be cautious when clicking links in emails or social media.",
        "Regularly back up important files to an external drive.",
        "Avoid downloading software from untrusted sources.",
        "Enable your firewall for an extra layer of protection.",
        "Check website URLs carefully before entering personal info.",
        "Use two-factor authentication wherever possible.",
        "Be wary of USB drives from unknown sources.",
    };
    g_ui->home_tip_text->label(tips[rand() % 10]);
}

/* ---- Quarantine ---- */

static void cb_open_quarantine(Fl_Widget*, void*) {
    if (!g_ui) return;
    g_ui->refresh_quarantine_list();
    g_ui->quarantine_dialog->show();
}

static void cb_quar_restore(Fl_Widget*, void*) {
    if (!g_ui) return;
    g_ui->quarantine_manager->restore_all();
    g_ui->refresh_quarantine_list();
    g_ui->quarantine_dialog->hide();
    g_ui->show_message("Quarantine", "All quarantined files have been restored\n"
                       "to their original locations.",
                       CLR_MSG_SUCCESS, AppState::PANEL_SHIELDS);
}

static void cb_quar_delete(Fl_Widget*, void*) {
    if (!g_ui) return;
    g_ui->quarantine_manager->delete_all();
    g_ui->refresh_quarantine_list();
    g_ui->quarantine_dialog->hide();
    g_ui->show_message("Quarantine", "All quarantined files have been permanently\n"
                       "deleted from disk.",
                       CLR_MSG_INFO, AppState::PANEL_SHIELDS);
}

static void cb_quar_close(Fl_Widget*, void*) { if (g_ui) g_ui->quarantine_dialog->hide(); }

/* ---- Settings / Export ---- */

static void cb_save_settings(Fl_Widget*, void*) {
    if (!g_ui) return;
    g_ui->settings.save(g_ui->app_state.settings_path, g_ui->app_state);
    g_ui->show_message("Settings Saved",
                       "Your configuration has been saved successfully.\n\n"
                       "Changes will take effect immediately.",
                       CLR_MSG_SUCCESS, AppState::PANEL_SETTINGS);
}

static void cb_export_log(Fl_Widget*, void*) {
    if (!g_ui) return;
    char* file = fl_file_chooser("Export Log File", "Text Files (*.txt)", "sentinel_log.txt");
    if (!file) return;
    std::ofstream out(file);
    if (out.is_open()) {
        out << "SentinelXP Log Export\nGenerated: " << gui_timestamp() << "\n\n";
        out << "=== Scan Results ===\n";
        for (size_t i = 0; i < g_ui->app_state.scan_results.size(); i++) {
            ScanResult& r = g_ui->app_state.scan_results[i];
            out << r.filepath << " | " << r.hash << " | "
                << (r.is_threat ? "THREAT" : "CLEAN") << " | " << r.threat_name << "\n";
        }
        out << "\n=== Statistics ===\n";
        out << "Files scanned: " << g_ui->app_state.total_files_scanned << "\n";
        out << "Threats found: " << g_ui->app_state.threats_found << "\n";
        out << "Files quarantined: " << g_ui->app_state.files_quarantined << "\n";
        out.close();
        std::ostringstream oss;
        oss << "Log exported successfully.\n\n"
            << "File: " << file << "\n"
            << "Entries: " << g_ui->app_state.scan_results.size();
        g_ui->show_message("Export Complete", oss.str().c_str(),
                           CLR_MSG_SUCCESS, AppState::PANEL_SETTINGS);
    } else {
        g_ui->show_message("Export Failed",
                           "Could not write to the selected file.\n\n"
                           "Check that you have write permissions\n"
                           "to the selected location.",
                           CLR_MSG_ERROR, AppState::PANEL_SETTINGS);
    }
}

static void cb_pw_input(Fl_Widget*, void*) { if (g_ui) g_ui->evaluate_password(); }

/* ====================================================================
   Constructor / Destructor
   ==================================================================== */

SentinelUI::SentinelUI()
    : scanner(NULL), realtime_monitor(NULL), clipboard_protector(NULL)
    , network_monitor(NULL), packet_inspector(NULL), fortifier(NULL)
    , integrity_checker(NULL), quarantine_manager(NULL), metadata_wiper(NULL)
    , temp_cleaner(NULL), exe_inspector(NULL), activity_wiper(NULL)
    , rootkit_scanner(NULL), pup_scanner(NULL)
    , main_window(NULL), scan_log_buffer(NULL), quar_list_buffer(NULL)
    , msg_title_box(NULL), msg_display(NULL), msg_buffer(NULL), msg_back_btn(NULL)
{
    for (int i = 0; i < 7; i++) nav_buttons[i] = NULL;
    g_ui = this;
    scanner = new Scanner(app_state, hash_db);
    realtime_monitor = new RealtimeMonitor(app_state, hash_db);
    clipboard_protector = new ClipboardProtector(app_state);
    network_monitor = new NetworkMonitor(app_state);
    packet_inspector = new PacketInspector(app_state);
    fortifier = new Fortifier(app_state);
    integrity_checker = new IntegrityChecker(app_state);
    quarantine_manager = new QuarantineManager(app_state);
    metadata_wiper = new MetadataWiper(app_state);
    temp_cleaner = new TempCleaner(app_state);
    exe_inspector = new ExeInspector(app_state);
    activity_wiper = new ActivityWiper(app_state);
    rootkit_scanner = new RootkitScanner(app_state);
    pup_scanner = new PUPScanner(app_state);
    hash_db.load_builtin_hashes();
    settings.load(app_state.settings_path, app_state);
    build_ui();
}

SentinelUI::~SentinelUI() {
    if (realtime_monitor) realtime_monitor->stop_monitoring();
    if (clipboard_protector) clipboard_protector->stop();
    if (network_monitor) network_monitor->stop();
    delete scanner;
    delete realtime_monitor;
    delete clipboard_protector;
    delete network_monitor;
    delete packet_inspector;
    delete fortifier;
    delete integrity_checker;
    delete quarantine_manager;
    delete metadata_wiper;
    delete temp_cleaner;
    delete exe_inspector;
    delete activity_wiper;
    delete rootkit_scanner;
    delete pup_scanner;
    if (scan_log_buffer) delete scan_log_buffer;
    if (quar_list_buffer) delete quar_list_buffer;
    if (msg_buffer) delete msg_buffer;
}

/* ====================================================================
   Build UI
   ==================================================================== */

void SentinelUI::build_ui() {
    int win_w = 820;
    int win_h = 600;
    CW = win_w - SIDEBAR_W;
    CH = win_h - TITLE_BAR_H;

    main_window = new Fl_Window(win_w, win_h, "SentinelXP - Antivirus");
    main_window->color(CLR_PANEL_BG);
    main_window->begin();

    /* ---- Title bar ---- */
    Fl_Box* title_bar = new Fl_Box(0, 0, win_w, TITLE_BAR_H);
    title_bar->color(CLR_XP_BLUE);
    title_bar->box(FL_FLAT_BOX);

    Fl_Box* title_text = new Fl_Box(8, 4, 300, 24, "SentinelXP v0.1.0 ALPHA");
    title_text->labelsize(13);
    title_text->labelcolor(CLR_WHITE);
    title_text->labelfont(FL_BOLD);
    title_text->color(CLR_XP_BLUE);
    title_text->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    /* ---- Sidebar ---- */
    create_sidebar();

    /* ---- Content area ---- */
    Fl_Group* content = new Fl_Group(CX, CY, CW, CH);
    content->color(CLR_PANEL_BG);
    content->begin();

    Fl_Box* content_bg = new Fl_Box(0, 0, CW, CH);
    content_bg->color(CLR_PANEL_BG);
    content_bg->box(FL_FLAT_BOX);

    create_home_panel(0, 0, CW, CH);
    create_scan_panel(0, 0, CW, CH);
    create_shields_panel(0, 0, CW, CH);
    create_tools_panel(0, 0, CW, CH);
    create_password_panel(0, 0, CW, CH);
    create_settings_panel(0, 0, CW, CH);
    create_about_panel(0, 0, CW, CH);
    create_message_panel(0, 0, CW, CH);

    content->end();

    main_window->end();
    main_window->resizable(content);
    create_quarantine_dialog();
    switch_panel(AppState::PANEL_HOME);
}

/* ====================================================================
   Sidebar
   ==================================================================== */

void SentinelUI::create_sidebar() {
    Fl_Group* sidebar = new Fl_Group(0, TITLE_BAR_H, SIDEBAR_W, CH);
    sidebar->color(CLR_SIDEBAR_BG);
    sidebar->begin();

    int bx = 0;
    int bw = SIDEBAR_W;
    int bh = 36;
    int by = TITLE_BAR_H + 4;
    int gap = 2;

    struct { const char* label; int panel; } items[] = {
        { "Home",       AppState::PANEL_HOME },
        { "Scan",       AppState::PANEL_SCAN },
        { "Shields",    AppState::PANEL_SHIELDS },
        { "Tools",      AppState::PANEL_TOOLS },
        { "Password",   AppState::PANEL_PASSWORD },
        { "Settings",   AppState::PANEL_SETTINGS },
        { "About",      AppState::PANEL_ABOUT },
    };

    for (int i = 0; i < 7; i++) {
        Fl_Button* btn = new Fl_Button(bx + 4, by, bw - 8, bh, items[i].label);
        btn->labelsize(12);
        btn->labelcolor(CLR_SIDEBAR_FG);
        btn->color(CLR_SIDEBAR_BTN);
        btn->down_color(CLR_SIDEBAR_ACT);
        btn->box(FL_FLAT_BOX);
        btn->callback(cb_nav, (void*)(long)items[i].panel);
        btn->align(FL_ALIGN_CENTER);
        nav_buttons[items[i].panel] = btn;
        by += bh + gap;
    }

    Fl_Box* ver = new Fl_Box(0, TITLE_BAR_H + CH - 24, SIDEBAR_W, 20, "v0.1.0");
    ver->labelsize(9);
    ver->labelcolor(CLR_SIDEBAR_NFG);
    ver->color(CLR_SIDEBAR_BG);

    sidebar->end();
}

void SentinelUI::update_sidebar_highlight(int panel) {
    for (int i = 0; i < 7; i++) {
        if (nav_buttons[i] == NULL) continue;
        if (i == panel) {
            nav_buttons[i]->color(CLR_SIDEBAR_ACT);
            nav_buttons[i]->labelcolor(CLR_WHITE);
            nav_buttons[i]->labelfont(FL_BOLD);
        } else {
            nav_buttons[i]->color(CLR_SIDEBAR_BTN);
            nav_buttons[i]->labelcolor(CLR_SIDEBAR_FG);
            nav_buttons[i]->labelfont(FL_HELVETICA);
        }
        nav_buttons[i]->redraw();
    }
}

/* ====================================================================
   Helper: bottom Back button
   ==================================================================== */

static Fl_Button* make_back_button(int px, int py, int pw, int ph) {
    int bw = 120;
    Fl_Button* btn = new Fl_Button(px + pw / 2 - bw / 2, py + ph - BTN_BACK_H - BTN_BACK_PAD,
                                   bw, BTN_BACK_H, "< Back to Home");
    btn->labelsize(11);
    btn->labelcolor(0x00000000);
    btn->color(CLR_XP_FACE);
    btn->box(FL_THIN_UP_BOX);
    btn->callback(cb_nav, (void*)(long)AppState::PANEL_HOME);
    return btn;
}

/* ====================================================================
   Home Panel
   ==================================================================== */

void SentinelUI::create_home_panel(int x, int y, int w, int h) {
    home_panel = new Fl_Group(x, y, w, h);
    home_panel->color(CLR_PANEL_BG);
    home_panel->begin();

    Fl_Box* banner = new Fl_Box(x + 16, y + 12, w - 32, 36, "Welcome to SentinelXP");
    banner->labelsize(18);
    banner->labelcolor(0x00008000);
    banner->labelfont(FL_BOLD);
    banner->color(CLR_PANEL_BG);
    banner->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    home_status_box = new Fl_Box(x + 16, y + 56, w - 32, 44, "System Protected");
    home_status_box->labelsize(16);
    home_status_box->labelcolor(CLR_WHITE);
    home_status_box->labelfont(FL_BOLD);
    home_status_box->color(CLR_GREEN);
    home_status_box->box(FL_THIN_UP_BOX);

    home_subtitle = new Fl_Box(x + 16, y + 108, w - 32, 20, "All shields are active. Your system is secure.");
    home_subtitle->labelsize(11);
    home_subtitle->labelcolor(0x80808000);
    home_subtitle->color(CLR_PANEL_BG);

    Fl_Box* qa = new Fl_Box(x + 16, y + 140, 200, 20, "Quick Actions");
    qa->labelsize(12); qa->labelcolor(0x00008000); qa->labelfont(FL_BOLD);

    int cw = (w - 64) / 4;
    struct { const char* lbl; unsigned long clr; int panel; void(*cb)(Fl_Widget*,void*); } cards[] = {
        { "Quick Scan",   CLR_XP_BLUE,      -1, cb_start_quick_scan },
        { "View Shields", CLR_GREEN,        AppState::PANEL_SHIELDS, cb_nav },
        { "Tools",        0x80008000,        AppState::PANEL_TOOLS, cb_nav },
        { "Test Password", 0x80400000,       AppState::PANEL_PASSWORD, cb_nav },
    };
    for (int i = 0; i < 4; i++) {
        Fl_Button* b = new Fl_Button(x + 16 + i * (cw + 8), y + 165, cw, 48, cards[i].lbl);
        b->labelsize(11); b->labelcolor(CLR_WHITE); b->labelfont(FL_BOLD);
        b->color(cards[i].clr); b->box(FL_THIN_UP_BOX);
        if (cards[i].cb == cb_nav)
            b->callback(cb_nav, (void*)(long)cards[i].panel);
        else
            b->callback(cards[i].cb);
    }

    Fl_Box* tip_l = new Fl_Box(x + 16, y + 230, 200, 20, "Security Tip");
    tip_l->labelsize(12); tip_l->labelcolor(0x00008000); tip_l->labelfont(FL_BOLD);

    home_tip_text = new Fl_Box(x + 16, y + 255, w - 32, 36,
        "Always verify the sender before opening email attachments.");
    home_tip_text->labelsize(11); home_tip_text->labelcolor(0x80808000);
    home_tip_text->color(0xFFFFCC00); home_tip_text->box(FL_THIN_UP_BOX);
    home_tip_text->align(FL_ALIGN_WRAP | FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    Fl_Button* tip_btn = new Fl_Button(x + w - 116, y + 296, 100, 24, "New Tip");
    tip_btn->labelsize(10); tip_btn->callback(cb_security_tip);
    tip_btn->color(CLR_XP_FACE); tip_btn->box(FL_THIN_UP_BOX);

    Fl_Box* st = new Fl_Box(x + 16, y + 335, 200, 20, "Statistics");
    st->labelsize(12); st->labelcolor(0x00008000); st->labelfont(FL_BOLD);

    int sw = (w - 48) / 4;
    home_scan_stat       = new Fl_Box(x + 16, y + 360, sw, 44, "0\nFiles Scanned");
    home_threat_stat     = new Fl_Box(x + 16 + sw + 4, y + 360, sw, 44, "0\nThreats Found");
    home_quarantine_stat = new Fl_Box(x + 16 + 2*(sw+4), y + 360, sw, 44, "0\nQuarantined");
    home_rt_stat         = new Fl_Box(x + 16 + 3*(sw+4), y + 360, sw, 44, "Active\nReal-time");
    Fl_Box* stats[] = { home_scan_stat, home_threat_stat, home_quarantine_stat, home_rt_stat };
    for (int i = 0; i < 4; i++) {
        stats[i]->labelsize(10); stats[i]->labelcolor(0x80808000);
        stats[i]->color(CLR_PANEL_BG); stats[i]->box(FL_THIN_UP_BOX);
    }
    home_rt_stat->labelcolor(CLR_GREEN);

    Fl_Box* ver = new Fl_Box(x + 16, y + h - 30, w - 32, 20,
        "SentinelXP v0.1.0 ALPHA - Made in Europe - Apache License 2.0");
    ver->labelsize(9); ver->labelcolor(0x80808000);

    home_panel->end();
}

/* ====================================================================
   Scan Panel
   ==================================================================== */

void SentinelUI::create_scan_panel(int x, int y, int w, int h) {
    scan_panel = new Fl_Group(x, y, w, h);
    scan_panel->color(CLR_PANEL_BG);
    scan_panel->begin();

    Fl_Box* title = new Fl_Box(x + 16, y + 12, w - 32, 28, "Scan");
    title->labelsize(16); title->labelcolor(0x00008000); title->labelfont(FL_BOLD);

    int by = y + 48;
    Fl_Button* qb = new Fl_Button(x + 16, by, 140, 44, "Quick Scan");
    qb->labelsize(11); qb->labelcolor(CLR_WHITE); qb->labelfont(FL_BOLD);
    qb->color(CLR_XP_BLUE); qb->callback(cb_start_quick_scan); qb->box(FL_THIN_UP_BOX);

    Fl_Button* fb = new Fl_Button(x + 168, by, 140, 44, "Full System Scan");
    fb->labelsize(11); fb->labelcolor(CLR_WHITE); fb->labelfont(FL_BOLD);
    fb->color(0x80008000); fb->callback(cb_start_full_scan); fb->box(FL_THIN_UP_BOX);

    Fl_Button* cb2 = new Fl_Button(x + 320, by, 140, 44, "Custom Scan");
    cb2->labelsize(11); cb2->labelcolor(CLR_WHITE); cb2->labelfont(FL_BOLD);
    cb2->color(CLR_GREEN); cb2->callback(cb_start_custom_scan); cb2->box(FL_THIN_UP_BOX);

    Fl_Box* pl = new Fl_Box(x + 16, y + 104, 150, 18, "Scan Progress");
    pl->labelsize(11); pl->labelcolor(0x00008000); pl->labelfont(FL_BOLD);

    scan_progress = new Fl_Progress(x + 16, y + 126, w - 32, 20);
    scan_progress->label("Idle"); scan_progress->labelsize(10); scan_progress->labelcolor(CLR_WHITE);
    scan_progress->color(CLR_XP_BLUE); scan_progress->minimum(0); scan_progress->maximum(100);
    scan_progress->value(0); scan_progress->box(FL_THIN_UP_BOX);

    scan_file_label = new Fl_Box(x + 16, y + 150, w - 32, 18, "No scan in progress");
    scan_file_label->labelsize(10); scan_file_label->labelcolor(0x80808000);

    scan_log_buffer = new Fl_Text_Buffer();
    scan_log_display = new Fl_Text_Display(x + 16, y + 174, w - 32, h - 270);
    scan_log_display->buffer(scan_log_buffer);
    scan_log_display->color(0xFFFFFF00); scan_log_display->textcolor(0x00800000);
    scan_log_display->textsize(10); scan_log_display->box(FL_THIN_UP_BOX);

    Fl_Button* start = new Fl_Button(x + 16, y + h - BTN_BACK_H - BTN_BACK_PAD - 38, 120, 30, "Start");
    start->labelsize(11); start->labelcolor(CLR_WHITE); start->color(CLR_GREEN);
    start->callback(cb_start_quick_scan); start->box(FL_THIN_UP_BOX);

    Fl_Button* stop = new Fl_Button(x + 148, y + h - BTN_BACK_H - BTN_BACK_PAD - 38, 120, 30, "Stop");
    stop->labelsize(11); stop->labelcolor(CLR_WHITE); stop->color(CLR_RED);
    stop->callback(cb_stop_scan); stop->box(FL_THIN_UP_BOX);

    make_back_button(x, y, w, h);
    scan_panel->end();
}

/* ====================================================================
   Shields Panel
   ==================================================================== */

void SentinelUI::create_shields_panel(int x, int y, int w, int h) {
    shields_panel = new Fl_Group(x, y, w, h);
    shields_panel->color(CLR_PANEL_BG);
    shields_panel->begin();

    Fl_Box* title = new Fl_Box(x + 16, y + 12, w - 32, 28, "Shields & Protection");
    title->labelsize(16); title->labelcolor(0x00008000); title->labelfont(FL_BOLD);

    int lx = x + 16, rx = x + w/2 + 8;
    int col_w = w/2 - 24;
    int dy = y + 52;

    Fl_Box* s1 = new Fl_Box(lx, dy, 300, 18, "Active Protection");
    s1->labelsize(11); s1->labelcolor(0x00008000); s1->labelfont(FL_BOLD);
    dy += 22;

    sh_rt = new Fl_Check_Button(lx, dy, col_w, 22, "Real-Time File Protection");
    sh_rt->labelsize(11); sh_rt->labelcolor(0x00000000); sh_rt->value(app_state.real_time_protection); sh_rt->callback(cb_toggle_rt);
    sh_filemon = new Fl_Check_Button(rx, dy, col_w, 22, "File Monitor");
    sh_filemon->labelsize(11); sh_filemon->labelcolor(0x00000000); sh_filemon->value(app_state.file_monitor); sh_filemon->callback(cb_toggle_filemon);
    dy += 24;

    sh_behaviour = new Fl_Check_Button(lx, dy, col_w, 22, "Behaviour Blocker");
    sh_behaviour->labelsize(11); sh_behaviour->labelcolor(0x00000000); sh_behaviour->value(app_state.behaviour_blocker); sh_behaviour->callback(cb_toggle_behaviour);
    sh_clipboard = new Fl_Check_Button(rx, dy, col_w, 22, "Clipboard Protector");
    sh_clipboard->labelsize(11); sh_clipboard->labelcolor(0x00000000); sh_clipboard->value(app_state.clipboard_protector); sh_clipboard->callback(cb_toggle_clipboard);
    dy += 34;

    Fl_Box* s2 = new Fl_Box(lx, dy, 300, 18, "Network Protection");
    s2->labelsize(11); s2->labelcolor(0x00008000); s2->labelfont(FL_BOLD);
    dy += 22;

    sh_netmon = new Fl_Check_Button(lx, dy, col_w, 22, "Network Monitor");
    sh_netmon->labelsize(11); sh_netmon->labelcolor(0x00000000); sh_netmon->value(app_state.network_monitor); sh_netmon->callback(cb_toggle_netmon);
    sh_phishing = new Fl_Check_Button(rx, dy, col_w, 22, "Anti-Phishing Shield");
    sh_phishing->labelsize(11); sh_phishing->labelcolor(0x00000000); sh_phishing->value(app_state.anti_phishing); sh_phishing->callback(cb_toggle_phishing);
    dy += 24;

    sh_mitm = new Fl_Check_Button(lx, dy, col_w, 22, "MITM Detector");
    sh_mitm->labelsize(11); sh_mitm->labelcolor(0x00000000); sh_mitm->value(app_state.mitm_detector); sh_mitm->callback(cb_toggle_mitm);
    sh_packet = new Fl_Check_Button(rx, dy, col_w, 22, "Packet Inspector");
    sh_packet->labelsize(11); sh_packet->labelcolor(0x00000000); sh_packet->value(app_state.packet_inspector); sh_packet->callback(cb_toggle_packet);
    dy += 24;

    sh_download = new Fl_Check_Button(lx, dy, col_w, 22, "Download Prevention");
    sh_download->labelsize(11); sh_download->labelcolor(0x00000000); sh_download->value(app_state.download_prevention); sh_download->callback(cb_toggle_download);
    dy += 34;

    Fl_Box* s3 = new Fl_Box(lx, dy, 300, 18, "System Protection");
    s3->labelsize(11); s3->labelcolor(0x00008000); s3->labelfont(FL_BOLD);
    dy += 22;

    sh_ports = new Fl_Check_Button(lx, dy, col_w, 22, "Fortifier (Port Protection)");
    sh_ports->labelsize(11); sh_ports->labelcolor(0x00000000); sh_ports->value(app_state.port_fortifier); sh_ports->callback(cb_toggle_ports);

    Fl_Button* quar = new Fl_Button(rx, dy, 160, 26, "Open Quarantine");
    quar->labelsize(11); quar->labelcolor(CLR_WHITE); quar->color(0xCC660000);
    quar->callback(cb_open_quarantine); quar->box(FL_THIN_UP_BOX);

    make_back_button(x, y, w, h);
    shields_panel->end();
}

/* ====================================================================
   Tools Panel
   ==================================================================== */

void SentinelUI::create_tools_panel(int x, int y, int w, int h) {
    tools_panel = new Fl_Group(x, y, w, h);
    tools_panel->color(CLR_PANEL_BG);
    tools_panel->begin();

    Fl_Box* title = new Fl_Box(x + 16, y + 12, w - 32, 28, "Tools");
    title->labelsize(16); title->labelcolor(0x00008000); title->labelfont(FL_BOLD);

    int bx = x + 16, by = y + 52;
    int bw = 155, bh = 65, gap = 10;

    struct { const char* label; unsigned long color; void(*cb)(Fl_Widget*, void*); } tools[] = {
        { "Metadata\nWiper",    0xCC660000, cb_metadata_wipe },
        { "Temp\nCleaner",      CLR_XP_BLUE, cb_temp_clean },
        { "Integrity\nCheck",   CLR_GREEN, cb_integrity_check },
        { "Hash\nLookup",       0x80008000, cb_hash_lookup },
        { "Hash\nGenerator",    0x00808000, cb_hash_generate },
        { "PUP\nScanner",       CLR_YELLOW, cb_pup_scan },
        { "Rootkit\nScanner",   CLR_RED, cb_rootkit_scan },
    };

    for (int i = 0; i < 7; i++) {
        int col = i % 4, row = i / 4;
        Fl_Button* btn = new Fl_Button(bx + col * (bw + gap), by + row * (bh + gap), bw, bh, tools[i].label);
        btn->labelsize(11); btn->labelcolor(CLR_WHITE); btn->labelfont(FL_BOLD);
        btn->color(tools[i].color); btn->callback(tools[i].cb);
        btn->box(FL_THIN_UP_BOX); btn->align(FL_ALIGN_CENTER | FL_ALIGN_WRAP);
    }

    make_back_button(x, y, w, h);
    tools_panel->end();
}

/* ====================================================================
   Password Panel
   ==================================================================== */

void SentinelUI::create_password_panel(int x, int y, int w, int h) {
    password_panel = new Fl_Group(x, y, w, h);
    password_panel->color(CLR_PANEL_BG);
    password_panel->begin();

    Fl_Box* title = new Fl_Box(x + 16, y + 12, w - 32, 28, "Password Strength Tester");
    title->labelsize(16); title->labelcolor(0x00008000); title->labelfont(FL_BOLD);

    int dy = y + 50;
    Fl_Box* lbl = new Fl_Box(x + 16, dy, 100, 20, "Enter password:");
    lbl->labelsize(11); lbl->labelcolor(0x00000000);

    pw_input = new Fl_Input(x + 120, dy - 2, 380, 24);
    pw_input->textsize(12); pw_input->when(FL_WHEN_CHANGED); pw_input->callback(cb_pw_input);
    dy += 32;

    Fl_Box* bar_bg = new Fl_Box(x + 120, dy, 380, 18);
    bar_bg->color(0xC0C0C000); bar_bg->box(FL_THIN_DOWN_BOX);

    pw_strength_bar = new Fl_Box(x + 121, dy + 1, 0, 16);
    pw_strength_bar->color(CLR_GREEN); pw_strength_bar->box(FL_FLAT_BOX);

    pw_strength_label = new Fl_Box(x + 510, dy, 140, 18, "");
    pw_strength_label->labelsize(11); pw_strength_label->labelcolor(0x00000000);
    pw_strength_label->labelfont(FL_BOLD); pw_strength_label->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    dy += 26;

    Fl_Box* dt = new Fl_Box(x + 16, dy, 300, 18, "Requirements Checklist");
    dt->labelsize(12); dt->labelcolor(0x00008000); dt->labelfont(FL_BOLD);
    dy += 22;

    pw_detail_length  = new Fl_Box(x + 32, dy, 340, 18, "At least 8 characters: No");
    pw_detail_upper   = new Fl_Box(x + 32, dy + 20, 340, 18, "Contains uppercase letters: No");
    pw_detail_lower   = new Fl_Box(x + 32, dy + 40, 340, 18, "Contains lowercase letters: No");
    pw_detail_digits  = new Fl_Box(x + 32, dy + 60, 340, 18, "Contains digits: No");
    pw_detail_special = new Fl_Box(x + 32, dy + 80, 340, 18, "Contains special characters: No");
    Fl_Box* details[] = { pw_detail_length, pw_detail_upper, pw_detail_lower, pw_detail_digits, pw_detail_special };
    for (int i = 0; i < 5; i++) {
        details[i]->labelsize(11); details[i]->labelcolor(0xCC000000);
        details[i]->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    }
    dy += 108;

    pw_crack_time = new Fl_Box(x + 16, dy, w - 32, 22, "Estimated time to crack: N/A");
    pw_crack_time->labelsize(11); pw_crack_time->labelcolor(0x00008000);
    pw_crack_time->labelfont(FL_BOLD); pw_crack_time->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    dy += 28;

    Fl_Box* tt = new Fl_Box(x + 16, dy, 300, 18, "Tips for Strong Passwords");
    tt->labelsize(12); tt->labelcolor(0x00008000); tt->labelfont(FL_BOLD);
    dy += 20;

    const char* tips[] = {
        "- Use at least 12 characters for better security",
        "- Mix uppercase, lowercase, numbers, and symbols",
        "- Avoid dictionary words, names, or common patterns",
        "- Use a different password for each account",
        "- Consider using a passphrase (e.g. correct horse battery staple)",
    };
    for (int i = 0; i < 5; i++) {
        Fl_Box* t = new Fl_Box(x + 32, dy + i * 18, 480, 16, tips[i]);
        t->labelsize(10); t->labelcolor(0x80808000); t->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    }

    make_back_button(x, y, w, h);
    password_panel->end();
}

/* ====================================================================
   Settings Panel
   ==================================================================== */

void SentinelUI::create_settings_panel(int x, int y, int w, int h) {
    settings_panel = new Fl_Group(x, y, w, h);
    settings_panel->color(CLR_PANEL_BG);
    settings_panel->begin();

    Fl_Box* title = new Fl_Box(x + 16, y + 12, w - 32, 28, "Settings");
    title->labelsize(16); title->labelcolor(0x00008000); title->labelfont(FL_BOLD);

    int lx = x + 16, rx = x + w/2 + 8;
    int col_w = w/2 - 24;
    int dy = y + 50;

    Fl_Box* s1 = new Fl_Box(lx, dy, 300, 18, "Scan Settings");
    s1->labelsize(11); s1->labelcolor(0x00008000); s1->labelfont(FL_BOLD);
    dy += 22;

    Fl_Check_Button* hidden = new Fl_Check_Button(lx, dy, col_w, 20, "Scan hidden and system files");
    hidden->labelsize(11); hidden->labelcolor(0x00000000); hidden->value(app_state.scan_hidden_files);
    Fl_Check_Button* exe_insp = new Fl_Check_Button(rx, dy, col_w, 20, "Inspect executable contents");
    exe_insp->labelsize(11); exe_insp->labelcolor(0x00000000); exe_insp->value(app_state.inspect_executables);
    dy += 22;

    Fl_Check_Button* archives = new Fl_Check_Button(lx, dy, col_w, 20, "Scan inside archives");
    archives->labelsize(11); archives->labelcolor(0x00000000); archives->value(app_state.scan_archives);
    Fl_Check_Button* fuzzy = new Fl_Check_Button(rx, dy, col_w, 20, "Use fuzzy hash comparison");
    fuzzy->labelsize(11); fuzzy->labelcolor(0x00000000); fuzzy->value(app_state.fuzzy_hash);
    dy += 30;

    Fl_Box* s2 = new Fl_Box(lx, dy, 300, 18, "Monitoring");
    s2->labelsize(11); s2->labelcolor(0x00008000); s2->labelfont(FL_BOLD);
    dy += 22;

    Fl_Check_Button* sound = new Fl_Check_Button(lx, dy, col_w, 20, "Play alert sound on threat detection");
    sound->labelsize(11); sound->labelcolor(0x00000000); sound->value(app_state.play_alert_sound);
    Fl_Check_Button* vigilant = new Fl_Check_Button(rx, dy, col_w, 20, "Vigilant Mode");
    vigilant->labelsize(11); vigilant->labelcolor(0x00000000); vigilant->value(app_state.vigilant_mode);
    dy += 22;

    Fl_Check_Button* auto_q = new Fl_Check_Button(lx, dy, col_w, 20, "Auto-quarantine detected threats");
    auto_q->labelsize(11); auto_q->labelcolor(0x00000000); auto_q->value(app_state.auto_quarantine);
    Fl_Check_Button* antilock = new Fl_Check_Button(rx, dy, col_w, 20, "Anti Lockout");
    antilock->labelsize(11); antilock->labelcolor(0x00000000); antilock->value(app_state.anti_lockout);
    dy += 30;

    Fl_Box* s3 = new Fl_Box(lx, dy, 300, 18, "System");
    s3->labelsize(11); s3->labelcolor(0x00008000); s3->labelfont(FL_BOLD);
    dy += 22;

    Fl_Check_Button* startup = new Fl_Check_Button(lx, dy, col_w, 20, "Start with Windows");
    startup->labelsize(11); startup->labelcolor(0x00000000); startup->value(app_state.start_with_windows);
    Fl_Check_Button* updates = new Fl_Check_Button(rx, dy, col_w, 20, "Check for updates on startup");
    updates->labelsize(11); updates->labelcolor(0x00000000); updates->value(app_state.check_updates);
    dy += 22;

    Fl_Check_Button* tray = new Fl_Check_Button(lx, dy, col_w, 20, "Minimize to system tray");
    tray->labelsize(11); tray->labelcolor(0x00000000); tray->value(app_state.minimize_to_tray);
    dy += 34;

    Fl_Button* save_btn = new Fl_Button(lx, dy, 130, 26, "Save Settings");
    save_btn->labelsize(11); save_btn->labelcolor(CLR_WHITE); save_btn->color(CLR_GREEN);
    save_btn->callback(cb_save_settings); save_btn->box(FL_THIN_UP_BOX);

    Fl_Button* export_btn = new Fl_Button(lx + 140, dy, 130, 26, "Export Log");
    export_btn->labelsize(11); export_btn->labelcolor(CLR_WHITE); export_btn->color(CLR_XP_BLUE);
    export_btn->callback(cb_export_log); export_btn->box(FL_THIN_UP_BOX);

    make_back_button(x, y, w, h);
    settings_panel->end();
}

/* ====================================================================
   About Panel
   ==================================================================== */

void SentinelUI::create_about_panel(int x, int y, int w, int h) {
    about_panel = new Fl_Group(x, y, w, h);
    about_panel->color(CLR_PANEL_BG);
    about_panel->begin();

    Fl_Box* icon = new Fl_Box(x + w/2 - 60, y + 40, 120, 55, "SentinelXP");
    icon->labelsize(16); icon->labelcolor(CLR_WHITE); icon->labelfont(FL_BOLD);
    icon->color(CLR_XP_BLUE); icon->box(FL_THIN_UP_BOX);

    Fl_Box* name = new Fl_Box(x + 16, y + 110, w - 32, 28, "SentinelXP Antivirus");
    name->labelsize(18); name->labelcolor(0x00008000); name->labelfont(FL_BOLD);

    Fl_Box* ver = new Fl_Box(x + 16, y + 145, w - 32, 18, "Version 0.1.0 ALPHA");
    ver->labelsize(12); ver->labelcolor(0x80808000);

    Fl_Box* author = new Fl_Box(x + 16, y + 168, w - 32, 18, "By C0m3b4ck under Apache License 2.0");
    author->labelsize(11); author->labelcolor(0x80808000);

    Fl_Box* desc = new Fl_Box(x + 32, y + 205, w - 64, 45,
        "An antivirus for Windows XP focusing on diagnostics and user choice.\n"
        "Free, forever, no spyware, no bloatware, open-source, light, maximum compatibility.");
    desc->labelsize(11); desc->labelcolor(0x80808000); desc->align(FL_ALIGN_WRAP);

    Fl_Box* url = new Fl_Box(x + 16, y + 270, w - 32, 18, "https://github.com/C0m3b4ck/SentinelXP");
    url->labelsize(11); url->labelcolor(CLR_XP_BLUE);

    Fl_Box* eu = new Fl_Box(x + 16, y + 298, w - 32, 18, "Made in Europe");
    eu->labelsize(11); eu->labelcolor(0x00008000); eu->labelfont(FL_BOLD);

    make_back_button(x, y, w, h);
    about_panel->end();
}

/* ====================================================================
   Message Panel — replaces all popups
   ==================================================================== */

void SentinelUI::create_message_panel(int x, int y, int w, int h) {
    message_panel = new Fl_Group(x, y, w, h);
    message_panel->color(CLR_PANEL_BG);
    message_panel->begin();

    /* Colored title bar */
    msg_title_box = new Fl_Box(x + 16, y + 12, w - 32, 40, "Message");
    msg_title_box->labelsize(18);
    msg_title_box->labelcolor(CLR_WHITE);
    msg_title_box->labelfont(FL_BOLD);
    msg_title_box->color(CLR_XP_BLUE);
    msg_title_box->box(FL_THIN_UP_BOX);
    msg_title_box->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    /* Scrollable text display for body */
    msg_buffer = new Fl_Text_Buffer();
    msg_display = new Fl_Text_Display(x + 16, y + 64, w - 32, h - 120);
    msg_display->buffer(msg_buffer);
    msg_display->color(0xFFFFFF00);
    msg_display->textcolor(0x00000000);
    msg_display->textsize(12);
    msg_display->box(FL_THIN_UP_BOX);
    msg_display->wrap_mode(1, w - 32);

    /* Bottom back button */
    int bw = 140;
    msg_back_btn = new Fl_Button(x + w / 2 - bw / 2, y + h - BTN_BACK_H - BTN_BACK_PAD,
                                        bw, BTN_BACK_H, "< Back");
    msg_back_btn->labelsize(11);
    msg_back_btn->labelcolor(0x00000000);
    msg_back_btn->color(CLR_XP_FACE);
    msg_back_btn->box(FL_THIN_UP_BOX);
    msg_back_btn->callback(cb_nav, (void*)(long)AppState::PANEL_HOME);

    message_panel->end();
}

void SentinelUI::show_message(const char* title, const char* body,
                               unsigned long type_color, int back_panel) {
    msg_title_box->label(title);
    msg_title_box->color(type_color);
    msg_buffer->text(body);
    msg_back_btn->callback(cb_nav, (void*)(long)back_panel);
    switch_panel(-1); /* hide all panels first */
    message_panel->show();
    app_state.current_panel = -1;
    update_sidebar_highlight(-1);
    main_window->redraw();
}

/* ====================================================================
   Quarantine Dialog
   ==================================================================== */

void SentinelUI::create_quarantine_dialog() {
    quarantine_dialog = new Fl_Window(500, 380, "Quarantine Manager");
    quarantine_dialog->set_modal();
    quarantine_dialog->color(CLR_PANEL_BG);
    quarantine_dialog->begin();

    Fl_Box* title = new Fl_Box(10, 10, 480, 25, "Quarantined Files");
    title->labelsize(14); title->labelcolor(0x00008000); title->labelfont(FL_BOLD);

    quar_list_buffer = new Fl_Text_Buffer();
    quar_list_display = new Fl_Text_Display(10, 42, 480, 240);
    quar_list_display->buffer(quar_list_buffer);
    quar_list_display->color(0xFFFFFF00); quar_list_display->textcolor(0x00800000);
    quar_list_display->textsize(10); quar_list_display->box(FL_THIN_UP_BOX);

    Fl_Button* restore_btn = new Fl_Button(10, 300, 120, 28, "Restore All");
    restore_btn->labelsize(10); restore_btn->labelcolor(CLR_WHITE); restore_btn->color(CLR_GREEN);
    restore_btn->callback(cb_quar_restore); restore_btn->box(FL_THIN_UP_BOX);

    Fl_Button* delete_btn = new Fl_Button(140, 300, 120, 28, "Delete All");
    delete_btn->labelsize(10); delete_btn->labelcolor(CLR_WHITE); delete_btn->color(CLR_RED);
    delete_btn->callback(cb_quar_delete); delete_btn->box(FL_THIN_UP_BOX);

    Fl_Button* close_btn = new Fl_Button(380, 300, 110, 28, "Close");
    close_btn->labelsize(10); close_btn->labelcolor(CLR_WHITE); close_btn->color(0x80808000);
    close_btn->callback(cb_quar_close); close_btn->box(FL_THIN_UP_BOX);

    quarantine_dialog->end();
}

/* ====================================================================
   Panel switching
   ==================================================================== */

void SentinelUI::show() { main_window->show(); }
void SentinelUI::hide() { main_window->hide(); }

void SentinelUI::switch_panel(int panel) {
    home_panel->hide();
    scan_panel->hide();
    shields_panel->hide();
    tools_panel->hide();
    password_panel->hide();
    settings_panel->hide();
    about_panel->hide();
    message_panel->hide();

    switch (panel) {
        case AppState::PANEL_HOME:     home_panel->show(); break;
        case AppState::PANEL_SCAN:     scan_panel->show(); break;
        case AppState::PANEL_SHIELDS:  shields_panel->show(); break;
        case AppState::PANEL_TOOLS:    tools_panel->show(); break;
        case AppState::PANEL_PASSWORD: password_panel->show(); break;
        case AppState::PANEL_SETTINGS: settings_panel->show(); break;
        case AppState::PANEL_ABOUT:    about_panel->show(); break;
        case -1: /* message panel manages itself */ break;
    }

    if (panel >= 0) {
        app_state.current_panel = panel;
        update_sidebar_highlight(panel);
    }
    main_window->redraw();
}

/* ====================================================================
   Status updates
   ==================================================================== */

void SentinelUI::update_home_status() {
    bool all_shields = app_state.real_time_protection && app_state.network_monitor &&
                       app_state.anti_phishing && app_state.port_fortifier;

    if (app_state.threats_found > 0) {
        home_status_box->label("Threats Detected!");
        home_status_box->color(CLR_RED);
        home_status_box->labelcolor(CLR_WHITE);
    } else if (all_shields) {
        home_status_box->label("System Protected");
        home_status_box->color(CLR_GREEN);
        home_status_box->labelcolor(CLR_WHITE);
    } else {
        home_status_box->label("Partial Protection");
        home_status_box->color(CLR_YELLOW);
        home_status_box->labelcolor(CLR_WHITE);
    }

    std::ostringstream s1, s2, s3;
    s1 << app_state.total_files_scanned << "\nFiles Scanned";
    home_scan_stat->label(s1.str().c_str());
    s2 << app_state.threats_found << "\nThreats Found";
    home_threat_stat->label(s2.str().c_str());
    s3 << app_state.files_quarantined << "\nQuarantined";
    home_quarantine_stat->label(s3.str().c_str());

    if (app_state.real_time_protection) {
        home_rt_stat->label("Active\nReal-time");
        home_rt_stat->labelcolor(CLR_GREEN);
    } else {
        home_rt_stat->label("Disabled\nReal-time");
        home_rt_stat->labelcolor(CLR_RED);
    }
    main_window->redraw();
}

void SentinelUI::update_scan_progress() {
    scan_progress->value(app_state.scan_progress);
    scan_file_label->label(app_state.scan_current_file.c_str());
    main_window->redraw();
}

void SentinelUI::update_shield_status() {
    sh_rt->value(app_state.real_time_protection);
    sh_filemon->value(app_state.file_monitor);
    sh_behaviour->value(app_state.behaviour_blocker);
    sh_clipboard->value(app_state.clipboard_protector);
    sh_netmon->value(app_state.network_monitor);
    sh_phishing->value(app_state.anti_phishing);
    sh_mitm->value(app_state.mitm_detector);
    sh_packet->value(app_state.packet_inspector);
    sh_download->value(app_state.download_prevention);
    sh_ports->value(app_state.port_fortifier);
}

void SentinelUI::log_scan_message(const std::string& msg) {
    std::string timestamped = "[" + gui_timestamp() + "] " + msg + "\n";
    scan_log_buffer->append(timestamped.c_str());
    scan_log_display->redraw();
}

void SentinelUI::log_to_display(Fl_Text_Display* display, const std::string& msg) {
    std::string timestamped = "[" + gui_timestamp() + "] " + msg + "\n";
    display->buffer()->append(timestamped.c_str());
    display->redraw();
}

void SentinelUI::refresh_quarantine_list() {
    quar_list_buffer->text("");
    std::vector<QuarantineEntry> entries = quarantine_manager->get_entries();
    if (entries.empty()) {
        quar_list_buffer->text("No files in quarantine.");
        return;
    }
    for (size_t i = 0; i < entries.size(); i++) {
        std::ostringstream line;
        line << i + 1 << ". " << entries[i].threat_name
             << "\n   Original: " << entries[i].original_path
             << "\n   Time: " << entries[i].timestamp << "\n\n";
        quar_list_buffer->append(line.str().c_str());
    }
}

/* ====================================================================
   Password Strength Evaluation
   ==================================================================== */

void SentinelUI::evaluate_password() {
    const char* pw = pw_input->value();
    int len = (int)strlen(pw);
    int score = calc_password_score(pw);

    int upper = count_upper(pw);
    int lower = count_lower(pw);
    int digits = count_digits(pw);
    int special = count_special(pw);
    int has_len = (len >= 8) ? 1 : 0;

    int max_bar_w = 378;
    int bar_w = (score * max_bar_w) / 100;
    if (bar_w < 0) bar_w = 0;
    pw_strength_bar->resize(121, pw_strength_bar->y(), bar_w, 16);
    pw_strength_bar->color(strength_color(score));

    std::ostringstream slbl;
    slbl << strength_label(score) << " (" << score << "/100)";
    pw_strength_label->label(slbl.str().c_str());
    pw_strength_label->labelcolor(strength_color(score));

    std::string cy = "Yes", cn = "No";
    { std::ostringstream ss; ss << "At least 8 characters: " << (has_len ? cy : cn); pw_detail_length->label(ss.str().c_str()); pw_detail_length->labelcolor(check_color(has_len)); }
    { std::ostringstream ss; ss << "Contains uppercase letters: " << (upper > 0 ? cy : cn); pw_detail_upper->label(ss.str().c_str()); pw_detail_upper->labelcolor(check_color(upper > 0)); }
    { std::ostringstream ss; ss << "Contains lowercase letters: " << (lower > 0 ? cy : cn); pw_detail_lower->label(ss.str().c_str()); pw_detail_lower->labelcolor(check_color(lower > 0)); }
    { std::ostringstream ss; ss << "Contains digits: " << (digits > 0 ? cy : cn); pw_detail_digits->label(ss.str().c_str()); pw_detail_digits->labelcolor(check_color(digits > 0)); }
    { std::ostringstream ss; ss << "Contains special characters: " << (special > 0 ? cy : cn); pw_detail_special->label(ss.str().c_str()); pw_detail_special->labelcolor(check_color(special > 0)); }

    int charset_size = 0;
    if (lower > 0) charset_size += 26;
    if (upper > 0) charset_size += 26;
    if (digits > 0) charset_size += 10;
    if (special > 0) charset_size += 32;
    if (charset_size < 2) charset_size = 2;

    double entropy = len * log((double)charset_size) / log(2.0);
    double seconds = pow(2.0, entropy) / 10000000000.0;

    std::ostringstream crack;
    crack << "Estimated time to crack (10B guesses/sec): ";
    if (len == 0) crack << "N/A";
    else if (seconds < 1) crack << "Instantly";
    else if (seconds < 60) crack << (int)seconds << " seconds";
    else if (seconds < 3600) crack << (int)(seconds / 60) << " minutes";
    else if (seconds < 86400) crack << (int)(seconds / 3600) << " hours";
    else if (seconds < 31536000.0) crack << (int)(seconds / 86400) << " days";
    else if (seconds < 31536000.0 * 1000) crack << (int)(seconds / 31536000.0) << " years";
    else if (seconds < 31536000.0 * 1000000) crack << (int)(seconds / (31536000.0 * 1000)) << " thousand years";
    else if (seconds < 31536000.0 * 1000000000.0) crack << (int)(seconds / (31536000.0 * 1000000)) << " million years";
    else crack << "Billions of years+";
    pw_crack_time->label(crack.str().c_str());
    pw_crack_time->labelcolor(0x00008000);

    main_window->redraw();
}
