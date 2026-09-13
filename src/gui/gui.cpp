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

    /* length */
    if (len >= 8) score += 20;
    if (len >= 12) score += 15;
    if (len >= 16) score += 10;
    if (len >= 20) score += 10;

    /* character classes */
    if (upper > 0) score += 10;
    if (lower > 0) score += 10;
    if (digits > 0) score += 10;
    if (special > 0) score += 15;

    /* diversity bonus */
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

static const char* check_mark(int val) { return val ? "Yes" : "No"; }
static unsigned long check_color(int val) { return val ? 0x00800000 : 0xCC000000; }

/* ---- Scan timer (keeps UI responsive) ---- */

static void scan_timer_cb(void*) {
    if (!g_ui) return;
    if (g_ui->app_state.scan_in_progress) {
        g_ui->update_scan_progress();
        Fl::repeat_timeout(0.1, scan_timer_cb);
    }
}

/* ---- Navigation callbacks ---- */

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
    oss << "Scan complete. Files: " << g_ui->app_state.total_files_scanned
        << " | Threats: " << g_ui->app_state.threats_found
        << " | Quarantined: " << g_ui->app_state.files_quarantined;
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
    oss << "Full scan complete. Files: " << g_ui->app_state.total_files_scanned
        << " | Threats: " << g_ui->app_state.threats_found
        << " | Quarantined: " << g_ui->app_state.files_quarantined;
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
    oss << "Custom scan complete. Files: " << g_ui->app_state.total_files_scanned
        << " | Threats: " << g_ui->app_state.threats_found;
    g_ui->log_scan_message(oss.str());
    g_ui->update_home_status();
}

static void cb_stop_scan(Fl_Widget*, void*) {
    if (!g_ui) return;
    g_ui->scanner->stop_scan();
    g_ui->log_scan_message("Scan stopped by user.");
}

/* ---- Shield toggles ---- */

static void cb_toggle_rt(Fl_Widget*, void*) {
    if (!g_ui) return;
    g_ui->app_state.real_time_protection = g_ui->sh_rt->value();
    if (g_ui->app_state.real_time_protection)
        g_ui->realtime_monitor->start_monitoring("C:\\");
    else
        g_ui->realtime_monitor->stop_monitoring();
    g_ui->update_home_status();
}

static void cb_toggle_filemon(Fl_Widget*, void*) {
    if (!g_ui) return;
    g_ui->app_state.file_monitor = g_ui->sh_filemon->value();
}

static void cb_toggle_behaviour(Fl_Widget*, void*) {
    if (!g_ui) return;
    g_ui->app_state.behaviour_blocker = g_ui->sh_behaviour->value();
}

static void cb_toggle_clipboard(Fl_Widget*, void*) {
    if (!g_ui) return;
    g_ui->app_state.clipboard_protector = g_ui->sh_clipboard->value();
    if (g_ui->app_state.clipboard_protector)
        g_ui->clipboard_protector->start();
    else
        g_ui->clipboard_protector->stop();
}

static void cb_toggle_netmon(Fl_Widget*, void*) {
    if (!g_ui) return;
    g_ui->app_state.network_monitor = g_ui->sh_netmon->value();
    if (g_ui->app_state.network_monitor)
        g_ui->network_monitor->start();
    else
        g_ui->network_monitor->stop();
}

static void cb_toggle_phishing(Fl_Widget*, void*) {
    if (!g_ui) return;
    g_ui->app_state.anti_phishing = g_ui->sh_phishing->value();
}

static void cb_toggle_mitm(Fl_Widget*, void*) {
    if (!g_ui) return;
    g_ui->app_state.mitm_detector = g_ui->sh_mitm->value();
}

static void cb_toggle_packet(Fl_Widget*, void*) {
    if (!g_ui) return;
    g_ui->app_state.packet_inspector = g_ui->sh_packet->value();
}

static void cb_toggle_download(Fl_Widget*, void*) {
    if (!g_ui) return;
    g_ui->app_state.download_prevention = g_ui->sh_download->value();
}

static void cb_toggle_ports(Fl_Widget*, void*) {
    if (!g_ui) return;
    g_ui->app_state.port_fortifier = g_ui->sh_ports->value();
    if (g_ui->app_state.port_fortifier)
        g_ui->fortifier->apply_all_rules();
    else
        g_ui->fortifier->restore_all_rules();
}

/* ---- Tool callbacks ---- */

static void cb_metadata_wipe(Fl_Widget*, void*) {
    if (!g_ui) return;
    char* dir = fl_dir_chooser("Select Directory to Wipe Metadata", NULL);
    if (!dir) return;
    std::vector<MetadataResult> results = g_ui->metadata_wiper->wipe_directory(dir, true);
    int wiped = 0;
    for (size_t i = 0; i < results.size(); i++)
        if (results[i].success) wiped++;
    std::ostringstream oss;
    oss << "Metadata wiped from " << wiped << "/" << results.size() << " files.";
    fl_message("%s", oss.str().c_str());
}

static void cb_temp_clean(Fl_Widget*, void*) {
    if (!g_ui) return;
    int count = g_ui->temp_cleaner->clean_temp_files();
    std::ostringstream oss;
    oss << "Cleaned " << count << " temporary files.";
    fl_message("%s", oss.str().c_str());
}

static void cb_integrity_check(Fl_Widget*, void*) {
    if (!g_ui) return;
    g_ui->integrity_checker->run_check();
    double score = g_ui->integrity_checker->get_score();
    int pass = g_ui->integrity_checker->get_pass_count();
    int fail = g_ui->integrity_checker->get_fail_count();
    std::ostringstream oss;
    oss << "Integrity Check Complete\nScore: " << (int)score << "%\nPassed: "
        << pass << "\nFailed: " << fail;
    fl_message("%s", oss.str().c_str());
}

static void cb_hash_lookup(Fl_Widget*, void*) {
    if (!g_ui) return;
    char* file = fl_file_chooser("Select File to Check", "All Files (*)", NULL);
    if (!file) return;
    std::string sha256 = HashDatabase::compute_sha256_file(file);
    HashEntry entry;
    if (g_ui->hash_db.lookup_sha256(sha256, entry)) {
        std::string msg = "THREAT DETECTED: " + entry.name + "\nCategory: " + entry.category;
        fl_alert("%s", msg.c_str());
    } else {
        std::string msg = "File not found in malware database.\nSHA256: " + sha256;
        fl_message("%s", msg.c_str());
    }
}

static void cb_hash_generate(Fl_Widget*, void*) {
    if (!g_ui) return;
    char* file = fl_file_chooser("Select File to Hash", "All Files (*)", NULL);
    if (!file) return;
    std::string sha256 = HashDatabase::compute_sha256_file(file);
    std::string md5 = HashDatabase::compute_md5_file(file);
    std::string msg = "SHA256: " + sha256 + "\nMD5: " + md5;
    fl_message("%s", msg.c_str());
}

static void cb_pup_scan(Fl_Widget*, void*) {
    if (!g_ui) return;
    std::vector<PUPScanner::PUPResult> results = g_ui->pup_scanner->scan();
    std::ostringstream oss;
    if (results.empty()) {
        oss << "PUP Scan Complete\nNo potentially unwanted programs found.\nYour system looks clean.";
    } else {
        oss << "PUP Scan Complete\n" << results.size() << " potentially unwanted program(s) found:\n";
        for (size_t i = 0; i < results.size() && i < 10; i++) {
            oss << "\n  - " << results[i].name;
            if (!results[i].filepath.empty())
                oss << "\n    " << results[i].filepath;
        }
        if (results.size() > 10)
            oss << "\n\n  ...and " << (results.size() - 10) << " more.";
        oss << "\n\nThese are advisory detections. Review them at your discretion.";
    }
    fl_message("%s", oss.str().c_str());
}

static void cb_rootkit_scan(Fl_Widget*, void*) {
    if (!g_ui) return;
    std::vector<RootkitScanner::RootkitResult> results = g_ui->rootkit_scanner->scan();
    int detected = 0;
    for (size_t i = 0; i < results.size(); i++)
        if (results[i].detected) detected++;

    std::ostringstream oss;
    if (detected == 0) {
        oss << "Rootkit Scan Complete\n"
            << results.size() << " checks performed. No rootkit indicators found.\n"
            << "Your system appears clean.";
    } else {
        oss << "Rootkit Scan Complete\n"
            << detected << " of " << results.size() << " checks flagged.\n\n"
            << "Flagged items:\n";
        for (size_t i = 0; i < results.size(); i++) {
            if (results[i].detected) {
                oss << "  ! " << results[i].name << "\n";
                if (!results[i].description.empty())
                    oss << "    " << results[i].description << "\n";
            }
        }
        oss << "\nThese are indicators, not confirmed infections.\n"
            << "Further investigation is recommended.";
    }
    fl_message("%s", oss.str().c_str());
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

static void cb_open_quarantine(Fl_Widget*, void*) {
    if (!g_ui) return;
    g_ui->refresh_quarantine_list();
    g_ui->quarantine_dialog->show();
}

static void cb_quar_restore(Fl_Widget*, void*) {
    if (!g_ui) return;
    g_ui->quarantine_manager->restore_all();
    g_ui->refresh_quarantine_list();
    fl_message("All files restored.");
}

static void cb_quar_delete(Fl_Widget*, void*) {
    if (!g_ui) return;
    if (fl_choice("Delete all quarantined files?", "No", "Yes", NULL) == 1) {
        g_ui->quarantine_manager->delete_all();
        g_ui->refresh_quarantine_list();
        fl_message("All quarantined files deleted.");
    }
}

static void cb_quar_close(Fl_Widget*, void*) {
    if (!g_ui) return;
    g_ui->quarantine_dialog->hide();
}

static void cb_save_settings(Fl_Widget*, void*) {
    if (!g_ui) return;
    g_ui->settings.save(g_ui->app_state.settings_path, g_ui->app_state);
    fl_message("Settings saved.");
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
        fl_message("Log exported successfully.");
    }
}

/* Password input callback */
static void cb_pw_input(Fl_Widget*, void*) {
    if (g_ui) g_ui->evaluate_password();
}

/* ---- Constructor / Destructor ---- */

SentinelUI::SentinelUI()
    : scanner(NULL), realtime_monitor(NULL), clipboard_protector(NULL)
    , network_monitor(NULL), packet_inspector(NULL), fortifier(NULL)
    , integrity_checker(NULL), quarantine_manager(NULL), metadata_wiper(NULL)
    , temp_cleaner(NULL), exe_inspector(NULL), activity_wiper(NULL)
    , rootkit_scanner(NULL), pup_scanner(NULL)
    , main_window(NULL), scan_log_buffer(NULL), quar_list_buffer(NULL)
{
    for (int i = 0; i < 7; i++) tb_buttons[i] = NULL;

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
}

/* ---- Build UI (XP toolbar style) ---- */

void SentinelUI::build_ui() {
    main_window = new Fl_Window(800, 600, "SentinelXP - Antivirus");
    main_window->color(CLR_PANEL_BG);
    main_window->begin();

    /* Title bar area */
    Fl_Box* title_bar = new Fl_Box(0, 0, 800, 32);
    title_bar->color(CLR_XP_BLUE);
    title_bar->box(FL_FLAT_BOX);

    Fl_Box* title_text = new Fl_Box(8, 4, 300, 24, "SentinelXP v0.1.0 ALPHA");
    title_text->labelsize(13);
    title_text->labelcolor(CLR_WHITE);
    title_text->labelfont(FL_BOLD);
    title_text->color(CLR_XP_BLUE);
    title_text->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    /* Toolbar */
    create_toolbar();

    /* Content area */
    Fl_Group* content = new Fl_Group(0, 80, 800, 520);
    content->color(CLR_PANEL_BG);
    content->begin();

    Fl_Box* content_bg = new Fl_Box(0, 0, 800, 520);
    content_bg->color(CLR_PANEL_BG);
    content_bg->box(FL_FLAT_BOX);

    create_home_panel(0, 0, 800, 520);
    create_scan_panel(0, 0, 800, 520);
    create_shields_panel(0, 0, 800, 520);
    create_tools_panel(0, 0, 800, 520);
    create_password_panel(0, 0, 800, 520);
    create_settings_panel(0, 0, 800, 520);
    create_about_panel(0, 0, 800, 520);

    content->end();

    main_window->end();
    main_window->resizable(content);

    create_quarantine_dialog();
    switch_panel(AppState::PANEL_HOME);
}

/* ---- XP-style toolbar with grouped sections ---- */

void SentinelUI::create_toolbar() {
    Fl_Group* toolbar = new Fl_Group(0, 32, 800, 48);
    toolbar->color(CLR_XP_FACE);
    toolbar->begin();

    /* Raised frame */
    Fl_Box* tb_frame = new Fl_Box(0, 32, 800, 48);
    tb_frame->box(FL_FLAT_BOX);
    tb_frame->color(CLR_XP_FACE);

    /* Separator line at bottom */
    Fl_Box* tb_sep = new Fl_Box(0, 78, 800, 2);
    tb_sep->color(CLR_XP_SEP);
    tb_sep->box(FL_FLAT_BOX);

    /* Toolbar buttons - grouped with visual separators */
    int bx = 4;
    int bw = 80;
    int bh = 28;
    int by = 38;
    int gap = 3;
    int sep_w = 8;

    /* Group 1: Navigation */
    struct { const char* label; int panel; } nav[] = {
        { "Home",       AppState::PANEL_HOME },
        { "Scan",       AppState::PANEL_SCAN },
        { "Shields",    AppState::PANEL_SHIELDS },
    };

    for (int i = 0; i < 3; i++) {
        Fl_Button* btn = new Fl_Button(bx, by, bw, bh, nav[i].label);
        btn->labelsize(11);
        btn->labelcolor(0x00000000);
        btn->color(CLR_TB_NORMAL);
        btn->down_color(CLR_XP_HIGHLIGHT);
        btn->box(FL_UP_BOX);
        btn->callback(cb_nav, (void*)(long)nav[i].panel);
        btn->align(FL_ALIGN_CENTER);
        tb_buttons[nav[i].panel] = btn;
        bx += bw + gap;
    }

    /* Separator 1 */
    Fl_Box* sep1 = new Fl_Box(bx, by, 2, bh);
    sep1->box(FL_FLAT_BOX);
    sep1->color(CLR_XP_SEP);
    bx += sep_w;

    /* Group 2: Utilities */
    struct { const char* label; int panel; } util[] = {
        { "Tools",      AppState::PANEL_TOOLS },
        { "Password",   AppState::PANEL_PASSWORD },
    };

    for (int i = 0; i < 2; i++) {
        Fl_Button* btn = new Fl_Button(bx, by, bw + 10, bh, util[i].label);
        btn->labelsize(11);
        btn->labelcolor(0x00000000);
        btn->color(CLR_TB_NORMAL);
        btn->down_color(CLR_XP_HIGHLIGHT);
        btn->box(FL_UP_BOX);
        btn->callback(cb_nav, (void*)(long)util[i].panel);
        btn->align(FL_ALIGN_CENTER);
        tb_buttons[util[i].panel] = btn;
        bx += bw + 10 + gap;
    }

    /* Separator 2 */
    Fl_Box* sep2 = new Fl_Box(bx, by, 2, bh);
    sep2->box(FL_FLAT_BOX);
    sep2->color(CLR_XP_SEP);
    bx += sep_w;

    /* Group 3: System */
    struct { const char* label; int panel; } sys[] = {
        { "Settings",   AppState::PANEL_SETTINGS },
        { "About",      AppState::PANEL_ABOUT },
    };

    for (int i = 0; i < 2; i++) {
        Fl_Button* btn = new Fl_Button(bx, by, bw, bh, sys[i].label);
        btn->labelsize(11);
        btn->labelcolor(0x00000000);
        btn->color(CLR_TB_NORMAL);
        btn->down_color(CLR_XP_HIGHLIGHT);
        btn->box(FL_UP_BOX);
        btn->callback(cb_nav, (void*)(long)sys[i].panel);
        btn->align(FL_ALIGN_CENTER);
        tb_buttons[sys[i].panel] = btn;
        bx += bw + gap;
    }

    /* Status in toolbar */
    Fl_Box* status_box = new Fl_Box(bx + 10, by, 800 - bx - 14, bh, "System Status: Active");
    status_box->labelsize(11);
    status_box->labelcolor(CLR_GREEN);
    status_box->color(CLR_XP_FACE);
    status_box->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    toolbar->end();
}

/* ---- Toolbar active-button highlighting ---- */

void SentinelUI::update_toolbar_highlight(int panel) {
    for (int i = 0; i < 7; i++) {
        if (tb_buttons[i] == NULL) continue;
        if (i == panel) {
            tb_buttons[i]->color(CLR_TB_ACTIVE);
            tb_buttons[i]->labelcolor(CLR_WHITE);
            tb_buttons[i]->labelfont(FL_BOLD);
        } else {
            tb_buttons[i]->color(CLR_TB_NORMAL);
            tb_buttons[i]->labelcolor(0x00000000);
            tb_buttons[i]->labelfont(FL_HELVETICA);
        }
        tb_buttons[i]->redraw();
    }
}

/* ---- Home Panel ---- */

void SentinelUI::create_home_panel(int x, int y, int w, int h) {
    home_panel = new Fl_Group(x, y, w, h);
    home_panel->color(CLR_PANEL_BG);
    home_panel->begin();

    /* Welcome banner */
    Fl_Box* banner = new Fl_Box(x + 10, y + 10, w - 20, 40, "Welcome to SentinelXP");
    banner->labelsize(18);
    banner->labelcolor(0x00008000);
    banner->labelfont(FL_BOLD);
    banner->color(CLR_PANEL_BG);
    banner->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    /* Status indicator */
    home_status_box = new Fl_Box(x + 10, y + 60, w - 20, 45, "System Protected");
    home_status_box->labelsize(16);
    home_status_box->labelcolor(CLR_WHITE);
    home_status_box->labelfont(FL_BOLD);
    home_status_box->color(CLR_GREEN);
    home_status_box->box(FL_THIN_UP_BOX);

    home_subtitle = new Fl_Box(x + 10, y + 115, w - 20, 20, "All shields are active. Your system is secure.");
    home_subtitle->labelsize(11);
    home_subtitle->labelcolor(0x80808000);
    home_subtitle->color(CLR_PANEL_BG);

    /* Quick action group */
    Fl_Box* qa_label = new Fl_Box(x + 10, y + 145, 200, 20, "Quick Actions");
    qa_label->labelsize(12);
    qa_label->labelcolor(0x00008000);
    qa_label->labelfont(FL_BOLD);

    Fl_Button* scan_card = new Fl_Button(x + 10, y + 170, 180, 50, "Quick Scan");
    scan_card->labelsize(12);
    scan_card->labelcolor(CLR_WHITE);
    scan_card->labelfont(FL_BOLD);
    scan_card->color(CLR_XP_BLUE);
    scan_card->callback(cb_start_quick_scan);
    scan_card->box(FL_THIN_UP_BOX);

    Fl_Button* shield_card = new Fl_Button(x + 200, y + 170, 180, 50, "View Shields");
    shield_card->labelsize(12);
    shield_card->labelcolor(CLR_WHITE);
    shield_card->labelfont(FL_BOLD);
    shield_card->color(CLR_GREEN);
    shield_card->callback(cb_nav, (void*)(long)AppState::PANEL_SHIELDS);
    shield_card->box(FL_THIN_UP_BOX);

    Fl_Button* tools_card = new Fl_Button(x + 390, y + 170, 180, 50, "Tools");
    tools_card->labelsize(12);
    tools_card->labelcolor(CLR_WHITE);
    tools_card->labelfont(FL_BOLD);
    tools_card->color(0x80008000);
    tools_card->callback(cb_nav, (void*)(long)AppState::PANEL_TOOLS);
    tools_card->box(FL_THIN_UP_BOX);

    Fl_Button* pw_card = new Fl_Button(x + 580, y + 170, 180, 50, "Test Password");
    pw_card->labelsize(12);
    pw_card->labelcolor(CLR_WHITE);
    pw_card->labelfont(FL_BOLD);
    pw_card->color(0x80400000);
    pw_card->callback(cb_nav, (void*)(long)AppState::PANEL_PASSWORD);
    pw_card->box(FL_THIN_UP_BOX);

    /* Security Tip */
    Fl_Box* tip_label = new Fl_Box(x + 10, y + 240, 200, 20, "Security Tip");
    tip_label->labelsize(12);
    tip_label->labelcolor(0x00008000);
    tip_label->labelfont(FL_BOLD);

    home_tip_text = new Fl_Box(x + 10, y + 265, w - 20, 40,
        "Always verify the sender before opening email attachments.");
    home_tip_text->labelsize(11);
    home_tip_text->labelcolor(0x80808000);
    home_tip_text->color(0xFFFFCC00);
    home_tip_text->box(FL_THIN_UP_BOX);
    home_tip_text->align(FL_ALIGN_WRAP | FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    Fl_Button* refresh_tip = new Fl_Button(x + w - 110, y + 310, 100, 25, "New Tip");
    refresh_tip->labelsize(10);
    refresh_tip->callback(cb_security_tip);
    refresh_tip->color(CLR_XP_FACE);
    refresh_tip->box(FL_THIN_UP_BOX);

    /* Stats row */
    Fl_Box* stats_label = new Fl_Box(x + 10, y + 350, 200, 20, "Statistics");
    stats_label->labelsize(12);
    stats_label->labelcolor(0x00008000);
    stats_label->labelfont(FL_BOLD);

    home_scan_stat = new Fl_Box(x + 10, y + 375, 170, 45, "0\nFiles Scanned");
    home_scan_stat->labelsize(10);
    home_scan_stat->labelcolor(0x80808000);
    home_scan_stat->color(CLR_PANEL_BG);
    home_scan_stat->box(FL_THIN_UP_BOX);

    home_threat_stat = new Fl_Box(x + 190, y + 375, 170, 45, "0\nThreats Found");
    home_threat_stat->labelsize(10);
    home_threat_stat->labelcolor(0x80808000);
    home_threat_stat->color(CLR_PANEL_BG);
    home_threat_stat->box(FL_THIN_UP_BOX);

    home_quarantine_stat = new Fl_Box(x + 370, y + 375, 170, 45, "0\nQuarantined");
    home_quarantine_stat->labelsize(10);
    home_quarantine_stat->labelcolor(0x80808000);
    home_quarantine_stat->color(CLR_PANEL_BG);
    home_quarantine_stat->box(FL_THIN_UP_BOX);

    home_rt_stat = new Fl_Box(x + 550, y + 375, 170, 45, "Active\nReal-time");
    home_rt_stat->labelsize(10);
    home_rt_stat->labelcolor(CLR_GREEN);
    home_rt_stat->color(CLR_PANEL_BG);
    home_rt_stat->box(FL_THIN_UP_BOX);

    /* Version */
    Fl_Box* ver = new Fl_Box(x + 10, y + 480, w - 20, 20,
        "SentinelXP v0.1.0 ALPHA - Made in Europe - Apache License 2.0");
    ver->labelsize(9);
    ver->labelcolor(0x80808000);

    home_panel->end();
}

/* ---- Scan Panel ---- */

void SentinelUI::create_scan_panel(int x, int y, int w, int h) {
    scan_panel = new Fl_Group(x, y, w, h);
    scan_panel->color(CLR_PANEL_BG);
    scan_panel->begin();

    Fl_Box* title = new Fl_Box(x + 10, y + 10, w - 110, 30, "Scan");
    title->labelsize(16);
    title->labelcolor(0x00008000);
    title->labelfont(FL_BOLD);

    /* Back button */
    Fl_Button* back_btn = new Fl_Button(x + w - 90, y + 10, 80, 26, "< Back");
    back_btn->labelsize(11);
    back_btn->color(CLR_XP_FACE);
    back_btn->box(FL_THIN_UP_BOX);
    back_btn->callback(cb_nav, (void*)(long)AppState::PANEL_HOME);

    /* Scan type buttons */
    Fl_Button* quick_btn = new Fl_Button(x + 10, y + 50, 160, 50, "Quick Scan");
    quick_btn->labelsize(12);
    quick_btn->labelcolor(CLR_WHITE);
    quick_btn->labelfont(FL_BOLD);
    quick_btn->color(CLR_XP_BLUE);
    quick_btn->callback(cb_start_quick_scan);
    quick_btn->box(FL_THIN_UP_BOX);

    Fl_Button* full_btn = new Fl_Button(x + 180, y + 50, 160, 50, "Full System Scan");
    full_btn->labelsize(12);
    full_btn->labelcolor(CLR_WHITE);
    full_btn->labelfont(FL_BOLD);
    full_btn->color(0x80008000);
    full_btn->callback(cb_start_full_scan);
    full_btn->box(FL_THIN_UP_BOX);

    Fl_Button* custom_btn = new Fl_Button(x + 350, y + 50, 160, 50, "Custom Scan");
    custom_btn->labelsize(12);
    custom_btn->labelcolor(CLR_WHITE);
    custom_btn->labelfont(FL_BOLD);
    custom_btn->color(CLR_GREEN);
    custom_btn->callback(cb_start_custom_scan);
    custom_btn->box(FL_THIN_UP_BOX);

    /* Progress */
    Fl_Box* prog_label = new Fl_Box(x + 10, y + 115, 150, 20, "Scan Progress");
    prog_label->labelsize(11);
    prog_label->labelcolor(0x00008000);
    prog_label->labelfont(FL_BOLD);

    scan_progress = new Fl_Progress(x + 10, y + 140, w - 20, 20);
    scan_progress->label("Idle");
    scan_progress->labelsize(10);
    scan_progress->labelcolor(CLR_WHITE);
    scan_progress->color(CLR_XP_BLUE);
    scan_progress->minimum(0);
    scan_progress->maximum(100);
    scan_progress->value(0);
    scan_progress->box(FL_THIN_UP_BOX);

    scan_file_label = new Fl_Box(x + 10, y + 165, w - 20, 20, "No scan in progress");
    scan_file_label->labelsize(10);
    scan_file_label->labelcolor(0x80808000);

    /* Log */
    scan_log_buffer = new Fl_Text_Buffer();
    scan_log_display = new Fl_Text_Display(x + 10, y + 190, w - 20, 250);
    scan_log_display->buffer(scan_log_buffer);
    scan_log_display->color(0xFFFFFF00);
    scan_log_display->textcolor(0x00800000);
    scan_log_display->textsize(10);
    scan_log_display->box(FL_THIN_UP_BOX);

    Fl_Button* start_btn = new Fl_Button(x + 10, y + 450, 120, 30, "Start");
    start_btn->labelsize(11);
    start_btn->labelcolor(CLR_WHITE);
    start_btn->color(CLR_GREEN);
    start_btn->callback(cb_start_quick_scan);
    start_btn->box(FL_THIN_UP_BOX);

    Fl_Button* stop_btn = new Fl_Button(x + 140, y + 450, 120, 30, "Stop");
    stop_btn->labelsize(11);
    stop_btn->labelcolor(CLR_WHITE);
    stop_btn->color(CLR_RED);
    stop_btn->callback(cb_stop_scan);
    stop_btn->box(FL_THIN_UP_BOX);

    scan_panel->end();
}

/* ---- Shields Panel ---- */

void SentinelUI::create_shields_panel(int x, int y, int w, int h) {
    shields_panel = new Fl_Group(x, y, w, h);
    shields_panel->color(CLR_PANEL_BG);
    shields_panel->begin();

    Fl_Box* title = new Fl_Box(x + 10, y + 10, w - 110, 30, "Shields & Protection");
    title->labelsize(16);
    title->labelcolor(0x00008000);
    title->labelfont(FL_BOLD);

    /* Back button */
    Fl_Button* back_btn = new Fl_Button(x + w - 90, y + 10, 80, 26, "< Back");
    back_btn->labelsize(11);
    back_btn->color(CLR_XP_FACE);
    back_btn->box(FL_THIN_UP_BOX);
    back_btn->callback(cb_nav, (void*)(long)AppState::PANEL_HOME);

    /* Active Protection */
    Fl_Box* sec1 = new Fl_Box(x + 10, y + 45, 350, 20, "Active Protection");
    sec1->labelsize(11);
    sec1->labelcolor(0x00008000);
    sec1->labelfont(FL_BOLD);

    sh_rt = new Fl_Check_Button(x + 10, y + 70, 350, 22, "Real-Time File Protection");
    sh_rt->labelsize(11);
    sh_rt->labelcolor(0x00000000);
    sh_rt->value(app_state.real_time_protection);
    sh_rt->callback(cb_toggle_rt);

    sh_filemon = new Fl_Check_Button(x + 380, y + 70, 350, 22, "File Monitor");
    sh_filemon->labelsize(11);
    sh_filemon->labelcolor(0x00000000);
    sh_filemon->value(app_state.file_monitor);
    sh_filemon->callback(cb_toggle_filemon);

    sh_behaviour = new Fl_Check_Button(x + 10, y + 98, 350, 22, "Behaviour Blocker");
    sh_behaviour->labelsize(11);
    sh_behaviour->labelcolor(0x00000000);
    sh_behaviour->value(app_state.behaviour_blocker);
    sh_behaviour->callback(cb_toggle_behaviour);

    sh_clipboard = new Fl_Check_Button(x + 380, y + 98, 350, 22, "Clipboard Protector");
    sh_clipboard->labelsize(11);
    sh_clipboard->labelcolor(0x00000000);
    sh_clipboard->value(app_state.clipboard_protector);
    sh_clipboard->callback(cb_toggle_clipboard);

    /* Network Protection */
    Fl_Box* sec2 = new Fl_Box(x + 10, y + 135, 350, 20, "Network Protection");
    sec2->labelsize(11);
    sec2->labelcolor(0x00008000);
    sec2->labelfont(FL_BOLD);

    sh_netmon = new Fl_Check_Button(x + 10, y + 160, 350, 22, "Network Monitor");
    sh_netmon->labelsize(11);
    sh_netmon->labelcolor(0x00000000);
    sh_netmon->value(app_state.network_monitor);
    sh_netmon->callback(cb_toggle_netmon);

    sh_phishing = new Fl_Check_Button(x + 380, y + 160, 350, 22, "Anti-Phishing Shield");
    sh_phishing->labelsize(11);
    sh_phishing->labelcolor(0x00000000);
    sh_phishing->value(app_state.anti_phishing);
    sh_phishing->callback(cb_toggle_phishing);

    sh_mitm = new Fl_Check_Button(x + 10, y + 188, 350, 22, "MITM Detector");
    sh_mitm->labelsize(11);
    sh_mitm->labelcolor(0x00000000);
    sh_mitm->value(app_state.mitm_detector);
    sh_mitm->callback(cb_toggle_mitm);

    sh_packet = new Fl_Check_Button(x + 380, y + 188, 350, 22, "Packet Inspector");
    sh_packet->labelsize(11);
    sh_packet->labelcolor(0x00000000);
    sh_packet->value(app_state.packet_inspector);
    sh_packet->callback(cb_toggle_packet);

    sh_download = new Fl_Check_Button(x + 10, y + 216, 350, 22, "Download Prevention");
    sh_download->labelsize(11);
    sh_download->labelcolor(0x00000000);
    sh_download->value(app_state.download_prevention);
    sh_download->callback(cb_toggle_download);

    /* System Protection */
    Fl_Box* sec3 = new Fl_Box(x + 10, y + 253, 350, 20, "System Protection");
    sec3->labelsize(11);
    sec3->labelcolor(0x00008000);
    sec3->labelfont(FL_BOLD);

    sh_ports = new Fl_Check_Button(x + 10, y + 278, 350, 22, "Fortifier (Port Protection)");
    sh_ports->labelsize(11);
    sh_ports->labelcolor(0x00000000);
    sh_ports->value(app_state.port_fortifier);
    sh_ports->callback(cb_toggle_ports);

    Fl_Button* quar_btn = new Fl_Button(x + 380, y + 278, 180, 28, "Open Quarantine");
    quar_btn->labelsize(11);
    quar_btn->labelcolor(CLR_WHITE);
    quar_btn->color(0xCC660000);
    quar_btn->callback(cb_open_quarantine);
    quar_btn->box(FL_THIN_UP_BOX);

    shields_panel->end();
}

/* ---- Tools Panel ---- */

void SentinelUI::create_tools_panel(int x, int y, int w, int h) {
    tools_panel = new Fl_Group(x, y, w, h);
    tools_panel->color(CLR_PANEL_BG);
    tools_panel->begin();

    Fl_Box* title = new Fl_Box(x + 10, y + 10, w - 110, 30, "Tools");
    title->labelsize(16);
    title->labelcolor(0x00008000);
    title->labelfont(FL_BOLD);

    /* Back button */
    Fl_Button* back_btn = new Fl_Button(x + w - 90, y + 10, 80, 26, "< Back");
    back_btn->labelsize(11);
    back_btn->color(CLR_XP_FACE);
    back_btn->box(FL_THIN_UP_BOX);
    back_btn->callback(cb_nav, (void*)(long)AppState::PANEL_HOME);

    int bx = x + 10;
    int by = y + 50;
    int bw = 175;
    int bh = 70;
    int gap = 10;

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
        int col = i % 4;
        int row = i / 4;
        Fl_Button* btn = new Fl_Button(bx + col * (bw + gap), by + row * (bh + gap), bw, bh, tools[i].label);
        btn->labelsize(11);
        btn->labelcolor(CLR_WHITE);
        btn->labelfont(FL_BOLD);
        btn->color(tools[i].color);
        btn->callback(tools[i].cb);
        btn->box(FL_THIN_UP_BOX);
        btn->align(FL_ALIGN_CENTER | FL_ALIGN_WRAP);
    }

    tools_panel->end();
}

/* ---- Password Panel ---- */

void SentinelUI::create_password_panel(int x, int y, int w, int h) {
    password_panel = new Fl_Group(x, y, w, h);
    password_panel->color(CLR_PANEL_BG);
    password_panel->begin();

    Fl_Box* title = new Fl_Box(x + 10, y + 10, w - 110, 30, "Password Strength Tester");
    title->labelsize(16);
    title->labelcolor(0x00008000);
    title->labelfont(FL_BOLD);

    /* Back button */
    Fl_Button* back_btn = new Fl_Button(x + w - 90, y + 10, 80, 26, "< Back");
    back_btn->labelsize(11);
    back_btn->color(CLR_XP_FACE);
    back_btn->box(FL_THIN_UP_BOX);
    back_btn->callback(cb_nav, (void*)(long)AppState::PANEL_HOME);

    Fl_Box* lbl = new Fl_Box(x + 10, y + 48, 100, 20, "Enter password:");
    lbl->labelsize(11);
    lbl->labelcolor(0x00000000);

    pw_input = new Fl_Input(x + 120, y + 45, 400, 26);
    pw_input->textsize(12);
    pw_input->when(FL_WHEN_CHANGED);
    pw_input->callback(cb_pw_input);

    /* Strength bar background */
    Fl_Box* bar_bg = new Fl_Box(x + 120, y + 80, 400, 20);
    bar_bg->color(0xC0C0C000);
    bar_bg->box(FL_THIN_DOWN_BOX);

    /* Strength bar fill (we use a box with dynamic width) */
    pw_strength_bar = new Fl_Box(x + 121, y + 81, 0, 18);
    pw_strength_bar->color(CLR_GREEN);
    pw_strength_bar->box(FL_FLAT_BOX);

    pw_strength_label = new Fl_Box(x + 530, y + 80, 150, 20, "");
    pw_strength_label->labelsize(11);
    pw_strength_label->labelcolor(0x00000000);
    pw_strength_label->labelfont(FL_BOLD);
    pw_strength_label->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    /* Detail checks */
    int dy = y + 115;
    Fl_Box* det_title = new Fl_Box(x + 10, dy, 300, 20, "Requirements Checklist");
    det_title->labelsize(12);
    det_title->labelcolor(0x00008000);
    det_title->labelfont(FL_BOLD);
    dy += 25;

    pw_detail_length = new Fl_Box(x + 30, dy, 300, 20, "At least 8 characters: No");
    pw_detail_length->labelsize(11);
    pw_detail_length->labelcolor(0xCC000000);
    pw_detail_length->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    dy += 22;

    pw_detail_upper = new Fl_Box(x + 30, dy, 300, 20, "Contains uppercase letters: No");
    pw_detail_upper->labelsize(11);
    pw_detail_upper->labelcolor(0xCC000000);
    pw_detail_upper->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    dy += 22;

    pw_detail_lower = new Fl_Box(x + 30, dy, 300, 20, "Contains lowercase letters: No");
    pw_detail_lower->labelsize(11);
    pw_detail_lower->labelcolor(0xCC000000);
    pw_detail_lower->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    dy += 22;

    pw_detail_digits = new Fl_Box(x + 30, dy, 300, 20, "Contains digits: No");
    pw_detail_digits->labelsize(11);
    pw_detail_digits->labelcolor(0xCC000000);
    pw_detail_digits->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    dy += 22;

    pw_detail_special = new Fl_Box(x + 30, dy, 300, 20, "Contains special characters: No");
    pw_detail_special->labelsize(11);
    pw_detail_special->labelcolor(0xCC000000);
    pw_detail_special->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    dy += 30;

    /* Estimated crack time */
    pw_crack_time = new Fl_Box(x + 10, dy, w - 20, 25, "Estimated time to crack: N/A");
    pw_crack_time->labelsize(11);
    pw_crack_time->labelcolor(0x00008000);
    pw_crack_time->labelfont(FL_BOLD);
    pw_crack_time->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    dy += 35;

    /* Tips */
    Fl_Box* tips_title = new Fl_Box(x + 10, dy, 300, 20, "Tips for Strong Passwords");
    tips_title->labelsize(12);
    tips_title->labelcolor(0x00008000);
    tips_title->labelfont(FL_BOLD);
    dy += 22;

    const char* tips[] = {
        "- Use at least 12 characters for better security",
        "- Mix uppercase, lowercase, numbers, and symbols",
        "- Avoid dictionary words, names, or common patterns",
        "- Use a different password for each account",
        "- Consider using a passphrase (e.g. correct horse battery staple)",
    };
    for (int i = 0; i < 5; i++) {
        Fl_Box* tip = new Fl_Box(x + 30, dy + i * 20, 500, 18, tips[i]);
        tip->labelsize(10);
        tip->labelcolor(0x80808000);
        tip->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    }

    password_panel->end();
}

/* ---- Settings Panel ---- */

void SentinelUI::create_settings_panel(int x, int y, int w, int h) {
    settings_panel = new Fl_Group(x, y, w, h);
    settings_panel->color(CLR_PANEL_BG);
    settings_panel->begin();

    Fl_Box* title = new Fl_Box(x + 10, y + 10, w - 110, 30, "Settings");
    title->labelsize(16);
    title->labelcolor(0x00008000);
    title->labelfont(FL_BOLD);

    /* Back button */
    Fl_Button* back_btn = new Fl_Button(x + w - 90, y + 10, 80, 26, "< Back");
    back_btn->labelsize(11);
    back_btn->color(CLR_XP_FACE);
    back_btn->box(FL_THIN_UP_BOX);
    back_btn->callback(cb_nav, (void*)(long)AppState::PANEL_HOME);

    /* Scan Settings */
    Fl_Box* sec1 = new Fl_Box(x + 10, y + 48, 350, 20, "Scan Settings");
    sec1->labelsize(11);
    sec1->labelcolor(0x00008000);
    sec1->labelfont(FL_BOLD);

    Fl_Check_Button* hidden = new Fl_Check_Button(x + 10, y + 74, 350, 20, "Scan hidden and system files");
    hidden->labelsize(11);
    hidden->labelcolor(0x00000000);
    hidden->value(app_state.scan_hidden_files);

    Fl_Check_Button* archives = new Fl_Check_Button(x + 10, y + 98, 350, 20, "Scan inside archives");
    archives->labelsize(11);
    archives->labelcolor(0x00000000);
    archives->value(app_state.scan_archives);

    Fl_Check_Button* exe_insp = new Fl_Check_Button(x + 380, y + 74, 350, 20, "Inspect executable contents");
    exe_insp->labelsize(11);
    exe_insp->labelcolor(0x00000000);
    exe_insp->value(app_state.inspect_executables);

    Fl_Check_Button* fuzzy = new Fl_Check_Button(x + 380, y + 98, 350, 20, "Use fuzzy hash comparison");
    fuzzy->labelsize(11);
    fuzzy->labelcolor(0x00000000);
    fuzzy->value(app_state.fuzzy_hash);

    /* Monitoring */
    Fl_Box* sec2 = new Fl_Box(x + 10, y + 132, 350, 20, "Monitoring");
    sec2->labelsize(11);
    sec2->labelcolor(0x00008000);
    sec2->labelfont(FL_BOLD);

    Fl_Check_Button* sound = new Fl_Check_Button(x + 10, y + 158, 350, 20, "Play alert sound on threat detection");
    sound->labelsize(11);
    sound->labelcolor(0x00000000);
    sound->value(app_state.play_alert_sound);

    Fl_Check_Button* auto_q = new Fl_Check_Button(x + 10, y + 182, 350, 20, "Auto-quarantine detected threats");
    auto_q->labelsize(11);
    auto_q->labelcolor(0x00000000);
    auto_q->value(app_state.auto_quarantine);

    Fl_Check_Button* vigilant = new Fl_Check_Button(x + 380, y + 158, 350, 20, "Vigilant Mode");
    vigilant->labelsize(11);
    vigilant->labelcolor(0x00000000);
    vigilant->value(app_state.vigilant_mode);

    Fl_Check_Button* antilock = new Fl_Check_Button(x + 380, y + 182, 350, 20, "Anti Lockout");
    antilock->labelsize(11);
    antilock->labelcolor(0x00000000);
    antilock->value(app_state.anti_lockout);

    /* System */
    Fl_Box* sec3 = new Fl_Box(x + 10, y + 216, 350, 20, "System");
    sec3->labelsize(11);
    sec3->labelcolor(0x00008000);
    sec3->labelfont(FL_BOLD);

    Fl_Check_Button* startup = new Fl_Check_Button(x + 10, y + 242, 350, 20, "Start with Windows");
    startup->labelsize(11);
    startup->labelcolor(0x00000000);
    startup->value(app_state.start_with_windows);

    Fl_Check_Button* tray = new Fl_Check_Button(x + 10, y + 266, 350, 20, "Minimize to system tray");
    tray->labelsize(11);
    tray->labelcolor(0x00000000);
    tray->value(app_state.minimize_to_tray);

    Fl_Check_Button* updates = new Fl_Check_Button(x + 380, y + 242, 350, 20, "Check for updates on startup");
    updates->labelsize(11);
    updates->labelcolor(0x00000000);
    updates->value(app_state.check_updates);

    /* Buttons */
    Fl_Button* save_btn = new Fl_Button(x + 10, y + 310, 130, 28, "Save Settings");
    save_btn->labelsize(11);
    save_btn->labelcolor(CLR_WHITE);
    save_btn->color(CLR_GREEN);
    save_btn->callback(cb_save_settings);
    save_btn->box(FL_THIN_UP_BOX);

    Fl_Button* export_btn = new Fl_Button(x + 150, y + 310, 130, 28, "Export Log");
    export_btn->labelsize(11);
    export_btn->labelcolor(CLR_WHITE);
    export_btn->color(CLR_XP_BLUE);
    export_btn->callback(cb_export_log);
    export_btn->box(FL_THIN_UP_BOX);

    settings_panel->end();
}

/* ---- About Panel ---- */

void SentinelUI::create_about_panel(int x, int y, int w, int h) {
    about_panel = new Fl_Group(x, y, w, h);
    about_panel->color(CLR_PANEL_BG);
    about_panel->begin();

    /* Back button */
    Fl_Button* back_btn = new Fl_Button(x + w - 90, y + 10, 80, 26, "< Back");
    back_btn->labelsize(11);
    back_btn->color(CLR_XP_FACE);
    back_btn->box(FL_THIN_UP_BOX);
    back_btn->callback(cb_nav, (void*)(long)AppState::PANEL_HOME);

    Fl_Box* icon = new Fl_Box(x + w/2 - 60, y + 30, 120, 60, "SentinelXP");
    icon->labelsize(16);
    icon->labelcolor(CLR_WHITE);
    icon->labelfont(FL_BOLD);
    icon->color(CLR_XP_BLUE);
    icon->box(FL_THIN_UP_BOX);

    Fl_Box* name = new Fl_Box(x + 10, y + 110, w - 20, 30, "SentinelXP Antivirus");
    name->labelsize(18);
    name->labelcolor(0x00008000);
    name->labelfont(FL_BOLD);

    Fl_Box* ver = new Fl_Box(x + 10, y + 145, w - 20, 20, "Version 0.1.0 ALPHA");
    ver->labelsize(12);
    ver->labelcolor(0x80808000);

    Fl_Box* author = new Fl_Box(x + 10, y + 170, w - 20, 20, "By C0m3b4ck under Apache License 2.0");
    author->labelsize(11);
    author->labelcolor(0x80808000);

    Fl_Box* desc = new Fl_Box(x + 30, y + 210, w - 60, 50,
        "An antivirus for Windows XP focusing on diagnostics and user choice.\n"
        "Free, forever, no spyware, no bloatware, open-source, light, maximum compatibility.");
    desc->labelsize(11);
    desc->labelcolor(0x80808000);
    desc->align(FL_ALIGN_WRAP);

    Fl_Box* url = new Fl_Box(x + 10, y + 280, w - 20, 20,
        "https://github.com/C0m3b4ck/SentinelXP");
    url->labelsize(11);
    url->labelcolor(CLR_XP_BLUE);

    Fl_Box* eu = new Fl_Box(x + 10, y + 310, w - 20, 20, "Made in Europe");
    eu->labelsize(11);
    eu->labelcolor(0x00008000);
    eu->labelfont(FL_BOLD);

    about_panel->end();
}

/* ---- Quarantine Dialog ---- */

void SentinelUI::create_quarantine_dialog() {
    quarantine_dialog = new Fl_Window(500, 380, "Quarantine Manager");
    quarantine_dialog->set_modal();
    quarantine_dialog->color(CLR_PANEL_BG);
    quarantine_dialog->begin();

    Fl_Box* title = new Fl_Box(10, 10, 480, 25, "Quarantined Files");
    title->labelsize(14);
    title->labelcolor(0x00008000);
    title->labelfont(FL_BOLD);

    quar_list_buffer = new Fl_Text_Buffer();
    quar_list_display = new Fl_Text_Display(10, 42, 480, 240);
    quar_list_display->buffer(quar_list_buffer);
    quar_list_display->color(0xFFFFFF00);
    quar_list_display->textcolor(0x00800000);
    quar_list_display->textsize(10);
    quar_list_display->box(FL_THIN_UP_BOX);

    Fl_Button* restore_btn = new Fl_Button(10, 300, 120, 28, "Restore All");
    restore_btn->labelsize(10);
    restore_btn->labelcolor(CLR_WHITE);
    restore_btn->color(CLR_GREEN);
    restore_btn->callback(cb_quar_restore);
    restore_btn->box(FL_THIN_UP_BOX);

    Fl_Button* delete_btn = new Fl_Button(140, 300, 120, 28, "Delete All");
    delete_btn->labelsize(10);
    delete_btn->labelcolor(CLR_WHITE);
    delete_btn->color(CLR_RED);
    delete_btn->callback(cb_quar_delete);
    delete_btn->box(FL_THIN_UP_BOX);

    Fl_Button* close_btn = new Fl_Button(380, 300, 110, 28, "Close");
    close_btn->labelsize(10);
    close_btn->labelcolor(CLR_WHITE);
    close_btn->color(0x80808000);
    close_btn->callback(cb_quar_close);
    close_btn->box(FL_THIN_UP_BOX);

    quarantine_dialog->end();
}

/* ---- Panel switching ---- */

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

    switch (panel) {
        case AppState::PANEL_HOME:     home_panel->show(); break;
        case AppState::PANEL_SCAN:     scan_panel->show(); break;
        case AppState::PANEL_SHIELDS:  shields_panel->show(); break;
        case AppState::PANEL_TOOLS:    tools_panel->show(); break;
        case AppState::PANEL_PASSWORD: password_panel->show(); break;
        case AppState::PANEL_SETTINGS: settings_panel->show(); break;
        case AppState::PANEL_ABOUT:    about_panel->show(); break;
    }

    app_state.current_panel = panel;
    update_toolbar_highlight(panel);
    main_window->redraw();
}

/* ---- Status updates ---- */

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

/* ---- Password Strength Evaluation ---- */

void SentinelUI::evaluate_password() {
    const char* pw = pw_input->value();
    int len = (int)strlen(pw);
    int score = calc_password_score(pw);

    int upper = count_upper(pw);
    int lower = count_lower(pw);
    int digits = count_digits(pw);
    int special = count_special(pw);
    int has_len = (len >= 8) ? 1 : 0;

    /* Update strength bar */
    int max_bar_w = 398;
    int bar_w = (score * max_bar_w) / 100;
    if (bar_w < 0) bar_w = 0;
    pw_strength_bar->resize(121, 81, bar_w, 18);
    pw_strength_bar->color(strength_color(score));

    /* Update strength label */
    std::ostringstream slbl;
    slbl << strength_label(score) << " (" << score << "/100)";
    pw_strength_label->label(slbl.str().c_str());
    pw_strength_label->labelcolor(strength_color(score));

    /* Update detail checks */
    std::string check_yes = "Yes";
    std::string check_no = "No";

    {
        std::ostringstream ss;
        ss << "At least 8 characters: " << (has_len ? check_yes : check_no);
        pw_detail_length->label(ss.str().c_str());
        pw_detail_length->labelcolor(check_color(has_len));
    }
    {
        std::ostringstream ss;
        ss << "Contains uppercase letters: " << (upper > 0 ? check_yes : check_no);
        pw_detail_upper->label(ss.str().c_str());
        pw_detail_upper->labelcolor(check_color(upper > 0));
    }
    {
        std::ostringstream ss;
        ss << "Contains lowercase letters: " << (lower > 0 ? check_yes : check_no);
        pw_detail_lower->label(ss.str().c_str());
        pw_detail_lower->labelcolor(check_color(lower > 0));
    }
    {
        std::ostringstream ss;
        ss << "Contains digits: " << (digits > 0 ? check_yes : check_no);
        pw_detail_digits->label(ss.str().c_str());
        pw_detail_digits->labelcolor(check_color(digits > 0));
    }
    {
        std::ostringstream ss;
        ss << "Contains special characters: " << (special > 0 ? check_yes : check_no);
        pw_detail_special->label(ss.str().c_str());
        pw_detail_special->labelcolor(check_color(special > 0));
    }

    /* Crack time estimate (rough entropy-based) */
    int charset_size = 0;
    if (lower > 0) charset_size += 26;
    if (upper > 0) charset_size += 26;
    if (digits > 0) charset_size += 10;
    if (special > 0) charset_size += 32;
    if (charset_size < 2) charset_size = 2;

    double entropy = len * log((double)charset_size) / log(2.0);
    /* Assume 10 billion guesses/sec (modern GPU) */
    double seconds = pow(2.0, entropy) / 10000000000.0;

    std::ostringstream crack;
    crack << "Estimated time to crack (10B guesses/sec): ";
    if (len == 0) {
        crack << "N/A";
    } else if (seconds < 1) {
        crack << "Instantly";
    } else if (seconds < 60) {
        crack << (int)seconds << " seconds";
    } else if (seconds < 3600) {
        crack << (int)(seconds / 60) << " minutes";
    } else if (seconds < 86400) {
        crack << (int)(seconds / 3600) << " hours";
    } else if (seconds < 31536000.0) {
        crack << (int)(seconds / 86400) << " days";
    } else if (seconds < 31536000.0 * 1000) {
        crack << (int)(seconds / 31536000.0) << " years";
    } else if (seconds < 31536000.0 * 1000000) {
        crack << (int)(seconds / (31536000.0 * 1000)) << " thousand years";
    } else if (seconds < 31536000.0 * 1000000000.0) {
        crack << (int)(seconds / (31536000.0 * 1000000)) << " million years";
    } else {
        crack << "Billions of years+";
    }
    pw_crack_time->label(crack.str().c_str());
    pw_crack_time->labelcolor(0x00008000);

    main_window->redraw();
}
