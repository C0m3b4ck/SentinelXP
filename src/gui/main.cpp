/*
 * SentinelXP GUI - main: window, toolbar navigation, Home / Settings /
 * About pages, job infrastructure, timer tick, application lifecycle.
 *
 * See gui.h for the threading model and docs/gui-integration.md for the
 * engine safety contracts this front-end follows.
 */

#include "gui.h"

#include <cstdio>
#include <cstdarg>
#include <cstring>
#include <ctime>

#include <FL/Fl_Double_Window.H>
#include <FL/Fl_Group.H>
#include <FL/Fl_Browser_.H>
#include <FL/Fl_Tabs.H>
#include <FL/Fl_Scroll.H>
#include <FL/Fl_Light_Button.H>
#include <FL/Fl_Button.H>
#include <FL/Fl_Box.H>
#include <FL/Fl_Check_Button.H>
#include <FL/Fl_Input.H>
#include <FL/Fl_Scroll.H>
#include <FL/Fl_Text_Buffer.H>
#include <FL/Fl_Text_Display.H>
#include <FL/Fl_File_Chooser.H>
#include <FL/Fl_Menu_Bar.H>
#include <FL/fl_ask.H>

#include "sentinel/version.h"

/* ------------------------------------------------------------------ */
/* globals                                                             */
/* ------------------------------------------------------------------ */

SentinelEngine* g_eng = 0;
GuiJob g_job;

static Fl_Double_Window* g_win = 0;
static Fl_Group*  g_pages[PAGE_COUNT];
static Fl_Light_Button* g_nav[PAGE_COUNT];
static Fl_Box*    g_status = 0;
static Fl_Menu_Bar* g_menubar = 0;
static Fl_Group*  g_toolbar = 0;

Fl_Window* gui_window() { return g_win; }

static int g_page = PAGE_HOME;
static std::vector<int> g_hist;
static int g_histpos = -1;

static const char* const kPageNames[PAGE_COUNT] = {
    "Home", "Scan", "Quarantine", "Shields",
    "Tools", "Investigate", "Settings", "About"
};

/* ------------------------------------------------------------------ */
/* helpers                                                             */
/* ------------------------------------------------------------------ */

std::string gui_fmt(const char* fmt, ...) {
    char buf[2048];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    return std::string(buf);
}

const char* gui_dup(const std::string& s) {
    /* FLTK 1.1 adopts pointers; dup for process lifetime (never freed:
       ~Fl_Widget does not free labels, so no double-free is possible). */
    return strdup(s.c_str());
}

std::string gui_bytes(long long n) {
    char buf[64];
    if (n < 1024)            snprintf(buf, sizeof(buf), "%lld B", n);
    else if (n < 1024LL*1024)        snprintf(buf, sizeof(buf), "%.1f KB", (double)n / 1024.0);
    else if (n < 1024LL*1024*1024)   snprintf(buf, sizeof(buf), "%.1f MB", (double)n / (1024.0*1024.0));
    else                     snprintf(buf, sizeof(buf), "%.2f GB", (double)n / (1024.0*1024.0*1024.0));
    return std::string(buf);
}

std::string gui_now() {
    time_t t = time(0);
    struct tm* lt = localtime(&t);
    char buf[32];
    if (lt) strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", lt);
    else    snprintf(buf, sizeof(buf), "%ld", (long)t);
    return std::string(buf);
}

void gui_set_status(const std::string& msg) {
    if (g_status) {
        g_status->copy_label(msg.c_str());
        g_status->redraw();
    }
}

bool gui_confirm(const char* fmt, ...) {
    char buf[2048];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    /* fl_choice returns the 0-based button index: 0 = No, 1 = Yes. */
    return fl_choice("%s", "No", "Yes", 0, buf) == 1;
}

/* Modal-ish file picker: a fresh Fl_File_Chooser per call (1.1 has no
 * pattern setter), blocked with a nested Fl::wait() loop.  The OK button
 * fires the callback; Cancel simply closes the window (loop exits on
 * !shown()).  UI thread only, one picker at a time. */
struct PickState { bool done; std::string result; };
static PickState* g_pick_state = 0;

static void gui_pick_cb(Fl_File_Chooser* fc, void*) {
    if (g_pick_state) {
        g_pick_state->done = true;
        const char* v = fc->value();
        g_pick_state->result = v ? v : "";
    }
    fc->hide();
}

static std::string run_chooser(int type, const char* title, const char* pattern) {
    PickState st;
    st.done = false;
    st.result = "";
    g_pick_state = &st;

    Fl_File_Chooser* fc = new Fl_File_Chooser(0, pattern, type, title);
    fc->callback(gui_pick_cb);
    fc->show();
    while (!st.done && fc->shown()) {
        if (!Fl::wait()) break;
    }
    g_pick_state = 0;
    fc->hide();
    delete fc;
    return st.result;
}

std::string gui_pick_file(const char* title, const char* pattern) {
    return run_chooser(Fl_File_Chooser::SINGLE, title, pattern);
}

std::string gui_pick_dir(const char* title) {
    return run_chooser(Fl_File_Chooser::DIRECTORY, title, 0);
}

/* ------------------------------------------------------------------ */
/* job infrastructure                                                  */
/* ------------------------------------------------------------------ */

#ifdef _WIN32
static DWORD WINAPI gui_job_thunk(LPVOID p) {
    GuiJob* j = (GuiJob*)p;
    j->fn(j->arg);
    InterlockedExchange(&j->done, 1);
    return 0;
}
#else
#include <pthread.h>
static void* gui_job_thunk(void* p) {
    GuiJob* j = (GuiJob*)p;
    j->fn(j->arg);
    __sync_synchronize();
    j->done = 1;
    return 0;
}
#endif

bool gui_job_busy() { return g_job.active; }

bool gui_job_run(const char* name, GuiJobFn fn, void* arg,
                 void (*on_done)(void*), void* on_done_arg) {
    if (g_job.active) return false;
    g_job.fn = fn;
    g_job.arg = arg;
    g_job.on_done = on_done;
    g_job.on_done_arg = on_done_arg;
    g_job.done = 0;
    strncpy(g_job.name, name, sizeof(g_job.name) - 1);
    g_job.name[sizeof(g_job.name) - 1] = 0;
    g_job.active = true;

#ifdef _WIN32
    HANDLE h = CreateThread(0, 0, gui_job_thunk, &g_job, 0, 0);
    if (!h) { g_job.active = false; return false; }
    CloseHandle(h);
#else
    pthread_t t;
    if (pthread_create(&t, 0, gui_job_thunk, &g_job) != 0) {
        g_job.active = false;
        return false;
    }
    pthread_detach(t);
#endif
    gui_set_status(std::string("Working: ") + name + " ...");
    return true;
}

/* ------------------------------------------------------------------ */
/* navigation                                                          */
/* ------------------------------------------------------------------ */

static void page_entered(int page) {
    switch (page) {
        case PAGE_HOME:       gui_update_home(); break;
        case PAGE_SCAN:       gui_refresh_scan(); break;
        case PAGE_QUARANTINE: gui_refresh_quarantine(); break;
        case PAGE_SHIELDS:    gui_refresh_shields(); break;
        case PAGE_SETTINGS:   gui_refresh_settings(); break;
        default: break;
    }
}

static void goto_internal(int page) {
    if (page < 0 || page >= PAGE_COUNT) return;
    if (g_pages[page] == g_pages[g_page]) return;
    g_pages[g_page]->hide();
    g_page = page;
    g_pages[page]->show();
    for (int i = 0; i < PAGE_COUNT; i++)
        g_nav[i]->value(i == page ? 1 : 0);
    g_win->redraw();
    page_entered(page);
}

void gui_goto_page(int page) {
    if (page < 0 || page >= PAGE_COUNT) return;
    goto_internal(page);
    /* truncate forward history, push */
    while ((int)g_hist.size() > g_histpos + 1) g_hist.pop_back();
    if (g_hist.empty() || g_hist.back() != page) {
        g_hist.push_back(page);
        g_histpos = (int)g_hist.size() - 1;
    }
}

void gui_back() {
    if (g_histpos > 0) {
        g_histpos--;
        goto_internal(g_hist[g_histpos]);
    }
}

void gui_forward() {
    if (g_histpos + 1 < (int)g_hist.size()) {
        g_histpos++;
        goto_internal(g_hist[g_histpos]);
    }
}

static int g_pageids[PAGE_COUNT];

static void nav_cb(Fl_Widget* w, void*) {
    int* p = (int*)w->user_data();
    gui_goto_page(*p);
}

static void back_cb(Fl_Widget*, void*) { gui_back(); }
static void fwd_cb(Fl_Widget*, void*)  { gui_forward(); }

/* ------------------------------------------------------------------ */
/* menu                                                                */
/* ------------------------------------------------------------------ */

static void menu_save_cb(Fl_Widget*, void*) {
    if (gui_save_settings()) gui_set_status("Settings saved.");
    else fl_alert("Could not save settings.");
}

static void menu_about_cb(Fl_Widget*, void*) { gui_goto_page(PAGE_ABOUT); }
static void menu_exit_cb(Fl_Widget*, void*);

/* FLTK flat menu array: FL_SUBMENU parents own the items that follow,
   each submenu is closed by a null item, the array ends with a null. */
static const Fl_Menu_Item g_menu[] = {
    { "&File", 0, 0, 0, FL_SUBMENU },
    { "&Save settings", FL_COMMAND + 's', menu_save_cb, 0, 0 },
    { "E&xit", 0, menu_exit_cb, 0, FL_MENU_DIVIDER },
    { 0 },
    { "&Help", 0, 0, 0, FL_SUBMENU },
    { "&About SentinelXP", 0, menu_about_cb, 0, 0 },
    { 0 },
    { 0 }
};

/* ------------------------------------------------------------------ */
/* window close / exit                                                 */
/* ------------------------------------------------------------------ */

static bool g_quitting = false;

/* FLTK 1.1 has no Fl::quit(): deleting the last window ends Fl::run().
 * main() then performs engine.shutdown() on the same thread that called
 * engine.init() (see docs/gui-integration.md lifecycle rules). */
static void gui_shutdown_ui() {
    if (g_quitting) return;
    if (gui_job_busy()) {
        if (fl_choice("A background task is still running.\n"
                      "Quit anyway? (The task will be abandoned.)",
                      "No", "Yes", 0) != 1)
            return;
    }
    g_quitting = true;
    /* Persist window geometry + current page for the next start. */
    g_eng->state().win_x = g_win->x();
    g_eng->state().win_y = g_win->y();
    g_eng->state().win_w = g_win->w();
    g_eng->state().win_h = g_win->h();
    g_eng->state().current_panel = g_page;
    gui_save_settings();
    g_eng->save_settings();
    Fl::delete_widget(g_win);
}

static void win_close_cb(Fl_Widget*, void*) { gui_shutdown_ui(); }
static void menu_exit_cb(Fl_Widget*, void*) { gui_shutdown_ui(); }

/* ------------------------------------------------------------------ */
/* Home page                                                           */
/* ------------------------------------------------------------------ */

static Fl_Box* h_rt_light = 0;
static Fl_Box* h_net_light = 0;
static Fl_Box* h_wd_light = 0;
static Fl_Box* h_counters = 0;
static Fl_Button* h_rt_toggle = 0;
static std::string h_last_rt, h_last_net, h_last_wd, h_last_counters;

static void scan_now_cb(Fl_Widget*, void*) { gui_scan_start(0); }
static void scan_full_cb(Fl_Widget*, void*) { gui_scan_start(1); }
static void open_quarantine_cb(Fl_Widget*, void*) { gui_goto_page(PAGE_QUARANTINE); }
static void open_settings_cb(Fl_Widget*, void*) { gui_goto_page(PAGE_SETTINGS); }

static void rt_toggle_cb(Fl_Widget*, void*) {
    if (g_eng->realtime_running()) {
        g_eng->realtime_stop();
        gui_set_status("Real-time protection stopped.");
    } else {
        std::string dir = Platform::temp_dir();
        if (g_eng->realtime_start(dir))
            gui_set_status(gui_fmt("Real-time protection started (watching %s).", dir.c_str()));
        else
            fl_alert("Real-time protection could not start.");
    }
    gui_update_home();
}

static void light(Fl_Box* b, const char* name, bool on, std::string& cache) {
    std::string lbl = gui_fmt("%s\n%s", name, on ? "ACTIVE" : "OFF");
    if (lbl == cache) return;
    cache = lbl;
    b->copy_label(lbl.c_str());
    b->color(on ? FL_GREEN : FL_RED);
    b->labelcolor(FL_BLACK);
    b->redraw();
}

void gui_build_home(Fl_Group* g) {
    g->begin();

    /* copy_label, not the constructor: FLTK stores the label pointer
       without copying, so a temporary's c_str() would dangle. */
    Fl_Box* title = new Fl_Box(20, 14, 900, 34);
    title->copy_label(gui_fmt("SentinelXP %s  -  \"%s\"",
                SentinelEngine::version().c_str(),
                SentinelEngine::codename().c_str()).c_str());
    title->box(FL_FLAT_BOX);
    title->labelfont(FL_HELVETICA_BOLD);
    title->labelsize(18);
    title->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    Fl_Box* plat = new Fl_Box(20, 48, 900, 20);
    plat->copy_label((std::string("Target platform: ") + SentinelEngine::platform_name()).c_str());
    plat->box(FL_FLAT_BOX);
    plat->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    plat->labelsize(12);

    /* shield lights */
    Fl_Box* lbl = new Fl_Box(20, 84, 300, 20, "Protection status:");
    lbl->box(FL_FLAT_BOX);
    lbl->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    h_rt_light  = new Fl_Box(20, 108, 180, 64, "Real-time\nOFF");
    h_net_light = new Fl_Box(212, 108, 180, 64, "Network\nOFF");
    h_wd_light  = new Fl_Box(404, 108, 180, 64, "Watchdog\nOFF");
    Fl_Box* lights[3] = { h_rt_light, h_net_light, h_wd_light };
    for (int i = 0; i < 3; i++) {
        lights[i]->box(FL_FLAT_BOX);
        lights[i]->color(FL_RED);
        lights[i]->align(FL_ALIGN_CENTER | FL_ALIGN_INSIDE);
        lights[i]->labelsize(13);
    }

    h_counters = new Fl_Box(20, 188, 564, 64, "");
    h_counters->box(FL_UP_BOX);
    h_counters->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    /* actions */
    h_rt_toggle = new Fl_Button(620, 108, 320, 30, "Toggle real-time protection");
    h_rt_toggle->callback(rt_toggle_cb);

    Fl_Button* b_quick = new Fl_Button(620, 146, 320, 30, "Quick scan now");
    b_quick->callback(scan_now_cb);

    Fl_Button* b_full = new Fl_Button(620, 184, 320, 30, "Full system scan");
    b_full->callback(scan_full_cb);

    Fl_Button* b_q = new Fl_Button(620, 222, 155, 30, "Open Quarantine");
    b_q->callback(open_quarantine_cb);
    Fl_Button* b_s = new Fl_Button(785, 222, 155, 30, "Settings");
    b_s->callback(open_settings_cb);

    Fl_Box* hint = new Fl_Box(20, 268, 920, 120,
        "SentinelXP protects this machine with a hash-based scanner, real-time\n"
        "file monitoring, a network connection monitor, a port fortifier, a\n"
        "system-directory watchdog, cache/temp cleaners, a PUP scan, an\n"
        "integrity checker, a rootkit scan, a metadata wiper and an active\n"
        "analysis sandbox.\n"
        "\n"
        "Use the toolbar above to navigate.  Destructive actions always ask\n"
        "for confirmation; the sandbox defaults to dry-run.");
    hint->box(FL_FLAT_BOX);
    hint->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE | FL_ALIGN_TOP);
    hint->labelsize(12);

    g->end();
    gui_update_home();
}

void gui_update_home() {
    if (!h_rt_light) return;
    light(h_rt_light, "Real-time", g_eng->realtime_running(), h_last_rt);
    light(h_net_light, "Network", g_eng->network_running(), h_last_net);
    light(h_wd_light, "Watchdog", g_eng->sysdir_monitor().is_running(), h_last_wd);

    AppState& st = g_eng->state();
    std::string c = gui_fmt("Files scanned: %d      Threats found: %d      Quarantined: %d",
                            st.total_files_scanned, st.threats_found, st.files_quarantined);
    if (c != h_last_counters) {
        h_last_counters = c;
        h_counters->copy_label(c.c_str());
        h_counters->redraw();
    }
}

void gui_scan_start(int mode) {
    gui_goto_page(PAGE_SCAN);
    /* delegate to the scan page (scan.cpp) */
    extern void gui_scan_page_start(int mode);
    gui_scan_page_start(mode);
}

/* ------------------------------------------------------------------ */
/* Settings page                                                       */
/* ------------------------------------------------------------------ */

struct SettingRow {
    bool* field;
    const char* label;
};

static Fl_Check_Button* s_checks[32];
static bool* s_targets[32];
static int s_nchecks = 0;
static Fl_Check_Button* s_tel_enabled = 0;
static Fl_Check_Button* s_tel_anon = 0;
static Fl_Box* s_pathbox = 0;

static void setting_cb(Fl_Widget* w, void* v) {
    *(bool*)v = (((Fl_Check_Button*)w)->value() != 0);
}

static void add_setting_row(Fl_Group* parent, int y, const SettingRow& row) {
    Fl_Check_Button* cb = new Fl_Check_Button(20, y, 420, 22, row.label);
    cb->value((row.field && *row.field) ? 1 : 0);
    cb->callback(setting_cb, row.field);
    s_checks[s_nchecks] = cb;
    s_targets[s_nchecks] = row.field;
    s_nchecks++;
    (void)parent;
}

static void save_settings_cb(Fl_Widget*, void*) {
    if (gui_save_settings()) gui_set_status("Settings saved.");
    else fl_alert("Could not save settings.");
}

static void reset_settings_cb(Fl_Widget*, void*) {
    if (!gui_confirm("Reset ALL settings to defaults?\nThis overwrites the saved configuration."))
        return;
    g_eng->reset_settings();
    gui_refresh_settings();
    gui_set_status("Settings reset to defaults and saved.");
}

static void tel_enabled_cb(Fl_Widget* w, void*) {
    g_eng->telemetry().set_enabled(((Fl_Check_Button*)w)->value() != 0);
}
static void tel_anon_cb(Fl_Widget* w, void*) {
    g_eng->telemetry().set_anonymize(((Fl_Check_Button*)w)->value() != 0);
}

const char* gui_hardening_path() {
    static std::string p;
    if (p.empty()) p = Platform::join(Platform::config_dir(), "hardening.conf");
    return p.c_str();
}

bool gui_save_settings() {
    /* telemetry toggles are live; persist the ini + hardening answers */
    bool ok = g_eng->save_settings();
    g_eng->survey().save_answers(gui_hardening_path());
    return ok;
}

void gui_build_settings(Fl_Group* g) {
    g->begin();
    Fl_Scroll* sc = new Fl_Scroll(0, 0, 964, 592);
    sc->type(Fl_Scroll::VERTICAL);
    sc->begin();

    int y = 10;
    Fl_Box* grp = new Fl_Box(20, y, 900, 20, "Protection");
    grp->box(FL_FLAT_BOX); grp->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    grp->labelfont(FL_HELVETICA_BOLD); y += 24;

    static const SettingRow protection[] = {
        { 0, "Real-time protection" }, { 0, "File monitor" },
        { 0, "Behaviour blocker" }, { 0, "Clipboard protector" },
        { 0, "Port fortifier" }, { 0, "Auto-quarantine (high confidence only)" },
        { 0, "Vigilant mode" }, { 0, "Anti-lockout" }
    };
    AppState& st = g_eng->state();
    bool* pf[] = { &st.real_time_protection, &st.file_monitor, &st.behaviour_blocker,
                   &st.clipboard_protector, &st.port_fortifier, &st.auto_quarantine,
                   &st.vigilant_mode, &st.anti_lockout };
    for (int i = 0; i < 8; i++) {
        SettingRow r; r.field = pf[i]; r.label = protection[i].label;
        add_setting_row(sc, y, r);
        y += 24;
    }

    y += 12;
    grp = new Fl_Box(20, y, 900, 20, "Network");
    grp->box(FL_FLAT_BOX); grp->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    grp->labelfont(FL_HELVETICA_BOLD); y += 24;

    static const char* net_labels[] = {
        "Network monitor", "Anti-phishing", "MITM detector", "Packet inspector",
        "Download prevention", "Enable blacklist", "Block suspicious countries"
    };
    bool* nf[] = { &st.network_monitor, &st.anti_phishing, &st.mitm_detector,
                   &st.packet_inspector, &st.download_prevention, &st.enable_blacklist,
                   &st.block_suspicious_countries };
    for (int i = 0; i < 7; i++) {
        SettingRow r; r.field = nf[i]; r.label = net_labels[i];
        add_setting_row(sc, y, r);
        y += 24;
    }

    y += 12;
    grp = new Fl_Box(20, y, 900, 20, "Scanning");
    grp->box(FL_FLAT_BOX); grp->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    grp->labelfont(FL_HELVETICA_BOLD); y += 24;

    static const char* scan_labels[] = {
        "Scan hidden files", "Scan archives", "Inspect executables (PE heuristics)",
        "Fuzzy hashing"
    };
    bool* sf[] = { &st.scan_hidden_files, &st.scan_archives, &st.inspect_executables,
                   &st.fuzzy_hash };
    for (int i = 0; i < 4; i++) {
        SettingRow r; r.field = sf[i]; r.label = scan_labels[i];
        add_setting_row(sc, y, r);
        y += 24;
    }

    y += 12;
    grp = new Fl_Box(20, y, 900, 20, "Interface");
    grp->box(FL_FLAT_BOX); grp->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    grp->labelfont(FL_HELVETICA_BOLD); y += 24;

    static const char* if_labels[] = {
        "Play alert sound", "Start with Windows", "Minimize to tray", "Check for updates"
    };
    bool* iff[] = { &st.play_alert_sound, &st.start_with_windows, &st.minimize_to_tray,
                    &st.check_updates };
    for (int i = 0; i < 4; i++) {
        SettingRow r; r.field = iff[i]; r.label = if_labels[i];
        add_setting_row(sc, y, r);
        y += 24;
    }

    y += 12;
    grp = new Fl_Box(20, y, 900, 20, "Telemetry (anonymous usage statistics)");
    grp->box(FL_FLAT_BOX); grp->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    grp->labelfont(FL_HELVETICA_BOLD); y += 24;

    s_tel_enabled = new Fl_Check_Button(20, y, 420, 22, "Enable telemetry");
    s_tel_enabled->value(g_eng->telemetry().enabled() ? 1 : 0);
    s_tel_enabled->callback(tel_enabled_cb);
    y += 24;
    s_tel_anon = new Fl_Check_Button(20, y, 420, 22, "Anonymize subjects (hash paths)");
    s_tel_anon->value(g_eng->telemetry().anonymize() ? 1 : 0);
    s_tel_anon->callback(tel_anon_cb);
    y += 32;

    Fl_Button* b_save = new Fl_Button(20, y, 160, 30, "Save settings");
    b_save->callback(save_settings_cb);
    Fl_Button* b_reset = new Fl_Button(196, y, 200, 30, "Reset to defaults...");
    b_reset->callback(reset_settings_cb);
    y += 44;

    s_pathbox = new Fl_Box(20, y, 900, 40, "");
    s_pathbox->box(FL_FLAT_BOX);
    s_pathbox->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE | FL_ALIGN_TOP);
    s_pathbox->labelsize(11);

    sc->end();
    g->end();
    g->add(sc);
    gui_refresh_settings();
}

void gui_refresh_settings() {
    for (int i = 0; i < s_nchecks; i++)
        if (s_targets[i]) s_checks[i]->value(*s_targets[i] ? 1 : 0);
    if (s_tel_enabled) s_tel_enabled->value(g_eng->telemetry().enabled() ? 1 : 0);
    if (s_tel_anon)    s_tel_anon->value(g_eng->telemetry().anonymize() ? 1 : 0);
    if (s_pathbox)
        s_pathbox->copy_label(gui_fmt("Configuration file: %s\n"
                                      "Quarantine:         %s\n"
                                      "Logs:               %s",
                                      g_eng->state().settings_path.c_str(),
                                      g_eng->state().quarantine_dir.c_str(),
                                      g_eng->state().log_path.c_str()).c_str());
}

/* ------------------------------------------------------------------ */
/* About page                                                          */
/* ------------------------------------------------------------------ */

static Fl_Text_Buffer* about_buf = 0;

void gui_build_about(Fl_Group* g) {
    g->begin();
    Fl_Box* title = new Fl_Box(20, 16, 900, 30, "About SentinelXP");
    title->box(FL_FLAT_BOX);
    title->labelfont(FL_HELVETICA_BOLD);
    title->labelsize(16);
    title->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    about_buf = new Fl_Text_Buffer();
    Fl_Text_Display* d = new Fl_Text_Display(20, 56, 920, 480);
    d->buffer(about_buf);
    d->textfont(FL_COURIER);
    d->textsize(12);

    std::string txt = gui_fmt(
"SentinelXP %s  (codename \"%s\")\n"
"Platform: %s\n"
"Author:   %s\n"
"License:  %s\n"
"Source:   %s\n"
"\n"
"A lightweight antivirus / security toolkit in the spirit of the classic\n"
"Windows AV suites: hash-based scanning, real-time file monitoring, network\n"
"connection monitoring, port fortification, system-directory watchdog,\n"
"cache and temp cleaning, PUP scanning, file-integrity checking, rootkit\n"
"checks, metadata wiping, YARA rules and a user-mode active-analysis\n"
"sandbox.\n"
"\n"
"Engine: SentinelEngine (single API shared by the CLI and this GUI).\n"
"GUI toolkit: FLTK %s (bundled, Win9x/XP-era look).\n"
"\n"
"SAFETY NOTES\n"
"- Low-confidence (heuristic) findings are marked REVIEW and are never\n"
"  auto-quarantined.\n"
"- The sandbox is a behaviour-observation aid, NOT a security boundary.\n"
"  Run untrusted samples in a throwaway VM.\n"
"- Destructive operations always require confirmation; the sandbox and\n"
"  hardening apply default to dry-run.\n",
        SentinelEngine::version().c_str(),
        SentinelEngine::codename().c_str(),
        SentinelEngine::platform_name().c_str(),
        SENTINEL_AUTHOR_STRING,
        SENTINEL_LICENSE_STRING,
        SENTINEL_URL_STRING,
        "1.1.10");
    about_buf->text(txt.c_str());
    g->end();
}

/* ------------------------------------------------------------------ */
/* timer tick                                                          */
/* ------------------------------------------------------------------ */

static void tick_cb(void*) { gui_tick(); }

void gui_tick() {
    if (g_job.active && g_job.done) {
        g_job.active = false;
        g_job.done = 0;
        void (*cb)(void*) = g_job.on_done;
        void* arg = g_job.on_done_arg;
        g_job.fn = 0;
        g_job.arg = 0;
        g_job.on_done = 0;
        g_job.on_done_arg = 0;
        if (cb) cb(arg);
    }
    if (g_page == PAGE_HOME) gui_update_home();
    if (g_page == PAGE_SCAN) gui_update_scan();
    if (g_eng->sysdir_monitor().is_running()) gui_drain_watchdog();
}

/* ------------------------------------------------------------------ */
/* resizable main window                                               */
/* ------------------------------------------------------------------ */

/* FLTK's anchor model cannot express this chrome layout, so relayout
   explicitly on every resize event. */
class GuiWindow : public Fl_Double_Window {
public:
    GuiWindow(int W, int H, const char* l) : Fl_Double_Window(W, H, l) {}
    void resize(int X, int Y, int W, int H);
};

/* stretch browsers/scrolls/tabs so content tracks the window size */
static void gui_stretch_group(Fl_Group* g) {
    const int W = g->w(), H = g->h();
    for (int i = 0; i < g->children(); i++) {
        Fl_Widget* o = g->child(i);
        if (Fl_Browser_* b = dynamic_cast<Fl_Browser_*>(o)) {
            int nw = W - b->x() - 12;
            int nh = b->h();
            if (b->y() + b->h() >= H - 40) nh = H - 12 - b->y();
            if (nw < 60) nw = 60;
            if (nh < 60) nh = 60;
            b->resize(b->x(), b->y(), nw, nh);
        } else if (Fl_Tabs* t = dynamic_cast<Fl_Tabs*>(o)) {
            t->resizable(0);
            t->resize(t->x(), t->y(), W - t->x() - 12, H - t->y() - 8);
            for (int j = 0; j < t->children(); j++) {
                Fl_Widget* p = t->child(j);
                p->resize(0, 24, t->w(), t->h() - 24);
                if (Fl_Group* pg = dynamic_cast<Fl_Group*>(p)) {
                    pg->resizable(0);
                    gui_stretch_group(pg);
                }
            }
        } else if (Fl_Scroll* s = dynamic_cast<Fl_Scroll*>(o)) {
            s->resizable(0);
            s->resize(s->x(), s->y(), W - s->x() - 12, H - s->y() - 8);
        } else if (Fl_Text_Display* td = dynamic_cast<Fl_Text_Display*>(o)) {
            int nw = W - td->x() - 12;
            int nh = td->h();
            if (td->y() + td->h() >= H - 40) nh = H - 12 - td->y();
            if (nw < 60) nw = 60;
            if (nh < 60) nh = 60;
            td->resize(td->x(), td->y(), nw, nh);
        }
    }
}

void GuiWindow::resize(int X, int Y, int W, int H) {
    Fl_Double_Window::resize(X, Y, W, H);
    if (g_menubar) g_menubar->resize(0, 0, W, 24);
    if (g_toolbar) g_toolbar->resize(0, 24, W, 34);
    for (int i = 0; i < PAGE_COUNT; i++) {
        if (!g_pages[i]) continue;
        g_pages[i]->resizable(0);
        g_pages[i]->resize(8, 60, W - 16, H - 86);
    }
    if (g_status) g_status->resize(0, H - 24, W, 24);
    for (int i = 0; i < PAGE_COUNT; i++)
        if (g_pages[i]) gui_stretch_group(g_pages[i]);
}

/* ------------------------------------------------------------------ */
/* UI construction (shared by the normal run and --export-fl)          */
/* ------------------------------------------------------------------ */

/* Builds the entire widget tree (window, chrome, pages) without showing
   anything.  Geometry comes from the persisted state so the exported
   design matches the window the user actually sees. */
static void gui_build_ui(SentinelEngine& engine) {
    const AppState& st = engine.state();

    /* window - restore the persisted size when present */
    int W = 980, H = 680;
    if (st.win_w >= 640 && st.win_h >= 480) { W = st.win_w; H = st.win_h; }

    g_win = new GuiWindow(W, H,
        gui_dup(gui_fmt("SentinelXP %s - %s",
                SentinelEngine::version().c_str(),
                SentinelEngine::codename().c_str())));
    g_win->resizable(0);
    g_win->size_range(640, 480, 0, 0);
    g_win->callback(win_close_cb);
    /* Restore position only when a real one was persisted: (0,0) is the
       first-run/WM default, not a user choice. */
    if (st.win_x != 0 || st.win_y != 0)
        g_win->resize(st.win_x, st.win_y, W, H);

    g_menubar = new Fl_Menu_Bar(0, 0, W, 24);
    g_menubar->menu(g_menu);

    /* toolbar */
    g_toolbar = new Fl_Group(0, 24, W, 34);
    g_toolbar->box(FL_THIN_UP_BOX);
    g_toolbar->begin();

    Fl_Button* b_back = new Fl_Button(8, 4, 64, 26, "Back");
    b_back->callback(back_cb);
    Fl_Button* b_fwd = new Fl_Button(76, 4, 76, 26, "Forward");
    b_fwd->callback(fwd_cb);

    int x = 168;
    for (int i = 0; i < PAGE_COUNT; i++) {
        g_pageids[i] = i;
        g_nav[i] = new Fl_Light_Button(x, 4, 96, 26, kPageNames[i]);
        g_nav[i]->user_data(&g_pageids[i]);
        g_nav[i]->callback(nav_cb);
        x += 100;
    }
    g_toolbar->end();

    /* pages.  The Fl_Group ctor calls begin(), which makes the new group the
       "current" group for parent-less widget construction - so every page
       must be end()ed here or the next page (and the status bar) would be
       parented INTO it and hidden whenever this page is hidden. */
    const int PY = 60, PH = H - PY - 26;
    g_pages[PAGE_HOME]       = new Fl_Group(8, PY, W - 16, PH);  g_pages[PAGE_HOME]->end();
    g_pages[PAGE_SCAN]       = new Fl_Group(8, PY, W - 16, PH);  g_pages[PAGE_SCAN]->end();
    g_pages[PAGE_QUARANTINE] = new Fl_Group(8, PY, W - 16, PH);  g_pages[PAGE_QUARANTINE]->end();
    g_pages[PAGE_SHIELDS]    = new Fl_Group(8, PY, W - 16, PH);  g_pages[PAGE_SHIELDS]->end();
    g_pages[PAGE_TOOLS]      = new Fl_Group(8, PY, W - 16, PH);  g_pages[PAGE_TOOLS]->end();
    g_pages[PAGE_INVESTIGATE]= new Fl_Group(8, PY, W - 16, PH);  g_pages[PAGE_INVESTIGATE]->end();
    g_pages[PAGE_SETTINGS]   = new Fl_Group(8, PY, W - 16, PH);  g_pages[PAGE_SETTINGS]->end();
    g_pages[PAGE_ABOUT]      = new Fl_Group(8, PY, W - 16, PH);  g_pages[PAGE_ABOUT]->end();

    gui_build_home(g_pages[PAGE_HOME]);
    gui_build_scan(g_pages[PAGE_SCAN]);
    gui_build_quarantine(g_pages[PAGE_QUARANTINE]);
    gui_build_shields(g_pages[PAGE_SHIELDS]);
    gui_build_tools(g_pages[PAGE_TOOLS]);
    gui_build_investigate(g_pages[PAGE_INVESTIGATE]);
    gui_build_settings(g_pages[PAGE_SETTINGS]);
    gui_build_about(g_pages[PAGE_ABOUT]);

    for (int i = 1; i < PAGE_COUNT; i++) g_pages[i]->hide();
    g_pages[PAGE_HOME]->show();
    for (int i = 0; i < PAGE_COUNT; i++) g_nav[i]->value(i == PAGE_HOME ? 1 : 0);

    /* status bar */
    g_status = new Fl_Box(0, H - 24, W, 24, "Ready");
    g_status->box(FL_THIN_DOWN_BOX);
    g_status->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    g_win->end();
}

/* ------------------------------------------------------------------ */
/* main                                                                */
/* ------------------------------------------------------------------ */

int main(int argc, char** argv) {
    /* Hidden design-export mode: build the whole UI headlessly, write a
       FLUID (.fl) description of it and exit without showing anything. */
    bool do_export = false;
    std::string export_path = "sentinelxp.fl";
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--export-fl") == 0) {
            do_export = true;
            if (i + 1 < argc && argv[i + 1][0] != '-')
                export_path = argv[++i];
        }
    }

    SentinelEngine engine;
    g_eng = &engine;

    if (!engine.init()) {
        if (do_export) {
            fprintf(stderr, "SentinelXP: engine initialization failed.\n");
            return 1;
        }
        fl_alert("SentinelXP: engine initialization failed.\n"
                 "Check that the application directory is writable.");
        return 1;
    }

    g_job.active = false;
    g_job.done = 0;
    g_job.fn = 0;
    g_job.arg = 0;
    g_job.on_done = 0;
    g_job.on_done_arg = 0;
    g_job.name[0] = 0;

    gui_build_ui(engine);

    if (do_export) {
        gui_export_fl(export_path.c_str());
        printf("wrote %s\n", export_path.c_str());
        engine.shutdown();
        g_eng = 0;
        return 0;
    }

    engine.telemetry_begin_session();
    g_win->show(argc, argv);

    /* restore last page */
    int panel = engine.state().current_panel;
    int start_page = PAGE_HOME;
    switch (panel) {
        case AppState::PANEL_HOME:     start_page = PAGE_HOME; break;
        case AppState::PANEL_SCAN:     start_page = PAGE_SCAN; break;
        case AppState::PANEL_SHIELDS:  start_page = PAGE_SHIELDS; break;
        case AppState::PANEL_TOOLS:    start_page = PAGE_TOOLS; break;
        case AppState::PANEL_SETTINGS: start_page = PAGE_SETTINGS; break;
        case AppState::PANEL_ABOUT:    start_page = PAGE_ABOUT; break;
        default: break;
    }
    if (start_page != PAGE_HOME) {
        gui_goto_page(start_page);
    } else {
        g_hist.push_back(PAGE_HOME);
        g_histpos = 0;
    }

    /* load persisted hardening answers so the Tools tab reflects them */
    engine.survey().load_answers(gui_hardening_path());

    Fl::repeat_timeout(0.15, tick_cb, 0);

    gui_set_status(gui_fmt("Ready - %s", engine.status_summary().c_str()));

    Fl::run();

    engine.shutdown();
    g_eng = 0;
    return 0;
}