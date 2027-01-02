/*
 * SentinelXP GUI - main: application lifecycle, the design-window
 * orchestrator that binds engine behaviour to the user's fluid design,
 * Home / Settings / About pages, job infrastructure and timer tick.
 *
 * The widget tree is NOT built here: it is generated at build time from
 * the user's sentinelxp.fl by FLUID (tools/fluid_gen.py) into
 * build/gen/sentinelxp_gen.cxx.  gui_bind_ui() below locates the controls
 * in that tree and wires the engine to them, so redesigning the layout in
 * fluid reaches the binary on the next `make` with no code changes.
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
#include <FL/Fl_Scroll.H>
#include <FL/Fl_Light_Button.H>
#include <FL/Fl_Button.H>
#include <FL/Fl_Box.H>
#include <FL/Fl_Browser.H>
#include <FL/Fl_Check_Button.H>
#include <FL/Fl_Text_Buffer.H>
#include <FL/Fl_Text_Display.H>
#include <FL/Fl_File_Chooser.H>
#include <FL/fl_ask.H>
#include <FL/x.H>   /* fl_msg / fl_xid: tray-message + HWND access */

#include "sentinel/version.h"
#include "sentinel/compat.h"   /* Run-key + Shell_NotifyIcon helpers */

/* The generated design window (build/gen/sentinelxp_gen.cxx, produced from
   the user's sentinelxp.fl at build time).  Self-declared rather than
   #included: the generated header lives in build/gen, which is not on the
   include path. */
Fl_Double_Window* sentinelxp_ui_build();

/* ------------------------------------------------------------------ */
/* globals                                                             */
/* ------------------------------------------------------------------ */

SentinelEngine* g_eng = 0;
GuiJob g_job;

static Fl_Double_Window* g_win = 0;
static Fl_Group*  g_pages[PAGE_COUNT];
static Fl_Light_Button* g_nav[PAGE_COUNT];
static Fl_Box*    g_status = 0;
static Fl_Group*  g_toolbar = 0;

/* --tray mode: the main window starts hidden and the app keeps running from
   the notification area.  FLTK's Win32 window procedure copies every raw
   message into fl_msg and forwards unhandled ones through Fl::handle(0,0)
   (see Fl_win32.cxx), so add_handler hooks see the Shell_NotifyIcon
   callbacks: fl_msg.message == kTrayCallbackMsg, fl_msg.lParam == the tray
   event (WM_LBUTTONUP / WM_LBUTTONDBLCLK / WM_RBUTTONUP / ...). */
static Fl_Double_Window* g_tray_win = 0;
#define kTrayCallbackMsg (WM_APP + 1)

static int tray_hook(int) {
    if (fl_msg.message != kTrayCallbackMsg) return 0;
    UINT ev = (UINT)fl_msg.lParam;
    if (ev == WM_LBUTTONUP || ev == WM_LBUTTONDBLCLK || ev == WM_RBUTTONUP) {
        if (g_tray_win) {
            compat_tray_remove((HWND)fl_xid(g_tray_win));
            g_tray_win->show();
            Fl::focus(g_tray_win);
        }
    }
    return 1;
}

Fl_Window* gui_window() { return g_win; }

static int g_page = PAGE_HOME;
static std::vector<int> g_hist;
static int g_histpos = -1;

static const char* const kPageNames[PAGE_COUNT] = {
    "Home", "Scan", "Quarantine", "Shields",
    "Tools", "Investigate", "Settings", "About"
};

/* ------------------------------------------------------------------ */
/* generated-tree lookup (see gui.h)                                  */
/* ------------------------------------------------------------------ */

Fl_Widget* gui_find(Fl_Widget* root, const char* label) {
    if (!root || !label) return 0;
    if (root->label() && strcmp(root->label(), label) == 0) return root;
    /* children()/child() are Fl_Group members in FLTK 1.1, not Fl_Widget
       members, so only recurse into widgets that are actually groups. */
    Fl_Group* g = dynamic_cast<Fl_Group*>(root);
    if (!g) return 0;
    for (int i = 0; i < g->children(); i++) {
        Fl_Widget* r = gui_find(g->child(i), label);
        if (r) return r;
    }
    return 0;
}

Fl_Widget* gui_find_sub(Fl_Widget* root, const char* sub) {
    if (!root || !sub) return 0;
    if (root->label() && strstr(root->label(), sub)) return root;
    Fl_Group* g = dynamic_cast<Fl_Group*>(root);
    if (!g) return 0;
    for (int i = 0; i < g->children(); i++) {
        Fl_Widget* r = gui_find_sub(g->child(i), sub);
        if (r) return r;
    }
    return 0;
}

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

/* Shows exactly one page and hides every other page group.  The fluid design
   does not reliably export every page hidden (it leaves some visible), and the
   page groups carry no labels, so visibility is managed here rather than
   trusted to the design.  The toolbar is a direct child of the window and is
   deliberately not part of g_pages, so it is never touched. */
static void gui_show_only_page(int page) {
    for (int i = 0; i < PAGE_COUNT; i++) {
        if (!g_pages[i]) continue;
        if (i == page) g_pages[i]->show();
        else           g_pages[i]->hide();
    }
}

static void goto_internal(int page) {
    if (page < 0 || page >= PAGE_COUNT) return;
    if (!g_pages[page]) return;              /* page absent from design */
    if (g_pages[page] == g_pages[g_page]) return;
    g_page = page;
    gui_show_only_page(page);
    for (int i = 0; i < PAGE_COUNT; i++)
        if (g_nav[i]) g_nav[i]->value(i == page ? 1 : 0);
    if (g_win) g_win->redraw();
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
    /* Window geometry is deliberately NOT persisted: the window always opens
       at the size the user drew in sentinelxp.fl, which is the point of
       driving the GUI from the design.  The launch page is always Home. */
    gui_save_settings();
    g_eng->save_settings();
    Fl::delete_widget(g_win);
}

static void win_close_cb(Fl_Widget*, void*) { gui_shutdown_ui(); }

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
static void fortify_open_cb(Fl_Widget*, void*) { gui_fortify_show(); }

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
    if (!b) return;
    std::string lbl = gui_fmt("%s\n%s", name, on ? "ACTIVE" : "OFF");
    if (lbl == cache) return;
    cache = lbl;
    b->copy_label(lbl.c_str());
    b->color(on ? FL_GREEN : FL_RED);
    b->labelcolor(FL_BLACK);
    b->redraw();
}

void gui_build_home(Fl_Group* g) {
    if (!g) return;

    /* Shield lights: located by the placeholder labels the design ships
       with.  gui_update_home rewrites them every tick, so this lookup runs
       exactly once, before the first update. */
    h_rt_light  = (Fl_Box*)gui_find(g, "Real-time\nOFF");
    h_net_light = (Fl_Box*)gui_find(g, "Network\nOFF");
    h_wd_light  = (Fl_Box*)gui_find(g, "Watchdog\nOFF");
    if (!h_rt_light || !h_net_light || !h_wd_light)
        fprintf(stderr, "sentinelxp-gui: Home shield lights not found in design\n");

    /* Counters box: its text is refreshed at runtime, so match a stable
       prefix of the design-time placeholder rather than the whole label. */
    h_counters = (Fl_Box*)gui_find_sub(g, "Files scanned");

    /* Actions. */
    h_rt_toggle = gui_bind<Fl_Button>(g, "Toggle real-time protection");
    if (h_rt_toggle) h_rt_toggle->callback(rt_toggle_cb);
    if (Fl_Button* b = gui_bind<Fl_Button>(g, "Quick scan now"))
        b->callback(scan_now_cb);
    if (Fl_Button* b = gui_bind<Fl_Button>(g, "Full system scan"))
        b->callback(scan_full_cb);
    if (Fl_Button* b = gui_bind<Fl_Button>(g, "Open Quarantine"))
        b->callback(open_quarantine_cb);
    if (Fl_Button* b = gui_bind<Fl_Button>(g, "Settings"))
        b->callback(open_settings_cb);

    /* Fortification (port rules + service control): created programmatically
       because the fluid design has no button for it; it sits in the
       right-hand action column, below the description box. */
    g->begin();
    Fl_Button* b_fortify = new Fl_Button(590, 392, 140, 32, "Fortification");
    g->end();
    b_fortify->callback(fortify_open_cb);

    gui_update_home();
}

void gui_update_home() {
    light(h_rt_light, "Real-time", g_eng->realtime_running(), h_last_rt);
    light(h_net_light, "Network", g_eng->network_running(), h_last_net);
    light(h_wd_light, "Watchdog", g_eng->sysdir_monitor().is_running(), h_last_wd);

    AppState& st = g_eng->state();
    std::string c = gui_fmt("Files scanned: %d      Threats found: %d      Quarantined: %d",
                            st.total_files_scanned, st.threats_found, st.files_quarantined);
    if (h_counters && c != h_last_counters) {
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

static Fl_Check_Button* s_checks[32];
static bool* s_targets[32];
static int s_nchecks = 0;
static Fl_Check_Button* s_tel_enabled = 0;
static Fl_Check_Button* s_tel_anon = 0;
static Fl_Box* s_pathbox = 0;

static void setting_cb(Fl_Widget* w, void* v) {
    *(bool*)v = (((Fl_Check_Button*)w)->value() != 0);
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
    if (ok) {
        /* Keep the logon Run key in sync with the startup toggles; the value
           carries "--tray" when the user wants tray-only startup. */
        AppState& st = g_eng->state();
        if (st.start_with_windows) g_eng->add_to_startup();
        else                       g_eng->remove_from_startup();
    }
    return ok;
}

void gui_build_settings(Fl_Group* g) {
    if (!g) return;
    AppState& st = g_eng->state();

    /* Each row maps a design checkbox (found by its label) to the AppState
       field it toggles.  setting_cb writes through to the field;
       gui_refresh_settings reads it back.  The design owns layout, so this
       only wires behavior. */
    struct Row { const char* label; bool* field; };
    const Row rows[] = {
        { "Real-time protection",                   &st.real_time_protection },
        { "File monitor",                           &st.file_monitor },
        { "Behaviour blocker",                      &st.behaviour_blocker },
        { "Clipboard protector",                    &st.clipboard_protector },
        { "Port fortifier",                         &st.port_fortifier },
        { "Auto-quarantine (high confidence only)", &st.auto_quarantine },
        { "Vigilant mode",                          &st.vigilant_mode },
        { "Anti-lockout",                           &st.anti_lockout },
        { "Network monitor",                        &st.network_monitor },
        { "Anti-phishing",                          &st.anti_phishing },
        { "MITM detector",                          &st.mitm_detector },
        { "Packet inspector",                       &st.packet_inspector },
        { "Download prevention",                    &st.download_prevention },
        { "Enable blacklist",                       &st.enable_blacklist },
        { "Block suspicious countries",             &st.block_suspicious_countries },
        { "Scan hidden files",                      &st.scan_hidden_files },
        { "Scan archives",                          &st.scan_archives },
        { "Inspect executables (PE heuristics)",    &st.inspect_executables },
        { "Fuzzy hashing",                          &st.fuzzy_hash },
        { "Play alert sound",                       &st.play_alert_sound },
        { "Start with Windows",                     &st.start_with_windows },
        { "Minimize to tray",                       &st.minimize_to_tray },
        { "Check for updates",                      &st.check_updates }
    };
    const int n = (int)(sizeof(rows) / sizeof(rows[0]));
    for (int i = 0; i < n; i++) {
        Fl_Check_Button* cb = gui_bind<Fl_Check_Button>(g, rows[i].label);
        if (!cb) continue;
        cb->value(rows[i].field && *rows[i].field ? 1 : 0);
        cb->callback(setting_cb, rows[i].field);
        if (s_nchecks < 32) {
            s_checks[s_nchecks] = cb;
            s_targets[s_nchecks] = rows[i].field;
            s_nchecks++;
        }
    }

    /* Startup toggles for the modules the engine can auto-start.  The fluid
       design has no rows for these, so they are created programmatically in
       the Interface column, directly below "Minimize to tray". */
    {
        Fl_Scroll* sc = gui_first<Fl_Scroll>(g);
        if (sc) {
            sc->begin();
            Fl_Check_Button* cb_wd =
                new Fl_Check_Button(490, 312, 15, 22, "Watchdog on startup");
            cb_wd->down_box(FL_DOWN_BOX);
            Fl_Check_Button* cb_qs =
                new Fl_Check_Button(490, 336, 15, 22, "Quick scan on startup");
            cb_qs->down_box(FL_DOWN_BOX);
            sc->end();
            cb_wd->value(st.watchdog_on_startup ? 1 : 0);
            cb_wd->callback(setting_cb, &st.watchdog_on_startup);
            cb_qs->value(st.quick_scan_on_startup ? 1 : 0);
            cb_qs->callback(setting_cb, &st.quick_scan_on_startup);
            if (s_nchecks < 32) {
                s_checks[s_nchecks] = cb_wd;
                s_targets[s_nchecks] = &st.watchdog_on_startup;
                s_nchecks++;
            }
            if (s_nchecks < 32) {
                s_checks[s_nchecks] = cb_qs;
                s_targets[s_nchecks] = &st.quick_scan_on_startup;
                s_nchecks++;
            }
        } else {
            fprintf(stderr,
                    "sentinelxp-gui: settings scroll not found; "
                    "startup toggles omitted\n");
        }
    }

    /* Telemetry toggles are live (persisted separately from the ini rows). */
    s_tel_enabled = gui_bind<Fl_Check_Button>(g, "Enable telemetry");
    if (s_tel_enabled) {
        s_tel_enabled->value(g_eng->telemetry().enabled() ? 1 : 0);
        s_tel_enabled->callback(tel_enabled_cb);
    }
    s_tel_anon = gui_bind<Fl_Check_Button>(g, "Anonymize subjects (hash paths)");
    if (s_tel_anon) {
        s_tel_anon->value(g_eng->telemetry().anonymize() ? 1 : 0);
        s_tel_anon->callback(tel_anon_cb);
    }

    if (Fl_Button* b = gui_bind<Fl_Button>(g, "Save settings"))
        b->callback(save_settings_cb);
    if (Fl_Button* b = gui_bind<Fl_Button>(g, "Reset to defaults..."))
        b->callback(reset_settings_cb);

    /* Configuration-path readout: refreshed at runtime, so match its prefix. */
    s_pathbox = (Fl_Box*)gui_find_sub(g, "Configuration file:");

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
    if (!g) return;
    /* The design's About page carries a single unlabeled Fl_Text_Display;
       the "About SentinelXP" title is a static box in the design.  Font and
       size are left exactly as drawn (the design owns appearance). */
    Fl_Text_Display* d = gui_first<Fl_Text_Display>(g);
    if (!d) {
        fprintf(stderr, "sentinelxp-gui: About text display not found in design\n");
        return;
    }
    about_buf = new Fl_Text_Buffer();
    d->buffer(about_buf);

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
}

/* ------------------------------------------------------------------ */
/* window resizing                                                     */
/* ------------------------------------------------------------------ */

/* The window is resizable by the window manager, but FLTK stretches no child
   with it (Fl_Window's resizable child is null).  gui_reflow re-fits the
   chrome whenever the size changes: the toolbar spans the top, the status bar
   (while still a direct child of the window) is pinned to the bottom, and each
   page fills down to the status bar.  Page content is deliberately left at its
   designed geometry: an earlier version rescaled every descendant with the
   window, but scaling positions while buttons kept their fixed size made
   controls slide relative to the growing containers and overlap on resize.
   The content is therefore never moved now; enlarging the window can leave
   empty space around the design.  A no-op until the size actually changes, so
   the design renders pixel-identical on launch. */
static int g_reflow_w = 0, g_reflow_h = 0;

static void gui_reflow(Fl_Double_Window* w) {
    if (!w) return;
    const int W = w->w(), H = w->h();
    if (W == g_reflow_w && H == g_reflow_h) return;
    g_reflow_w = W;
    g_reflow_h = H;

    const bool status_chrome = g_status && g_status->parent() == w;
    const int bottom = H - (status_chrome ? g_status->h() : 0);

    if (g_toolbar)
        g_toolbar->resize(g_toolbar->x(), g_toolbar->y(), W, g_toolbar->h());
    if (status_chrome)
        g_status->resize(g_status->x(), H - g_status->h(),
                         W - 2 * g_status->x(), g_status->h());
    for (int i = 0; i < PAGE_COUNT; i++) {
        Fl_Group* p = g_pages[i];
        if (!p) continue;
        int nw = W - p->x(), nh = bottom - p->y();
        if (nw < 1) nw = 1;
        if (nh < 1) nh = 1;
        p->resize(p->x(), p->y(), nw, nh);
    }
    w->redraw();
}

/* ------------------------------------------------------------------ */
/* timer tick                                                          */
/* ------------------------------------------------------------------ */

static void tick_cb(void*) {
    gui_tick();
    /* Fl::repeat_timeout queues a single one-shot timeout (it does NOT loop),
       so the tick must re-arm itself.  Without this the poll runs exactly once
       ~0.15 s after launch and never again: job completion would never fire
       (a scan would appear to hang even after the worker thread finished and
       quarantined the file), the progress bar would freeze, and window reflow
       would stop after the first resize. */
    Fl::repeat_timeout(0.15, tick_cb, 0);
}

void gui_tick() {
    gui_reflow(g_win);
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
/* design-window orchestrator                                          */
/* ------------------------------------------------------------------ */

/* FLTK 1.1.x: the fluid design emits plain Fl_Browser widgets.  In FLTK 1.1
   a plain Fl_Browser has type FL_NORMAL_BROWSER, and Fl_Browser_::handle()
   deliberately ignores mouse clicks for that type -- selection only works
   for FL_SELECT_BROWSER / FL_HOLD_BROWSER / FL_MULTI_BROWSER (the official
   Fl_Select_Browser class is literally an Fl_Browser whose constructor calls
   type(FL_SELECT_BROWSER), see FL/Fl_Select_Browser.H).  Without this the
   browsers never react to a click.  Normalize every browser in the tree,
   once, at bind time. */
static void gui_fix_browser_clicks(Fl_Widget* w) {
    if (Fl_Browser* b = dynamic_cast<Fl_Browser*>(w)) {
        b->type(FL_SELECT_BROWSER);
        b->when(FL_WHEN_CHANGED); /* click-selection must fire the callback */
        return;
    }
    if (Fl_Group* g = dynamic_cast<Fl_Group*>(w)) {
        for (int i = 0; i < g->children(); i++)
            gui_fix_browser_clicks(g->child(i));
    }
}

/* Locates the chrome + pages in the generated design window and wires the
   engine behaviour to them.  The design exports its widgets in a fixed
   order: toolbar, then the eight page groups, then the status bar.  Pages
   carry no labels, so they are identified positionally (nav light i <->
   page i); a missing or mis-typed child is reported and that page simply
   stays inert rather than crashing. */
static void gui_bind_ui(Fl_Double_Window* w) {
    g_win = w;
    if (!w) {
        fprintf(stderr, "sentinelxp-gui: no design window\n");
        return;
    }
    w->callback(win_close_cb);

    g_toolbar = (w->children() > 0) ? dynamic_cast<Fl_Group*>(w->child(0)) : 0;
    for (int i = 0; i < PAGE_COUNT; i++) {
        int idx = 1 + i;
        g_pages[i] = (idx < w->children())
                   ? dynamic_cast<Fl_Group*>(w->child(idx)) : 0;
        if (!g_pages[i])
            fprintf(stderr, "sentinelxp-gui: design is missing the '%s' page\n",
                    kPageNames[i]);
    }
    {
        /* The status bar is the design's only FL_THIN_DOWN_BOX.  Searched for
           across the whole tree (not just the window's direct children) so the
           status text keeps updating even after the box is moved into a page
           (e.g. the Home screen) in the fluid design. */
        std::vector<Fl_Box*> boxes = gui_all<Fl_Box>(w);
        for (size_t i = 0; i < boxes.size(); i++) {
            if (boxes[i]->box() == FL_THIN_DOWN_BOX) { g_status = boxes[i]; break; }
        }
    }
    if (!g_status)
        fprintf(stderr, "sentinelxp-gui: status bar not found in design\n");

    if (g_toolbar) {
        if (Fl_Button* b = gui_bind<Fl_Button>(g_toolbar, "Back"))
            b->callback(back_cb);
        if (Fl_Button* b = gui_bind<Fl_Button>(g_toolbar, "Forward"))
            b->callback(fwd_cb);
        for (int i = 0; i < PAGE_COUNT; i++) {
            g_pageids[i] = i;
            g_nav[i] = gui_bind<Fl_Light_Button>(g_toolbar, kPageNames[i]);
            if (g_nav[i]) {
                g_nav[i]->user_data(&g_pageids[i]);
                g_nav[i]->callback(nav_cb);
            }
        }
    } else {
        fprintf(stderr, "sentinelxp-gui: toolbar not found in design\n");
    }

    gui_build_home(g_pages[PAGE_HOME]);
    gui_build_scan(g_pages[PAGE_SCAN]);
    gui_build_quarantine(g_pages[PAGE_QUARANTINE]);
    gui_build_shields(g_pages[PAGE_SHIELDS]);
    gui_build_tools(g_pages[PAGE_TOOLS]);
    gui_build_investigate(g_pages[PAGE_INVESTIGATE]);
    gui_build_settings(g_pages[PAGE_SETTINGS]);
    gui_build_about(g_pages[PAGE_ABOUT]);

    gui_fix_browser_clicks(w);
}

/* ------------------------------------------------------------------ */
/* main                                                                */
/* ------------------------------------------------------------------ */

int main(int argc, char** argv) {
    SentinelEngine engine;
    g_eng = &engine;

    if (!engine.init()) {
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

    /* Build the widget tree from the user's fluid design, then bind the
       engine behaviour to it. */
    Fl_Double_Window* w = sentinelxp_ui_build();
    gui_bind_ui(w);

    /* Make the window genuinely resizable: no single child absorbs the resize
       (gui_reflow re-fits the chrome and page bounds instead), and the size is
       clamped at the design size on the small end so content can never be
       squeezed into an unusable overlap. */
    w->resizable(0);
    {
        int maxw = Fl::w(), maxh = Fl::h();
        if (maxw < w->w() + 200) maxw = w->w() + 800;
        if (maxh < w->h() + 200) maxh = w->h() + 600;
        w->size_range(w->w(), w->h(), maxw, maxh);
    }

    engine.telemetry_begin_session();

    /* The design exports all pages hidden.  The app always opens on the Home
       page (it no longer remembers the last panel), so show Home explicitly. */
    g_page = PAGE_HOME;
    gui_show_only_page(g_page);   /* show the start page; hide all others */
    for (int i = 0; i < PAGE_COUNT; i++)
        if (g_nav[i]) g_nav[i]->value(i == g_page ? 1 : 0);
    g_hist.push_back(g_page);
    g_histpos = 0;

    /* The Run key appends --tray when "minimize to tray" is enabled, so a
       logon launch comes up system-tray-only.  Strip the flag here so FLTK's
       option parser never sees it. */
    bool want_tray = false;
    for (int i = 1; i < argc; ) {
        if (strcmp(argv[i], "--tray") == 0) {
            want_tray = true;
            for (int j = i; j < argc - 1; j++) argv[j] = argv[j + 1];
            argc--;
        } else {
            i++;
        }
    }

    w->show(argc, argv);
    if (g_pages[g_page]) page_entered(g_page);

    if (want_tray) {
        /* show() above realized the HWND; hide it again so the app keeps
           running from the notification area.  Any click on the tray icon
           restores the window (see tray_hook). */
        w->hide();
        g_tray_win = w;
        Fl::add_handler(tray_hook);
        compat_tray_add((HWND)fl_xid(w), "SentinelXP (running in tray)", 0,
                        kTrayCallbackMsg);
    }

    /* Seed the resize tracker with the launched size so the first tick is a
       no-op: the design renders pixel-identical until the user resizes. */
    g_reflow_w = w->w();
    g_reflow_h = w->h();

    /* load persisted hardening answers so the Tools tab reflects them */
    engine.survey().load_answers(gui_hardening_path());

    Fl::repeat_timeout(0.15, tick_cb, 0);

    /* Opt-in startup scan (Settings -> "Quick scan on startup"). */
    if (engine.state().quick_scan_on_startup)
        gui_scan_start(0);

    Fl::run();

    engine.shutdown();
    g_eng = 0;
    return 0;
}