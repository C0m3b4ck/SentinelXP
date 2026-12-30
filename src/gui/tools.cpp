/*
 * SentinelXP GUI - Tools page (Fl_Tabs):
 *   Cache | PUP | Integrity | Watchdog | Cleaners | Rootkit | Telemetry | Hardening
 *
 * Safety rules honoured here (docs/gui-integration.md):
 *   - every destructive action goes through gui_confirm() first,
 *   - the metadata wiper and hardening apply default to dry-run,
 *   - slow operations run on the single background job slot; widgets are
 *     only touched from UI-thread callbacks (job on_done / timer tick).
 */

#include "gui.h"

#include <ctime>
#include <stdio.h>

#include <FL/Fl_Group.H>
#include <FL/Fl_Tabs.H>
#include <FL/Fl_Scroll.H>
#include <FL/Fl_Check_Button.H>
#include <FL/Fl_Light_Button.H>
#include <FL/Fl_Button.H>
#include <FL/Fl_Input.H>
#include <FL/Fl_Value_Input.H>
#include <FL/Fl_Browser.H>
#include <FL/Fl_Box.H>
#include <FL/Fl_Text_Buffer.H>
#include <FL/Fl_Text_Display.H>
#include <FL/fl_ask.H>

/* ------------------------------------------------------------------ */
/* tab 1: cache cleaner                                                */
/* ------------------------------------------------------------------ */

static Fl_Check_Button* ck_ie = 0;
static Fl_Check_Button* ck_utemp = 0;
static Fl_Check_Button* ck_wtemp = 0;
static Fl_Check_Button* ck_thumb = 0;
static Fl_Value_Input* cache_age = 0;
static std::vector<std::string> g_cache_extra;
static Fl_Browser* cache_extra_browser = 0;
static Fl_Browser* cache_prev = 0;
static Fl_Box* cache_sum = 0;
static CacheCleanReport g_cache_rep;
static bool g_cache_have = false;

static void cache_apply_opts() {
    CacheCleaner& cc = g_eng->cache_cleaner();
    cc.set_clean_ie_cache(ck_ie->value() != 0);
    cc.set_clean_user_temp(ck_utemp->value() != 0);
    cc.set_clean_windows_temp(ck_wtemp->value() != 0);
    cc.set_clean_thumbnails(ck_thumb->value() != 0);
    cc.set_min_age_days((int)cache_age->value());
    cc.clear_extra_dirs();
    for (size_t i = 0; i < g_cache_extra.size(); i++)
        cc.add_extra_dir(g_cache_extra[i]);
}

static void cache_extra_refresh() {
    cache_extra_browser->clear();
    for (size_t i = 0; i < g_cache_extra.size(); i++)
        cache_extra_browser->add(g_cache_extra[i].c_str());
}

static void cache_add_dir_cb(Fl_Widget*, void*) {
    std::string d = gui_pick_dir("Choose an extra directory to clean");
    if (d.empty()) return;
    if (!g_eng->cache_cleaner().add_extra_dir(d)) {
        fl_alert("Directory rejected (sensitive or invalid):\n%s", d.c_str());
        return;
    }
    g_cache_extra.push_back(d);
    cache_extra_refresh();
}

static void cache_rm_dir_cb(Fl_Widget*, void*) {
    int line = cache_extra_browser->value();
    if (line < 1 || line > (int)g_cache_extra.size()) return;
    g_cache_extra.erase(g_cache_extra.begin() + (line - 1));
    cache_extra_refresh();
}

struct CacheJob { bool clean; };

static void cache_job_fn(void* v) {
    CacheJob* j = (CacheJob*)v;
    CacheCleaner& cc = g_eng->cache_cleaner();
    /* Options were applied on the UI thread before the job started. */
    g_cache_rep = j->clean ? cc.clean() : cc.analyze();
    delete j;
}

static void cache_job_done(void*) {
    g_cache_have = true;
    cache_prev->clear();
    for (size_t i = 0; i < g_cache_rep.items.size(); i++) {
        const CacheItem& it = g_cache_rep.items[i];
        if (!it.will_delete && !it.deleted) continue;
        std::string line = gui_fmt("%-10s  %-14s  %s%s",
            gui_bytes(it.bytes).c_str(),
            it.source.c_str(),
            it.path.c_str(),
            it.deleted ? "  [deleted]" : (it.error.empty() ? "" : "  [ERROR]"));
        cache_prev->add(line.c_str());
    }
    if (g_cache_rep.items.empty())
        cache_prev->add("(nothing to delete with the current options)");
    if (g_cache_rep.files_deleted > 0 || (!g_cache_rep.items.empty() && g_cache_rep.freed_bytes > 0))
        cache_sum->copy_label(gui_fmt("CLEANED: %d file(s) deleted, %d failed, %s freed.",
            g_cache_rep.files_deleted, g_cache_rep.failed,
            gui_bytes(g_cache_rep.freed_bytes).c_str()).c_str());
    else
        cache_sum->copy_label(gui_fmt("Preview: %d file(s), about %s would be deleted.",
            g_cache_rep.files_found, gui_bytes(g_cache_rep.freed_bytes).c_str()).c_str());
    cache_sum->redraw();
    gui_set_status(g_cache_rep.files_deleted > 0 ? "Cache cleaning finished."
                                                 : "Cache analysis finished.");
}

static void cache_analyze_cb(Fl_Widget*, void*) {
    cache_apply_opts();
    CacheJob* j = new CacheJob;
    j->clean = false;
    if (!gui_job_run("cache analysis", cache_job_fn, j, cache_job_done, 0))
        delete j;
}

static void cache_clean_cb(Fl_Widget*, void*) {
    if (g_cache_have && g_cache_rep.files_found > 0) {
        if (!gui_confirm("Delete %d file(s) and free about %s?\n\n"
                         "The files listed in the preview are removed permanently.",
                         g_cache_rep.files_found,
                         gui_bytes(g_cache_rep.freed_bytes).c_str()))
            return;
    } else {
        if (!gui_confirm("Delete cache/temp files matching the options above?\n\n"
                         "Run \"Analyze\" first to preview what would be deleted."))
            return;
    }
    cache_apply_opts();
    CacheJob* j = new CacheJob;
    j->clean = true;
    if (!gui_job_run("cache cleaning", cache_job_fn, j, cache_job_done, 0))
        delete j;
}

static void build_cache_tab(Fl_Group* tab) {
    tab->begin();

    Fl_Box* l = new Fl_Box(12, 8, 500, 20, "Sources (nothing is deleted until you press Clean):");
    l->box(FL_FLAT_BOX); l->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    ck_ie    = new Fl_Check_Button(12, 32, 240, 22, "Internet Explorer cache");
    ck_utemp = new Fl_Check_Button(260, 32, 240, 22, "User temp files");
    ck_wtemp = new Fl_Check_Button(12, 56, 240, 22, "Windows temp files");
    ck_thumb = new Fl_Check_Button(260, 56, 240, 22, "Thumbnail cache");

    Fl_Box* l2 = new Fl_Box(12, 84, 240, 20, "Only delete files older than (days):");
    l2->box(FL_FLAT_BOX); l2->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    cache_age = new Fl_Value_Input(260, 82, 70, 22);
    cache_age->minimum(0);
    cache_age->maximum(3650);
    cache_age->value(1);

    Fl_Box* l3 = new Fl_Box(12, 112, 400, 20, "Extra directories:");
    l3->box(FL_FLAT_BOX); l3->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    cache_extra_browser = new Fl_Browser(12, 134, 480, 90);
    Fl_Button* b_add = new Fl_Button(500, 134, 110, 24, "Add...");
    b_add->callback(cache_add_dir_cb);
    Fl_Button* b_rm = new Fl_Button(500, 162, 110, 24, "Remove");
    b_rm->callback(cache_rm_dir_cb);

    Fl_Button* b_analyze = new Fl_Button(12, 234, 150, 28, "Analyze (preview)");
    b_analyze->callback(cache_analyze_cb);
    Fl_Button* b_clean = new Fl_Button(170, 234, 150, 28, "Clean...");
    b_clean->callback(cache_clean_cb);

    cache_sum = new Fl_Box(12, 270, 600, 20, "Run Analyze to preview.");
    cache_sum->box(FL_FLAT_BOX);
    cache_sum->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    cache_prev = new Fl_Browser(12, 294, 600, 210);

    Fl_Box* note = new Fl_Box(624, 32, 316, 470,
        "The cache cleaner never touches documents,\n"
        "program files or the registry.\n"
        "\n"
        "Analyze only lists what WOULD be deleted.\n"
        "Clean asks for confirmation and then removes\n"
        "the files for real.\n"
        "\n"
        "Extra directories are validated by the engine;\n"
        "sensitive system paths are rejected.");
    note->box(FL_FLAT_BOX);
    note->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE | FL_ALIGN_TOP);
    note->labelsize(11);

    tab->end();
    cache_extra_refresh();
}

/* ------------------------------------------------------------------ */
/* tab 2: PUP scanner                                                  */
/* ------------------------------------------------------------------ */

static Fl_Browser* pup_browser = 0;
static Fl_Box* pup_sum = 0;
static Fl_Value_Input* pup_thr = 0;
static Fl_Check_Button* pup_c_startup = 0;
static Fl_Check_Button* pup_c_installed = 0;
static Fl_Check_Button* pup_c_browser = 0;
static Fl_Check_Button* pup_c_sched = 0;
static Fl_Check_Button* pup_c_files = 0;
static PupScanReport g_pup;

static void pup_scope_cb(Fl_Widget* w, void* v) {
    *(bool*)v = (((Fl_Check_Button*)w)->value() != 0);
}

static void pup_job_fn(void*) {
    g_pup = g_eng->pup_scanner().scan();
}

static void pup_job_done(void*) {
    pup_browser->clear();
    int n = 0;
    for (size_t i = 0; i < g_pup.findings.size(); i++) {
        const PupFinding& f = g_pup.findings[i];
        std::string loc = f.location;
        if (loc.size() > 60) loc = "..." + loc.substr(loc.size() - 57);
        std::string line = gui_fmt("%-16s  %3d%%  %s  %s%s",
            f.kind.c_str(), f.confidence, loc.c_str(),
            f.evidence.c_str(),
            f.auto_start ? "  [autostart]" : "");
        pup_browser->add(line.c_str());
        n++;
    }
    if (n == 0) pup_browser->add("(no potentially unwanted programs found)");
    pup_sum->copy_label(gui_fmt(
        "%d finding(s) - %d dirs, %d files, %d registry entries scanned.  "
        "PUPs are REVIEW material; nothing is removed automatically.",
        n, g_pup.dirs_scanned, g_pup.files_scanned,
        g_pup.registry_entries_scanned).c_str());
    pup_sum->redraw();
    gui_set_status(gui_fmt("PUP scan finished: %d finding(s).", n).c_str());
}

static void pup_scan_cb(Fl_Widget*, void*) {
    /* options applied on the UI thread; the worker only scans */
    AppState& st = g_eng->state();
    PupScanner& pup = g_eng->pup_scanner();
    pup.set_threshold((int)pup_thr->value());
    pup.set_scan_startup(st.pup_scan_startup);
    pup.set_scan_installed(st.pup_scan_installed);
    pup.set_scan_browser(st.pup_scan_browser);
    pup.set_scan_scheduled_tasks(st.pup_scan_scheduled);
    pup.set_scan_files(st.pup_scan_files);
    if (!gui_job_run("PUP scan", pup_job_fn, 0, pup_job_done, 0))
        fl_alert("Another task is already running.");
}

static void build_pup_tab(Fl_Group* tab) {
    tab->begin();

    Fl_Button* b_scan = new Fl_Button(12, 10, 160, 28, "Scan for PUPs");
    b_scan->callback(pup_scan_cb);

    Fl_Box* thr_lab = new Fl_Box(184, 14, 120, 20, "Min confidence:");
    thr_lab->box(FL_FLAT_BOX);
    thr_lab->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    pup_thr = new Fl_Value_Input(306, 12, 60, 24);
    pup_thr->minimum(0);
    pup_thr->maximum(100);
    pup_thr->value(g_eng->pup_scanner().threshold());

    pup_sum = new Fl_Box(380, 14, 548, 20,
        "Scans install locations, autostart entries and the registry for adware/toolbars/PUPs.");
    pup_sum->box(FL_FLAT_BOX);
    pup_sum->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    /* scan scope (persisted in the settings file) */
    Fl_Box* scope_lab = new Fl_Box(12, 42, 70, 20, "Scope:");
    scope_lab->box(FL_FLAT_BOX);
    scope_lab->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    AppState& st = g_eng->state();
    pup_c_startup = new Fl_Check_Button(86, 40, 140, 22, "Startup entries");
    pup_c_installed = new Fl_Check_Button(230, 40, 160, 22, "Installed programs");
    pup_c_browser = new Fl_Check_Button(394, 40, 150, 22, "Browser settings");
    pup_c_sched = new Fl_Check_Button(548, 40, 150, 22, "Scheduled tasks");
    pup_c_files = new Fl_Check_Button(702, 40, 130, 22, "File names");
    pup_c_startup->callback(pup_scope_cb,   &st.pup_scan_startup);
    pup_c_installed->callback(pup_scope_cb, &st.pup_scan_installed);
    pup_c_browser->callback(pup_scope_cb,   &st.pup_scan_browser);
    pup_c_sched->callback(pup_scope_cb,     &st.pup_scan_scheduled);
    pup_c_files->callback(pup_scope_cb,     &st.pup_scan_files);
    pup_c_startup->value(st.pup_scan_startup ? 1 : 0);
    pup_c_installed->value(st.pup_scan_installed ? 1 : 0);
    pup_c_browser->value(st.pup_scan_browser ? 1 : 0);
    pup_c_sched->value(st.pup_scan_scheduled ? 1 : 0);
    pup_c_files->value(st.pup_scan_files ? 1 : 0);

    pup_browser = new Fl_Browser(12, 70, 916, 434);
    tab->end();
}

/* ------------------------------------------------------------------ */
/* tab 3: integrity checker                                            */
/* ------------------------------------------------------------------ */

static Fl_Browser* int_browser = 0;
static Fl_Box* int_sum = 0;
static Fl_Input* int_custom = 0;
static std::string g_int_custom;   /* "" = built-in default checklist */

static void integrity_job_fn(void*) {
    IntegrityChecker& ic = g_eng->integrity();
    if (!g_int_custom.empty()) {
        ic.run_check_custom(g_int_custom);   /* loads the list, then checks */
        return;
    }
    ic.load_default_checklist();
    ic.run_check();
}

static void integrity_job_done(void*) {
    IntegrityChecker& ic = g_eng->integrity();
    const std::vector<IntegrityResult>& res = ic.get_results();
    int_browser->clear();
    for (size_t i = 0; i < res.size(); i++) {
        const IntegrityResult& r = res[i];
        bool ok = r.exists && r.readable && r.is_correct_size;
        std::string line = gui_fmt("%-4s  %s", ok ? "PASS" : "FAIL", r.filepath.c_str());
        if (!ok) {
            if (!r.exists)          line += "  [missing]";
            else if (!r.readable)   line += "  [unreadable]";
            else if (!r.is_correct_size) line += "  [size changed]";
            else                    line += "  [hash mismatch]";
        }
        int_browser->add(line.c_str());
    }
    int_sum->copy_label(gui_fmt("Pass: %d   Fail: %d   Score: %.1f%%",
        ic.get_pass_count(), ic.get_fail_count(), ic.get_score()).c_str());
    int_sum->redraw();
    gui_set_status("Integrity check finished.");
}

static void integrity_run_cb(Fl_Widget*, void*) {
    if (!gui_job_run("integrity check", integrity_job_fn, 0, integrity_job_done, 0))
        fl_alert("Another task is already running.");
}

static void integrity_stop_cb(Fl_Widget*, void*) {
    g_eng->integrity().stop_check();
    gui_set_status("Integrity check stop requested.");
}

static void integrity_load_cb(Fl_Widget*, void*) {
    std::string p = gui_pick_file("Choose an integrity checklist file", "*.conf *.txt *");
    if (p.empty()) return;
    if (!g_eng->integrity().load_custom_checklist(p)) {
        fl_alert("Could not read that checklist file.");
        return;
    }
    g_int_custom = p;
    if (int_custom) int_custom->value(gui_dup(p));
    gui_set_status(gui_fmt("Custom checklist loaded: %s", p.c_str()).c_str());
}

static void integrity_save_cb(Fl_Widget*, void*) {
    std::string p = gui_pick_file("Save the current checklist as", "*.conf");
    if (p.empty()) return;
    if (g_eng->integrity().save_checklist(p))
        gui_set_status(gui_fmt("Checklist saved to %s", p.c_str()).c_str());
    else
        fl_alert("Saving the checklist failed.");
}

static void int_custom_cb(Fl_Widget*, void*) {
    /* typing a path in the box selects it as the custom checklist */
    g_int_custom = int_custom->value() ? int_custom->value() : "";
}

static void build_integrity_tab(Fl_Group* tab) {
    tab->begin();

    Fl_Button* b_run = new Fl_Button(12, 10, 200, 28, "Run integrity check");
    b_run->callback(integrity_run_cb);
    Fl_Button* b_stop = new Fl_Button(220, 10, 110, 28, "Stop");
    b_stop->callback(integrity_stop_cb);

    int_sum = new Fl_Box(342, 14, 586, 20, "Verifies critical system files against expected sizes/hashes.");
    int_sum->box(FL_FLAT_BOX);
    int_sum->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    Fl_Box* cl_lab = new Fl_Box(12, 46, 80, 20, "Checklist:");
    cl_lab->box(FL_FLAT_BOX);
    cl_lab->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    int_custom = new Fl_Input(94, 44, 560, 24);
    int_custom->callback(int_custom_cb);
    Fl_Button* b_load = new Fl_Button(662, 44, 110, 24, "Load...");
    b_load->callback(integrity_load_cb);
    Fl_Button* b_save = new Fl_Button(780, 44, 110, 24, "Save...");
    b_save->callback(integrity_save_cb);

    int_browser = new Fl_Browser(12, 76, 916, 428);
    tab->end();
}

/* ------------------------------------------------------------------ */
/* tab 4: system-directory watchdog                                    */
/* ------------------------------------------------------------------ */

static std::vector<std::string> g_wd_extra;
static Fl_Browser* wd_dirs = 0;
static Fl_Check_Button* wd_procs = 0;
static Fl_Value_Input* wd_interval = 0;
static Fl_Browser* wd_events = 0;
static Fl_Box* wd_status = 0;

static void wd_dirs_refresh() {
    wd_dirs->clear();
    for (size_t i = 0; i < g_wd_extra.size(); i++)
        wd_dirs->add(g_wd_extra[i].c_str());
}

static void wd_add_cb(Fl_Widget*, void*) {
    std::string d = gui_pick_dir("Choose a directory for the watchdog to watch");
    if (d.empty()) return;
    g_wd_extra.push_back(d);
    wd_dirs_refresh();
}

static void wd_rm_cb(Fl_Widget*, void*) {
    int line = wd_dirs->value();
    if (line < 1 || line > (int)g_wd_extra.size()) return;
    g_wd_extra.erase(g_wd_extra.begin() + (line - 1));
    wd_dirs_refresh();
}

static void wd_start_cb(Fl_Widget*, void*) {
    SysDirMonitorConfig cfg;
    cfg.extra_dirs = g_wd_extra;
    cfg.watch_processes = wd_procs->value() != 0;
    cfg.poll_interval_ms = (int)wd_interval->value();
    if (!g_eng->sysdir_monitor().start(cfg)) {
        fl_alert("Watchdog could not start (already running, or no directories "
                 "to watch).\nAdd at least one system directory or extra dir.");
        return;
    }
    gui_set_status("System-directory watchdog started.");
    wd_status->copy_label("RUNNING");
    wd_status->color(FL_GREEN);
    wd_status->redraw();
}

static void wd_stop_cb(Fl_Widget*, void*) {
    g_eng->sysdir_monitor().stop();
    gui_set_status("System-directory watchdog stopped.");
    wd_status->copy_label("STOPPED");
    wd_status->color(FL_RED);
    wd_status->redraw();
}

static std::string wd_fmt_time(long long ts) {
    time_t t = (time_t)ts;
    struct tm* lt = localtime(&t);
    char buf[32];
    if (lt) strftime(buf, sizeof(buf), "%m-%d %H:%M:%S", lt);
    else    snprintf(buf, sizeof(buf), "%lld", ts);
    return std::string(buf);
}

void gui_drain_watchdog() {
    if (!wd_events) return;
    std::vector<SysDirEvent> ev = g_eng->sysdir_monitor().take_events();
    for (size_t i = 0; i < ev.size(); i++) {
        const SysDirEvent& e = ev[i];
        std::string line = gui_fmt("[sev %d] %s  %s  %s  %s%s",
            e.severity,
            wd_fmt_time(e.timestamp).c_str(),
            e.action.c_str(),
            e.path.c_str(),
            e.process_name.empty() ? "" : gui_fmt("(%s) ", e.process_name.c_str()).c_str(),
            e.detail.c_str());
        wd_events->add(line.c_str());
    }
}

static void build_watchdog_tab(Fl_Group* tab) {
    tab->begin();

    Fl_Box* l = new Fl_Box(12, 8, 400, 20, "Extra directories to watch:");
    l->box(FL_FLAT_BOX); l->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    wd_dirs = new Fl_Browser(12, 30, 440, 90);
    Fl_Button* b_add = new Fl_Button(460, 30, 110, 24, "Add...");
    b_add->callback(wd_add_cb);
    Fl_Button* b_rm = new Fl_Button(460, 58, 110, 24, "Remove");
    b_rm->callback(wd_rm_cb);

    wd_procs = new Fl_Check_Button(12, 128, 300, 22, "Watch process starts (suspicious images)");
    wd_procs->value(1);

    Fl_Box* l2 = new Fl_Box(320, 130, 180, 20, "Poll interval (ms):");
    l2->box(FL_FLAT_BOX); l2->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    wd_interval = new Fl_Value_Input(500, 128, 80, 22);
    wd_interval->minimum(250);
    wd_interval->maximum(60000);
    wd_interval->value(2000);

    wd_status = new Fl_Box(600, 128, 120, 22, "STOPPED");
    wd_status->box(FL_FLAT_BOX);
    wd_status->color(FL_RED);
    wd_status->align(FL_ALIGN_CENTER | FL_ALIGN_INSIDE);

    Fl_Button* b_start = new Fl_Button(730, 126, 100, 26, "Start");
    b_start->callback(wd_start_cb);
    Fl_Button* b_stop = new Fl_Button(838, 126, 90, 26, "Stop");
    b_stop->callback(wd_stop_cb);

    Fl_Box* l3 = new Fl_Box(12, 158, 500, 20, "Events (new/modified/deleted files in system dirs, suspicious processes):");
    l3->box(FL_FLAT_BOX); l3->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    wd_events = new Fl_Browser(12, 180, 916, 322);

    tab->end();
    wd_dirs_refresh();
}

/* ------------------------------------------------------------------ */
/* tab 5: cleaners (temp / metadata / activity)                        */
/* ------------------------------------------------------------------ */

static Fl_Browser* temp_browser = 0;
static Fl_Box* temp_sum = 0;
static Fl_Value_Input* temp_age = 0;
static Fl_Input* meta_path = 0;
static Fl_Light_Button* meta_dry = 0;
static Fl_Box* clean_report = 0;

static void set_report(const std::string& s) {
    if (!clean_report) return;
    clean_report->copy_label(s.c_str());
    clean_report->redraw();
}

/* --- temp cleaner --- */

static void temp_preview_cb(Fl_Widget*, void*) {
    TempCleaner& tc = g_eng->temp_cleaner();
    tc.set_min_age_seconds((long long)temp_age->value());
    std::vector<std::string> files = tc.get_temp_files();
    temp_browser->clear();
    for (size_t i = 0; i < files.size(); i++)
        temp_browser->add(files[i].c_str());
    std::string s = gui_fmt("%d file(s) in preview.", (int)files.size());
    if (tc.preview_truncated()) s += "  (list truncated - more files exist)";
    temp_sum->copy_label(s.c_str());
    temp_sum->redraw();
}

struct TempCleanJob { long long age_seconds; };
static long long g_temp_deleted = 0;
static std::string g_temp_report;

static void temp_clean_job_fn(void* v) {
    TempCleanJob* j = (TempCleanJob*)v;
    TempCleaner& tc = g_eng->temp_cleaner();
    tc.set_min_age_seconds(j->age_seconds);
    g_temp_deleted = tc.clean_temp_files();
    g_temp_report = tc.get_last_report();
    delete j;
}

static void temp_clean_job_done(void*) {
    set_report(gui_fmt("Temp cleaning: %d file(s) deleted.\n\n%s",
        (int)g_temp_deleted, g_temp_report.c_str()).c_str());
    gui_set_status("Temp cleaning finished.");
}

static void temp_clean_cb(Fl_Widget*, void*) {
    long long age = (long long)temp_age->value();
    if (!gui_confirm("Delete temp files older than %lld seconds?\n\n"
                     "This removes files permanently.", age))
        return;
    TempCleanJob* j = new TempCleanJob;
    j->age_seconds = age;
    if (!gui_job_run("temp clean", temp_clean_job_fn, j, temp_clean_job_done, 0))
        delete j;
}

/* --- metadata wiper (dry-run by default) --- */

struct MetaJob { std::string path; bool dry; };
static MetadataResult g_meta_res;

static void meta_job_fn(void* v) {
    MetaJob* j = (MetaJob*)v;
    MetadataWiper& mw = g_eng->metadata_wiper();
    mw.set_dry_run(j->dry);
    g_meta_res = mw.wipe_file(j->path);
    delete j;
}

static void meta_job_done(void*) {
    set_report(gui_fmt("Metadata wipe (%s):\nFile: %s\n%s",
        g_meta_res.success ? (meta_dry && meta_dry->value() ? "dry-run" : "applied")
                           : "failed",
        g_meta_res.filepath.c_str(),
        g_meta_res.message.c_str()).c_str());
    gui_set_status(g_meta_res.success ? "Metadata wipe finished."
                                      : "Metadata wipe failed.");
}

static void meta_browse_cb(Fl_Widget*, void*) {
    std::string p = gui_pick_file("Choose a file to wipe metadata from", "*");
    if (!p.empty() && meta_path) meta_path->value(gui_dup(p));
}

static void meta_wipe_cb(Fl_Widget*, void*) {
    bool dry = meta_dry->value() != 0;
    std::string p = meta_path->value() ? meta_path->value() : "";
    if (p.empty()) {
        fl_alert("Choose a file first.");
        return;
    }
    if (!dry && !gui_confirm("PERMANENTLY strip metadata (EXIF/timestamps/etc.)\n"
                             "from:\n\n%s\n\nContinue?", p.c_str()))
        return;
    MetaJob* j = new MetaJob;
    j->path = p;
    j->dry = dry;
    if (!gui_job_run("metadata wipe", meta_job_fn, j, meta_job_done, 0))
        delete j;
}

/* --- activity wiper --- */

struct ActJob { int kind; };  /* 0 recent docs, 1 prefetch, 2 history, 3 all */
static std::string g_act_report;

static void act_job_fn(void* v) {
    ActJob* j = (ActJob*)v;
    ActivityWiper& aw = g_eng->activity_wiper();
    switch (j->kind) {
        case 0:  aw.clear_recent_documents();  break;
        case 1:  aw.clear_prefetch();          break;
        case 2:  aw.clear_windows_history();   break;
        default: aw.clear_all();               break;
    }
    g_act_report = aw.get_last_report();
    delete j;
}

static void act_job_done(void*) {
    set_report(("Activity wipe report:\n" + g_act_report).c_str());
    gui_set_status("Activity wipe finished.");
}

static void act_run(int kind, const char* what) {
    if (!gui_confirm("Delete %s?\n\nThis cannot be undone.", what))
        return;
    ActJob* j = new ActJob;
    j->kind = kind;
    if (!gui_job_run("activity wipe", act_job_fn, j, act_job_done, 0))
        delete j;
}

static void act_recent_cb(Fl_Widget*, void*)  { act_run(0, "the Recent Documents list"); }
static void act_prefetch_cb(Fl_Widget*, void*) { act_run(1, "the Prefetch cache"); }
static void act_history_cb(Fl_Widget*, void*) { act_run(2, "Windows history (run history, user assists)"); }
static void act_all_cb(Fl_Widget*, void*)     { act_run(3, "ALL activity traces (recent docs, prefetch, history)"); }

static void build_cleaners_tab(Fl_Group* tab) {
    tab->begin();

    /* --- temp --- */
    Fl_Box* l1 = new Fl_Box(12, 6, 460, 20, "Temp files");
    l1->box(FL_FLAT_BOX);
    l1->labelfont(FL_HELVETICA_BOLD);
    l1->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    Fl_Box* l1a = new Fl_Box(12, 30, 220, 20, "Minimum age (seconds):");
    l1a->box(FL_FLAT_BOX); l1a->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    temp_age = new Fl_Value_Input(236, 28, 90, 22);
    temp_age->minimum(0);
    temp_age->maximum(30LL * 24 * 3600);
    temp_age->value(3600);

    Fl_Button* b_prev = new Fl_Button(336, 28, 100, 24, "Preview");
    b_prev->callback(temp_preview_cb);
    Fl_Button* b_clean = new Fl_Button(444, 28, 100, 24, "Clean...");
    b_clean->callback(temp_clean_cb);

    temp_sum = new Fl_Box(12, 56, 530, 18, "Preview lists temp files; Clean deletes them for real.");
    temp_sum->box(FL_FLAT_BOX);
    temp_sum->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    temp_sum->labelsize(11);

    temp_browser = new Fl_Browser(12, 78, 532, 150);

    /* --- metadata --- */
    Fl_Box* l2 = new Fl_Box(12, 236, 460, 20, "Metadata wiper (EXIF / timestamps)") ;
    l2->box(FL_FLAT_BOX);
    l2->labelfont(FL_HELVETICA_BOLD);
    l2->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    meta_path = new Fl_Input(12, 260, 400, 24);
    Fl_Button* b_mb = new Fl_Button(420, 260, 90, 24, "Browse...");
    b_mb->callback(meta_browse_cb);

    meta_dry = new Fl_Light_Button(12, 290, 200, 26, "Dry-run (report only)");
    meta_dry->value(1);   /* SAFE default */

    Fl_Button* b_wipe = new Fl_Button(220, 290, 160, 26, "Wipe metadata...");
    b_wipe->callback(meta_wipe_cb);

    /* --- activity --- */
    Fl_Box* l3 = new Fl_Box(12, 324, 460, 20, "Activity traces");
    l3->box(FL_FLAT_BOX);
    l3->labelfont(FL_HELVETICA_BOLD);
    l3->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    Fl_Button* b_recent = new Fl_Button(12, 348, 170, 26, "Recent documents...");
    b_recent->callback(act_recent_cb);
    Fl_Button* b_prefetch = new Fl_Button(190, 348, 150, 26, "Prefetch...");
    b_prefetch->callback(act_prefetch_cb);
    Fl_Button* b_hist = new Fl_Button(348, 348, 196, 26, "Windows history...");
    b_hist->callback(act_history_cb);
    Fl_Button* b_all = new Fl_Button(12, 380, 170, 26, "Clear EVERYTHING...");
    b_all->callback(act_all_cb);

    /* --- report --- */
    Fl_Box* l4 = new Fl_Box(556, 6, 380, 20, "Last report");
    l4->box(FL_FLAT_BOX);
    l4->labelfont(FL_HELVETICA_BOLD);
    l4->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    clean_report = new Fl_Box(556, 30, 372, 470, "No action taken yet.");
    clean_report->box(FL_UP_BOX);
    clean_report->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE | FL_ALIGN_TOP);
    clean_report->labelsize(11);

    tab->end();
}

/* ------------------------------------------------------------------ */
/* tab 6: rootkit scanner                                              */
/* ------------------------------------------------------------------ */

static Fl_Browser* rk_browser = 0;
static Fl_Box* rk_sum = 0;
static std::vector<RootkitScanner::RootkitResult> g_rk;

static void rootkit_job_fn(void*) {
    g_rk = g_eng->rootkit_scanner().scan();
}

static void rootkit_job_done(void*) {
    rk_browser->clear();
    int detected = 0;
    for (size_t i = 0; i < g_rk.size(); i++) {
        const RootkitScanner::RootkitResult& r = g_rk[i];
        if (!r.detected) continue;
        detected++;
        std::string line = gui_fmt("[DETECTED sev %d]  %s  -  %s",
            r.severity, r.name.c_str(), r.description.c_str());
        rk_browser->add(line.c_str());
    }
    if (detected == 0) rk_browser->add("(no rootkit indicators detected)");
    rk_sum->copy_label(gui_fmt("%d of %d check(s) detected.", detected, (int)g_rk.size()).c_str());
    rk_sum->redraw();
    gui_set_status(gui_fmt("Rootkit scan finished: %d detection(s).", detected).c_str());
}

static void rootkit_scan_cb(Fl_Widget*, void*) {
    if (!gui_job_run("rootkit scan", rootkit_job_fn, 0, rootkit_job_done, 0))
        fl_alert("Another task is already running.");
}

static void build_rootkit_tab(Fl_Group* tab) {
    tab->begin();
    Fl_Button* b_scan = new Fl_Button(12, 10, 180, 28, "Scan for rootkits");
    b_scan->callback(rootkit_scan_cb);
    rk_sum = new Fl_Box(204, 14, 736, 20,
        "Heuristic checks for hidden processes, API hooking and masked drivers.");
    rk_sum->box(FL_FLAT_BOX);
    rk_sum->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    rk_browser = new Fl_Browser(12, 46, 916, 458);
    tab->end();
}

/* ------------------------------------------------------------------ */
/* tab 7: telemetry                                                    */
/* ------------------------------------------------------------------ */

static Fl_Text_Buffer* tel_buf = 0;
static Fl_Box* tel_sum = 0;
static Fl_Value_Input* tel_ring = 0;
static Fl_Value_Input* tel_rotate = 0;

static void tel_ring_cb(Fl_Widget* w, void*) {
    g_eng->telemetry().set_max_events((int)((Fl_Value_Input*)w)->value());
}
static void tel_rotate_cb(Fl_Widget* w, void*) {
    g_eng->telemetry().set_max_file_events((int)((Fl_Value_Input*)w)->value());
}

static void tel_refresh(Fl_Widget* = 0, void* = 0) {
    if (!tel_buf) return;
    tel_buf->text(g_eng->telemetry().format_report().c_str());
    TelemetryCounters c = g_eng->telemetry().counters();
    tel_sum->copy_label(gui_fmt("Events recorded: %lld    Sessions: %lld    "
                                "Telemetry %s",
        c.total_events, c.sessions,
        g_eng->telemetry().enabled() ? "enabled" : "disabled").c_str());
    tel_sum->redraw();
}

static void tel_clear_cb(Fl_Widget*, void*) {
    if (!gui_confirm("Delete ALL recorded telemetry?\n\n"
                     "This cannot be undone."))
        return;
    g_eng->telemetry().clear();
    tel_refresh();
    gui_set_status("Telemetry cleared.");
}

static void tel_export_cb(Fl_Widget*, void*) {
    std::string p = gui_pick_file("Save telemetry report as", "*.txt");
    if (p.empty()) return;
    if (g_eng->telemetry().export_report(p))
        gui_set_status(gui_fmt("Report exported to %s", p.c_str()).c_str());
    else
        fl_alert("Export failed.");
}

static void build_telemetry_tab(Fl_Group* tab) {
    tab->begin();

    Fl_Button* b_refresh = new Fl_Button(12, 10, 110, 26, "Refresh");
    b_refresh->callback(tel_refresh);
    Fl_Button* b_export = new Fl_Button(130, 10, 130, 26, "Export...");
    b_export->callback(tel_export_cb);
    Fl_Button* b_clear = new Fl_Button(268, 10, 130, 26, "Clear...");
    b_clear->callback(tel_clear_cb);

    tel_sum = new Fl_Box(410, 12, 530, 20, "");
    tel_sum->box(FL_FLAT_BOX);
    tel_sum->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    Fl_Box* ring_lab = new Fl_Box(12, 44, 140, 20, "In-memory events:");
    ring_lab->box(FL_FLAT_BOX);
    ring_lab->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    tel_ring = new Fl_Value_Input(154, 42, 70, 22);
    tel_ring->minimum(50);
    tel_ring->maximum(100000);
    tel_ring->value(g_eng->telemetry().max_events());
    tel_ring->callback(tel_ring_cb);

    Fl_Box* rot_lab = new Fl_Box(236, 44, 200, 20, "Rotate log after (lines):");
    rot_lab->box(FL_FLAT_BOX);
    rot_lab->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    tel_rotate = new Fl_Value_Input(438, 42, 80, 22);
    tel_rotate->minimum(100);
    tel_rotate->maximum(1000000);
    tel_rotate->value(g_eng->telemetry().max_file_events());
    tel_rotate->callback(tel_rotate_cb);

    Fl_Box* tel_hint = new Fl_Box(530, 44, 410, 20,
        "Applied immediately. Telemetry stays on this machine.");
    tel_hint->box(FL_FLAT_BOX);
    tel_hint->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    tel_buf = new Fl_Text_Buffer();
    Fl_Text_Display* d = new Fl_Text_Display(12, 72, 916, 430);
    d->buffer(tel_buf);
    d->textfont(FL_COURIER);
    d->textsize(11);

    tab->end();
    tel_refresh();
}

/* ------------------------------------------------------------------ */
/* tab 8: hardening survey                                             */
/* ------------------------------------------------------------------ */

static std::vector<Fl_Check_Button*> hard_checks;
static HardeningReport g_hard_rep;
static bool g_hard_have = false;
static Fl_Browser* hard_services = 0;
static Fl_Browser* hard_ports = 0;
static Fl_Box* hard_sum = 0;
static Fl_Box* hard_apply_out = 0;
static Fl_Scroll* hard_scroll = 0;

static void hard_toggle_cb(Fl_Widget* w, void* v) {
    int idx = *(int*)v;
    const std::vector<SurveyQuestion>& qs = HardeningSurvey::questions();
    if (idx < 0 || idx >= (int)qs.size()) return;
    g_eng->survey().set_answer(qs[idx].id, ((Fl_Check_Button*)w)->value() != 0);
}

static void hard_load_answers() {
    const std::vector<SurveyQuestion>& qs = HardeningSurvey::questions();
    for (size_t i = 0; i < qs.size(); i++) {
        bool use = true;               /* unanswered => keep the service */
        g_eng->survey().get_answer(qs[i].id, use);
        hard_checks[i]->value(use ? 1 : 0);
    }
}

static void hard_save_cb(Fl_Widget*, void*) {
    if (g_eng->survey().save_answers(gui_hardening_path()))
        gui_set_status(gui_fmt("Hardening answers saved to %s", gui_hardening_path()).c_str());
    else
        fl_alert("Could not save hardening answers.");
}

static void hard_report_cb(Fl_Widget*, void*) {
    g_hard_rep = g_eng->hardening_report();
    g_hard_have = true;

    hard_services->clear();
    for (size_t i = 0; i < g_hard_rep.services.size(); i++) {
        const ServiceRecommendation& s = g_hard_rep.services[i];
        std::string line = gui_fmt("%-8s  %-20s  %-30s  %s",
            s.is_critical ? "CRITICAL" : (s.disable ? "disable" : "keep"),
            s.service_name.c_str(),
            s.display_name.c_str(),
            s.why.c_str());
        hard_services->add(line.c_str());
    }
    if (g_hard_rep.services.empty())
        hard_services->add("(no services would be disabled)");

    hard_ports->clear();
    for (size_t i = 0; i < g_hard_rep.ports_to_block.size(); i++) {
        const PortRule& p = g_hard_rep.ports_to_block[i];
        hard_ports->add(gui_fmt("%u  %s", (unsigned)p.port,
                                p.name.empty() ? "" : p.name.c_str()).c_str());
    }
    if (g_hard_rep.ports_to_block.empty())
        hard_ports->add("(no ports would be blocked)");

    hard_sum->copy_label(gui_fmt("Answers: %d/%d    Requires admin to apply: %s",
        g_hard_rep.questions_answered, g_hard_rep.questions_total,
        g_hard_rep.requires_admin ? "yes" : "no").c_str());
    hard_sum->redraw();
    hard_apply_out->copy_label("");
    gui_set_status("Hardening report built (no changes made).");
}

static void hard_apply_dry_cb(Fl_Widget*, void*) {
    if (!g_hard_have) {
        fl_alert("Build the report first (press \"Build report\").");
        return;
    }
    ApplyResult r = g_eng->hardening_apply(g_hard_rep, true);
    hard_apply_out->copy_label(gui_fmt(
        "DRY RUN - nothing was changed.\n"
        "Would disable %d service(s), would block %d port(s), %d failure(s).",
        r.services_would_disable, r.ports_would_block, r.failures).c_str());
    hard_apply_out->redraw();
    gui_set_status("Hardening dry-run completed.");
}

struct HardApplyJob { bool real; };

static ApplyResult g_hard_apply_res;

static void hard_apply_job_fn(void*) {
    g_hard_apply_res = g_eng->hardening_apply(g_hard_rep, false);
}

static void hard_apply_job_done(void*) {
    const ApplyResult& r = g_hard_apply_res;
    std::string out = gui_fmt(
        "APPLIED: %d service(s) disabled, %d port(s) blocked, %d failure(s).",
        r.services_disabled, r.ports_blocked, r.failures);
    if (r.requires_admin)
        out += "\nAdministrator rights are required for the remaining changes.";
    for (size_t i = 0; i < r.errors.size() && i < 6; i++)
        out += gui_fmt("\n- %s", r.errors[i].c_str()).c_str();
    hard_apply_out->copy_label(out.c_str());
    hard_apply_out->redraw();
    gui_set_status("Hardening applied.");
}

static void hard_apply_real_cb(Fl_Widget*, void*) {
    if (!g_hard_have) {
        fl_alert("Build the report first (press \"Build report\").");
        return;
    }
    if (!gui_confirm("APPLY the hardening plan for real?\n\n"
                     "%d service(s) would be disabled and %d port(s) blocked.\n"
                     "Critical system services are never touched.\n"
                     "Some changes may need administrator rights.",
                     (int)g_hard_rep.services.size(),
                     (int)g_hard_rep.ports_to_block.size()))
        return;
    if (!gui_job_run("hardening apply", hard_apply_job_fn, 0, hard_apply_job_done, 0))
        fl_alert("Another task is already running.");
}

static void build_hardening_tab(Fl_Group* tab) {
    tab->begin();

    Fl_Box* l = new Fl_Box(12, 6, 700, 20,
        "Answer the questions below; \"unchecked\" means \"I do NOT use this\" - "
        "those services/ports get disabled when you apply.");
    l->box(FL_FLAT_BOX); l->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE); l->labelsize(11);

    hard_scroll = new Fl_Scroll(12, 30, 470, 380);
    hard_scroll->type(Fl_Scroll::VERTICAL);
    hard_scroll->begin();
    const std::vector<SurveyQuestion>& qs = HardeningSurvey::questions();
    hard_checks.resize(qs.size());
    int y = 4;
    for (size_t i = 0; i < qs.size(); i++) {
        int* idx = new int((int)i);
        hard_checks[i] = new Fl_Check_Button(4, y, 450, 40, gui_dup(qs[i].question));
        hard_checks[i]->user_data(idx);
        hard_checks[i]->callback(hard_toggle_cb);
        y += 42;
    }
    hard_scroll->end();

    Fl_Button* b_save = new Fl_Button(12, 418, 150, 26, "Save answers");
    b_save->callback(hard_save_cb);
    Fl_Button* b_report = new Fl_Button(170, 418, 150, 26, "Build report");
    b_report->callback(hard_report_cb);
    Fl_Button* b_dry = new Fl_Button(328, 418, 154, 26, "Dry-run apply");
    b_dry->callback(hard_apply_dry_cb);

    hard_sum = new Fl_Box(494, 34, 434, 20, "");
    hard_sum->box(FL_FLAT_BOX);
    hard_sum->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    Fl_Box* l2 = new Fl_Box(494, 58, 434, 18, "Services:");
    l2->box(FL_FLAT_BOX); l2->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    hard_services = new Fl_Browser(494, 78, 434, 130);

    Fl_Box* l3 = new Fl_Box(494, 212, 434, 18, "Ports to block:");
    l3->box(FL_FLAT_BOX); l3->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    hard_ports = new Fl_Browser(494, 232, 434, 80);

    Fl_Button* b_real = new Fl_Button(494, 318, 200, 28, "Apply for real...");
    b_real->callback(hard_apply_real_cb);

    hard_apply_out = new Fl_Box(494, 352, 434, 58, "");
    hard_apply_out->box(FL_UP_BOX);
    hard_apply_out->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE | FL_ALIGN_TOP);
    hard_apply_out->labelsize(11);

    tab->end();
    hard_load_answers();
}

/* ------------------------------------------------------------------ */
/* page assembly                                                       */
/* ------------------------------------------------------------------ */

static Fl_Tabs* tools_tabs = 0;

void gui_build_tools(Fl_Group* g) {
    g->begin();

    Fl_Box* title = new Fl_Box(12, 4, 900, 22, "Tools");
    title->box(FL_FLAT_BOX);
    title->labelfont(FL_HELVETICA_BOLD);
    title->labelsize(14);
    title->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    tools_tabs = new Fl_Tabs(12, 30, 940, 532);
    tools_tabs->begin();

    Fl_Group* t_cache = new Fl_Group(0, 24, 940, 508, "Cache");
    build_cache_tab(t_cache);

    Fl_Group* t_pup = new Fl_Group(0, 24, 940, 508, "PUP");
    build_pup_tab(t_pup);

    Fl_Group* t_int = new Fl_Group(0, 24, 940, 508, "Integrity");
    build_integrity_tab(t_int);

    Fl_Group* t_wd = new Fl_Group(0, 24, 940, 508, "Watchdog");
    build_watchdog_tab(t_wd);

    Fl_Group* t_cl = new Fl_Group(0, 24, 940, 508, "Cleaners");
    build_cleaners_tab(t_cl);

    Fl_Group* t_rk = new Fl_Group(0, 24, 940, 508, "Rootkit");
    build_rootkit_tab(t_rk);

    Fl_Group* t_tel = new Fl_Group(0, 24, 940, 508, "Telemetry");
    build_telemetry_tab(t_tel);

    Fl_Group* t_hard = new Fl_Group(0, 24, 940, 508, "Hardening");
    build_hardening_tab(t_hard);

    tools_tabs->end();
    g->end();
}