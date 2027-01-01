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
/* design-tree binding helpers (local)                                  */
/* ------------------------------------------------------------------ */

/* First Fl_Box under `root` whose label contains `sub`, else 0.
   Used for the summary boxes whose design-time text is refreshed at runtime. */
static Fl_Box* find_box_by_substr(Fl_Widget* root, const char* sub) {
    if (!root || !sub) return 0;
    std::vector<Fl_Box*> boxes = gui_all<Fl_Box>(root);
    for (size_t i = 0; i < boxes.size(); i++) {
        const char* l = boxes[i]->label();
        if (l && strstr(l, sub)) return boxes[i];
    }
    return 0;
}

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
    if (!tab) return;

    ck_ie    = gui_bind<Fl_Check_Button>(tab, "Internet Explorer cache");
    ck_utemp = gui_bind<Fl_Check_Button>(tab, "User temp files");
    ck_wtemp = gui_bind<Fl_Check_Button>(tab, "Windows temp files");
    ck_thumb = gui_bind<Fl_Check_Button>(tab, "Thumbnail cache");

    cache_age = gui_first<Fl_Value_Input>(tab);
    if (cache_age) {
        cache_age->minimum(0);
        cache_age->maximum(3650);
        cache_age->value(1);
    } else {
        fprintf(stderr, "sentinelxp-gui: Cache min-age input not found - it will be inert\n");
    }

    std::vector<Fl_Browser*> browsers = gui_all<Fl_Browser>(tab);
    if (browsers.size() > 0)      cache_extra_browser = browsers[0];
    else fprintf(stderr, "sentinelxp-gui: Cache extra-directories browser not found - it will be inert\n");
    if (browsers.size() > 1)      cache_prev = browsers[1];
    else fprintf(stderr, "sentinelxp-gui: Cache preview browser not found - it will be inert\n");

    Fl_Button* b_add = gui_bind<Fl_Button>(tab, "Add...");
    if (b_add) b_add->callback(cache_add_dir_cb);
    Fl_Button* b_rm = gui_bind<Fl_Button>(tab, "Remove");
    if (b_rm) b_rm->callback(cache_rm_dir_cb);

    Fl_Button* b_analyze = gui_bind<Fl_Button>(tab, "Analyze (preview)");
    if (b_analyze) b_analyze->callback(cache_analyze_cb);
    Fl_Button* b_clean = gui_bind<Fl_Button>(tab, "Clean...");
    if (b_clean) b_clean->callback(cache_clean_cb);

    cache_sum = find_box_by_substr(tab, "Run Analyze to preview");
    if (!cache_sum)
        fprintf(stderr, "sentinelxp-gui: Cache summary box not found - it will be inert\n");

    if (cache_extra_browser) cache_extra_refresh();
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
    if (!tab) return;

    Fl_Button* b_scan = gui_bind<Fl_Button>(tab, "Scan for PUPs");
    if (b_scan) b_scan->callback(pup_scan_cb);

    pup_thr = gui_first<Fl_Value_Input>(tab);
    if (pup_thr) {
        pup_thr->minimum(0);
        pup_thr->maximum(100);
        pup_thr->value(g_eng->pup_scanner().threshold());
    } else {
        fprintf(stderr, "sentinelxp-gui: PUP confidence input not found - it will be inert\n");
    }

    pup_sum = find_box_by_substr(tab, "Scans install locations");
    if (!pup_sum)
        fprintf(stderr, "sentinelxp-gui: PUP summary box not found - it will be inert\n");

    /* scan scope (persisted in the settings file) */
    AppState& st = g_eng->state();
    pup_c_startup   = gui_bind<Fl_Check_Button>(tab, "Startup entries");
    pup_c_installed = gui_bind<Fl_Check_Button>(tab, "Installed programs");
    pup_c_browser   = gui_bind<Fl_Check_Button>(tab, "Browser settings");
    pup_c_sched     = gui_bind<Fl_Check_Button>(tab, "Scheduled tasks");
    pup_c_files     = gui_bind<Fl_Check_Button>(tab, "File names");
    if (pup_c_startup) {
        pup_c_startup->callback(pup_scope_cb, &st.pup_scan_startup);
        pup_c_startup->value(st.pup_scan_startup ? 1 : 0);
    }
    if (pup_c_installed) {
        pup_c_installed->callback(pup_scope_cb, &st.pup_scan_installed);
        pup_c_installed->value(st.pup_scan_installed ? 1 : 0);
    }
    if (pup_c_browser) {
        pup_c_browser->callback(pup_scope_cb, &st.pup_scan_browser);
        pup_c_browser->value(st.pup_scan_browser ? 1 : 0);
    }
    if (pup_c_sched) {
        pup_c_sched->callback(pup_scope_cb, &st.pup_scan_scheduled);
        pup_c_sched->value(st.pup_scan_scheduled ? 1 : 0);
    }
    if (pup_c_files) {
        pup_c_files->callback(pup_scope_cb, &st.pup_scan_files);
        pup_c_files->value(st.pup_scan_files ? 1 : 0);
    }

    pup_browser = gui_first<Fl_Browser>(tab);
    if (!pup_browser)
        fprintf(stderr, "sentinelxp-gui: PUP result browser not found - it will be inert\n");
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
    if (!tab) return;

    Fl_Button* b_run = gui_bind<Fl_Button>(tab, "Run integrity check");
    if (b_run) b_run->callback(integrity_run_cb);
    Fl_Button* b_stop = gui_bind<Fl_Button>(tab, "Stop");
    if (b_stop) b_stop->callback(integrity_stop_cb);

    int_sum = find_box_by_substr(tab, "Verifies critical system files");
    if (!int_sum)
        fprintf(stderr, "sentinelxp-gui: Integrity summary box not found - it will be inert\n");

    /* The Integrity tab has no Fl_Value_Input, so the first plain Fl_Input
       found depth-first is the checklist path box. */
    int_custom = gui_first<Fl_Input>(tab);
    if (int_custom) {
        int_custom->callback(int_custom_cb);
    } else {
        fprintf(stderr, "sentinelxp-gui: Integrity checklist input not found - it will be inert\n");
    }

    Fl_Button* b_load = gui_bind<Fl_Button>(tab, "Load...");
    if (b_load) b_load->callback(integrity_load_cb);
    Fl_Button* b_save = gui_bind<Fl_Button>(tab, "Save...");
    if (b_save) b_save->callback(integrity_save_cb);

    int_browser = gui_first<Fl_Browser>(tab);
    if (!int_browser)
        fprintf(stderr, "sentinelxp-gui: Integrity browser not found - it will be inert\n");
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
    if (!tab) return;

    std::vector<Fl_Browser*> browsers = gui_all<Fl_Browser>(tab);
    if (browsers.size() > 0)   wd_dirs = browsers[0];
    else fprintf(stderr, "sentinelxp-gui: Watchdog directories browser not found - it will be inert\n");
    if (browsers.size() > 1)   wd_events = browsers[1];
    else fprintf(stderr, "sentinelxp-gui: Watchdog events browser not found - it will be inert\n");

    Fl_Button* b_add = gui_bind<Fl_Button>(tab, "Add...");
    if (b_add) b_add->callback(wd_add_cb);
    Fl_Button* b_rm = gui_bind<Fl_Button>(tab, "Remove");
    if (b_rm) b_rm->callback(wd_rm_cb);

    wd_procs = gui_bind<Fl_Check_Button>(tab, "Watch process starts (suspicious images)");
    if (wd_procs) wd_procs->value(1);

    wd_interval = gui_first<Fl_Value_Input>(tab);
    if (wd_interval) {
        wd_interval->minimum(250);
        wd_interval->maximum(60000);
        wd_interval->value(2000);
    } else {
        fprintf(stderr, "sentinelxp-gui: Watchdog poll-interval input not found - it will be inert\n");
    }

    wd_status = gui_bind<Fl_Box>(tab, "STOPPED");

    Fl_Button* b_start = gui_bind<Fl_Button>(tab, "Start");
    if (b_start) b_start->callback(wd_start_cb);
    Fl_Button* b_stop = gui_bind<Fl_Button>(tab, "Stop");
    if (b_stop) b_stop->callback(wd_stop_cb);

    if (wd_dirs) wd_dirs_refresh();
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
    if (!tab) return;

    /* --- temp --- */
    temp_age = gui_first<Fl_Value_Input>(tab);
    if (temp_age) {
        temp_age->minimum(0);
        temp_age->maximum(30LL * 24 * 3600);
        temp_age->value(3600);
    } else {
        fprintf(stderr, "sentinelxp-gui: Cleaners minimum-age input not found - it will be inert\n");
    }

    Fl_Button* b_prev = gui_bind<Fl_Button>(tab, "Preview");
    if (b_prev) b_prev->callback(temp_preview_cb);
    Fl_Button* b_clean = gui_bind<Fl_Button>(tab, "Clean...");
    if (b_clean) b_clean->callback(temp_clean_cb);

    temp_sum = find_box_by_substr(tab, "Preview lists temp files");
    if (!temp_sum)
        fprintf(stderr, "sentinelxp-gui: Cleaners temp summary box not found - it will be inert\n");

    temp_browser = gui_first<Fl_Browser>(tab);
    if (!temp_browser)
        fprintf(stderr, "sentinelxp-gui: Cleaners temp browser not found - it will be inert\n");

    /* --- metadata --- */
    /* temp_age is an Fl_Value_Input (an Fl_Input subclass) and comes first in
       child order, so skip the derived ones to find the plain path input. */
    std::vector<Fl_Input*> inputs = gui_all<Fl_Input>(tab);
    for (size_t i = 0; i < inputs.size(); i++) {
        if (dynamic_cast<Fl_Value_Input*>(inputs[i]) == 0) { meta_path = inputs[i]; break; }
    }
    if (!meta_path)
        fprintf(stderr, "sentinelxp-gui: Cleaners metadata path input not found - it will be inert\n");

    Fl_Button* b_mb = gui_bind<Fl_Button>(tab, "Browse...");
    if (b_mb) b_mb->callback(meta_browse_cb);

    meta_dry = gui_bind<Fl_Light_Button>(tab, "Dry-run (report only)");
    if (meta_dry) meta_dry->value(1);   /* SAFE default */

    Fl_Button* b_wipe = gui_bind<Fl_Button>(tab, "Wipe metadata...");
    if (b_wipe) b_wipe->callback(meta_wipe_cb);

    /* --- activity --- */
    Fl_Button* b_recent = gui_bind<Fl_Button>(tab, "Recent documents...");
    if (b_recent) b_recent->callback(act_recent_cb);
    Fl_Button* b_prefetch = gui_bind<Fl_Button>(tab, "Prefetch...");
    if (b_prefetch) b_prefetch->callback(act_prefetch_cb);
    Fl_Button* b_hist = gui_bind<Fl_Button>(tab, "Windows history...");
    if (b_hist) b_hist->callback(act_history_cb);
    Fl_Button* b_all = gui_bind<Fl_Button>(tab, "Clear EVERYTHING...");
    if (b_all) b_all->callback(act_all_cb);

    /* --- report --- */
    clean_report = find_box_by_substr(tab, "No action taken yet");
    if (!clean_report)
        fprintf(stderr, "sentinelxp-gui: Cleaners report box not found - it will be inert\n");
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
    if (!tab) return;

    Fl_Button* b_scan = gui_bind<Fl_Button>(tab, "Scan for rootkits");
    if (b_scan) b_scan->callback(rootkit_scan_cb);

    rk_sum = find_box_by_substr(tab, "Heuristic checks for hidden processes");
    if (!rk_sum)
        fprintf(stderr, "sentinelxp-gui: Rootkit summary box not found - it will be inert\n");

    rk_browser = gui_first<Fl_Browser>(tab);
    if (!rk_browser)
        fprintf(stderr, "sentinelxp-gui: Rootkit browser not found - it will be inert\n");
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
    if (!tab) return;

    Fl_Button* b_refresh = gui_bind<Fl_Button>(tab, "Refresh");
    if (b_refresh) b_refresh->callback(tel_refresh);
    Fl_Button* b_export = gui_bind<Fl_Button>(tab, "Export...");
    if (b_export) b_export->callback(tel_export_cb);
    Fl_Button* b_clear = gui_bind<Fl_Button>(tab, "Clear...");
    if (b_clear) b_clear->callback(tel_clear_cb);

    tel_sum = find_box_by_substr(tab, "Events recorded");
    if (!tel_sum)
        fprintf(stderr, "sentinelxp-gui: Telemetry summary box not found - it will be inert\n");

    std::vector<Fl_Value_Input*> inputs = gui_all<Fl_Value_Input>(tab);
    if (inputs.size() > 0)   tel_ring = inputs[0];
    else fprintf(stderr, "sentinelxp-gui: Telemetry ring-size input not found - it will be inert\n");
    if (inputs.size() > 1)   tel_rotate = inputs[1];
    else fprintf(stderr, "sentinelxp-gui: Telemetry rotate input not found - it will be inert\n");

    if (tel_ring) {
        tel_ring->minimum(50);
        tel_ring->maximum(100000);
        tel_ring->value(g_eng->telemetry().max_events());
        tel_ring->callback(tel_ring_cb);
    }
    if (tel_rotate) {
        tel_rotate->minimum(100);
        tel_rotate->maximum(1000000);
        tel_rotate->value(g_eng->telemetry().max_file_events());
        tel_rotate->callback(tel_rotate_cb);
    }

    /* The buffer is data, not widgetry: the design provides the display,
       the code still owns the buffer attached to it. */
    tel_buf = new Fl_Text_Buffer();
    Fl_Text_Display* d = gui_first<Fl_Text_Display>(tab);
    if (d) {
        d->buffer(tel_buf);
    } else {
        fprintf(stderr, "sentinelxp-gui: Telemetry log display not found - it will be inert\n");
    }

    if (tel_buf && tel_sum) tel_refresh();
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
    if (!tab) return;

    hard_scroll = gui_first<Fl_Scroll>(tab);
    if (!hard_scroll)
        fprintf(stderr, "sentinelxp-gui: Hardening survey scroll not found - its controls will be inert\n");

    /* The survey check buttons carry the question text as their design label,
       but that text may be line-wrapped by the design tool, so bind them by
       child order inside the scroll (the design lists them in question order). */
    const std::vector<SurveyQuestion>& qs = HardeningSurvey::questions();
    hard_checks.resize(qs.size());
    std::vector<Fl_Check_Button*> checks = gui_all<Fl_Check_Button>(tab);
    for (size_t i = 0; i < qs.size() && i < checks.size(); i++) {
        hard_checks[i] = checks[i];
        int* idx = new int((int)i);
        hard_checks[i]->user_data(idx);
        hard_checks[i]->callback(hard_toggle_cb);
    }

    Fl_Button* b_save = gui_bind<Fl_Button>(tab, "Save answers");
    if (b_save) b_save->callback(hard_save_cb);
    Fl_Button* b_report = gui_bind<Fl_Button>(tab, "Build report");
    if (b_report) b_report->callback(hard_report_cb);
    Fl_Button* b_dry = gui_bind<Fl_Button>(tab, "Dry-run apply");
    if (b_dry) b_dry->callback(hard_apply_dry_cb);

    /* hard_sum and hard_apply_out carry no design-time label; in child order
       the first label-less box is the report summary, the second the apply
       output. */
    std::vector<Fl_Box*> boxes = gui_all<Fl_Box>(tab);
    for (size_t i = 0; i < boxes.size(); i++) {
        const char* l = boxes[i]->label();
        if (l && l[0] != '\0') continue;
        if (!hard_sum)          hard_sum = boxes[i];
        else if (!hard_apply_out) { hard_apply_out = boxes[i]; break; }
    }
    if (!hard_sum)
        fprintf(stderr, "sentinelxp-gui: Hardening summary box not found - it will be inert\n");
    if (!hard_apply_out)
        fprintf(stderr, "sentinelxp-gui: Hardening apply-output box not found - it will be inert\n");

    std::vector<Fl_Browser*> browsers = gui_all<Fl_Browser>(tab);
    if (browsers.size() > 0)   hard_services = browsers[0];
    else fprintf(stderr, "sentinelxp-gui: Hardening services browser not found - it will be inert\n");
    if (browsers.size() > 1)   hard_ports = browsers[1];
    else fprintf(stderr, "sentinelxp-gui: Hardening ports browser not found - it will be inert\n");

    Fl_Button* b_real = gui_bind<Fl_Button>(tab, "Apply for real...");
    if (b_real) b_real->callback(hard_apply_real_cb);

    /* hard_load_answers() dereferences every hard_checks[i]; only run it when
       the full set was found. */
    if (checks.size() >= qs.size())
        hard_load_answers();
    else
        fprintf(stderr, "sentinelxp-gui: Hardening survey incomplete (%d of %d questions found) - saved answers not loaded\n",
                (int)checks.size(), (int)qs.size());
}

/* ------------------------------------------------------------------ */
/* page assembly                                                       */
/* ------------------------------------------------------------------ */

/* Tab pages are labeled Fl_Groups inside the page's Fl_Tabs; a C-style cast
   would be UB if a non-group widget ever carried the same label. */
static Fl_Group* find_tab(Fl_Group* g, const char* name) {
    Fl_Widget* w = gui_find(g, name);
    Fl_Group* t = w ? dynamic_cast<Fl_Group*>(w) : static_cast<Fl_Group*>(0);
    if (!t)
        fprintf(stderr, "sentinelxp-gui: Tools tab '%s' not found - its controls will be inert\n",
                name);
    return t;
}

static Fl_Tabs* tools_tabs = 0;

void gui_build_tools(Fl_Group* g) {
    if (!g) return;

    tools_tabs = gui_first<Fl_Tabs>(g);

    build_cache_tab(find_tab(g, "Cache"));
    build_pup_tab(find_tab(g, "PUP"));
    build_integrity_tab(find_tab(g, "Integrity"));
    build_watchdog_tab(find_tab(g, "Watchdog"));
    build_cleaners_tab(find_tab(g, "Cleaners"));
    build_rootkit_tab(find_tab(g, "Rootkit"));
    build_telemetry_tab(find_tab(g, "Telemetry"));
    build_hardening_tab(find_tab(g, "Hardening"));
}