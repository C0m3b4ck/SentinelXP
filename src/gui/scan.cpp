/*
 * SentinelXP GUI - Scan page and Quarantine page.
 *
 * Scans run on the single background job slot (gui_job_run); progress is
 * polled from the UI timer via the engine's scan_in_progress() /
 * scan_progress() / scan_current_file() accessors (the pattern sanctioned
 * by docs/gui-integration.md).  Stopping uses engine.stop_scan(), which is
 * documented as UI-thread safe.
 *
 * Safety: low-confidence (heuristic/fuzzy) findings are listed as REVIEW
 * and can never be auto-quarantined; quarantine always asks for
 * confirmation first.
 */

#include "gui.h"

#include <FL/Fl_Group.H>
#include <FL/Fl_Round_Button.H>
#include <FL/Fl_Check_Button.H>
#include <FL/Fl_Input.H>
#include <FL/Fl_Button.H>
#include <FL/Fl_Progress.H>
#include <FL/Fl_Browser.H>
#include <FL/Fl_Box.H>
#include <FL/fl_ask.H>

/* ------------------------------------------------------------------ */
/* scan page state                                                     */
/* ------------------------------------------------------------------ */

static Fl_Round_Button* m_quick = 0;
static Fl_Round_Button* m_full = 0;
static Fl_Round_Button* m_custom = 0;
static Fl_Input*        c_path = 0;
static Fl_Check_Button* c_recursive = 0;

/* Scan-mode radio group (Quick / Full / Custom).  FLTK round buttons are
   independent toggles, not an automatic radio group, so exclusivity is
   enforced here: checking one unchecks the other two, and clicking the
   already-checked one re-checks it, so exactly one mode is always selected.
   start_scan_cb then reads the checked button to pick the scan mode. */
static Fl_Round_Button* g_mode_btns[3] = {0, 0, 0};

static void set_scan_mode(int which) {
    for (int i = 0; i < 3; i++)
        if (g_mode_btns[i]) g_mode_btns[i]->value(i == which ? 1 : 0);
}

static void scan_mode_cb(Fl_Widget*, void* data) {
    int which = (int)(long)data;
    Fl_Round_Button* b = (which >= 0 && which < 3) ? g_mode_btns[which] : 0;
    if (!b) return;
    if (b->value()) {
        /* Just checked: clear the other two. */
        for (int i = 0; i < 3; i++)
            if (i != which && g_mode_btns[i]) g_mode_btns[i]->value(0);
    } else {
        /* Just unchecked: if no other mode is checked, keep this one on so
           the group always has exactly one selection. */
        bool any = false;
        for (int i = 0; i < 3; i++)
            if (i != which && g_mode_btns[i] && g_mode_btns[i]->value()) any = true;
        if (!any) b->value(1);
    }
}

/* Scan options.  Bound straight to AppState (the scanner reads these flags
   at scan time); the same fields also live on the Settings page, so both
   pages stay in sync via gui_refresh_scan()/gui_refresh_settings(). */
static Fl_Check_Button* opt_hidden = 0;
static Fl_Check_Button* opt_archives = 0;
static Fl_Check_Button* opt_pe = 0;
static Fl_Check_Button* opt_fuzzy = 0;
static Fl_Check_Button* opt_autoq = 0;

static void scan_opt_cb(Fl_Widget* w, void* v) {
    *(bool*)v = (((Fl_Check_Button*)w)->value() != 0);
}

void gui_refresh_scan() {
    if (!g_eng) return;
    AppState& st = g_eng->state();
    if (opt_hidden)   opt_hidden->value(st.scan_hidden_files ? 1 : 0);
    if (opt_archives) opt_archives->value(st.scan_archives ? 1 : 0);
    if (opt_pe)       opt_pe->value(st.inspect_executables ? 1 : 0);
    if (opt_fuzzy)    opt_fuzzy->value(st.fuzzy_hash ? 1 : 0);
    if (opt_autoq)    opt_autoq->value(st.auto_quarantine ? 1 : 0);
}
static Fl_Button*       b_browse = 0;
static Fl_Button*       b_start = 0;
static Fl_Button*       b_stop = 0;
static Fl_Progress*     progress = 0;
static Fl_Box*          cur_file = 0;
static Fl_Box*          counters = 0;
static Fl_Browser*      results = 0;
static Fl_Box*          detail = 0;
static Fl_Box*          summary = 0;

/* Displayed results (copied when the scan job finishes). */
static std::vector<ScanResult> g_results;
static std::vector<int> g_result_idx;   /* parallel: g_results index per row */
static std::string g_last_counters;

struct ScanJobArgs {
    int mode;              /* 0 quick, 1 full, 2 custom */
    std::string path;
    bool recursive;
};

static void scan_job_fn(void* a) {
    ScanJobArgs* sa = (ScanJobArgs*)a;
    if (sa->mode == 0)      g_eng->scan_quick();
    else if (sa->mode == 1) g_eng->scan_full();
    else                    g_eng->scan_custom(sa->path, sa->recursive);
    delete sa;
}

/* One-line status summary under the results list.  Breaking the listing down
   into pending / quarantined / review-only makes the difference between a
   threat that is still on disk and one that has already been moved obvious
   at a glance (the row tags carry the same distinction per entry). */
static void update_results_summary() {
    if (!summary) return;
    int pending = 0, quarantined = 0, review = 0;
    for (size_t i = 0; i < g_result_idx.size(); i++) {
        const ScanResult& r = g_results[g_result_idx[i]];
        if (!r.is_threat)           review++;
        else if (r.quarantined)     quarantined++;
        else                        pending++;
    }
    summary->copy_label(gui_fmt(
        "%d entries listed:  %d threat(s) PENDING quarantine,  %d quarantined,"
        "  %d review-only.  (Clean files are not listed.)",
        (int)g_result_idx.size(), pending, quarantined, review).c_str());
    summary->redraw();
}

static void fill_results_browser() {
    results->clear();
    g_result_idx.clear();
    for (size_t i = 0; i < g_results.size(); i++) {
        const ScanResult& r = g_results[i];
        if (!r.is_threat && !r.low_confidence) continue;  /* clean: not listed */
        /* Status tag so the user can see at a glance what happened to each
           finding: already quarantined, still on disk pending a move (auto
           -quarantine off), or a low-confidence review-only hit. */
        std::string tag;
        if (!r.is_threat)       tag = "[REVIEW] ";
        else if (r.quarantined) tag = "[QUARANTINED] ";
        else                    tag = "[THREAT - pending move] ";
        std::string line = tag + r.threat_name + "  -  " + r.filepath;
        int idx = (int)i;
        g_result_idx.push_back(idx);
        results->add(line.c_str(), &g_result_idx.back());
    }
    update_results_summary();
    detail->copy_label("Select an entry to see details.");
    detail->redraw();
}

static void scan_job_done(void*) {
    /* The scan worker has finished; the results vector is now stable. */
    g_results = g_eng->scan_results();
    int threats = g_eng->threats_found();
    fill_results_browser();
    counters->copy_label(gui_fmt("Files scanned: %d    Threats: %d",
                                 g_eng->files_scanned(), threats).c_str());
    counters->redraw();
    progress->value(0);
    cur_file->copy_label("");
    cur_file->redraw();
    b_start->value(0);
    gui_set_status(gui_fmt("Scan finished: %d file(s) scanned, %d threat(s) found.",
                           g_eng->files_scanned(), threats).c_str());
}

static void start_scan_cb(Fl_Widget*, void*) {
    int mode = 2;
    if (m_quick && m_quick->value()) mode = 0;
    else if (m_full && m_full->value()) mode = 1;

    std::string path;
    bool recursive = c_recursive->value() != 0;
    if (mode == 2) {
        path = c_path->value() ? c_path->value() : "";
        if (path.empty()) {
            fl_alert("Choose a file or directory to scan first.");
            return;
        }
        if (!Platform::exists(path)) {
            fl_alert("Path does not exist:\n%s", path.c_str());
            return;
        }
    }

    ScanJobArgs* sa = new ScanJobArgs();
    sa->mode = mode;
    sa->path = path;
    sa->recursive = recursive;
    if (!gui_job_run("scan", scan_job_fn, sa, scan_job_done, 0)) {
        delete sa;
        fl_alert("Another task is already running.");
        return;
    }
    b_start->value(1);
    progress->value(0);
}

static void stop_scan_cb(Fl_Widget*, void*) {
    g_eng->stop_scan();
    gui_set_status("Scan stop requested...");
}

static void browse_cb(Fl_Widget*, void*) {
    std::string p = gui_pick_file("Choose file or directory to scan", "*");
    if (!p.empty() && c_path) {
        c_path->value(gui_dup(p));
        set_scan_mode(2);   /* picking a path means a custom scan */
    }
}

static void c_path_cb(Fl_Widget*, void*) {
    /* Typing or pasting a path means the user wants a custom scan. */
    set_scan_mode(2);
}

static void result_selected_cb(Fl_Widget*, void*) {
    int line = results->value();
    if (line < 1 || line > (int)g_result_idx.size()) return;
    int idx = g_result_idx[line - 1];
    if (idx < 0 || idx >= (int)g_results.size()) return;
    const ScanResult& r = g_results[idx];
    std::string qstat;
    if (!r.is_threat)        qstat = "n/a (review-only finding)";
    else if (r.quarantined)  qstat = "DONE - file moved to quarantine";
    else                     qstat = "PENDING - file still on disk";
    std::string txt = gui_fmt(
        "Path:     %s\n"
        "Verdict:  %s\n"
        "Quarantine: %s\n"
        "Threat:   %s\n"
        "Confidence: %s\n"
        "Action:   %s\n"
        "Hash:     %s",
        r.filepath.c_str(),
        r.is_threat ? "THREAT" : (r.low_confidence ? "REVIEW ONLY" : "clean"),
        qstat.c_str(),
        r.threat_name.empty() ? "-" : r.threat_name.c_str(),
        r.low_confidence ? "low (heuristic/fuzzy - never auto-quarantined)"
                         : "high",
        r.action_taken.empty() ? "-" : r.action_taken.c_str(),
        r.hash.empty() ? "-" : r.hash.c_str());
    detail->copy_label(txt.c_str());
    detail->redraw();
}

static void quarantine_selected_cb(Fl_Widget*, void*) {
    int line = results->value();
    if (line < 1 || line > (int)g_result_idx.size()) {
        fl_alert("Select a threat first.");
        return;
    }
    int idx = g_result_idx[line - 1];
    const ScanResult& r = g_results[idx];
    if (!r.is_threat) {
        fl_alert("This is a low-confidence REVIEW finding.\n"
                 "Review-only findings are never quarantined automatically.\n"
                 "Re-scan or inspect the file manually instead.");
        return;
    }
    if (!gui_confirm("Quarantine this file?\n\n%s\n\nThreat: %s\n\n"
                     "The file will be moved into the quarantine folder.",
                     r.filepath.c_str(), r.threat_name.c_str()))
        return;
    if (g_eng->quarantine_file(r.filepath, r.threat_name)) {
        g_results[idx].quarantined = true;   /* keep the flag in sync for re-renders */
        gui_set_status(gui_fmt("Quarantined: %s", r.filepath.c_str()).c_str());
        /* Mark the row so it is not offered twice. */
        results->text(line, gui_fmt("[QUARANTINED] %s  -  %s",
                                    r.threat_name.c_str(), r.filepath.c_str()).c_str());
        update_results_summary();
    } else {
        fl_alert("Quarantine failed (see status bar / logs).");
        gui_set_status("Quarantine failed.");
    }
}

static void rescan_selected_cb(Fl_Widget*, void*) {
    int line = results->value();
    if (line < 1 || line > (int)g_result_idx.size()) {
        fl_alert("Select an entry first.");
        return;
    }
    const ScanResult& r = g_results[g_result_idx[line - 1]];
    ScanResult out;
    if (g_eng->check_file(r.filepath, out)) {
        detail->copy_label(gui_fmt(
            "Re-scan result:\nPath:   %s\nVerdict: %s\nThreat: %s\nHash: %s",
            out.filepath.c_str(),
            out.is_threat ? "THREAT" : (out.low_confidence ? "REVIEW" : "clean"),
            out.threat_name.empty() ? "-" : out.threat_name.c_str(),
            out.hash.empty() ? "-" : out.hash.c_str()).c_str());
        detail->redraw();
        gui_set_status("File re-checked.");
    } else {
        fl_alert("File could not be read / re-scanned.");
    }
}

void gui_scan_page_start(int mode) {
    if (gui_job_busy()) {
        gui_set_status("Another task is running; wait for it to finish.");
        return;
    }
    set_scan_mode(mode == 1 ? 1 : 0);
    start_scan_cb(0, 0);
}

void gui_update_scan() {
    if (!progress) return;
    if (g_eng->scan_in_progress()) {
        progress->value(g_eng->scan_progress());
        std::string f = g_eng->scan_current_file();
        std::string lbl = f.empty() ? std::string("scanning...") : f;
        if (lbl != (cur_file->label() ? cur_file->label() : "")) {
            cur_file->copy_label(lbl.c_str());
            cur_file->redraw();
        }
        std::string c = gui_fmt("Files scanned: %d    Threats: %d",
                                g_eng->files_scanned(), g_eng->threats_found());
        if (c != g_last_counters) {
            g_last_counters = c;
            counters->copy_label(c.c_str());
            counters->redraw();
        }
    }
}

void gui_build_scan(Fl_Group* g) {
    if (!g) return;

    /* mode radios */
    m_quick  = gui_bind<Fl_Round_Button>(g, "Quick");
    m_full   = gui_bind<Fl_Round_Button>(g, "Full system");
    m_custom = gui_bind<Fl_Round_Button>(g, "Custom...");
    g_mode_btns[0] = m_quick;
    g_mode_btns[1] = m_full;
    g_mode_btns[2] = m_custom;
    if (m_quick)  m_quick->callback(scan_mode_cb, (void*)(long)0);
    if (m_full)   m_full->callback(scan_mode_cb, (void*)(long)1);
    if (m_custom) m_custom->callback(scan_mode_cb, (void*)(long)2);
    set_scan_mode(0);   /* Quick is the default; set_scan_mode keeps it exclusive */

    /* scan options (same AppState fields as the Settings page) */
    opt_hidden   = gui_bind<Fl_Check_Button>(g, "Hidden files");
    opt_archives = gui_bind<Fl_Check_Button>(g, "Archives");
    opt_pe       = gui_bind<Fl_Check_Button>(g, "PE heuristics");
    opt_fuzzy    = gui_bind<Fl_Check_Button>(g, "Fuzzy hashing");
    opt_autoq    = gui_bind<Fl_Check_Button>(g, "Auto-quarantine threats");
    AppState& st = g_eng->state();
    if (opt_hidden)   opt_hidden->callback(scan_opt_cb,   &st.scan_hidden_files);
    if (opt_archives) opt_archives->callback(scan_opt_cb, &st.scan_archives);
    if (opt_pe)       opt_pe->callback(scan_opt_cb,       &st.inspect_executables);
    if (opt_fuzzy)    opt_fuzzy->callback(scan_opt_cb,    &st.fuzzy_hash);
    if (opt_autoq)    opt_autoq->callback(scan_opt_cb,    &st.auto_quarantine);
    gui_refresh_scan();

    c_path = gui_first<Fl_Input>(g);   /* the page's only (unlabeled) input */
    if (c_path) {
        c_path->callback(c_path_cb);
        c_path->when(FL_WHEN_CHANGED);
    }
    c_recursive = gui_bind<Fl_Check_Button>(g, "recursive");

    b_browse = gui_bind<Fl_Button>(g, "Browse...");
    if (b_browse) b_browse->callback(browse_cb);

    b_start = gui_bind<Fl_Button>(g, "Start scan");
    if (b_start) b_start->callback(start_scan_cb);
    b_stop = gui_bind<Fl_Button>(g, "Stop");
    if (b_stop) b_stop->callback(stop_scan_cb);

    progress = gui_first<Fl_Progress>(g);
    if (progress) {
        progress->minimum(0);
        progress->maximum(100);
        progress->value(0);
    }

    /* Current-file readout: the design ships it without a label, so take
       the first Fl_Box on the page whose label is empty. */
    {
        std::vector<Fl_Box*> boxes = gui_all<Fl_Box>(g);
        for (size_t i = 0; i < boxes.size(); i++) {
            const char* l = boxes[i]->label();
            if (!l || !l[0]) { cur_file = boxes[i]; break; }
        }
    }

    /* Counters box: its text is rewritten at runtime, so match a stable
       prefix of the design-time placeholder (same as the Home counters). */
    counters = dynamic_cast<Fl_Box*>(gui_find_sub(g, "Files scanned:"));

    summary = gui_bind<Fl_Box>(g,
        "Threats and review-only findings appear below; clean files are not listed.");
    detail  = gui_bind<Fl_Box>(g, "Select an entry to see details.");

    results = gui_first<Fl_Browser>(g);
    if (results) {
        results->callback(result_selected_cb);
    }

    if (Fl_Button* b = gui_bind<Fl_Button>(g, "Quarantine..."))
        b->callback(quarantine_selected_cb);
    if (Fl_Button* b = gui_bind<Fl_Button>(g, "Re-scan file"))
        b->callback(rescan_selected_cb);

    if (!c_path || !progress || !cur_file || !counters || !results)
        fprintf(stderr, "sentinelxp-gui: Scan page is missing one or more "
                        "unlabeled controls (path input, progress bar, "
                        "current-file box, counters, results browser); the "
                        "missing ones will be inert\n");
}

/* ------------------------------------------------------------------ */
/* quarantine page                                                     */
/* ------------------------------------------------------------------ */

static Fl_Browser* q_browser = 0;
static Fl_Box* q_detail = 0;
static std::vector<int> g_qidx;

static void q_selected_cb(Fl_Widget*, void*) {
    int line = q_browser->value();
    if (line < 1 || line > (int)g_qidx.size()) return;
    const std::vector<QuarantineEntry>& q = g_eng->quarantine_list();
    int idx = g_qidx[line - 1];
    if (idx < 0 || idx >= (int)q.size()) return;
    const QuarantineEntry& e = q[idx];
    q_detail->copy_label(gui_fmt(
        "Original:   %s\n"
        "Quarantined at: %s\n"
        "Threat:     %s\n"
        "Hash:       %s\n"
        "Stored as:  %s",
        e.original_path.c_str(), e.timestamp.c_str(),
        e.threat_name.empty() ? "-" : e.threat_name.c_str(),
        e.hash.empty() ? "-" : e.hash.c_str(),
        e.quarantine_path.c_str()).c_str());
    q_detail->redraw();
}

void gui_refresh_quarantine() {
    if (!q_browser) return;

    /* Remember the selected entry by a stable key (its original path) so the
       selection survives the rebuild below instead of jumping back to row 1. */
    std::string sel_path;
    int sel_line = q_browser->value();
    if (sel_line >= 1 && sel_line <= (int)g_qidx.size()) {
        const std::vector<QuarantineEntry>& qpre = g_eng->quarantine_list();
        int pidx = g_qidx[sel_line - 1];
        if (pidx >= 0 && pidx < (int)qpre.size())
            sel_path = qpre[pidx].original_path;
    }

    q_browser->clear();
    g_qidx.clear();
    const std::vector<QuarantineEntry>& q = g_eng->quarantine_list();
    int reselect = 0;
    for (size_t i = 0; i < q.size(); i++) {
        const QuarantineEntry& e = q[i];
        std::string line = gui_fmt("%s  |  %s  |  %s",
                                   e.timestamp.c_str(),
                                   e.threat_name.empty() ? "(unknown)" : e.threat_name.c_str(),
                                   e.original_path.c_str());
        int idx = (int)i;
        g_qidx.push_back(idx);
        q_browser->add(line.c_str(), &g_qidx.back());
        if (!sel_path.empty() && e.original_path == sel_path)
            reselect = (int)i + 1;   /* Fl_Browser lines are 1-based */
    }
    if (reselect >= 1 && reselect <= (int)q.size())
        q_browser->select(reselect, 1);
}

static void q_restore_cb(Fl_Widget*, void*) {
    int line = q_browser->value();
    if (line < 1 || line > (int)g_qidx.size()) {
        fl_alert("Select an item first.");
        return;
    }
    const std::vector<QuarantineEntry>& q = g_eng->quarantine_list();
    int idx = g_qidx[line - 1];
    if (idx < 0 || idx >= (int)q.size()) return;
    if (!gui_confirm("Restore this file to its original location?\n\n%s",
                     q[idx].original_path.c_str()))
        return;
    if (g_eng->quarantine_restore(idx)) {
        gui_set_status("File restored.");
        gui_refresh_quarantine();
    } else {
        fl_alert("Restore failed.");
    }
}

static void q_delete_cb(Fl_Widget*, void*) {
    int line = q_browser->value();
    if (line < 1 || line > (int)g_qidx.size()) {
        fl_alert("Select an item first.");
        return;
    }
    const std::vector<QuarantineEntry>& q = g_eng->quarantine_list();
    int idx = g_qidx[line - 1];
    if (idx < 0 || idx >= (int)q.size()) return;
    if (!gui_confirm("PERMANENTLY DELETE this quarantined file?\n\n%s\n\n"
                     "This cannot be undone.",
                     q[idx].original_path.c_str()))
        return;
    if (g_eng->quarantine_delete(idx)) {
        gui_set_status("Item deleted permanently.");
        gui_refresh_quarantine();
    } else {
        fl_alert("Delete failed.");
    }
}

static void q_delete_all_cb(Fl_Widget*, void*) {
    if (g_eng->quarantine_list().empty()) {
        gui_set_status("Quarantine is already empty.");
        return;
    }
    if (!gui_confirm("PERMANENTLY DELETE ALL %d quarantined item(s)?\n\n"
                     "This cannot be undone.",
                     (int)g_eng->quarantine_list().size()))
        return;
    if (g_eng->quarantine_delete_all()) {
        gui_set_status("Quarantine emptied.");
        gui_refresh_quarantine();
    } else {
        fl_alert("Delete-all failed (see logs).");
    }
}

static void q_refresh_cb(Fl_Widget*, void*) { gui_refresh_quarantine(); }

void gui_build_quarantine(Fl_Group* g) {
    if (!g) return;

    q_browser = gui_first<Fl_Browser>(g);
    if (q_browser) {
        q_browser->callback(q_selected_cb);
    } else {
        fprintf(stderr, "sentinelxp-gui: Quarantine browser not found in "
                        "design - it will be inert\n");
    }

    q_detail = gui_bind<Fl_Box>(g, "Select an item to see details.");

    if (Fl_Button* b = gui_bind<Fl_Button>(g, "Restore..."))
        b->callback(q_restore_cb);
    if (Fl_Button* b = gui_bind<Fl_Button>(g, "Delete..."))
        b->callback(q_delete_cb);
    if (Fl_Button* b = gui_bind<Fl_Button>(g, "Delete all..."))
        b->callback(q_delete_all_cb);
    if (Fl_Button* b = gui_bind<Fl_Button>(g, "Refresh"))
        b->callback(q_refresh_cb);

    gui_refresh_quarantine();
}