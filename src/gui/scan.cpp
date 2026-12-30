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
    else                    g_eng->scan_directory(sa->path, sa->recursive);
    delete sa;
}

static void fill_results_browser() {
    results->clear();
    g_result_idx.clear();
    for (size_t i = 0; i < g_results.size(); i++) {
        const ScanResult& r = g_results[i];
        if (!r.is_threat && !r.low_confidence) continue;  /* clean: not listed */
        std::string tag = r.is_threat ? "[THREAT] " : "[REVIEW] ";
        std::string line = tag + r.threat_name + "  -  " + r.filepath;
        int idx = (int)i;
        g_result_idx.push_back(idx);
        results->add(line.c_str(), &g_result_idx.back());
    }
    summary->copy_label(gui_fmt("%d entries listed (threats and review-only "
                               "findings; clean files are not listed).",
                               (int)g_result_idx.size()).c_str());
    summary->redraw();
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
    if (m_quick->value()) mode = 0;
    else if (m_full->value()) mode = 1;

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
    if (!p.empty() && c_path) c_path->value(gui_dup(p));
}

static void result_selected_cb(Fl_Widget*, void*) {
    int line = results->value();
    if (line < 1 || line > (int)g_result_idx.size()) return;
    int idx = g_result_idx[line - 1];
    if (idx < 0 || idx >= (int)g_results.size()) return;
    const ScanResult& r = g_results[idx];
    std::string txt = gui_fmt(
        "Path:     %s\n"
        "Verdict:  %s\n"
        "Threat:   %s\n"
        "Confidence: %s\n"
        "Action:   %s\n"
        "Hash:     %s",
        r.filepath.c_str(),
        r.is_threat ? "THREAT" : (r.low_confidence ? "REVIEW ONLY" : "clean"),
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
        gui_set_status(gui_fmt("Quarantined: %s", r.filepath.c_str()).c_str());
        /* Mark the row so it is not offered twice. */
        results->text(line, gui_fmt("[QUARANTINED] %s  -  %s",
                                    r.threat_name.c_str(), r.filepath.c_str()).c_str());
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
    if (mode == 0) m_quick->value(1);
    else if (mode == 1) m_full->value(1);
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
    g->begin();

    Fl_Box* title = new Fl_Box(12, 8, 900, 22, "Scan");
    title->box(FL_FLAT_BOX);
    title->labelfont(FL_HELVETICA_BOLD);
    title->labelsize(14);
    title->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    /* mode radios */
    Fl_Group* modes = new Fl_Group(12, 36, 560, 30);
    modes->begin();
    m_quick  = new Fl_Round_Button(0, 0, 110, 24, "Quick");
    m_full   = new Fl_Round_Button(114, 0, 110, 24, "Full system");
    m_custom = new Fl_Round_Button(228, 0, 110, 24, "Custom...");
    m_quick->value(1);
    modes->end();

    /* scan options (same AppState fields as the Settings page) */
    Fl_Box* l_opt = new Fl_Box(12, 66, 90, 20, "Options:");
    l_opt->box(FL_FLAT_BOX);
    l_opt->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    opt_hidden   = new Fl_Check_Button(100, 64, 150, 22, "Hidden files");
    opt_archives = new Fl_Check_Button(252, 64, 120, 22, "Archives");
    opt_pe       = new Fl_Check_Button(374, 64, 170, 22, "PE heuristics");
    opt_fuzzy    = new Fl_Check_Button(546, 64, 150, 22, "Fuzzy hashing");
    opt_autoq    = new Fl_Check_Button(698, 64, 190, 22, "Auto-quarantine threats");
    AppState& st = g_eng->state();
    opt_hidden->callback(scan_opt_cb,   &st.scan_hidden_files);
    opt_archives->callback(scan_opt_cb, &st.scan_archives);
    opt_pe->callback(scan_opt_cb,       &st.inspect_executables);
    opt_fuzzy->callback(scan_opt_cb,    &st.fuzzy_hash);
    opt_autoq->callback(scan_opt_cb,    &st.auto_quarantine);
    gui_refresh_scan();

    c_path = new Fl_Input(12, 98, 480, 24);
    c_recursive = new Fl_Check_Button(500, 98, 130, 24, "recursive");
    b_browse = new Fl_Button(636, 98, 90, 24, "Browse...");
    b_browse->callback(browse_cb);

    b_start = new Fl_Button(12, 130, 130, 28, "Start scan");
    b_start->callback(start_scan_cb);
    b_stop = new Fl_Button(150, 130, 130, 28, "Stop");
    b_stop->callback(stop_scan_cb);

    progress = new Fl_Progress(288, 132, 400, 22);
    progress->minimum(0);
    progress->maximum(100);
    progress->value(0);

    cur_file = new Fl_Box(12, 162, 690, 20, "");
    cur_file->box(FL_FLAT_BOX);
    cur_file->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    cur_file->labelsize(11);

    counters = new Fl_Box(12, 184, 690, 20, "Files scanned: 0    Threats: 0");
    counters->box(FL_FLAT_BOX);
    counters->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    summary = new Fl_Box(12, 208, 940, 20,
        "Threats and review-only findings appear below; clean files are not listed.");
    summary->box(FL_FLAT_BOX);
    summary->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    summary->labelsize(11);

    results = new Fl_Browser(12, 232, 940, 216);
    results->callback(result_selected_cb);
    results->when(FL_WHEN_RELEASE);

    detail = new Fl_Box(12, 456, 620, 110, "Select an entry to see details.");
    detail->box(FL_UP_BOX);
    detail->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE | FL_ALIGN_TOP);
    detail->labelsize(11);

    Fl_Button* b_quar = new Fl_Button(644, 456, 150, 30, "Quarantine...");
    b_quar->callback(quarantine_selected_cb);
    Fl_Button* b_re = new Fl_Button(802, 456, 150, 30, "Re-scan file");
    b_re->callback(rescan_selected_cb);

    g->end();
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
    q_browser->clear();
    g_qidx.clear();
    const std::vector<QuarantineEntry>& q = g_eng->quarantine_list();
    for (size_t i = 0; i < q.size(); i++) {
        const QuarantineEntry& e = q[i];
        std::string line = gui_fmt("%s  |  %s  |  %s",
                                   e.timestamp.c_str(),
                                   e.threat_name.empty() ? "(unknown)" : e.threat_name.c_str(),
                                   e.original_path.c_str());
        int idx = (int)i;
        g_qidx.push_back(idx);
        q_browser->add(line.c_str(), &g_qidx.back());
    }
    gui_set_status(gui_fmt("Quarantine holds %d item(s).", (int)q.size()).c_str());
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
    g->begin();

    Fl_Box* title = new Fl_Box(12, 8, 900, 22, "Quarantine");
    title->box(FL_FLAT_BOX);
    title->labelfont(FL_HELVETICA_BOLD);
    title->labelsize(14);
    title->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    Fl_Box* hint = new Fl_Box(12, 34, 940, 20,
        "Files moved here by scans or by you.  Restoring puts a file back where "
        "it was; deleting removes it permanently.");
    hint->box(FL_FLAT_BOX);
    hint->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    hint->labelsize(11);

    q_browser = new Fl_Browser(12, 60, 940, 330);
    q_browser->callback(q_selected_cb);
    q_browser->when(FL_WHEN_RELEASE);

    q_detail = new Fl_Box(12, 400, 620, 120, "Select an item to see details.");
    q_detail->box(FL_UP_BOX);
    q_detail->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE | FL_ALIGN_TOP);
    q_detail->labelsize(11);

    Fl_Button* b_restore = new Fl_Button(644, 400, 150, 30, "Restore...");
    b_restore->callback(q_restore_cb);
    Fl_Button* b_delete = new Fl_Button(802, 400, 150, 30, "Delete...");
    b_delete->callback(q_delete_cb);
    Fl_Button* b_delall = new Fl_Button(644, 438, 150, 30, "Delete all...");
    b_delall->callback(q_delete_all_cb);
    Fl_Button* b_refresh = new Fl_Button(802, 438, 150, 30, "Refresh");
    b_refresh->callback(q_refresh_cb);

    g->end();
    gui_refresh_quarantine();
}