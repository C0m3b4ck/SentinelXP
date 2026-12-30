/*
 * SentinelXP GUI - Investigate page (Fl_Tabs):
 *   Sandbox | PE info | Filename | Hash DB | YARA
 *
 * SAFETY (docs/gui-integration.md): the sandbox is a behaviour-observation
 * aid, NOT a security boundary.  It defaults to dry-run; executing a file
 * for real requires an explicit "I understand" acknowledgement plus a
 * confirmation, and the page carries a permanent warning.
 */

#include "gui.h"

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
#include <FL/fl_ask.H>

/* ------------------------------------------------------------------ */
/* tab 1: sandbox                                                      */
/* ------------------------------------------------------------------ */

static Fl_Input* sb_file = 0;
static Fl_Value_Input* sb_timeout = 0;
static Fl_Light_Button* sb_dry = 0;
static Fl_Check_Button* sb_understand = 0;
static Fl_Box* sb_verdict = 0;
static Fl_Browser* sb_events = 0;
static Fl_Browser* sb_watch = 0;
static Fl_Box* sb_warn = 0;
static std::vector<std::string> g_sb_watch_dirs;

static void sb_watch_refresh() {
    sb_watch->clear();
    for (size_t i = 0; i < g_sb_watch_dirs.size(); i++)
        sb_watch->add(g_sb_watch_dirs[i].c_str());
}

static void sb_watch_add_cb(Fl_Widget*, void*) {
    std::string d = gui_pick_dir("Choose a directory for the sandbox to watch");
    if (d.empty()) return;
    g_sb_watch_dirs.push_back(d);
    sb_watch_refresh();
}

static void sb_watch_del_cb(Fl_Widget*, void*) {
    int line = sb_watch->value();
    if (line < 1 || line > (int)g_sb_watch_dirs.size()) return;
    g_sb_watch_dirs.erase(g_sb_watch_dirs.begin() + (line - 1));
    sb_watch_refresh();
}

struct SandboxJob { std::string path; int timeout_ms; bool dry; };
static SandboxReport g_sb_rep;

static void sandbox_job_fn(void* v) {
    SandboxJob* j = (SandboxJob*)v;
    Sandbox& sb = g_eng->sandbox();
    sb.set_dry_run(j->dry);
    sb.set_timeout_ms(j->timeout_ms);
    sb.set_watch_dirs(g_sb_watch_dirs);
    std::string base = Platform::join(Platform::temp_dir(), "sentinel_sandbox");
    sb.init(base);
    g_sb_rep = sb.run(j->path, j->timeout_ms);
    delete j;
}

static void sandbox_job_done(void*) {
    const SandboxReport& r = g_sb_rep;

    std::string v = r.verdict;
    if (v.empty()) v = "unknown";
    std::string out = gui_fmt(
        "Verdict: %s    Risk score: %d    Exit code: %d    Duration: %lu ms%s",
        v.c_str(), (int)r.risk_score, (int)r.exit_code, r.duration_ms,
        r.timed_out ? "    (TIMED OUT)" : "");
    if (!r.error.empty()) out += gui_fmt("\nError: %s", r.error.c_str()).c_str();
    if (!r.executed)      out += "\nFile was NOT executed (dry-run or unsupported platform).";
    sb_verdict->copy_label(out.c_str());
    sb_verdict->redraw();

    sb_events->clear();
    for (size_t i = 0; i < r.events.size(); i++) {
        const SandboxEvent& e = r.events[i];
        sb_events->add(gui_fmt("[%s] %s  %s", e.type.c_str(),
                               e.path.c_str(), e.detail.c_str()).c_str());
    }
    sb_events->add(gui_fmt("--- %d file(s) created, %d modified, %d deleted, "
                           "%d registry write(s), %d process(es) spawned",
        (int)r.files_created.size(), (int)r.files_modified.size(),
        (int)r.files_deleted.size(), (int)r.registry_writes.size(),
        (int)r.processes_spawned.size()).c_str());
    gui_set_status(gui_fmt("Sandbox run finished: verdict \"%s\".", v.c_str()).c_str());
}

static void sandbox_browse_cb(Fl_Widget*, void*) {
    std::string p = gui_pick_file("Choose a file to run in the sandbox", "*");
    if (!p.empty() && sb_file) sb_file->value(gui_dup(p));
}

static void sandbox_run_cb(Fl_Widget*, void*) {
    std::string p = sb_file->value() ? sb_file->value() : "";
    if (p.empty()) {
        fl_alert("Choose a file to sandbox first.");
        return;
    }
    bool dry = sb_dry->value() != 0;
    if (!dry) {
        if (!sb_understand->value()) {
            fl_alert("To execute a file for real you must first tick\n"
                     "\"I understand this is NOT a security boundary.\"\n\n"
                     "Keep dry-run on unless you know exactly what you are doing.");
            return;
        }
        if (!gui_confirm("EXECUTE this file for real in the sandbox?\n\n%s\n\n"
                         "The sandbox observes behaviour; it does NOT make this safe.\n"
                         "Continue?", p.c_str()))
            return;
    }
    SandboxJob* j = new SandboxJob;
    j->path = p;
    j->timeout_ms = (int)sb_timeout->value();
    j->dry = dry;
    if (!gui_job_run("sandbox run", sandbox_job_fn, j, sandbox_job_done, 0))
        delete j;
}

static void build_sandbox_tab(Fl_Group* tab) {
    tab->begin();

    sb_warn = new Fl_Box(12, 6, 916, 40,
        "WARNING: the sandbox is a behaviour-observation aid, NOT a security "
        "boundary.\nOnly run samples you intend to analyse, preferably inside "
        "a throwaway VM.");
    sb_warn->box(FL_FLAT_BOX);
    sb_warn->color(FL_RED);
    sb_warn->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE | FL_ALIGN_TOP);
    sb_warn->labelsize(12);

    sb_file = new Fl_Input(12, 52, 560, 24);
    Fl_Button* b_browse = new Fl_Button(580, 52, 100, 24, "Browse...");
    b_browse->callback(sandbox_browse_cb);

    Fl_Box* l1 = new Fl_Box(692, 54, 160, 20, "Timeout (ms):");
    l1->box(FL_FLAT_BOX); l1->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    sb_timeout = new Fl_Value_Input(856, 52, 72, 24);
    sb_timeout->minimum(1000);
    sb_timeout->maximum(600000);
    sb_timeout->value(10000);

    sb_dry = new Fl_Light_Button(12, 84, 220, 26, "Dry-run (observe only)");
    sb_dry->value(1);   /* SAFE default */

    sb_understand = new Fl_Check_Button(244, 86, 560, 22,
        "I understand this is NOT a security boundary and accept the risk of "
        "real execution.");

    Fl_Button* b_run = new Fl_Button(12, 116, 160, 28, "Run in sandbox");
    b_run->callback(sandbox_run_cb);

    sb_verdict = new Fl_Box(184, 116, 744, 44, "No run yet.");
    sb_verdict->box(FL_UP_BOX);
    sb_verdict->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE | FL_ALIGN_TOP);
    sb_verdict->labelsize(11);

    /* optional extra directories the sandbox watches for file activity */
    Fl_Box* wl = new Fl_Box(12, 166, 280, 18, "Extra watch directories:");
    wl->box(FL_FLAT_BOX);
    wl->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    sb_watch = new Fl_Browser(12, 186, 280, 250);
    Fl_Button* b_wadd = new Fl_Button(12, 442, 134, 24, "Add directory...");
    b_wadd->callback(sb_watch_add_cb);
    Fl_Button* b_wdel = new Fl_Button(154, 442, 138, 24, "Remove selected");
    b_wdel->callback(sb_watch_del_cb);

    Fl_Box* el = new Fl_Box(304, 166, 300, 18, "Observed events:");
    el->box(FL_FLAT_BOX);
    el->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    sb_events = new Fl_Browser(304, 186, 624, 334);
    tab->end();
}

/* ------------------------------------------------------------------ */
/* tab 2: PE / ELF info                                                */
/* ------------------------------------------------------------------ */

static Fl_Input* pe_file = 0;
static Fl_Box* pe_sum = 0;
static Fl_Browser* pe_sections = 0;
static Fl_Browser* pe_imports = 0;
static Fl_Box* pe_susp = 0;
static PeInfo g_pe;
static bool g_pe_have = false;

static void pe_job_fn(void* v) {
    g_pe = PeParser::parse_file(*(std::string*)v);
    delete (std::string*)v;
}

static void pe_job_done(void*) {
    if (!g_pe.valid) {
        pe_sum->copy_label("Not a valid PE/ELF file (or unreadable).");
        pe_sum->redraw();
        pe_sections->clear();
        pe_imports->clear();
        pe_susp->copy_label("");
        pe_susp->redraw();
        gui_set_status("PE analysis: file is not a valid executable.");
        return;
    }
    g_pe_have = true;
    pe_sum->copy_label(gui_fmt(
        "Type: %s%s%s    Machine: 0x%04X    Entry: 0x%08X    Image base: 0x%08X    "
        "Size: %llu bytes    Sections: %d    Imports: %d\n"
        "Overall entropy: %.2f    Packer score: %d    TLS: %s    Debug: %s    "
        "Resources: %s",
        g_pe.is_pe ? "PE" : "",
        g_pe.is_pe && g_pe.is_elf ? " + " : "",
        g_pe.is_elf ? "ELF" : "",
        (unsigned)g_pe.machine,
        (unsigned)g_pe.entry_point,
        (unsigned)g_pe.image_base,
        (unsigned long long)g_pe.size_of_image,
        g_pe.num_sections, g_pe.num_imports,
        g_pe.overall_entropy, (int)g_pe.packer_score,
        g_pe.has_tls ? "yes" : "no",
        g_pe.has_debug ? "yes" : "no",
        g_pe.has_resources ? "yes" : "no").c_str());
    pe_sum->redraw();

    pe_sections->clear();
    for (size_t i = 0; i < g_pe.sections.size(); i++) {
        const PeSection& s = g_pe.sections[i];
        pe_sections->add(gui_fmt("%-10s  vaddr 0x%08X  vsize 0x%06X  entropy %.2f  %s%s",
            s.name.c_str(), (unsigned)s.virtual_address, (unsigned)s.virtual_size,
            s.entropy,
            s.is_executable ? "X" : "-",
            s.is_writable ? "W" : "-").c_str());
    }

    pe_imports->clear();
    for (size_t i = 0; i < g_pe.imports.size(); i++) {
        const PeImport& im = g_pe.imports[i];
        std::string fns;
        for (size_t f = 0; f < im.functions.size() && f < 12; f++) {
            if (f) fns += ", ";
            fns += im.functions[f];
        }
        if (im.functions.size() > 12)
            fns += gui_fmt(", ... (+%d)", (int)im.functions.size() - 12).c_str();
        pe_imports->add(gui_fmt("%s: %s", im.dll.c_str(), fns.c_str()).c_str());
    }

    std::string susp;
    for (size_t i = 0; i < g_pe.suspicious_reasons.size(); i++) {
        if (!susp.empty()) susp += "\n";
        susp += "- " + g_pe.suspicious_reasons[i];
    }
    pe_susp->copy_label(susp.empty() ? "No suspicious indicators."
                                     : susp.c_str());
    pe_susp->redraw();
    gui_set_status("PE analysis finished.");
}

static void pe_browse_cb(Fl_Widget*, void*) {
    std::string p = gui_pick_file("Choose an executable to analyse", "*");
    if (!p.empty() && pe_file) pe_file->value(gui_dup(p));
}

static void pe_analyze_cb(Fl_Widget*, void*) {
    std::string p = pe_file->value() ? pe_file->value() : "";
    if (p.empty()) {
        fl_alert("Choose a file first.");
        return;
    }
    std::string* arg = new std::string(p);
    if (!gui_job_run("PE analysis", pe_job_fn, arg, pe_job_done, 0))
        delete arg;
}

static void build_pe_tab(Fl_Group* tab) {
    tab->begin();

    pe_file = new Fl_Input(12, 10, 560, 24);
    Fl_Button* b_browse = new Fl_Button(580, 10, 100, 24, "Browse...");
    b_browse->callback(pe_browse_cb);
    Fl_Button* b_run = new Fl_Button(688, 10, 140, 24, "Analyse file");
    b_run->callback(pe_analyze_cb);

    pe_sum = new Fl_Box(12, 40, 916, 44, "Static analysis of PE/ELF headers, sections and imports. No execution.");
    pe_sum->box(FL_FLAT_BOX);
    pe_sum->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE | FL_ALIGN_TOP);
    pe_sum->labelsize(11);

    Fl_Box* l1 = new Fl_Box(12, 88, 300, 18, "Sections:");
    l1->box(FL_FLAT_BOX); l1->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    pe_sections = new Fl_Browser(12, 108, 460, 240);

    Fl_Box* l2 = new Fl_Box(484, 88, 300, 18, "Imports:");
    l2->box(FL_FLAT_BOX); l2->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    pe_imports = new Fl_Browser(484, 108, 444, 240);

    Fl_Box* l3 = new Fl_Box(12, 352, 300, 18, "Suspicious indicators:");
    l3->box(FL_FLAT_BOX); l3->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    pe_susp = new Fl_Box(12, 372, 916, 120, "");
    pe_susp->box(FL_UP_BOX);
    pe_susp->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE | FL_ALIGN_TOP);
    pe_susp->labelsize(11);

    tab->end();
}

/* ------------------------------------------------------------------ */
/* tab 3: filename analysis                                            */
/* ------------------------------------------------------------------ */

static Fl_Input* fn_in = 0;
static Fl_Browser* fn_reasons = 0;
static Fl_Box* fn_sum = 0;

static void fn_analyze_cb(Fl_Widget*, void*) {
    std::string s = fn_in->value() ? fn_in->value() : "";
    if (s.empty()) {
        fl_alert("Enter a filename or path first.");
        return;
    }
    FilenameAnalyzer fa;
    FilenameAnalysis a = fa.analyze(s);
    fn_sum->copy_label(gui_fmt(
        "%s   Risk: %d   Real extension: %s   Displayed extension: %s",
        a.suspicious ? "SUSPICIOUS" : "looks normal",
        (int)a.risk,
        a.real_extension.empty() ? "(none)" : a.real_extension.c_str(),
        a.displayed_extension.empty() ? "(none)" : a.displayed_extension.c_str()).c_str());
    fn_sum->redraw();
    fn_reasons->clear();
    for (size_t i = 0; i < a.reasons.size(); i++)
        fn_reasons->add(a.reasons[i].c_str());
    if (a.reasons.empty())
        fn_reasons->add("(no suspicious patterns found)");
}

static void build_filename_tab(Fl_Group* tab) {
    tab->begin();

    fn_in = new Fl_Input(12, 10, 560, 24);
    Fl_Button* b_run = new Fl_Button(580, 10, 160, 24, "Analyse filename");
    b_run->callback(fn_analyze_cb);

    fn_sum = new Fl_Box(12, 40, 916, 20,
        "Detects double extensions, homoglyphs and other deceptive filenames.");
    fn_sum->box(FL_FLAT_BOX);
    fn_sum->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    fn_reasons = new Fl_Browser(12, 66, 916, 430);
    tab->end();
}

/* ------------------------------------------------------------------ */
/* tab 4: hash database                                                */
/* ------------------------------------------------------------------ */

static Fl_Box* hash_sum = 0;
static Fl_Browser* hash_out = 0;

static void hash_refresh_count() {
    hash_sum->copy_label(gui_fmt("Hash database: %d known file(s).",
        (int)g_eng->hash_db().count()).c_str());
    hash_sum->redraw();
}

struct HashLookupJob { std::string path; };
static HashEntry g_hash_entry;
static bool g_hash_found = false;

static void hash_lookup_job_fn(void* v) {
    HashLookupJob* j = (HashLookupJob*)v;
    g_hash_found = false;
    if (Platform::is_file(j->path)) {
        std::string sha = HashDatabase::compute_sha256_file(j->path);
        std::string md5 = HashDatabase::compute_md5_file(j->path);
        g_hash_found = g_eng->hash_db().lookup(sha, md5, g_hash_entry);
    }
    delete j;
}

static void hash_lookup_job_done(void*) {
    hash_out->clear();
    if (g_hash_found) {
        hash_out->add(gui_fmt("MATCH: %s", g_hash_entry.name.c_str()).c_str());
        hash_out->add(gui_fmt("Category: %s", g_hash_entry.category.c_str()).c_str());
        hash_out->add(gui_fmt("Severity: %d", (int)g_hash_entry.severity).c_str());
        hash_out->add(gui_fmt("SHA256: %s", g_hash_entry.sha256.c_str()).c_str());
        hash_out->add(gui_fmt("MD5:    %s", g_hash_entry.md5.c_str()).c_str());
        gui_set_status("Hash lookup: MATCH found in database.");
    } else {
        hash_out->add("No match in the local hash database.");
        gui_set_status("Hash lookup: no match.");
    }
}

static void hash_lookup_cb(Fl_Widget*, void*) {
    std::string p = gui_pick_file("Choose a file to look up by hash", "*");
    if (p.empty()) return;
    HashLookupJob* j = new HashLookupJob;
    j->path = p;
    if (!gui_job_run("hash lookup", hash_lookup_job_fn, j, hash_lookup_job_done, 0))
        delete j;
}

struct HashImportJob { std::string path; bool bazaar; };
static ImportStats g_import_stats;

static void hash_import_job_fn(void* v) {
    HashImportJob* j = (HashImportJob*)v;
    g_import_stats = ImportStats();
    if (Platform::is_file(j->path))
        g_eng->hash_db().import_hash_file(j->path, g_import_stats);
    delete j;
}

static void hash_import_job_done(void*) {
    hash_out->clear();
    hash_out->add(gui_fmt("Imported %d hash(es), skipped %d duplicate(s).",
        g_import_stats.imported, g_import_stats.skipped).c_str());
    hash_refresh_count();
    gui_set_status("Hash database import finished.");
}

static void hash_import_cb(Fl_Widget*, void*) {
    std::string p = gui_pick_file("Choose a hash list file to import", "*.csv *.txt *");
    if (p.empty()) return;
    HashImportJob* j = new HashImportJob;
    j->path = p;
    j->bazaar = false;
    if (!gui_job_run("hash import", hash_import_job_fn, j, hash_import_job_done, 0))
        delete j;
}

static void build_hashdb_tab(Fl_Group* tab) {
    tab->begin();

    hash_sum = new Fl_Box(12, 10, 500, 20, "");
    hash_sum->box(FL_FLAT_BOX);
    hash_sum->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    Fl_Button* b_lookup = new Fl_Button(12, 36, 200, 26, "Look up a file...");
    b_lookup->callback(hash_lookup_cb);
    Fl_Button* b_import = new Fl_Button(220, 36, 220, 26, "Import hash list...");
    b_import->callback(hash_import_cb);

    hash_out = new Fl_Browser(12, 70, 916, 420);
    tab->end();
    hash_refresh_count();
}

/* ------------------------------------------------------------------ */
/* tab 5: YARA                                                         */
/* ------------------------------------------------------------------ */

static Fl_Input* yara_dir = 0;
static Fl_Box* yara_sum = 0;
static Fl_Browser* yara_matches = 0;
static Fl_Input* yara_file = 0;

static void yara_load_job_fn(void* v) {
    g_eng->yara().load_directory(*(std::string*)v);
    delete (std::string*)v;
}

static void yara_load_job_done(void*) {
    yara_sum->copy_label(gui_fmt("%d YARA rule(s) loaded.",
        (int)g_eng->yara().rule_count()).c_str());
    yara_sum->redraw();
    gui_set_status("YARA rules loaded.");
}

static void yara_load_cb(Fl_Widget*, void*) {
    std::string d = gui_pick_dir("Choose a directory containing YARA rules (.yar/.yara)");
    if (d.empty()) return;
    if (yara_dir) yara_dir->value(gui_dup(d));
    std::string* arg = new std::string(d);
    if (!gui_job_run("YARA load", yara_load_job_fn, arg, yara_load_job_done, 0))
        delete arg;
}

static void yara_clear_cb(Fl_Widget*, void*) {
    g_eng->yara().clear();
    yara_sum->copy_label("0 YARA rule(s) loaded.");
    yara_sum->redraw();
    yara_matches->clear();
}

struct YaraScanJob { std::string path; };
static std::vector<YaraEngine::Match> g_yara_matches;

static void yara_scan_job_fn(void* v) {
    YaraScanJob* j = (YaraScanJob*)v;
    g_yara_matches = g_eng->yara().scan_file(j->path);
    delete j;
}

static void yara_scan_job_done(void*) {
    yara_matches->clear();
    for (size_t i = 0; i < g_yara_matches.size(); i++) {
        const YaraEngine::Match& m = g_yara_matches[i];
        std::string strs;
        for (size_t f = 0; f < m.matched_strings.size() && f < 8; f++) {
            if (f) strs += ", ";
            strs += m.matched_strings[f];
        }
        if (m.matched_strings.size() > 8)
            strs += gui_fmt(", ... (+%d)", (int)m.matched_strings.size() - 8).c_str();
        yara_matches->add(gui_fmt("%s  [sev %d]  %s  %s",
            m.rule.c_str(), (int)m.severity,
            m.description.empty() ? "" : m.description.c_str(),
            strs.empty() ? "" : gui_fmt("(strings: %s)", strs.c_str()).c_str()).c_str());
    }
    if (g_yara_matches.empty())
        yara_matches->add("(no YARA rules matched)");
    gui_set_status(gui_fmt("YARA scan finished: %d match(es).",
        (int)g_yara_matches.size()).c_str());
}

static void yara_scan_cb(Fl_Widget*, void*) {
    std::string p = yara_file->value() ? yara_file->value() : "";
    if (p.empty()) {
        fl_alert("Choose a file to scan first.");
        return;
    }
    YaraScanJob* j = new YaraScanJob;
    j->path = p;
    if (!gui_job_run("YARA scan", yara_scan_job_fn, j, yara_scan_job_done, 0))
        delete j;
}

static void build_yara_tab(Fl_Group* tab) {
    tab->begin();

    Fl_Box* l1 = new Fl_Box(12, 8, 300, 20, "Rules directory:");
    l1->box(FL_FLAT_BOX); l1->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    yara_dir = new Fl_Input(120, 6, 480, 24);
    Fl_Button* b_load = new Fl_Button(608, 6, 130, 24, "Load rules...");
    b_load->callback(yara_load_cb);
    Fl_Button* b_clear = new Fl_Button(746, 6, 100, 24, "Clear");
    b_clear->callback(yara_clear_cb);

    yara_sum = new Fl_Box(12, 34, 500, 20, "0 YARA rule(s) loaded.");
    yara_sum->box(FL_FLAT_BOX);
    yara_sum->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    Fl_Box* l2 = new Fl_Box(12, 58, 300, 20, "File to scan:");
    l2->box(FL_FLAT_BOX); l2->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    yara_file = new Fl_Input(120, 56, 480, 24);
    Fl_Button* b_scan = new Fl_Button(608, 56, 130, 24, "Scan file");
    b_scan->callback(yara_scan_cb);

    yara_matches = new Fl_Browser(12, 86, 916, 400);
    tab->end();
}

/* ------------------------------------------------------------------ */
/* page assembly                                                       */
/* ------------------------------------------------------------------ */

static Fl_Tabs* inv_tabs = 0;

void gui_build_investigate(Fl_Group* g) {
    g->begin();

    Fl_Box* title = new Fl_Box(12, 4, 900, 22, "Investigate");
    title->box(FL_FLAT_BOX);
    title->labelfont(FL_HELVETICA_BOLD);
    title->labelsize(14);
    title->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    inv_tabs = new Fl_Tabs(12, 30, 940, 532);
    inv_tabs->begin();

    Fl_Group* t_sb = new Fl_Group(0, 24, 940, 508, "Sandbox");
    build_sandbox_tab(t_sb);

    Fl_Group* t_pe = new Fl_Group(0, 24, 940, 508, "PE info");
    build_pe_tab(t_pe);

    Fl_Group* t_fn = new Fl_Group(0, 24, 940, 508, "Filename");
    build_filename_tab(t_fn);

    Fl_Group* t_hash = new Fl_Group(0, 24, 940, 508, "Hash DB");
    build_hashdb_tab(t_hash);

    Fl_Group* t_yara = new Fl_Group(0, 24, 940, 508, "YARA");
    build_yara_tab(t_yara);

    inv_tabs->end();
    g->end();
}