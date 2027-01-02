#ifndef SENTINEL_GUI_H
#define SENTINEL_GUI_H

/*
 * SentinelXP GUI - shared declarations.
 *
 * FLTK 1.1.x (vendored in third_party/fltk-1.1.10), C++98, Win9x/XP-era
 * look.  The GUI is a thin front-end over SentinelEngine (the single
 * engine API - see docs/gui-integration.md); it owns no engine logic.
 *
 * Threading model (see gui-integration.md):
 *   - ALL widget access happens on the UI thread.
 *   - Long engine operations (scans, cache analyze/clean, sandbox runs,
 *     hash lookups, YARA scans, integrity checks, rootkit scans, ...) run
 *     on ONE background worker via gui_job_run(); the UI polls the job
 *     slot from a 150 ms timer (gui_tick) and never blocks.
 *   - Worker threads never touch FLTK widgets.  Results are handed back
 *     through the job's on_done callback, which runs on the UI thread.
 */

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include <FL/Fl.H>
#include <FL/Fl_Window.H>
#include <FL/Fl_Group.H>

#include "sentinel/engine.h"
#include "sentinel/app_state.h"
#include "sentinel/platform.h"

/* Pages, in toolbar order. */
enum GuiPage {
    PAGE_HOME = 0,
    PAGE_SCAN,
    PAGE_QUARANTINE,
    PAGE_SHIELDS,
    PAGE_TOOLS,
    PAGE_INVESTIGATE,
    PAGE_SETTINGS,
    PAGE_ABOUT,
    PAGE_COUNT
};

extern SentinelEngine* g_eng;

/* The main window (owned by main.cpp); 0 until the generated design
   window is built and bound. */
Fl_Window* gui_window();

/* ---- status bar ---- */
void gui_set_status(const std::string& msg);

/* ---- modal pickers (UI thread only; block with a nested wait loop) ---- */
std::string gui_pick_file(const char* title, const char* pattern);
std::string gui_pick_dir(const char* title);

/* ---- paths ---- */
const char* gui_hardening_path();   /* <config_dir>/hardening.conf */

/* ---- confirmation (fl_choice No/Yes; true = user confirmed) ---- */
bool gui_confirm(const char* fmt, ...);

/* ---- single background job slot ---- */
typedef void (*GuiJobFn)(void*);

struct GuiJob {
    GuiJobFn fn;            /* runs on the worker thread */
    void* arg;              /* owned by the caller until the job finishes */
    void (*on_done)(void*); /* runs on the UI thread when done (may be 0) */
    void* on_done_arg;
    volatile long done;     /* 1 once fn() returned (see job thunk) */
    bool active;
    char name[64];
};

extern GuiJob g_job;

/* Returns false when another job is already running (caller stays idle). */
bool gui_job_run(const char* name, GuiJobFn fn, void* arg,
                 void (*on_done)(void*), void* on_done_arg);
bool gui_job_busy();

/* ---- formatting helpers ---- */
std::string gui_fmt(const char* fmt, ...);
/* FLTK 1.1 adopts label/value strings without copying; use for strings
   that would otherwise dangle (process-lifetime, never freed). */
const char* gui_dup(const std::string& s);
std::string gui_bytes(long long n);
std::string gui_now();

/* ---- page binders / refreshers (implemented across the gui sources).
   Each gui_build_X locates the controls the user drew in sentinelxp.fl
   (compiled to build/gen/sentinelxp_gen.cxx at build time) and wires the
   engine behaviour to them; it never creates, moves or resizes widgets, so
   the rendered design stays pixel-identical to the .fl.  See the binding
   helpers at the bottom of this header. ---- */
void gui_build_home(Fl_Group* g);
void gui_update_home();                 /* lights + counters (cheap, per tick) */
void gui_scan_start(int mode);          /* 0=quick 1=full; switches to Scan page */

void gui_build_scan(Fl_Group* g);
void gui_update_scan();                 /* progress + counters while scanning */
void gui_refresh_scan();                /* re-sync option checkboxes from state */

void gui_build_quarantine(Fl_Group* g);
void gui_refresh_quarantine();

void gui_build_shields(Fl_Group* g);
void gui_refresh_shields();

/* Fortification window (programmatic; not part of the fluid design):
   port + service hardening, opened from the Home page button. */
void gui_fortify_show();

void gui_build_tools(Fl_Group* g);
void gui_drain_watchdog();              /* called from gui_tick while running */

void gui_build_investigate(Fl_Group* g);

void gui_build_settings(Fl_Group* g);
void gui_refresh_settings();
bool gui_save_settings();               /* ini + hardening answers */

void gui_build_about(Fl_Group* g);

/* ---- navigation ---- */
void gui_goto_page(int page);
void gui_back();
void gui_forward();

/* ---- timer tick (registered once from main) ---- */
void gui_tick();

/* ---- generated-tree binding helpers -------------------------------------
 * The widget tree is generated at build time from the user's sentinelxp.fl
 * (see tools/fluid_gen.py).  Page binders locate controls in that tree at
 * runtime - by label, or by type for the unlabeled ones - instead of creating
 * them.  Redrawing the layout in fluid therefore never requires a code
 * change, and renaming or deleting a control can only ever disable that one
 * control (with a stderr warning); it never breaks the build.  A 0 return
 * means "not found" - treat it as an inert control. */

/* First widget under `root` (depth-first, child order) whose label() matches
   `label` byte-exactly (labels may contain newlines).  0 if none. */
Fl_Widget* gui_find(Fl_Widget* root, const char* label);

/* Same, but matches when label() merely CONTAINS `substr` - for controls
   whose text is refreshed at runtime (home counters, settings path
   readout), whose design-time placeholder label must not have to match
   exactly. */
Fl_Widget* gui_find_sub(Fl_Widget* root, const char* substr);

/* gui_find + dynamic_cast to T*.  Warns on stderr and returns 0 when the
   label is absent or the widget is not a T. */
template<typename T>
T* gui_bind(Fl_Widget* root, const char* label) {
    Fl_Widget* w = gui_find(root, label);
    T* t = (w != 0) ? dynamic_cast<T*>(w) : static_cast<T*>(0);
    if (t == static_cast<T*>(0))
        fprintf(stderr, "sentinelxp-gui: control '%s' not found - it will be "
                        "inert (keep fluid labels stable)\n",
                (label != 0) ? label : "?");
    return t;
}

namespace gui_bind_detail {
template<typename T>
void collect(Fl_Widget* w, std::vector<T*>& out) {
    if (w == 0) return;
    T* t = dynamic_cast<T*>(w);
    if (t != static_cast<T*>(0)) out.push_back(t);
    /* FLTK 1.1 declares children()/child() on Fl_Group only, not on
       Fl_Widget, so recurse through the group cast; anything that is not a
       group is a leaf. */
    Fl_Group* g = dynamic_cast<Fl_Group*>(w);
    if (g == 0) return;
    for (int i = 0; i < g->children(); i++)
        collect(g->child(i), out);
}
}

/* Every widget under `root` that is a T, in child order.  NB: T also matches
   subclasses (Fl_Button matches Fl_Light_Button / Fl_Round_Button, ...). */
template<typename T>
std::vector<T*> gui_all(Fl_Widget* root) {
    std::vector<T*> out;
    gui_bind_detail::collect<T>(root, out);
    return out;
}

/* First widget under `root` that is a T, or 0.  For the unlabeled controls
   (inputs, browsers, progress bars, text displays). */
template<typename T>
T* gui_first(Fl_Widget* root) {
    std::vector<T*> v = gui_all<T>(root);
    return v.empty() ? static_cast<T*>(0) : v[0];
}

#endif /* SENTINEL_GUI_H */