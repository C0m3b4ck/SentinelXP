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

/* The main window (owned by main.cpp); 0 before gui_build_ui(). */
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

/* ---- page builders / refreshers (implemented across the gui sources) ---- */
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

void gui_build_tools(Fl_Group* g);
void gui_drain_watchdog();              /* called from gui_tick while running */

void gui_build_investigate(Fl_Group* g);

void gui_build_settings(Fl_Group* g);
void gui_refresh_settings();
bool gui_save_settings();               /* ini + hardening answers */

void gui_build_about(Fl_Group* g);

/* ---- hidden design export (--export-fl): write a FLUID (.fl) file
   describing the live widget tree; see src/gui/export_fl.cpp ---- */
void gui_export_fl(const char* path);

/* ---- navigation ---- */
void gui_goto_page(int page);
void gui_back();
void gui_forward();

/* ---- timer tick (registered once from main) ---- */
void gui_tick();

#endif /* SENTINEL_GUI_H */