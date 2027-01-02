/*
 * SentinelXP GUI - the Fortification window.
 *
 * A programmatic widget group, NOT part of the fluid design: the user asked
 * for a "Fortification" button (Home page, src/gui/main.cpp) that opens port
 * and service hardening in one place.  Everything here goes through the
 * engine - the same APIs the Shields "Ports" tab uses, plus
 * Services::set_enabled() for services.  The window is built once and
 * reused; closing it hides it (the Home button re-shows it).
 */

#include "gui.h"

#include "sentinel/services.h"

#include <FL/Fl_Button.H>
#include <FL/Fl_Value_Input.H>
#include <FL/Fl_Browser.H>
#include <FL/Fl_Box.H>
#include <FL/fl_ask.H>

/* ------------------------------------------------------------------ */
/* widgets (built once, in gui_fortify_show)                           */
/* ------------------------------------------------------------------ */

static Fl_Window* f_win = 0;
static Fl_Value_Input* f_port_in = 0;
static Fl_Browser* f_rules = 0;
static Fl_Browser* f_svcs = 0;
static Fl_Box* f_status = 0;
static std::vector<LocalServiceState> f_svc_list;   /* parallel to f_svcs */

static void f_set(const char* msg) {
    if (f_status) f_status->copy_label(msg);
}

/* ---- ports ---- */

static void f_refresh_rules() {
    if (!f_rules) return;
    f_rules->clear();
    const std::vector<PortRule>& rules = g_eng->fortifier().get_rules();
    for (size_t i = 0; i < rules.size(); i++) {
        const PortRule& r = rules[i];
        std::string line = gui_fmt("%-6u  %-24s  %-8s  %s",
            (unsigned)r.port,
            r.name.empty() ? "-" : r.name.c_str(),
            r.block ? "BLOCKED" : "open",
            r.description.empty() ? "" : r.description.c_str());
        f_rules->add(line.c_str(), (void*)(long)i);
    }
}

static void f_block_cb(Fl_Widget*, void*) {
    unsigned p = (unsigned)f_port_in->value();
    if (p == 0 || p > 65535) {
        fl_alert("Enter a valid port number (1-65535).");
        return;
    }
    if (g_eng->port_block(p))
        f_set(gui_fmt("Port %u blocked.", p).c_str());
    else
        fl_alert("Could not block port %u (administrator rights may be needed).", p);
    f_refresh_rules();
}

static void f_unblock_cb(Fl_Widget*, void*) {
    unsigned p = (unsigned)f_port_in->value();
    if (p == 0 || p > 65535) {
        fl_alert("Enter a valid port number (1-65535).");
        return;
    }
    if (g_eng->port_unblock(p))
        f_set(gui_fmt("Port %u unblocked.", p).c_str());
    else
        fl_alert("Could not unblock port %u (administrator rights may be needed).", p);
    f_refresh_rules();
}

static void f_apply_all_cb(Fl_Widget*, void*) {
    if (!gui_confirm("Apply ALL fortifier rules now?\n\n"
                     "This blocks every port marked BLOCKED in the rule list."))
        return;
    if (g_eng->fortify_apply_all())
        f_set("All fortifier rules applied.");
    else
        fl_alert("Applying rules failed (some may need admin rights).");
    f_refresh_rules();
}

static void f_restore_all_cb(Fl_Widget*, void*) {
    if (!gui_confirm("Restore ALL ports?\n\n"
                     "This unblocks every port the fortifier manages."))
        return;
    if (g_eng->fortify_restore_all())
        f_set("All ports restored.");
    else
        fl_alert("Restore failed (some may need admin rights).");
    f_refresh_rules();
}

/* ---- services ---- */

static void f_refresh_services() {
    if (!f_svcs) return;
    f_svcs->clear();
    f_svc_list.clear();
    const std::vector<LocalServiceState>& sv = g_eng->hardening_service_states();
    for (size_t i = 0; i < sv.size(); i++) {
        const LocalServiceState& s = sv[i];
        std::string line = gui_fmt("%-18s  %-26s  %-7s  %s",
            s.service_name.c_str(),
            s.display_name.c_str(),
            !s.present ? "absent" : (s.running ? "running" : "stopped"),
            s.critical ? "[protected]" : "");
        f_svcs->add(line.c_str(), (void*)(long)f_svc_list.size());
        f_svc_list.push_back(s);
    }
}

static const LocalServiceState* f_selected() {
    if (!f_svcs) return 0;
    int v = f_svcs->value();
    if (v < 1 || v > (int)f_svc_list.size()) return 0;
    return &f_svc_list[v - 1];
}

static void f_disable_cb(Fl_Widget*, void*) {
    const LocalServiceState* s = f_selected();
    if (!s) {
        fl_alert("Select a service in the list first.");
        return;
    }
    if (s->critical) {
        fl_alert("\"%s\" (%s) is a critical system service.\n"
                 "SentinelXP never changes it.",
                 s->service_name.c_str(), s->display_name.c_str());
        return;
    }
    if (!gui_confirm("Disable service \"%s\" (%s)?\n\n"
                     "It will be stopped and will not start again until "
                     "re-enabled.",
                     s->service_name.c_str(), s->display_name.c_str()))
        return;
    std::string err;
    if (Services::set_enabled(s->service_name, false, err))
        f_set(gui_fmt("Service %s disabled.", s->service_name.c_str()).c_str());
    else if (!err.empty())
        fl_alert("%s", err.c_str());
    f_refresh_services();
}

static void f_enable_cb(Fl_Widget*, void*) {
    const LocalServiceState* s = f_selected();
    if (!s) {
        fl_alert("Select a service in the list first.");
        return;
    }
    if (s->critical) {
        fl_alert("\"%s\" (%s) is a critical system service.\n"
                 "SentinelXP never changes it.",
                 s->service_name.c_str(), s->display_name.c_str());
        return;
    }
    if (!gui_confirm("Enable service \"%s\" (%s)?\n\n"
                     "It will be set to start automatically and started now.",
                     s->service_name.c_str(), s->display_name.c_str()))
        return;
    std::string err;
    if (Services::set_enabled(s->service_name, true, err))
        f_set(gui_fmt("Service %s enabled.", s->service_name.c_str()).c_str());
    else if (!err.empty())
        fl_alert("%s", err.c_str());
    f_refresh_services();
}

static void f_refresh_cb(Fl_Widget*, void*) {
    f_refresh_rules();
    f_refresh_services();
    f_set("Refreshed.");
}

/* ---- window ---- */

/* Closing the window hides it instead of destroying it; the Home button
   re-shows the same instance. */
static void f_close_cb(Fl_Widget*, void*) {
    if (f_win) f_win->hide();
}

void gui_fortify_show() {
    if (!g_eng) return;

    if (!f_win) {
        f_win = new Fl_Window(640, 470, "Fortification");
        f_win->begin();

        /* Ports section */
        Fl_Group* ports = new Fl_Group(10, 10, 620, 235, "Ports");
        ports->begin();
        Fl_Box port_lbl(20, 34, 85, 20, "Port number:");
        (void)port_lbl;
        f_port_in = new Fl_Value_Input(110, 30, 80, 25);
        f_port_in->minimum(1);
        f_port_in->maximum(65535);
        Fl_Button b_block(198, 30, 90, 25, "Block port");
        b_block.callback(f_block_cb);
        Fl_Button b_unblock(292, 30, 98, 25, "Unblock port");
        b_unblock.callback(f_unblock_cb);
        Fl_Button b_apply(394, 30, 116, 25, "Apply all rules...");
        b_apply.callback(f_apply_all_cb);
        Fl_Button b_restore(514, 30, 108, 25, "Restore all...");
        b_restore.callback(f_restore_all_cb);
        f_rules = new Fl_Browser(20, 62, 600, 175);
        ports->end();

        /* Services section */
        Fl_Group* svcs = new Fl_Group(10, 250, 620, 172, "Services");
        svcs->begin();
        f_svcs = new Fl_Browser(20, 272, 440, 122);
        Fl_Button b_dis(470, 272, 152, 25, "Disable selected");
        b_dis.callback(f_disable_cb);
        Fl_Button b_en(470, 300, 152, 25, "Enable selected");
        b_en.callback(f_enable_cb);
        Fl_Button b_ref(470, 328, 152, 25, "Refresh");
        b_ref.callback(f_refresh_cb);
        Fl_Box note(20, 398, 600, 18,
                    "Critical services (RPC, EventLog, ...) are protected; "
                    "some changes need admin rights.");
        (void)note;
        svcs->end();

        /* Status line */
        f_status = new Fl_Box(10, 428, 620, 30, "");
        f_status->box(FL_FLAT_BOX);
        f_status->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE | FL_ALIGN_CLIP);

        f_win->end();
        f_win->callback(f_close_cb);
    }

    f_refresh_rules();
    f_refresh_services();
    f_set("Block ports and harden services. Changes may need administrator rights.");
    f_win->show();
}