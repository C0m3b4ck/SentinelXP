/*
 * SentinelXP GUI - Shields page: Real-time monitor, Network monitor,
 * Port fortifier (three Fl_Tabs).
 *
 * Monitor start/stop toggles call the engine directly (they are quick);
 * event lists are refreshed on demand and while the page is visible.
 */

#include "gui.h"

#include <FL/Fl_Group.H>
#include <FL/Fl_Tabs.H>
#include <FL/Fl_Light_Button.H>
#include <FL/Fl_Button.H>
#include <FL/Fl_Input.H>
#include <FL/Fl_Value_Input.H>
#include <FL/Fl_Browser.H>
#include <FL/Fl_Box.H>
#include <FL/fl_ask.H>

/* ------------------------------------------------------------------ */
/* tab 1: real-time monitor                                            */
/* ------------------------------------------------------------------ */

static Fl_Light_Button* rt_on = 0;
static Fl_Input* rt_dir = 0;
static Fl_Browser* rt_events = 0;
static std::string rt_last;

static void rt_refresh(Fl_Widget* = 0, void* = 0) {
    if (!rt_events) return;
    rt_events->clear();
    const std::vector<FileChangeEvent>& ev = g_eng->realtime().get_recent_events();
    for (size_t i = 0; i < ev.size(); i++) {
        const FileChangeEvent& e = ev[i];
        std::string line = gui_fmt("%s%s  %s  %s  %s",
            e.flagged ? "[!] " : "    ",
            e.timestamp.c_str(),
            e.event_type.c_str(),
            e.filepath.c_str(),
            e.flagged ? "FLAGGED" : "");
        rt_events->add(line.c_str());
    }
    gui_set_status(gui_fmt("Real-time: %s, %d event(s) recorded.",
        g_eng->realtime_running() ? "running" : "stopped",
        (int)ev.size()).c_str());
}

static void rt_toggle_cb(Fl_Widget*, void*) {
    if (g_eng->realtime_running()) {
        g_eng->realtime_stop();
        gui_set_status("Real-time protection stopped.");
    } else {
        std::string dir = rt_dir->value() ? rt_dir->value() : "";
        if (dir.empty()) dir = Platform::temp_dir();
        if (!g_eng->realtime_start(dir)) {
            fl_alert("Real-time protection could not start on:\n%s", dir.c_str());
            if (rt_on) rt_on->value(0);
            return;
        }
        gui_set_status(gui_fmt("Watching: %s", dir.c_str()).c_str());
    }
    if (rt_on) rt_on->value(g_eng->realtime_running() ? 1 : 0);
    rt_refresh();
}

static void rt_clear_cb(Fl_Widget*, void*) {
    g_eng->realtime().clear_events();
    rt_refresh();
}

static void build_realtime_tab(Fl_Group* tab) {
    tab->begin();
    rt_dir = new Fl_Input(12, 10, 620, 24);
    std::string d = Platform::temp_dir();
    rt_dir->value(gui_dup(d));
    Fl_Box* l = new Fl_Box(640, 12, 200, 20, "Directory to watch:");
    l->box(FL_FLAT_BOX); l->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    rt_on = new Fl_Light_Button(12, 42, 180, 28, "Real-time protection");
    rt_on->value(g_eng->realtime_running() ? 1 : 0);
    rt_on->callback(rt_toggle_cb);

    Fl_Button* b_refresh = new Fl_Button(200, 42, 110, 28, "Refresh");
    b_refresh->callback(rt_refresh);

    Fl_Button* b_clear = new Fl_Button(318, 42, 110, 28, "Clear events");
    b_clear->callback(rt_clear_cb);

    rt_events = new Fl_Browser(12, 78, 916, 430);
    tab->end();
    rt_refresh();
}

/* ------------------------------------------------------------------ */
/* tab 2: network monitor                                              */
/* ------------------------------------------------------------------ */

static Fl_Light_Button* net_on = 0;
static Fl_Browser* net_conns = 0;
static Fl_Box* net_stats = 0;
static Fl_Input* url_in = 0;
static Fl_Box* url_out = 0;

static void net_refresh(Fl_Widget* = 0, void* = 0) {
    if (!net_conns) return;
    net_conns->clear();
    const std::vector<ConnectionInfo>& cs = g_eng->network().get_connections();
    int susp = 0;
    for (size_t i = 0; i < cs.size(); i++) {
        const ConnectionInfo& c = cs[i];
        bool bad = g_eng->network().is_connection_suspicious(c);
        if (bad) susp++;
        std::string line = gui_fmt("%s%s:%u -> %s:%u  [%s]  %s (pid %lu)",
            bad ? "[!] " : "    ",
            c.local_addr.c_str(), (unsigned)c.local_port,
            c.remote_addr.c_str(), (unsigned)c.remote_port,
            c.state.c_str(),
            c.process_name.empty() ? "?" : c.process_name.c_str(),
            c.pid);
        net_conns->add(line.c_str());
    }
    std::string s = gui_fmt("%d connection(s), %d suspicious  -  monitor %s",
        (int)cs.size(), susp,
        g_eng->network_running() ? "running" : "stopped");
    net_stats->copy_label(s.c_str());
    net_stats->redraw();
}

static void net_toggle_cb(Fl_Widget*, void*) {
    if (g_eng->network_running()) {
        g_eng->network_stop();
        gui_set_status("Network monitor stopped.");
    } else {
        if (!g_eng->network_start()) {
            fl_alert("Network monitor could not start.");
            if (net_on) net_on->value(0);
            return;
        }
        gui_set_status("Network monitor started.");
    }
    if (net_on) net_on->value(g_eng->network_running() ? 1 : 0);
    net_refresh();
}

static void url_check_cb(Fl_Widget*, void*) {
    std::string u = url_in->value() ? url_in->value() : "";
    if (u.empty()) {
        fl_alert("Enter a URL or domain first.");
        return;
    }
    bool bad = g_eng->network().check_url(u);
    std::string verdict = bad ? "SUSPICIOUS - known threat" : "no known threats";
    url_out->copy_label(("Verdict: " + verdict).c_str());
    url_out->redraw();
    gui_set_status(gui_fmt("URL check: %s -> %s", u.c_str(), verdict.c_str()).c_str());
}

static void net_blacklist_cb(Fl_Widget*, void*) {
    std::string p = gui_pick_file("Choose an IP blacklist file", "*.csv *.txt *");
    if (p.empty()) return;
    if (g_eng->network().load_blacklist(p))
        gui_set_status(gui_fmt("IP blacklist loaded from %s", p.c_str()).c_str());
    else
        fl_alert("Could not read that blacklist file.");
}

static void net_phishing_cb(Fl_Widget*, void*) {
    std::string p = gui_pick_file("Choose a phishing-domain list file", "*.csv *.txt *");
    if (p.empty()) return;
    if (g_eng->network().load_phishing_list(p))
        gui_set_status(gui_fmt("Phishing list loaded from %s", p.c_str()).c_str());
    else
        fl_alert("Could not read that phishing list file.");
}

static void build_network_tab(Fl_Group* tab) {
    tab->begin();
    net_on = new Fl_Light_Button(12, 10, 180, 28, "Network monitor");
    net_on->value(g_eng->network_running() ? 1 : 0);
    net_on->callback(net_toggle_cb);

    Fl_Button* b_refresh = new Fl_Button(200, 10, 110, 28, "Refresh");
    b_refresh->callback(net_refresh);

    net_stats = new Fl_Box(320, 12, 620, 22, "");
    net_stats->box(FL_FLAT_BOX);
    net_stats->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    url_in = new Fl_Input(12, 46, 480, 24);
    Fl_Button* b_url = new Fl_Button(500, 46, 130, 24, "Check URL/domain");
    b_url->callback(url_check_cb);
    url_out = new Fl_Box(640, 48, 300, 20, "");
    url_out->box(FL_FLAT_BOX);
    url_out->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    Fl_Button* b_black = new Fl_Button(12, 78, 180, 24, "Load IP blacklist...");
    b_black->callback(net_blacklist_cb);
    Fl_Button* b_phish = new Fl_Button(200, 78, 190, 24, "Load phishing list...");
    b_phish->callback(net_phishing_cb);
    Fl_Box* list_hint = new Fl_Box(400, 80, 540, 20,
        "Loaded lists are checked against live connections and URL lookups.");
    list_hint->box(FL_FLAT_BOX);
    list_hint->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    net_conns = new Fl_Browser(12, 108, 916, 400);
    tab->end();
    net_refresh();
}

/* ------------------------------------------------------------------ */
/* tab 3: port fortifier                                               */
/* ------------------------------------------------------------------ */

static Fl_Browser* port_rules = 0;
static Fl_Browser* exploit_list = 0;
static Fl_Value_Input* port_in = 0;

static void ports_refresh(Fl_Widget* = 0, void* = 0) {
    if (!port_rules) return;
    port_rules->clear();
    const std::vector<PortRule>& rules = g_eng->fortifier().get_rules();
    for (size_t i = 0; i < rules.size(); i++) {
        const PortRule& r = rules[i];
        std::string line = gui_fmt("%-6u  %-24s  %-10s  %s",
            (unsigned)r.port,
            r.name.empty() ? "-" : r.name.c_str(),
            r.block ? "BLOCKED" : "open",
            r.description.empty() ? "" : r.description.c_str());
        port_rules->add(line.c_str(), (void*)(long)i);
    }
    if (exploit_list) {
        exploit_list->clear();
        const std::vector<ExploitRule>& ex = g_eng->fortifier().get_exploit_status();
        for (size_t i = 0; i < ex.size(); i++) {
            const ExploitRule& e = ex[i];
        std::string line = gui_fmt("%-10d  %-28s  %s  %s",
            e.severity,
            e.name.c_str(),
                e.cve_id.empty() ? "" : e.cve_id.c_str(),
                e.patched ? "patched" : "NOT patched");
            exploit_list->add(line.c_str());
        }
    }
}

static void port_block_cb(Fl_Widget*, void*) {
    unsigned p = (unsigned)port_in->value();
    if (p == 0 || p > 65535) {
        fl_alert("Enter a valid port number (1-65535).");
        return;
    }
    if (g_eng->port_block(p))
        gui_set_status(gui_fmt("Port %u blocked.", p).c_str());
    else
        fl_alert("Could not block port %u.", p);
    ports_refresh();
}

static void port_unblock_cb(Fl_Widget*, void*) {
    unsigned p = (unsigned)port_in->value();
    if (p == 0 || p > 65535) {
        fl_alert("Select or enter a port number first.");
        return;
    }
    if (g_eng->port_unblock(p))
        gui_set_status(gui_fmt("Port %u unblocked.", p).c_str());
    ports_refresh();
}

static void apply_all_cb(Fl_Widget*, void*) {
    if (!gui_confirm("Apply ALL fortifier rules now?\n\n"
                     "This blocks every port marked BLOCKED in the rule list."))
        return;
    if (g_eng->fortify_apply_all())
        gui_set_status("All fortifier rules applied.");
    else
        fl_alert("Applying rules failed (some may need admin rights).");
    ports_refresh();
}

static void restore_all_cb(Fl_Widget*, void*) {
    if (!gui_confirm("Restore ALL ports?\n\n"
                     "This unblocks every port the fortifier manages."))
        return;
    if (g_eng->fortify_restore_all())
        gui_set_status("All ports restored.");
    else
        fl_alert("Restore failed (some may need admin rights).");
    ports_refresh();
}

static void build_ports_tab(Fl_Group* tab) {
    tab->begin();

    Fl_Box* l1 = new Fl_Box(12, 8, 400, 20, "Rule list (port | name | state | description):");
    l1->box(FL_FLAT_BOX); l1->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    port_rules = new Fl_Browser(12, 30, 620, 200);

    Fl_Box* l2 = new Fl_Box(12, 238, 400, 20, "Exploit / patch status:");
    l2->box(FL_FLAT_BOX); l2->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    exploit_list = new Fl_Browser(12, 260, 620, 240);

    port_in = new Fl_Value_Input(648, 30, 100, 24);
    port_in->minimum(1);
    port_in->maximum(65535);
    Fl_Box* pl = new Fl_Box(756, 32, 100, 20, "Port number:");
    pl->box(FL_FLAT_BOX); pl->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    Fl_Button* b_block = new Fl_Button(648, 62, 140, 26, "Block port");
    b_block->callback(port_block_cb);
    Fl_Button* b_unblock = new Fl_Button(796, 62, 140, 26, "Unblock port");
    b_unblock->callback(port_unblock_cb);

    Fl_Button* b_apply = new Fl_Button(648, 96, 140, 26, "Apply all rules...");
    b_apply->callback(apply_all_cb);
    Fl_Button* b_restore = new Fl_Button(796, 96, 140, 26, "Restore all...");
    b_restore->callback(restore_all_cb);

    Fl_Button* b_refresh = new Fl_Button(648, 130, 288, 26, "Refresh");
    b_refresh->callback(ports_refresh);

    Fl_Box* note = new Fl_Box(648, 166, 292, 330,
        "Note: blocking ports below 1024 and some system\n"
        "operations may require administrator rights.\n"
        "The fortifier never blocks ports on its own -\n"
        "every change is made by an explicit button press\n"
        "here, and bulk actions ask for confirmation.");
    note->box(FL_FLAT_BOX);
    note->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE | FL_ALIGN_TOP);
    note->labelsize(11);

    tab->end();
    ports_refresh();
}

/* ------------------------------------------------------------------ */
/* page assembly                                                       */
/* ------------------------------------------------------------------ */

static Fl_Tabs* shields_tabs = 0;

void gui_build_shields(Fl_Group* g) {
    g->begin();

    Fl_Box* title = new Fl_Box(12, 4, 900, 22, "Shields");
    title->box(FL_FLAT_BOX);
    title->labelfont(FL_HELVETICA_BOLD);
    title->labelsize(14);
    title->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    shields_tabs = new Fl_Tabs(12, 30, 940, 532);
    shields_tabs->begin();

    Fl_Group* t1 = new Fl_Group(0, 24, 940, 508, "Real-time");
    build_realtime_tab(t1);

    Fl_Group* t2 = new Fl_Group(0, 24, 940, 508, "Network");
    build_network_tab(t2);

    Fl_Group* t3 = new Fl_Group(0, 24, 940, 508, "Ports");
    build_ports_tab(t3);

    shields_tabs->end();
    g->end();
}

void gui_refresh_shields() {
    if (rt_on) rt_on->value(g_eng->realtime_running() ? 1 : 0);
    if (net_on) net_on->value(g_eng->network_running() ? 1 : 0);
    rt_refresh();
    net_refresh();
    ports_refresh();
}