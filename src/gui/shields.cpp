/*
 * SentinelXP GUI - Shields page: Real-time monitor, Clipboard protector,
 * Network monitor, List management, Packet capture, Port fortifier
 * (six Fl_Tabs).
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
/* tab 2: clipboard protector                                          */
/* ------------------------------------------------------------------ */

static Fl_Light_Button* clip_on = 0;
static Fl_Browser* clip_events = 0;
static Fl_Box* clip_hint = 0;

static void clip_refresh(Fl_Widget* = 0, void* = 0) {
    if (!clip_events) return;
    bool enabled = g_eng->state().clipboard_protector;
    if (clip_on) {
        clip_on->value((enabled && g_eng->clipboard_running()) ? 1 : 0);
        if (enabled) clip_on->activate();
        else clip_on->deactivate();
    }
    if (clip_hint) {
        if (enabled) clip_hint->hide();
        else clip_hint->show();
    }
    clip_events->clear();
    /* engine keeps the newest 200 events, newest last -> display newest first */
    const std::vector<ClipboardEvent> ev = g_eng->clipboard().get_recent_events();
    for (size_t i = ev.size(); i-- > 0;) {
        const ClipboardEvent& e = ev[i];
        std::string line;
        if (e.flagged)
            line = gui_fmt("[%s] FLAGGED %s - %s (%u chars)",
                e.timestamp.c_str(),
                e.flag_reason.empty() ? "clipboard content" : e.flag_reason.c_str(),
                e.preview.c_str(), (unsigned)e.length);
        else
            line = gui_fmt("[%s] %s (%u chars)",
                e.timestamp.c_str(), e.preview.c_str(), (unsigned)e.length);
        clip_events->add(line.c_str());
    }
}

static void clip_toggle_cb(Fl_Widget*, void*) {
    if (g_eng->clipboard_running()) {
        g_eng->clipboard_stop();
        gui_set_status("Clipboard protection stopped.");
    } else {
        if (!g_eng->clipboard_start()) {
            std::string err = g_eng->clipboard().last_error();
            if (err.empty())
                fl_alert("Clipboard protection could not start.");
            else
                fl_alert("Clipboard protection could not start:\n%s", err.c_str());
            if (clip_on) clip_on->value(0);
            return;
        }
        gui_set_status("Clipboard protection started.");
    }
    if (clip_on) clip_on->value(g_eng->clipboard_running() ? 1 : 0);
    clip_refresh();
}

static void clip_clear_cb(Fl_Widget*, void*) {
    g_eng->clipboard().clear_events();
    clip_refresh();
}

static void build_clipboard_tab(Fl_Group* tab) {
    tab->begin();
    clip_on = new Fl_Light_Button(12, 10, 220, 28, "Clipboard protection");
    clip_on->callback(clip_toggle_cb);
    Fl_Button* b_clear = new Fl_Button(240, 10, 120, 28, "Clear events");
    b_clear->callback(clip_clear_cb);
    clip_hint = new Fl_Box(380, 12, 560, 22,
        "Clipboard protection is disabled - enable it in Settings.");
    clip_hint->box(FL_FLAT_BOX);
    clip_hint->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    clip_events = new Fl_Browser(12, 46, 916, 462);
    tab->end();
    clip_refresh();
}

/* ------------------------------------------------------------------ */
/* tab 3: network monitor                                              */
/* ------------------------------------------------------------------ */

static Fl_Light_Button* net_on = 0;
static Fl_Browser* net_conns = 0;
static Fl_Box* net_stats = 0;
static Fl_Input* url_in = 0;
static Fl_Box* url_out = 0;
static Fl_Box* net_gate_hint = 0;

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
    if (net_gate_hint) {
        std::string h = gui_fmt("Blacklist matching: %s  -  Anti-phishing checks: %s  (toggle in Settings)",
            g_eng->state().enable_blacklist ? "ON" : "OFF",
            g_eng->state().anti_phishing ? "ON" : "OFF");
        net_gate_hint->copy_label(h.c_str());
        net_gate_hint->redraw();
    }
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
    net_gate_hint = new Fl_Box(400, 80, 540, 20,
        "Blacklist matching: -  -  Anti-phishing checks: - (toggle in Settings)");
    net_gate_hint->box(FL_FLAT_BOX);
    net_gate_hint->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    net_conns = new Fl_Browser(12, 108, 916, 400);
    tab->end();
    net_refresh();
}

/* ------------------------------------------------------------------ */
/* tab 4: list management (IP blacklist + phishing domains)            */
/* ------------------------------------------------------------------ */

static Fl_Browser* bl_list = 0;
static Fl_Browser* ph_list = 0;
static Fl_Input* bl_ip = 0;
static Fl_Input* bl_country = 0;
static Fl_Input* bl_reason = 0;
static Fl_Input* ph_domain = 0;
static Fl_Input* ph_target = 0;
static Fl_Value_Input* ph_sev = 0;
static Fl_Box* lists_status = 0;

static void lists_refresh(Fl_Widget* = 0, void* = 0) {
    if (!bl_list || !ph_list) return;
    bl_list->clear();
    const std::vector<BlacklistEntry>& bl = g_eng->network().get_blacklist();
    for (size_t i = 0; i < bl.size(); i++) {
        const BlacklistEntry& e = bl[i];
        std::string line = gui_fmt("%s | %s | %s",
            e.ip.c_str(),
            e.country.empty() ? "-" : e.country.c_str(),
            e.reason.empty() ? "-" : e.reason.c_str());
        bl_list->add(line.c_str());
    }
    ph_list->clear();
    const std::vector<PhishingEntry>& ph = g_eng->network().get_phishing_list();
    for (size_t i = 0; i < ph.size(); i++) {
        const PhishingEntry& e = ph[i];
        std::string line = gui_fmt("%s | %s | %d",
            e.domain.c_str(),
            e.target_site.empty() ? "-" : e.target_site.c_str(),
            e.severity);
        ph_list->add(line.c_str());
    }
    if (lists_status) {
        std::string s = gui_fmt("%d blacklist entries, %d phishing domains.",
            (int)bl.size(), (int)ph.size());
        lists_status->copy_label(s.c_str());
        lists_status->redraw();
    }
}

static void bl_add_cb(Fl_Widget*, void*) {
    std::string ip = bl_ip->value() ? bl_ip->value() : "";
    if (ip.empty()) { fl_alert("Enter an IP address first."); return; }
    std::string country = bl_country->value() ? bl_country->value() : "";
    std::string reason = bl_reason->value() ? bl_reason->value() : "";
    if (g_eng->blacklist_add(ip, country, reason))
        gui_set_status(gui_fmt("Added %s to the IP blacklist.", ip.c_str()).c_str());
    else
        fl_alert("Could not add %s (already listed?).", ip.c_str());
    lists_refresh();
}

static void bl_remove_cb(Fl_Widget*, void*) {
    std::string ip = bl_ip->value() ? bl_ip->value() : "";
    if (ip.empty()) { fl_alert("Enter the IP address to remove first."); return; }
    if (g_eng->blacklist_remove(ip))
        gui_set_status(gui_fmt("Removed %s from the IP blacklist.", ip.c_str()).c_str());
    else
        fl_alert("%s is not on the blacklist.", ip.c_str());
    lists_refresh();
}

static void ph_add_cb(Fl_Widget*, void*) {
    std::string domain = ph_domain->value() ? ph_domain->value() : "";
    if (domain.empty()) { fl_alert("Enter a domain first."); return; }
    std::string target = ph_target->value() ? ph_target->value() : "";
    int sev = (int)ph_sev->value();
    if (g_eng->phishing_add(domain, target, sev))
        gui_set_status(gui_fmt("Added %s to the phishing list.", domain.c_str()).c_str());
    else
        fl_alert("Could not add %s (already listed?).", domain.c_str());
    lists_refresh();
}

static void ph_remove_cb(Fl_Widget*, void*) {
    std::string domain = ph_domain->value() ? ph_domain->value() : "";
    if (domain.empty()) { fl_alert("Enter the domain to remove first."); return; }
    if (g_eng->phishing_remove(domain))
        gui_set_status(gui_fmt("Removed %s from the phishing list.", domain.c_str()).c_str());
    else
        fl_alert("%s is not on the phishing list.", domain.c_str());
    lists_refresh();
}

static void lists_save_cb(Fl_Widget*, void*) {
    bool ok_bl = g_eng->blacklist_save();
    bool ok_ph = g_eng->phishing_save();
    if (ok_bl && ok_ph) {
        gui_set_status("IP blacklist and phishing list saved.");
    } else {
        fl_alert("Could not save the %s.",
            (!ok_bl && !ok_ph) ? "lists" : (!ok_bl ? "IP blacklist" : "phishing list"));
    }
    lists_refresh();
}

static void lists_reload_cb(Fl_Widget*, void*) {
    bool ok_bl = g_eng->blacklist_reload();
    bool ok_ph = g_eng->phishing_reload();
    if (ok_bl && ok_ph) {
        gui_set_status("IP blacklist and phishing list reloaded from disk.");
    } else {
        fl_alert("Could not reload one or both lists from disk.");
    }
    lists_refresh();
}

static void build_lists_tab(Fl_Group* tab) {
    tab->begin();

    Fl_Box* l1 = new Fl_Box(12, 8, 440, 20, "IP blacklist (ip | country | reason):");
    l1->box(FL_FLAT_BOX); l1->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    bl_list = new Fl_Browser(12, 30, 440, 300);

    bl_ip = new Fl_Input(12, 340, 140, 24);
    bl_country = new Fl_Input(160, 340, 120, 24);
    bl_reason = new Fl_Input(288, 340, 164, 24);
    Fl_Button* b_bl_add = new Fl_Button(12, 372, 90, 26, "Add");
    b_bl_add->callback(bl_add_cb);
    Fl_Button* b_bl_rm = new Fl_Button(110, 372, 90, 26, "Remove");
    b_bl_rm->callback(bl_remove_cb);

    Fl_Box* l2 = new Fl_Box(480, 8, 440, 20, "Phishing domains (domain | target | severity):");
    l2->box(FL_FLAT_BOX); l2->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);
    ph_list = new Fl_Browser(480, 30, 440, 300);

    ph_domain = new Fl_Input(480, 340, 180, 24);
    ph_target = new Fl_Input(668, 340, 130, 24);
    ph_sev = new Fl_Value_Input(806, 340, 120, 24);
    ph_sev->minimum(1);
    ph_sev->maximum(3);
    ph_sev->value(1);
    Fl_Button* b_ph_add = new Fl_Button(480, 372, 90, 26, "Add");
    b_ph_add->callback(ph_add_cb);
    Fl_Button* b_ph_rm = new Fl_Button(578, 372, 90, 26, "Remove");
    b_ph_rm->callback(ph_remove_cb);

    Fl_Button* b_save = new Fl_Button(12, 410, 120, 26, "Save lists");
    b_save->callback(lists_save_cb);
    Fl_Button* b_reload = new Fl_Button(140, 410, 120, 26, "Reload lists");
    b_reload->callback(lists_reload_cb);
    lists_status = new Fl_Box(270, 412, 660, 22, "");
    lists_status->box(FL_FLAT_BOX);
    lists_status->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    tab->end();
    lists_refresh();
}

/* ------------------------------------------------------------------ */
/* tab 5: packet capture                                               */
/* ------------------------------------------------------------------ */

static Fl_Input* cap_iface = 0;
static Fl_Light_Button* cap_on = 0;
static Fl_Browser* cap_pkts = 0;

static void cap_refresh(Fl_Widget* = 0, void* = 0) {
    if (!cap_pkts) return;
    bool enabled = g_eng->state().packet_inspector;
    if (cap_on) {
        cap_on->value((enabled && g_eng->packet_capturing()) ? 1 : 0);
        if (enabled) cap_on->activate();
        else cap_on->deactivate();
    }
    cap_pkts->clear();
    /* ring holds up to max_packets (default 5000); show newest 500 first */
    const std::vector<PacketInspector::PacketInfo> pkts =
        g_eng->packet_inspector().get_captured_packets();
    size_t start = pkts.size() > 500 ? pkts.size() - 500 : 0;
    for (size_t i = pkts.size(); i-- > start;) {
        const PacketInspector::PacketInfo& p = pkts[i];
        std::string line;
        if (p.flagged)
            line = gui_fmt("[%s] FLAGGED %s - %s:%u -> %s:%u  %s  %d bytes",
                p.timestamp.c_str(),
                p.flag_reason.empty() ? "flagged" : p.flag_reason.c_str(),
                p.src_ip.c_str(), (unsigned)p.src_port,
                p.dst_ip.c_str(), (unsigned)p.dst_port,
                p.protocol.c_str(), p.size);
        else
            line = gui_fmt("[%s] %s:%u -> %s:%u  %s  %d bytes",
                p.timestamp.c_str(),
                p.src_ip.c_str(), (unsigned)p.src_port,
                p.dst_ip.c_str(), (unsigned)p.dst_port,
                p.protocol.c_str(), p.size);
        cap_pkts->add(line.c_str());
    }
}

static void cap_toggle_cb(Fl_Widget*, void*) {
    if (g_eng->packet_capturing()) {
        g_eng->packet_stop();
        gui_set_status("Packet capture stopped.");
    } else {
        std::string iface = cap_iface->value() ? cap_iface->value() : "";
        if (!g_eng->packet_start(iface)) {
            std::string err = g_eng->packet_inspector().last_error();
            gui_set_status(err.empty() ? "Packet capture could not start." : err.c_str());
            if (cap_on) cap_on->value(0);
            return;
        }
        gui_set_status(iface.empty()
            ? "Packet capture started (all interfaces)."
            : gui_fmt("Packet capture started on %s.", iface.c_str()).c_str());
    }
    if (cap_on) cap_on->value(g_eng->packet_capturing() ? 1 : 0);
    cap_refresh();
}

static void cap_clear_cb(Fl_Widget*, void*) {
    g_eng->packet_inspector().clear_captured();
    cap_refresh();
}

static void build_capture_tab(Fl_Group* tab) {
    tab->begin();
    cap_iface = new Fl_Input(12, 10, 200, 24);
    Fl_Box* iface_hint = new Fl_Box(220, 12, 200, 20, "empty = all interfaces");
    iface_hint->box(FL_FLAT_BOX);
    iface_hint->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    cap_on = new Fl_Light_Button(12, 42, 180, 28, "Capturing");
    cap_on->callback(cap_toggle_cb);
    Fl_Button* b_clear = new Fl_Button(200, 42, 110, 28, "Clear");
    b_clear->callback(cap_clear_cb);
    /* the packet browser runs to the bottom of the tab, so the privilege
       note lives beside the toggles instead of below the browser */
    Fl_Box* root_note = new Fl_Box(330, 46, 600, 20,
        "Capture requires root (Linux) / Administrator (Windows).");
    root_note->box(FL_FLAT_BOX);
    root_note->align(FL_ALIGN_LEFT | FL_ALIGN_INSIDE);

    cap_pkts = new Fl_Browser(12, 78, 916, 430);
    tab->end();
    cap_refresh();
}

/* ------------------------------------------------------------------ */
/* tab 6: port fortifier                                               */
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

    Fl_Group* t2 = new Fl_Group(0, 24, 940, 508, "Clipboard");
    build_clipboard_tab(t2);

    Fl_Group* t3 = new Fl_Group(0, 24, 940, 508, "Network");
    build_network_tab(t3);

    Fl_Group* t4 = new Fl_Group(0, 24, 940, 508, "Lists");
    build_lists_tab(t4);

    Fl_Group* t5 = new Fl_Group(0, 24, 940, 508, "Capture");
    build_capture_tab(t5);

    Fl_Group* t6 = new Fl_Group(0, 24, 940, 508, "Ports");
    build_ports_tab(t6);

    shields_tabs->end();
    g->end();
}

void gui_refresh_shields() {
    if (rt_on) rt_on->value(g_eng->realtime_running() ? 1 : 0);
    if (net_on) net_on->value(g_eng->network_running() ? 1 : 0);
    rt_refresh();
    net_refresh();
    clip_refresh();
    lists_refresh();
    cap_refresh();
    ports_refresh();
}