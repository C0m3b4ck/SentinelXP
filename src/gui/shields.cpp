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
/* design-tree binding helpers (local)                                  */
/* ------------------------------------------------------------------ */

/* First Fl_Box under `root` whose label contains `sub`, else 0.
   Used for the unlabeled/refreshed boxes whose design-time text differs. */
static Fl_Box* find_box_by_substr(Fl_Widget* root, const char* sub) {
    if (!root || !sub) return 0;
    std::vector<Fl_Box*> boxes = gui_all<Fl_Box>(root);
    for (size_t i = 0; i < boxes.size(); i++) {
        const char* l = boxes[i]->label();
        if (l && strstr(l, sub)) return boxes[i];
    }
    return 0;
}

/* Every Fl_Button under `root` labeled exactly `label`, in child order.
   For labels the design repeats within one tab ("Add"/"Remove"). */
static std::vector<Fl_Button*> find_buttons_by_label(Fl_Widget* root, const char* label) {
    std::vector<Fl_Button*> out;
    if (!root || !label) return out;
    std::vector<Fl_Button*> all = gui_all<Fl_Button>(root);
    for (size_t i = 0; i < all.size(); i++) {
        Fl_Button* b = all[i];
        if (b->label() && strcmp(b->label(), label) == 0)
            out.push_back(b);
    }
    return out;
}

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
    if (!tab) return;

    rt_dir = gui_first<Fl_Input>(tab);
    if (rt_dir) {
        std::string d = Platform::temp_dir();
        rt_dir->value(gui_dup(d));
    } else {
        fprintf(stderr, "sentinelxp-gui: 'Real-time' directory input not found - it will be inert\n");
    }

    rt_on = gui_bind<Fl_Light_Button>(tab, "Real-time protection");
    if (rt_on) {
        rt_on->value(g_eng->realtime_running() ? 1 : 0);
        rt_on->callback(rt_toggle_cb);
    }

    Fl_Button* b_refresh = gui_bind<Fl_Button>(tab, "Refresh");
    if (b_refresh) b_refresh->callback(rt_refresh);

    Fl_Button* b_clear = gui_bind<Fl_Button>(tab, "Clear events");
    if (b_clear) b_clear->callback(rt_clear_cb);

    rt_events = gui_first<Fl_Browser>(tab);
    if (!rt_events)
        fprintf(stderr, "sentinelxp-gui: 'Real-time' event browser not found - it will be inert\n");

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
    if (!tab) return;

    clip_on = gui_bind<Fl_Light_Button>(tab, "Clipboard protection");
    if (clip_on) clip_on->callback(clip_toggle_cb);

    Fl_Button* b_clear = gui_bind<Fl_Button>(tab, "Clear events");
    if (b_clear) b_clear->callback(clip_clear_cb);

    clip_hint = find_box_by_substr(tab, "Clipboard protection is disabled");
    if (!clip_hint)
        fprintf(stderr, "sentinelxp-gui: 'Clipboard' hint box not found - it will be inert\n");

    clip_events = gui_first<Fl_Browser>(tab);
    if (!clip_events)
        fprintf(stderr, "sentinelxp-gui: 'Clipboard' event browser not found - it will be inert\n");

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
    if (!tab) return;

    net_on = gui_bind<Fl_Light_Button>(tab, "Network monitor");
    if (net_on) {
        net_on->value(g_eng->network_running() ? 1 : 0);
        net_on->callback(net_toggle_cb);
    }

    Fl_Button* b_refresh = gui_bind<Fl_Button>(tab, "Refresh");
    if (b_refresh) b_refresh->callback(net_refresh);

    /* The three boxes in this tab: stats (label refreshed at runtime,
       design text mentions "connection(s)"), verdict (unlabeled) and the
       gate hint (design text mentions "Anti-phishing"). */
    net_stats = find_box_by_substr(tab, "connection(s)");
    if (!net_stats)
        fprintf(stderr, "sentinelxp-gui: 'Network' stats box not found - it will be inert\n");
    url_in = gui_first<Fl_Input>(tab);
    if (!url_in)
        fprintf(stderr, "sentinelxp-gui: 'Network' URL input not found - it will be inert\n");

    Fl_Button* b_url = gui_bind<Fl_Button>(tab, "Check URL/domain");
    if (b_url) b_url->callback(url_check_cb);

    /* Verdict box: the first Fl_Box after the 'Check URL/domain' button
       (unlabeled in the design; located by sibling order, not by text). */
    if (b_url && b_url->parent()) {
        Fl_Group* p = b_url->parent();
        for (int i = 0; i < p->children(); i++) {
            if (p->child(i) != b_url) continue;
            for (int j = i + 1; j < p->children(); j++) {
                url_out = dynamic_cast<Fl_Box*>(p->child(j));
                if (url_out) break;
            }
            break;
        }
    }
    if (!url_out)
        fprintf(stderr, "sentinelxp-gui: 'Network' verdict box not found - it will be inert\n");

    Fl_Button* b_black = gui_bind<Fl_Button>(tab, "Load IP blacklist...");
    if (b_black) b_black->callback(net_blacklist_cb);
    Fl_Button* b_phish = gui_bind<Fl_Button>(tab, "Load phishing list...");
    if (b_phish) b_phish->callback(net_phishing_cb);

    net_gate_hint = find_box_by_substr(tab, "Anti-phishing");
    if (!net_gate_hint)
        fprintf(stderr, "sentinelxp-gui: 'Network' gate hint box not found - it will be inert\n");

    net_conns = gui_first<Fl_Browser>(tab);
    if (!net_conns)
        fprintf(stderr, "sentinelxp-gui: 'Network' connection browser not found - it will be inert\n");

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
    if (!tab) return;

    std::vector<Fl_Browser*> browsers = gui_all<Fl_Browser>(tab);
    bl_list = browsers.size() > 0 ? browsers[0] : 0;
    ph_list = browsers.size() > 1 ? browsers[1] : 0;
    if (!bl_list || !ph_list)
        fprintf(stderr, "sentinelxp-gui: 'Lists' tab needs 2 browsers - found %d - list display will be inert\n",
                (int)browsers.size());

    /* Plain (non-value) inputs, in design order: bl_ip, bl_country,
       bl_reason, ph_domain, ph_target.  Fl_Value_Input is excluded so the
       severity field cannot be picked up positionally. */
    std::vector<Fl_Input*> inputs;
    {
        std::vector<Fl_Input*> all = gui_all<Fl_Input>(tab);
        for (size_t i = 0; i < all.size(); i++)
            if (dynamic_cast<Fl_Value_Input*>(all[i]) == 0) inputs.push_back(all[i]);
    }
    if (inputs.size() < 5) {
        fprintf(stderr, "sentinelxp-gui: 'Lists' tab needs 5 text inputs - found %d - list entry fields will be inert\n",
                (int)inputs.size());
        inputs.resize(5, 0);
    }
    bl_ip = inputs[0];
    bl_country = inputs[1];
    bl_reason = inputs[2];
    ph_domain = inputs[3];
    ph_target = inputs[4];

    ph_sev = gui_first<Fl_Value_Input>(tab);
    if (ph_sev) {
        ph_sev->minimum(1);
        ph_sev->maximum(3);
        ph_sev->value(1);
    } else {
        fprintf(stderr, "sentinelxp-gui: 'Lists' severity input not found - it will be inert\n");
    }

    std::vector<Fl_Button*> adds = find_buttons_by_label(tab, "Add");
    if (adds.size() < 2) {
        fprintf(stderr, "sentinelxp-gui: 'Lists' tab needs 2 'Add' buttons - found %d\n", (int)adds.size());
        adds.resize(2, 0);
    }
    if (adds[0]) adds[0]->callback(bl_add_cb);
    if (adds[1]) adds[1]->callback(ph_add_cb);

    std::vector<Fl_Button*> rms = find_buttons_by_label(tab, "Remove");
    if (rms.size() < 2) {
        fprintf(stderr, "sentinelxp-gui: 'Lists' tab needs 2 'Remove' buttons - found %d\n", (int)rms.size());
        rms.resize(2, 0);
    }
    if (rms[0]) rms[0]->callback(bl_remove_cb);
    if (rms[1]) rms[1]->callback(ph_remove_cb);

    Fl_Button* b_save = gui_bind<Fl_Button>(tab, "Save lists");
    if (b_save) b_save->callback(lists_save_cb);
    Fl_Button* b_reload = gui_bind<Fl_Button>(tab, "Reload lists");
    if (b_reload) b_reload->callback(lists_reload_cb);

    lists_status = find_box_by_substr(tab, "blacklist entries");
    if (!lists_status)
        fprintf(stderr, "sentinelxp-gui: 'Lists' status box not found - it will be inert\n");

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
    if (!tab) return;

    cap_iface = gui_first<Fl_Input>(tab);
    if (!cap_iface)
        fprintf(stderr, "sentinelxp-gui: 'Capture' interface input not found - it will be inert\n");

    cap_on = gui_bind<Fl_Light_Button>(tab, "Capturing");
    if (cap_on) cap_on->callback(cap_toggle_cb);

    Fl_Button* b_clear = gui_bind<Fl_Button>(tab, "Clear");
    if (b_clear) b_clear->callback(cap_clear_cb);

    cap_pkts = gui_first<Fl_Browser>(tab);
    if (!cap_pkts)
        fprintf(stderr, "sentinelxp-gui: 'Capture' packet browser not found - it will be inert\n");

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
    if (!tab) return;

    std::vector<Fl_Browser*> browsers = gui_all<Fl_Browser>(tab);
    port_rules = browsers.size() > 0 ? browsers[0] : 0;
    exploit_list = browsers.size() > 1 ? browsers[1] : 0;
    if (!port_rules || !exploit_list)
        fprintf(stderr, "sentinelxp-gui: 'Ports' tab needs 2 browsers - found %d - rule display will be inert\n",
                (int)browsers.size());

    port_in = gui_first<Fl_Value_Input>(tab);
    if (port_in) {
        port_in->minimum(1);
        port_in->maximum(65535);
    } else {
        fprintf(stderr, "sentinelxp-gui: 'Ports' port input not found - it will be inert\n");
    }

    Fl_Button* b_block = gui_bind<Fl_Button>(tab, "Block port");
    if (b_block) b_block->callback(port_block_cb);
    Fl_Button* b_unblock = gui_bind<Fl_Button>(tab, "Unblock port");
    if (b_unblock) b_unblock->callback(port_unblock_cb);

    Fl_Button* b_apply = gui_bind<Fl_Button>(tab, "Apply all rules...");
    if (b_apply) b_apply->callback(apply_all_cb);
    Fl_Button* b_restore = gui_bind<Fl_Button>(tab, "Restore all...");
    if (b_restore) b_restore->callback(restore_all_cb);

    Fl_Button* b_refresh = gui_bind<Fl_Button>(tab, "Refresh");
    if (b_refresh) b_refresh->callback(ports_refresh);

    ports_refresh();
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
        fprintf(stderr, "sentinelxp-gui: Shields tab '%s' not found - its controls will be inert\n",
                name);
    return t;
}

static Fl_Tabs* shields_tabs = 0;

void gui_build_shields(Fl_Group* g) {
    if (!g) return;

    shields_tabs = gui_first<Fl_Tabs>(g);

    build_realtime_tab(find_tab(g, "Real-time"));
    build_clipboard_tab(find_tab(g, "Clipboard"));
    build_network_tab(find_tab(g, "Network"));
    build_lists_tab(find_tab(g, "Lists"));
    build_capture_tab(find_tab(g, "Capture"));
    build_ports_tab(find_tab(g, "Ports"));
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