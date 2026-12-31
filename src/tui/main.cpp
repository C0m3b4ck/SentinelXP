/*
 * SentinelXP terminal UI (TUI) front end - ncurses over SentinelEngine.
 *
 * A third consumer of the engine API, exactly like the CLI and the GUI:
 * plain structs in and out, no engine changes.  Host-only (the XP console
 * has no ncurses; the XP CLI already covers those platforms).
 *
 *   sentinelxp-tui
 *
 * Every CLI command has a screen here.  Safety rules are inherited from the
 * engine contract (docs/gui-integration.md):
 *   - destructive operations ask for confirmation first,
 *   - low-confidence findings are shown as REVIEW, never auto-acted on,
 *   - dry-run is the default for sandbox and hardening apply.
 *
 * Keys (everywhere):  Up/Down or j/k move, Enter opens, Esc/Q goes back,
 * Q on the main menu quits.  Lists: PgUp/PgDn/Home/End scroll.
 */

#include "sentinel/sentinel.h"

#include <ncurses.h>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <vector>

/* ------------------------------------------------------------------ state */

static SentinelEngine* g_eng = 0;
static bool g_color = false;

enum { P_HDR = 1, P_THREAT, P_WARN, P_OK, P_SEL, P_DIM };

static attr_t PA(int p) { return g_color ? (attr_t)COLOR_PAIR(p) : (attr_t)0; }

static void on_signal(int) { endwin(); ::exit(1); }

/* ---------------------------------------------------------------- helpers */

static std::string clip(const std::string& s, int w) {
    if (w < 4) w = 4;
    if ((int)s.size() <= w) return s;
    return s.substr(0, w - 3) + "...";
}

static std::vector<std::string> split_lines(const std::string& s) {
    std::vector<std::string> v;
    size_t start = 0;
    for (;;) {
        size_t nl = s.find('\n', start);
        if (nl == std::string::npos) {
            if (start < s.size()) v.push_back(s.substr(start));
            break;
        }
        v.push_back(s.substr(start, nl - start));
        start = nl + 1;
    }
    return v;
}

struct ListLine { std::string text; int pair; bool bold; };

static ListLine LL(const std::string& t, int p = 0, bool b = false) {
    ListLine l; l.text = t; l.pair = p; l.bold = b; return l;
}

static std::vector<ListLine> text_lines(const std::string& s, int p = 0) {
    std::vector<std::string> ls = split_lines(s);
    std::vector<ListLine> v;
    for (size_t i = 0; i < ls.size(); i++) v.push_back(LL(ls[i], p));
    return v;
}

/* header (row 0) + footer key bar (last row); content is rows 1..LINES-2 */
static void chrome(const char* title, const char* footer) {
    int w = COLS;
    attron(A_BOLD | PA(P_HDR));
    mvhline(0, 0, ' ', w);
    mvprintw(0, 1, "%s", clip(title, w - 40).c_str());
    if (g_eng) {
        std::string st = std::string("RT:") + (g_eng->realtime_running() ? "on " : "off")
                       + " NET:" + (g_eng->network_running() ? "on " : "off");
        if ((int)st.size() + 1 < w) mvprintw(0, w - (int)st.size() - 1, "%s", st.c_str());
    }
    attroff(A_BOLD | PA(P_HDR));
    attron(A_REVERSE);
    mvhline(LINES - 1, 0, ' ', w);
    mvprintw(LINES - 1, 1, "%s", clip(footer, w - 2).c_str());
    attroff(A_REVERSE);
    refresh();
}

static void working(const std::string& msg) {
    attron(A_REVERSE);
    mvhline(LINES - 1, 0, ' ', COLS);
    mvprintw(LINES - 1, 1, " %s ...", msg.c_str());
    attroff(A_REVERSE);
    refresh();
    napms(40);
}

/* --------------------------------------------------------------- dialogs */

struct MenuItem { const char* label; const char* desc; };

/* returns selected index, or -1 for back/quit */
static int run_menu(const std::vector<MenuItem>& items, const char* title,
                    const char* footer) {
    int sel = 0, off = 0;
    int rows = LINES - 2;
    erase();
    chrome(title, footer);
    for (;;) {
        if (sel < off) off = sel;
        if (sel >= off + rows) off = sel - rows + 1;
        for (int i = 0; i < rows; i++) {
            int idx = off + i;
            int y = 1 + i;
            if (idx >= (int)items.size()) { move(y, 0); clrtoeol(); continue; }
            if (idx == sel) attron(A_REVERSE | PA(P_SEL));
            mvprintw(y, 2, "%s", clip(items[idx].label, COLS - 4).c_str());
            if (idx == sel) attroff(A_REVERSE | PA(P_SEL));
        }
        if (sel >= 0 && sel < (int)items.size() && items[sel].desc[0])
            mvprintw(LINES - 2, 2, "%s", clip(items[sel].desc, COLS - 4).c_str());
        refresh();
        int ch = wgetch(stdscr);
        if (ch == KEY_RESIZE) { clearok(stdscr, TRUE); erase(); chrome(title, footer); continue; }
        switch (ch) {
        case KEY_UP: case 'k':   if (sel > 0) sel--; break;
        case KEY_DOWN: case 'j': if (sel + 1 < (int)items.size()) sel++; break;
        case KEY_PPAGE: sel -= rows; if (sel < 0) sel = 0; break;
        case KEY_NPAGE: sel += rows; if (sel >= (int)items.size()) sel = (int)items.size() - 1; break;
        case 10: case 13: case KEY_ENTER: return sel;
        case 27: case 'q': case 'Q': return -1;
        default: break;
        }
    }
}

/* read-only scrollable list; any non-navigation key returns */
static void run_list(const std::vector<ListLine>& lines, const char* title,
                     const char* footer = "any key: back") {
    int off = 0;
    int rows = LINES - 2;
    erase();
    chrome(title, footer);
    for (;;) {
        int n = (int)lines.size();
        if (off > n - rows) off = n - rows;
        if (off < 0) off = 0;
        for (int i = 0; i < rows; i++) {
            int idx = off + i;
            int y = 1 + i;
            move(y, 0); clrtoeol();
            if (idx >= n) continue;
            const ListLine& l = lines[idx];
            attr_t a = (l.bold ? A_BOLD : (attr_t)0) | PA(l.pair);
            if (a) attron(a);
            mvprintw(y, 2, "%s", clip(l.text, COLS - 4).c_str());
            if (a) attroff(a);
        }
        refresh();
        int ch = wgetch(stdscr);
        if (ch == KEY_RESIZE) { clearok(stdscr, TRUE); erase(); chrome(title, footer); continue; }
        switch (ch) {
        case KEY_UP: case 'k':   if (off > 0) off--; break;
        case KEY_DOWN: case 'j': off++; break;
        case KEY_PPAGE: off -= rows; if (off < 0) off = 0; break;
        case KEY_NPAGE: off += rows; break;
        case KEY_HOME: off = 0; break;
        case KEY_END:  off = (int)lines.size() - rows; if (off < 0) off = 0; break;
        default: return;
        }
    }
}

/* single-line input; Enter accepts (non-empty unless allow_empty), Esc cancels */
static bool run_input(const char* prompt, std::string& out, int maxlen = 200,
                      bool allow_empty = false) {
    std::string buf;
    int y = LINES - 2;
    for (;;) {
        attron(A_REVERSE);
        mvhline(y, 0, ' ', COLS);
        attroff(A_REVERSE);
        mvprintw(y, 1, "%s%s", prompt, clip(buf, COLS - 4 - (int)strlen(prompt)).c_str());
        refresh();
        int ch = wgetch(stdscr);
        if (ch == KEY_RESIZE) continue;
        if (ch == 27) return false;
        if (ch == 10 || ch == 13 || ch == KEY_ENTER) { out = buf; return allow_empty || !buf.empty(); }
        if (ch == KEY_BACKSPACE || ch == 127 || ch == 8) {
            if (!buf.empty()) buf.erase(buf.size() - 1);
            continue;
        }
        if (ch >= 32 && ch < 127) {
            if ((int)buf.size() < maxlen) buf += (char)ch;
        }
    }
}

static void draw_dialog(int h, int w, const std::string& line1, const std::string& line2) {
    if (w > COLS - 4) w = COLS - 4;
    if (h > LINES - 4) h = LINES - 4;
    int y = (LINES - h) / 2, x = (COLS - w) / 2;
    attron(A_BOLD);
    mvprintw(y, x, "+");
    for (int i = 1; i < w - 1; i++) mvaddch(y, x + i, '-');
    mvprintw(y, x + w - 1, "+");
    for (int i = 1; i < h - 1; i++) { mvaddch(y + i, x, '|'); mvaddch(y + i, x + w - 1, '|'); }
    mvprintw(y + h - 1, x, "+");
    for (int i = 1; i < w - 1; i++) mvaddch(y + h - 1, x + i, '-');
    mvprintw(y + h - 1, x + w - 1, "+");
    mvprintw(y + h / 2 - 1, x + 2, "%s", clip(line1, w - 4).c_str());
    if (!line2.empty())
        mvprintw(y + h / 2 + 1, x + 2, "%s", clip(line2, w - 4).c_str());
    attroff(A_BOLD);
    refresh();
}

/* yes/no; Enter/Esc/n = no (safe default) */
static bool run_confirm(const std::string& msg) {
    int w = (int)msg.size() + 14;
    if (w < 24) w = 24;
    draw_dialog(5, w, msg, "[y]es / [n]o  (Enter = no)");
    for (;;) {
        int ch = wgetch(stdscr);
        if (ch == 'y' || ch == 'Y') return true;
        if (ch == 27 || ch == 'n' || ch == 'N' || ch == 'q' || ch == 10 || ch == 13)
            return false;
    }
}

static void run_msg(const std::string& msg_in) {
    std::string msg = msg_in;
    for (size_t i = 0; i < msg.size(); i++)
        if (msg[i] == '\n') msg[i] = ' ';   /* dialogs are single-line */
    int w = (int)msg.size() + 10;
    if (w < 24) w = 24;
    draw_dialog(5, w, msg, "[press any key]");
    wgetch(stdscr);
}

/* ------------------------------------------------------- result renderers */

static std::vector<ListLine> scan_result_lines() {
    std::vector<ListLine> v;
    const std::vector<ScanResult>& rs = g_eng->scan_results();
    if (rs.empty()) { v.push_back(LL("  (no results)")); return v; }
    for (size_t i = 0; i < rs.size(); i++) {
        const ScanResult& r = rs[i];
        if (r.is_threat) {
            v.push_back(LL("  [THREAT] " + r.filepath, P_THREAT, true));
            v.push_back(LL("      threat: " + r.threat_name, P_THREAT));
            if (r.low_confidence)
                v.push_back(LL("      [REVIEW] low confidence - never auto-quarantined", P_WARN));
        } else {
            v.push_back(LL("  [clean] " + r.filepath, P_OK));
        }
        if (!r.hash.empty()) v.push_back(LL("      sha256: " + r.hash, P_DIM));
        if (!r.action_taken.empty()) v.push_back(LL("      action: " + r.action_taken));
    }
    char buf[128];
    snprintf(buf, sizeof buf, "  scanned %d file(s), %d threat(s) found",
             g_eng->files_scanned(), g_eng->threats_found());
    v.push_back(LL(buf, P_WARN, true));
    return v;
}

/* ---------------------------------------------------------------- screens */

static void screen_status() {
    std::vector<ListLine> v;
    v.push_back(LL(clip(std::string("SentinelXP ") + SentinelEngine::version() + " ("
                    + SentinelEngine::codename() + ")", COLS - 4), P_OK, true));
    v.push_back(LL("Platform: " + std::string(SentinelEngine::platform_name())));
    v.push_back(LL(std::string("License : ") + SENTINEL_LICENSE_STRING));
    v.push_back(LL(""));
    char buf[128];
    snprintf(buf, sizeof buf, "Hash db  : %d entries", g_eng->hash_db().count());
    v.push_back(LL(buf));
    snprintf(buf, sizeof buf, "Quarantine: %d item(s)", (int)g_eng->quarantine_list().size());
    v.push_back(LL(buf));
    v.push_back(LL(""));
    std::vector<ListLine> st = text_lines(g_eng->status_summary());
    v.insert(v.end(), st.begin(), st.end());
    run_list(v, "Status");
}

static void screen_scan() {
    static const MenuItem items[] = {
        {"Quick scan", "scan the default quick-scan set"},
        {"Full scan", "scan everything (slow)"},
        {"Scan path...", "directory or single file"},
        {"Check single file...", "one file, no scan log"},
    };
    std::vector<MenuItem> menu(items, items + 4);
    for (;;) {
        int sel = run_menu(menu, "Scan", "Enter=run  Esc/Q=back");
        if (sel < 0) return;
        if (sel == 0 || sel == 1) {
            working(sel == 0 ? "Quick scan" : "Full scan");
            if (sel == 0) g_eng->scan_quick(); else g_eng->scan_full();
            run_list(scan_result_lines(), "Scan results");
        } else if (sel == 2) {
            std::string path;
            if (!run_input("scan path: ", path)) continue;
            if (Platform::is_dir(path)) {
                bool rec = run_confirm("Scan recursively?");
                working("Scanning " + path);
                g_eng->scan_directory(path, rec);
                run_list(scan_result_lines(), "Scan results");
            } else if (Platform::is_file(path)) {
                working("Scanning file");
                g_eng->scan_file(path);
                run_list(scan_result_lines(), "Scan results");
            } else {
                run_msg("path not found: " + path);
            }
        } else {
            std::string path;
            if (!run_input("file to check: ", path)) continue;
            ScanResult r;
            g_eng->check_file(path, r);
            std::vector<ListLine> v;
            if (r.hash.empty()) {
                v.push_back(LL("could not read file: " + path, P_THREAT));
            } else {
                v.push_back(LL("path   : " + r.filepath));
                v.push_back(LL("sha256 : " + r.hash, P_DIM));
                v.push_back(LL(r.is_threat ? "result : THREAT" : "result : clean",
                               r.is_threat ? P_THREAT : P_OK, true));
                if (r.is_threat) {
                    v.push_back(LL("threat : " + r.threat_name, P_THREAT));
                    v.push_back(LL("action : " + r.action_taken));
                    if (r.low_confidence)
                        v.push_back(LL("[REVIEW] low confidence - review, do not auto-quarantine", P_WARN));
                }
            }
            run_list(v, "File check");
        }
    }
}

static void screen_quarantine() {
    static const MenuItem items[] = {
        {"List", "show quarantined items"},
        {"Add file...", "quarantine a file by hand"},
        {"Restore...", "put an item back"},
        {"Delete...", "permanently remove an item"},
        {"Delete all...", "permanently remove everything"},
    };
    std::vector<MenuItem> menu(items, items + 5);
    for (;;) {
        int sel = run_menu(menu, "Quarantine", "Enter=run  Esc/Q=back");
        if (sel < 0) return;
        if (sel == 0) {
            const std::vector<QuarantineEntry>& qs = g_eng->quarantine_list();
            std::vector<ListLine> v;
            if (qs.empty()) {
                v.push_back(LL("quarantine is empty", P_OK));
            } else {
                for (size_t i = 0; i < qs.size(); i++) {
                    char idx[32];
                    snprintf(idx, sizeof idx, "[%d] ", (int)i);
                    v.push_back(LL(std::string(idx) + qs[i].original_path, P_WARN, true));
                    v.push_back(LL("     threat: " + qs[i].threat_name, P_THREAT));
                    v.push_back(LL("     stored: " + qs[i].quarantine_path, P_DIM));
                }
            }
            run_list(v, "Quarantine list");
        } else if (sel == 1) {
            std::string file, threat;
            if (!run_input("file to quarantine: ", file)) continue;
            if (!run_input("threat name: ", threat)) continue;
            run_msg(g_eng->quarantine_file(file, threat)
                    ? "quarantined " + file : "failed to quarantine " + file);
        } else if (sel == 2 || sel == 3) {
            const std::vector<QuarantineEntry>& qs = g_eng->quarantine_list();
            if (qs.empty()) { run_msg("quarantine is empty"); continue; }
            std::string idx_s;
            if (!run_input(sel == 2 ? "restore index: " : "delete index: ", idx_s)) continue;
            int idx = (int)Str::atol_(idx_s);
            if (idx < 0 || idx >= (int)qs.size()) { run_msg("index out of range"); continue; }
            if (sel == 3) {
                if (!run_confirm("Permanently delete " + qs[idx].original_path + " ?")) continue;
                run_msg(g_eng->quarantine_delete(idx) ? "deleted" : "delete failed");
            } else {
                run_msg(g_eng->quarantine_restore(idx) ? "restored" : "restore failed");
            }
        } else {
            if (!run_confirm("Permanently delete ALL quarantined files?")) continue;
            run_msg(g_eng->quarantine_delete_all() ? "quarantine emptied" : "delete-all failed");
        }
    }
}

static void screen_realtime() {
    static const MenuItem items[] = {
        {"Start on directory...", "watch a directory for changes"},
        {"Stop", "stop the monitor"},
    };
    std::vector<MenuItem> menu(items, items + 2);
    for (;;) {
        int sel = run_menu(menu, "Real-time shield", "Enter=run  Esc/Q=back");
        if (sel < 0) return;
        if (sel == 0) {
            std::string dir;
            if (!run_input("watch directory: ", dir)) continue;
            run_msg(g_eng->realtime_start(dir) ? "real-time monitor started on " + dir
                                               : "failed to start");
        } else {
            g_eng->realtime_stop();
            run_msg("real-time monitor stopped");
        }
    }
}

static void screen_network() {
    static const MenuItem items[] = {
        {"Start monitor", "begin network monitoring"},
        {"Stop monitor", "stop network monitoring"},
        {"Block port...", "add a block rule"},
        {"Unblock port...", "remove a block"},
        {"Check port...", "is a port blocked?"},
        {"View rules", "port rule table"},
        {"Apply all rules...", "push rules to the firewall"},
        {"Restore all rules...", "undo all rule changes"},
    };
    std::vector<MenuItem> menu(items, items + 8);
    for (;;) {
        int sel = run_menu(menu, "Network & firewall", "Enter=run  Esc/Q=back");
        if (sel < 0) return;
        if (sel == 0) {
            run_msg(g_eng->network_start() ? "network monitor started" : "failed to start");
        } else if (sel == 1) {
            g_eng->network_stop();
            run_msg("network monitor stopped");
        } else if (sel == 2 || sel == 3 || sel == 4) {
            std::string port_s;
            if (!run_input(sel == 4 ? "check port: " : (sel == 2 ? "block port: " : "unblock port: "),
                           port_s)) continue;
            long long p = Str::atol_(port_s);
            if (p < 1 || p > 65535) { run_msg("port must be 1-65535"); continue; }
            unsigned short port = (unsigned short)p;
            if (sel == 2)
                run_msg(g_eng->port_block(port) ? "port blocked" : "block failed (may need admin)");
            else if (sel == 3)
                run_msg(g_eng->port_unblock(port) ? "port unblocked" : "unblock failed");
            else {
                char buf[64];
                snprintf(buf, sizeof buf, "port %u is %s", (unsigned)port,
                         g_eng->port_is_blocked(port) ? "BLOCKED" : "open");
                run_msg(buf);
            }
        } else if (sel == 5) {
            std::vector<PortRule> rules = g_eng->port_rules();
            std::vector<ListLine> v;
            if (rules.empty()) v.push_back(LL("  (no rules)"));
            for (size_t i = 0; i < rules.size(); i++) {
                char buf[128];
                snprintf(buf, sizeof buf, "  %5u  %-28s %s", (unsigned)rules[i].port,
                         rules[i].name.c_str(),
                         rules[i].enabled ? (rules[i].block ? "BLOCK" : "allow") : "off");
                v.push_back(LL(buf, rules[i].enabled && rules[i].block ? P_THREAT : P_OK));
            }
            run_list(v, "Port rules");
        } else if (sel == 6) {
            if (!run_confirm("Apply all firewall rules now?")) continue;
            run_msg(g_eng->fortify_apply_all() ? "all rules applied" : "apply failed (may need admin)");
        } else {
            if (!run_confirm("Restore all firewall rules?")) continue;
            run_msg(g_eng->fortify_restore_all() ? "all rules restored" : "restore failed");
        }
    }
}

static void screen_clipboard() {
    static const MenuItem items[] = {
        {"Start", "begin clipboard monitoring"},
        {"Stop", "stop clipboard monitoring"},
        {"Status", "running state and event count"},
        {"View events", "recent clipboard events"},
        {"Clear events", "delete all recorded events"},
    };
    std::vector<MenuItem> menu(items, items + 5);
    for (;;) {
        int sel = run_menu(menu, "Clipboard protection", "Enter=run  Esc/Q=back");
        if (sel < 0) return;
        if (sel == 0) {
            if (!g_eng->state().clipboard_protector) {
                run_msg("Clipboard protection is disabled - enable it in the GUI settings page first.");
                continue;
            }
            run_msg(g_eng->clipboard_start() ? "clipboard monitor started"
                                             : "failed to start (see Status for the reason)");
        } else if (sel == 1) {
            g_eng->clipboard_stop();
            run_msg("clipboard monitor stopped");
        } else if (sel == 2) {
            ClipboardProtector& cp = g_eng->clipboard();
            bool running = cp.is_running();
            std::vector<ListLine> v;
            v.push_back(LL(std::string("running : ") + (running ? "yes" : "no"),
                           running ? P_OK : P_WARN, true));
            char buf[128];
            snprintf(buf, sizeof buf, "events  : %d recorded", (int)cp.get_recent_events().size());
            v.push_back(LL(buf));
            std::string err = cp.last_error();
            if (!running && !err.empty()) v.push_back(LL("last err: " + err, P_WARN));
            v.push_back(LL(""));
            v.push_back(LL("gated on the clipboard_protector setting (GUI settings page)", P_DIM));
            run_list(v, "Clipboard status");
        } else if (sel == 3) {
            std::vector<ClipboardEvent> evs = g_eng->clipboard().get_recent_events();
            std::vector<ListLine> v;
            if (evs.empty()) {
                v.push_back(LL("  (no events recorded)"));
            } else {
                for (size_t i = 0; i < evs.size(); i++) {
                    const ClipboardEvent& e = evs[i];
                    char buf[192];
                    if (e.flagged) {
                        snprintf(buf, sizeof buf, "  [FLAGGED] %s", e.flag_reason.c_str());
                        v.push_back(LL(buf, P_THREAT, true));
                    } else {
                        v.push_back(LL("  [ok] clipboard change", P_OK));
                    }
                    snprintf(buf, sizeof buf, "      %s  (%lu byte%s)",
                             clip(e.preview, COLS - 14).c_str(),
                             (unsigned long)e.length, e.length == 1 ? "" : "s");
                    v.push_back(LL(buf, e.flagged ? P_THREAT : P_DIM));
                }
            }
            run_list(v, "Clipboard events");
        } else {
            if (!run_confirm("Clear all recorded clipboard events?")) continue;
            g_eng->clipboard().clear_events();
            run_msg("clipboard events cleared");
        }
    }
}

static void screen_lists() {
    static const MenuItem items[] = {
        {"Browse blacklist", "show blacklisted IPs"},
        {"Browse phishing", "show phishing domains"},
        {"Add blacklist entry...", "IP, country, reason"},
        {"Remove blacklist entry...", "by exact IP"},
        {"Add phishing entry...", "domain, target site, severity"},
        {"Remove phishing entry...", "by exact domain"},
        {"Save lists", "persist both lists to disk"},
        {"Reload lists", "reload both lists from disk"},
    };
    std::vector<MenuItem> menu(items, items + 8);
    for (;;) {
        int sel = run_menu(menu, "Network lists", "Enter=run  Esc/Q=back");
        if (sel < 0) return;
        if (sel == 0 || sel == 1) {
            std::vector<ListLine> v;
            char title[64];
            if (sel == 0) {
                const std::vector<BlacklistEntry>& bl = g_eng->network().get_blacklist();
                if (bl.empty()) v.push_back(LL("  (blacklist is empty)"));
                for (size_t i = 0; i < bl.size(); i++) {
                    char buf[256];
                    snprintf(buf, sizeof buf, "  %-39s  %-20s  %s", bl[i].ip.c_str(),
                             bl[i].country.empty() ? "-" : bl[i].country.c_str(),
                             bl[i].reason.empty() ? "-" : bl[i].reason.c_str());
                    v.push_back(LL(buf, P_THREAT));
                }
                snprintf(title, sizeof title, "IP blacklist (%d)", (int)bl.size());
            } else {
                const std::vector<PhishingEntry>& ph = g_eng->network().get_phishing_list();
                if (ph.empty()) v.push_back(LL("  (phishing list is empty)"));
                for (size_t i = 0; i < ph.size(); i++) {
                    char buf[256];
                    snprintf(buf, sizeof buf, "  %-39s  %-20s  severity %d", ph[i].domain.c_str(),
                             ph[i].target_site.empty() ? "-" : ph[i].target_site.c_str(),
                             ph[i].severity);
                    v.push_back(LL(buf, P_WARN));
                }
                snprintf(title, sizeof title, "Phishing list (%d)", (int)ph.size());
            }
            run_list(v, title);
        } else if (sel == 2) {
            std::string ip, country, reason;
            if (!run_input("blacklist ip: ", ip)) continue;
            if (!run_input("country (Enter = skip): ", country, 200, true)) continue;
            if (!run_input("reason (Enter = skip): ", reason, 200, true)) continue;
            run_msg(g_eng->blacklist_add(ip, country, reason)
                    ? "blacklisted " + ip : "failed to add " + ip);
        } else if (sel == 3) {
            std::string ip;
            if (!run_input("remove which IP: ", ip)) continue;
            run_msg(g_eng->blacklist_remove(ip)
                    ? "removed " + ip + " from the blacklist"
                    : "IP not found / remove failed");
        } else if (sel == 4) {
            std::string domain, target, sev_s;
            if (!run_input("phishing domain: ", domain)) continue;
            if (!run_input("target site (Enter = skip): ", target, 200, true)) continue;
            if (!run_input("severity 1-3 (Enter = 1): ", sev_s, 200, true)) continue;
            int severity = 1;
            if (!sev_s.empty()) {
                severity = (int)Str::atol_(sev_s);
                if (severity < 1) severity = 1;
                if (severity > 3) severity = 3;
            }
            char buf[96];
            snprintf(buf, sizeof buf, "%s (severity %d)", domain.c_str(), severity);
            run_msg(g_eng->phishing_add(domain, target, severity)
                    ? "added " + std::string(buf) : "failed to add " + domain);
        } else if (sel == 5) {
            std::string domain;
            if (!run_input("remove which domain: ", domain)) continue;
            run_msg(g_eng->phishing_remove(domain)
                    ? "removed " + domain + " from the phishing list"
                    : "domain not found / remove failed");
        } else if (sel == 6) {
            bool a = g_eng->blacklist_save();
            bool b = g_eng->phishing_save();
            char buf[96];
            snprintf(buf, sizeof buf, "blacklist save: %s   phishing save: %s",
                     a ? "ok" : "FAILED", b ? "ok" : "FAILED");
            run_msg(buf);
        } else {
            bool a = g_eng->blacklist_reload();
            bool b = g_eng->phishing_reload();
            char buf[96];
            snprintf(buf, sizeof buf, "blacklist reload: %s   phishing reload: %s",
                     a ? "ok" : "FAILED", b ? "ok" : "FAILED");
            run_msg(buf);
        }
    }
}

static void screen_capture() {
    static const MenuItem items[] = {
        {"Start", "begin packet capture (root/admin required)"},
        {"Stop", "stop packet capture"},
        {"Status", "capturing state and packet count"},
        {"View packets", "list captured packets"},
        {"Clear packets", "delete all captured packets"},
    };
    std::vector<MenuItem> menu(items, items + 5);
    for (;;) {
        int sel = run_menu(menu, "Packet capture", "Enter=run  Esc/Q=back");
        if (sel < 0) return;
        if (sel == 0) {
            if (!g_eng->state().packet_inspector) {
                run_msg("Packet inspector is disabled - enable it in the GUI settings page first.");
                continue;
            }
            std::string iface;
            if (!run_input("interface (Enter = all): ", iface, 64, true)) continue;
            if (g_eng->packet_start(iface)) {
                run_msg(iface.empty() ? "capturing on all interfaces"
                                      : "capturing on " + iface);
            } else {
                run_msg("capture failed: " + g_eng->packet_inspector().last_error()
                        + "  (requires root on Linux, Administrator on Windows)");
            }
        } else if (sel == 1) {
            g_eng->packet_stop();
            run_msg("packet capture stopped");
        } else if (sel == 2) {
            PacketInspector& pi = g_eng->packet_inspector();
            bool cap = g_eng->packet_capturing();
            std::vector<ListLine> v;
            v.push_back(LL(std::string("capturing : ") + (cap ? "yes" : "no"),
                           cap ? P_OK : P_WARN, true));
            char buf[128];
            snprintf(buf, sizeof buf, "packets   : %d captured",
                     (int)pi.get_captured_packets().size());
            v.push_back(LL(buf));
            std::string err = pi.last_error();
            if (!cap && !err.empty()) v.push_back(LL("last err: " + err, P_WARN));
            v.push_back(LL(""));
            v.push_back(LL("requires root on Linux / Administrator on Windows", P_DIM));
            run_list(v, "Packet capture status");
        } else if (sel == 3) {
            std::vector<PacketInspector::PacketInfo> pkts =
                g_eng->packet_inspector().get_captured_packets();
            std::vector<ListLine> v;
            if (pkts.empty()) {
                v.push_back(LL("  (no packets captured)"));
            } else {
                for (size_t i = 0; i < pkts.size(); i++) {
                    const PacketInspector::PacketInfo& p = pkts[i];
                    char buf[256];
                    snprintf(buf, sizeof buf, "  %s:%u -> %s:%u  %s  %d B",
                             p.src_ip.c_str(), (unsigned)p.src_port,
                             p.dst_ip.c_str(), (unsigned)p.dst_port,
                             p.protocol.c_str(), p.size);
                    v.push_back(LL(buf, p.flagged ? P_THREAT : P_OK, p.flagged));
                    if (p.flagged && !p.flag_reason.empty())
                        v.push_back(LL("      " + p.flag_reason, P_THREAT));
                }
            }
            run_list(v, "Captured packets");
        } else {
            if (!run_confirm("Clear all captured packets?")) continue;
            g_eng->packet_inspector().clear_captured();
            run_msg("captured packets cleared");
        }
    }
}

static void screen_integrity() {
    static const MenuItem items[] = {
        {"Run check", "verify protected system files"},
    };
    std::vector<MenuItem> menu(items, items + 1);
    for (;;) {
        int sel = run_menu(menu, "Integrity", "Enter=run  Esc/Q=back");
        if (sel < 0) return;
        working("Checking protected files");
        g_eng->integrity().load_default_checklist();
        if (!g_eng->integrity().run_check()) { run_msg("integrity check failed to complete"); continue; }
        const std::vector<IntegrityResult>& rs = g_eng->integrity().get_results();
        std::vector<ListLine> v;
        for (size_t i = 0; i < rs.size(); i++) {
            const IntegrityResult& r = rs[i];
            bool ok = r.exists && r.readable && r.is_correct_size;
            char head[64];
            snprintf(head, sizeof head, "  [%s] %s", ok ? "ok" : "FAIL", r.filepath.c_str());
            v.push_back(LL(head, ok ? P_OK : P_THREAT, true));
            if (!ok) {
                if (!r.exists) v.push_back(LL("      missing", P_THREAT));
                if (!r.readable) v.push_back(LL("      not readable", P_THREAT));
                if (!r.is_correct_size) v.push_back(LL("      size mismatch", P_THREAT));
            }
            if (r.exists) {
                v.push_back(LL("      expected: " + r.expected_hash, P_DIM));
                v.push_back(LL("      actual  : " + r.actual_hash, P_DIM));
            }
        }
        char score[64];
        snprintf(score, sizeof score, "  score: %d/%d pass",
                 g_eng->integrity().get_pass_count(),
                 g_eng->integrity().get_pass_count() + g_eng->integrity().get_fail_count());
        v.push_back(LL(score, P_WARN, true));
        run_list(v, "Integrity results");
    }
}

static void screen_pup() {
    static const MenuItem items[] = {
        {"Scan...", "look for PUP / adware behaviour"},
        {"Load rules file...", "custom detection rules"},
    };
    std::vector<MenuItem> menu(items, items + 2);
    for (;;) {
        int sel = run_menu(menu, "PUP scan", "Enter=run  Esc/Q=back");
        if (sel < 0) return;
        if (sel == 0) {
            std::string th;
            if (!run_input("confidence threshold (0-100, default 50): ", th)) continue;
            int t = th.empty() ? 50 : (int)Str::atol_(th);
            if (t < 0) t = 0;
            if (t > 100) t = 100;
            g_eng->pup_scanner().set_threshold(t);
            working("PUP scan");
            PupScanReport rep = g_eng->pup_scanner().scan();
            std::vector<ListLine> v;
            char head[128];
            snprintf(head, sizeof head, "  %d dir(s), %d file(s), %d registry entit(es)",
                     rep.dirs_scanned, rep.files_scanned, rep.registry_entries_scanned);
            v.push_back(LL(head, P_WARN, true));
            if (rep.findings.empty()) {
                v.push_back(LL("  no PUP/adware behaviour found", P_OK));
            } else {
                for (size_t i = 0; i < rep.findings.size(); i++) {
                    const PupFinding& f = rep.findings[i];
                    snprintf(head, sizeof head, "  [%3d%%] %-16s %s%s", f.confidence,
                             f.kind.c_str(), f.location.c_str(),
                             f.auto_start ? "  [auto_start]" : "");
                    v.push_back(LL(head, P_WARN, true));
                    v.push_back(LL("      " + f.evidence, P_DIM));
                }
            }
            run_list(v, "PUP findings");
        } else {
            std::string file;
            if (!run_input("rules file: ", file)) continue;
            run_msg(g_eng->pup_scanner().load_rules(file)
                    ? "loaded custom rules from " + file : "could not load " + file);
        }
    }
}

static void screen_cache(bool do_clean) {
    std::string age;
    if (!run_input("minimum file age in days (default 1): ", age)) return;
    int days = age.empty() ? 1 : (int)Str::atol_(age);
    if (days < 0) days = 0;
    CacheCleaner& c = g_eng->cache_cleaner();
    c.set_min_age_days(days);
    c.set_clean_ie_cache(true);
    c.set_clean_user_temp(true);
    c.set_clean_windows_temp(true);
    c.set_clean_thumbnails(true);

    std::string extra;
    if (run_confirm("Add an extra delete root? (explicit opt-in)")) {
        if (run_input("extra directory: ", extra)) {
            if (!c.add_extra_dir(extra)) {
                run_msg("refusing extra dir (missing, symlink, or sensitive)");
                return;
            }
        }
    }

    if (!do_clean) {
        working("Analyzing caches");
        CacheCleanReport rep = c.analyze();
        std::vector<ListLine> v;
        char head[128];
        snprintf(head, sizeof head, "  preview: %d file(s) to delete, %lld bytes",
                 rep.files_found, (long long)rep.freed_bytes);
        v.push_back(LL(head, P_WARN, true));
        snprintf(head, sizeof head, "  failed: %d", rep.failed);
        v.push_back(LL(head));
        for (size_t i = 0; i < rep.errors.size(); i++)
            v.push_back(LL("  error: " + rep.errors[i], P_THREAT));
        for (size_t i = 0; i < rep.items.size(); i++) {
            char buf[256];
            snprintf(buf, sizeof buf, "  %-12s %s", rep.items[i].source.c_str(),
                     rep.items[i].path.c_str());
            v.push_back(LL(buf));
        }
        run_list(v, "Cache preview");
        return;
    }

    if (!run_confirm("DELETE cache/temp files now?")) return;
    working("Cleaning caches");
    CacheCleanReport rep = c.clean();
    std::vector<ListLine> v;
    char head[128];
    snprintf(head, sizeof head, "  deleted %d file(s), freed %lld bytes",
             rep.files_found, (long long)rep.freed_bytes);
    v.push_back(LL(head, P_OK, true));
    snprintf(head, sizeof head, "  failed: %d", rep.failed);
    v.push_back(LL(head));
    for (size_t i = 0; i < rep.errors.size(); i++)
        v.push_back(LL("  error: " + rep.errors[i], P_THREAT));
    run_list(v, "Cache clean result");
}

static void screen_cache_menu() {
    static const MenuItem items[] = {
        {"Analyze (preview)", "list what would be deleted"},
        {"Clean...", "delete cache/temp files"},
    };
    std::vector<MenuItem> menu(items, items + 2);
    for (;;) {
        int sel = run_menu(menu, "Cache cleaner", "Enter=run  Esc/Q=back");
        if (sel < 0) return;
        screen_cache(sel == 0);
    }
}

static void screen_sysdir() {
    static const MenuItem items[] = {
        {"Status", "is the watchdog running?"},
        {"Watch...", "watch a directory for N seconds"},
    };
    std::vector<MenuItem> menu(items, items + 2);
    for (;;) {
        int sel = run_menu(menu, "System dirs", "Enter=run  Esc/Q=back");
        if (sel < 0) return;
        if (sel == 0) {
            run_msg(std::string("system-dir watchdog: ")
                    + (g_eng->sysdir_monitor().is_running() ? "running" : "stopped"));
        } else {
            std::string dir, secs;
            if (!run_input("directory to watch: ", dir)) continue;
            if (!run_input("watch seconds (default 5): ", secs)) continue;
            long long s = secs.empty() ? 5 : Str::atol_(secs);
            if (s < 1) s = 1;
            if (s > 3600) s = 3600;
            SysDirMonitorConfig cfg;
            cfg.extra_dirs.push_back(dir);
            cfg.poll_interval_ms = 250;
            if (!g_eng->sysdir_monitor().start(cfg)) { run_msg("failed to start watch"); continue; }
            working("watching (screen frozen for the watch duration)");
            for (long long i = 0; i < s; i++) napms(1000);
            std::vector<SysDirEvent> events = g_eng->sysdir_monitor().take_events();
            g_eng->sysdir_monitor().stop();
            std::vector<ListLine> v;
            if (events.empty()) {
                v.push_back(LL("  no events recorded", P_OK));
            } else {
                for (size_t i = 0; i < events.size(); i++) {
                    const SysDirEvent& ev = events[i];
                    std::string line = "  " + std::string(ev.action) + " " + ev.path;
                    if (!ev.process_name.empty()) line += " [" + ev.process_name + "]";
                    char sev[24];
                    snprintf(sev, sizeof sev, "  sev=%d", ev.severity);
                    line += sev;
                    if (!ev.detail.empty()) line += " " + ev.detail;
                    v.push_back(LL(line, ev.severity >= 2 ? P_THREAT : P_WARN));
                }
            }
            run_list(v, "Sysdir events");
        }
    }
}

static void screen_yara() {
    static const MenuItem items[] = {
        {"Compile rules dir...", "load rules from a directory"},
        {"Scan file...", "match a file against loaded rules"},
    };
    std::vector<MenuItem> menu(items, items + 2);
    for (;;) {
        int sel = run_menu(menu, "YARA", "Enter=run  Esc/Q=back");
        if (sel < 0) return;
        if (sel == 0) {
            std::string dir;
            if (!run_input("rules directory: ", dir)) continue;
            if (!g_eng->yara().load_directory(dir)) {
                run_msg("no valid rules loaded from " + dir);
                continue;
            }
            char buf[64];
            snprintf(buf, sizeof buf, "%d rule(s) loaded", g_eng->yara().rule_count());
            run_msg(buf);
        } else {
            std::string dir, file;
            if (!run_input("rules directory: ", dir)) continue;
            if (!g_eng->yara().load_directory(dir)) {
                run_msg("no rules loaded from " + dir);
                continue;
            }
            if (!run_input("file to scan: ", file)) continue;
            std::vector<YaraEngine::Match> ms = g_eng->yara().scan_file(file);
            std::vector<ListLine> v;
            if (ms.empty()) {
                v.push_back(LL("  no rule matched " + file, P_OK));
            } else {
                for (size_t i = 0; i < ms.size(); i++) {
                    char buf[128];
                    snprintf(buf, sizeof buf, "  MATCH %s (severity %d)", ms[i].rule.c_str(),
                             ms[i].severity);
                    v.push_back(LL(buf, P_THREAT, true));
                    if (!ms[i].description.empty())
                        v.push_back(LL("      desc: " + ms[i].description));
                    for (size_t j = 0; j < ms[i].matched_strings.size(); j++)
                        v.push_back(LL("      hit : " + ms[i].matched_strings[j], P_DIM));
                }
            }
            run_list(v, "YARA matches");
        }
    }
}

static void screen_sandbox(bool execute) {
    std::string file, to;
    if (!run_input("sample file: ", file)) return;
    if (!run_input("timeout ms (default 5000): ", to)) return;
    int timeout = to.empty() ? 5000 : (int)Str::atol_(to);
    if (timeout < 100) timeout = 100;
    if (timeout > 600000) timeout = 600000;

    Sandbox& sb = g_eng->sandbox();
    sb.set_dry_run(!execute);
    if (execute) {
        if (!run_confirm("EXECUTE the sample? NOT a security boundary!")) return;
    }
    if (!sb.init(Platform::join(Platform::temp_dir(), "sentinel_sandbox"))) {
        run_msg("sandbox: unsupported platform");
        return;
    }
    working(execute ? "sandboxing (EXECUTE)" : "sandboxing (dry-run)");
    SandboxReport rep = sb.run(file, timeout);
    std::vector<ListLine> v;
    v.push_back(LL("  verdict: " + rep.verdict, P_WARN, true));
    char buf[64];
    snprintf(buf, sizeof buf, "  risk   : %d/100", rep.risk_score);
    v.push_back(LL(buf));
    if (!rep.error.empty()) v.push_back(LL("  error  : " + rep.error, P_THREAT));
    if (rep.executed)
        snprintf(buf, sizeof buf, "  exit   : %d (%lu ms)", rep.exit_code,
                 (unsigned long)rep.duration_ms), v.push_back(LL(buf));
    for (size_t i = 0; i < rep.files_created.size(); i++)
        v.push_back(LL("  created : " + rep.files_created[i], P_WARN));
    for (size_t i = 0; i < rep.files_modified.size(); i++)
        v.push_back(LL("  modified: " + rep.files_modified[i], P_WARN));
    for (size_t i = 0; i < rep.files_deleted.size(); i++)
        v.push_back(LL("  deleted : " + rep.files_deleted[i], P_THREAT));
    for (size_t i = 0; i < rep.registry_writes.size(); i++)
        v.push_back(LL("  regwrite: " + rep.registry_writes[i], P_WARN));
    for (size_t i = 0; i < rep.processes_spawned.size(); i++)
        v.push_back(LL("  spawned : " + rep.processes_spawned[i], P_THREAT));
    v.push_back(LL(""));
    v.push_back(LL("  the sandbox observes behaviour; it is NOT a security", P_DIM));
    v.push_back(LL("  boundary. Run untrusted samples in a throwaway VM.", P_DIM));
    run_list(v, "Sandbox report");
}

static void screen_sandbox_menu() {
    static const MenuItem items[] = {
        {"Run (dry-run)", "observe without executing the target"},
        {"Run with execution...", "EXECUTE - confirm required"},
    };
    std::vector<MenuItem> menu(items, items + 2);
    for (;;) {
        int sel = run_menu(menu, "Sandbox", "Enter=run  Esc/Q=back");
        if (sel < 0) return;
        screen_sandbox(sel == 1);
    }
}

static void screen_peinfo() {
    std::string file;
    if (!run_input("PE/ELF file: ", file)) return;
    PeInfo info = PeParser::parse_file(file);
    std::vector<ListLine> v;
    if (!info.valid) {
        v.push_back(LL(file + ": not a valid PE/ELF file", P_THREAT));
        run_list(v, "PE info");
        return;
    }
    v.push_back(LL("  type     : " + std::string(info.is_pe ? "PE" : (info.is_elf ? "ELF" : "other")), P_OK, true));
    if (info.is_pe) {
        char buf[128];
        snprintf(buf, sizeof buf, "  machine  : 0x%04x", (unsigned)info.machine);
        v.push_back(LL(buf));
        snprintf(buf, sizeof buf, "  sections : %u", (unsigned)info.num_sections);
        v.push_back(LL(buf));
        snprintf(buf, sizeof buf, "  imports  : %u DLL(s)", (unsigned)info.num_imports);
        v.push_back(LL(buf));
        snprintf(buf, sizeof buf, "  entropy  : %.2f", info.overall_entropy);
        v.push_back(LL(buf, info.overall_entropy > 7.0 ? P_WARN : 0));
        snprintf(buf, sizeof buf, "  packer   : %d/100", info.packer_score);
        v.push_back(LL(buf, info.packer_score >= 50 ? P_THREAT : 0, info.packer_score >= 50));
        if (info.is_dotnet) v.push_back(LL("  platform : .NET"));
        if (info.has_tls) v.push_back(LL("  note     : has TLS callbacks", P_WARN));
        for (size_t i = 0; i < info.suspicious_reasons.size(); i++)
            v.push_back(LL("  suspicious: " + info.suspicious_reasons[i], P_THREAT));
        std::vector<std::string> dlls = PeParser::list_imported_dlls(file);
        for (size_t i = 0; i < dlls.size(); i++)
            v.push_back(LL("    import " + dlls[i], P_DIM));
    }
    run_list(v, "PE info");
}

static void screen_filename() {
    std::string path;
    if (!run_input("path to analyze: ", path)) return;
    FilenameAnalyzer fa;
    FilenameAnalysis a = fa.analyze(path);
    std::vector<ListLine> v;
    v.push_back(LL("  " + a.filename, P_OK, true));
    v.push_back(LL(a.suspicious ? "  suspicious: YES" : "  suspicious: no",
                   a.suspicious ? P_THREAT : P_OK, a.suspicious));
    char buf[64];
    snprintf(buf, sizeof buf, "  risk     : %d/100", a.risk);
    v.push_back(LL(buf, a.risk >= 50 ? P_WARN : 0));
    if (!a.real_extension.empty()) v.push_back(LL("  real ext : " + a.real_extension));
    if (!a.displayed_extension.empty()) v.push_back(LL("  shown ext: " + a.displayed_extension));
    for (size_t i = 0; i < a.reasons.size(); i++)
        v.push_back(LL("  reason   : " + a.reasons[i], P_WARN));
    run_list(v, "Filename analysis");
}

static void screen_hashtools() {
    static const MenuItem items[] = {
        {"Hash a file...", "sha256 + md5"},
        {"HashDB count", "entries in the local database"},
        {"HashDB lookup...", "match a file against the database"},
        {"HashDB import...", "import a hash file"},
    };
    std::vector<MenuItem> menu(items, items + 4);
    for (;;) {
        int sel = run_menu(menu, "Hash tools", "Enter=run  Esc/Q=back");
        if (sel < 0) return;
        if (sel == 0) {
            std::string file;
            if (!run_input("file: ", file)) continue;
            std::string sha = Sha256::file(file);
            std::string md5 = Md5::file(file);
            std::vector<ListLine> v;
            if (sha.empty() && md5.empty()) {
                v.push_back(LL("cannot read file: " + file, P_THREAT));
            } else {
                v.push_back(LL("  " + file, P_OK, true));
                v.push_back(LL("  sha256: " + sha, P_DIM));
                v.push_back(LL("  md5   : " + md5, P_DIM));
            }
            run_list(v, "File hashes");
        } else if (sel == 1) {
            char buf[64];
            snprintf(buf, sizeof buf, "%d entries", g_eng->hash_db().count());
            run_msg(buf);
        } else if (sel == 2) {
            std::string file;
            if (!run_input("file: ", file)) continue;
            std::string sha = HashDatabase::compute_sha256_file(file);
            std::string md5 = HashDatabase::compute_md5_file(file);
            HashEntry entry;
            std::vector<ListLine> v;
            if (g_eng->hash_db().lookup(sha, md5, entry)) {
                v.push_back(LL("  MATCH    : " + entry.name, P_THREAT, true));
                v.push_back(LL("  category : " + entry.category, P_WARN));
                char sev[32];
                snprintf(sev, sizeof sev, "  severity : %d", entry.severity);
                v.push_back(LL(sev));
                v.push_back(LL("  sha256   : " + entry.sha256, P_DIM));
            } else {
                v.push_back(LL("  no match for " + file, P_OK));
            }
            run_list(v, "HashDB lookup");
        } else {
            std::string file;
            if (!run_input("hash file to import: ", file)) continue;
            ImportStats stats;
            bool ok = g_eng->hash_db().import_hash_file(file, stats);
            char buf[128];
            snprintf(buf, sizeof buf, "imported %d, skipped %d", stats.imported, stats.skipped);
            run_msg(ok ? buf : std::string("import failed: ") + buf);
        }
    }
}

static void screen_telemetry() {
    static const MenuItem items[] = {
        {"Status", "counters and settings"},
        {"Report", "formatted telemetry report"},
        {"Clear...", "erase collected telemetry"},
    };
    std::vector<MenuItem> menu(items, items + 3);
    for (;;) {
        int sel = run_menu(menu, "Telemetry", "Enter=run  Esc/Q=back");
        if (sel < 0) return;
        if (sel == 0) {
            TelemetryCounters c = g_eng->telemetry().counters();
            std::vector<ListLine> v;
            v.push_back(LL(std::string("  enabled    : ") + (g_eng->telemetry().enabled() ? "yes" : "no")));
            v.push_back(LL(std::string("  anonymized : ") + (g_eng->telemetry().anonymize() ? "yes" : "no")));
            char buf[128];
            snprintf(buf, sizeof buf, "  total events: %lld", (long long)c.total_events);
            v.push_back(LL(buf));
            snprintf(buf, sizeof buf, "  sessions    : %lld", (long long)c.sessions);
            v.push_back(LL(buf));
            v.push_back(LL("  path       : " + g_eng->telemetry().path(), P_DIM));
            std::map<std::string, long long>::const_iterator it;
            for (it = c.by_module.begin(); it != c.by_module.end(); ++it) {
                snprintf(buf, sizeof buf, "    %-14s %lld", it->first.c_str(), (long long)it->second);
                v.push_back(LL(buf));
            }
            run_list(v, "Telemetry status");
        } else if (sel == 1) {
            run_list(text_lines(g_eng->telemetry().format_report()), "Telemetry report");
        } else {
            if (!run_confirm("Clear all collected telemetry?")) continue;
            g_eng->telemetry().clear();
            run_msg("telemetry cleared");
        }
    }
}

static void screen_hardening() {
    std::string path = Platform::join(Platform::config_dir(), "hardening.conf");
    g_eng->survey().load_answers(path);
    int sel = 0, off = 0;
    int rows = LINES - 3;   /* leave a row for the key hints */
    erase();
    chrome("Hardening", "y/n=answer  s=save  r=report  a=dry-run  A=apply  Esc=back");
    for (;;) {
        const std::vector<SurveyQuestion>& qs = HardeningSurvey::questions();
        if (sel < off) off = sel;
        if (sel >= off + rows && off + rows < (int)qs.size()) off = sel - rows + 1;
        for (int i = 0; i < rows; i++) {
            int idx = off + i;
            int y = 1 + i;
            move(y, 0); clrtoeol();
            if (idx >= (int)qs.size()) continue;
            bool use = true, answered = g_eng->survey().get_answer(qs[idx].id, use);
            char buf[512];
            snprintf(buf, sizeof buf, "  [%-18s] %-44s %s", qs[idx].id.c_str(),
                     qs[idx].question.c_str(),
                     answered ? (use ? "yes" : "no ") : "unanswered");
            if (idx == sel) attron(A_REVERSE | PA(P_SEL));
            mvprintw(y, 1, "%s", clip(buf, COLS - 2).c_str());
            if (idx == sel) attroff(A_REVERSE | PA(P_SEL));
            (void)answered; (void)use;
        }
        refresh();
        int ch = wgetch(stdscr);
        if (ch == KEY_RESIZE) { clearok(stdscr, TRUE); erase();
            chrome("Hardening", "y/n=answer  s=save  r=report  a=dry-run  A=apply  Esc=back");
            continue; }
        if (ch == 27 || ch == 'q') return;
        if (ch == KEY_UP || ch == 'k') { if (sel > 0) sel--; continue; }
        if (ch == KEY_DOWN || ch == 'j') { if (sel + 1 < (int)HardeningSurvey::questions().size()) sel++; continue; }
        if (ch == 'y' || ch == 'n' || ch == ' ') {
            if (sel >= (int)qs.size()) continue;
            bool use = true;
            g_eng->survey().get_answer(qs[sel].id, use);
            bool next = (ch == 'y') ? true : (ch == 'n') ? false : !use;
            g_eng->survey().set_answer(qs[sel].id, next);
            continue;
        }
        if (ch == 's') {
            run_msg(g_eng->survey().save_answers(path) ? "answers saved" : "could not persist answers");
            continue;
        }
        if (ch == 'r') {
            HardeningReport rep = g_eng->hardening_report();
            std::vector<ListLine> v;
            char head[128];
            snprintf(head, sizeof head, "  recommendations (%d answered, %d total)",
                     rep.questions_answered, rep.questions_total);
            v.push_back(LL(head, P_WARN, true));
            for (size_t i = 0; i < rep.services.size(); i++) {
                snprintf(head, sizeof head, "  disable %-18s (%s)",
                         rep.services[i].service_name.c_str(),
                         rep.services[i].display_name.c_str());
                v.push_back(LL(head, P_WARN, true));
                v.push_back(LL("      why: " + rep.services[i].why, P_DIM));
            }
            for (size_t i = 0; i < rep.critical_refused.size(); i++) {
                snprintf(head, sizeof head, "  PROTECTED  %-18s (critical)",
                         rep.critical_refused[i].service_name.c_str());
                v.push_back(LL(head, P_OK, true));
            }
            for (size_t i = 0; i < rep.ports_to_block.size(); i++) {
                snprintf(head, sizeof head, "  block port %-6u (%s)",
                         (unsigned)rep.ports_to_block[i].port,
                         rep.ports_to_block[i].name.c_str());
                v.push_back(LL(head, P_THREAT));
            }
            run_list(v, "Hardening recommendations");
            continue;
        }
        if (ch == 'a' || ch == 'A') {
            bool dry = (ch == 'a');
            if (!dry && !run_confirm("APPLY hardening for real? Changes the OS.")) continue;
            working(dry ? "hardening dry-run" : "applying hardening");
            HardeningReport rep = g_eng->hardening_report();
            ApplyResult res = g_eng->hardening_apply(rep, dry);
            std::vector<ListLine> v;
            if (dry) v.push_back(LL("  DRY RUN - nothing was changed", P_WARN, true));
            char buf[128];
            snprintf(buf, sizeof buf, "  services to disable : %d", res.services_would_disable);
            v.push_back(LL(buf));
            snprintf(buf, sizeof buf, "  services disabled   : %d", res.services_disabled);
            v.push_back(LL(buf));
            snprintf(buf, sizeof buf, "  ports to block      : %d", res.ports_would_block);
            v.push_back(LL(buf));
            snprintf(buf, sizeof buf, "  ports blocked       : %d", res.ports_blocked);
            v.push_back(LL(buf));
            snprintf(buf, sizeof buf, "  failures            : %d", res.failures);
            v.push_back(LL(buf, res.failures ? P_THREAT : 0));
            if (res.requires_admin) v.push_back(LL("  admin rights required : yes", P_WARN));
            for (size_t i = 0; i < res.errors.size(); i++)
                v.push_back(LL("  error: " + res.errors[i], P_THREAT));
            run_list(v, dry ? "Hardening dry-run" : "Hardening applied");
            continue;
        }
    }
}

static void screen_tools() {
    static const MenuItem items[] = {
        {"Temp files", "preview, then optionally delete"},
        {"Metadata wipe...", "strip file metadata (dry-run first)"},
        {"Recent documents...", "clear recent-doc history"},
    };
    std::vector<MenuItem> menu(items, items + 3);
    for (;;) {
        int sel = run_menu(menu, "Cleanup tools", "Enter=run  Esc/Q=back");
        if (sel < 0) return;
        if (sel == 0) {
            TempCleaner& tc = g_eng->temp_cleaner();
            std::vector<std::string> files = tc.get_temp_files();
            std::vector<ListLine> v;
            char head[128];
            snprintf(head, sizeof head, "  %d file(s) qualify (older than %lld h)",
                     (int)files.size(), (long long)(tc.min_age_seconds() / 3600));
            v.push_back(LL(head, P_WARN, true));
            for (size_t i = 0; i < files.size(); i++)
                v.push_back(LL("  " + files[i], P_DIM));
            run_list(v, "Temp file preview");
            if (files.empty()) continue;
            char cbuf[64];
            snprintf(cbuf, sizeof cbuf, "Delete these %d temp file(s)?", (int)files.size());
            if (!run_confirm(cbuf)) continue;
            char rmbuf[128];
            snprintf(rmbuf, sizeof rmbuf, "removed %d temp file(s)", tc.clean_temp_files());
            run_msg(std::string(rmbuf) + " - " + tc.get_last_report());
        } else if (sel == 1) {
            std::string target;
            if (!run_input("directory or file: ", target)) continue;
            MetadataWiper& mw = g_eng->metadata_wiper();
            mw.set_dry_run(true);
            working("metadata dry-run");
            std::vector<ListLine> v;
            v.push_back(LL("  dry-run (confirm below to rewrite files)", P_WARN, true));
            int changed = 0;
            if (Platform::is_dir(target)) {
                std::vector<MetadataResult> res = mw.wipe_directory(target, true);
                for (size_t i = 0; i < res.size(); i++) {
                    if (res[i].success) changed++;
                    v.push_back(LL("  " + res[i].filepath + ": " + res[i].message, P_DIM));
                }
                char buf[128];
                snprintf(buf, sizeof buf, "  %d candidate(s) processed, %d successful",
                         (int)res.size(), changed);
                v.push_back(LL(buf, P_WARN, true));
            } else {
                MetadataResult res = mw.wipe_file(target);
                v.push_back(LL("  " + res.filepath + ": " + res.message));
            }
            run_list(v, "Metadata dry-run");
            if (!run_confirm("Apply metadata wipe for real?")) continue;
            mw.set_dry_run(false);
            v.clear();
            v.push_back(LL("  APPLY - files will be rewritten", P_THREAT, true));
            if (Platform::is_dir(target)) {
                std::vector<MetadataResult> res = mw.wipe_directory(target, true);
                for (size_t i = 0; i < res.size(); i++)
                    v.push_back(LL("  " + res[i].filepath + ": " + res[i].message, P_DIM));
            } else {
                MetadataResult res = mw.wipe_file(target);
                v.push_back(LL("  " + res.filepath + ": " + res.message));
            }
            run_list(v, "Metadata applied");
        } else {
            if (!run_confirm("Clear recent-document history? (destructive)")) continue;
            g_eng->activity_wiper().clear_recent_documents();
            run_msg(clip(g_eng->activity_wiper().get_last_report(), 200));
        }
    }
}

static void screen_help() {
    std::vector<ListLine> v;
    v.push_back(LL("SentinelXP " + std::string(SentinelEngine::version()) + " ("
                    + SentinelEngine::codename() + ") - TUI front end", P_OK, true));
    v.push_back(LL(""));
    v.push_back(LL("Keys", P_WARN, true));
    v.push_back(LL("  Up/Down or j/k   move          Enter   open / accept"));
    v.push_back(LL("  PgUp/PgDn        page          Esc/Q   back / quit"));
    v.push_back(LL("  Home/End         top / bottom  y/n     confirm dialogs"));
    v.push_back(LL(""));
    v.push_back(LL("Safety model (same as the GUI and CLI)", P_WARN, true));
    v.push_back(LL("  - destructive actions always ask first (Enter = no)"));
    v.push_back(LL("  - low-confidence findings are REVIEW only, never auto-acted on"));
    v.push_back(LL("  - sandbox and hardening default to dry-run"));
    v.push_back(LL("  - the sandbox is NOT a security boundary"));
    v.push_back(LL(""));
    v.push_back(LL("The same engine is driven headlessly by the CLI:", P_WARN, true));
    v.push_back(LL("  sentinelxp <command>   - see 'sentinelxp help' for the full list", P_DIM));
    v.push_back(LL("  commands: version status help scan check hash hashdb quarantine"));
    v.push_back(LL("            realtime net integrity pup cache sysdir yara sandbox"));
    v.push_back(LL("            peinfo filename telemetry hardening tools"));
    run_list(v, "Help / About");
}

/* ------------------------------------------------------------------- main */

int main() {
    initscr();
    cbreak();
    noecho();
    keypad(stdscr, TRUE);
    curs_set(0);
    if (has_colors()) {
        start_color();
        use_default_colors();
        init_pair(P_HDR,    COLOR_CYAN,   -1);
        init_pair(P_THREAT, COLOR_RED,    -1);
        init_pair(P_WARN,   COLOR_YELLOW, -1);
        init_pair(P_OK,     COLOR_GREEN,  -1);
        init_pair(P_SEL,    COLOR_WHITE,  COLOR_BLUE);
        init_pair(P_DIM,    COLOR_BLUE,   -1);
        g_color = true;
    }
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    SentinelEngine engine;
    if (!engine.init()) {
        endwin();
        std::fprintf(stderr, "engine failed to initialise\n");
        return 1;
    }
    g_eng = &engine;

    static const MenuItem items[] = {
        {"Status",             "version, platform, engine state"},
        {"Scan",               "quick / full / path / single-file check"},
        {"Quarantine",         "list, add, restore, delete"},
        {"Real-time shield",   "start / stop / status"},
        {"Network & firewall", "monitor, port rules, apply / restore"},
        {"Clipboard",          "clipboard monitoring and event log"},
        {"Network lists",      "blacklist / phishing list management"},
        {"Packet capture",     "raw packet capture (root/admin)"},
        {"Integrity",          "protected-file checklist"},
        {"PUP scan",           "potentially unwanted programmes"},
        {"Cache cleaner",      "analyze / clean (preview first)"},
        {"System dirs",        "watchdog status / events"},
        {"YARA",               "compile rules / scan file"},
        {"Sandbox",            "behaviour observation (dry-run default)"},
        {"PE info",            "headers, imports, entropy, packer"},
        {"Filename analysis",  "double extensions, spoofing"},
        {"Hash tools",         "sha256 / md5, hash db lookup / import"},
        {"Telemetry",          "status, report, clear"},
        {"Hardening",          "survey, recommendations, apply"},
        {"Cleanup tools",      "temp files, metadata, recent docs"},
        {"Help / About",       "keys and CLI command reference"},
        {"Quit",               ""},
    };
    std::vector<MenuItem> menu(items, items + 22);

    for (;;) {
        int sel = run_menu(menu, "SentinelXP - main menu", "Enter=open  Up/Down=move  Q=quit");
        if (sel < 0 || sel == 21) break;
        switch (sel) {
        case 0:  screen_status(); break;
        case 1:  screen_scan(); break;
        case 2:  screen_quarantine(); break;
        case 3:  screen_realtime(); break;
        case 4:  screen_network(); break;
        case 5:  screen_clipboard(); break;
        case 6:  screen_lists(); break;
        case 7:  screen_capture(); break;
        case 8:  screen_integrity(); break;
        case 9:  screen_pup(); break;
        case 10: screen_cache_menu(); break;
        case 11: screen_sysdir(); break;
        case 12: screen_yara(); break;
        case 13: screen_sandbox_menu(); break;
        case 14: screen_peinfo(); break;
        case 15: screen_filename(); break;
        case 16: screen_hashtools(); break;
        case 17: screen_telemetry(); break;
        case 18: screen_hardening(); break;
        case 19: screen_tools(); break;
        case 20: screen_help(); break;
        }
    }

    g_eng = 0;
    engine.shutdown();
    endwin();
    return 0;
}