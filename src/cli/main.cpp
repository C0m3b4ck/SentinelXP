/*
 * SentinelXP command-line front end.
 *
 * This is a *consumer* of the engine, exactly like a GUI would be.  It talks
 * only to SentinelEngine (sentinel/sentinel.h) - plain structs, strings and
 * vectors in and out.  There is no GUI code here and no GUI code anywhere in
 * the engine; the CLI proves the API is fully usable headless.
 *
 *   sentinelxp <command> [args...]
 *
 *   info commands : version | status | help
 *   scanning      : scan <path> [--recursive] | scan quick | scan full
 *                   check <file> | hash <file>
 *   hashes        : hashdb count | hashdb lookup <file> | hashdb import <file>
 *   quarantine    : quarantine list | add <file> <threat> | restore <i>
 *                   delete <i> | deleteall
 *   shields       : realtime start <dir> | realtime stop | realtime status
 *                   net start | net stop | net status
 *   firewall      : net block <port> | net unblock <port> | net blocked <port>
 *                   net rules | net apply | net restore
 *   net lists     : net blacklist list | add <ip> [country] [reason]
 *                   | remove <ip> | save | reload
 *                   net phishing list | add <domain> [target_site] [severity]
 *                   | remove <domain> | save | reload
 *   capture       : net capture start [iface] | stop | status | list | clear
 *                   (needs root on Linux / Administrator on Windows)
 *   clipboard     : clip start | stop | status | events | clear
 *   settings      : settings show | settings reset
 *   integrity     : integrity run
 *   pup           : pup scan [--threshold N] | pup rules <file>
 *   cache         : cache analyze [--min-age N] [--extra <dir> --force-extra]
 *                   cache clean   [--min-age N] [--extra <dir> --force-extra]
 *   sysdir        : sysdir watch <dir> <seconds> | sysdir status
 *   yara          : yara compile <rulesdir> | yara scan <rulesdir> <file>
 *   sandbox       : sandbox run <file> <timeout_ms> [--execute]
 *                   (dry-run unless --execute is given)
 *   inspection    : peinfo <file> | filename <path>
 *   telemetry     : telemetry status | telemetry report | telemetry clear
 *   hardening     : hardening report | hardening set <id> yes|no
 *                   hardening apply [--no-dry-run]
 *   tools         : tools temp [--delete] | tools metadata <path> [--apply]
 *                   tools recent [--delete]
 *
 * Exit codes : 0 success, 1 runtime error, 2 bad usage.
 */

#include "sentinel/sentinel.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

#ifndef _WIN32
#include <unistd.h>
#endif

/* ---------------------------------------------------------------------
 * small helpers
 * --------------------------------------------------------------------- */

static int usage(const char* argv0) {
    std::fprintf(stderr,
        "SentinelXP " SENTINEL_VERSION_STRING " - antivirus engine (CLI front end)\n"
        "usage: %s <command> [args...]\n"
        "\n"
        "info       : version | status | help\n"
        "scanning   : scan <path> [--recursive]\n"
        "             scan quick | scan full\n"
        "             check <file> | hash <file>\n"
        "hashes     : hashdb count | hashdb lookup <file> | hashdb import <file>\n"
        "quarantine : quarantine list | add <file> <threat> | restore <i> | delete <i> | deleteall\n"
        "shields    : realtime start <dir> | realtime stop | realtime status\n"
        "             net start | net stop | net status\n"
        "firewall   : net block <port> | net unblock <port> | net blocked <port>\n"
        "             net rules | net apply | net restore\n"
        "net lists  : net blacklist list | add <ip> [country] [reason] | remove <ip> | save | reload\n"
        "             net phishing list | add <domain> [target_site] [severity] | remove <domain> | save | reload\n"
        "capture    : net capture start [iface] | stop | status | list | clear\n"
        "             needs root on Linux / Administrator on Windows\n"
        "clipboard  : clip start | stop | status | events | clear\n"
        "settings   : settings show | settings reset   (reset restores defaults)\n"
        "integrity  : integrity run\n"
        "pup        : pup scan [--threshold N] | pup rules <file>\n"
        "cache      : cache analyze [--min-age N] | cache clean [--min-age N]\n"
        "             [--extra <dir> --force-extra]   (preview: analyze)\n"
        "sysdir     : sysdir watch <dir> <seconds> | sysdir status\n"
        "yara       : yara compile <rulesdir> | yara scan <rulesdir> <file>\n"
        "sandbox    : sandbox run <file> <timeout_ms> [--execute]\n"
        "             dry-run unless --execute; NOT a security boundary\n"
        "inspection : peinfo <file> | filename <path>\n"
        "telemetry  : telemetry status | report | clear\n"
        "hardening  : hardening report | set <id> yes|no\n"
        "             hardening apply [--no-dry-run]   (dry-run by default)\n"
        "tools      : tools temp [--delete] | tools metadata <path> [--apply]\n"
        "             tools recent [--delete]   (preview unless --delete)\n",
        argv0);
    return 2;
}

static bool has_flag(const std::vector<std::string>& args, const char* name) {
    for (size_t i = 0; i < args.size(); i++) {
        if (args[i] == name) return true;
    }
    return false;
}

static std::string value_after(const std::vector<std::string>& args,
                               const char* name, const std::string& dflt) {
    for (size_t i = 0; i + 1 < args.size(); i++) {
        if (args[i] == name) return args[i + 1];
    }
    return dflt;
}

static void print_scan_results(const SentinelEngine& e) {
    const std::vector<ScanResult>& results = e.scan_results();
    if (results.empty()) {
        std::printf("  (no results)\n");
        return;
    }
    for (size_t i = 0; i < results.size(); i++) {
        const ScanResult& r = results[i];
        std::printf("  %s\n", r.filepath.c_str());
        if (!r.hash.empty()) {
            std::printf("      hash        : %s\n", r.hash.c_str());
        }
        if (r.is_threat) {
            std::printf("      result      : THREAT (%s)%s\n", r.threat_name.c_str(),
                        r.low_confidence ? " [low confidence: never auto-quarantined]" : "");
        } else {
            std::printf("      result      : clean\n");
        }
        if (!r.action_taken.empty()) {
            std::printf("      action      : %s\n", r.action_taken.c_str());
        }
    }
    std::printf("  scanned %d file(s), %d threat(s) found\n",
                e.files_scanned(), e.threats_found());
}

/* ---------------------------------------------------------------------
 * command implementations
 * --------------------------------------------------------------------- */

static int cmd_version(void) {
    std::printf("SentinelXP %s (%s)\n", SentinelEngine::version().c_str(),
                SentinelEngine::codename().c_str());
    std::printf("Platform: %s\n", SentinelEngine::platform_name().c_str());
    std::printf("License : %s\n", SENTINEL_LICENSE_STRING);
    return 0;
}

static int cmd_status(SentinelEngine& e) {
    std::printf("%s", e.status_summary().c_str());
    return 0;
}

static int cmd_scan(SentinelEngine& e, const std::vector<std::string>& args) {
    if (args.empty()) { std::fprintf(stderr, "scan: missing target\n"); return 2; }

    if (args[0] == "quick") {
        e.scan_quick();
        print_scan_results(e);
        return 0;
    }
    if (args[0] == "full") {
        e.scan_full();
        print_scan_results(e);
        return 0;
    }

    const std::string& path = args[0];
    bool recursive = has_flag(args, "--recursive");
    if (Platform::is_dir(path)) {
        e.scan_directory(path, recursive);
    } else if (Platform::is_file(path)) {
        e.scan_file(path);
    } else {
        std::fprintf(stderr, "scan: path not found: %s\n", path.c_str());
        return 1;
    }
    print_scan_results(e);
    return 0;
}

static int cmd_check(SentinelEngine& e, const std::vector<std::string>& args) {
    if (args.empty()) { std::fprintf(stderr, "check: missing file\n"); return 2; }
    ScanResult r;
    e.check_file(args[0], r);
    if (r.hash.empty()) {
        std::fprintf(stderr, "check: could not read file: %s\n", args[0].c_str());
        return 1;
    }
    std::printf("path   : %s\n", r.filepath.c_str());
    std::printf("sha256 : %s\n", r.hash.c_str());
    std::printf("result : %s\n", r.is_threat ? "THREAT" : "clean");
    if (r.is_threat) {
        std::printf("threat : %s\n", r.threat_name.c_str());
        std::printf("action : %s\n", r.action_taken.c_str());
    }
    return 0;
}

static int cmd_hash(const std::vector<std::string>& args) {
    if (args.empty()) { std::fprintf(stderr, "hash: missing file\n"); return 2; }
    std::string sha = Sha256::file(args[0]);
    std::string md5 = Md5::file(args[0]);
    if (sha.empty() && md5.empty()) {
        std::fprintf(stderr, "hash: cannot read file: %s\n", args[0].c_str());
        return 1;
    }
    std::printf("%s\n  sha256: %s\n  md5   : %s\n", args[0].c_str(),
                sha.c_str(), md5.c_str());
    return 0;
}

static int cmd_hashdb(SentinelEngine& e, const std::vector<std::string>& args) {
    if (args.empty()) { std::fprintf(stderr, "hashdb: missing subcommand\n"); return 2; }
    if (args[0] == "count") {
        std::printf("%d entries\n", e.hash_db().count());
        return 0;
    }
    if (args[0] == "lookup") {
        if (args.size() < 2) { std::fprintf(stderr, "hashdb lookup: missing file\n"); return 2; }
        std::string sha = HashDatabase::compute_sha256_file(args[1]);
        std::string md5 = HashDatabase::compute_md5_file(args[1]);
        HashEntry entry;
        if (e.hash_db().lookup(sha, md5, entry)) {
            std::printf("MATCH       : %s\n", entry.name.c_str());
            std::printf("category    : %s\n", entry.category.c_str());
            std::printf("severity    : %d\n", entry.severity);
            std::printf("sha256      : %s\n", entry.sha256.c_str());
            return 0;
        }
        std::printf("no match for %s\n", args[1].c_str());
        return 0;
    }
    if (args[0] == "import") {
        if (args.size() < 2) { std::fprintf(stderr, "hashdb import: missing file\n"); return 2; }
        ImportStats stats;
        bool ok = e.hash_db().import_hash_file(args[1], stats);
        std::printf("imported %d, skipped %d\n", stats.imported, stats.skipped);
        return ok ? 0 : 1;
    }
    std::fprintf(stderr, "hashdb: unknown subcommand '%s'\n", args[0].c_str());
    return 2;
}

static int cmd_quarantine(SentinelEngine& e, const std::vector<std::string>& args) {
    if (args.empty()) { std::fprintf(stderr, "quarantine: missing subcommand\n"); return 2; }
    if (args[0] == "list") {
        const std::vector<QuarantineEntry>& items = e.quarantine_list();
        if (items.empty()) { std::printf("quarantine is empty\n"); return 0; }
        for (size_t i = 0; i < items.size(); i++) {
            std::printf("[%lu] %s\n", (unsigned long)i, items[i].original_path.c_str());
            std::printf("     threat : %s\n", items[i].threat_name.c_str());
            std::printf("     stored : %s\n", items[i].quarantine_path.c_str());
        }
        return 0;
    }
    if (args[0] == "add") {
        if (args.size() < 3) { std::fprintf(stderr, "quarantine add: need <file> <threat>\n"); return 2; }
        return e.quarantine_file(args[1], args[2]) ? 0 : 1;
    }
    if (args[0] == "restore") {
        if (args.size() < 2) { std::fprintf(stderr, "quarantine restore: missing index\n"); return 2; }
        return e.quarantine_restore((int)Str::atol_(args[1])) ? 0 : 1;
    }
    if (args[0] == "delete") {
        if (args.size() < 2) { std::fprintf(stderr, "quarantine delete: missing index\n"); return 2; }
        return e.quarantine_delete((int)Str::atol_(args[1])) ? 0 : 1;
    }
    if (args[0] == "deleteall") {
        return e.quarantine_delete_all() ? 0 : 1;
    }
    std::fprintf(stderr, "quarantine: unknown subcommand '%s'\n", args[0].c_str());
    return 2;
}

static int cmd_realtime(SentinelEngine& e, const std::vector<std::string>& args) {
    if (args.empty()) { std::fprintf(stderr, "realtime: missing subcommand\n"); return 2; }
    if (args[0] == "start") {
        if (args.size() < 2) { std::fprintf(stderr, "realtime start: missing dir\n"); return 2; }
        if (!e.realtime_start(args[1])) { std::fprintf(stderr, "realtime: failed to start\n"); return 1; }
        std::printf("realtime monitor started on %s\n", args[1].c_str());
        return 0;
    }
    if (args[0] == "stop") {
        e.realtime_stop();
        std::printf("realtime monitor stopped\n");
        return 0;
    }
    if (args[0] == "status") {
        std::printf("realtime monitor: %s\n",
                    e.realtime_running() ? "running" : "stopped");
        return 0;
    }
    std::fprintf(stderr, "realtime: unknown subcommand '%s'\n", args[0].c_str());
    return 2;
}

static int cmd_net_blacklist(SentinelEngine& e, const std::vector<std::string>& args) {
    if (args.size() < 2) { std::fprintf(stderr, "net blacklist: missing subcommand\n"); return 2; }
    if (args[1] == "list") {
        const std::vector<BlacklistEntry>& bl = e.network().get_blacklist();
        if (bl.empty()) {
            std::printf("blacklist is empty (%s)\n", e.blacklist_path().c_str());
            return 0;
        }
        for (size_t i = 0; i < bl.size(); i++) {
            std::printf("  %-15s  %-12s %s\n", bl[i].ip.c_str(),
                        bl[i].country.c_str(), bl[i].reason.c_str());
        }
        std::printf("%d entr(ies)\n", (int)bl.size());
        return 0;
    }
    if (args[1] == "add") {
        if (args.size() < 3) { std::fprintf(stderr, "net blacklist add: missing ip\n"); return 2; }
        std::string country = args.size() > 3 ? args[3] : "";
        std::string reason  = args.size() > 4 ? args[4] : "";
        if (!e.blacklist_add(args[2], country, reason)) {
            std::fprintf(stderr, "net blacklist add: failed to add %s\n", args[2].c_str());
            return 1;
        }
        std::printf("blacklist: added %s (saved to %s)\n", args[2].c_str(),
                    e.blacklist_path().c_str());
        return 0;
    }
    if (args[1] == "remove") {
        if (args.size() < 3) { std::fprintf(stderr, "net blacklist remove: missing ip\n"); return 2; }
        if (!e.blacklist_remove(args[2])) {
            std::fprintf(stderr, "net blacklist remove: failed to remove %s\n", args[2].c_str());
            return 1;
        }
        std::printf("blacklist: removed %s (saved to %s)\n", args[2].c_str(),
                    e.blacklist_path().c_str());
        return 0;
    }
    if (args[1] == "save") {
        if (!e.blacklist_save()) { std::fprintf(stderr, "net blacklist save: failed\n"); return 1; }
        std::printf("blacklist saved to %s\n", e.blacklist_path().c_str());
        return 0;
    }
    if (args[1] == "reload") {
        if (!e.blacklist_reload()) { std::fprintf(stderr, "net blacklist reload: failed\n"); return 1; }
        std::printf("blacklist reloaded from %s (%d entr(ies))\n",
                    e.blacklist_path().c_str(),
                    (int)e.network().get_blacklist().size());
        return 0;
    }
    std::fprintf(stderr, "net blacklist: unknown subcommand '%s'\n", args[1].c_str());
    return 2;
}

static int cmd_net_phishing(SentinelEngine& e, const std::vector<std::string>& args) {
    if (args.size() < 2) { std::fprintf(stderr, "net phishing: missing subcommand\n"); return 2; }
    if (args[1] == "list") {
        const std::vector<PhishingEntry>& ph = e.network().get_phishing_list();
        if (ph.empty()) {
            std::printf("phishing list is empty (%s)\n", e.phishing_path().c_str());
            return 0;
        }
        for (size_t i = 0; i < ph.size(); i++) {
            std::printf("  %-30s  %-24s severity %d\n", ph[i].domain.c_str(),
                        ph[i].target_site.c_str(), ph[i].severity);
        }
        std::printf("%d entr(ies)\n", (int)ph.size());
        return 0;
    }
    if (args[1] == "add") {
        if (args.size() < 3) { std::fprintf(stderr, "net phishing add: missing domain\n"); return 2; }
        std::string target = args.size() > 3 ? args[3] : "";
        int severity = args.size() > 4 ? (int)Str::atol_(args[4]) : 1;
        if (!e.phishing_add(args[2], target, severity)) {
            std::fprintf(stderr, "net phishing add: failed to add %s\n", args[2].c_str());
            return 1;
        }
        std::printf("phishing list: added %s (severity %d, saved to %s)\n",
                    args[2].c_str(), severity, e.phishing_path().c_str());
        return 0;
    }
    if (args[1] == "remove") {
        if (args.size() < 3) { std::fprintf(stderr, "net phishing remove: missing domain\n"); return 2; }
        if (!e.phishing_remove(args[2])) {
            std::fprintf(stderr, "net phishing remove: failed to remove %s\n", args[2].c_str());
            return 1;
        }
        std::printf("phishing list: removed %s (saved to %s)\n", args[2].c_str(),
                    e.phishing_path().c_str());
        return 0;
    }
    if (args[1] == "save") {
        if (!e.phishing_save()) { std::fprintf(stderr, "net phishing save: failed\n"); return 1; }
        std::printf("phishing list saved to %s\n", e.phishing_path().c_str());
        return 0;
    }
    if (args[1] == "reload") {
        if (!e.phishing_reload()) { std::fprintf(stderr, "net phishing reload: failed\n"); return 1; }
        std::printf("phishing list reloaded from %s (%d entr(ies))\n",
                    e.phishing_path().c_str(),
                    (int)e.network().get_phishing_list().size());
        return 0;
    }
    std::fprintf(stderr, "net phishing: unknown subcommand '%s'\n", args[1].c_str());
    return 2;
}

static int cmd_net_capture(SentinelEngine& e, const std::vector<std::string>& args) {
    if (args.size() < 2) { std::fprintf(stderr, "net capture: missing subcommand\n"); return 2; }
    if (args[1] == "start") {
        std::string iface = args.size() > 2 ? args[2] : "";   /* "" = all interfaces */
        if (!e.packet_start(iface)) {
            std::fprintf(stderr, "net capture: failed to start%s%s\n",
                         e.packet_inspector().last_error().empty() ? "" : ": ",
                         e.packet_inspector().last_error().c_str());
            std::fprintf(stderr, "net capture: requires root on Linux / Administrator on Windows\n");
            return 1;
        }
        std::printf("packet capture started%s\n", iface.empty() ? " (all interfaces)" : "");
        return 0;
    }
    if (args[1] == "stop") {
        e.packet_stop();
        std::printf("packet capture stopped\n");
        return 0;
    }
    if (args[1] == "status") {
        std::printf("packet capture: %s\n",
                    e.packet_capturing() ? "running" : "stopped");
        std::printf("packets captured: %d\n",
                    (int)e.packet_inspector().get_captured_packets().size());
        return 0;
    }
    if (args[1] == "list") {
        std::vector<PacketInspector::PacketInfo> pkts = e.packet_inspector().get_captured_packets();
        if (pkts.empty()) { std::printf("no packets captured\n"); return 0; }
        size_t start = pkts.size() > 200 ? pkts.size() - 200 : 0;
        for (size_t i = start; i < pkts.size(); i++) {
            const PacketInspector::PacketInfo& p = pkts[i];
            std::printf("  %s -> %s  %s  %u->%u  %d bytes",
                        p.src_ip.c_str(), p.dst_ip.c_str(), p.protocol.c_str(),
                        (unsigned)p.src_port, (unsigned)p.dst_port, p.size);
            if (p.flagged) std::printf("  [FLAGGED: %s]", p.flag_reason.c_str());
            std::printf("\n");
        }
        std::printf("%d packet(s) shown\n", (int)(pkts.size() - start));
        return 0;
    }
    if (args[1] == "clear") {
        e.packet_inspector().clear_captured();
        std::printf("captured packets cleared\n");
        return 0;
    }
    std::fprintf(stderr, "net capture: unknown subcommand '%s'\n", args[1].c_str());
    return 2;
}

static int cmd_net(SentinelEngine& e, const std::vector<std::string>& args) {
    if (args.empty()) { std::fprintf(stderr, "net: missing subcommand\n"); return 2; }

    if (args[0] == "start") {
        if (!e.network_start()) { std::fprintf(stderr, "net: failed to start\n"); return 1; }
        std::printf("network monitor started\n");
        return 0;
    }
    if (args[0] == "stop") {
        e.network_stop();
        std::printf("network monitor stopped\n");
        return 0;
    }
    if (args[0] == "status") {
        std::printf("network monitor: %s\n", e.network_running() ? "running" : "stopped");
        return 0;
    }
    if (args[0] == "block") {
        if (args.size() < 2) { std::fprintf(stderr, "net block: missing port\n"); return 2; }
        unsigned short port = (unsigned short)Str::atol_(args[1]);
        if (e.port_block(port)) {
            std::printf("port %u blocked\n", (unsigned)port);
            return 0;
        }
        std::fprintf(stderr, "net block: failed (may require admin)\n");
        return 1;
    }
    if (args[0] == "unblock") {
        if (args.size() < 2) { std::fprintf(stderr, "net unblock: missing port\n"); return 2; }
        unsigned short port = (unsigned short)Str::atol_(args[1]);
        if (e.port_unblock(port)) {
            std::printf("port %u unblocked\n", (unsigned)port);
            return 0;
        }
        std::fprintf(stderr, "net unblock: failed\n");
        return 1;
    }
    if (args[0] == "blocked") {
        if (args.size() < 2) { std::fprintf(stderr, "net blocked: missing port\n"); return 2; }
        unsigned short port = (unsigned short)Str::atol_(args[1]);
        std::printf("port %u is %s\n", (unsigned)port,
                    e.port_is_blocked(port) ? "blocked" : "open");
        return 0;
    }
    if (args[0] == "rules") {
        std::vector<PortRule> rules = e.port_rules();
        for (size_t i = 0; i < rules.size(); i++) {
            std::printf("%5u  %-24s %s\n",
                        (unsigned)rules[i].port, rules[i].name.c_str(),
                        rules[i].enabled ? (rules[i].block ? "BLOCK" : "allow") : "off");
        }
        return 0;
    }
    if (args[0] == "apply") {
        if (e.fortify_apply_all()) { std::printf("all rules applied\n"); return 0; }
        std::fprintf(stderr, "net apply: failed (may require admin)\n");
        return 1;
    }
    if (args[0] == "restore") {
        if (e.fortify_restore_all()) { std::printf("all rules restored\n"); return 0; }
        std::fprintf(stderr, "net restore: failed\n");
        return 1;
    }
    if (args[0] == "blacklist") {
        return cmd_net_blacklist(e, args);
    }
    if (args[0] == "phishing") {
        return cmd_net_phishing(e, args);
    }
    if (args[0] == "capture") {
        return cmd_net_capture(e, args);
    }
    std::fprintf(stderr, "net: unknown subcommand '%s'\n", args[0].c_str());
    return 2;
}

static int cmd_clip(SentinelEngine& e, const std::vector<std::string>& args) {
    if (args.empty()) { std::fprintf(stderr, "clip: missing subcommand\n"); return 2; }
    ClipboardProtector& cp = e.clipboard();
    if (args[0] == "start") {
        if (!cp.start()) {
            std::fprintf(stderr, "clip: failed to start%s%s\n",
                         cp.last_error().empty() ? "" : ": ", cp.last_error().c_str());
            return 1;
        }
        std::printf("clipboard protector started\n");
        return 0;
    }
    if (args[0] == "stop") {
        cp.stop();
        std::printf("clipboard protector stopped\n");
        return 0;
    }
    if (args[0] == "status") {
        std::printf("clipboard protector: %s\n", cp.is_running() ? "running" : "stopped");
        std::printf("events recorded     : %d\n", (int)cp.get_recent_events().size());
        if (!cp.is_running()) {
            std::string err = cp.last_error();
            if (!err.empty()) std::printf("last error          : %s\n", err.c_str());
        }
        return 0;
    }
    if (args[0] == "events") {
        const std::vector<ClipboardEvent>& evs = cp.get_recent_events();
        if (evs.empty()) { std::printf("no clipboard events recorded\n"); return 0; }
        size_t start = evs.size() > 200 ? evs.size() - 200 : 0;
        for (size_t i = start; i < evs.size(); i++) {
            const ClipboardEvent& ev = evs[i];
            std::printf("  %-19s  %s  %lu bytes  %s",
                        ev.timestamp.c_str(),
                        ev.flagged ? "[FLAGGED]" : "        ",
                        (unsigned long)ev.length,
                        ev.preview.c_str());
            if (ev.flagged && !ev.flag_reason.empty())
                std::printf("  (%s)", ev.flag_reason.c_str());
            std::printf("\n");
        }
        std::printf("%d event(s) shown\n", (int)(evs.size() - start));
        return 0;
    }
    if (args[0] == "clear") {
        cp.clear_events();
        std::printf("clipboard events cleared\n");
        return 0;
    }
    std::fprintf(stderr, "clip: unknown subcommand '%s'\n", args[0].c_str());
    return 2;
}

static int cmd_settings(SentinelEngine& e, const std::vector<std::string>& args) {
    if (args.empty()) { std::fprintf(stderr, "settings: missing subcommand\n"); return 2; }
    if (args[0] == "show") {
        const AppState& st = e.state();
        std::printf("real_time_protection        = %s\n", st.real_time_protection ? "on" : "off");
        std::printf("file_monitor                = %s\n", st.file_monitor ? "on" : "off");
        std::printf("behaviour_blocker           = %s\n", st.behaviour_blocker ? "on" : "off");
        std::printf("clipboard_protector         = %s\n", st.clipboard_protector ? "on" : "off");
        std::printf("network_monitor             = %s\n", st.network_monitor ? "on" : "off");
        std::printf("anti_phishing               = %s\n", st.anti_phishing ? "on" : "off");
        std::printf("mitm_detector               = %s\n", st.mitm_detector ? "on" : "off");
        std::printf("packet_inspector            = %s\n", st.packet_inspector ? "on" : "off");
        std::printf("download_prevention         = %s\n", st.download_prevention ? "on" : "off");
        std::printf("block_suspicious_countries  = %s\n", st.block_suspicious_countries ? "on" : "off");
        std::printf("enable_blacklist            = %s\n", st.enable_blacklist ? "on" : "off");
        return 0;
    }
    if (args[0] == "reset") {
        e.reset_settings();
        std::printf("Settings reset to defaults and saved.\n");
        return 0;
    }
    std::fprintf(stderr, "settings: unknown subcommand '%s'\n", args[0].c_str());
    return 2;
}

static int cmd_integrity(SentinelEngine& e, const std::vector<std::string>& args) {
    (void)args;
    e.integrity().load_default_checklist();
    std::printf("checking %d protected file(s)...\n",
                (int)e.integrity().get_pass_count() +
                (int)e.integrity().get_fail_count() +
                (int)0);
    if (!e.integrity().run_check()) {
        std::fprintf(stderr, "integrity: check failed to complete\n");
        return 1;
    }
    const std::vector<IntegrityResult>& results = e.integrity().get_results();
    for (size_t i = 0; i < results.size(); i++) {
        const IntegrityResult& r = results[i];
        std::printf("%s\n  exists %d readable %d size_ok %d\n",
                    r.filepath.c_str(), r.exists ? 1 : 0, r.readable ? 1 : 0,
                    r.is_correct_size ? 1 : 0);
        if (r.exists) {
            std::printf("  expected %s\n  actual   %s\n",
                        r.expected_hash.c_str(), r.actual_hash.c_str());
        }
    }
    std::printf("score: %d/%d pass\n", e.integrity().get_pass_count(),
                e.integrity().get_pass_count() + e.integrity().get_fail_count());
    return 0;
}

static int cmd_pup(SentinelEngine& e, const std::vector<std::string>& args) {
    if (args.empty()) { std::fprintf(stderr, "pup: missing subcommand\n"); return 2; }
    if (args[0] == "rules") {
        if (args.size() < 2) { std::fprintf(stderr, "pup rules: missing file\n"); return 2; }
        if (!e.pup_scanner().load_rules(args[1])) {
            std::fprintf(stderr, "pup rules: could not load %s\n", args[1].c_str());
            return 1;
        }
        std::printf("loaded custom rules from %s\n", args[1].c_str());
        return 0;
    }
    if (args[0] == "scan") {
        std::string th = value_after(args, "--threshold", "50");
        e.pup_scanner().set_threshold((int)Str::atol_(th));
        PupScanReport rep = e.pup_scanner().scan();
        std::printf("PUP scan: %d dir(s), %d file(s), %d registry entit(es)\n",
                    rep.dirs_scanned, rep.files_scanned, rep.registry_entries_scanned);
        if (rep.findings.empty()) {
            std::printf("  no PUP/adware behaviour found\n");
            return 0;
        }
        for (size_t i = 0; i < rep.findings.size(); i++) {
            const PupFinding& f = rep.findings[i];
            std::printf("  [%3d%%] %-16s %s%s\n", f.confidence, f.kind.c_str(),
                        f.location.c_str(), f.auto_start ? "  [auto_start]" : "");
            std::printf("         %s\n", f.evidence.c_str());
        }
        return 0;
    }
    std::fprintf(stderr, "pup: unknown subcommand '%s'\n", args[0].c_str());
    return 2;
}

static int cmd_cache(SentinelEngine& e, const std::vector<std::string>& args) {
    if (args.empty()) { std::fprintf(stderr, "cache: missing subcommand\n"); return 2; }
    if (args[0] != "analyze" && args[0] != "clean") {
        std::fprintf(stderr, "cache: unknown subcommand '%s'\n", args[0].c_str());
        return 2;
    }

    /* Default: only files at least one day old.  A user-supplied extra root is
       a destructive opt-in: it must be accompanied by --force-extra. */
    std::string age = value_after(args, "--min-age", "1");
    std::string extra = value_after(args, "--extra", "");
    CacheCleaner& c = e.cache_cleaner();
    c.set_min_age_days((int)Str::atol_(age));
    c.set_clean_ie_cache(true);
    c.set_clean_user_temp(true);
    c.set_clean_windows_temp(true);
    c.set_clean_thumbnails(true);

    if (!extra.empty()) {
        if (!has_flag(args, "--force-extra")) {
            std::fprintf(stderr,
                "cache: --extra requires --force-extra (adds an arbitrary delete root)\n");
            return 2;
        }
        if (!c.add_extra_dir(extra)) {
            std::fprintf(stderr,
                "cache: refusing extra dir (missing, symlink, or sensitive location): %s\n",
                extra.c_str());
            return 1;
        }
    }

    bool do_delete = (args[0] == "clean");
    CacheCleanReport rep = do_delete ? c.clean() : c.analyze();
    std::printf("cache %s: %d file(s) %s, %lld bytes%s\n",
                args[0].c_str(), rep.files_found,
                do_delete ? "deleted" : "to delete",
                (long long)rep.freed_bytes,
                do_delete ? "" : " (preview)");
    std::printf("  failed: %d\n", rep.failed);
    for (size_t i = 0; i < rep.errors.size(); i++) {
        std::printf("  error: %s\n", rep.errors[i].c_str());
    }
    for (size_t i = 0; i < rep.items.size(); i++) {
        const CacheItem& it = rep.items[i];
        std::printf("  %-12s %s\n", it.source.c_str(), it.path.c_str());
    }
    return 0;
}

static int cmd_sysdir(SentinelEngine& e, const std::vector<std::string>& args) {
    if (args.empty()) { std::fprintf(stderr, "sysdir: missing subcommand\n"); return 2; }
    if (args[0] == "status") {
        std::printf("system-dir watchdog: %s\n",
                    e.sysdir_monitor().is_running() ? "running" : "stopped");
        return 0;
    }
    if (args[0] == "watch") {
        if (args.size() < 3) {
            std::fprintf(stderr, "sysdir watch: need <dir> <seconds>\n");
            return 2;
        }
        SysDirMonitorConfig cfg;
        cfg.extra_dirs.push_back(args[1]);
        cfg.poll_interval_ms = 250;
        long long secs = Str::atol_(args[2]);
        if (!e.sysdir_monitor().start(cfg)) {
            std::fprintf(stderr, "sysdir: failed to start watch\n");
            return 1;
        }
        std::printf("watching %s (%lld second(s)); Ctrl-C to stop...\n",
                    args[1].c_str(), secs);
#ifdef _WIN32
        ::Sleep((DWORD)(secs * 1000));
#else
        {
            long long target_us = secs * 1000000LL;
            long long waited = 0;
            while (waited < target_us) {
                long long step = (target_us - waited < 200000LL) ? (target_us - waited) : 200000LL;
                ::usleep((useconds_t)step);
                waited += step;
            }
        }
#endif
        std::vector<SysDirEvent> events = e.sysdir_monitor().take_events();
        e.sysdir_monitor().stop();
        if (events.empty()) { std::printf("no events recorded\n"); return 0; }
        for (size_t i = 0; i < events.size(); i++) {
            const SysDirEvent& ev = events[i];
            std::printf("%-24s  %s", ev.action.c_str(), ev.path.c_str());
            if (!ev.process_name.empty()) std::printf("  [%s]", ev.process_name.c_str());
            std::printf("  sev=%d", ev.severity);
            if (!ev.detail.empty()) std::printf("  %s", ev.detail.c_str());
            std::printf("\n");
        }
        return 0;
    }
    std::fprintf(stderr, "sysdir: unknown subcommand '%s'\n", args[0].c_str());
    return 2;
}

static int cmd_yara(SentinelEngine& e, const std::vector<std::string>& args) {
    if (args.empty()) { std::fprintf(stderr, "yara: missing subcommand\n"); return 2; }
    if (args[0] == "compile") {
        if (args.size() < 2) { std::fprintf(stderr, "yara compile: missing rules dir\n"); return 2; }
        if (!e.yara().load_directory(args[1])) {
            std::fprintf(stderr, "yara compile: no valid rules loaded from %s\n", args[1].c_str());
            return 1;
        }
        std::printf("%d rule(s) loaded from %s\n", e.yara().rule_count(), args[1].c_str());
        return 0;
    }
    if (args[0] == "scan") {
        if (args.size() < 3) {
            std::fprintf(stderr, "yara scan: need <rulesdir> <file>\n");
            return 2;
        }
        if (!e.yara().load_directory(args[1])) {
            std::fprintf(stderr, "yara scan: no rules loaded from %s\n", args[1].c_str());
            return 1;
        }
        std::vector<YaraEngine::Match> matches = e.yara().scan_file(args[2]);
        if (matches.empty()) {
            std::printf("no yara rule matched %s\n", args[2].c_str());
            return 0;
        }
        for (size_t i = 0; i < matches.size(); i++) {
            std::printf("MATCH %s (severity %d)\n", matches[i].rule.c_str(),
                        matches[i].severity);
            if (!matches[i].description.empty())
                std::printf("  desc : %s\n", matches[i].description.c_str());
            for (size_t j = 0; j < matches[i].matched_strings.size(); j++) {
                std::printf("  hit  : %s\n", matches[i].matched_strings[j].c_str());
            }
        }
        return 0;
    }
    std::fprintf(stderr, "yara: unknown subcommand '%s'\n", args[0].c_str());
    return 2;
}

static int cmd_sandbox(SentinelEngine& e, const std::vector<std::string>& args) {
    if (args.empty() || args[0] != "run") {
        std::fprintf(stderr, "sandbox: use 'sandbox run <file> <timeout_ms> [--execute]'\n");
        return 2;
    }
    if (args.size() < 3) { std::fprintf(stderr, "sandbox run: need <file> <timeout_ms>\n"); return 2; }
    int timeout = (int)Str::atol_(args[2]);
    Sandbox& sb = e.sandbox();
    bool execute = has_flag(args, "--execute");
    sb.set_dry_run(!execute);

    std::printf("WARNING: the sandbox is a behaviour-observation aid, NOT a security\n"
                "         boundary. A sample can still modify this user's files and\n"
                "         registry. Run untrusted samples in a throwaway VM.\n");
    std::printf("sandboxing %s (timeout %d ms%s)...\n", args[1].c_str(), timeout,
                execute ? ", EXECUTE" : ", dry-run: target will NOT be run");
    if (!sb.init(Platform::join(Platform::temp_dir(), "sentinel_sandbox"))) {
        std::fprintf(stderr, "sandbox: unsupported platform\n");
        return 1;
    }
    SandboxReport rep = sb.run(args[1], timeout);
    std::printf("verdict  : %s\n", rep.verdict.c_str());
    std::printf("risk     : %d/100\n", rep.risk_score);
    if (!rep.error.empty()) std::printf("error    : %s\n", rep.error.c_str());
    if (rep.executed) {
        std::printf("exit     : %d (%lu ms)\n", rep.exit_code,
                    (unsigned long)rep.duration_ms);
    }
    for (size_t i = 0; i < rep.files_created.size(); i++)
        std::printf("created  : %s\n", rep.files_created[i].c_str());
    for (size_t i = 0; i < rep.files_modified.size(); i++)
        std::printf("modified : %s\n", rep.files_modified[i].c_str());
    for (size_t i = 0; i < rep.files_deleted.size(); i++)
        std::printf("deleted  : %s\n", rep.files_deleted[i].c_str());
    for (size_t i = 0; i < rep.registry_writes.size(); i++)
        std::printf("regwrite : %s\n", rep.registry_writes[i].c_str());
    for (size_t i = 0; i < rep.processes_spawned.size(); i++)
        std::printf("spawned  : %s\n", rep.processes_spawned[i].c_str());
    return 0;
}

static int cmd_peinfo(const std::vector<std::string>& args) {
    if (args.empty()) { std::fprintf(stderr, "peinfo: missing file\n"); return 2; }
    PeInfo info = PeParser::parse_file(args[0]);
    if (!info.valid) {
        std::printf("%s: not a valid PE/ELF file\n", args[0].c_str());
        return 0;
    }
    std::printf("%s\n", args[0].c_str());
    std::printf("  type      : %s\n", info.is_pe ? "PE" : (info.is_elf ? "ELF" : "other"));
    if (info.is_pe) {
        std::printf("  machine   : 0x%04x\n", (unsigned)info.machine);
        std::printf("  sections  : %u\n", (unsigned)info.num_sections);
        std::printf("  imports   : %u DLL(s)\n", (unsigned)info.num_imports);
        std::printf("  entropy   : %.2f\n", info.overall_entropy);
        std::printf("  packer    : %d/100\n", info.packer_score);
        if (info.is_dotnet) std::printf("  platform  : .NET\n");
        if (info.has_tls) std::printf("  note      : has TLS callbacks\n");
        for (size_t i = 0; i < info.suspicious_reasons.size(); i++) {
            std::printf("  suspicious: %s\n", info.suspicious_reasons[i].c_str());
        }
        std::vector<std::string> dlls = PeParser::list_imported_dlls(args[0]);
        for (size_t i = 0; i < dlls.size(); i++) {
            std::printf("    import %s\n", dlls[i].c_str());
        }
    }
    return 0;
}

static int cmd_filename(const std::vector<std::string>& args) {
    if (args.empty()) { std::fprintf(stderr, "filename: missing path\n"); return 2; }
    FilenameAnalyzer fa;
    FilenameAnalysis a = fa.analyze(args[0]);
    std::printf("%s\n", a.filename.c_str());
    std::printf("  suspicious    : %s\n", a.suspicious ? "YES" : "no");
    std::printf("  risk          : %d/100\n", a.risk);
    if (!a.real_extension.empty())
        std::printf("  real ext      : %s\n", a.real_extension.c_str());
    if (!a.displayed_extension.empty())
        std::printf("  displayed ext : %s\n", a.displayed_extension.c_str());
    for (size_t i = 0; i < a.reasons.size(); i++) {
        std::printf("  reason        : %s\n", a.reasons[i].c_str());
    }
    return 0;
}

static int cmd_telemetry(SentinelEngine& e, const std::vector<std::string>& args) {
    if (args.empty()) { std::fprintf(stderr, "telemetry: missing subcommand\n"); return 2; }
    if (args[0] == "status") {
        TelemetryCounters c = e.telemetry().counters();
        std::printf("enabled     : %s\n", e.telemetry().enabled() ? "yes" : "no");
        std::printf("anonymized  : %s\n", e.telemetry().anonymize() ? "yes" : "no");
        std::printf("total events: %lld\n", (long long)c.total_events);
        std::printf("sessions    : %lld\n", (long long)c.sessions);
        std::printf("path        : %s\n", e.telemetry().path().c_str());
        std::map<std::string, long long>::const_iterator it;
        for (it = c.by_module.begin(); it != c.by_module.end(); ++it) {
            std::printf("  %-12s %lld\n", it->first.c_str(), (long long)it->second);
        }
        return 0;
    }
    if (args[0] == "report") {
        std::printf("%s", e.telemetry().format_report().c_str());
        return 0;
    }
    if (args[0] == "clear") {
        e.telemetry().clear();
        std::printf("telemetry cleared\n");
        return 0;
    }
    std::fprintf(stderr, "telemetry: unknown subcommand '%s'\n", args[0].c_str());
    return 2;
}

static int cmd_hardening(SentinelEngine& e, const std::vector<std::string>& args) {
    std::string path = Platform::join(Platform::config_dir(), "hardening.conf");
    e.survey().load_answers(path);

    if (args.empty()) { std::fprintf(stderr, "hardening: missing subcommand\n"); return 2; }

    if (args[0] == "report") {
        const std::vector<SurveyQuestion>& qs = HardeningSurvey::questions();
        std::printf("usage questionnaire (%d)\n", (int)qs.size());
        for (size_t i = 0; i < qs.size(); i++) {
            bool use = true;
            bool answered = e.survey().get_answer(qs[i].id, use);
            std::printf("  [%s] %s\n", qs[i].id.c_str(), qs[i].question.c_str());
            std::printf("         %s\n", answered ? (use ? "yes" : "no") : "unanswered");
        }
        HardeningReport rep = e.hardening_report();
        std::printf("recommendations (%d answered, %d total)\n",
                    rep.questions_answered, rep.questions_total);
        for (size_t i = 0; i < rep.services.size(); i++) {
            std::printf("  disable service %-16s (%s) : %s\n",
                        rep.services[i].service_name.c_str(),
                        rep.services[i].display_name.c_str(),
                        rep.services[i].why.c_str());
        }
        for (size_t i = 0; i < rep.critical_refused.size(); i++) {
            std::printf("  PROTECTED       %-16s (critical)\n",
                        rep.critical_refused[i].service_name.c_str());
        }
        for (size_t i = 0; i < rep.ports_to_block.size(); i++) {
            std::printf("  block port %-5u (%s)\n",
                        (unsigned)rep.ports_to_block[i].port,
                        rep.ports_to_block[i].name.c_str());
        }
        return 0;
    }
    if (args[0] == "set") {
        if (args.size() < 3) {
            std::fprintf(stderr, "hardening set: need <id> yes|no\n");
            return 2;
        }
        bool yes = (args[2] == "yes" || args[2] == "1" || args[2] == "true");
        e.survey().set_answer(args[1], yes);
        if (!e.survey().save_answers(path)) {
            std::fprintf(stderr, "hardening: could not persist answers\n");
            return 1;
        }
        std::printf("answered '%s' -> %s\n", args[1].c_str(), yes ? "yes" : "no");
        return 0;
    }
    if (args[0] == "apply") {
        /* Dry-run is the default; only --no-dry-run actually changes the OS. */
        bool dry = !has_flag(args, "--no-dry-run");
        if (dry) {
            std::printf("hardening apply: DRY RUN (pass --no-dry-run to apply)\n");
        }
        HardeningReport rep = e.hardening_report();
        ApplyResult res = e.hardening_apply(rep, dry);
        if (dry) std::printf("DRY RUN - nothing changed\n");
        std::printf("services to disable      : %d\n", res.services_would_disable);
        std::printf("services disabled        : %d\n", res.services_disabled);
        std::printf("ports to block           : %d\n", res.ports_would_block);
        std::printf("ports blocked            : %d\n", res.ports_blocked);
        std::printf("failures                 : %d\n", res.failures);
        if (res.requires_admin) std::printf("admin rights required    : yes\n");
        for (size_t i = 0; i < res.errors.size(); i++) {
            std::printf("error: %s\n", res.errors[i].c_str());
        }
        return 0;
    }
    std::fprintf(stderr, "hardening: unknown subcommand '%s'\n", args[0].c_str());
    return 2;
}

static int cmd_tools(SentinelEngine& e, const std::vector<std::string>& args) {
    if (args.empty()) { std::fprintf(stderr, "tools: missing subcommand\n"); return 2; }

    if (args[0] == "temp") {
        TempCleaner& tc = e.temp_cleaner();
        if (!has_flag(args, "--delete")) {
            std::vector<std::string> files = tc.get_temp_files();
            std::printf("temp preview: %d file(s) qualify (older than %lld h)\n",
                        (int)files.size(), tc.min_age_seconds() / 3600);
            for (size_t i = 0; i < files.size(); i++)
                std::printf("  %s\n", files[i].c_str());
            std::printf("nothing removed; pass --delete to remove them\n");
            return 0;
        }
        int n = tc.clean_temp_files();
        std::printf("removed %d temp file(s):\n%s", n,
                    tc.get_last_report().c_str());
        return 0;
    }

    if (args[0] == "metadata") {
        if (args.size() < 2) { std::fprintf(stderr, "tools metadata: missing dir/file\n"); return 2; }
        bool apply = has_flag(args, "--apply");
        MetadataWiper& mw = e.metadata_wiper();
        mw.set_dry_run(!apply);
        std::printf("%s\n", apply ? "metadata: APPLY (files will be rewritten)"
                                  : "metadata: dry-run (pass --apply to rewrite files)");

        if (Platform::is_dir(args[1])) {
            std::vector<MetadataResult> res = mw.wipe_directory(args[1], true);
            int changed = 0;
            for (size_t i = 0; i < res.size(); i++) {
                if (res[i].success) changed++;
                std::printf("  %s: %s\n", res[i].filepath.c_str(),
                            res[i].message.c_str());
            }
            std::printf("%d candidate(s) processed, %d successful\n",
                        (int)res.size(), changed);
            return 0;
        }
        MetadataResult res = mw.wipe_file(args[1]);
        std::printf("%s: %s\n", res.filepath.c_str(), res.message.c_str());
        return res.success ? 0 : 1;
    }

    if (args[0] == "recent") {
        if (!has_flag(args, "--delete")) {
            std::fprintf(stderr,
                "tools recent: destructive; pass --delete to clear recent-document history\n");
            return 2;
        }
        e.activity_wiper().clear_recent_documents();
        std::printf("%s", e.activity_wiper().get_last_report().c_str());
        return 0;
    }

    std::fprintf(stderr, "tools: unknown subcommand '%s'\n", args[0].c_str());
    return 2;
}

/* ---------------------------------------------------------------------
 * dispatch
 * --------------------------------------------------------------------- */

int main(int argc, char** argv) {
    if (argc < 2) return usage(argv[0]);
    std::string cmd = argv[1];

    if (cmd == "help" || cmd == "--help" || cmd == "-h") return usage(argv[0]);
    if (cmd == "version" || cmd == "--version") return cmd_version();

    std::vector<std::string> args;
    for (int i = 2; i < argc; i++) args.push_back(argv[i]);

    SentinelEngine engine;
    if (!engine.init()) {
        std::fprintf(stderr, "engine failed to initialise\n");
        return 1;
    }

    int rc = 0;
    if (cmd == "status") {
        rc = cmd_status(engine);
    } else if (cmd == "scan") {
        rc = cmd_scan(engine, args);
    } else if (cmd == "check") {
        rc = cmd_check(engine, args);
    } else if (cmd == "hash") {
        rc = cmd_hash(args);
    } else if (cmd == "hashdb") {
        rc = cmd_hashdb(engine, args);
    } else if (cmd == "quarantine") {
        rc = cmd_quarantine(engine, args);
    } else if (cmd == "realtime") {
        rc = cmd_realtime(engine, args);
    } else if (cmd == "net") {
        rc = cmd_net(engine, args);
    } else if (cmd == "clip") {
        rc = cmd_clip(engine, args);
    } else if (cmd == "settings") {
        rc = cmd_settings(engine, args);
    } else if (cmd == "integrity") {
        rc = cmd_integrity(engine, args);
    } else if (cmd == "pup") {
        rc = cmd_pup(engine, args);
    } else if (cmd == "cache") {
        rc = cmd_cache(engine, args);
    } else if (cmd == "sysdir") {
        rc = cmd_sysdir(engine, args);
    } else if (cmd == "yara") {
        rc = cmd_yara(engine, args);
    } else if (cmd == "sandbox") {
        rc = cmd_sandbox(engine, args);
    } else if (cmd == "peinfo") {
        rc = cmd_peinfo(args);
    } else if (cmd == "filename") {
        rc = cmd_filename(args);
    } else if (cmd == "telemetry") {
        rc = cmd_telemetry(engine, args);
    } else if (cmd == "hardening") {
        rc = cmd_hardening(engine, args);
    } else if (cmd == "tools") {
        rc = cmd_tools(engine, args);
    } else {
        std::fprintf(stderr, "unknown command '%s'\n", cmd.c_str());
        rc = usage(argv[0]);
    }

    engine.shutdown();
    return rc;
}