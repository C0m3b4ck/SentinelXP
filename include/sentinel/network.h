#ifndef NETWORK_H
#define NETWORK_H

#include "app_state.h"
#include <string>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#else
#include <pthread.h>
#endif

struct BlacklistEntry {
    std::string ip;
    std::string country;
    std::string reason;
};

struct PhishingEntry {
    std::string domain;
    std::string target_site;
    int severity;
};

/*
 * NetworkMonitor - live TCP connection monitoring plus the IP blacklist and
 * phishing-domain lists used by the shields, the CLI and the GUI.
 *
 * Gating (AppState flags):
 *   - enable_blacklist OFF  -> is_connection_suspicious() skips the blacklist
 *     match (the hardcoded trojan-port checks still apply).  Loading and
 *     managing the lists is always allowed.
 *   - anti_phishing OFF     -> check_url()/check_domain() return false.
 */
class NetworkMonitor {
public:
    NetworkMonitor(AppState& state);
    ~NetworkMonitor();

    bool start();
    bool stop();
    bool is_running() const;

    std::vector<ConnectionInfo> get_connections();
    std::vector<ConnectionInfo> get_suspicious_connections();
    bool is_connection_suspicious(const ConnectionInfo& conn);

    bool load_blacklist(const std::string& path);
    bool load_phishing_list(const std::string& path);

    /* ---- list management (always allowed; persistence is the caller's) ---- */
    bool add_blacklist_entry(const std::string& ip,
                             const std::string& country,
                             const std::string& reason);
    bool remove_blacklist_entry(const std::string& ip);
    const std::vector<BlacklistEntry>& get_blacklist() const;

    bool add_phishing_entry(const std::string& domain,
                            const std::string& target_site,
                            int severity);
    bool remove_phishing_entry(const std::string& domain);
    const std::vector<PhishingEntry>& get_phishing_list() const;

    bool save_blacklist(const std::string& path) const;
    bool save_phishing_list(const std::string& path) const;

    /* exact IP match against the blacklist (no flag gating; the caller
       decides whether the blacklist is enabled) */
    bool is_blacklisted_ip(const std::string& ip) const;

    bool check_url(const std::string& url) const;
    bool check_domain(const std::string& domain) const;

    void set_callback(void (*cb)(const ConnectionInfo& conn, void* user_data), void* user_data);

    /* ---- pure parsers (unit-testable without root or a live network) ---- */

    /* One "/proc/net/tcp{,6}" line: "0100007F:0016" -> ip + port.
       IPv4 words are little-endian per 32-bit word; IPv6 likewise, then
       rendered as standard colon-hex groups. */
    static bool parse_tcp_endpoint(const std::string& hex_field,
                                   bool ipv6,
                                   std::string& ip,
                                   unsigned short& port);
    /* Full "/proc/net/tcp{,6}" contents -> connections (state 0A = LISTEN
       etc.; pid stays 0 unless the caller resolves it). */
    static void parse_proc_net_tcp(const std::string& content,
                                   bool ipv6,
                                   std::vector<ConnectionInfo>& out);

private:
    AppState& app_state;
    bool running;
    std::vector<BlacklistEntry> blacklist;
    std::vector<PhishingEntry> phishing_list;
    void (*event_callback)(const ConnectionInfo&, void*);
    void* callback_user_data;

#ifdef _WIN32
    HANDLE monitor_thread;
    HANDLE stop_event;
    static DWORD WINAPI network_thread_func(LPVOID param);
    void monitor_connections();
#else
    pthread_t monitor_thread;
    static void* network_thread_func(void* param);
    void monitor_connections_posix();
    std::vector<ConnectionInfo> read_connections_posix();
    void resolve_process_names(std::vector<ConnectionInfo>& conns);
#endif
    bool stop_flag;
};

/*
 * PacketInspector - live packet capture (raw sockets) with a bounded ring of
 * parsed packets and blacklist/port flagging.
 *
 * Requires elevated privileges: root on POSIX (raw socket), Administrator on
 * Windows.  start_capture() fails with a descriptive last_error() otherwise.
 * Gated on the AppState packet_inspector flag.
 */
class PacketInspector {
public:
    PacketInspector(AppState& state);
    ~PacketInspector();

    bool start_capture(const std::string& interface_name);
    bool stop_capture();
    bool is_capturing() const;

    std::string last_error() const;

    void set_max_packets(int n);          /* ring capacity, default 5000 */
    int max_packets() const;

    void set_network_monitor(NetworkMonitor* nm);  /* optional: blacklist flagging */

    struct PacketInfo {
        std::string src_ip;
        std::string dst_ip;
        unsigned short src_port;
        unsigned short dst_port;
        std::string protocol;
        int size;
        std::string timestamp;
        bool flagged;
        std::string flag_reason;
    };

    std::vector<PacketInfo> get_captured_packets();
    void clear_captured();

    /* ---- pure parsers / flagging (unit-testable without root) ---- */

    /* Ethernet II frame (IPv4 inside) -> PacketInfo.  Handles VLAN-tagged
       (802.1Q) frames; returns false for anything else. */
    static bool parse_ethernet_frame(const unsigned char* data, int len,
                                     PacketInfo& out);
    /* Bare IPv4 packet (what a Windows/AF_INET raw socket receives). */
    static bool parse_ip_packet(const unsigned char* data, int len,
                                PacketInfo& out);
    /* Mark well-known trojan ports and blacklisted IPs. */
    static void flag_packet(PacketInfo& p, const NetworkMonitor* nm,
                            bool blacklist_enabled);

private:
    void push_packet(const PacketInfo& p);

    AppState& app_state;
    bool capturing;
    std::vector<PacketInfo> captured_packets;
    void* packets_mutex;        /* opaque: pthread_mutex_t / CRITICAL_SECTION */
    int max_packets_;
    NetworkMonitor* net_;
    std::string last_error_;
    std::string interface_;
    bool use_ethernet_;

#ifdef _WIN32
    HANDLE capture_thread;
    HANDLE stop_event;
    void* capture_sock_;        /* SOCKET on Windows; opened in start_capture */
    static DWORD WINAPI capture_thread_func(LPVOID param);
    void capture_loop();
#else
    pthread_t capture_thread;
    int capture_fd_;            /* opened in start_capture, read by the loop */
    static void* capture_thread_func(void* param);
    void capture_loop();
    bool stop_flag;
#endif
};

#endif