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

    bool check_url(const std::string& url);
    bool check_domain(const std::string& domain);

    void set_callback(void (*cb)(const ConnectionInfo& conn, void* user_data), void* user_data);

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
    void monitor_connections_netlink();
#endif
    bool stop_flag;
};

class PacketInspector {
public:
    PacketInspector(AppState& state);
    bool start_capture(const std::string& interface_name);
    bool stop_capture();
    bool is_capturing() const;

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

private:
    AppState& app_state;
    bool capturing;
    std::vector<PacketInfo> captured_packets;

#ifdef _WIN32
    HANDLE capture_thread;
    HANDLE stop_event;
    static DWORD WINAPI capture_thread_func(LPVOID param);
#else
    pthread_t capture_thread;
    static void* capture_thread_func(void* param);
    bool stop_flag;
#endif
};

#endif
