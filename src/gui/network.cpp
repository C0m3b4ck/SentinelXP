#include "network.h"
#include "compat.h"
#include <fstream>
#include <sstream>
#include <cstring>
#include <cstdlib>
#include <ctime>

#ifdef _WIN32
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")
#else
#include <pthread.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <net/if.h>
#endif

static std::string net_timestamp() {
    time_t now = time(NULL);
    char buf[64];
    struct tm* t = localtime(&now);
    strftime(buf, sizeof(buf), "%H:%M:%S", t);
    return std::string(buf);
}

NetworkMonitor::NetworkMonitor(AppState& state)
    : app_state(state), running(false), event_callback(NULL), callback_user_data(NULL)
#ifdef _WIN32
    , monitor_thread(NULL), stop_event(NULL)
#else
    , stop_flag(false)
#endif
{
}

NetworkMonitor::~NetworkMonitor() {
    stop();
}

#ifdef _WIN32

DWORD WINAPI NetworkMonitor::network_thread_func(LPVOID param) {
    NetworkMonitor* self = (NetworkMonitor*)param;
    self->monitor_connections();
    return 0;
}

void NetworkMonitor::monitor_connections() {
    while (running) {
        PMIB_TCPTABLE pTcpTable = NULL;
        DWORD dwSize = 0;
        DWORD dwRetVal = 0;

        compat_GetTcpTable(NULL, &dwSize, TRUE);
        pTcpTable = (PMIB_TCPTABLE)malloc(dwSize);

        if (pTcpTable && (dwRetVal = compat_GetTcpTable(pTcpTable, &dwSize, TRUE)) == NO_ERROR) {
            for (DWORD i = 0; i < pTcpTable->dwNumEntries; i++) {
                if (!running) break;

                MIB_TCPROW row = pTcpTable->table[i];
                ConnectionInfo conn;
                conn.local_port = ntohs((unsigned short)row.dwLocalPort);
                conn.remote_port = ntohs((unsigned short)row.dwRemotePort);

                struct in_addr addr;
                addr.s_addr = row.dwLocalAddr;
                conn.local_addr = inet_ntoa(addr);
                addr.s_addr = row.dwRemoteAddr;
                conn.remote_addr = inet_ntoa(addr);

                switch (row.dwState) {
                    case MIB_TCP_STATE_LISTEN: conn.state = "LISTEN"; break;
                    case MIB_TCP_STATE_ESTAB: conn.state = "ESTABLISHED"; break;
                    case MIB_TCP_STATE_TIME_WAIT: conn.state = "TIME_WAIT"; break;
                    case MIB_TCP_STATE_CLOSE_WAIT: conn.state = "CLOSE_WAIT"; break;
                    default: conn.state = "OTHER"; break;
                }

                conn.pid = 0;
                conn.process_name = "unknown";

                if (is_connection_suspicious(conn) && event_callback) {
                    event_callback(conn, callback_user_data);
                }
            }
        }

        if (pTcpTable) free(pTcpTable);
        Sleep(2000);
    }
}

#else

void* NetworkMonitor::network_thread_func(void* param) {
    NetworkMonitor* self = (NetworkMonitor*)param;
    self->monitor_connections_netlink();
    return NULL;
}

void NetworkMonitor::monitor_connections_netlink() {
    while (!stop_flag) {
        sleep(2);
    }
}

#endif

bool NetworkMonitor::start() {
    if (running) return false;
    running = true;
    stop_flag = false;

#ifdef _WIN32
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    stop_event = CreateEvent(NULL, TRUE, FALSE, NULL);
    monitor_thread = CreateThread(NULL, 0, network_thread_func, this, 0, NULL);
    return monitor_thread != NULL;
#else
    return pthread_create(&monitor_thread, NULL, network_thread_func, this) == 0;
#endif
}

bool NetworkMonitor::stop() {
    if (!running) return false;
    running = false;
    stop_flag = true;

#ifdef _WIN32
    if (stop_event) {
        SetEvent(stop_event);
        WaitForSingleObject(monitor_thread, 5000);
        CloseHandle(monitor_thread);
        CloseHandle(stop_event);
        monitor_thread = NULL;
        stop_event = NULL;
    }
    WSACleanup();
#else
    pthread_join(monitor_thread, NULL);
#endif

    return true;
}

bool NetworkMonitor::is_running() const {
    return running;
}

std::vector<ConnectionInfo> NetworkMonitor::get_connections() {
    std::vector<ConnectionInfo> conns;

#ifdef _WIN32
    PMIB_TCPTABLE pTcpTable = NULL;
    DWORD dwSize = 0;

    compat_GetTcpTable(NULL, &dwSize, TRUE);
    pTcpTable = (PMIB_TCPTABLE)malloc(dwSize);

    if (pTcpTable && compat_GetTcpTable(pTcpTable, &dwSize, TRUE) == NO_ERROR) {
        for (DWORD i = 0; i < pTcpTable->dwNumEntries; i++) {
            MIB_TCPROW row = pTcpTable->table[i];
            ConnectionInfo conn;
            conn.local_port = ntohs((unsigned short)row.dwLocalPort);
            conn.remote_port = ntohs((unsigned short)row.dwRemotePort);

            struct in_addr addr;
            addr.s_addr = row.dwLocalAddr;
            conn.local_addr = inet_ntoa(addr);
            addr.s_addr = row.dwRemoteAddr;
            conn.remote_addr = inet_ntoa(addr);

            switch (row.dwState) {
                case MIB_TCP_STATE_LISTEN: conn.state = "LISTEN"; break;
                case MIB_TCP_STATE_ESTAB: conn.state = "ESTABLISHED"; break;
                default: conn.state = "OTHER"; break;
            }
            conn.pid = 0;
            conn.process_name = "unknown";
            conns.push_back(conn);
        }
    }
    if (pTcpTable) free(pTcpTable);
#endif

    return conns;
}

std::vector<ConnectionInfo> NetworkMonitor::get_suspicious_connections() {
    std::vector<ConnectionInfo> all = get_connections();
    std::vector<ConnectionInfo> suspicious;
    for (size_t i = 0; i < all.size(); i++) {
        if (is_connection_suspicious(all[i]))
            suspicious.push_back(all[i]);
    }
    return suspicious;
}

bool NetworkMonitor::is_connection_suspicious(const ConnectionInfo& conn) {
    if (conn.remote_addr == "0.0.0.0" || conn.remote_addr == "127.0.0.1" ||
        conn.remote_addr == "::1" || conn.remote_addr.empty())
        return false;

    for (size_t i = 0; i < blacklist.size(); i++) {
        if (blacklist[i].ip == conn.remote_addr)
            return true;
    }

    if (conn.remote_port == 4444 || conn.remote_port == 5555 ||
        conn.remote_port == 6666 || conn.remote_port == 31337 ||
        conn.remote_port == 12345 || conn.remote_port == 27374)
        return true;

    return false;
}

bool NetworkMonitor::load_blacklist(const std::string& path) {
    std::ifstream f(path.c_str());
    if (!f.is_open()) return false;

    blacklist.clear();
    std::string line;
    while (std::getline(f, line)) {
        if (line.empty() || line[0] == '#') continue;

        std::istringstream iss(line);
        BlacklistEntry entry;
        if (std::getline(iss, entry.ip, '|') &&
            std::getline(iss, entry.country, '|') &&
            std::getline(iss, entry.reason)) {
            blacklist.push_back(entry);
        }
    }
    f.close();
    return true;
}

bool NetworkMonitor::load_phishing_list(const std::string& path) {
    std::ifstream f(path.c_str());
    if (!f.is_open()) return false;

    phishing_list.clear();
    std::string line;
    while (std::getline(f, line)) {
        if (line.empty() || line[0] == '#') continue;

        std::istringstream iss(line);
        PhishingEntry entry;
        std::string sev_str;
        if (std::getline(iss, entry.domain, '|') &&
            std::getline(iss, entry.target_site, '|') &&
            std::getline(iss, sev_str)) {
            entry.severity = std::atoi(sev_str.c_str());
            phishing_list.push_back(entry);
        }
    }
    f.close();
    return true;
}

bool NetworkMonitor::check_url(const std::string& url) {
    for (size_t i = 0; i < phishing_list.size(); i++) {
        if (url.find(phishing_list[i].domain) != std::string::npos)
            return true;
    }
    return false;
}

bool NetworkMonitor::check_domain(const std::string& domain) {
    for (size_t i = 0; i < phishing_list.size(); i++) {
        if (phishing_list[i].domain == domain)
            return true;
    }
    return false;
}

void NetworkMonitor::set_callback(void (*cb)(const ConnectionInfo&, void*), void* user_data) {
    event_callback = cb;
    callback_user_data = user_data;
}

PacketInspector::PacketInspector(AppState& state)
    : app_state(state), capturing(false)
#ifdef _WIN32
    , capture_thread(NULL), stop_event(NULL)
#else
    , stop_flag(false)
#endif
{
}

#ifdef _WIN32

DWORD WINAPI PacketInspector::capture_thread_func(LPVOID param) {
    PacketInspector* self = (PacketInspector*)param;
    (void)self;
    return 0;
}

bool PacketInspector::start_capture(const std::string& interface_name) {
    if (capturing) return false;
    capturing = true;
    stop_event = CreateEvent(NULL, TRUE, FALSE, NULL);
    capture_thread = CreateThread(NULL, 0, capture_thread_func, this, 0, NULL);
    return true;
}

bool PacketInspector::stop_capture() {
    if (!capturing) return false;
    capturing = false;
    if (stop_event) {
        SetEvent(stop_event);
        WaitForSingleObject(capture_thread, 2000);
        CloseHandle(capture_thread);
        CloseHandle(stop_event);
        capture_thread = NULL;
        stop_event = NULL;
    }
    return true;
}

#else

void* PacketInspector::capture_thread_func(void* param) {
    PacketInspector* self = (PacketInspector*)param;
    (void)self;
    return NULL;
}

bool PacketInspector::start_capture(const std::string& interface_name) {
    if (capturing) return false;
    capturing = true;
    stop_flag = false;
    return pthread_create(&capture_thread, NULL, capture_thread_func, this) == 0;
}

bool PacketInspector::stop_capture() {
    if (!capturing) return false;
    capturing = false;
    stop_flag = true;
    pthread_join(capture_thread, NULL);
    return true;
}

#endif

bool PacketInspector::is_capturing() const {
    return capturing;
}

std::vector<PacketInspector::PacketInfo> PacketInspector::get_captured_packets() {
    return captured_packets;
}

void PacketInspector::clear_captured() {
    captured_packets.clear();
}
