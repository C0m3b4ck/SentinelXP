#include "sentinel/network.h"
#include "sentinel/compat.h"
#include <fstream>
#include <sstream>
#include <cstring>
#include <cstdlib>
#include <ctime>
#include <cstdio>
#include <map>

#ifdef _WIN32
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")
#endif
#endif

static std::string get_timestamp() {
    time_t now = time(NULL);
    char buf[64];
    struct tm* t = localtime(&now);
    strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", t);
    return std::string(buf);
}

static int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* ------------------------------------------------------------------ */
/* NetworkMonitor                                                      */
/* ------------------------------------------------------------------ */

NetworkMonitor::NetworkMonitor(AppState& state)
    : app_state(state), running(false), event_callback(NULL), callback_user_data(NULL)
#ifdef _WIN32
    , monitor_thread(NULL), stop_event(NULL)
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
                conn.socket_inode = 0;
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
            conn.socket_inode = 0;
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

    if (app_state.enable_blacklist) {
        for (size_t i = 0; i < blacklist.size(); i++) {
            if (blacklist[i].ip == conn.remote_addr)
                return true;
        }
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

bool NetworkMonitor::add_blacklist_entry(const std::string& ip,
                                         const std::string& country,
                                         const std::string& reason) {
    if (ip.empty()) return false;
    for (size_t i = 0; i < blacklist.size(); i++) {
        if (blacklist[i].ip == ip) {           /* replace in place */
            blacklist[i].country = country;
            blacklist[i].reason = reason;
            return true;
        }
    }
    BlacklistEntry entry;
    entry.ip = ip;
    entry.country = country;
    entry.reason = reason;
    blacklist.push_back(entry);
    return true;
}

bool NetworkMonitor::remove_blacklist_entry(const std::string& ip) {
    for (size_t i = 0; i < blacklist.size(); i++) {
        if (blacklist[i].ip == ip) {
            blacklist.erase(blacklist.begin() + i);
            return true;
        }
    }
    return false;
}

const std::vector<BlacklistEntry>& NetworkMonitor::get_blacklist() const {
    return blacklist;
}

bool NetworkMonitor::add_phishing_entry(const std::string& domain,
                                        const std::string& target_site,
                                        int severity) {
    if (domain.empty()) return false;
    for (size_t i = 0; i < phishing_list.size(); i++) {
        if (phishing_list[i].domain == domain) {   /* replace in place */
            phishing_list[i].target_site = target_site;
            phishing_list[i].severity = severity;
            return true;
        }
    }
    PhishingEntry entry;
    entry.domain = domain;
    entry.target_site = target_site;
    entry.severity = severity;
    phishing_list.push_back(entry);
    return true;
}

bool NetworkMonitor::remove_phishing_entry(const std::string& domain) {
    for (size_t i = 0; i < phishing_list.size(); i++) {
        if (phishing_list[i].domain == domain) {
            phishing_list.erase(phishing_list.begin() + i);
            return true;
        }
    }
    return false;
}

const std::vector<PhishingEntry>& NetworkMonitor::get_phishing_list() const {
    return phishing_list;
}

bool NetworkMonitor::save_blacklist(const std::string& path) const {
    std::ofstream f(path.c_str(), std::ios::out | std::ios::trunc);
    if (!f.is_open()) return false;
    f << "# SentinelXP IP blacklist - format: ip|country|reason\n";
    for (size_t i = 0; i < blacklist.size(); i++) {
        f << blacklist[i].ip << '|' << blacklist[i].country << '|'
          << blacklist[i].reason << '\n';
    }
    return true;
}

bool NetworkMonitor::save_phishing_list(const std::string& path) const {
    std::ofstream f(path.c_str(), std::ios::out | std::ios::trunc);
    if (!f.is_open()) return false;
    f << "# SentinelXP phishing list - format: domain|target_site|severity\n";
    for (size_t i = 0; i < phishing_list.size(); i++) {
        f << phishing_list[i].domain << '|' << phishing_list[i].target_site
          << '|' << phishing_list[i].severity << '\n';
    }
    return true;
}

bool NetworkMonitor::is_blacklisted_ip(const std::string& ip) const {
    for (size_t i = 0; i < blacklist.size(); i++) {
        if (blacklist[i].ip == ip) return true;
    }
    return false;
}

bool NetworkMonitor::check_url(const std::string& url) const {
    if (!app_state.anti_phishing) return false;
    for (size_t i = 0; i < phishing_list.size(); i++) {
        if (url.find(phishing_list[i].domain) != std::string::npos)
            return true;
    }
    return false;
}

bool NetworkMonitor::check_domain(const std::string& domain) const {
    if (!app_state.anti_phishing) return false;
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

/* ---- pure parsers -------------------------------------------------- */

bool NetworkMonitor::parse_tcp_endpoint(const std::string& hex_field,
                                        bool ipv6,
                                        std::string& ip,
                                        unsigned short& port) {
    size_t colon = hex_field.find(':');
    if (colon == std::string::npos) return false;
    std::string h = hex_field.substr(0, colon);
    std::string p = hex_field.substr(colon + 1);

    size_t words = ipv6 ? 4 : 1;
    if (h.size() != words * 8 || p.size() != 4) return false;
    for (size_t i = 0; i < h.size(); i++)
        if (hex_digit(h[i]) < 0) return false;
    for (size_t i = 0; i < p.size(); i++)
        if (hex_digit(p[i]) < 0) return false;

    unsigned long pv = 0;
    for (size_t i = 0; i < p.size(); i++)
        pv = pv * 16 + (unsigned long)hex_digit(p[i]);
    port = (unsigned short)pv;

    /* Each 32-bit word is printed little-endian: reverse the byte pairs. */
    unsigned char bytes[16];
    for (size_t w = 0; w < words; w++) {
        for (size_t b = 0; b < 4; b++) {
            size_t pos = w * 8 + 2 * (3 - b);
            int v1 = hex_digit(h[pos]);
            int v2 = hex_digit(h[pos + 1]);
            bytes[4 * w + b] = (unsigned char)((v1 << 4) | v2);
        }
    }

    char buf[64];
#ifdef _WIN32
    /* The Windows connection list comes from GetTcpTable, so this path is
       compile-only on Windows; format without inet_ntop there. */
    if (ipv6) {
        snprintf(buf, sizeof(buf),
                 "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:"
                 "%02x%02x:%02x%02x:%02x%02x",
                 bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5],
                 bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11],
                 bytes[12], bytes[13], bytes[14], bytes[15]);
    } else {
        snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
                 bytes[0], bytes[1], bytes[2], bytes[3]);
    }
#endif
    ip = buf;
    return true;
}

void NetworkMonitor::parse_proc_net_tcp(const std::string& content,
                                        bool ipv6,
                                        std::vector<ConnectionInfo>& out) {
    std::istringstream iss(content);
    std::string line;
    while (std::getline(iss, line)) {
        std::istringstream ls(line);
        std::string f[11];
        int n = 0;
        std::string tok;
        while (n < 11 && (ls >> tok)) f[n++] = tok;
        if (n < 10) continue;                  /* header line or malformed */

        ConnectionInfo c;
        std::string ip;
        unsigned short port;
        if (!parse_tcp_endpoint(f[1], ipv6, ip, port)) continue;
        c.local_addr = ip;
        c.local_port = port;
        if (parse_tcp_endpoint(f[2], ipv6, ip, port)) {
            c.remote_addr = ip;
            c.remote_port = port;
        } else {
            c.remote_addr = "";
            c.remote_port = 0;
        }

        int st = 0;
        if (f[3].size() >= 2) {
            int h1 = hex_digit(f[3][0]);
            int h2 = hex_digit(f[3][1]);
            if (h1 >= 0 && h2 >= 0) st = h1 * 16 + h2;
        }
        switch (st) {
            case 0x01: c.state = "ESTABLISHED"; break;
            case 0x02: c.state = "SYN_SENT"; break;
            case 0x03: c.state = "SYN_RECV"; break;
            case 0x04: c.state = "FIN_WAIT1"; break;
            case 0x05: c.state = "FIN_WAIT2"; break;
            case 0x06: c.state = "TIME_WAIT"; break;
            case 0x07: c.state = "CLOSE"; break;
            case 0x08: c.state = "CLOSE_WAIT"; break;
            case 0x09: c.state = "LAST_ACK"; break;
            case 0x0A: c.state = "LISTEN"; break;
            case 0x0B: c.state = "CLOSING"; break;
            default: c.state = "OTHER"; break;
        }

        c.pid = 0;
        c.process_name = "";
        c.socket_inode = strtoul(f[9].c_str(), NULL, 10);
        out.push_back(c);
    }
}

/* ------------------------------------------------------------------ */
/* PacketInspector                                                     */
/* ------------------------------------------------------------------ */

PacketInspector::PacketInspector(AppState& state)
    : app_state(state), capturing(false), packets_mutex(NULL),
      max_packets_(5000), net_(NULL), use_ethernet_(false)
#ifdef _WIN32
    , capture_sock_(NULL)
#endif
{
#ifdef _WIN32
    CRITICAL_SECTION* cs = new CRITICAL_SECTION;
    InitializeCriticalSection(cs);
    packets_mutex = cs;
#endif
}

PacketInspector::~PacketInspector() {
    stop_capture();
#ifdef _WIN32
    CRITICAL_SECTION* cs = (CRITICAL_SECTION*)packets_mutex;
    if (cs) { DeleteCriticalSection(cs); delete cs; }
#endif
    packets_mutex = NULL;
}

void PacketInspector::push_packet(const PacketInfo& p) {
#ifdef _WIN32
    EnterCriticalSection((CRITICAL_SECTION*)packets_mutex);
#endif
    if ((int)captured_packets.size() >= max_packets_)
        captured_packets.erase(captured_packets.begin());
    captured_packets.push_back(p);
#ifdef _WIN32
    LeaveCriticalSection((CRITICAL_SECTION*)packets_mutex);
#endif
}

#ifdef _WIN32

DWORD WINAPI PacketInspector::capture_thread_func(LPVOID param) {
    PacketInspector* self = (PacketInspector*)param;
    self->capture_loop();
    return 0;
}

void PacketInspector::capture_loop() {
    /* The raw socket is opened and validated in start_capture() so that
       privilege failures reach the caller; this loop only reads. */
    if (capture_sock_ == NULL) {
        capturing = false;
        return;
    }
    SOCKET s = (SOCKET)capture_sock_;

    unsigned char buf[65536];
    while (capturing) {
        int n = recv(s, (char*)buf, sizeof(buf), 0);
        if (n <= 0) {
            int err = WSAGetLastError();
            if (err == WSAETIMEDOUT || err == WSAEINTR) continue;
            break;
        }
        PacketInfo p;
        if (parse_ip_packet(buf, n, p)) {
            p.timestamp = get_timestamp();
            flag_packet(p, net_, app_state.enable_blacklist);
            push_packet(p);
        }
    }
    closesocket(s);
    capture_sock_ = NULL;
}

bool PacketInspector::start_capture(const std::string& interface_name) {
    (void)interface_name;   /* Windows raw sockets capture on all interfaces */
    if (capturing) return false;
    if (!app_state.packet_inspector) {
        last_error_ = "Packet inspector is disabled (Settings -> Network)";
        return false;
    }
    last_error_.clear();

    /* Open and validate the raw socket here so permission failures are
       reported to the caller instead of dying silently in the thread. */
    SOCKET s = socket(AF_INET, SOCK_RAW, IPPROTO_IP);
    if (s == INVALID_SOCKET) {
        int err = WSAGetLastError();
        if (err == WSAEACCES || err == WSAEPROTONOSUPPORT)
            last_error_ = "Packet capture requires Administrator privileges";
        else {
            char msg[80];
            snprintf(msg, sizeof(msg),
                     "Cannot open raw socket (error %d)", err);
            last_error_ = msg;
        }
        return false;
    }

    DWORD tv = 500;   /* ms: keeps stop() responsive */
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof(tv));
    capture_sock_ = (void*)s;

    capturing = true;
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    stop_event = CreateEvent(NULL, TRUE, FALSE, NULL);
    capture_thread = CreateThread(NULL, 0, capture_thread_func, this, 0, NULL);
    if (!capture_thread) {
        capturing = false;
        closesocket(s);
        capture_sock_ = NULL;
        WSACleanup();
        return false;
    }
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
    WSACleanup();
    return true;
}

#endif

bool PacketInspector::is_capturing() const {
    return capturing;
}

std::string PacketInspector::last_error() const {
    return last_error_;
}

void PacketInspector::set_max_packets(int n) {
    if (n < 1) n = 1;
    max_packets_ = n;
}

int PacketInspector::max_packets() const {
    return max_packets_;
}

void PacketInspector::set_network_monitor(NetworkMonitor* nm) {
    net_ = nm;
}

std::vector<PacketInspector::PacketInfo> PacketInspector::get_captured_packets() {
    std::vector<PacketInfo> out;
#ifdef _WIN32
    EnterCriticalSection((CRITICAL_SECTION*)packets_mutex);
#endif
    out = captured_packets;
#ifdef _WIN32
    LeaveCriticalSection((CRITICAL_SECTION*)packets_mutex);
#endif
    return out;
}

void PacketInspector::clear_captured() {
#ifdef _WIN32
    EnterCriticalSection((CRITICAL_SECTION*)packets_mutex);
#endif
    captured_packets.clear();
#ifdef _WIN32
    LeaveCriticalSection((CRITICAL_SECTION*)packets_mutex);
#endif
}

bool PacketInspector::parse_ethernet_frame(const unsigned char* data, int len,
                                           PacketInfo& out) {
    if (!data || len < 14) return false;
    int offset = 12;
    int ethertype = ((int)data[offset] << 8) | data[offset + 1];

    /* skip 802.1Q / 802.1ad VLAN tags: [tag id][TCI][inner ethertype] */
    while ((ethertype == 0x8100 || ethertype == 0x88A8) && len >= offset + 6) {
        offset += 4;
        ethertype = ((int)data[offset] << 8) | data[offset + 1];
    }
    if (ethertype != 0x0800) return false;   /* not IPv4 */

    /* IPv4 payload starts after the 2 ethertype bytes */
    return parse_ip_packet(data + offset + 2, len - offset - 2, out);
}

bool PacketInspector::parse_ip_packet(const unsigned char* data, int len,
                                      PacketInfo& out) {
    if (!data || len < 20) return false;
    if ((data[0] >> 4) != 4) return false;           /* IPv4 only */
    int ihl = (data[0] & 0x0F) * 4;
    if (ihl < 20 || len < ihl) return false;

    int total = ((int)data[2] << 8) | data[3];
    if (total > len) total = len;                    /* truncated capture */
    int proto = data[9];

    char buf[48];
    snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
             data[12], data[13], data[14], data[15]);
    out.src_ip = buf;
    snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
             data[16], data[17], data[18], data[19]);
    out.dst_ip = buf;
    out.src_port = 0;
    out.dst_port = 0;
    out.flagged = false;
    out.flag_reason.clear();

    if ((proto == 6 || proto == 17) && len >= ihl + 4) {
        out.src_port = (unsigned short)(((int)data[ihl] << 8) | data[ihl + 1]);
        out.dst_port = (unsigned short)(((int)data[ihl + 2] << 8) | data[ihl + 3]);
        out.protocol = (proto == 6) ? "TCP" : "UDP";
    } else {
        snprintf(buf, sizeof(buf), "IP/%d", proto);
        out.protocol = buf;
    }
    out.size = total;
    return true;
}

void PacketInspector::flag_packet(PacketInfo& p, const NetworkMonitor* nm,
                                  bool blacklist_enabled) {
    p.flagged = false;
    p.flag_reason.clear();

    static const unsigned short bad_ports[] = {4444, 5555, 6666, 31337, 12345, 27374};
    unsigned short ports[2];
    ports[0] = p.src_port;
    ports[1] = p.dst_port;

    for (int i = 0; i < 2; i++) {
        for (int j = 0; j < 6; j++) {
            if (ports[i] == bad_ports[j]) {
                p.flagged = true;
                char buf[64];
                snprintf(buf, sizeof(buf), "known trojan port %u",
                         (unsigned)bad_ports[j]);
                p.flag_reason = buf;
                return;
            }
        }
    }

    if (nm && blacklist_enabled) {
        if (nm->is_blacklisted_ip(p.src_ip)) {
            p.flagged = true;
            p.flag_reason = "blacklisted IP " + p.src_ip;
            return;
        }
        if (nm->is_blacklisted_ip(p.dst_ip)) {
            p.flagged = true;
            p.flag_reason = "blacklisted IP " + p.dst_ip;
        }
    }
}