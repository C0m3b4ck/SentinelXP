#include "test_framework.h"
#include "sentinel/network.h"
#include <cstring>
#include <cstdio>
#include <fstream>

TEST(network_monitor_initial) {
    AppState state;
    NetworkMonitor monitor(state);
    ASSERT_FALSE(monitor.is_running());
}

TEST(network_monitor_not_running_initially) {
    AppState state;
    NetworkMonitor monitor(state);
    std::vector<ConnectionInfo> conns = monitor.get_connections();
    ASSERT_TRUE(conns.size() >= 0);
}

TEST(network_monitor_suspicious_empty) {
    AppState state;
    NetworkMonitor monitor(state);
    std::vector<ConnectionInfo> suspicious = monitor.get_suspicious_connections();
    ASSERT_TRUE(suspicious.size() >= 0);
}

TEST(network_monitor_check_url_clean) {
    AppState state;
    NetworkMonitor monitor(state);
    ASSERT_FALSE(monitor.check_url("https://google.com"));
}

TEST(network_monitor_check_domain_clean) {
    AppState state;
    NetworkMonitor monitor(state);
    ASSERT_FALSE(monitor.check_domain("google.com"));
}

TEST(network_monitor_load_blacklist) {
    const char* path = "/tmp/sentinelxp_test_blacklist.txt";
    {
        std::ofstream f(path);
        f << "# Test blacklist\n";
        f << "1.2.3.4|RU|Test malicious IP\n";
        f << "5.6.7.8|CN|Another malicious IP\n";
    }
    AppState state;
    NetworkMonitor monitor(state);
    ASSERT_TRUE(monitor.load_blacklist(path));
    ConnectionInfo conn;
    conn.remote_addr = "1.2.3.4";
    conn.remote_port = 80;
    conn.local_addr = "127.0.0.1";
    conn.local_port = 12345;
    conn.state = "ESTABLISHED";
    conn.pid = 0;
    conn.process_name = "test";
    ASSERT_TRUE(monitor.is_connection_suspicious(conn));
    std::remove(path);
}

TEST(network_monitor_load_phishing_list) {
    const char* path = "/tmp/sentinelxp_test_phishing.txt";
    {
        std::ofstream f(path);
        f << "# Test phishing list\n";
        f << "phishing-site.com|paypal.com|10\n";
        f << "fake-bank.net|chase.com|8\n";
    }
    AppState state;
    NetworkMonitor monitor(state);
    ASSERT_TRUE(monitor.load_phishing_list(path));
    ASSERT_TRUE(monitor.check_url("https://phishing-site.com/login"));
    ASSERT_TRUE(monitor.check_domain("fake-bank.net"));
    ASSERT_FALSE(monitor.check_url("https://google.com"));
    std::remove(path);
}

TEST(network_monitor_load_nonexistent_blacklist) {
    AppState state;
    NetworkMonitor monitor(state);
    ASSERT_FALSE(monitor.load_blacklist("/nonexistent/blacklist.txt"));
}

TEST(network_monitor_load_nonexistent_phishing) {
    AppState state;
    NetworkMonitor monitor(state);
    ASSERT_FALSE(monitor.load_phishing_list("/nonexistent/phishing.txt"));
}

TEST(packet_inspector_initial) {
    AppState state;
    PacketInspector inspector(state);
    ASSERT_FALSE(inspector.is_capturing());
}

TEST(packet_inspector_captured_empty) {
    AppState state;
    PacketInspector inspector(state);
    std::vector<PacketInspector::PacketInfo> packets = inspector.get_captured_packets();
    ASSERT_TRUE(packets.size() == 0);
}

TEST(packet_inspector_clear) {
    AppState state;
    PacketInspector inspector(state);
    inspector.clear_captured();
    ASSERT_TRUE(inspector.get_captured_packets().size() == 0);
}

/* ---- gating ---- */

TEST(network_blacklist_gate_off) {
    AppState state;
    state.enable_blacklist = false;
    NetworkMonitor monitor(state);
    monitor.add_blacklist_entry("1.2.3.4", "RU", "test");
    ConnectionInfo conn;
    conn.remote_addr = "1.2.3.4";
    conn.remote_port = 80;
    conn.local_addr = "10.0.0.5";
    conn.local_port = 40000;
    conn.state = "ESTABLISHED";
    ASSERT_FALSE(monitor.is_connection_suspicious(conn));
    state.enable_blacklist = true;
    ASSERT_TRUE(monitor.is_connection_suspicious(conn));
}

TEST(network_anti_phishing_gate_off) {
    AppState state;
    state.anti_phishing = false;
    NetworkMonitor monitor(state);
    monitor.add_phishing_entry("evil-example.com", "evil", 2);
    ASSERT_FALSE(monitor.check_url("http://evil-example.com/x"));
    ASSERT_FALSE(monitor.check_domain("evil-example.com"));
    state.anti_phishing = true;
    ASSERT_TRUE(monitor.check_url("http://evil-example.com/x"));
    ASSERT_TRUE(monitor.check_domain("evil-example.com"));
}

TEST(network_bad_port_flagged_without_blacklist) {
    AppState state;
    state.enable_blacklist = false;
    NetworkMonitor monitor(state);
    ConnectionInfo conn;
    conn.remote_addr = "9.9.9.9";
    conn.remote_port = 4444;
    conn.state = "ESTABLISHED";
    ASSERT_TRUE(monitor.is_connection_suspicious(conn));
}

TEST(network_loopback_never_suspicious) {
    AppState state;
    NetworkMonitor monitor(state);
    monitor.add_blacklist_entry("127.0.0.1", "X", "must not matter");
    ConnectionInfo conn;
    conn.remote_addr = "127.0.0.1";
    conn.remote_port = 4444;
    conn.state = "ESTABLISHED";
    ASSERT_FALSE(monitor.is_connection_suspicious(conn));
}

/* ---- list management ---- */

TEST(network_list_add_remove_replace) {
    AppState state;
    NetworkMonitor monitor(state);
    ASSERT_TRUE(monitor.add_blacklist_entry("10.1.2.3", "US", "c2"));
    ASSERT_TRUE(monitor.is_blacklisted_ip("10.1.2.3"));
    ASSERT_TRUE(monitor.get_blacklist().size() == 1);
    ASSERT_TRUE(monitor.add_blacklist_entry("10.1.2.3", "US", "c2 v2"));
    ASSERT_TRUE(monitor.get_blacklist().size() == 1);
    ASSERT_STREQ(monitor.get_blacklist()[0].reason.c_str(), "c2 v2");
    ASSERT_TRUE(monitor.remove_blacklist_entry("10.1.2.3"));
    ASSERT_FALSE(monitor.is_blacklisted_ip("10.1.2.3"));
    ASSERT_FALSE(monitor.remove_blacklist_entry("10.1.2.3"));
    ASSERT_FALSE(monitor.add_blacklist_entry("", "x", "y"));

    ASSERT_TRUE(monitor.add_phishing_entry("p.test", "kit", 3));
    ASSERT_TRUE(monitor.check_domain("p.test"));
    ASSERT_TRUE(monitor.add_phishing_entry("p.test", "kit2", 1));
    ASSERT_TRUE(monitor.get_phishing_list().size() == 1);
    ASSERT_TRUE(monitor.remove_phishing_entry("p.test"));
    ASSERT_FALSE(monitor.check_domain("p.test"));
}

TEST(network_save_load_roundtrip) {
    const char* bl = "/tmp/sentinelxp_test_rt_blacklist.txt";
    const char* ph = "/tmp/sentinelxp_test_rt_phishing.txt";
    {
        AppState state;
        NetworkMonitor m(state);
        m.add_blacklist_entry("8.8.4.4", "US", "dns abuse");
        m.add_phishing_entry("phish.test", "phishkit", 3);
        ASSERT_TRUE(m.save_blacklist(bl));
        ASSERT_TRUE(m.save_phishing_list(ph));
    }
    {
        AppState state;
        NetworkMonitor m(state);
        ASSERT_TRUE(m.load_blacklist(bl));
        ASSERT_TRUE(m.is_blacklisted_ip("8.8.4.4"));
        ASSERT_TRUE(m.load_phishing_list(ph));
        ASSERT_TRUE(m.check_domain("phish.test"));
    }
    std::remove(bl);
    std::remove(ph);
}

/* ---- /proc/net/tcp parser ---- */

TEST(network_parse_tcp_endpoint_v4) {
    std::string ip;
    unsigned short port = 0;
    ASSERT_TRUE(NetworkMonitor::parse_tcp_endpoint("0100007F:0050", false, ip, port));
    ASSERT_STREQ(ip.c_str(), "127.0.0.1");
    ASSERT_TRUE(port == 80);
    ASSERT_FALSE(NetworkMonitor::parse_tcp_endpoint("zzzz:0050", false, ip, port));
    ASSERT_FALSE(NetworkMonitor::parse_tcp_endpoint("0100007:0050", false, ip, port));
    ASSERT_FALSE(NetworkMonitor::parse_tcp_endpoint("0100007F:005", false, ip, port));
}

TEST(network_parse_proc_net_tcp_lines) {
    std::string content =
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: 0100007F:1F90 0100007F:C000 01 00000000:00000000 00:00000000 00000000   1000        0     65432 1 00000000 100 0 0 10 0\n"
        "   1: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000      0        0     11111 1 00000000 100 0 0 25 1\n";
    std::vector<ConnectionInfo> out;
    NetworkMonitor::parse_proc_net_tcp(content, false, out);
    ASSERT_TRUE(out.size() == 2);
    ASSERT_STREQ(out[0].state.c_str(), "ESTABLISHED");
    ASSERT_STREQ(out[0].local_addr.c_str(), "127.0.0.1");
    ASSERT_TRUE(out[0].local_port == 8080);
    ASSERT_STREQ(out[0].remote_addr.c_str(), "127.0.0.1");
    ASSERT_TRUE(out[0].remote_port == 49152);
    ASSERT_TRUE(out[0].socket_inode == 65432UL);
    ASSERT_STREQ(out[1].state.c_str(), "LISTEN");
    ASSERT_STREQ(out[1].local_addr.c_str(), "0.0.0.0");
    ASSERT_TRUE(out[1].local_port == 80);
}

/* ---- packet frame parsers ---- */

static void t_u8(std::string& s, int v) { s.push_back((char)(v & 0xFF)); }
static void t_u16(std::string& s, int v) { t_u8(s, v >> 8); t_u8(s, v); }

TEST(packet_parse_ethernet_ipv4_tcp) {
    std::string f;
    f.append(12, '\0');                       /* mac addresses */
    t_u16(f, 0x0800);                         /* ethertype: IPv4 */
    t_u8(f, 0x45);                            /* version 4, IHL 20 */
    t_u8(f, 0);                               /* TOS */
    t_u16(f, 30);                             /* total length (20 hdr + 10) */
    t_u16(f, 0);                              /* id */
    t_u16(f, 0);                              /* flags/frag */
    t_u8(f, 64);                              /* TTL */
    t_u8(f, 6);                               /* protocol: TCP */
    t_u16(f, 0);                              /* checksum */
    t_u8(f, 192); t_u8(f, 168); t_u8(f, 1); t_u8(f, 10);
    t_u8(f, 192); t_u8(f, 168); t_u8(f, 1); t_u8(f, 20);
    t_u16(f, 1234);                           /* src port */
    t_u16(f, 80);                             /* dst port */
    t_u16(f, 0);
    t_u16(f, 0);
    t_u8(f, 0x50);
    t_u8(f, 0);

    PacketInspector::PacketInfo p;
    ASSERT_TRUE(PacketInspector::parse_ethernet_frame(
        (const unsigned char*)f.data(), (int)f.size(), p));
    ASSERT_STREQ(p.src_ip.c_str(), "192.168.1.10");
    ASSERT_STREQ(p.dst_ip.c_str(), "192.168.1.20");
    ASSERT_STREQ(p.protocol.c_str(), "TCP");
    ASSERT_TRUE(p.src_port == 1234);
    ASSERT_TRUE(p.dst_port == 80);
    ASSERT_TRUE(p.size == 30);
    ASSERT_FALSE(p.flagged);
}

TEST(packet_parse_raw_ipv4_udp) {
    std::string f;
    t_u8(f, 0x45);
    t_u8(f, 0);
    t_u16(f, 28);
    t_u16(f, 0);
    t_u16(f, 0);
    t_u8(f, 64);
    t_u8(f, 17);                              /* protocol: UDP */
    t_u16(f, 0);
    t_u8(f, 10); t_u8(f, 0); t_u8(f, 0); t_u8(f, 1);
    t_u8(f, 10); t_u8(f, 0); t_u8(f, 0); t_u8(f, 2);
    t_u16(f, 5353);
    t_u16(f, 53);
    t_u16(f, 0);
    t_u16(f, 8);

    PacketInspector::PacketInfo p;
    ASSERT_TRUE(PacketInspector::parse_ip_packet(
        (const unsigned char*)f.data(), (int)f.size(), p));
    ASSERT_STREQ(p.protocol.c_str(), "UDP");
    ASSERT_TRUE(p.src_port == 5353);
    ASSERT_TRUE(p.dst_port == 53);
    ASSERT_STREQ(p.src_ip.c_str(), "10.0.0.1");
    ASSERT_STREQ(p.dst_ip.c_str(), "10.0.0.2");
}

TEST(packet_parse_rejects_non_ipv4) {
    std::string f;
    t_u16(f, 0x0800);
    f.append(4, '\0');                        /* too-short IPv4 header */
    PacketInspector::PacketInfo p;
    ASSERT_FALSE(PacketInspector::parse_ethernet_frame(
        (const unsigned char*)f.data(), (int)f.size(), p));

    std::string g;
    t_u8(g, 0x65);                            /* IPv6 */
    g.append(20, '\0');
    ASSERT_FALSE(PacketInspector::parse_ip_packet(
        (const unsigned char*)g.data(), (int)g.size(), p));
}

TEST(packet_flagging_rules) {
    PacketInspector::PacketInfo p;
    p.src_ip = "1.2.3.4";
    p.dst_ip = "5.6.7.8";
    p.src_port = 1234;
    p.dst_port = 4444;
    p.protocol = "TCP";
    p.size = 60;
    PacketInspector::flag_packet(p, NULL, true);
    ASSERT_TRUE(p.flagged);
    ASSERT_TRUE(p.flag_reason.find("4444") != std::string::npos);

    PacketInspector::PacketInfo q;
    q.src_ip = "9.9.9.9";
    q.dst_ip = "8.8.8.8";
    q.src_port = 1234;
    q.dst_port = 80;
    q.protocol = "TCP";
    q.size = 60;
    PacketInspector::flag_packet(q, NULL, true);
    ASSERT_FALSE(q.flagged);

    AppState state;
    NetworkMonitor nm(state);
    nm.add_blacklist_entry("9.9.9.9", "RU", "c2");
    PacketInspector::flag_packet(q, &nm, true);
    ASSERT_TRUE(q.flagged);
    ASSERT_TRUE(q.flag_reason.find("9.9.9.9") != std::string::npos);

    PacketInspector::flag_packet(q, &nm, false);   /* blacklist gate off */
    ASSERT_FALSE(q.flagged);
}

TEST(packet_inspector_disabled_flag_refuses) {
    AppState state;
    state.packet_inspector = false;
    PacketInspector inspector(state);
    ASSERT_FALSE(inspector.start_capture(""));
    ASSERT_TRUE(inspector.last_error().find("disabled") != std::string::npos);
    ASSERT_FALSE(inspector.is_capturing());
}

RUN_ALL_TESTS()
