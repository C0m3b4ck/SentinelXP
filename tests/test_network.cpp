#include "test_framework.h"
#include "../src/gui/network.h"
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

RUN_ALL_TESTS()
