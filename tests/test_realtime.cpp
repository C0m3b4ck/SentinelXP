#include "test_framework.h"
#include "sentinel/realtime.h"
#include "sentinel/network.h"
#include <cstdio>
#include <string>
#include <vector>

TEST(realtime_monitor_initial) {
    AppState state;
    HashDatabase db;
    RealtimeMonitor monitor(state, db);
    ASSERT_FALSE(monitor.is_running());
}

TEST(realtime_monitor_events_empty) {
    AppState state;
    HashDatabase db;
    RealtimeMonitor monitor(state, db);
    std::vector<FileChangeEvent> events = monitor.get_recent_events();
    ASSERT_TRUE(events.size() == 0);
}

TEST(realtime_monitor_clear_events) {
    AppState state;
    HashDatabase db;
    RealtimeMonitor monitor(state, db);
    monitor.clear_events();
    ASSERT_TRUE(monitor.get_recent_events().size() == 0);
}

TEST(clipboard_protector_initial) {
    AppState state;
    ClipboardProtector protector(state);
    ASSERT_FALSE(protector.is_running());
}

TEST(realtime_monitor_start_stop) {
    AppState state;
    HashDatabase db;
    RealtimeMonitor monitor(state, db);
    ASSERT_TRUE(monitor.start_monitoring("/tmp"));
    ASSERT_TRUE(monitor.is_running());
    ASSERT_TRUE(monitor.stop_monitoring());
    ASSERT_FALSE(monitor.is_running());
}

TEST(realtime_monitor_start_twice) {
    AppState state;
    HashDatabase db;
    RealtimeMonitor monitor(state, db);
    ASSERT_TRUE(monitor.start_monitoring("/tmp"));
    ASSERT_FALSE(monitor.start_monitoring("/tmp"));
    monitor.stop_monitoring();
}

TEST(realtime_monitor_stop_not_running) {
    AppState state;
    HashDatabase db;
    RealtimeMonitor monitor(state, db);
    ASSERT_FALSE(monitor.stop_monitoring());
}

/* ---- clipboard protector ---- */

static void clip_fill_lists(NetworkMonitor& nm) {
    nm.add_blacklist_entry("6.6.6.6", "RU", "test c2");
    nm.add_phishing_entry("phishy-example.com", "phishkit", 2);
}

static int g_clip_cb_count = 0;
static void clip_count_cb(const ClipboardEvent&, void*) { g_clip_cb_count++; }

TEST(clipboard_extract_urls_basic) {
    std::vector<std::string> urls;
    ClipboardProtector::extract_urls(
        "go to HTTPS://Phish.Example.COM/login?x=1 ok and see www.bank.com now",
        urls);
    ASSERT_TRUE(urls.size() == 2);
    ASSERT_STREQ(urls[0].c_str(), "HTTPS://Phish.Example.COM/login?x=1");
    ASSERT_STREQ(urls[1].c_str(), "www.bank.com");
}

TEST(clipboard_extract_ipv4_basic) {
    std::vector<std::string> ips;
    ClipboardProtector::extract_ipv4(
        "connect 192.168.1.1:80 or 10.0.0.255; bad 999.1.1.1", ips);
    ASSERT_TRUE(ips.size() == 2);
    ASSERT_STREQ(ips[0].c_str(), "192.168.1.1");
    ASSERT_STREQ(ips[1].c_str(), "10.0.0.255");
}

TEST(clipboard_analyze_rules) {
    AppState state;
    NetworkMonitor nm(state);
    clip_fill_lists(nm);

    std::string reason = ClipboardProtector::analyze_text(
        "visit https://phishy-example.com/login now", &nm, true);
    ASSERT_TRUE(reason.find("phishing URL") != std::string::npos);

    reason = ClipboardProtector::analyze_text(
        "server 6.6.6.6 looks bad", &nm, true);
    ASSERT_TRUE(reason.find("blacklisted IP") != std::string::npos);

    ASSERT_TRUE(ClipboardProtector::analyze_text("hello world", &nm, true).empty());

    state.anti_phishing = false;
    ASSERT_TRUE(ClipboardProtector::analyze_text(
        "visit https://phishy-example.com/login", &nm, true).empty());
    ASSERT_TRUE(ClipboardProtector::analyze_text(
        "server 6.6.6.6", &nm, false).empty());
    state.anti_phishing = true;
}

TEST(clipboard_feed_and_events) {
    AppState state;
    NetworkMonitor nm(state);
    clip_fill_lists(nm);
    ClipboardProtector clip(state);
    clip.set_network_monitor(&nm);
    g_clip_cb_count = 0;
    clip.set_callback(clip_count_cb, NULL);

    clip.feed_text("visit https://phishy-example.com/x");
    clip.feed_text("plain text");

    std::vector<ClipboardEvent> evs = clip.get_recent_events();
    ASSERT_TRUE(evs.size() == 2);
    ASSERT_TRUE(evs[0].flagged);
    ASSERT_TRUE(evs[0].flag_reason.find("phishing URL") != std::string::npos);
    ASSERT_FALSE(evs[1].flagged);
    ASSERT_TRUE(evs[1].length == 10);
    ASSERT_TRUE(g_clip_cb_count == 2);

    clip.clear_events();
    ASSERT_TRUE(clip.get_recent_events().size() == 0);
}

TEST(clipboard_event_cap_200) {
    AppState state;
    ClipboardProtector clip(state);
    for (int i = 0; i < 250; i++) clip.feed_text("x");
    ASSERT_TRUE(clip.get_recent_events().size() == 200);
}

TEST(clipboard_preview_truncated) {
    AppState state;
    ClipboardProtector clip(state);
    std::string big(500, 'a');
    clip.feed_text(big);
    std::vector<ClipboardEvent> evs = clip.get_recent_events();
    ASSERT_TRUE(evs[0].preview.size() == 120);
    ASSERT_TRUE(evs[0].length == 500);
}

TEST(clipboard_start_refused_when_disabled) {
    AppState state;
    state.clipboard_protector = false;
    ClipboardProtector clip(state);
    ASSERT_FALSE(clip.start());
    ASSERT_TRUE(clip.last_error().find("disabled") != std::string::npos);
    ASSERT_FALSE(clip.is_running());
}

RUN_ALL_TESTS()
