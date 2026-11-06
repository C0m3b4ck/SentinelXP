#include "sentinel/telemetry.h"
#include "sentinel/util.h"
#include "test_framework.h"

#include <cstdio>
#include <fstream>
#include <sstream>

static const char* LOG_PATH  = "telemetry_test_events.log";
static const char* CLEAR_LOG = "telemetry_test_cleared.log";
static const char* REPORT    = "telemetry_test_report.txt";

static void cleanup_files() {
    std::remove(LOG_PATH);
    std::remove(CLEAR_LOG);
    std::remove(REPORT);
}

static bool same_event(const TelemetryEvent& a, const TelemetryEvent& b) {
    return a.module == b.module &&
           a.category == b.category &&
           a.subject == b.subject &&
           a.detail == b.detail &&
           a.severity == b.severity &&
           a.anonymized == b.anonymized;
}

static int count_event_lines(const std::string& path) {
    std::ifstream f(path.c_str());
    if (!f.is_open()) return -1;
    int n = 0;
    std::string line;
    while (std::getline(f, line)) {
        if (!line.empty() && line[0] != '#') n++;
    }
    return n;
}

/* Callback state + function used by the callback_fires test. */
static int g_cb_called = 0;
static std::string g_cb_category;
static void* g_cb_user = NULL;

static void cb_fired(const TelemetryEvent& e, void* u) {
    g_cb_called++;
    g_cb_category = e.category;
    g_cb_user = u;
}

TEST(defaults) {
    cleanup_files();
    Telemetry t;
    ASSERT_TRUE(t.enabled());
    ASSERT_FALSE(t.anonymize());
    ASSERT_EQ(std::string(""), t.path());
    ASSERT_EQ(500, t.max_events());
    ASSERT_EQ(5000, t.max_file_events());
    ASSERT_EQ((long long)0, t.counters().total_events);
}

TEST(record_and_counters) {
    Telemetry t;
    t.record("scanner", "detection", "C:\\evil.exe", "EICAR-Test-File", 8);
    t.record("network", "block", "1.2.3.4:443", "blacklisted country", 6);
    t.record("scanner", "scan", "quick", "files=12, threats=1", 0);

    TelemetrySnapshot snap = t.snapshot();
    ASSERT_EQ((long long)3, snap.counters.total_events);
    ASSERT_EQ((long long)1, snap.counters.by_category["detection"]);
    ASSERT_EQ((long long)1, snap.counters.by_category["block"]);
    ASSERT_EQ((long long)1, snap.counters.by_category["scan"]);
    ASSERT_EQ((long long)2, snap.counters.by_module["scanner"]);
    ASSERT_EQ((long long)1, snap.counters.by_module["network"]);
    ASSERT_EQ(3u, snap.recent.size());
    ASSERT_EQ(std::string("scan"), snap.recent[2].category);

    TelemetryEvent last;
    ASSERT_TRUE(t.last_event(last));
    ASSERT_EQ(std::string("scan"), last.category);
}

TEST(disabled_is_noop) {
    Telemetry t;
    t.set_enabled(false);
    t.record("scanner", "detection", "x", "y", 5);
    t.begin_session();
    ASSERT_EQ((long long)0, t.counters().total_events);
    ASSERT_EQ((long long)0, t.sessions());
    ASSERT_EQ(0u, t.recent(10).size());
}

TEST(anonymize) {
    Telemetry t;
    t.set_anonymize(true);
    t.record("scanner", "detection", "C:\\Users\\bob\\downloads\\evil.exe", "Trojan", 8);
    t.record("scanner", "detection", "C:\\Users\\bob\\downloads\\evil.exe", "Trojan2", 8);

    std::vector<TelemetryEvent> r = t.recent(0);
    ASSERT_EQ(2u, r.size());
    ASSERT_TRUE(r[0].anonymized);
    ASSERT_TRUE(Str::starts_with(r[0].subject, "anon:"));
    /* Stable: the same subject yields the same token. */
    ASSERT_EQ(r[0].subject, r[1].subject);
    ASSERT_EQ(std::string("Trojan"), r[0].detail);              /* detail stays readable */
    ASSERT_EQ(std::string("Trojan2"), r[1].detail);
    ASSERT_EQ((long long)2, t.count_category("detection"));

    /* Static helper is deterministic and fixed-length. */
    std::string a = Telemetry::anonymize_subject("C:\\x\\y.exe");
    std::string b = Telemetry::anonymize_subject("C:\\x\\y.exe");
    ASSERT_EQ(a, b);
    ASSERT_TRUE(Str::starts_with(a, "anon:"));
    ASSERT_EQ(5u + 16u, a.size());  /* "anon:" + 16 hex chars */
}

TEST(save_load_roundtrip) {
    cleanup_files();
    Telemetry t;
    t.set_path(LOG_PATH);
    t.begin_session();
    t.record("scanner", "detection", "C:\\evil.exe", "EICAR-Test-File", 8);
    t.record("network", "block", "10.0.0.5", "outbound to suspicious host", 6);
    ASSERT_TRUE(t.save(LOG_PATH));

    Telemetry u;
    ASSERT_TRUE(u.load(LOG_PATH));
    ASSERT_EQ(t.counters().total_events, u.counters().total_events);
    ASSERT_EQ(t.sessions(), u.sessions());
    ASSERT_EQ(t.count_category("detection"), u.count_category("detection"));
    ASSERT_EQ(t.count_module("network"), u.count_module("network"));

    std::vector<TelemetryEvent> a = t.recent(0);
    std::vector<TelemetryEvent> b = u.recent(0);
    ASSERT_EQ(a.size(), b.size());
    ASSERT_TRUE(same_event(a[0], b[0]));
    ASSERT_TRUE(same_event(a[1], b[1]));
    ASSERT_EQ(a[1].timestamp, b[1].timestamp);
}

TEST(escaping_roundtrip) {
    cleanup_files();
    Telemetry t;
    t.set_path(LOG_PATH);
    std::string nasty = "C:\\weird\tname\nline\\\"tail";
    t.record("scanner", "block", nasty, "detail\twith\ttab", 4);
    ASSERT_TRUE(t.save(LOG_PATH));

    std::ifstream f(LOG_PATH);
    std::string line;
    int nonheader = 0;
    while (std::getline(f, line)) {
        if (line.empty() || line[0] == '#') continue;
        nonheader++;
        /* A single line must remain a single line even with \n inside. */
        ASSERT_FALSE(line.find('\n') != std::string::npos);
    }
    f.close();
    ASSERT_EQ(1, nonheader);

    Telemetry u;
    ASSERT_TRUE(u.load(LOG_PATH));
    std::vector<TelemetryEvent> r = u.recent(0);
    ASSERT_EQ(1u, r.size());
    ASSERT_EQ(nasty, r[0].subject);
    ASSERT_EQ(std::string("detail\twith\ttab"), r[0].detail);
    ASSERT_EQ(1, count_event_lines(LOG_PATH));
}

TEST(clear_wipes_memory_and_file) {
    cleanup_files();
    Telemetry t;
    t.set_path(CLEAR_LOG);
    for (int i = 0; i < 5; i++) t.record("scanner", "scan", "target", "x", 0);
    ASSERT_EQ(5, count_event_lines(CLEAR_LOG));
    t.clear();
    ASSERT_EQ((long long)0, t.counters().total_events);
    ASSERT_EQ(0, count_event_lines(CLEAR_LOG));   /* file truncated, headers only */
    ASSERT_EQ(0u, t.recent(0).size());
}

TEST(ring_cap) {
    Telemetry t;
    t.set_max_events(5);
    for (int i = 0; i < 20; i++) {
        t.record("scanner", "scan", "f", Str::itoa(i), 0);
    }
    ASSERT_EQ((long long)20, t.counters().total_events);   /* lifetime total kept */
    std::vector<TelemetryEvent> r = t.recent(0);
    ASSERT_EQ(5u, r.size());
    ASSERT_EQ(std::string("15"), r[0].detail);             /* oldest surviving event */
    ASSERT_EQ(std::string("19"), r[4].detail);
    ASSERT_EQ(5, t.max_events());

    /* recent(n) truncates from the front. */
    std::vector<TelemetryEvent> r2 = t.recent(2);
    ASSERT_EQ(2u, r2.size());
    ASSERT_EQ(std::string("18"), r2[0].detail);
}

TEST(file_rotation_stays_bounded) {
    cleanup_files();
    Telemetry t;
    t.set_path(LOG_PATH);
    t.set_max_events(5);
    t.set_max_file_events(3);
    for (int i = 0; i < 20; i++) {
        t.record("scanner", "scan", "target", Str::itoa(i), 0);
    }
    /* File event lines may never exceed the ring capacity. */
    int lines = count_event_lines(LOG_PATH);
    ASSERT_LE(lines, 5);
    ASSERT_GT(lines, 0);

    Telemetry u;
    ASSERT_TRUE(u.load(LOG_PATH));
    ASSERT_EQ((long long)lines, u.counters().total_events);
    std::vector<TelemetryEvent> r = u.recent(0);
    ASSERT_EQ((size_t)lines, r.size());
    ASSERT_EQ(std::string("19"), r.back().detail);
}

TEST(record_helpers) {
    Telemetry t;
    t.record_detection("EICAR-Test-File", "C:\\eicar.com",
                       "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", 8);
    t.record_scan("quick", 120, 1);
    t.record_quarantine("EICAR-Test-File", "C:\\eicar.com", "Q:\\1234");
    t.record_block("network", "66.42.98.220", "outbound to mining pool");
    t.record_error("integrity", "could not read system32\\kernel32.dll");

    ASSERT_EQ((long long)1, t.count_category("detection"));
    ASSERT_EQ((long long)1, t.count_category("scan"));
    ASSERT_EQ((long long)1, t.count_category("quarantine"));
    ASSERT_EQ((long long)1, t.count_category("block"));
    ASSERT_EQ((long long)1, t.count_category("error"));

    std::vector<TelemetryEvent> r = t.recent(0);
    ASSERT_EQ(5u, r.size());
    ASSERT_TRUE(Str::contains(r[0].detail, "EICAR"));
    ASSERT_TRUE(Str::contains(r[1].detail, "files=120"));
    ASSERT_EQ(7, r[2].severity);
    ASSERT_EQ(6, r[3].severity);
    ASSERT_EQ(9, r[4].severity);
}

TEST(callback_fires) {
    g_cb_called = 0;
    g_cb_category.clear();
    g_cb_user = NULL;

    struct UserData { int x; };
    UserData user;
    user.x = 42;

    Telemetry t;
    t.set_callback(cb_fired, &user);

    t.record("scanner", "detection", "x", "y", 5);
    ASSERT_EQ(1, g_cb_called);
    ASSERT_EQ(std::string("detection"), g_cb_category);
    ASSERT_EQ((void*)&user, g_cb_user);

    t.set_callback(NULL, NULL);
    t.record("scanner", "scan", "y", "z", 0);
    ASSERT_EQ(1, g_cb_called);   /* callback removed, not re-fired */
}

TEST(report_and_export) {
    cleanup_files();
    Telemetry t;
    t.begin_session();
    t.record("scanner", "detection", "C:\\evil.exe", "EICAR", 8);
    t.record("network", "block", "1.2.3.4", "reason", 6);

    std::string rep = t.format_report();
    ASSERT_TRUE(Str::contains(rep, "local telemetry"));
    ASSERT_TRUE(Str::contains(rep, "detection = 1"));
    ASSERT_TRUE(Str::contains(rep, "scanner = 1"));

    ASSERT_TRUE(t.export_report(REPORT));
    std::ifstream f(REPORT);
    std::ostringstream os;
    os << f.rdbuf();
    f.close();
    ASSERT_TRUE(Str::contains(os.str(), "block = 1"));
}

RUN_ALL_TESTS()