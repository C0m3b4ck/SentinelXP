#include "test_framework.h"
#include "../src/gui/realtime.h"
#include <cstdio>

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

RUN_ALL_TESTS()
