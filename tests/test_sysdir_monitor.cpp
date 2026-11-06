#include "test_framework.h"
#include "sentinel/sysdir_monitor.h"
#include "sentinel/platform.h"
#include "sentinel/util.h"

#include <fstream>
#include <cstring>
#include <cstdio>

#ifdef _WIN32
#include <windows.h>
#include <direct.h>
#else
#include <unistd.h>
#include <time.h>
#endif

/* ------------------------------------------------------------------ */
/* small helpers                                                       */
/* ------------------------------------------------------------------ */

static int g_dir_counter = 0;

static std::string unique_dir_name(const std::string& tag) {
    g_dir_counter++;
    return "sentinel_sysdir_" + tag + "_" + Str::itoa((long)g_dir_counter);
}

static std::string make_watch_dir(const std::string& name) {
    std::string full = Platform::join(Platform::temp_dir(), name);
    Platform::make_dir(full);
    return full;
}

static void write_file(const std::string& path, const char* content) {
    std::ofstream ofs(path.c_str(), std::ios::binary);
    if (ofs) { ofs << content; ofs.close(); }
}

static void remove_file(const std::string& path) {
    Platform::delete_file(path);
}

static void remove_dir(const std::string& path) {
#ifdef _WIN32
    _rmdir(path.c_str());
#else
    rmdir(path.c_str());
#endif
}

static void msleep(int ms) {
#ifdef _WIN32
    Sleep((DWORD)ms);
#else
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)((ms % 1000) * 1000000L);
    nanosleep(&ts, NULL);
#endif
}

static bool event_is(const SysDirEvent& ev, const char* action, const char* sub) {
    if (ev.action != std::string(action)) return false;
    if (sub != NULL && ev.path.find(sub) == std::string::npos) return false;
    return true;
}

/* Drain take_events() until an event matching action+path-substring appears. */
static bool wait_for_path_event(SysDirMonitor& mon, const char* action,
                                const char* sub, int max_iter) {
    for (int i = 0; i < max_iter; i++) {
        std::vector<SysDirEvent> evs = mon.take_events();
        for (size_t j = 0; j < evs.size(); j++)
            if (event_is(evs[j], action, sub)) return true;
        msleep(50);
    }
    return false;
}

/* Drain the queue until the monitor has been quiet for a few poll cycles.
 * Returns false if events kept flowing for max_iter iterations. */
static bool settle_monitor(SysDirMonitor& mon, int max_iter) {
    int quiet = 0;
    for (int i = 0; i < max_iter; i++) {
        std::vector<SysDirEvent> evs = mon.take_events();
        if (evs.empty() && mon.pending_events() == 0) {
            if (++quiet >= 3) return true;
        } else {
            quiet = 0;
        }
        msleep(50);
    }
    return false;
}

/* Establish a known-good live-monitor state.  The POSIX watchdog snapshots its
 * watched dirs on a polling thread, so a file written immediately after
 * start() could land inside the very first (baseline) scan and never emit an
 * event.  This helper writes+deletes a probe file and waits for the deletion
 * event, proving that the baseline snapshot has completed and that the
 * monitor observes removals.  After it returns true, any subsequent new file
 * is guaranteed (absent -> present) to produce a "system_new_file" event.
 * Only works when events in `dir` are not filtered by ignore_inside_temp. */
static bool anchor_monitor(SysDirMonitor& mon, const std::string& dir) {
    std::string probe = Platform::join(dir, "_sx_anchor_probe.tmp");
    write_file(probe, "probe payload");
    /* If the probe publish itself is noticed, the baseline came first.  If it
     * is not noticed, the baseline captured the probe instead.  Either way a
     * wait here pushes the delete past the baseline scan. */
    wait_for_path_event(mon, "system_new_file", "_sx_anchor_probe.tmp", 60);
    remove_file(probe);
    bool ok = wait_for_path_event(mon, "system_file_deleted", "_sx_anchor_probe.tmp", 80);
    settle_monitor(mon, 40);
    return ok;
}

/* ------------------------------------------------------------------ */
/* callback state                                                      */
/* ------------------------------------------------------------------ */

static volatile int g_cb_count = 0;
static char g_cb_path[1024] = {0};

static void sysdir_cb(const SysDirEvent& ev, void* user) {
    (void)user;
    strncpy(g_cb_path, ev.path.c_str(), sizeof(g_cb_path) - 1);
    g_cb_path[sizeof(g_cb_path) - 1] = '\0';
    g_cb_count++;
}

/* ------------------------------------------------------------------ */
/* tests                                                               */
/* ------------------------------------------------------------------ */

TEST(known_system_binary) {
    ASSERT_TRUE(SysDirMonitor::is_known_system_binary("KERNEL32.DLL"));
    ASSERT_TRUE(SysDirMonitor::is_known_system_binary("kernel32.dll"));
    ASSERT_FALSE(SysDirMonitor::is_known_system_binary("evil.exe"));
    ASSERT_TRUE(SysDirMonitor::is_known_system_binary("mydriver.sys"));
}

TEST(inside_temp) {
    ASSERT_TRUE(SysDirMonitor::is_inside_temp_dir(
        Platform::join(Platform::temp_dir(), "x.exe")));
    ASSERT_TRUE(SysDirMonitor::is_inside_temp_dir("/tmp/foo.exe"));
    ASSERT_TRUE(SysDirMonitor::is_inside_temp_dir("C:\\Windows\\Temp\\x.exe"));
    ASSERT_FALSE(SysDirMonitor::is_inside_temp_dir("C:\\Windows\\System32\\x.exe"));
}

TEST(classify) {
    std::string why;
    int sev = 0;

    ASSERT_TRUE(SysDirMonitor::classify_new_file("/watch/evil.exe", why, sev));
    ASSERT_EQ(sev, 9);

    ASSERT_TRUE(SysDirMonitor::classify_new_file("/watch/new.dll", why, sev));
    ASSERT_EQ(sev, 9);

    ASSERT_FALSE(SysDirMonitor::classify_new_file("/watch/info.txt", why, sev));
    ASSERT_FALSE(SysDirMonitor::classify_new_file("/tmp/blah.exe", why, sev));

    ASSERT_TRUE(SysDirMonitor::classify_new_file("/watch/.hidden", why, sev));
    ASSERT_EQ(sev, 6);
}

TEST(default_dirs_nonempty) {
    std::vector<std::string> dirs = SysDirMonitor::default_system_dirs();
    ASSERT_GE((int)dirs.size(), 1);
}

TEST(not_running_defaults) {
    SysDirMonitor mon;
    ASSERT_FALSE(mon.is_running());

    std::string D = Platform::join(Platform::temp_dir(), unique_dir_name("basic"));
    Platform::make_dir(D);

    SysDirMonitorConfig cfg;
    cfg.extra_dirs.push_back(D);
    cfg.poll_interval_ms = 50;

    ASSERT_TRUE(mon.start(cfg));
    ASSERT_TRUE(mon.is_running());
    ASSERT_FALSE(mon.start(cfg));   /* already running */
    mon.stop();
    ASSERT_FALSE(mon.is_running());

    remove_dir(D);
}

TEST(live_new_file_event) {
    std::string W = make_watch_dir(unique_dir_name("live"));

    SysDirMonitorConfig cfg;
    cfg.extra_dirs.push_back(W);
    cfg.poll_interval_ms = 50;
    cfg.ignore_inside_temp = false;   /* W lives under Platform::temp_dir() */

    SysDirMonitor mon;
    ASSERT_TRUE(mon.start(cfg));
    ASSERT_TRUE(anchor_monitor(mon, W));

    std::string file = Platform::join(W, "instant_malware.dll");
    write_file(file, "MZ fake payload");
    bool found = wait_for_path_event(mon, "system_new_file", "instant_malware.dll", 80);

    mon.stop();
    remove_file(file);
    remove_dir(W);
    ASSERT_TRUE(found);
}

TEST(ignore_temp_filter) {
    std::string D = make_watch_dir(unique_dir_name("ignored"));  /* inside temp_dir */

    SysDirMonitorConfig cfg;
    cfg.extra_dirs.push_back(D);
    cfg.poll_interval_ms = 50;
    cfg.ignore_inside_temp = true;   /* the point of this test */

    SysDirMonitor mon;
    ASSERT_TRUE(mon.start(cfg));

    std::string file = Platform::join(D, "evil_thing.exe");
    write_file(file, "x");

    bool bad = false;
    for (int i = 0; i < 30; i++) {   /* ~1.5s */
        std::vector<SysDirEvent> evs = mon.take_events();
        for (size_t j = 0; j < evs.size(); j++) {
            if (evs[j].action == "system_new_file" &&
                evs[j].path.find("evil_thing.exe") != std::string::npos)
                bad = true;
        }
        if (bad) break;
        msleep(50);
    }

    mon.stop();
    remove_file(file);
    remove_dir(D);
    ASSERT_FALSE(bad);
}

TEST(modified_and_deleted) {
    /* Watch dir anchored OUTSIDE any temp location so default
     * ignore_inside_temp=true does not filter our events. */
    std::string D = Platform::join(Platform::cwd(), unique_dir_name("mod"));
    Platform::make_dir(D);

    SysDirMonitorConfig cfg;
    cfg.extra_dirs.push_back(D);
    cfg.poll_interval_ms = 50;

    SysDirMonitor mon;
    ASSERT_TRUE(mon.start(cfg));
    ASSERT_TRUE(anchor_monitor(mon, D));

    std::string A = Platform::join(D, "payload_a.dat");
    write_file(A, "version 1");
    ASSERT_TRUE(wait_for_path_event(mon, "system_new_file", "payload_a.dat", 80));

    /* Modify: change the size so the mtime-based diff can never miss it. */
    write_file(A, "version 1 now with a whole lot more bytes attached to make the size change");
    ASSERT_TRUE(wait_for_path_event(mon, "system_file_modified", "payload_a.dat", 80));

    remove_file(A);
    ASSERT_TRUE(wait_for_path_event(mon, "system_file_deleted", "payload_a.dat", 80));

    mon.stop();
    remove_dir(D);
}

TEST(queue_cap) {
    std::string D = make_watch_dir(unique_dir_name("cap"));

    SysDirMonitorConfig cfg;
    cfg.extra_dirs.push_back(D);
    cfg.poll_interval_ms = 50;
    cfg.ignore_inside_temp = false;
    cfg.max_events = 5;

    SysDirMonitor mon;
    ASSERT_TRUE(mon.start(cfg));
    ASSERT_TRUE(anchor_monitor(mon, D));
    ASSERT_TRUE(settle_monitor(mon, 40));   /* queue is empty before the burst */

    for (int k = 0; k < 8; k++) {
        std::string f = Platform::join(D, "cap_" + Str::itoa((long)k) + ".dll");
        write_file(f, "x");
    }

    int max_batch = 0;
    int cap_matched = 0;
    int quiet = 0;
    bool drained = false;
    for (int i = 0; i < 120 && !(cap_matched >= 5 && drained); i++) {
        std::vector<SysDirEvent> evs = mon.take_events();
        if ((int)evs.size() > max_batch) max_batch = (int)evs.size();
        for (size_t j = 0; j < evs.size(); j++)
            if (evs[j].path.find("cap_") != std::string::npos) cap_matched++;

        if (evs.empty() && mon.pending_events() == 0) {
            if (++quiet >= 3) drained = true;
        } else {
            quiet = 0;
        }
        msleep(50);
    }

    mon.stop();
    for (int k = 0; k < 8; k++)
        remove_file(Platform::join(D, "cap_" + Str::itoa((long)k) + ".dll"));
    remove_dir(D);

    ASSERT_TRUE(drained);
    ASSERT_LE(max_batch, 5);          /* queue cap enforced per take */
    ASSERT_GE(cap_matched, 5);        /* the 8 files did generate events */
}

TEST(callback) {
    std::string D = make_watch_dir(unique_dir_name("cb"));

    SysDirMonitorConfig cfg;
    cfg.extra_dirs.push_back(D);
    cfg.poll_interval_ms = 50;
    cfg.ignore_inside_temp = false;

    g_cb_count = 0;
    g_cb_path[0] = '\0';

    SysDirMonitor mon;
    mon.set_callback(sysdir_cb, NULL);
    ASSERT_TRUE(mon.start(cfg));
    ASSERT_TRUE(anchor_monitor(mon, D));

    /* Reset AFTER anchoring so the assertion targets the payload event. */
    g_cb_count = 0;
    g_cb_path[0] = '\0';

    std::string file = Platform::join(D, "callback_payload.dll");
    write_file(file, "x");

    bool saw = false;
    for (int i = 0; i < 80 && !saw; i++) {
        if (g_cb_count > 0 &&
            std::string(g_cb_path).find("callback_payload.dll") != std::string::npos)
            saw = true;
        else
            msleep(50);
    }

    mon.stop();
    remove_file(file);
    remove_dir(D);

    ASSERT_TRUE(saw);
    ASSERT_TRUE(g_cb_count > 0);
}

RUN_ALL_TESTS()