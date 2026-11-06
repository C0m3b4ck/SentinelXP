#ifndef SENTINEL_SYSDIR_MONITOR_H
#define SENTINEL_SYSDIR_MONITOR_H

#include <string>
#include <vector>
#include <map>

#ifdef _WIN32
#include <windows.h>
#else
#include <pthread.h>
#endif

/*
 * System-directory live watchdog.
 *
 * Detects the classic persistence move in which malware copies or injects
 * itself into a system directory (system32 and friends) or drops a new file
 * there, and flags processes whose image resides in a system dir but is not
 * a known system binary.  True user-mode API-hook "injection" detection is
 * explicitly out of scope; we watch the *vector* (files appearing in system
 * dirs + sysdir-resident processes) and emit events.
 *
 * Event delivery: events are queued (thread-safe) and drained with
 * take_events().  A callback can be installed; it runs on the monitor thread,
 * never while the queue lock is held.
 *
 * There are two runtime branches:
 *   - Windows: ReadDirectoryChangesW per watched dir plus a periodic
 *     Toolhelp32 process sweep (best-effort, XP-safe APIs only).
 *   - POSIX:   a recursive polling snapshot loop, used by the host unit
 *     tests.  No process sweep on POSIX.
 */

struct SysDirEvent {
    std::string action;         /* "system_new_file", "system_file_modified",
                                   "system_file_deleted", "suspicious_process" */
    std::string path;           /* file path or process image path */
    std::string process_name;   /* involved process, "" if unknown/not yet correlated */
    long long timestamp;        /* unix seconds */
    int severity;               /* 0..10 */
    std::string detail;         /* short human-readable note */
    SysDirEvent() : timestamp(0), severity(0) {}
};

struct SysDirMonitorConfig {
    std::vector<std::string> extra_dirs;  /* extra dirs to watch (tests inject temp dirs) */
    bool watch_processes;      /* default true */
    bool ignore_inside_temp;   /* default true: never alert on paths under temp dirs */
    int poll_interval_ms;      /* polling fallback interval, default 2000 */
    long long max_events;      /* queue cap, default 500 */
    SysDirMonitorConfig() : watch_processes(true), ignore_inside_temp(true),
                            poll_interval_ms(2000), max_events(500) {}
};

class SysDirMonitor {
public:
    SysDirMonitor();
    ~SysDirMonitor();
    bool start(const SysDirMonitorConfig& cfg);   /* false if already running or no dirs */
    void stop();                                   /* safe to call anytime */
    bool is_running() const;

    static std::vector<std::string> default_system_dirs();  /* OS-appropriate system dirs */
    std::vector<SysDirEvent> take_events();        /* drain (thread-safe) */
    int pending_events() const;

    void set_callback(void (*cb)(const SysDirEvent&, void*), void* user);

    /* PURE classification helpers - unit-testable on any host */
    static bool is_known_system_binary(const std::string& filename);
    static bool is_inside_temp_dir(const std::string& path);
    static bool classify_new_file(const std::string& path, std::string& why,
                                  int& severity);  /* heuristics; false = benign/ignore */

private:
    SysDirMonitor(const SysDirMonitor&);
    SysDirMonitor& operator=(const SysDirMonitor&);

    void lock() const;
    void unlock() const;
    void emit_event(const std::string& action, const std::string& path,
                    const std::string& process_name, int severity,
                    const std::string& detail);
    bool in_watch_dirs(const std::string& path) const;
    void handle_new_file(const std::string& fullpath);
    void handle_modified_file(const std::string& fullpath);
    void handle_deleted_file(const std::string& fullpath);
    void scan_dir(const std::string& dir, std::vector<std::string>& out,
                  int& budget, int depth);          /* cycle-safe recursive walk */
    bool is_dir_nofollow(const std::string& path) const;

#ifdef _WIN32
    std::string find_creating_process(const std::string& fullpath) const;
    void sweep_processes_windows();
    void monitor_windows();
    static DWORD WINAPI thread_func(LPVOID param);
    static DWORD WINAPI sweep_thread_func(LPVOID param);
#else
    void monitor_posix();
    static void* thread_func(void* param);
#endif

    SysDirMonitorConfig cfg_;
    volatile bool running_;
    std::vector<std::string> watch_dirs_;
#ifdef _WIN32
    HANDLE thread_;
    HANDLE sweep_thread_;
    HANDLE stop_event_;
    std::vector<HANDLE> dir_handles_;
    std::map<std::string, std::string> seen_processes_;  /* exe path -> name (rate limit) */
#else
    pthread_t thread_;
    volatile bool stop_flag_;
    std::map<std::string, std::pair<long long, long long> > snapshot_;  /* path -> size/mtime */
    bool baseline_ready_;
#endif
    void* mutex_;              /* opaque native lock (CRITICAL_SECTION / pthread_mutex) */
    std::vector<SysDirEvent> queue_;
    void (*callback_)(const SysDirEvent&, void*);
    void* callback_user_;
};

#endif /* SENTINEL_SYSDIR_MONITOR_H */