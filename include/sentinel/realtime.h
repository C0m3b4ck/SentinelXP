#ifndef REALTIME_H
#define REALTIME_H

#include "app_state.h"
#include "hash_db.h"
#include <string>
#include <map>
#include <vector>

class NetworkMonitor;

#ifdef _WIN32
#include <windows.h>
#else
#include <pthread.h>
#endif

struct FileChangeEvent {
    std::string filepath;
    std::string event_type;
    std::string timestamp;
    bool flagged;
};

class RealtimeMonitor {
public:
    RealtimeMonitor(AppState& state, HashDatabase& db);
    ~RealtimeMonitor();

    bool start_monitoring(const std::string& directory);
    bool stop_monitoring();
    bool is_running() const;

    void set_callback(void (*cb)(const FileChangeEvent& event, void* user_data), void* user_data);

    std::vector<FileChangeEvent> get_recent_events() const;
    void clear_events();

private:
    AppState& app_state;
    HashDatabase& hash_db;
    bool running;
    void (*event_callback)(const FileChangeEvent&, void*);
    void* callback_user_data;
    std::vector<FileChangeEvent> recent_events;

#ifdef _WIN32
    HANDLE monitor_thread;
    HANDLE stop_event;
    std::string watch_directory;
    static DWORD WINAPI monitor_thread_func(LPVOID param);
    void monitor_directory_win32();
    void monitor_directory_polling();
#else
    pthread_t monitor_thread;
    std::string watch_directory;
    static void* monitor_thread_func(void* param);
    void monitor_directory_inotify();
#endif

    bool stop_flag;
    void process_change(const std::string& filepath, const std::string& event_type);
};

struct ClipboardEvent {
    std::string timestamp;
    std::string preview;     /* first 120 chars of the copied text */
    size_t length;           /* full text length in bytes */
    bool flagged;
    std::string flag_reason;
};

/*
 * ClipboardProtector - watches the system clipboard and records every change
 * as a ClipboardEvent.  When a NetworkMonitor is attached and the lists are
 * loaded, copied text is checked for phishing URLs and blacklisted IPs.
 *
 * Gated on the AppState clipboard_protector flag: start() refuses (with a
 * descriptive last_error()) while the flag is off.
 *
 * Windows: GetClipboardData(CF_TEXT) polling (500 ms).
 * POSIX:   X11 CLIPBOARD selection reads via Xlib (500 ms polling; the
 *          monitor creates no visible window and never writes to the
 *          clipboard).
 */
class ClipboardProtector {
public:
    ClipboardProtector(AppState& state);
    ~ClipboardProtector();

    bool start();
    bool stop();
    bool is_running() const;

    std::string last_error() const;

    void set_network_monitor(NetworkMonitor* nm);   /* optional */
    void set_callback(void (*cb)(const ClipboardEvent&, void*), void* user_data);

    std::vector<ClipboardEvent> get_recent_events() const;   /* newest last, cap 200 */
    void clear_events();

    /* Record a clipboard text as an event (monitor thread calls this; also
       usable directly from tests). */
    void feed_text(const std::string& text);

    /* ---- pure helpers (unit-testable) ---- */
    static std::string analyze_text(const std::string& text,
                                    const NetworkMonitor* nm,
                                    bool blacklist_enabled);
    static void extract_urls(const std::string& text,
                             std::vector<std::string>& out);
    static void extract_ipv4(const std::string& text,
                             std::vector<std::string>& out);

private:
    AppState& app_state;
    NetworkMonitor* net_;
    bool running;
    void (*event_callback)(const ClipboardEvent&, void*);
    void* callback_user_data;
    std::vector<ClipboardEvent> recent_events;
    void* events_mutex;       /* opaque: pthread_mutex_t / CRITICAL_SECTION */
    std::string last_error_;
#ifdef _WIN32
    HANDLE monitor_thread;
    HANDLE stop_event;
    static DWORD WINAPI clipboard_thread_func(LPVOID param);
    void monitor_clipboard();
#else
    pthread_t monitor_thread;
    static void* clipboard_thread_func(void* param);
    void monitor_clipboard_x11();
#endif
    bool stop_flag;
};

#endif
