#ifndef REALTIME_H
#define REALTIME_H

#include "app_state.h"
#include "hash_db.h"
#include <string>
#include <map>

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

class ClipboardProtector {
public:
    ClipboardProtector(AppState& state);
    bool start();
    bool stop();
    bool is_running() const;

private:
    AppState& app_state;
    bool running;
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
