#include "sentinel/realtime.h"
#include "sentinel/hash_db.h"
#include "sentinel/network.h"
#include "sentinel/compat.h"
#include <ctime>
#include <cstring>
#include <cstdio>
#include <cctype>
#include <algorithm>

#ifdef _WIN32
#include <windows.h>
#include <winbase.h>
#endif

static std::string get_timestamp() {
    time_t now = time(NULL);
    char buf[64];
    struct tm* t = localtime(&now);
    strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", t);
    return std::string(buf);
}

RealtimeMonitor::RealtimeMonitor(AppState& state, HashDatabase& db)
    : app_state(state), hash_db(db), running(false), event_callback(NULL), callback_user_data(NULL)
#ifdef _WIN32
    , monitor_thread(NULL), stop_event(NULL)
#endif
{
}

RealtimeMonitor::~RealtimeMonitor() {
    stop_monitoring();
}

#ifdef _WIN32

DWORD WINAPI RealtimeMonitor::monitor_thread_func(LPVOID param) {
    RealtimeMonitor* self = (RealtimeMonitor*)param;
    self->monitor_directory_win32();
    return 0;
}

void RealtimeMonitor::monitor_directory_win32() {
    if (!os_supports_read_dir_changes()) {
        monitor_directory_polling();
        return;
    }

    HANDLE hDir = CreateFileA(
        watch_directory.c_str(),
        FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
        NULL
    );

    if (hDir == INVALID_HANDLE_VALUE) return;

    OVERLAPPED overlap;
    overlap.hEvent = CreateEvent(NULL, TRUE, FALSE, NULL);
    char buffer[4096];
    DWORD bytes_returned;

    while (running) {
        BOOL result = ReadDirectoryChangesW(
            hDir, buffer, sizeof(buffer), FALSE,
            FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME |
            FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_LAST_WRITE |
            FILE_NOTIFY_CHANGE_CREATION,
            &bytes_returned, &overlap, NULL
        );

        if (!result) break;

        DWORD wait_result = WaitForSingleObject(overlap.hEvent, 1000);
        if (wait_result == WAIT_TIMEOUT) continue;
        if (!running) break;

        FILE_NOTIFY_INFORMATION* fni = (FILE_NOTIFY_INFORMATION*)buffer;

        do {
            wchar_t wide_name[MAX_PATH];
            int name_len = fni->FileNameLength / sizeof(wchar_t);
            if (name_len >= MAX_PATH) name_len = MAX_PATH - 1;
            memcpy(wide_name, fni->FileName, fni->FileNameLength);
            wide_name[name_len] = L'\0';

            char narrow_name[MAX_PATH];
            WideCharToMultiByte(CP_UTF8, 0, wide_name, -1, narrow_name, MAX_PATH, NULL, NULL);

            std::string fullpath = watch_directory + "\\" + narrow_name;
            std::string event_type;

            switch (fni->Action) {
                case FILE_ACTION_ADDED: event_type = "CREATED"; break;
                case FILE_ACTION_REMOVED: event_type = "DELETED"; break;
                case FILE_ACTION_MODIFIED: event_type = "MODIFIED"; break;
                case FILE_ACTION_RENAMED_OLD_NAME: event_type = "RENAMED_FROM"; break;
                case FILE_ACTION_RENAMED_NEW_NAME: event_type = "RENAMED_TO"; break;
                default: event_type = "UNKNOWN"; break;
            }

            process_change(fullpath, event_type);

            if (fni->NextEntryOffset == 0) break;
            fni = (FILE_NOTIFY_INFORMATION*)((char*)fni + fni->NextEntryOffset);
        } while (true);

        ResetEvent(overlap.hEvent);
    }

    CloseHandle(overlap.hEvent);
    CloseHandle(hDir);
}

struct FileSnapshot {
    std::string name;
    DWORD size;
    FILETIME last_write;
};

void RealtimeMonitor::monitor_directory_polling() {
    std::map<std::string, FileSnapshot> prev_snapshot;

    while (running) {
        std::map<std::string, FileSnapshot> current_snapshot;

        WIN32_FIND_DATAA findData;
        std::string search = watch_directory + "\\*";
        HANDLE hFind = FindFirstFileA(search.c_str(), &findData);

        if (hFind != INVALID_HANDLE_VALUE) {
            do {
                std::string name = findData.cFileName;
                if (name == "." || name == "..") continue;

                FileSnapshot snap;
                snap.name = name;
                snap.size = findData.nFileSizeLow;
                snap.last_write = findData.ftLastWriteTime;
                current_snapshot[name] = snap;

                if (prev_snapshot.find(name) == prev_snapshot.end()) {
                    std::string fullpath = watch_directory + "\\" + name;
                    process_change(fullpath, "CREATED");
                }
            } while (FindNextFileA(hFind, &findData));
            FindClose(hFind);
        }

        for (std::map<std::string, FileSnapshot>::iterator it = prev_snapshot.begin();
             it != prev_snapshot.end(); ++it) {
            if (current_snapshot.find(it->first) == current_snapshot.end()) {
                std::string fullpath = watch_directory + "\\" + it->first;
                process_change(fullpath, "DELETED");
            }
        }

        for (std::map<std::string, FileSnapshot>::iterator it = current_snapshot.begin();
             it != current_snapshot.end(); ++it) {
            std::map<std::string, FileSnapshot>::iterator prev = prev_snapshot.find(it->first);
            if (prev != prev_snapshot.end()) {
                if (it->second.size != prev->second.size ||
                    CompareFileTime(&it->second.last_write, &prev->second.last_write) != 0) {
                    std::string fullpath = watch_directory + "\\" + it->first;
                    process_change(fullpath, "MODIFIED");
                }
            }
        }

        prev_snapshot = current_snapshot;
        Sleep(2000);
    }
}

#endif

void RealtimeMonitor::process_change(const std::string& filepath, const std::string& event_type) {
    FileChangeEvent change;
    change.filepath = filepath;
    change.event_type = event_type;
    change.timestamp = get_timestamp();
    change.flagged = false;

    if (app_state.file_monitor) {
        std::string ext = "";
        size_t dot = filepath.rfind('.');
        if (dot != std::string::npos)
            ext = filepath.substr(dot);
        std::transform(ext.begin(), ext.end(), ext.begin(), ::tolower);

        /* Executable-class extensions are flagged on sight.  .com/.scr/.pif
           were missing from the list, which is why a dropped eicar.com went
           unnoticed. */
        if (ext == ".exe" || ext == ".dll" || ext == ".bat" || ext == ".cmd" ||
            ext == ".com" || ext == ".scr" || ext == ".pif") {
            change.flagged = true;
        }

        /* Known-bad hash check on creation as well as modification: a file
           dropped into the watched directory is matched against the database
           even when its extension is not executable-class. */
        if (event_type == "MODIFIED" || event_type == "CREATED") {
            std::string hash = HashDatabase::compute_sha256_file(filepath);
            if (!hash.empty()) {
                HashEntry entry;
                if (hash_db.lookup_sha256(hash, entry)) {
                    change.flagged = true;
                }
            }
        }
    }

    recent_events.push_back(change);
    if (recent_events.size() > 1000)
        recent_events.erase(recent_events.begin());

    if (event_callback)
        event_callback(change, callback_user_data);
}

bool RealtimeMonitor::start_monitoring(const std::string& directory) {
    if (running) return false;

    watch_directory = directory;
    running = true;
    stop_flag = false;

#ifdef _WIN32
    stop_event = CreateEvent(NULL, TRUE, FALSE, NULL);
    monitor_thread = CreateThread(NULL, 0, monitor_thread_func, this, 0, NULL);
    if (!monitor_thread) {
        running = false;
        return false;
    }
#endif

    return true;
}

bool RealtimeMonitor::stop_monitoring() {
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
#endif

    return true;
}

bool RealtimeMonitor::is_running() const {
    return running;
}

void RealtimeMonitor::set_callback(void (*cb)(const FileChangeEvent&, void*), void* user_data) {
    event_callback = cb;
    callback_user_data = user_data;
}

std::vector<FileChangeEvent> RealtimeMonitor::get_recent_events() const {
    return recent_events;
}

void RealtimeMonitor::clear_events() {
    recent_events.clear();
}

/* ------------------------------------------------------------------ */
/* ClipboardProtector                                                  */
/* ------------------------------------------------------------------ */

static const size_t kClipboardPreviewMax = 120;
static const size_t kClipboardEventCap = 200;
static const size_t kClipboardAnalyzeMax = 262144;   /* 256 KiB cap */

ClipboardProtector::ClipboardProtector(AppState& state)
    : app_state(state), net_(NULL), running(false),
      event_callback(NULL), callback_user_data(NULL), events_mutex(NULL)
{
#ifdef _WIN32
    CRITICAL_SECTION* cs = new CRITICAL_SECTION;
    InitializeCriticalSection(cs);
    events_mutex = cs;
#endif
}

ClipboardProtector::~ClipboardProtector() {
    stop();
#ifdef _WIN32
    CRITICAL_SECTION* cs = (CRITICAL_SECTION*)events_mutex;
    if (cs) { DeleteCriticalSection(cs); delete cs; }
#endif
    events_mutex = NULL;
}

void ClipboardProtector::set_network_monitor(NetworkMonitor* nm) {
    net_ = nm;
}

void ClipboardProtector::set_callback(void (*cb)(const ClipboardEvent&, void*), void* user_data) {
    event_callback = cb;
    callback_user_data = user_data;
}

std::string ClipboardProtector::last_error() const {
    return last_error_;
}

std::vector<ClipboardEvent> ClipboardProtector::get_recent_events() const {
    std::vector<ClipboardEvent> out;
#ifdef _WIN32
    EnterCriticalSection((CRITICAL_SECTION*)events_mutex);
#endif
    out = recent_events;
#ifdef _WIN32
    LeaveCriticalSection((CRITICAL_SECTION*)events_mutex);
#endif
    return out;
}

void ClipboardProtector::clear_events() {
#ifdef _WIN32
    EnterCriticalSection((CRITICAL_SECTION*)events_mutex);
#endif
    recent_events.clear();
#ifdef _WIN32
    LeaveCriticalSection((CRITICAL_SECTION*)events_mutex);
#endif
}

/* case-insensitive substring search */
static size_t find_ci(const std::string& s, const char* pat, size_t from) {
    size_t plen = strlen(pat);
    if (plen == 0) return std::string::npos;
    for (size_t i = from; i + plen <= s.size(); i++) {
        size_t j;
        for (j = 0; j < plen; j++) {
            char a = s[i + j];
            char b = pat[j];
            if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
            if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
            if (a != b) break;
        }
        if (j == plen) return i;
    }
    return std::string::npos;
}

void ClipboardProtector::extract_urls(const std::string& text,
                                      std::vector<std::string>& out) {
    static const char* prefixes[] = { "http://", "https://", "www." };
    for (int p = 0; p < 3; p++) {
        size_t pos = 0;
        while (pos < text.size()) {
            size_t hit = find_ci(text, prefixes[p], pos);
            if (hit == std::string::npos) break;
            size_t end = hit;
            while (end < text.size() && end - hit < 300) {
                char c = text[end];
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n' ||
                    c == '"' || c == '\'' || c == '<' || c == '>' ||
                    c == '|' || c == '`' || c == '{' || c == '}' ||
                    c == '^' || c == '\\' || c == ';')
                    break;
                end++;
            }
            std::string url = text.substr(hit, end - hit);
            bool dup = false;
            for (size_t k = 0; k < out.size(); k++)
                if (out[k] == url) { dup = true; break; }
            if (!dup) out.push_back(url);
            pos = hit + 1;
        }
    }
}

void ClipboardProtector::extract_ipv4(const std::string& text,
                                      std::vector<std::string>& out) {
    size_t i = 0;
    while (i < text.size()) {
        if (!isdigit((unsigned char)text[i])) { i++; continue; }

        int octets[4];
        size_t j = i;
        bool ok = true;
        for (int o = 0; o < 4; o++) {
            if (o > 0) {
                if (j >= text.size() || text[j] != '.') { ok = false; break; }
                j++;
            }
            int val = 0, digits = 0;
            while (j < text.size() && isdigit((unsigned char)text[j]) && digits < 3) {
                val = val * 10 + (text[j] - '0');
                j++;
                digits++;
            }
            if (digits == 0 || val > 255) { ok = false; break; }
            octets[o] = val;
        }

        if (ok) {
            bool before_ok = (i == 0) ||
                !(isdigit((unsigned char)text[i - 1]) || text[i - 1] == '.');
            bool after_ok = (j >= text.size()) ||
                !(isdigit((unsigned char)text[j]) || text[j] == '.');
            if (before_ok && after_ok) {
                char buf[32];
                snprintf(buf, sizeof(buf), "%d.%d.%d.%d",
                         octets[0], octets[1], octets[2], octets[3]);
                bool dup = false;
                for (size_t k = 0; k < out.size(); k++)
                    if (out[k] == buf) { dup = true; break; }
                if (!dup) out.push_back(buf);
            }
        }
        i = (j > i) ? j : i + 1;
    }
}

std::string ClipboardProtector::analyze_text(const std::string& text,
                                             const NetworkMonitor* nm,
                                             bool blacklist_enabled) {
    if (!nm) return "";

    std::vector<std::string> urls;
    extract_urls(text, urls);
    for (size_t i = 0; i < urls.size(); i++) {
        if (nm->check_url(urls[i]))
            return "phishing URL in clipboard: " + urls[i];
    }

    if (blacklist_enabled) {
        std::vector<std::string> ips;
        extract_ipv4(text, ips);
        for (size_t i = 0; i < ips.size(); i++) {
            if (nm->is_blacklisted_ip(ips[i]))
                return "blacklisted IP in clipboard: " + ips[i];
        }
    }
    return "";
}

void ClipboardProtector::feed_text(const std::string& text) {
    ClipboardEvent ev;
    ev.timestamp = get_timestamp();
    ev.length = text.size();

    std::string preview = text.substr(0, kClipboardPreviewMax);
    for (size_t i = 0; i < preview.size(); i++)
        if (preview[i] == '\r' || preview[i] == '\n' || preview[i] == '\t')
            preview[i] = ' ';
    ev.preview = preview;

    ev.flagged = false;
    if (app_state.clipboard_protector && net_) {
        std::string capped = (text.size() > kClipboardAnalyzeMax)
            ? text.substr(0, kClipboardAnalyzeMax) : text;
        std::string reason = analyze_text(capped, net_, app_state.enable_blacklist);
        if (!reason.empty()) {
            ev.flagged = true;
            ev.flag_reason = reason;
        }
    }

#ifdef _WIN32
    EnterCriticalSection((CRITICAL_SECTION*)events_mutex);
#endif
    recent_events.push_back(ev);
    if (recent_events.size() > kClipboardEventCap)
        recent_events.erase(recent_events.begin());
#ifdef _WIN32
    LeaveCriticalSection((CRITICAL_SECTION*)events_mutex);
#endif

    if (event_callback)
        event_callback(ev, callback_user_data);
}

#ifdef _WIN32

DWORD WINAPI ClipboardProtector::clipboard_thread_func(LPVOID param) {
    ClipboardProtector* self = (ClipboardProtector*)param;
    self->monitor_clipboard();
    return 0;
}

void ClipboardProtector::monitor_clipboard() {
    std::string last;
    bool have_last = false;

    while (running) {
        if (IsClipboardFormatAvailable(CF_TEXT)) {
            if (OpenClipboard(NULL)) {
                HANDLE hData = GetClipboardData(CF_TEXT);
                if (hData) {
                    char* text = (char*)GlobalLock(hData);
                    if (text) {
                        std::string cur(text);
                        if (!have_last || cur != last) {
                            last = cur;
                            have_last = true;
                            feed_text(cur);
                        }
                        GlobalUnlock(hData);
                    }
                }
                CloseClipboard();
            }
        }
        Sleep(500);
    }
}

bool ClipboardProtector::start() {
    if (running) return false;
    if (!app_state.clipboard_protector) {
        last_error_ = "Clipboard protector is disabled (Settings -> Protection)";
        return false;
    }
    last_error_.clear();
    running = true;
    stop_event = CreateEvent(NULL, TRUE, FALSE, NULL);
    monitor_thread = CreateThread(NULL, 0, clipboard_thread_func, this, 0, NULL);
    if (!monitor_thread) {
        running = false;
        if (stop_event) { CloseHandle(stop_event); stop_event = NULL; }
        return false;
    }
    return true;
}

bool ClipboardProtector::stop() {
    if (!running) return false;
    running = false;
    if (stop_event) {
        SetEvent(stop_event);
        WaitForSingleObject(monitor_thread, 2000);
        CloseHandle(monitor_thread);
        CloseHandle(stop_event);
        monitor_thread = NULL;
        stop_event = NULL;
    }
    return true;
}

#endif

bool ClipboardProtector::is_running() const {
    return running;
}
