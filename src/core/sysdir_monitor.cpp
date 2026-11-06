#include "sentinel/sysdir_monitor.h"
#include "sentinel/platform.h"
#include "sentinel/util.h"
#include "sentinel/logger.h"
#include "sentinel/compat.h"

#include <ctime>
#include <cstring>
#include <cstdio>
#include <algorithm>

#ifdef _WIN32
#include <tlhelp32.h>
#else
#include <unistd.h>
#include <time.h>
#include <sys/stat.h>
#endif

/* ------------------------------------------------------------------ */
/* utilities                                                           */
/* ------------------------------------------------------------------ */

static const int kScanEntryCap = 20000;   /* POSIX snapshot entries per scan */
static const int kScanDepthCap = 20;      /* guard against pathological trees */

/* ------------------------------------------------------------------ */
/* lifecycle                                                           */
/* ------------------------------------------------------------------ */

SysDirMonitor::SysDirMonitor()
    : cfg_(),
      running_(false),
      watch_dirs_()
#ifdef _WIN32
      , thread_(NULL), sweep_thread_(NULL), stop_event_(NULL),
        dir_handles_(), seen_processes_()
#else
      , thread_(0), stop_flag_(false), snapshot_(), baseline_ready_(false)
#endif
      , mutex_(NULL), queue_(), callback_(NULL), callback_user_(NULL)
{
#ifdef _WIN32
    CRITICAL_SECTION* cs = new CRITICAL_SECTION;
    InitializeCriticalSection(cs);
    mutex_ = cs;
#else
    pthread_mutex_t* m = new pthread_mutex_t;
    pthread_mutex_init(m, NULL);
    mutex_ = m;
#endif
}

SysDirMonitor::~SysDirMonitor() {
    stop();
#ifdef _WIN32
    CRITICAL_SECTION* cs = (CRITICAL_SECTION*)mutex_;
    if (cs) { DeleteCriticalSection(cs); delete cs; }
#else
    pthread_mutex_t* m = (pthread_mutex_t*)mutex_;
    if (m) { pthread_mutex_destroy(m); delete m; }
#endif
    mutex_ = NULL;
}

void SysDirMonitor::lock() const {
#ifdef _WIN32
    if (mutex_) EnterCriticalSection((CRITICAL_SECTION*)mutex_);
#else
    if (mutex_) pthread_mutex_lock((pthread_mutex_t*)mutex_);
#endif
}

void SysDirMonitor::unlock() const {
#ifdef _WIN32
    if (mutex_) LeaveCriticalSection((CRITICAL_SECTION*)mutex_);
#else
    if (mutex_) pthread_mutex_unlock((pthread_mutex_t*)mutex_);
#endif
}

/* ------------------------------------------------------------------ */
/* default system dirs                                                 */
/* ------------------------------------------------------------------ */

std::vector<std::string> SysDirMonitor::default_system_dirs() {
    std::vector<std::string> candidates;
#ifdef _WIN32
    std::string windir = Platform::expand_env("%WINDIR%");
    if (windir != "%WINDIR%" && !windir.empty()) {
        candidates.push_back(Platform::join(windir, "system32"));
        candidates.push_back(Platform::join(windir, "system32\\drivers"));
        candidates.push_back(Platform::join(windir, "system32\\config"));
    }
    std::string sr = Platform::expand_env("%SystemRoot%");
    if (sr != "%SystemRoot%" && !sr.empty())
        candidates.push_back(sr);
    std::string pf = Platform::expand_env("%ProgramFiles%");
    if (pf != "%ProgramFiles%" && !pf.empty())
        candidates.push_back(pf);
#else
    candidates.push_back("/usr/bin");
    candidates.push_back("/bin");
    candidates.push_back("/sbin");
    candidates.push_back("/usr/sbin");
    candidates.push_back("/usr/lib");
#endif

    std::vector<std::string> out;
    for (size_t i = 0; i < candidates.size(); i++) {
        if (Platform::is_dir(candidates[i]))
            out.push_back(candidates[i]);
    }
    return out;
}

/* ------------------------------------------------------------------ */
/* start / stop                                                        */
/* ------------------------------------------------------------------ */

bool SysDirMonitor::start(const SysDirMonitorConfig& cfg) {
    if (running_) return false;

    std::vector<std::string> dirs;
    dirs.insert(dirs.end(), cfg.extra_dirs.begin(), cfg.extra_dirs.end());
    std::vector<std::string> def = default_system_dirs();
    dirs.insert(dirs.end(), def.begin(), def.end());

    /* Keep only existing dirs, normalize trailing separators, dedupe. */
    std::map<std::string, bool> seen;
    watch_dirs_.clear();
    for (size_t i = 0; i < dirs.size(); i++) {
        std::string d = dirs[i];
        while (d.size() > 1 && (d[d.size() - 1] == '/' || d[d.size() - 1] == '\\'))
            d.erase(d.size() - 1);
        if (d.empty() || !Platform::is_dir(d)) continue;
        std::string key = Str::lower(d);
        if (seen.find(key) != seen.end()) continue;
        seen[key] = true;
        watch_dirs_.push_back(d);
    }
    if (watch_dirs_.empty()) return false;

    cfg_ = cfg;
    lock();
    queue_.clear();
    unlock();

    running_ = true;

#ifdef _WIN32
    stop_event_ = CreateEvent(NULL, TRUE, FALSE, NULL);
    if (!stop_event_) { running_ = false; watch_dirs_.clear(); return false; }

    dir_handles_.clear();
    for (size_t i = 0; i < watch_dirs_.size(); i++) {
        HANDLE h = CreateFileA(
            watch_dirs_[i].c_str(), FILE_LIST_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            dir_handles_.push_back(h);
        } else {
            dir_handles_.push_back(NULL);
            SLOG_WARN("sysdir_monitor: cannot open watch dir: " + watch_dirs_[i]);
        }
    }
    seen_processes_.clear();

    thread_ = CreateThread(NULL, 0, thread_func, this, 0, NULL);
    if (!thread_) {
        for (size_t i = 0; i < dir_handles_.size(); i++)
            if (dir_handles_[i]) CloseHandle(dir_handles_[i]);
        dir_handles_.clear();
        CloseHandle(stop_event_);
        stop_event_ = NULL;
        running_ = false;
        watch_dirs_.clear();
        return false;
    }

    /* Process sweep lives on its own thread so it fires even when the
     * watched directories are quiet and the RDCW reads block. */
    sweep_thread_ = CreateThread(NULL, 0, sweep_thread_func, this, 0, NULL);
    if (!sweep_thread_) sweep_thread_ = NULL;   /* best effort */
#else
    stop_flag_ = false;
    snapshot_.clear();
    baseline_ready_ = false;

    if (pthread_create(&thread_, NULL, thread_func, this) != 0) {
        running_ = false;
        watch_dirs_.clear();
        return false;
    }
#endif

    return true;
}

void SysDirMonitor::stop() {
    if (!running_) return;
    running_ = false;

#ifdef _WIN32
    if (stop_event_) SetEvent(stop_event_);
    /* Closing the handles aborts a blocking ReadDirectoryChangesW on XP
     * (CancelSynchronousIo is Vista+), which is exactly what we need to
     * wake the watcher thread. */
    for (size_t i = 0; i < dir_handles_.size(); i++)
        if (dir_handles_[i]) { CloseHandle(dir_handles_[i]); dir_handles_[i] = NULL; }
    dir_handles_.clear();

    if (thread_) {
        WaitForSingleObject(thread_, 5000);
        CloseHandle(thread_);
        thread_ = NULL;
    }
    if (sweep_thread_) {
        WaitForSingleObject(sweep_thread_, 8000);
        CloseHandle(sweep_thread_);
        sweep_thread_ = NULL;
    }
    if (stop_event_) { CloseHandle(stop_event_); stop_event_ = NULL; }
    seen_processes_.clear();
#else
    stop_flag_ = true;
    pthread_join(thread_, NULL);
    snapshot_.clear();
    baseline_ready_ = false;
#endif

    lock();
    queue_.clear();
    unlock();
}

bool SysDirMonitor::is_running() const {
    return running_;
}

/* ------------------------------------------------------------------ */
/* thread entry points                                                 */
/* ------------------------------------------------------------------ */

#ifdef _WIN32

DWORD WINAPI SysDirMonitor::thread_func(LPVOID param) {
    SysDirMonitor* self = (SysDirMonitor*)param;
    self->monitor_windows();
    return 0;
}

DWORD WINAPI SysDirMonitor::sweep_thread_func(LPVOID param) {
    SysDirMonitor* self = (SysDirMonitor*)param;
    while (self->running_) {
        DWORD r = WaitForSingleObject(self->stop_event_, 5000);
        if (r == WAIT_OBJECT_0) break;   /* stop requested */
        self->sweep_processes_windows();
    }
    return 0;
}

#else

void* SysDirMonitor::thread_func(void* param) {
    SysDirMonitor* self = (SysDirMonitor*)param;
    self->monitor_posix();
    return NULL;
}

#endif

/* ------------------------------------------------------------------ */
/* event queue                                                         */
/* ------------------------------------------------------------------ */

void SysDirMonitor::emit_event(const std::string& action, const std::string& path,
                               const std::string& process_name, int severity,
                               const std::string& detail) {
    SysDirEvent ev;
    ev.action = action;
    ev.path = path;
    ev.process_name = process_name;
    ev.timestamp = (long long)time(NULL);
    ev.severity = severity;
    ev.detail = detail;

    lock();
    queue_.push_back(ev);
    if (cfg_.max_events > 0 && (long long)queue_.size() > cfg_.max_events)
        queue_.erase(queue_.begin());
    unlock();

    if (callback_) callback_(ev, callback_user_);
}

std::vector<SysDirEvent> SysDirMonitor::take_events() {
    std::vector<SysDirEvent> out;
    lock();
    out.swap(queue_);
    unlock();
    return out;
}

int SysDirMonitor::pending_events() const {
    lock();
    int n = (int)queue_.size();
    unlock();
    return n;
}

void SysDirMonitor::set_callback(void (*cb)(const SysDirEvent&, void*), void* user) {
    callback_ = cb;
    callback_user_ = user;
}

/* ------------------------------------------------------------------ */
/* classification helpers (pure)                                       */
/* ------------------------------------------------------------------ */

bool SysDirMonitor::is_known_system_binary(const std::string& filename) {
    std::string lo = Str::lower(filename);

    static const char* whitelist[] = {
        /* libraries commonly seen in system32 */
        "kernel32.dll", "ntdll.dll", "user32.dll", "gdi32.dll",
        "advapi32.dll", "ws2_32.dll", "winsock.dll", "rpcrt4.dll",
        "ole32.dll", "oleaut32.dll", "shell32.dll", "shlwapi.dll",
        "msvcrt.dll", "crtdll.dll", "userenv.dll", "crypt32.dll",
        "winmm.dll", "setupapi.dll", "version.dll", "comctl32.dll",
        "comdlg32.dll", "netapi32.dll", "iphlpapi.dll", "wsock32.dll",
        "hid.dll", "wininet.dll",
        /* system executables */
        "csrss.exe", "winlogon.exe", "lsass.exe", "services.exe",
        "smss.exe", "svchost.exe", "wininit.exe", "lsm.exe",
        "spoolsv.exe", "wuauclt.exe", "rundll32.exe", "notepad.exe",
        "taskmgr.exe", "explorer.exe", "cmd.exe", "reg.exe",
        "winver.exe", "conhost.exe", "ctfmon.exe", "userinit.exe",
        "mobsync.exe", "dllhost.exe", "msiexec.exe"
    };
    size_t n = sizeof(whitelist) / sizeof(whitelist[0]);
    for (size_t i = 0; i < n; i++) {
        if (lo == whitelist[i]) return true;
    }
    /* *.sys = kernel driver; whitelisted by extension. */
    if (Str::ends_with(lo, ".sys")) return true;
    return false;
}

bool SysDirMonitor::is_inside_temp_dir(const std::string& path) {
    std::string lo = Str::lower(path);

    /* "\temp" followed by a separator or at end-of-string (Windows style). */
    size_t tp = lo.find("\\temp");
    if (tp != std::string::npos) {
        size_t after = tp + 5;
        if (after >= lo.size() || lo[after] == '\\') return true;
    }
    if (Str::contains(lo, "\\temporary internet files")) return true;

    std::string tdir = Str::lower(Platform::temp_dir());
    if (!tdir.empty() && Str::starts_with(lo, tdir)) return true;

    if (Str::starts_with(lo, "/tmp")) return true;
    if (Str::contains(lo, "/tmp/")) return true;

    return false;
}

bool SysDirMonitor::classify_new_file(const std::string& path, std::string& why,
                                      int& severity) {
    if (is_inside_temp_dir(path)) return false;

    static const char* benign_names[] = {
        "desktop.ini", "thumbs.db", "ntuser.dat", "ntuser.dat.log", "index.dat"
    };
    static const char* benign_exts[] = {
        ".log", ".tmp", ".dat", ".ini", ".txt", ".db", ".jpg", ".png", ".gif"
    };
    static const char* exec_exts[] = {
        ".exe", ".dll", ".sys", ".ocx", ".scr", ".bat", ".cmd",
        ".vbs", ".js", ".ps1", ".chm"
    };

    std::string base = Str::lower(Platform::basename(path));
    size_t i, n;

    n = sizeof(benign_names) / sizeof(benign_names[0]);
    for (i = 0; i < n; i++)
        if (base == benign_names[i]) return false;

    std::string ext = Platform::extension(path);   /* already lowercase */

    n = sizeof(benign_exts) / sizeof(benign_exts[0]);
    for (i = 0; i < n; i++)
        if (ext == benign_exts[i]) return false;

    n = sizeof(exec_exts) / sizeof(exec_exts[0]);
    for (i = 0; i < n; i++) {
        if (ext == exec_exts[i]) {
            why = "executable dropped into system directory";
            severity = 9;
            return true;
        }
    }

    if (!base.empty() && base[0] == '.') {
        why = "hidden file appeared in system directory";
        severity = 6;
        return true;
    }

    why = "unexpected new file in system directory";
    severity = 4;
    return true;
}

/* ------------------------------------------------------------------ */
/* path helpers                                                        */
/* ------------------------------------------------------------------ */

bool SysDirMonitor::in_watch_dirs(const std::string& path) const {
    std::string dir = Str::lower(Platform::dirname(path));
    for (size_t i = 0; i < watch_dirs_.size(); i++) {
        std::string d = Str::lower(watch_dirs_[i]);
        while (!d.empty() && (d[d.size() - 1] == '/' || d[d.size() - 1] == '\\'))
            d.erase(d.size() - 1);
        if (dir == d) return true;
        if (dir.size() > d.size() &&
            (dir[d.size()] == '/' || dir[d.size()] == '\\') &&
            Str::starts_with(dir, d))
            return true;   /* descendant of a watched dir */
    }
    return false;
}

void SysDirMonitor::handle_new_file(const std::string& fullpath) {
    if (cfg_.ignore_inside_temp && is_inside_temp_dir(fullpath)) return;

    std::string process_name;
#ifdef _WIN32
    if (cfg_.watch_processes)
        process_name = find_creating_process(fullpath);   /* best effort */
#endif

    std::string why;
    int sev = 0;
    if (classify_new_file(fullpath, why, sev)) {
        emit_event("system_new_file", fullpath, process_name, sev, why);
    } else {
        emit_event("system_new_file", fullpath, process_name, 3,
                   "new file in system directory");
    }
}

void SysDirMonitor::handle_modified_file(const std::string& fullpath) {
    if (cfg_.ignore_inside_temp && is_inside_temp_dir(fullpath)) return;
    emit_event("system_file_modified", fullpath, "", 5,
               "system file modified in system directory");
}

void SysDirMonitor::handle_deleted_file(const std::string& fullpath) {
    if (cfg_.ignore_inside_temp && is_inside_temp_dir(fullpath)) return;
    emit_event("system_file_deleted", fullpath, "", 6,
               "system file deleted from system directory");
}

/* ------------------------------------------------------------------ */
/* Windows branch: ReadDirectoryChangesW + Toolhelp32 process sweep    */
/* ------------------------------------------------------------------ */

#ifdef _WIN32

void SysDirMonitor::monitor_windows() {
    char buffer[65536];

    while (running_) {
        for (size_t i = 0; i < dir_handles_.size(); i++) {
            if (!running_) break;
            if (!dir_handles_[i]) continue;

            DWORD bytes = 0;
            BOOL ok = ReadDirectoryChangesW(
                dir_handles_[i], buffer, sizeof(buffer), TRUE,
                FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME |
                FILE_NOTIFY_CHANGE_LAST_WRITE,
                &bytes, NULL, NULL);
            if (!ok) {
                DWORD err = GetLastError();
                if (err == ERROR_NOTIFY_ENUM_DIR || err == ERROR_INVALID_PARAMETER) {
                    Sleep(100);     /* transient; keep polling */
                    continue;
                }
                /* handle closed (stop) or no longer valid: give up on it */
                break;
            }

            FILE_NOTIFY_INFORMATION* fni = (FILE_NOTIFY_INFORMATION*)buffer;
            while (true) {
                wchar_t wname[MAX_PATH];
                int nlen = (int)(fni->FileNameLength / sizeof(wchar_t));
                if (nlen >= MAX_PATH) nlen = MAX_PATH - 1;
                memcpy(wname, fni->FileName, (size_t)nlen * sizeof(wchar_t));
                wname[nlen] = L'\0';

                char aname[MAX_PATH];
                WideCharToMultiByte(CP_ACP, 0, wname, -1, aname, MAX_PATH, NULL, NULL);

                std::string full = Platform::join(watch_dirs_[i], aname);

                switch (fni->Action) {
                    case FILE_ACTION_ADDED:
                    case FILE_ACTION_RENAMED_NEW_NAME:
                        handle_new_file(full);
                        break;
                    case FILE_ACTION_MODIFIED:
                        handle_modified_file(full);
                        break;
                    case FILE_ACTION_REMOVED:
                    case FILE_ACTION_RENAMED_OLD_NAME:
                        handle_deleted_file(full);
                        break;
                    default:
                        break;
                }

                if (fni->NextEntryOffset == 0) break;
                fni = (FILE_NOTIFY_INFORMATION*)((char*)fni + fni->NextEntryOffset);
            }
        }
        DWORD r = WaitForSingleObject(stop_event_, 20);
        if (r == WAIT_OBJECT_0) break;   /* stop requested */
    }
}

std::string SysDirMonitor::find_creating_process(const std::string& fullpath) const {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return "";

    PROCESSENTRY32 pe;
    pe.dwSize = sizeof(pe);
    std::string result;

    if (Process32First(snap, &pe)) {
        do {
            HANDLE msnap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pe.th32ProcessID);
            if (msnap != INVALID_HANDLE_VALUE) {
                MODULEENTRY32 me;
                me.dwSize = sizeof(me);
                if (Module32First(msnap, &me) && Str::iequals(me.szExePath, fullpath)) {
                    result = pe.szExeFile;
                    CloseHandle(msnap);
                    break;
                }
                CloseHandle(msnap);
            }
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    return result;
}

void SysDirMonitor::sweep_processes_windows() {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;

    PROCESSENTRY32 pe;
    pe.dwSize = sizeof(pe);
    std::map<std::string, std::string> current_seen;

    if (Process32First(snap, &pe)) {
        do {
            std::string exe_path;
            HANDLE msnap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pe.th32ProcessID);
            if (msnap != INVALID_HANDLE_VALUE) {
                MODULEENTRY32 me;
                me.dwSize = sizeof(me);
                if (Module32First(msnap, &me)) exe_path = me.szExePath;
                CloseHandle(msnap);
            }
            if (exe_path.empty()) continue;
            if (!in_watch_dirs(exe_path)) continue;

            std::string base = Platform::basename(exe_path);
            if (is_known_system_binary(base)) continue;

            std::string key = Str::lower(exe_path);
            current_seen[key] = base;
            if (seen_processes_.find(key) == seen_processes_.end()) {
                seen_processes_[key] = base;
                emit_event("suspicious_process", exe_path, base, 7,
                           "process image resides in system directory");
            }
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);

    /* Prune processes no longer present so a re-appearance re-alerts. */
    std::map<std::string, std::string>::iterator it = seen_processes_.begin();
    while (it != seen_processes_.end()) {
        if (current_seen.find(it->first) == current_seen.end())
            seen_processes_.erase(it++);
        else
            ++it;
    }
}

#endif /* _WIN32 */

/* ------------------------------------------------------------------ */
/* POSIX branch: recursive polling snapshot                            */
/* ------------------------------------------------------------------ */

#ifndef _WIN32

bool SysDirMonitor::is_dir_nofollow(const std::string& path) const {
    struct stat st;
    /* lstat: symlinked directories are treated as files so that cyclic or
     * outward-pointing links cannot cause infinite/inflated recursion. */
    if (lstat(path.c_str(), &st) != 0) return false;
    return S_ISDIR(st.st_mode);
}

void SysDirMonitor::scan_dir(const std::string& dir, std::vector<std::string>& out,
                             int& budget, int depth) {
    if (budget <= 0) return;
    if (depth > kScanDepthCap) return;

    std::vector<std::string> items = Platform::list_dir(dir);
    std::vector<std::string> subdirs;

    for (size_t i = 0; i < items.size() && budget > 0; i++) {
        if (is_dir_nofollow(items[i]))
            subdirs.push_back(items[i]);
        else {
            out.push_back(items[i]);
            budget--;
        }
    }

    /* Visit subdirectories in a stable order. */
    std::sort(subdirs.begin(), subdirs.end());
    for (size_t i = 0; i < subdirs.size(); i++) {
        if (budget <= 0) break;
        scan_dir(subdirs[i], out, budget, depth + 1);
    }
}

void SysDirMonitor::monitor_posix() {
    while (running_ && !stop_flag_) {
        std::vector<std::string> files;
        if (!watch_dirs_.empty()) {
            int per_dir = kScanEntryCap / (int)watch_dirs_.size();
            if (per_dir < 64) per_dir = 64;
            for (size_t i = 0; i < watch_dirs_.size(); i++) {
                int budget = per_dir;
                scan_dir(watch_dirs_[i], files, budget, 0);
            }
        }
        while ((int)files.size() > kScanEntryCap) files.pop_back();

        std::map<std::string, std::pair<long long, long long> > current;
        for (size_t i = 0; i < files.size(); i++) {
            long long size = Platform::file_size(files[i]);
            long long mtime = Platform::file_mtime(files[i]);
            current[files[i]] = std::make_pair(size, mtime);
        }

        if (baseline_ready_) {
            /* New files. */
            std::map<std::string, std::pair<long long, long long> >::iterator it;
            for (it = current.begin(); it != current.end(); ++it) {
                if (snapshot_.find(it->first) == snapshot_.end())
                    handle_new_file(it->first);
            }
            /* Deleted / modified. */
            for (it = snapshot_.begin(); it != snapshot_.end(); ++it) {
                std::map<std::string, std::pair<long long, long long> >::iterator cur =
                    current.find(it->first);
                if (cur == current.end())
                    handle_deleted_file(it->first);
                else if (cur->second.first != it->second.first ||
                         cur->second.second != it->second.second)
                    handle_modified_file(it->first);
            }
        }

        snapshot_ = current;
        baseline_ready_ = true;

        int ms = cfg_.poll_interval_ms;
        if (ms < 10) ms = 10;
        struct timespec ts;
        ts.tv_sec = ms / 1000;
        ts.tv_nsec = (long)((ms % 1000) * 1000000L);
        nanosleep(&ts, NULL);
    }
}

#endif /* !_WIN32 */