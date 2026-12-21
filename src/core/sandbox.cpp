#include "sentinel/sandbox.h"
#include "sentinel/platform.h"
#include "sentinel/util.h"
#include "sentinel/logger.h"
#include "sentinel/compat.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <map>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#ifndef JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
#define JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE 0x00002000
#endif
#ifndef JOB_OBJECT_LIMIT_PROCESS_MEMORY
#define JOB_OBJECT_LIMIT_PROCESS_MEMORY 0x00000100
#endif
#else
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <signal.h>
#include <unistd.h>
#include <time.h>
#endif

/*
 * NOTE ON SECURITY: this is a user-mode behaviour sandbox, NOT a security
 * boundary.  See the banner comment in sentinel/sandbox.h.  Malware can escape
 * it; it exists to observe simple behaviour and to avoid launching the sample
 * in place.  It is never allowed to modify the original target.
 */

static const size_t MAX_SNAPSHOT_ENTRIES = 20000;
static const size_t MAX_REG_VALUES = 5000;
static const int    MAX_REG_DEPTH = 4;

/* ------------------------------------------------------------------ */
/* small platform helpers                                              */
/* ------------------------------------------------------------------ */

static unsigned long sb_now_ms() {
#ifdef _WIN32
    return (unsigned long)GetTickCount();
#else
    struct timeval tv;
    if (gettimeofday(&tv, NULL) != 0) return 0;
    return (unsigned long)((long long)tv.tv_sec * 1000LL + (long long)tv.tv_usec / 1000LL);
#endif
}

#ifndef _WIN32
static void sb_sleep_ms(unsigned long ms) {
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000);
    ts.tv_nsec = (long)((ms % 1000) * 1000000L);
    nanosleep(&ts, NULL);
}
#endif

static bool is_executable_path(const std::string& path) {
    std::string e = Platform::extension(path);   /* already lowercase */
    return e == ".exe" || e == ".dll" || e == ".scr" || e == ".com" ||
           e == ".pif" || e == ".bat" || e == ".cmd" || e == ".ps1" ||
           e == ".vbs" || e == ".vbe" || e == ".js"  || e == ".jse" ||
           e == ".jar" || e == ".lnk";
}

/* items in `after` that are not present (multiset-aware) in `before`, sorted+unique */
static std::vector<std::string> sb_set_added(const std::vector<std::string>& before,
                                             const std::vector<std::string>& after) {
    std::map<std::string, int> counts;
    for (size_t i = 0; i < before.size(); i++) counts[before[i]]++;
    std::vector<std::string> out;
    for (size_t i = 0; i < after.size(); i++) {
        std::map<std::string, int>::iterator it = counts.find(after[i]);
        if (it != counts.end() && it->second > 0) { it->second--; continue; }
        out.push_back(after[i]);
    }
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

static void sb_trim_slash(std::string& s) {
    while (s.size() > 1 && (s[s.size() - 1] == '/' || s[s.size() - 1] == '\\'))
        s.erase(s.size() - 1);
}

/*
 * Remove our own sandbox work tree.  Only called with the unique directory we
 * created below base_dir_.  Symlinks are unlinked, never followed, and the
 * walk is depth/entry bounded so a hostile sample that fills the tree cannot
 * turn cleanup into an unbounded operation.
 */
static void sb_remove_tree(const std::string& path, const std::string& root,
                           int depth, size_t& budget) {
    if (depth > 64 || budget == 0) return;
    if (!Platform::is_within(path, root)) return;

    if (Platform::is_symlink(path)) {
        Platform::delete_file(path);
        return;
    }
    if (Platform::is_dir(path)) {
        std::vector<std::string> items = Platform::list_dir(path);
        for (size_t i = 0; i < items.size() && budget > 0; i++) {
            sb_remove_tree(items[i], root, depth + 1, budget);
        }
#ifdef _WIN32
        RemoveDirectoryA(path.c_str());
#else
        rmdir(path.c_str());
#endif
        return;
    }
    if (Platform::is_file(path)) {
        Platform::delete_file(path);
        budget--;
    }
}

/* ------------------------------------------------------------------ */
/* process snapshot (best effort)                                      */
/* ------------------------------------------------------------------ */

static std::vector<std::string> snapshot_processes() {
    std::vector<std::string> out;

#ifdef _WIN32
    HANDLE h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (h == INVALID_HANDLE_VALUE) return out;
    PROCESSENTRY32 pe;
    ZeroMemory(&pe, sizeof(pe));
    pe.dwSize = sizeof(pe);
    if (Process32First(h, &pe)) {
        do {
            out.push_back(std::string(pe.szExeFile));
            if (out.size() >= MAX_SNAPSHOT_ENTRIES) break;
        } while (Process32Next(h, &pe));
    }
    CloseHandle(h);
#else
    std::vector<std::string> entries = Platform::list_dir("/proc");
    for (size_t i = 0; i < entries.size() && out.size() < MAX_SNAPSHOT_ENTRIES; i++) {
        std::string name = Platform::basename(entries[i]);
        if (name.empty() || name[0] < '0' || name[0] > '9') continue;
        std::string comm = Platform::join(entries[i], "comm");
        FILE* f = fopen(comm.c_str(), "r");
        if (!f) continue;
        char buf[256];
        if (fgets(buf, (int)sizeof(buf), f)) {
            std::string s(buf);
            while (!s.empty() && (s[s.size() - 1] == '\n' || s[s.size() - 1] == '\r' ||
                                  s[s.size() - 1] == ' '))
                s.erase(s.size() - 1);
            if (!s.empty()) out.push_back(s);
        }
        fclose(f);
    }
#endif
    return out;
}

/* ------------------------------------------------------------------ */
/* registry snapshot (Windows only)                                    */
/* ------------------------------------------------------------------ */

#ifdef _WIN32
static void reg_walk(HKEY root, const std::string& sub, const std::string& label,
                     int depth, std::vector<std::string>& out) {
    if (depth > MAX_REG_DEPTH || out.size() >= MAX_REG_VALUES) return;

    HKEY hk;
    if (RegOpenKeyExA(root, sub.c_str(), 0, KEY_READ, &hk) != ERROR_SUCCESS) return;

    /* values on this key */
    DWORD idx = 0;
    for (;;) {
        if (out.size() >= MAX_REG_VALUES) break;
        char vname[512];
        DWORD vlen = (DWORD)sizeof(vname);
        LONG rc = RegEnumValueA(hk, idx, vname, &vlen, NULL, NULL, NULL, NULL);
        if (rc != ERROR_SUCCESS) break;
        out.push_back(label + "\\" + sub + "\\" + std::string(vname, vlen));
        idx++;
    }

    /* subkeys */
    idx = 0;
    for (;;) {
        if (out.size() >= MAX_REG_VALUES) break;
        char kname[512];
        DWORD klen = (DWORD)sizeof(kname);
        LONG rc = RegEnumKeyExA(hk, idx, kname, &klen, NULL, NULL, NULL, NULL);
        if (rc != ERROR_SUCCESS) break;
        reg_walk(root, sub + "\\" + std::string(kname, klen), label, depth + 1, out);
        idx++;
    }

    RegCloseKey(hk);
}
#endif

static std::vector<std::string> snapshot_registry() {
    std::vector<std::string> out;
#ifdef _WIN32
    reg_walk(HKEY_CURRENT_USER, "Software", "HKCU", 0, out);
    reg_walk(HKEY_LOCAL_MACHINE, "Software", "HKLM", 0, out);
#endif
    return out;
}

/* ------------------------------------------------------------------ */
/* filesystem snapshot helpers                                         */
/* ------------------------------------------------------------------ */

static void collect_dir(const std::string& dir, Sandbox::Snapshot& s,
                        std::map<std::string, bool>& seen) {
    if (dir.empty() || !Platform::is_dir(dir)) return;
    std::vector<std::string> files = Platform::list_dir_recursive(dir);
    for (size_t i = 0; i < files.size(); i++) {
        if (s.files.size() >= MAX_SNAPSHOT_ENTRIES) break;
        if (seen.find(files[i]) != seen.end()) continue;
        seen[files[i]] = true;
        s.files.push_back(files[i]);
        s.sizes.push_back(Platform::file_size(files[i]));
    }
}

/* ------------------------------------------------------------------ */
/* Sandbox                                                             */
/* ------------------------------------------------------------------ */

Sandbox::Sandbox()
    : timeout_ms_(5000), dry_run_(true) {}

Sandbox::~Sandbox() {}

bool Sandbox::is_supported() const {
#ifdef _WIN32
    /* Job objects + CreateProcess(CREATE_SUSPENDED) require an NT kernel. */
    return Platform::os().is_nt;
#else
    /* POSIX: fork/exec is assumed available. */
    return true;
#endif
}

void Sandbox::set_timeout_ms(int ms) { timeout_ms_ = (ms > 0) ? ms : 0; }
int Sandbox::timeout_ms() const { return timeout_ms_; }
void Sandbox::set_dry_run(bool on) { dry_run_ = on; }
bool Sandbox::dry_run() const { return dry_run_; }
void Sandbox::set_watch_dirs(const std::vector<std::string>& dirs) { watch_dirs_ = dirs; }

bool Sandbox::init(const std::string& base_dir) {
    if (base_dir.empty()) {
        SLOG_WARN("Sandbox::init: empty base dir");
        return false;
    }
    base_dir_ = base_dir;
    sb_trim_slash(base_dir_);

    /* Never let the sandbox live inside an OS/user area that must not be
       written to (Windows dir, Program Files, system Unix trees, $HOME).
       The OS temp area is explicitly permitted: it is where the default
       sandbox lives, including the XP per-user temp directory. */
    bool under_temp = Platform::is_within(base_dir_, Platform::temp_dir());
    if (!under_temp && Platform::is_sensitive_path(base_dir_)) {
        SLOG_WARN("Sandbox::init: refusing sensitive base dir " + base_dir_);
        base_dir_.clear();
        return false;
    }

    if (!is_supported()) {
        /* Safe no-op: remember the area for snapshot diffing only. */
        return true;
    }
    if (!Platform::make_dir(base_dir_)) {
        SLOG_WARN("Sandbox::init: cannot create " + base_dir_);
        return false;
    }
    return true;
}

Sandbox::Snapshot Sandbox::snapshot(const std::string& dir) {
    Snapshot s;
    std::map<std::string, bool> seen;
    collect_dir(dir, s, seen);
    return s;
}

std::vector<std::string> Sandbox::diff_paths(const Snapshot& before, const Snapshot& after,
                                             const std::string& mode) {
    std::vector<std::string> out;
    std::map<std::string, long long> b, a;

    for (size_t i = 0; i < before.files.size(); i++)
        b[before.files[i]] = (i < before.sizes.size()) ? before.sizes[i] : 0;
    for (size_t i = 0; i < after.files.size(); i++)
        a[after.files[i]] = (i < after.sizes.size()) ? after.sizes[i] : 0;

    if (mode == "created") {
        for (std::map<std::string, long long>::const_iterator it = a.begin(); it != a.end(); ++it)
            if (b.find(it->first) == b.end()) out.push_back(it->first);
    } else if (mode == "deleted") {
        for (std::map<std::string, long long>::const_iterator it = b.begin(); it != b.end(); ++it)
            if (a.find(it->first) == a.end()) out.push_back(it->first);
    } else if (mode == "modified") {
        for (std::map<std::string, long long>::const_iterator it = a.begin(); it != a.end(); ++it) {
            std::map<std::string, long long>::const_iterator old = b.find(it->first);
            if (old != b.end() && old->second != it->second) out.push_back(it->first);
        }
    }

    std::sort(out.begin(), out.end());
    return out;
}

void Sandbox::score_report(SandboxReport& r) const {
    int score = 0;

    /* +30 for any created executable */
    for (size_t i = 0; i < r.files_created.size(); i++) {
        if (is_executable_path(r.files_created[i])) { score += 30; break; }
    }

    /* +20 for any modified system/temp path (excluding our own sandbox dir) */
    std::string ltmp = Str::lower(Platform::temp_dir());
    std::string lbase = Str::lower(base_dir_);
    for (size_t i = 0; i < r.files_modified.size(); i++) {
        std::string lp = Str::lower(r.files_modified[i]);
        bool under_tmp = !ltmp.empty() && lp.find(ltmp) == 0;
        bool under_base = !lbase.empty() && lp.find(lbase) == 0;
        if ((under_tmp && !under_base) ||
            lp.find("\\windows\\system") != std::string::npos ||
            lp.find("\\system32") != std::string::npos) {
            score += 20;
            break;
        }
    }

    /* +25 for registry persistence locations */
    for (size_t i = 0; i < r.registry_writes.size(); i++) {
        std::string lr = Str::lower(r.registry_writes[i]);
        if (lr.find("\\run") != std::string::npos ||
            lr.find("runonce") != std::string::npos ||
            lr.find("service") != std::string::npos) {
            score += 25;
            break;
        }
    }

    /* +10 per spawned process */
    score += (int)r.processes_spawned.size() * 10;

    if (score > 100) score = 100;
    if (score < 0) score = 0;
    r.risk_score = score;

    if (score < 20) r.verdict = "clean";
    else if (score < 60) r.verdict = "suspicious";
    else r.verdict = "malicious";
}

SandboxReport Sandbox::run(const std::string& filepath, int timeout_ms) {
    SandboxReport r;
    r.filepath = filepath;
    r.executed = false;
    r.timed_out = false;
    r.exit_code = -1;
    r.duration_ms = 0;
    r.risk_score = 0;
    r.verdict = "clean";

    int tmo = (timeout_ms > 0) ? timeout_ms : timeout_ms_;
    if (tmo <= 0) tmo = 5000;

    if (Platform::is_symlink(filepath)) {
        r.error = "refusing to sandbox a symlink";
        r.verdict = "error";
        SandboxEvent e; e.type = "error"; e.path = filepath; e.detail = r.error;
        r.events.push_back(e);
        return r;
    }
    if (!Platform::exists(filepath) || !Platform::is_file(filepath)) {
        r.error = "target file not found (or not a regular file)";
        r.verdict = "error";
        SandboxEvent e; e.type = "error"; e.path = filepath; e.detail = r.error;
        r.events.push_back(e);
        return r;
    }

    if (base_dir_.empty()) {
        base_dir_ = Platform::join(Platform::temp_dir(), "sentinelxp_sandbox");
        sb_trim_slash(base_dir_);
        Platform::make_dir(base_dir_);
    }

    bool supported = is_supported();
    bool do_launch = supported && !dry_run_;

    /* The original is NEVER executed in place.  Only when we are actually
       going to launch do we copy the target into a fresh, unique working dir.
       Dry-run touches no files at all. */
    std::string work;
    std::string target_copy;
    if (do_launch) {
        for (int attempt = 0; attempt < 16; attempt++) {
            work = Platform::join(base_dir_,
                                  "work-" + Str::random_hex(8));
            if (!Platform::exists(work) && Platform::make_dir(work)) break;
            work.clear();
        }
        if (work.empty()) {
            r.error = "failed to create unique sandbox work dir";
            r.verdict = "error";
            SandboxEvent e; e.type = "error"; e.path = filepath; e.detail = r.error;
            r.events.push_back(e);
            return r;
        }

        target_copy = Platform::join(work, Platform::basename(filepath));
        if (!Platform::copy_file(filepath, target_copy)) {
            r.error = "failed to copy target into sandbox";
            r.verdict = "error";
            SandboxEvent e; e.type = "error"; e.path = filepath; e.detail = r.error;
            r.events.push_back(e);
            size_t budget = 50000;
            sb_remove_tree(work, base_dir_, 0, budget);
            return r;
        }

#ifndef _WIN32
        /* Make the copy runnable; copy_file only copies contents. */
        chmod(target_copy.c_str(), 0755);
#endif
    }

    /* Build the watch-dir list: sandbox base + temp dir + user dirs. */
    std::vector<std::string> dirs;
    dirs.push_back(base_dir_);
    dirs.push_back(Platform::temp_dir());
    for (size_t i = 0; i < watch_dirs_.size(); i++) dirs.push_back(watch_dirs_[i]);
    for (size_t i = 0; i < dirs.size(); i++) sb_trim_slash(dirs[i]);

    /* Take the "before" state. */
    Snapshot before;
    std::map<std::string, bool> seen;
    for (size_t i = 0; i < dirs.size(); i++) collect_dir(dirs[i], before, seen);
    std::vector<std::string> reg_before = snapshot_registry();
    std::vector<std::string> proc_before = snapshot_processes();

    if (!supported) {
        r.verdict = "unsupported";
        SandboxEvent e;
        e.type = "error";
        e.path = filepath;
        e.detail = "active execution unsupported on this platform";
        r.events.push_back(e);
    } else if (dry_run_) {
        SandboxEvent e;
        e.type = "process";
        e.path = filepath;
        e.detail = "dry run: not launched";
        r.events.push_back(e);
    }

    if (do_launch) {
        unsigned long start = sb_now_ms();

#ifdef _WIN32
        STARTUPINFOA si;
        ZeroMemory(&si, sizeof(si));
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi;
        ZeroMemory(&pi, sizeof(pi));

        std::string cmd = "\"" + target_copy + "\"";
        std::vector<char> cmdline(cmd.begin(), cmd.end());
        cmdline.push_back('\0');

        BOOL ok = CreateProcessA(NULL, &cmdline[0], NULL, NULL, FALSE,
                                 CREATE_SUSPENDED, NULL, work.c_str(), &si, &pi);
        if (!ok) {
            r.error = "CreateProcess failed";
            r.verdict = "error";
            SandboxEvent e; e.type = "error"; e.path = filepath; e.detail = r.error;
            r.events.push_back(e);
            return r;
        }

        HANDLE job = CreateJobObjectA(NULL, NULL);
        if (job) {
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli;
            ZeroMemory(&jeli, sizeof(jeli));
            jeli.BasicLimitInformation.LimitFlags =
                JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_PROCESS_MEMORY;
            jeli.ProcessMemoryLimit = (SIZE_T)(256UL * 1024UL * 1024UL);
            SetInformationJobObject(job, JobObjectExtendedLimitInformation,
                                    &jeli, sizeof(jeli));
            AssignProcessToJobObject(job, pi.hProcess);
        }

        ResumeThread(pi.hThread);
        r.executed = true;

        DWORD w = WaitForSingleObject(pi.hProcess, (DWORD)tmo);
        r.duration_ms = sb_now_ms() - start;

        if (w == WAIT_TIMEOUT) {
            r.timed_out = true;
            r.exit_code = -1;
            if (job) TerminateJobObject(job, (UINT)1);
            TerminateProcess(pi.hProcess, (UINT)1);
            SandboxEvent e; e.type = "error"; e.path = filepath; e.detail = "timed out";
            r.events.push_back(e);
        } else {
            DWORD code = 0;
            if (GetExitCodeProcess(pi.hProcess, &code)) r.exit_code = (int)code;
        }

        if (job) CloseHandle(job);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
#else
        pid_t pid = fork();
        if (pid < 0) {
            r.error = "fork failed";
            r.verdict = "error";
            SandboxEvent e; e.type = "error"; e.path = filepath; e.detail = r.error;
            r.events.push_back(e);
            return r;
        } else if (pid == 0) {
            /* child: work only inside the sandbox dir, then exec the copy */
            if (chdir(work.c_str()) != 0) _exit(127);
            execl(target_copy.c_str(), Platform::basename(target_copy).c_str(), (char*)NULL);
            _exit(127);
        } else {
            r.executed = true;
            int status = 0;
            bool finished = false;
            bool timed_out = false;
            for (;;) {
                pid_t w = waitpid(pid, &status, WNOHANG);
                if (w == pid) { finished = true; break; }
                if (w < 0) { finished = true; break; }
                if (tmo > 0 && sb_now_ms() - start >= (unsigned long)tmo) { timed_out = true; break; }
                sb_sleep_ms(5);
            }

            if (timed_out) {
                kill(pid, SIGKILL);
                waitpid(pid, &status, 0);
                r.timed_out = true;
                r.exit_code = -1;
                SandboxEvent e; e.type = "error"; e.path = filepath; e.detail = "timed out";
                r.events.push_back(e);
            } else if (finished) {
                if (WIFEXITED(status)) r.exit_code = WEXITSTATUS(status);
                else if (WIFSIGNALED(status)) r.exit_code = 128 + WTERMSIG(status);
                else r.exit_code = -1;
            }
            r.duration_ms = sb_now_ms() - start;
        }
#endif
    }

    /* Take the "after" state and diff. */
    Snapshot after;
    std::map<std::string, bool> seen2;
    for (size_t i = 0; i < dirs.size(); i++) collect_dir(dirs[i], after, seen2);

    r.files_created = diff_paths(before, after, "created");
    r.files_modified = diff_paths(before, after, "modified");
    r.files_deleted = diff_paths(before, after, "deleted");

    std::vector<std::string> reg_after = snapshot_registry();
    r.registry_writes = sb_set_added(reg_before, reg_after);

    std::vector<std::string> proc_after = snapshot_processes();
    r.processes_spawned = sb_set_added(proc_before, proc_after);

    for (size_t i = 0; i < r.files_created.size(); i++) {
        SandboxEvent e;
        e.type = "file_created";
        e.path = r.files_created[i];
        e.detail = std::string("size=") + Str::itoa((long)Platform::file_size(e.path));
        r.events.push_back(e);
    }
    for (size_t i = 0; i < r.files_modified.size(); i++) {
        SandboxEvent e;
        e.type = "file_modified";
        e.path = r.files_modified[i];
        r.events.push_back(e);
    }
    for (size_t i = 0; i < r.files_deleted.size(); i++) {
        SandboxEvent e;
        e.type = "file_deleted";
        e.path = r.files_deleted[i];
        r.events.push_back(e);
    }
    for (size_t i = 0; i < r.registry_writes.size(); i++) {
        SandboxEvent e;
        e.type = "registry_write";
        e.path = r.registry_writes[i];
        r.events.push_back(e);
    }
    for (size_t i = 0; i < r.processes_spawned.size(); i++) {
        SandboxEvent e;
        e.type = "process";
        e.path = r.processes_spawned[i];
        r.events.push_back(e);
    }

    /* Score.  Unsupported keeps its verdict; everything else is scored. */
    score_report(r);
    if (!supported) r.verdict = "unsupported";

    /* Remove the copy and anything the sample dropped in our work dir.  The
       report above already captured the change set. */
    if (!work.empty() && !base_dir_.empty()) {
        size_t budget = 50000;
        sb_remove_tree(work, base_dir_, 0, budget);
    }

    SLOG_INFO("Sandbox: " + filepath + " -> " + r.verdict +
              " (score " + Str::itoa(r.risk_score) + ")");

    return r;
}
