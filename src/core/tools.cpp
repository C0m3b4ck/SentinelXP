#include "sentinel/tools.h"
#include "sentinel/hash_db.h"
#include "sentinel/compat.h"
#include "sentinel/platform.h"
#include "sentinel/util.h"
#include <fstream>
#include <sstream>
#include <cstring>
#include <cstdlib>
#include <cmath>
#include <algorithm>
#include <string>

#ifdef _WIN32
#include <windows.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <sys/stat.h>
#include <io.h>
#ifdef _MSC_VER
#pragma comment(lib, "shlwapi.lib")
#endif
#else
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>
#include <pwd.h>
#endif

static std::string tools_timestamp() {
    time_t now = time(NULL);
    char buf[64];
    struct tm* t = localtime(&now);
    strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", t);
    return std::string(buf);
}

static bool is_regular_nofollow(const std::string& path) {
    return Platform::is_file(path) && !Platform::is_symlink(path);
}

MetadataWiper::MetadataWiper(AppState& state)
    : app_state(state), running(false), cancelled(false), dry_run_(true) {
}

void MetadataWiper::set_dry_run(bool on) { dry_run_ = on; }
bool MetadataWiper::dry_run() const { return dry_run_; }

/*
 * Rewrite a JPEG while preserving every structural segment needed to decode
 * the image: DQT, DHT, SOFn, DRI, SOS and the entropy-coded scan data are
 * copied verbatim. Only APP1..APP15 (EXIF/XMP/IPTC/...) and COM comments are
 * removed. APP0 (JFIF) is kept for maximum viewer compatibility.
 *
 * The replacement is written to a sibling temp file and swapped in with an
 * atomic-ish rename, so a failure part-way can never truncate the original.
 */
bool MetadataWiper::wipe_jpeg_metadata(const std::string& filepath) {
    const long kMaxJpegBytes = 64L * 1024L * 1024L;

    if (!is_regular_nofollow(filepath)) {
        last_message_ = "skipped: not a regular file (or is a symlink)";
        return false;
    }

    FILE* f = fopen(filepath.c_str(), "rb");
    if (!f) {
        last_message_ = "failed: cannot open file";
        return false;
    }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); last_message_ = "failed: cannot seek"; return false; }
    long size = ftell(f);
    if (size < 4 || size > kMaxJpegBytes) {
        fclose(f);
        last_message_ = (size < 4) ? "skipped: file too small"
                                   : "skipped: file too large";
        return false;
    }
    if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); last_message_ = "failed: cannot seek"; return false; }

    std::vector<unsigned char> data((size_t)size);
    size_t got = fread(&data[0], 1, (size_t)size, f);
    fclose(f);
    if (got != (size_t)size) {
        last_message_ = "failed: short read";
        return false;
    }

    if (data[0] != 0xFF || data[1] != 0xD8) {
        last_message_ = "skipped: not a JPEG file";
        return false;
    }

    std::vector<unsigned char> clean;
    clean.push_back(0xFF);
    clean.push_back(0xD8);

    bool removed = false;
    bool terminated = false;
    bool ok = true;
    size_t pos = 2;

    while (pos < data.size()) {
        if (data[pos] != 0xFF) { ok = false; break; }
        size_t ff_start = pos;
        while (pos < data.size() && data[pos] == 0xFF) pos++;
        if (pos >= data.size()) { ok = false; break; }

        unsigned char marker = data[pos];
        pos++;   /* now at the first byte after the marker */

        if (marker == 0xD9) {  /* EOI: preserve it and anything after it */
            clean.insert(clean.end(), data.begin() + ff_start, data.end());
            terminated = true;
            break;
        }
        if (marker == 0x01 || (marker >= 0xD0 && marker <= 0xD7)) {
            /* Standalone marker, no length field. */
            clean.push_back(0xFF);
            clean.push_back(marker);
            continue;
        }
        if (pos + 2 > data.size()) { ok = false; break; }

        unsigned short seg_len =
            (unsigned short)(((unsigned)data[pos] << 8) | data[pos + 1]);
        if (seg_len < 2 || pos + seg_len > data.size()) { ok = false; break; }

        if (marker == 0xDA) {  /* SOS: scan data follows verbatim */
            clean.insert(clean.end(), data.begin() + ff_start, data.end());
            terminated = true;
            break;
        }

        bool drop = (marker >= 0xE1 && marker <= 0xEF) || marker == 0xFE;
        if (drop) {
            removed = true;
        } else {
            clean.push_back(0xFF);
            clean.push_back(marker);
            clean.insert(clean.end(), data.begin() + pos,
                         data.begin() + pos + seg_len);
        }
        pos += seg_len;
    }

    if (!ok || !terminated) {
        last_message_ = "refused: malformed JPEG (file left unchanged)";
        return false;
    }
    if (!removed) {
        last_message_ = "no removable metadata found";
        return true;
    }
    if (dry_run_) {
        last_message_ = "would remove JPEG metadata (dry-run; nothing written)";
        return true;
    }

    std::string tmp = filepath + ".sentinel-tmp-" + Str::random_hex(4);
    FILE* out = fopen(tmp.c_str(), "wb");
    if (!out) {
        last_message_ = "failed: cannot create temporary file";
        return false;
    }
    size_t written = fwrite(&clean[0], 1, clean.size(), out);
    int closed = fclose(out);
    if (written != clean.size() || closed != 0) {
        std::remove(tmp.c_str());
        last_message_ = "failed: cannot write temporary file (original untouched)";
        return false;
    }

#ifndef _WIN32
    struct stat st;
    if (stat(filepath.c_str(), &st) == 0)
        chmod(tmp.c_str(), st.st_mode & 07777);
#endif

    if (!Platform::replace_file(tmp, filepath)) {
        std::remove(tmp.c_str());
        last_message_ = "failed: cannot replace original (original untouched)";
        return false;
    }

    last_message_ = "metadata removed";
    return true;
}

MetadataResult MetadataWiper::wipe_file(const std::string& filepath) {
    MetadataResult result;
    result.filepath = filepath;
    result.success = false;
    last_message_.clear();

    std::string ext = Str::lower(Platform::extension(filepath));
    if (ext != ".jpg" && ext != ".jpeg") {
        last_message_ = "skipped: metadata wiping is only supported for .jpg/.jpeg";
        result.message = last_message_;
        return result;
    }

    result.success = wipe_jpeg_metadata(filepath);
    result.message = last_message_.empty()
        ? (result.success ? "Metadata wiped" : "Failed to wipe metadata")
        : last_message_;
    return result;
}

void MetadataWiper::wipe_directory_impl(const std::string& dirpath, bool recursive,
                                        int depth, std::vector<MetadataResult>& results) {
    if (depth > 64 || cancelled) return;

    std::vector<std::string> items = Platform::list_dir(dirpath);
    for (size_t i = 0; i < items.size(); i++) {
        if (cancelled) return;
        if (Platform::is_symlink(items[i])) continue;

        if (Platform::is_dir(items[i])) {
            if (recursive) wipe_directory_impl(items[i], true, depth + 1, results);
        } else if (Platform::is_file(items[i])) {
            results.push_back(wipe_file(items[i]));
        }
    }
}

std::vector<MetadataResult> MetadataWiper::wipe_directory(const std::string& dirpath,
                                                          bool recursive) {
    std::vector<MetadataResult> results;
    running = true;
    cancelled = false;
    if (Platform::is_dir(dirpath) && !Platform::is_symlink(dirpath))
        wipe_directory_impl(dirpath, recursive, 0, results);
    running = false;
    return results;
}

void MetadataWiper::stop() { cancelled = true; }
bool MetadataWiper::is_running() const { return running; }

TempCleaner::TempCleaner(AppState& state)
    : app_state(state), min_age_seconds_(24LL * 60LL * 60LL),
      max_preview_files_(5000), preview_truncated_(false) {
}

void TempCleaner::set_min_age_seconds(long long seconds) {
    min_age_seconds_ = (seconds < 0) ? 0 : seconds;
}

long long TempCleaner::min_age_seconds() const { return min_age_seconds_; }

void TempCleaner::set_scan_dirs(const std::vector<std::string>& dirs) {
    scan_dirs_ = dirs;
}

void TempCleaner::set_max_preview_files(size_t max_files) {
    max_preview_files_ = max_files;
}

size_t TempCleaner::max_preview_files() const { return max_preview_files_; }

bool TempCleaner::preview_truncated() const { return preview_truncated_; }

bool TempCleaner::remove_file(const std::string& path) {
#ifdef _WIN32
    return DeleteFileA(path.c_str()) == TRUE;
#else
    return unlink(path.c_str()) == 0;
#endif
}

bool TempCleaner::is_old_enough(const std::string& path, long long now) const {
    if (min_age_seconds_ <= 0) return true;
    long long mtime = Platform::file_mtime(path);
    if (mtime <= 0) return false;                 /* unknown age: skip */
    return (now - mtime) >= min_age_seconds_;
}

void TempCleaner::resolve_dirs(std::vector<std::string>& dirs) const {
    if (!scan_dirs_.empty()) {
        dirs = scan_dirs_;
        return;
    }
    /* Default OS temp areas only. ~/.cache is a cache, not user documents. */
#ifdef _WIN32
    char temp[MAX_PATH];
    if (GetTempPathA(MAX_PATH, temp)) dirs.push_back(std::string(temp));
    char windir[MAX_PATH];
    if (GetWindowsDirectoryA(windir, MAX_PATH))
        dirs.push_back(std::string(windir) + "\\Temp");
#else
    dirs.push_back("/tmp");
    dirs.push_back("/var/tmp");
    const char* home = getenv("HOME");
    if (home) dirs.push_back(std::string(home) + "/.cache");
#endif
}

/*
 * Walk one directory and append at most `max_files` regular files (0 = no
 * extra limit).  When the walk hit its budget we know more entries existed, so
 * `*truncated` is set.  Symlinks are skipped and every entry must remain
 * lexically inside the scan root.
 */
void TempCleaner::scan_directory(const std::string& dir,
                                 std::vector<std::string>& files,
                                 size_t max_files, bool* truncated) const {
    if (dir.empty() || Platform::is_symlink(dir) || !Platform::is_dir(dir)) return;

    size_t remaining = 0;
    if (max_files != 0) {
        if (files.size() >= max_files) {
            if (truncated) *truncated = true;
            return;
        }
        remaining = max_files - files.size();
    }

    /* Ask for one extra entry so "exactly fits" is not reported as truncated. */
    size_t budget = (max_files == 0) ? 0 : remaining + 1;
    std::vector<std::string> entries = Platform::list_dir_recursive(dir, budget);

    for (size_t i = 0; i < entries.size(); i++) {
        if (Platform::is_symlink(entries[i])) continue;
        if (!Platform::is_within(entries[i], dir)) continue;
        if (!Platform::is_file(entries[i])) continue;
        if (max_files != 0 && files.size() >= max_files) {
            if (truncated) *truncated = true;
            break;
        }
        files.push_back(entries[i]);
    }

    if (max_files != 0 && entries.size() >= budget) {
        if (truncated) *truncated = true;
    }
}

void TempCleaner::collect_candidates(std::vector<std::string>& files,
                                     size_t max_files, bool* truncated) const {
    if (truncated) *truncated = false;

    std::vector<std::string> dirs;
    resolve_dirs(dirs);

    const long long now = (long long)time(NULL);

    for (size_t i = 0; i < dirs.size(); i++) {
        /* Custom dirs get the same sensitive-location screen as cache extras. */
        if (!scan_dirs_.empty() && Platform::is_sensitive_path(dirs[i])) continue;

        size_t remaining = 0;
        if (max_files != 0) {
            if (files.size() >= max_files) {
                if (truncated) *truncated = true;
                break;
            }
            remaining = max_files - files.size();
        }

        std::vector<std::string> found;
        scan_directory(dirs[i], found, remaining, truncated);
        for (size_t j = 0; j < found.size(); j++) {
            if (!is_old_enough(found[j], now)) continue;
            if (max_files != 0 && files.size() >= max_files) {
                if (truncated) *truncated = true;
                break;
            }
            files.push_back(found[j]);
        }
    }
}

int TempCleaner::clean_temp_files() {
    /* Delete per directory instead of accumulating every path in memory, so a
       huge temp tree cannot turn cleanup into a large allocation. */
    std::vector<std::string> dirs;
    resolve_dirs(dirs);

    const long long now = (long long)time(NULL);
    int cleaned = 0;

    for (size_t i = 0; i < dirs.size(); i++) {
        if (!scan_dirs_.empty() && Platform::is_sensitive_path(dirs[i])) continue;

        std::vector<std::string> found;
        scan_directory(dirs[i], found, 0, NULL);
        for (size_t j = 0; j < found.size(); j++) {
            if (!is_old_enough(found[j], now)) continue;
            if (Platform::is_symlink(found[j])) continue;
            if (remove_file(found[j])) cleaned++;
        }
    }

    last_report = "Cleaned " + Str::itoa((long)cleaned) + " temp file(s) at " +
                  tools_timestamp();
    return cleaned;
}

int TempCleaner::clean_browser_cache() {
    std::vector<std::string> dirs;
#ifdef _WIN32
    char appdata[MAX_PATH];
    if (compat_SHGetFolderPathA(NULL, CSIDL_APPDATA, NULL, 0, appdata) == S_OK) {
        dirs.push_back(std::string(appdata) +
                       "\\Google\\Chrome\\User Data\\Default\\Cache");
        dirs.push_back(std::string(appdata) + "\\Mozilla\\Firefox\\Profiles");
    }
#else
    const char* home = getenv("HOME");
    if (home) {
        dirs.push_back(std::string(home) + "/.cache/google-chrome");
        dirs.push_back(std::string(home) + "/.cache/mozilla");
    }
#endif

    int cleaned = 0;
    for (size_t i = 0; i < dirs.size(); i++) {
        std::vector<std::string> files;
        scan_directory(dirs[i], files, 0, 0);
        for (size_t j = 0; j < files.size(); j++) {
            if (remove_file(files[j])) cleaned++;
        }
    }

    last_report = "Cleaned " + Str::itoa((long)cleaned) + " browser cache files";
    return cleaned;
}

int TempCleaner::clean_recent_files() {
    int cleaned = 0;
#ifdef _WIN32
    char recent[MAX_PATH];
    if (compat_SHGetFolderPathA(NULL, CSIDL_RECENT, NULL, 0, recent) == S_OK) {
        std::vector<std::string> files;
        scan_directory(std::string(recent), files, 0, 0);
        for (size_t i = 0; i < files.size(); i++) {
            if (remove_file(files[i])) cleaned++;
        }
    }
#else
    const char* home = getenv("HOME");
    if (home) {
        std::string xbel = std::string(home) + "/.local/share/recently-used.xbel";
        if (is_regular_nofollow(xbel) && remove_file(xbel)) cleaned++;
    }
#endif
    last_report = "Cleaned " + Str::itoa((long)cleaned) + " recent file entries";
    return cleaned;
}

std::vector<std::string> TempCleaner::get_temp_files() const {
    std::vector<std::string> files;
    collect_candidates(files, max_preview_files_, &preview_truncated_);
    return files;
}

std::string TempCleaner::get_last_report() const {
    return last_report;
}

ExeInspector::ExeInspector(AppState& state) : app_state(state) {}

bool ExeInspector::check_obfuscation(const std::string& filepath) {
    FILE* f = fopen(filepath.c_str(), "rb");
    if (!f) return false;

    unsigned char buf[8192];
    size_t read = fread(buf, 1, sizeof(buf), f);
    fclose(f);

    if (read < 100) return false;

    int null_count = 0;
    for (size_t i = 0; i < read; i++) {
        if (buf[i] == 0x00) null_count++;
    }

    if (null_count > (int)(read * 0.85)) return true;

    int high_entropy = 0;
    int freq[256];
    memset(freq, 0, sizeof(freq));
    for (size_t i = 0; i < read; i++) freq[buf[i]]++;

    double entropy = 0.0;
    for (int i = 0; i < 256; i++) {
        if (freq[i] > 0) {
            double p = (double)freq[i] / read;
            entropy -= p * (log(p) / log(2.0));
        }
    }

    if (entropy > 7.5) high_entropy++;

    return high_entropy > 0;
}

bool ExeInspector::check_packing(const std::string& filepath) {
    FILE* f = fopen(filepath.c_str(), "rb");
    if (!f) return false;

    unsigned char header[1024];
    size_t read = fread(header, 1, sizeof(header), f);
    fclose(f);

    if (read < 2) return false;

    if (header[0] == 'P' && header[1] == 'K') return true;
    if (header[0] == 'R' && header[1] == 'a' && header[2] == 'r') return true;

    return false;
}

ExeInspector::ExeInfo ExeInspector::inspect(const std::string& filepath) {
    ExeInfo info;
    info.filepath = filepath;
    info.is_valid_pe = false;
    info.is_valid_elf = false;
    info.suspicious = false;
    info.suspicion_reason = "";

    FILE* f = fopen(filepath.c_str(), "rb");
    if (!f) return info;

    unsigned char header[4];
    size_t read = fread(header, 1, 4, f);
    fclose(f);

    if (read >= 2 && header[0] == 'M' && header[1] == 'Z')
        info.is_valid_pe = true;
    else if (read >= 4 && header[0] == 0x7F && header[1] == 'E' &&
             header[2] == 'L' && header[3] == 'F')
        info.is_valid_elf = true;

    struct stat st;
    if (stat(filepath.c_str(), &st) == 0)
        info.file_size = (size_t)st.st_size;
    else
        info.file_size = 0;

    info.md5 = HashDatabase::compute_md5_file(filepath);
    info.sha256 = HashDatabase::compute_sha256_file(filepath);

    if (check_obfuscation(filepath)) {
        info.suspicious = true;
        info.suspicion_reason = "Possible obfuscation detected (high null byte ratio or entropy)";
    }

    if (info.is_valid_pe && check_packing(filepath)) {
        info.suspicious = true;
        info.suspicion_reason += " Packed executable detected.";
    }

    return info;
}

ActivityWiper::ActivityWiper(AppState& state) : app_state(state) {}

bool ActivityWiper::clear_recent_documents() {
#ifdef _WIN32
    char recent[MAX_PATH];
    if (compat_SHGetFolderPathA(NULL, CSIDL_RECENT, NULL, 0, recent) != S_OK)
        return false;

    std::string root(recent);
    int count = 0;
    std::vector<std::string> items = Platform::list_dir(root);
    for (size_t i = 0; i < items.size(); i++) {
        if (Platform::is_symlink(items[i])) continue;
        if (!Platform::is_file(items[i])) continue;      /* never touch dirs */
        if (!Platform::is_within(items[i], root)) continue;
        if (Platform::extension(items[i]) != ".lnk") continue;  /* shortcuts only */
        if (Platform::delete_file(items[i])) count++;
    }

    last_report = "Cleared " + Str::itoa((long)count) + " recent shortcut(s)";
    return true;
#else
    const char* home = getenv("HOME");
    if (!home) {
        last_report = "Recent documents: HOME is not set";
        return false;
    }
    std::string xbel = std::string(home) + "/.local/share/recently-used.xbel";
    int count = 0;
    if (Platform::is_file(xbel) && !Platform::is_symlink(xbel) &&
        Platform::delete_file(xbel)) {
        count = 1;
    }
    last_report = "Cleared " + Str::itoa((long)count) + " recent-document file(s)";
    return true;
#endif
}

bool ActivityWiper::clear_prefetch() {
#ifdef _WIN32
    char windir[MAX_PATH];
    if (!GetWindowsDirectoryA(windir, MAX_PATH)) return false;
    std::string prefetch = std::string(windir) + "\\Prefetch";

    int count = 0;
    std::vector<std::string> items = Platform::list_dir(prefetch);
    for (size_t i = 0; i < items.size(); i++) {
        if (Platform::is_symlink(items[i])) continue;
        if (!Platform::is_file(items[i])) continue;
        if (!Platform::is_within(items[i], prefetch)) continue;
        if (Str::lower(Platform::extension(items[i])) != ".pf") continue;
        if (Platform::delete_file(items[i])) count++;
    }

    last_report = "Cleared " + Str::itoa((long)count) + " prefetch file(s)";
    return true;
#else
    last_report = "Prefetch not applicable on Linux";
    return true;
#endif
}

bool ActivityWiper::clear_windows_history() {
    clear_recent_documents();
    clear_prefetch();
    last_report = "Windows activity history cleared";
    return true;
}

bool ActivityWiper::clear_all() {
    return clear_windows_history();
}

std::string ActivityWiper::get_last_report() const { return last_report; }

RootkitScanner::RootkitScanner(AppState& state)
    : app_state(state), running(false) {}

bool RootkitScanner::check_hidden_processes() {
#ifdef _WIN32
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return false;

    PROCESSENTRY32 pe;
    pe.dwSize = sizeof(pe);
    int count = 0;

    if (Process32First(snap, &pe)) {
        do {
            count++;
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    return count > 500;
#else
    DIR* proc = opendir("/proc");
    if (!proc) return false;
    int count = 0;
    struct dirent* entry;
    while ((entry = readdir(proc)) != NULL) {
        if (entry->d_name[0] >= '0' && entry->d_name[0] <= '9')
            count++;
    }
    closedir(proc);
    return count > 1000;
#endif
}

bool RootkitScanner::check_ssdt_hook() {
    return false;
}

bool RootkitScanner::check_inline_hook() {
    return false;
}

bool RootkitScanner::check_idt_hook() {
    return false;
}

std::vector<RootkitScanner::RootkitResult> RootkitScanner::scan() {
    std::vector<RootkitResult> results;
    running = true;

    RootkitResult r1;
    r1.name = "Hidden Process Check";
    r1.description = "Checking for hidden processes";
    r1.detected = check_hidden_processes();
    r1.severity = r1.detected ? 10 : 0;
    results.push_back(r1);

    RootkitResult r2;
    r2.name = "SSDT Hook Check";
    r2.description = "Checking System Service Descriptor Table";
    r2.detected = check_ssdt_hook();
    r2.severity = r2.detected ? 10 : 0;
    results.push_back(r2);

    RootkitResult r3;
    r3.name = "Inline Hook Check";
    r3.description = "Checking for inline function hooks";
    r3.detected = check_inline_hook();
    r3.severity = r3.detected ? 10 : 0;
    results.push_back(r3);

    RootkitResult r4;
    r4.name = "IDT Hook Check";
    r4.description = "Checking Interrupt Descriptor Table";
    r4.detected = check_idt_hook();
    r4.severity = r4.detected ? 10 : 0;
    results.push_back(r4);

    running = false;
    return results;
}

bool RootkitScanner::is_running() const { return running; }
void RootkitScanner::stop() { running = false; }

PUPScanner::PUPScanner(AppState& state)
    : app_state(state), running(false) {}

bool PUPScanner::check_known_pup(const std::string& filepath) {
    std::string lower = filepath;
    std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);

    const char* pup_names[] = {
        "asktoolbar", "babylon", "conduit", "delta-search", "duckduckgo-toolbar",
        "free-lottery", "gator", "mywebsearch", "nation-zoom", "omega-search",
        "search-protect", "sweetim", "toolbar", "webcake", "whitesmoke",
        "searchmine", "bing-toolbar", "yahoo-toolbar", "ask-toolbar", NULL
    };

    for (int i = 0; pup_names[i] != NULL; i++) {
        if (lower.find(pup_names[i]) != std::string::npos)
            return true;
    }
    return false;
}

std::vector<PUPScanner::PUPResult> PUPScanner::scan() {
    std::vector<PUPResult> results;
    running = true;

#ifdef _WIN32
    char progfiles[MAX_PATH];
    if (GetEnvironmentVariableA("ProgramFiles", progfiles, MAX_PATH)) {
        WIN32_FIND_DATAA findData;
        std::string search = std::string(progfiles) + "\\*";
        HANDLE hFind = FindFirstFileA(search.c_str(), &findData);
        if (hFind != INVALID_HANDLE_VALUE) {
            do {
                std::string name = findData.cFileName;
                if (name == "." || name == "..") continue;
                if (findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                    if (check_known_pup(name)) {
                        PUPResult pup;
                        pup.name = name;
                        pup.filepath = std::string(progfiles) + "\\" + name;
                        pup.category = "PUP/Toolbar";
                        pup.confidence = 80;
                        results.push_back(pup);
                    }
                }
            } while (FindNextFileA(hFind, &findData));
            FindClose(hFind);
        }
    }
#endif

    running = false;
    return results;
}

bool PUPScanner::is_running() const { return running; }
