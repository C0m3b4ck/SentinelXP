#include "sentinel/scanner.h"
#include "sentinel/quarantine.h"
#include "sentinel/compat.h"
#include "sentinel/platform.h"
#include <fstream>
#include <sstream>
#include <algorithm>
#include <cstdlib>
#include <cstring>

#ifdef _WIN32
#include <windows.h>
#include <direct.h>
#include <io.h>
#include <shlobj.h>
#else
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>
#include <pwd.h>
#endif

Scanner::Scanner(AppState& state, HashDatabase& db)
    : app_state(state), hash_db(db) {
}

std::vector<std::string> Scanner::get_system_directories() const {
    std::vector<std::string> dirs;
#ifdef _WIN32
    char sysdir[MAX_PATH];
    char windir[MAX_PATH];
    char progfiles[MAX_PATH];

    if (GetSystemDirectoryA(sysdir, MAX_PATH))
        dirs.push_back(std::string(sysdir));
    if (GetWindowsDirectoryA(windir, MAX_PATH))
        dirs.push_back(std::string(windir));
    if (GetEnvironmentVariableA("ProgramFiles", progfiles, MAX_PATH))
        dirs.push_back(std::string(progfiles));

    char appdata[MAX_PATH];
    if (compat_SHGetFolderPathA(NULL, CSIDL_APPDATA, NULL, 0, appdata) == S_OK)
        dirs.push_back(std::string(appdata));
#else
    dirs.push_back("/usr");
    dirs.push_back("/etc");
    dirs.push_back("/var");
    const char* home = getenv("HOME");
    if (home) dirs.push_back(std::string(home) + "/.config");
#endif
    return dirs;
}

std::vector<std::string> Scanner::get_quick_scan_paths() const {
    std::vector<std::string> paths;
#ifdef _WIN32
    char sysdir[MAX_PATH];
    if (GetSystemDirectoryA(sysdir, MAX_PATH)) {
        paths.push_back(std::string(sysdir));
    }

    char temp[MAX_PATH];
    if (GetTempPathA(MAX_PATH, temp)) {
        paths.push_back(std::string(temp));
    }

    char desktop[MAX_PATH];
    if (compat_SHGetFolderPathA(NULL, CSIDL_DESKTOP, NULL, 0, desktop) == S_OK)
        paths.push_back(std::string(desktop));

    char downloads[MAX_PATH];
    if (compat_SHGetFolderPathA(NULL, CSIDL_INTERNET_CACHE, NULL, 0, downloads) == S_OK)
        paths.push_back(std::string(downloads));
#else
    paths.push_back("/tmp");
    const char* home = getenv("HOME");
    if (home) {
        paths.push_back(std::string(home) + "/Downloads");
        paths.push_back(std::string(home) + "/Desktop");
    }
#endif
    return paths;
}

bool Scanner::is_executable(const std::string& filepath) const {
    size_t len = filepath.length();
    if (len < 4) return false;
    std::string ext = filepath.substr(len - 4);
    std::transform(ext.begin(), ext.end(), ext.begin(), ::tolower);
    return (ext == ".exe" || ext == ".dll" || ext == ".bat" || ext == ".cmd" ||
            ext == ".com" || ext == ".scr" || ext == ".pif" || ext == ".msi");
}

bool Scanner::check_file(const std::string& filepath, ScanResult& result) {
    result.filepath = filepath;
    result.is_threat = false;
    result.threat_name = "";
    result.action_taken = "";
    result.low_confidence = false;

    std::string sha256 = HashDatabase::compute_sha256_file(filepath);
    if (sha256.empty()) return false;

    result.hash = sha256;

    HashEntry entry;
    if (hash_db.lookup_sha256(sha256, entry)) {
        result.is_threat = true;
        result.threat_name = entry.name;
        result.action_taken = "Detected by hash match";
        return true;
    }

    std::string md5 = HashDatabase::compute_md5_file(filepath);
    if (hash_db.lookup_md5(md5, entry)) {
        result.is_threat = true;
        result.threat_name = entry.name;
        result.action_taken = "Detected by MD5 match";
        return true;
    }

    if (app_state.fuzzy_hash) {
        std::vector<HashEntry> fuzzy_results;
        /* Threshold 3: at most 3 hex chars (12 bits) difference out of 64.
           This is conservative enough to avoid false positives on large file sets
           while still catching minor hash variations. */
        if (hash_db.fuzzy_match(sha256, fuzzy_results, 3)) {
            result.is_threat = true;
            result.threat_name = fuzzy_results[0].name + " (fuzzy match)";
            result.action_taken = "Detected by fuzzy hash (low confidence)";
            result.low_confidence = true;
            return true;
        }
    }

    /* Executable inspection: only flag non-PE, non-image files with extremely
       high null-byte ratios (>85%). This avoids false positives on legitimate
       binaries, images, compressed data, and encrypted files. */
    if (app_state.inspect_executables && is_executable(filepath)) {
        if (inspect_executable(filepath)) {
            result.is_threat = true;
            result.threat_name = "Suspicious non-standard binary";
            result.action_taken = "Flagged by heuristic analysis (manual review recommended)";
            result.low_confidence = true;
            return true;
        }
    }

    return false;
}

bool Scanner::inspect_executable(const std::string& filepath) {
    FILE* f = fopen(filepath.c_str(), "rb");
    if (!f) return false;

    unsigned char header[1024];
    size_t bytes_read = fread(header, 1, sizeof(header), f);
    fclose(f);

    if (bytes_read < 2) return false;

    /* Skip PE executables (MZ header) - these are normal Windows binaries */
    if (header[0] == 'M' && header[1] == 'Z') {
        return false;
    }

    /* Skip ELF executables */
    if (header[0] == 0x7F && header[1] == 'E' && header[2] == 'L' && header[3] == 'F') {
        return false;
    }

    /* Skip common file signatures to avoid false positives:
       PNG (\x89PNG), JPEG (\xFF\xD8\xFF), GIF (GIF), PDF (%PDF),
       ZIP (PK), RAR (Rar), 7z (7z), GZIP (\x1F\x8B) */
    if (header[0] == 0x89 && header[1] == 'P') return false;  /* PNG */
    if (header[0] == 0xFF && header[1] == 0xD8) return false;  /* JPEG */
    if (header[0] == 'G' && header[1] == 'I' && header[2] == 'F') return false;
    if (header[0] == '%' && header[1] == 'P') return false;  /* PDF */
    if (header[0] == 'P' && header[1] == 'K') return false;  /* ZIP */
    if (header[0] == 'R' && header[1] == 'a' && header[2] == 'r') return false;
    if (header[0] == '7' && header[1] == 'z') return false;
    if (header[0] == 0x1F && header[1] == 0x8B) return false;  /* GZIP */

    /* Only flag files that are overwhelmingly null bytes (>85%).
       This is strict enough to avoid false positives on compressed data,
       encrypted files, and legitimate binary formats. */
    int null_count = 0;
    for (size_t i = 0; i < bytes_read; i++) {
        if (header[i] == 0) null_count++;
    }
    if (null_count > (int)(bytes_read * 0.85)) {
        return true;
    }

    return false;
}

void Scanner::process_file(const std::string& filepath) {
    if (app_state.scan_cancelled) return;

    app_state.scan_current_file = filepath;
    app_state.total_files_scanned++;

    ScanResult result;
    if (check_file(filepath, result)) {
        app_state.threats_found++;

        /* Never move a file based on a fuzzy/heuristic guess.  Auto-quarantine
           is also opt-in (AppState default is false).  When the file is moved,
           flag the result so the GUI shows it as quarantined rather than
           "pending move"; otherwise it stays on disk and is marked pending. */
        if (app_state.auto_quarantine && !result.low_confidence) {
            if (quarantine_file(filepath, result.threat_name))
                result.quarantined = true;
        }
        app_state.scan_results.push_back(result);
    }
}

bool Scanner::quarantine_file(const std::string& filepath, const std::string& threat_name) {
    /* Single implementation lives in QuarantineManager: unique safe names,
       no-clobber moves, containment checks and an atomic index write. */
    QuarantineManager manager(app_state);
    return manager.quarantine_file(filepath, threat_name);
}

void Scanner::log_result(const ScanResult& result) {
    std::ofstream log(app_state.log_path.c_str(), std::ios::app);
    if (log.is_open()) {
        log << "[SCAN] " << result.filepath
            << " | Hash: " << result.hash
            << " | Threat: " << (result.is_threat ? "YES" : "NO")
            << " | Name: " << result.threat_name
            << " | Action: " << result.action_taken
            << "\n";
        log.close();
    }
}

#ifdef _WIN32
void Scanner::scan_directory_win32(const std::string& path, bool recursive) {
    WIN32_FIND_DATAA findData;
    std::string search_path = path + "\\*";
    HANDLE hFind = FindFirstFileA(search_path.c_str(), &findData);

    if (hFind == INVALID_HANDLE_VALUE) return;

    do {
        if (app_state.scan_cancelled) break;

        std::string name = findData.cFileName;
        if (name == "." || name == "..") continue;

        std::string fullpath = path + "\\" + name;

        if (findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (recursive && !(findData.dwFileAttributes & FILE_ATTRIBUTE_SYSTEM)) {
                scan_directory_win32(fullpath, recursive);
            }
        } else {
            if (app_state.scan_hidden_files || !(findData.dwFileAttributes & FILE_ATTRIBUTE_HIDDEN)) {
                process_file(fullpath);
            }
        }
    } while (FindNextFileA(hFind, &findData));

    FindClose(hFind);
}

void Scanner::scan_directory(const std::string& path, bool recursive) {
    scan_directory_win32(path, recursive);
}
#else
void Scanner::scan_directory_posix(const std::string& path, bool recursive) {
    DIR* dir = opendir(path.c_str());
    if (!dir) return;

    struct dirent* entry;
    while ((entry = readdir(dir)) != NULL) {
        if (app_state.scan_cancelled) break;

        std::string name = entry->d_name;
        if (name == "." || name == "..") continue;

        std::string fullpath = path + "/" + name;

        struct stat st;
        if (stat(fullpath.c_str(), &st) != 0) continue;

        if (S_ISDIR(st.st_mode)) {
            if (recursive && name[0] != '.') {
                scan_directory_posix(fullpath, recursive);
            }
        } else if (S_ISREG(st.st_mode)) {
            process_file(fullpath);
        }
    }
    closedir(dir);
}

void Scanner::scan_directory(const std::string& path, bool recursive) {
    scan_directory_posix(path, recursive);
}
#endif

void Scanner::scan_file(const std::string& filepath) {
    app_state.scan_in_progress = true;
    app_state.scan_cancelled = false;
    app_state.scan_progress = 0;
    process_file(filepath);
    app_state.scan_progress = 100;
    app_state.scan_in_progress = false;
}

void Scanner::scan_custom(const std::string& path, bool recursive) {
    /* User-chosen target from the Scan page's "Custom..." mode.  Unlike a bare
       scan_directory() call this resets the counters and drives the progress
       state, so the GUI shows a clean, self-contained run.  A directory is
       walked (optionally recursively); a single file is checked on its own. */
    app_state.scan_in_progress = true;
    app_state.scan_cancelled = false;
    app_state.scan_progress = 0;
    app_state.reset_stats();
    if (Platform::is_dir(path))
        scan_directory(path, recursive);
    else
        process_file(path);
    app_state.scan_progress = 100;
    app_state.scan_in_progress = false;
}

void Scanner::scan_quick() {
    app_state.scan_in_progress = true;
    app_state.scan_cancelled = false;
    app_state.scan_progress = 0;
    app_state.reset_stats();

    std::vector<std::string> paths = get_quick_scan_paths();
    int total = (int)paths.size();
    for (int i = 0; i < total; i++) {
        if (app_state.scan_cancelled) break;
        scan_directory(paths[i], false);
        app_state.scan_progress = (int)((i + 1) * 100.0 / total);
    }

    app_state.scan_progress = 100;
    app_state.scan_in_progress = false;
}

void Scanner::scan_full() {
    app_state.scan_in_progress = true;
    app_state.scan_cancelled = false;
    app_state.scan_progress = 0;
    app_state.reset_stats();

    std::vector<std::string> dirs = get_system_directories();
    int total = (int)dirs.size();
    for (int i = 0; i < total; i++) {
        if (app_state.scan_cancelled) break;
        scan_directory(dirs[i], true);
        app_state.scan_progress = (int)((i + 1) * 100.0 / total);
    }

    app_state.scan_progress = 100;
    app_state.scan_in_progress = false;
}

void Scanner::stop_scan() {
    app_state.scan_cancelled = true;
}
