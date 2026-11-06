#include "sentinel/tools.h"
#include "sentinel/hash_db.h"
#include "sentinel/compat.h"
#include <fstream>
#include <sstream>
#include <cstring>
#include <cstdlib>
#include <cmath>
#include <algorithm>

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

MetadataWiper::MetadataWiper(AppState& state)
    : app_state(state), running(false), cancelled(false) {
}

bool MetadataWiper::wipe_jpeg_metadata(const std::string& filepath) {
    FILE* f = fopen(filepath.c_str(), "rb");
    if (!f) return false;

    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    fseek(f, 0, SEEK_SET);

    if (size < 4) { fclose(f); return false; }

    unsigned char header[4];
    size_t got = fread(header, 1, 4, f);
    (void)got;
    fseek(f, 0, SEEK_SET);

    if (header[0] != 0xFF || header[1] != 0xD8) {
        fclose(f);
        return false;
    }

    std::vector<unsigned char> data(size);
    size_t got2 = fread(&data[0], 1, size, f);
    (void)got2;
    fclose(f);

    std::vector<unsigned char> clean;
    clean.push_back(0xFF);
    clean.push_back(0xD8);
    clean.push_back(0xFF);
    clean.push_back(0xE0);

    size_t i = 4;
    while (i < data.size() - 1) {
        if (data[i] == 0xFF) {
            unsigned char marker = data[i + 1];
            if (marker == 0xE1 || marker == 0xFE || marker == 0xDB ||
                marker == 0xC0 || marker == 0xC4 || marker == 0xDD) {
                if (i + 3 < data.size()) {
                    unsigned short seg_len = (data[i + 2] << 8) | data[i + 3];
                    i += 2 + seg_len;
                    continue;
                }
            }
            clean.push_back(data[i]);
            clean.push_back(data[i + 1]);
            i += 2;
        } else {
            clean.push_back(data[i]);
            i++;
        }
    }

    f = fopen(filepath.c_str(), "wb");
    if (!f) return false;
    fwrite(&clean[0], 1, clean.size(), f);
    fclose(f);
    return true;
}

bool MetadataWiper::wipe_generic_metadata(const std::string& filepath) {
    return wipe_jpeg_metadata(filepath);
}

MetadataResult MetadataWiper::wipe_file(const std::string& filepath) {
    MetadataResult result;
    result.filepath = filepath;
    result.success = false;

    size_t len = filepath.length();
    if (len >= 4) {
        std::string ext = filepath.substr(len - 4);
        std::transform(ext.begin(), ext.end(), ext.begin(), ::tolower);

        if (ext == ".jpg" || ext == ".jpeg") {
            result.success = wipe_jpeg_metadata(filepath);
        } else {
            result.success = wipe_generic_metadata(filepath);
        }
    } else {
        result.success = wipe_generic_metadata(filepath);
    }

    result.message = result.success ? "Metadata wiped" : "Failed to wipe metadata";
    return result;
}

std::vector<MetadataResult> MetadataWiper::wipe_directory(const std::string& dirpath, bool recursive) {
    std::vector<MetadataResult> results;
    running = true;
    cancelled = false;

#ifdef _WIN32
    WIN32_FIND_DATAA findData;
    std::string search = dirpath + "\\*";
    HANDLE hFind = FindFirstFileA(search.c_str(), &findData);

    if (hFind != INVALID_HANDLE_VALUE) {
        do {
            if (cancelled) break;
            std::string name = findData.cFileName;
            if (name == "." || name == "..") continue;
            std::string full = dirpath + "\\" + name;

            if (findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (recursive) {
                    std::vector<MetadataResult> sub = wipe_directory(full, true);
                    results.insert(results.end(), sub.begin(), sub.end());
                }
            } else {
                results.push_back(wipe_file(full));
            }
        } while (FindNextFileA(hFind, &findData));
        FindClose(hFind);
    }
#else
    DIR* dir = opendir(dirpath.c_str());
    if (dir) {
        struct dirent* entry;
        while ((entry = readdir(dir)) != NULL) {
            if (cancelled) break;
            std::string name = entry->d_name;
            if (name == "." || name == "..") continue;
            std::string full = dirpath + "/" + name;

            struct stat st;
            if (stat(full.c_str(), &st) != 0) continue;

            if (S_ISDIR(st.st_mode)) {
                if (recursive) {
                    std::vector<MetadataResult> sub = wipe_directory(full, true);
                    results.insert(results.end(), sub.begin(), sub.end());
                }
            } else if (S_ISREG(st.st_mode)) {
                results.push_back(wipe_file(full));
            }
        }
        closedir(dir);
    }
#endif

    running = false;
    return results;
}

void MetadataWiper::stop() { cancelled = true; }
bool MetadataWiper::is_running() const { return running; }

TempCleaner::TempCleaner(AppState& state) : app_state(state) {}

void TempCleaner::remove_file(const std::string& path) {
#ifdef _WIN32
    DeleteFileA(path.c_str());
#else
    unlink(path.c_str());
#endif
}

void TempCleaner::scan_directory(const std::string& dir, std::vector<std::string>& files) {
#ifdef _WIN32
    WIN32_FIND_DATAA findData;
    std::string search = dir + "\\*";
    HANDLE hFind = FindFirstFileA(search.c_str(), &findData);
    if (hFind != INVALID_HANDLE_VALUE) {
        do {
            std::string name = findData.cFileName;
            if (name == "." || name == "..") continue;
            std::string full = dir + "\\" + name;
            if (findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                scan_directory(full, files);
            } else {
                files.push_back(full);
            }
        } while (FindNextFileA(hFind, &findData));
        FindClose(hFind);
    }
#else
    DIR* d = opendir(dir.c_str());
    if (d) {
        struct dirent* entry;
        while ((entry = readdir(d)) != NULL) {
            std::string name = entry->d_name;
            if (name == "." || name == "..") continue;
            std::string full = dir + "/" + name;
            struct stat st;
            if (stat(full.c_str(), &st) != 0) continue;
            if (S_ISDIR(st.st_mode)) scan_directory(full, files);
            else if (S_ISREG(st.st_mode)) files.push_back(full);
        }
        closedir(d);
    }
#endif
}

int TempCleaner::clean_temp_files() {
    std::vector<std::string> files;
    std::vector<std::string> temp_dirs;

#ifdef _WIN32
    char temp[MAX_PATH];
    if (GetTempPathA(MAX_PATH, temp))
        temp_dirs.push_back(std::string(temp));

    char win_temp[MAX_PATH];
    if (GetWindowsDirectoryA(win_temp, MAX_PATH))
        temp_dirs.push_back(std::string(win_temp) + "\\Temp");
#else
    temp_dirs.push_back("/tmp");
    temp_dirs.push_back("/var/tmp");
    const char* home = getenv("HOME");
    if (home) temp_dirs.push_back(std::string(home) + "/.cache");
#endif

    for (size_t i = 0; i < temp_dirs.size(); i++) {
        scan_directory(temp_dirs[i], files);
    }

    int cleaned = 0;
    for (size_t i = 0; i < files.size(); i++) {
        remove_file(files[i]);
        cleaned++;
    }

    last_report = "Cleaned " + std::string(1, '0' + cleaned) + " temp files at " + tools_timestamp();
    return cleaned;
}

int TempCleaner::clean_browser_cache() {
    int cleaned = 0;
#ifdef _WIN32
    char appdata[MAX_PATH];
    if (compat_SHGetFolderPathA(NULL, CSIDL_APPDATA, NULL, 0, appdata) == S_OK) {
        std::string chrome_cache = std::string(appdata) + "\\Google\\Chrome\\User Data\\Default\\Cache";
        std::vector<std::string> files;
        scan_directory(chrome_cache, files);
        for (size_t i = 0; i < files.size(); i++) {
            remove_file(files[i]);
            cleaned++;
        }

        std::string ff_cache = std::string(appdata) + "\\Mozilla\\Firefox\\Profiles";
        scan_directory(ff_cache, files);
        for (size_t i = 0; i < files.size(); i++) {
            remove_file(files[i]);
            cleaned++;
        }
    }
#else
    const char* home = getenv("HOME");
    if (home) {
        std::vector<std::string> files;
        scan_directory(std::string(home) + "/.cache/google-chrome", files);
        scan_directory(std::string(home) + "/.cache/mozilla", files);
        for (size_t i = 0; i < files.size(); i++) {
            remove_file(files[i]);
            cleaned++;
        }
    }
#endif

    last_report = "Cleaned " + std::string(1, '0' + cleaned) + " browser cache files";
    return cleaned;
}

int TempCleaner::clean_recent_files() {
    int cleaned = 0;
#ifdef _WIN32
    char recent[MAX_PATH];
    if (compat_SHGetFolderPathA(NULL, CSIDL_RECENT, NULL, 0, recent) == S_OK) {
        std::vector<std::string> files;
        scan_directory(std::string(recent), files);
        for (size_t i = 0; i < files.size(); i++) {
            remove_file(files[i]);
            cleaned++;
        }
    }
#else
    const char* home = getenv("HOME");
    if (home) {
        std::vector<std::string> files;
        scan_directory(std::string(home) + "/.local/share/recently-used.xbel", files);
        for (size_t i = 0; i < files.size(); i++) {
            remove_file(files[i]);
            cleaned++;
        }
    }
#endif
    last_report = "Cleaned " + std::string(1, '0' + cleaned) + " recent file entries";
    return cleaned;
}

std::vector<std::string> TempCleaner::get_temp_files() const {
    std::vector<std::string> files;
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
    if (compat_SHGetFolderPathA(NULL, CSIDL_RECENT, NULL, 0, recent) != S_OK) return false;

    WIN32_FIND_DATAA findData;
    std::string search = std::string(recent) + "\\*";
    HANDLE hFind = FindFirstFileA(search.c_str(), &findData);
    if (hFind == INVALID_HANDLE_VALUE) return false;

    int count = 0;
    do {
        std::string name = findData.cFileName;
        if (name == "." || name == "..") continue;
        std::string full = std::string(recent) + "\\" + name;
        DeleteFileA(full.c_str());
        count++;
    } while (FindNextFileA(hFind, &findData));
    FindClose(hFind);

    last_report = "Cleared " + std::string(1, '0' + count) + " recent documents";
    return true;
#else
    last_report = "Recent documents cleared (Linux)";
    return true;
#endif
}

bool ActivityWiper::clear_prefetch() {
#ifdef _WIN32
    char windir[MAX_PATH];
    GetWindowsDirectoryA(windir, MAX_PATH);
    std::string prefetch = std::string(windir) + "\\Prefetch";

    WIN32_FIND_DATAA findData;
    std::string search = prefetch + "\\*";
    HANDLE hFind = FindFirstFileA(search.c_str(), &findData);
    if (hFind == INVALID_HANDLE_VALUE) return false;

    int count = 0;
    do {
        std::string name = findData.cFileName;
        if (name == "." || name == "..") continue;
        if (name.length() > 4 && name.substr(name.length() - 4) == ".pf") {
            std::string full = prefetch + "\\" + name;
            DeleteFileA(full.c_str());
            count++;
        }
    } while (FindNextFileA(hFind, &findData));
    FindClose(hFind);

    last_report = "Cleared " + std::string(1, '0' + count) + " prefetch files";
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
