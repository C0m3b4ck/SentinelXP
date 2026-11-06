#include "sentinel/integrity.h"
#include "sentinel/hash_db.h"
#include "sentinel/compat.h"
#include <fstream>
#include <sstream>
#include <cstdlib>
#include <cstring>

#ifdef _WIN32
#include <windows.h>
#include <shlobj.h>
#include <sys/stat.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

IntegrityChecker::IntegrityChecker(AppState& state)
    : app_state(state), running(false), cancelled(false) {
    load_default_checklist();
}

void IntegrityChecker::load_default_checklist() {
    checklist.clear();

#ifdef _WIN32
    char windir[MAX_PATH];
    GetWindowsDirectoryA(windir, MAX_PATH);
    std::string wdir = std::string(windir);

    IntegrityCheckEntry entries[] = {
        {wdir + "\\System32\\kernel32.dll", "", true, "Windows Kernel"},
        {wdir + "\\System32\\ntdll.dll", "", true, "NT Layer DLL"},
        {wdir + "\\System32\\advapi32.dll", "", true, "Advanced Windows API"},
        {wdir + "\\System32\\user32.dll", "", true, "Windows User Interface"},
        {wdir + "\\System32\\gdi32.dll", "", true, "Windows GDI"},
        {wdir + "\\System32\\ws2_32.dll", "", true, "Winsock 2"},
        {wdir + "\\System32\\shell32.dll", "", true, "Windows Shell"},
        {wdir + "\\System32\\ole32.dll", "", true, "COM/OLE32"},
        {wdir + "\\System32\\rpcrt4.dll", "", true, "RPC Runtime"},
        {wdir + "\\System32\\secur32.dll", "", true, "Security Support Provider"},
        {wdir + "\\System32\\crypt32.dll", "", true, "Crypto API"},
        {wdir + "\\System32\\msvcrt.dll", "", true, "C Runtime"},
        {wdir + "\\System32\\clbcatq.dll", "", true, "COM+ Config"},
        {wdir + "\\System32\\comres.dll", "", true, "COM+ Resources"},
        {wdir + "\\System32\\mswsock.dll", "", true, "Winsock LSP"},
        {wdir + "\\System32\\wininet.dll", "", true, "Internet Extensions"},
        {wdir + "\\System32\\urlmon.dll", "", true, "URL Moniker"},
        {wdir + "\\System32\\shlwapi.dll", "", true, "Shell Light-weight Utility"},
        {wdir + "\\System32\\version.dll", "", true, "Version Info"},
        {wdir + "\\System32\\wldap32.dll", "", true, "LDAP Client"},
    };

    for (int i = 0; i < 20; i++) {
        checklist.push_back(entries[i]);
    }
#else
    IntegrityCheckEntry entries[] = {
        {"/bin/ls", "", true, "List directory"},
        {"/bin/sh", "", true, "Shell"},
        {"/bin/bash", "", true, "Bash shell"},
        {"/usr/bin/ssh", "", false, "SSH client"},
        {"/usr/bin/curl", "", false, "URL transfer"},
        {"/etc/passwd", "", true, "User database"},
        {"/etc/shadow", "", true, "Password database"},
        {"/etc/hosts", "", true, "Host resolution"},
        {"/etc/resolv.conf", "", true, "DNS resolver"},
    };

    for (int i = 0; i < 9; i++) {
        checklist.push_back(entries[i]);
    }
#endif
}

bool IntegrityChecker::file_exists(const std::string& path) const {
#ifdef _WIN32
    return GetFileAttributesA(path.c_str()) != INVALID_FILE_ATTRIBUTES;
#else
    struct stat st;
    return stat(path.c_str(), &st) == 0;
#endif
}

bool IntegrityChecker::file_readable(const std::string& path) const {
#ifdef _WIN32
    HANDLE h = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return false;
    CloseHandle(h);
    return true;
#else
    return access(path.c_str(), R_OK) == 0;
#endif
}

size_t IntegrityChecker::file_size(const std::string& path) const {
    return compat_GetFileSize(path.c_str());
}

bool IntegrityChecker::check_file_entry(const IntegrityCheckEntry& entry, IntegrityResult& result) {
    result.filepath = entry.filepath;
    result.exists = file_exists(entry.filepath);
    result.readable = result.exists && file_readable(entry.filepath);
    result.is_correct_size = false;
    result.expected_hash = entry.expected_hash;
    result.actual_hash = "";

    if (!result.exists) return !entry.required;
    if (!result.readable) return false;

    size_t fsize = file_size(entry.filepath);
    result.is_correct_size = (fsize > 0);

    if (!entry.expected_hash.empty()) {
        result.actual_hash = HashDatabase::compute_sha256_file(entry.filepath);
        if (result.actual_hash != entry.expected_hash)
            return false;
    }

    return true;
}

bool IntegrityChecker::run_check() {
    if (running) return false;
    running = true;
    cancelled = false;
    results.clear();

    for (size_t i = 0; i < checklist.size(); i++) {
        if (cancelled) break;

        IntegrityResult result;
        check_file_entry(checklist[i], result);
        results.push_back(result);
    }

    running = false;
    return true;
}

bool IntegrityChecker::run_check_custom(const std::string& list_path) {
    if (!load_custom_checklist(list_path)) return false;
    return run_check();
}

void IntegrityChecker::stop_check() {
    cancelled = true;
}

std::vector<IntegrityResult> IntegrityChecker::get_results() const {
    return results;
}

int IntegrityChecker::get_pass_count() const {
    int count = 0;
    for (size_t i = 0; i < results.size(); i++) {
        if (results[i].exists && results[i].readable && results[i].is_correct_size)
            count++;
    }
    return count;
}

int IntegrityChecker::get_fail_count() const {
    return (int)results.size() - get_pass_count();
}

double IntegrityChecker::get_score() const {
    if (results.empty()) return 100.0;
    return (double)get_pass_count() / (double)results.size() * 100.0;
}

bool IntegrityChecker::is_running() const {
    return running;
}

bool IntegrityChecker::load_custom_checklist(const std::string& path) {
    std::ifstream f(path.c_str());
    if (!f.is_open()) return false;

    checklist.clear();
    std::string line;
    while (std::getline(f, line)) {
        if (line.empty() || line[0] == '#') continue;

        std::istringstream iss(line);
        IntegrityCheckEntry entry;
        std::string req_str;
        if (std::getline(iss, entry.filepath, '|') &&
            std::getline(iss, entry.expected_hash, '|') &&
            std::getline(iss, req_str, '|') &&
            std::getline(iss, entry.description)) {
            entry.required = (req_str == "1");
            checklist.push_back(entry);
        }
    }
    f.close();
    return true;
}

bool IntegrityChecker::save_checklist(const std::string& path) const {
    std::ofstream f(path.c_str());
    if (!f.is_open()) return false;

    f << "# SentinelXP Integrity Checklist\n";
    f << "# filepath|expected_hash|required|description\n";

    for (size_t i = 0; i < checklist.size(); i++) {
        f << checklist[i].filepath << "|"
          << checklist[i].expected_hash << "|"
          << (checklist[i].required ? "1" : "0") << "|"
          << checklist[i].description << "\n";
    }
    f.close();
    return true;
}
