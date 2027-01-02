#ifndef SCANNER_H
#define SCANNER_H

#include "app_state.h"
#include "hash_db.h"
#include <string>
#include <vector>

class Scanner {
public:
    Scanner(AppState& state, HashDatabase& db);

    void scan_directory(const std::string& path, bool recursive);
    void scan_file(const std::string& filepath);
    /* Custom user-chosen target (Scan page "Custom..." mode): resets the scan
       state and counters first, then walks a directory (recursively if asked)
       or checks a single file. */
    void scan_custom(const std::string& path, bool recursive);
    void scan_quick();
    void scan_full();
    void stop_scan();

    std::vector<std::string> get_system_directories() const;
    std::vector<std::string> get_quick_scan_paths() const;

    bool check_file(const std::string& filepath, ScanResult& result);

private:
    AppState& app_state;
    HashDatabase& hash_db;

    void process_file(const std::string& filepath);
    bool is_executable(const std::string& filepath) const;
    bool inspect_executable(const std::string& filepath);
    void log_result(const ScanResult& result);
    bool quarantine_file(const std::string& filepath, const std::string& threat_name);

#ifdef _WIN32
    void scan_directory_win32(const std::string& path, bool recursive);
#else
    void scan_directory_posix(const std::string& path, bool recursive);
#endif
};

#endif
