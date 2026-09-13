#include "quarantine.h"
#include "hash_db.h"
#include <fstream>
#include <sstream>
#include <cstdlib>
#include <cstring>

#ifdef _WIN32
#include <windows.h>
#include <shlobj.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

QuarantineManager::QuarantineManager(AppState& state)
    : app_state(state) {
#ifdef _WIN32
    char temp[MAX_PATH];
    GetTempPathA(MAX_PATH, temp);
    quarantine_index_path = std::string(temp) + "SentinelXP_Quarantine\\quarantine.idx";
#else
    quarantine_index_path = "/var/lib/sentinelxp/quarantine.idx";
#endif
}

std::string QuarantineManager::generate_quarantine_path(const std::string& original_path) {
    std::string filename = original_path;
    size_t pos = filename.find_last_of("\\/");
    if (pos != std::string::npos)
        filename = filename.substr(pos + 1);

    std::string qdir;
#ifdef _WIN32
    char temp[MAX_PATH];
    GetTempPathA(MAX_PATH, temp);
    qdir = std::string(temp) + "SentinelXP_Quarantine\\";
    CreateDirectoryA(qdir.c_str(), NULL);
#else
    qdir = "/var/lib/sentinelxp/quarantine/";
    mkdir(qdir.c_str(), 0755);
#endif

    return qdir + filename + ".quarantine";
}

bool QuarantineManager::move_file(const std::string& from, const std::string& to) {
#ifdef _WIN32
    return MoveFileA(from.c_str(), to.c_str()) == TRUE;
#else
    return rename(from.c_str(), to.c_str()) == 0;
#endif
}

bool QuarantineManager::quarantine_file(const std::string& filepath, const std::string& threat_name) {
    std::string quarantine_path = generate_quarantine_path(filepath);

    if (!move_file(filepath, quarantine_path))
        return false;

    QuarantineEntry entry;
    entry.original_path = filepath;
    entry.quarantine_path = quarantine_path;
    entry.hash = HashDatabase::compute_sha256_file(quarantine_path);
    entry.threat_name = threat_name;

    time_t now = time(NULL);
    char timebuf[64];
    struct tm* t = localtime(&now);
    strftime(timebuf, sizeof(timebuf), "%Y-%m-%d %H:%M:%S", t);
    entry.timestamp = std::string(timebuf);

    app_state.quarantine_entries.push_back(entry);
    app_state.files_quarantined++;
    save_quarantine_index();
    return true;
}

bool QuarantineManager::restore_file(int index) {
    if (index < 0 || index >= (int)app_state.quarantine_entries.size())
        return false;

    QuarantineEntry& entry = app_state.quarantine_entries[index];

    if (!move_file(entry.quarantine_path, entry.original_path))
        return false;

    app_state.quarantine_entries.erase(
        app_state.quarantine_entries.begin() + index);
    save_quarantine_index();
    return true;
}

bool QuarantineManager::delete_file(int index) {
    if (index < 0 || index >= (int)app_state.quarantine_entries.size())
        return false;

    QuarantineEntry& entry = app_state.quarantine_entries[index];

#ifdef _WIN32
    DeleteFileA(entry.quarantine_path.c_str());
#else
    unlink(entry.quarantine_path.c_str());
#endif

    app_state.quarantine_entries.erase(
        app_state.quarantine_entries.begin() + index);
    save_quarantine_index();
    return true;
}

bool QuarantineManager::delete_all() {
    for (int i = (int)app_state.quarantine_entries.size() - 1; i >= 0; i--) {
        delete_file(i);
    }
    return true;
}

bool QuarantineManager::restore_all() {
    for (int i = (int)app_state.quarantine_entries.size() - 1; i >= 0; i--) {
        if (!restore_file(i))
            return false;
    }
    return true;
}

std::vector<QuarantineEntry> QuarantineManager::get_entries() const {
    return app_state.quarantine_entries;
}

int QuarantineManager::count() const {
    return (int)app_state.quarantine_entries.size();
}

bool QuarantineManager::load_quarantine_index() {
    std::ifstream f(quarantine_index_path.c_str());
    if (!f.is_open()) return false;

    app_state.quarantine_entries.clear();
    std::string line;
    while (std::getline(f, line)) {
        if (line.empty() || line[0] == '#') continue;

        std::istringstream iss(line);
        QuarantineEntry entry;
        if (std::getline(iss, entry.original_path, '|') &&
            std::getline(iss, entry.quarantine_path, '|') &&
            std::getline(iss, entry.hash, '|') &&
            std::getline(iss, entry.threat_name, '|') &&
            std::getline(iss, entry.timestamp)) {
            app_state.quarantine_entries.push_back(entry);
        }
    }
    f.close();
    return true;
}

bool QuarantineManager::save_quarantine_index() {
    std::string dir;
#ifdef _WIN32
    char temp[MAX_PATH];
    GetTempPathA(MAX_PATH, temp);
    dir = std::string(temp) + "SentinelXP_Quarantine\\";
    CreateDirectoryA(dir.c_str(), NULL);
#else
    dir = "/var/lib/sentinelxp/quarantine/";
    mkdir(dir.c_str(), 0755);
#endif

    std::ofstream f(quarantine_index_path.c_str());
    if (!f.is_open()) return false;

    f << "# SentinelXP Quarantine Index\n";
    f << "# original_path|quarantine_path|hash|threat_name|timestamp\n";

    for (size_t i = 0; i < app_state.quarantine_entries.size(); i++) {
        QuarantineEntry& e = app_state.quarantine_entries[i];
        f << e.original_path << "|"
          << e.quarantine_path << "|"
          << e.hash << "|"
          << e.threat_name << "|"
          << e.timestamp << "\n";
    }
    f.close();
    return true;
}
