#include "sentinel/quarantine.h"
#include "sentinel/hash_db.h"
#include <cstdio>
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
}

/* Resolve the quarantine storage directory.  A front-end (CLI/GUI) sets
   state.quarantine_dir; the engine does this in init().  When it was never
   set we fall back to the classic per-user location so the standalone module
   keeps working out of the box. */
std::string QuarantineManager::quarantine_dir() const {
    if (!app_state.quarantine_dir.empty()) {
        std::string d = app_state.quarantine_dir;
        while (d.size() > 1 &&
               (d[d.size() - 1] == '/' || d[d.size() - 1] == '\\')) {
            d.erase(d.size() - 1);
        }
#ifdef _WIN32
        CreateDirectoryA(d.c_str(), NULL);
#else
        mkdir(d.c_str(), 0755);
#endif
        return d;
    }
#ifdef _WIN32
    char temp[MAX_PATH];
    GetTempPathA(MAX_PATH, temp);
    std::string d = std::string(temp) + "SentinelXP_Quarantine";
    CreateDirectoryA(d.c_str(), NULL);
    return d;
#else
    mkdir("/var/lib/sentinelxp/quarantine", 0755);
    return "/var/lib/sentinelxp/quarantine";
#endif
}

std::string QuarantineManager::generate_quarantine_path(const std::string& original_path) {
    std::string filename = original_path;
    size_t pos = filename.find_last_of("\\/");
    if (pos != std::string::npos)
        filename = filename.substr(pos + 1);

    std::string qdir = quarantine_dir();
    return qdir + "/" + filename + ".quarantine";
}

bool QuarantineManager::move_file(const std::string& from, const std::string& to) {
#ifdef _WIN32
    return MoveFileA(from.c_str(), to.c_str()) == TRUE;
#else
    /* try a cheap rename first; fall back to copy+delete when the source is
       on another filesystem (rename(2) fails with EXDEV then), mirroring
       MoveFileA's cross-volume behaviour on Windows */
    if (rename(from.c_str(), to.c_str()) == 0)
        return true;

    FILE* in = std::fopen(from.c_str(), "rb");
    if (!in) return false;
    FILE* out = std::fopen(to.c_str(), "wb");
    if (!out) { std::fclose(in); return false; }
    char buf[65536];
    size_t n;
    bool ok = true;
    while ((n = std::fread(buf, 1, sizeof(buf), in)) > 0) {
        if (std::fwrite(buf, 1, n, out) != n) { ok = false; break; }
    }
    std::fclose(in);
    std::fclose(out);
    if (!ok) {
        std::remove(to.c_str());
        return false;
    }
    return std::remove(from.c_str()) == 0;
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
    std::string path = quarantine_dir() + "/quarantine.idx";
    std::ifstream f(path.c_str());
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
    std::string dir = quarantine_dir();
    std::ofstream f((dir + "/quarantine.idx").c_str());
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
