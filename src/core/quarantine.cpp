#include "sentinel/quarantine.h"
#include "sentinel/hash_db.h"
#include "sentinel/platform.h"
#include "sentinel/util.h"
#include <cstdio>
#include <fstream>
#include <sstream>
#include <cstdlib>
#include <cstring>
#include <ctime>

#ifdef _WIN32
#include <windows.h>
#include <shlobj.h>
#else
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#endif

/*
 * Quarantine safety contract
 * --------------------------
 *  - Only regular files that are not symlinks may be quarantined or removed.
 *  - Destination names are rewritten to a safe character set and made unique,
 *    so a hostile filename can never escape the quarantine directory or
 *    collide with (and overwrite) an existing quarantined file.
 *  - Moves never overwrite: the destination is created exclusively.
 *  - Every restore/delete re-checks that the stored quarantine path is still
 *    inside the configured quarantine directory.
 *  - The index is written through a sibling temp file and renamed in place.
 */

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
        Platform::make_dir(d);
        return d;
    }
    std::string d;
#ifdef _WIN32
    char temp[MAX_PATH];
    if (GetTempPathA(MAX_PATH, temp))
        d = std::string(temp) + "SentinelXP_Quarantine";
    else
        d = "SentinelXP_Quarantine";
#else
    d = "/var/lib/sentinelxp/quarantine";
#endif
    Platform::make_dir(d);
    return d;
}

namespace {

bool is_regular_nofollow(const std::string& path) {
    return Platform::is_file(path) && !Platform::is_symlink(path);
}

/* Rewrite a user-supplied filename into something that cannot contain a path
   separator, control characters or Windows-reserved punctuation.  The result
   is only ever used as the final component below quarantine_dir(). */
std::string safe_component(const std::string& name) {
    std::string out;
    for (size_t i = 0; i < name.size() && out.size() < 96; i++) {
        unsigned char c = (unsigned char)name[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_') {
            out += (char)c;
        } else {
            out += '_';
        }
    }
    if (out.empty() || out == "." || out == "..") out = "item";
    return out;
}

#ifndef _WIN32
/* Exclusive create + copy.  Returns false if the destination already exists
   (or on any I/O error) and never truncates an existing file. */
bool copy_no_clobber(const std::string& from, const std::string& to) {
    int in = open(from.c_str(), O_RDONLY);
    if (in < 0) return false;
    int out = open(to.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (out < 0) { close(in); return false; }

    char buf[65536];
    bool ok = true;
    for (;;) {
        ssize_t n = read(in, buf, sizeof(buf));
        if (n == 0) break;
        if (n < 0) {
            if (errno == EINTR) continue;
            ok = false;
            break;
        }
        ssize_t written = 0;
        while (written < n) {
            ssize_t w = write(out, buf + written, (size_t)(n - written));
            if (w < 0) {
                if (errno == EINTR) continue;
                ok = false;
                break;
            }
            written += w;
        }
        if (!ok) break;
    }
    if (close(out) != 0) ok = false;
    close(in);
    if (!ok) unlink(to.c_str());
    return ok;
}
#endif

/* Replace '|' and line breaks so a single index line can never be split or
   turned into extra records by a crafted threat name. */
std::string index_field(const std::string& value) {
    std::string out = value;
    for (size_t i = 0; i < out.size(); i++) {
        if (out[i] == '|' || out[i] == '\n' || out[i] == '\r') out[i] = ' ';
    }
    return out;
}

}  /* namespace */

std::string QuarantineManager::generate_quarantine_path(const std::string& original_path) {
    std::string filename = Platform::basename(original_path);
    std::string base = safe_component(filename);
    std::string qdir = quarantine_dir();

    for (int attempt = 0; attempt < 64; attempt++) {
        std::string candidate = Platform::join(
            qdir, base + "." + Str::random_hex(8) + ".quarantine");
        if (!Platform::exists(candidate)) return candidate;
    }
    return std::string();   /* extremely unlikely */
}

bool QuarantineManager::move_file(const std::string& from, const std::string& to) {
    if (!is_regular_nofollow(from)) return false;
    if (to.empty() || Platform::exists(to)) return false;

#ifdef _WIN32
    /* MoveFileA does not overwrite an existing destination.  The fallback uses
       CopyFileA(..., TRUE) so a race can only make the operation fail. */
    if (MoveFileA(from.c_str(), to.c_str())) return true;
    if (!CopyFileA(from.c_str(), to.c_str(), TRUE)) return false;
    if (!DeleteFileA(from.c_str())) {
        DeleteFileA(to.c_str());
        return false;
    }
    return true;
#else
    /* A hard link is atomic and fails if the destination exists.  When the
       source and the quarantine dir are on different filesystems, fall back
       to an exclusive copy. */
    if (link(from.c_str(), to.c_str()) == 0) {
        if (unlink(from.c_str()) == 0) return true;
        unlink(to.c_str());
        return false;
    }
    if (!copy_no_clobber(from, to)) return false;
    if (unlink(from.c_str()) != 0) {
        unlink(to.c_str());
        return false;
    }
    return true;
#endif
}

bool QuarantineManager::quarantine_file(const std::string& filepath,
                                        const std::string& threat_name) {
    if (filepath.empty()) return false;
    if (!is_regular_nofollow(filepath)) return false;

    std::string qdir = quarantine_dir();

    /* Quarantining something that already lives in quarantine would just
       shuffle it around (and could overwrite an index-referenced file). */
    if (Platform::is_within(filepath, qdir)) return false;

    std::string quarantine_path = generate_quarantine_path(filepath);
    if (quarantine_path.empty()) return false;
    if (!Platform::is_within(quarantine_path, qdir)) return false;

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
    if (t) strftime(timebuf, sizeof(timebuf), "%Y-%m-%d %H:%M:%S", t);
    else timebuf[0] = '\0';
    entry.timestamp = std::string(timebuf);

    app_state.quarantine_entries.push_back(entry);
    app_state.files_quarantined++;
    save_quarantine_index();
    return true;
}

bool QuarantineManager::restore_file(int index) {
    if (index < 0 || index >= (int)app_state.quarantine_entries.size())
        return false;

    QuarantineEntry entry = app_state.quarantine_entries[index];

    std::string qdir = quarantine_dir();
    if (!Platform::is_within(entry.quarantine_path, qdir)) return false;
    if (!is_regular_nofollow(entry.quarantine_path)) return false;

    /* Restore must never overwrite an existing file or a directory. */
    if (entry.original_path.empty()) return false;
    if (Platform::exists(entry.original_path)) return false;
    if (Platform::is_symlink(entry.original_path)) return false;
    if (Platform::is_within(entry.original_path, qdir)) return false;

    std::string parent = Platform::dirname(entry.original_path);
    if (!parent.empty() && !Platform::is_dir(parent)) return false;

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

    QuarantineEntry entry = app_state.quarantine_entries[index];

    std::string qdir = quarantine_dir();
    if (!Platform::is_within(entry.quarantine_path, qdir)) return false;
    if (!is_regular_nofollow(entry.quarantine_path)) return false;

    if (!Platform::delete_file(entry.quarantine_path))
        return false;

    app_state.quarantine_entries.erase(
        app_state.quarantine_entries.begin() + index);
    save_quarantine_index();
    return true;
}

bool QuarantineManager::delete_all() {
    /* Iterate from the end so erase() does not invalidate pending indexes. */
    for (int i = (int)app_state.quarantine_entries.size() - 1; i >= 0; i--) {
        delete_file(i);
    }
    return app_state.quarantine_entries.empty();
}

bool QuarantineManager::restore_all() {
    for (int i = (int)app_state.quarantine_entries.size() - 1; i >= 0; i--) {
        if (!restore_file(i)) return false;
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
    std::string path = Platform::join(quarantine_dir(), "quarantine.idx");
    std::ifstream f(path.c_str());
    if (!f.is_open()) return false;

    std::string qdir = quarantine_dir();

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
            /* Ignore records that do not point inside the quarantine dir;
               a tampered index must never make us touch arbitrary files. */
            if (entry.quarantine_path.empty()) continue;
            if (!Platform::is_within(entry.quarantine_path, qdir)) continue;
            if (entry.original_path.empty()) continue;
            app_state.quarantine_entries.push_back(entry);
        }
    }
    f.close();
    return true;
}

bool QuarantineManager::save_quarantine_index() {
    std::string dir = quarantine_dir();
    if (dir.empty()) return false;

    std::string final_path = Platform::join(dir, "quarantine.idx");
    std::string tmp_path = Platform::join(
        dir, "quarantine.idx." + Str::random_hex(8) + ".tmp");

    std::ofstream f(tmp_path.c_str());
    if (!f.is_open()) return false;

    f << "# SentinelXP Quarantine Index\n";
    f << "# original_path|quarantine_path|hash|threat_name|timestamp\n";

    for (size_t i = 0; i < app_state.quarantine_entries.size(); i++) {
        const QuarantineEntry& e = app_state.quarantine_entries[i];
        f << index_field(e.original_path) << "|"
          << index_field(e.quarantine_path) << "|"
          << index_field(e.hash) << "|"
          << index_field(e.threat_name) << "|"
          << index_field(e.timestamp) << "\n";
    }
    f.close();

    if (!f.good() && !f.eof()) {
        std::remove(tmp_path.c_str());
        return false;
    }

    if (!Platform::replace_file(tmp_path, final_path)) {
        std::remove(tmp_path.c_str());
        return false;
    }
    return true;
}
