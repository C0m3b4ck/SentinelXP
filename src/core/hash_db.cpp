#include "sentinel/hash_db.h"
#include "sentinel/hash_algos.h"
#include <fstream>
#include <sstream>
#include <cstring>
#include <cstdio>
#include <algorithm>
#include <cctype>

/* ------------------------------------------------------------------ */
/* small helpers                                                       */
/* ------------------------------------------------------------------ */

static std::string hdb_trim(const std::string& s) {
    size_t a = s.find_first_not_of(" \t\r\n\"");
    if (a == std::string::npos) return "";
    size_t b = s.find_last_not_of(" \t\r\n\"");
    return s.substr(a, b - a + 1);
}

static std::string hdb_lower(const std::string& s) {
    std::string r = s;
    std::transform(r.begin(), r.end(), r.begin(), ::tolower);
    return r;
}

/* Split one CSV line honouring double quotes. */
static std::vector<std::string> hdb_split_csv(const std::string& line) {
    std::vector<std::string> out;
    std::string field;
    bool in_quotes = false;
    for (size_t i = 0; i < line.size(); i++) {
        char c = line[i];
        if (in_quotes) {
            if (c == '"') {
                if (i + 1 < line.size() && line[i + 1] == '"') { field += '"'; i++; }
                else in_quotes = false;
            } else {
                field += c;
            }
        } else {
            if (c == '"') in_quotes = true;
            else if (c == ',') { out.push_back(field); field.clear(); }
            else field += c;
        }
    }
    out.push_back(field);
    return out;
}

static bool hdb_is_hex(const std::string& s, size_t expected_len) {
    if (s.size() != expected_len) return false;
    for (size_t i = 0; i < s.size(); i++)
        if (!isxdigit((unsigned char)s[i])) return false;
    return true;
}

/* ------------------------------------------------------------------ */
/* construction / indices                                              */
/* ------------------------------------------------------------------ */

HashDatabase::HashDatabase() {}

void HashDatabase::clear() {
    entries.clear();
    sha256_index.clear();
    md5_index.clear();
    sha1_index.clear();
}

void HashDatabase::add_entry(const HashEntry& entry) {
    entries.push_back(entry);
    if (!entry.sha256.empty()) sha256_index[hdb_lower(entry.sha256)] = entry;
    if (!entry.md5.empty())    md5_index[hdb_lower(entry.md5)] = entry;
    if (!entry.sha1.empty())   sha1_index[hdb_lower(entry.sha1)] = entry;
}

void HashDatabase::remove_entry(const std::string& sha256) {
    std::string key = hdb_lower(sha256);
    for (size_t i = 0; i < entries.size(); i++) {
        if (hdb_lower(entries[i].sha256) == key) {
            if (!entries[i].md5.empty())  md5_index.erase(hdb_lower(entries[i].md5));
            if (!entries[i].sha1.empty()) sha1_index.erase(hdb_lower(entries[i].sha1));
            entries.erase(entries.begin() + i);
            break;
        }
    }
    sha256_index.erase(key);
}

int HashDatabase::count() const { return (int)entries.size(); }

/* ------------------------------------------------------------------ */
/* persistence                                                         */
/* ------------------------------------------------------------------ */

bool HashDatabase::save(const std::string& path) const {
    std::ofstream f(path.c_str(), std::ios::trunc);
    if (!f.is_open()) return false;

    f << "# SentinelXP Malware Hash Database\n";
    f << "# sha256|md5|sha1|ssdeep|name|category|severity\n";
    for (size_t i = 0; i < entries.size(); i++) {
        const HashEntry& e = entries[i];
        f << e.sha256 << "|" << e.md5 << "|" << e.sha1 << "|" << e.ssdeep << "|"
          << e.name << "|" << e.category << "|" << e.severity << "\n";
    }
    f.close();
    return true;
}

bool HashDatabase::load(const std::string& path) {
    std::ifstream f(path.c_str());
    if (!f.is_open()) return false;

    clear();
    std::string line;
    while (std::getline(f, line)) {
        if (line.empty() || line[0] == '#') continue;

        std::vector<std::string> parts;
        std::string part;
        std::istringstream iss(line);
        while (std::getline(iss, part, '|')) parts.push_back(part);

        if (parts.size() >= 7) {
            HashEntry e;
            e.sha256 = hdb_trim(parts[0]);
            e.md5    = hdb_trim(parts[1]);
            e.sha1   = hdb_trim(parts[2]);
            e.ssdeep = hdb_trim(parts[3]);
            e.name     = hdb_trim(parts[4]);
            e.category = hdb_trim(parts[5]);
            e.severity = atoi(parts[6].c_str());
            add_entry(e);
        } else if (parts.size() >= 5) {
            HashEntry e;
            e.sha256 = hdb_trim(parts[0]);
            e.md5    = hdb_trim(parts[1]);
            e.name     = hdb_trim(parts[2]);
            e.category = hdb_trim(parts[3]);
            e.severity = atoi(parts[4].c_str());
            add_entry(e);
        } else if (parts.size() == 1 && hdb_is_hex(hdb_trim(parts[0]), 64)) {
            HashEntry e;
            e.sha256 = hdb_trim(parts[0]);
            e.name = "Unknown.Gen";
            e.category = "hash-only";
            e.severity = 5;
            add_entry(e);
        }
    }
    f.close();
    return true;
}

/* ------------------------------------------------------------------ */
/* importers                                                           */
/* ------------------------------------------------------------------ */

bool HashDatabase::import_hash_file(const std::string& path, ImportStats& stats) {
    std::ifstream f(path.c_str());
    if (!f.is_open()) return false;

    std::string line;
    while (std::getline(f, line)) {
        line = hdb_trim(line);
        if (line.empty() || line[0] == '#') continue;
        std::string hash = hdb_lower(line);
        if (hash.size() == 32 && hdb_is_hex(hash, 32)) {
            HashEntry e; e.md5 = hash; e.name = "Unknown.MD5"; e.category = "hash-only"; e.severity = 5;
            add_entry(e); stats.imported++;
        } else if (hash.size() == 40 && hdb_is_hex(hash, 40)) {
            HashEntry e; e.sha1 = hash; e.name = "Unknown.SHA1"; e.category = "hash-only"; e.severity = 5;
            add_entry(e); stats.imported++;
        } else if (hash.size() == 64 && hdb_is_hex(hash, 64)) {
            HashEntry e; e.sha256 = hash; e.name = "Unknown.SHA256"; e.category = "hash-only"; e.severity = 5;
            add_entry(e); stats.imported++;
        } else {
            stats.skipped++;
        }
    }
    return true;
}

bool HashDatabase::import_malwarebazaar(const std::string& csv_path, ImportStats& stats) {
    std::ifstream f(csv_path.c_str());
    if (!f.is_open()) return false;

    std::string line;
    if (!std::getline(f, line)) return false;

    /* Detect header. */
    int i_sha256 = 0, i_md5 = 1, i_sha1 = 2, i_name = 4,
        i_type = 5, i_sig = 7, i_ssdeep = 10;
    bool has_header = (hdb_lower(line).find("sha256") != std::string::npos);

    if (has_header) {
        std::vector<std::string> cols = hdb_split_csv(line);
        for (size_t i = 0; i < cols.size(); i++) {
            std::string c = hdb_lower(hdb_trim(cols[i]));
            if (c == "sha256_hash") i_sha256 = (int)i;
            else if (c == "md5_hash") i_md5 = (int)i;
            else if (c == "sha1_hash") i_sha1 = (int)i;
            else if (c == "file_name") i_name = (int)i;
            else if (c == "file_type_guess") i_type = (int)i;
            else if (c == "signature") i_sig = (int)i;
            else if (c == "ssdeep") i_ssdeep = (int)i;
        }
    } else {
        f.clear();
        f.seekg(0);
    }

    while (std::getline(f, line)) {
        if (line.empty()) continue;
        std::vector<std::string> cols = hdb_split_csv(line);
        if ((int)cols.size() <= i_sha256) { stats.skipped++; continue; }

        std::string sha256 = hdb_lower(hdb_trim(cols[i_sha256]));
        if (!hdb_is_hex(sha256, 64)) { stats.skipped++; continue; }

        HashEntry e;
        e.sha256 = sha256;
        if (i_md5 < (int)cols.size())     e.md5    = hdb_lower(hdb_trim(cols[i_md5]));
        if (i_sha1 < (int)cols.size())    e.sha1   = hdb_lower(hdb_trim(cols[i_sha1]));
        if (i_ssdeep < (int)cols.size())  e.ssdeep = hdb_trim(cols[i_ssdeep]);
        if (i_sig < (int)cols.size())     e.name   = hdb_trim(cols[i_sig]);
        if (e.name.empty() && i_name < (int)cols.size()) e.name = hdb_trim(cols[i_name]);
        if (e.name.empty()) e.name = "MalwareBazaar.Sample";
        if (i_type < (int)cols.size())    e.category = hdb_trim(cols[i_type]);
        e.severity = e.name.find("Unknown") == std::string::npos ? 8 : 5;

        add_entry(e);
        stats.imported++;
    }
    return true;
}

/* ------------------------------------------------------------------ */
/* lookups                                                             */
/* ------------------------------------------------------------------ */

bool HashDatabase::lookup_sha256(const std::string& hash, HashEntry& result) const {
    std::map<std::string, HashEntry>::const_iterator it = sha256_index.find(hdb_lower(hash));
    if (it != sha256_index.end()) { result = it->second; return true; }
    return false;
}

bool HashDatabase::lookup_md5(const std::string& hash, HashEntry& result) const {
    std::map<std::string, HashEntry>::const_iterator it = md5_index.find(hdb_lower(hash));
    if (it != md5_index.end()) { result = it->second; return true; }
    return false;
}

bool HashDatabase::lookup_sha1(const std::string& hash, HashEntry& result) const {
    std::map<std::string, HashEntry>::const_iterator it = sha1_index.find(hdb_lower(hash));
    if (it != sha1_index.end()) { result = it->second; return true; }
    return false;
}

bool HashDatabase::lookup(const std::string& sha256, const std::string& md5,
                          HashEntry& result) const {
    if (!sha256.empty() && lookup_sha256(sha256, result)) return true;
    if (!md5.empty() && lookup_md5(md5, result)) return true;
    return false;
}

/* ------------------------------------------------------------------ */
/* fuzzy matching                                                      */
/* ------------------------------------------------------------------ */

int HashDatabase::hamming_distance(const std::string& a, const std::string& b) const {
    if (a.length() != b.length())
        return (int)(a.length() > b.length() ? a.length() : b.length());
    int dist = 0;
    for (size_t i = 0; i < a.length(); i++)
        if (a[i] != b[i]) dist++;
    return dist;
}

/* Levenshtein distance, used to compare ssdeep signature strings. */
static int hdb_edit_distance(const std::string& a, const std::string& b) {
    size_t n = a.size(), m = b.size();
    if (n == 0) return (int)m;
    if (m == 0) return (int)n;
    std::vector<int> prev(m + 1), cur(m + 1);
    for (size_t j = 0; j <= m; j++) prev[j] = (int)j;
    for (size_t i = 1; i <= n; i++) {
        cur[0] = (int)i;
        for (size_t j = 1; j <= m; j++) {
            int cost = (a[i - 1] == b[j - 1]) ? 0 : 1;
            int v = prev[j] + 1;
            if (cur[j - 1] + 1 < v) v = cur[j - 1] + 1;
            if (prev[j - 1] + cost < v) v = prev[j - 1] + cost;
            cur[j] = v;
        }
        prev.swap(cur);
    }
    return prev[m];
}

/* Returns 0..100 similarity between two ssdeep signatures. */
static int hdb_ssdeep_similarity(const std::string& a, const std::string& b) {
    size_t c1 = a.find(':'), c2 = a.find(':');
    if (c1 == std::string::npos || c2 == std::string::npos) return 0;
    std::string a1 = a.substr(c1 + 1);
    std::string b1 = b.substr(c2 + 1);
    size_t d1 = a1.find(':'), d2 = b1.find(':');
    std::string a2 = (d1 == std::string::npos) ? a1 : a1.substr(d1 + 1);
    std::string b2 = (d2 == std::string::npos) ? b1 : b1.substr(d2 + 1);
    if (d1 != std::string::npos) a1 = a1.substr(0, d1);
    if (d2 != std::string::npos) b1 = b1.substr(0, d2);

    int total = 0, count = 0;
    if (!a1.empty() && !b1.empty()) {
        int d = hdb_edit_distance(a1, b1);
        int m = (int)(a1.size() > b1.size() ? a1.size() : b1.size());
        total += m ? (100 - d * 100 / m) : 0; count++;
    }
    if (!a2.empty() && !b2.empty()) {
        int d = hdb_edit_distance(a2, b2);
        int m = (int)(a2.size() > b2.size() ? a2.size() : b2.size());
        total += m ? (100 - d * 100 / m) : 0; count++;
    }
    return count ? total / count : 0;
}

bool HashDatabase::fuzzy_match_ssdeep(const std::string& ssdeep,
                                      std::vector<HashEntry>& results) const {
    results.clear();
    if (ssdeep.empty()) return false;
    for (size_t i = 0; i < entries.size(); i++) {
        if (entries[i].ssdeep.empty()) continue;
        if (hdb_ssdeep_similarity(ssdeep, entries[i].ssdeep) >= 75)
            results.push_back(entries[i]);
    }
    return !results.empty();
}

bool HashDatabase::fuzzy_match(const std::string& hash, std::vector<HashEntry>& results,
                               int threshold) const {
    results.clear();
    for (size_t i = 0; i < entries.size(); i++) {
        int dist = hamming_distance(hash, entries[i].sha256);
        if (dist <= threshold && dist > 0)
            results.push_back(entries[i]);
    }
    return !results.empty();
}

/* ------------------------------------------------------------------ */
/* bundled hashing                                                     */
/* ------------------------------------------------------------------ */

std::string HashDatabase::compute_sha256_file(const std::string& filepath) {
    return Sha256::file(filepath);
}

std::string HashDatabase::compute_md5_file(const std::string& filepath) {
    return Md5::file(filepath);
}

std::string HashDatabase::compute_sha256_buffer(const unsigned char* data, size_t len) {
    return sentinel_sha256_buffer(data, len);
}

std::string HashDatabase::compute_md5_buffer(const unsigned char* data, size_t len) {
    return sentinel_md5_buffer(data, len);
}

void HashDatabase::load_builtin_hashes() {
    /* Never seed the hash of an empty (0-byte) file here: empty files are
       ubiquitous on real systems (Windows shell placeholders in SendTo,
       empty logs, ...), and seeding e3b0c442.../d41d8cd9... turned every
       0-byte file on disk into a "threat" (false positives reported on XP:
       MAPIMail, Desklink, My Documents.mydocs).  Tests that need an
       empty-file entry can add one to their own database instance. */

    /* EICAR test file (standard 68-byte antivirus test string). */
    HashEntry e2;
    e2.sha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
    e2.md5 = "44d88612fea8a8f36de82e1278abb02f";
    e2.name = "EICAR-Test-File";
    e2.category = "test";
    e2.severity = 1;
    add_entry(e2);
}
