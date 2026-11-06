#ifndef SENTINEL_HASH_DB_H
#define SENTINEL_HASH_DB_H

#include <string>
#include <vector>
#include <map>

/*
 * Malware hash database.
 *
 * Supports SHA-256 (primary), MD5 and SHA-1 lookups plus fuzzy matching.
 * Emulates the "Hash comparer" and "Hash maker" modules from ideas.txt.
 *
 * Import formats:
 *   - Native:  sha256|md5|sha1|ssdeep|name|category|severity
 *              (older 5-field files sha256|md5|name|category|severity still load)
 *   - MalwareBazaar CSV (see import_malwarebazaar()).
 *   - Generic "one hash per line" files.
 */

struct HashEntry {
    std::string sha256;
    std::string md5;
    std::string sha1;
    std::string ssdeep;
    std::string name;      /* threat name / signature */
    std::string category;  /* family / file type / "test" */
    int severity;          /* 0..10 */

    HashEntry() : severity(0) {}
};

struct ImportStats {
    int imported;
    int skipped;
    ImportStats() : imported(0), skipped(0) {}
};

class HashDatabase {
public:
    HashDatabase();

    /* Persistence */
    bool load(const std::string& path);
    bool save(const std::string& path) const;

    /* Importers */
    bool import_malwarebazaar(const std::string& csv_path, ImportStats& stats);
    bool import_hash_file(const std::string& path, ImportStats& stats);
    void load_builtin_hashes();

    /* Lookup */
    bool lookup_sha256(const std::string& hash, HashEntry& result) const;
    bool lookup_md5(const std::string& hash, HashEntry& result) const;
    bool lookup_sha1(const std::string& hash, HashEntry& result) const;
    bool lookup(const std::string& sha256, const std::string& md5,
                HashEntry& result) const;   /* tries both, sha256 first */

    /* Fuzzy (ssdeep when available, else conservative hex-distance fallback) */
    bool fuzzy_match(const std::string& hash, std::vector<HashEntry>& results,
                     int threshold = 3) const;
    bool fuzzy_match_ssdeep(const std::string& ssdeep,
                            std::vector<HashEntry>& results) const;

    void add_entry(const HashEntry& entry);
    void remove_entry(const std::string& sha256);
    int count() const;
    void clear();

    /* Hashing helpers (bundled SHA-256/MD5, XP-safe) */
    static std::string compute_sha256_file(const std::string& filepath);
    static std::string compute_md5_file(const std::string& filepath);
    static std::string compute_sha256_buffer(const unsigned char* data, size_t len);
    static std::string compute_md5_buffer(const unsigned char* data, size_t len);

private:
    std::map<std::string, HashEntry> sha256_index;
    std::map<std::string, HashEntry> md5_index;
    std::map<std::string, HashEntry> sha1_index;
    std::vector<HashEntry> entries;

    int hamming_distance(const std::string& a, const std::string& b) const;
};

#endif /* SENTINEL_HASH_DB_H */
