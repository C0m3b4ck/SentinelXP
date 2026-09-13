#ifndef HASH_DB_H
#define HASH_DB_H

#include <string>
#include <vector>
#include <map>

struct HashEntry {
    std::string sha256;
    std::string md5;
    std::string name;
    std::string category;
    int severity;
};

class HashDatabase {
public:
    HashDatabase();

    bool load(const std::string& path);
    bool save(const std::string& path);
    bool lookup_sha256(const std::string& hash, HashEntry& result) const;
    bool lookup_md5(const std::string& hash, HashEntry& result) const;
    bool fuzzy_match(const std::string& hash, std::vector<HashEntry>& results, int threshold = 3) const;
    void add_entry(const HashEntry& entry);
    void remove_entry(const std::string& sha256);
    int count() const;
    void load_builtin_hashes();

    static std::string compute_sha256_file(const std::string& filepath);
    static std::string compute_md5_file(const std::string& filepath);
    static std::string compute_sha256_buffer(const unsigned char* data, size_t len);
    static std::string compute_md5_buffer(const unsigned char* data, size_t len);

private:
    std::map<std::string, HashEntry> sha256_index;
    std::map<std::string, HashEntry> md5_index;
    std::vector<HashEntry> entries;

    int hamming_distance(const std::string& a, const std::string& b) const;
};

#endif
