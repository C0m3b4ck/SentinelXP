#ifndef SENTINEL_UTIL_H
#define SENTINEL_UTIL_H

#include <string>
#include <vector>

/*
 * Small string / number helpers shared by every module.
 * Kept in one place so the rest of the engine stays readable.
 */

class Str {
public:
    static std::string trim(const std::string& s);
    static std::string lower(const std::string& s);
    static std::string upper(const std::string& s);
    static bool iequals(const std::string& a, const std::string& b);
    static bool starts_with(const std::string& s, const std::string& prefix);
    static bool ends_with(const std::string& s, const std::string& suffix);
    static bool contains(const std::string& s, const std::string& needle);
    static std::vector<std::string> split(const std::string& s, char delim);
    static std::vector<std::string> split_ws(const std::string& s);
    static std::string join(const std::vector<std::string>& parts, const std::string& sep);
    static std::string replace_all(const std::string& s, const std::string& from, const std::string& to);
    static std::string itoa(long n);
    static std::string utoa(unsigned long n);
    static long atol_(const std::string& s);
    static std::string hex_encode(const unsigned char* data, size_t len);
    static std::string random_hex(int bytes);

    /* Levenshtein edit distance (used by URL similarity / ssdeep compare). */
    static int edit_distance(const std::string& a, const std::string& b);

    /* 0..100 similarity based on edit distance. */
    static int similarity(const std::string& a, const std::string& b);
};

#endif /* SENTINEL_UTIL_H */
