#ifndef SENTINEL_YARA_H
#define SENTINEL_YARA_H

#include <string>
#include <vector>
#include <cstddef>

/*
 * Small self-contained YARA-style rule engine.
 *
 * It parses a useful subset of the YARA rule language (no libyara
 * dependency) and scans buffers/files for matching rules:
 *
 *   rule Name : optional_tags {
 *       meta:
 *           description = "text"
 *           author      = "someone"
 *           severity    = 8
 *       strings:
 *           $a   = "literal" nocase
 *           $b   = "wide" wide
 *           $hex = { 4D 5A ?? 00 [4-6] }
 *           $re  = /regex/i          (/// values are matched as literals)
 *       condition:
 *           any of them and filesize < 1048576
 *   }
 *
 * Supported condition syntax: $id, them, any/all/N of them, and, or, not,
 * parentheses and filesize / numeric comparisons (< > <= >= == !=).
 *
 * Malformed rules are skipped (a warning is logged) instead of aborting the
 * whole load, so a partially corrupt rule file never crashes a scan.
 */

class YaraEngine {
public:
    YaraEngine();
    ~YaraEngine();

    /* Load one rule file.  Returns true when at least one rule was parsed. */
    bool load_file(const std::string& path);

    /* Load every *.yar / *.yara file inside dir (non-recursive). */
    bool load_directory(const std::string& dir);

    /* Parse rules from an in-memory buffer.  source_name is only used for
       diagnostics.  Returns true when at least one rule was parsed. */
    bool load_string(const std::string& text, const std::string& source_name);

    int rule_count() const;
    void clear();

    struct Match {
        std::string rule;
        std::string description;
        std::string author;
        std::string tag;
        int severity;                            /* 0..10 */
        std::vector<std::string> matched_strings; /* "$a", "$b", ... */

        Match() : severity(0) {}
    };

    std::vector<Match> scan_file(const std::string& path) const;
    std::vector<Match> scan_buffer(const unsigned char* data, size_t len,
                                   const std::string& name) const;

private:
    struct Impl;
    Impl* impl_;

    /* Non-copyable (owns parsed rules). */
    YaraEngine(const YaraEngine&);
    YaraEngine& operator=(const YaraEngine&);
};

#endif /* SENTINEL_YARA_H */
