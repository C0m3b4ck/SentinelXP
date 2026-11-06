#ifndef INTEGRITY_H
#define INTEGRITY_H

#include "app_state.h"
#include <string>
#include <vector>

struct IntegrityCheckEntry {
    std::string filepath;
    std::string expected_hash;
    bool required;
    std::string description;
};

class IntegrityChecker {
public:
    IntegrityChecker(AppState& state);

    bool run_check();
    bool run_check_custom(const std::string& list_path);
    void stop_check();

    std::vector<IntegrityResult> get_results() const;
    int get_pass_count() const;
    int get_fail_count() const;
    double get_score() const;

    void load_default_checklist();
    bool load_custom_checklist(const std::string& path);
    bool save_checklist(const std::string& path) const;

    bool is_running() const;

private:
    AppState& app_state;
    std::vector<IntegrityCheckEntry> checklist;
    std::vector<IntegrityResult> results;
    bool running;
    bool cancelled;

    bool check_file_entry(const IntegrityCheckEntry& entry, IntegrityResult& result);
    bool file_exists(const std::string& path) const;
    bool file_readable(const std::string& path) const;
    size_t file_size(const std::string& path) const;
};

#endif
