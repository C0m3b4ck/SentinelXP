#ifndef QUARANTINE_H
#define QUARANTINE_H

#include "app_state.h"
#include <string>
#include <vector>

class QuarantineManager {
public:
    QuarantineManager(AppState& state);

    bool quarantine_file(const std::string& filepath, const std::string& threat_name);
    bool restore_file(int index);
    bool delete_file(int index);
    bool delete_all();

    std::vector<QuarantineEntry> get_entries() const;
    int count() const;
    bool load_quarantine_index();
    bool save_quarantine_index();

    bool restore_all();

private:
    AppState& app_state;

    std::string quarantine_dir() const;
    std::string generate_quarantine_path(const std::string& original_path);
    bool move_file(const std::string& from, const std::string& to);
};

#endif
