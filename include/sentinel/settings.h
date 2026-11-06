#ifndef SETTINGS_H
#define SETTINGS_H

#include "app_state.h"
#include <string>

class Settings {
public:
    Settings();
    bool load(const std::string& path, AppState& state);
    bool save(const std::string& path, const AppState& state);
    void set_defaults(AppState& state);

private:
    std::string trim(const std::string& s);
    bool parse_bool(const std::string& val);
    int parse_int(const std::string& val);
};

#endif
