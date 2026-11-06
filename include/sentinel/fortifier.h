#ifndef FORTIFIER_H
#define FORTIFIER_H

#include "app_state.h"
#include <string>
#include <vector>

struct PortRule {
    unsigned short port;
    std::string name;
    std::string description;
    bool block;
    bool enabled;
};

struct ExploitRule {
    std::string name;
    std::string description;
    std::string cve_id;
    int severity;
    bool patched;
};

class Fortifier {
public:
    Fortifier(AppState& state);

    bool load_rules(const std::string& path);
    bool save_rules(const std::string& path);

    bool block_port(unsigned short port);
    bool unblock_port(unsigned short port);
    bool is_port_blocked(unsigned short port) const;

    std::vector<PortRule> get_rules() const;
    std::vector<ExploitRule> get_exploit_status() const;

    bool apply_all_rules();
    bool restore_all_rules();

    void load_default_rules();

private:
    AppState& app_state;
    std::vector<PortRule> port_rules;
    std::vector<ExploitRule> exploit_rules;

#ifdef _WIN32
    bool add_firewall_rule(const std::string& name, unsigned short port);
    bool remove_firewall_rule(const std::string& name);
#else
    bool add_iptables_rule(unsigned short port);
    bool remove_iptables_rule(unsigned short port);
#endif
};

#endif
