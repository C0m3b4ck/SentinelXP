#ifndef SENTINEL_SERVICES_H
#define SENTINEL_SERVICES_H

#include <string>

/*
 * Direct Windows service control (Service Control Manager).
 *
 * HardeningSurvey disables services as part of a *plan* (questionnaire
 * answers -> report -> apply).  This module is the low-level counterpart
 * used by the Fortification UI: set one service's start state right now.
 *
 *   enable  -> start type AUTO_START, service started if not running.
 *   disable -> start type DISABLED, service stopped if running.
 *
 * Safety: critical system services (RPC, EventLog, SAM, ...) are refused -
 * the same blocklist HardeningSurvey::is_critical_service() uses - so a
 * misclick cannot take the machine down.  Both operations need administrator
 * rights; failures come back as plain-language text in `err`.
 */
class Services {
public:
    static bool set_enabled(const std::string& service_name, bool enable,
                            std::string& err);
};

#endif /* SENTINEL_SERVICES_H */