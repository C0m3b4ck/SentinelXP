#ifndef SENTINEL_HARDENING_SURVEY_H
#define SENTINEL_HARDENING_SURVEY_H

#include <string>
#include <vector>
#include <map>

#include "sentinel/fortifier.h"

/*
 * Hardening survey (usage questionnaire).
 *
 * Lowers the attack surface by turning a user's PLAIN-LANGUAGE usage answers
 * into concrete hardening actions. Instead of asking "disable the Print Spooler
 * *service*?" it asks "Do you use a printer with this computer?" - a question
 * any person can answer. Every answer maps to the Windows services and ports
 * that exist only for that feature.
 *
 * Safety rules:
 *   - Unanswered questions change NOTHING (safe default).
 *   - A "yes" answer recommends nothing for that feature.
 *   - Services flagged critical (RPC, EventLog, PlugPlay, DCOM, SAM, DHCP, ...)
 *     are NEVER touched, even if a question maps to them.
 *   - Apply is dry-run-able: apply(report, true) reports exactly what WOULD
 *     change without touching the OS.
 *   - The module is local and offline; answers persist in settings/hardening.conf.
 *
 * The analysis (build_report) is pure data - no OS calls - so it is fully
 * testable on any host. Only apply() touches the operating system, and only on
 * Windows for services; port blocking is delegated to Fortifier.
 */

struct SurveyTarget {
    std::string service_name;   /* SCM key name, e.g. "Spooler" */
    std::string display_name;   /* human name, e.g. "Print Spooler" */
    SurveyTarget() {}
    SurveyTarget(const std::string& n, const std::string& d)
        : service_name(n), display_name(d) {}
};

struct SurveyQuestion {
    std::string id;             /* stable id, e.g. "printer" */
    std::string question;       /* plain language, e.g. "Do you use a printer with this computer?" */
    std::string help;           /* what the answer controls, shown in the UI */
    std::vector<SurveyTarget> services;  /* disabled when the answer is "no" */
    std::vector<unsigned short> ports;   /* blocked when the answer is "no" */

    SurveyQuestion() {}
};

struct ServiceRecommendation {
    std::string service_name;
    std::string display_name;
    bool disable;          /* this survey wants the service disabled */
    bool is_critical;      /* engine refuses to touch it */
    bool applied;          /* set true by apply() when the change succeeded */
    std::string why;       /* plain-language reason from the answer */
    std::string error;     /* failure detail from apply() */

    ServiceRecommendation()
        : disable(false), is_critical(false), applied(false) {}
};

struct HardeningReport {
    std::vector<ServiceRecommendation> services;      /* what a "no" answer disables */
    std::vector<ServiceRecommendation> critical_refused; /* mapped but protected */
    std::vector<PortRule> ports_to_block;             /* ports a "no" answer blocks */
    int questions_answered;
    int questions_total;
    bool requires_admin;   /* set by apply() when elevation was needed */

    HardeningReport()
        : questions_answered(0), questions_total(0), requires_admin(false) {}
};

struct LocalServiceState {
    std::string service_name;
    std::string display_name;
    bool present;          /* exists on this machine (SCM) */
    bool running;          /* currently started */
    bool critical;
    std::vector<std::string> related_questions;
    LocalServiceState() : present(false), running(false), critical(false) {}
};

struct ApplyResult {
    int services_disabled;      /* actually changed (0 in dry-run) */
    int services_would_disable; /* computed regardless of dry-run */
    int ports_blocked;          /* actually blocked (0 in dry-run) */
    int ports_would_block;      /* computed regardless of dry-run */
    int failures;
    bool requires_admin;
    std::vector<std::string> errors;

    ApplyResult()
        : services_disabled(0), services_would_disable(0),
          ports_blocked(0), ports_would_block(0),
          failures(0), requires_admin(false) {}
};

class HardeningSurvey {
public:
    HardeningSurvey();

    /* Built-in questionnaire (pure data, no OS calls). */
    static const std::vector<SurveyQuestion>& questions();
    static const SurveyQuestion* find_question(const std::string& id);
    static int question_count();

    /* Answers: "Do you use a printer with this computer?" -> use_it. */
    void set_answer(const std::string& question_id, bool use_it);
    void clear_answers();
    bool get_answer(const std::string& question_id, bool& use_it) const;
    std::vector<std::string> answered_ids() const;

    /* Persistence: one "<id>=yes|no" per line, "#" comments allowed. */
    bool load_answers(const std::string& path);
    bool save_answers(const std::string& path) const;

    /* Pure analysis - computes the plan, changes nothing. */
    HardeningReport build_report() const;

    /*
     * Apply the report. dry_run=true returns the plan without touching anything.
     * Services are changed through the Service Control Manager (Windows only,
     * needs admin; the failure is reported as requires_admin). Ports are blocked
     * through `fortifier` when a non-NULL instance is given.
     */
    ApplyResult apply(const HardeningReport& report, bool dry_run,
                      Fortifier* fortifier);

    /* Services that the survey cares about, with their live state on this
     * machine. Windows-only enumeration; empty on POSIX hosts. */
    std::vector<LocalServiceState> survey_mapped_services() const;

    static bool is_critical_service(const std::string& service_name);

private:
    HardeningSurvey(const HardeningSurvey&);
    HardeningSurvey& operator=(const HardeningSurvey&);

    std::map<std::string, int> answers_;   /* question id -> 1 (yes) / 0 (no) */
};

#endif /* SENTINEL_HARDENING_SURVEY_H */