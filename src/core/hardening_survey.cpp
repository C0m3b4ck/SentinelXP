#include "sentinel/hardening_survey.h"

#include "sentinel/util.h"
#include "sentinel/logger.h"

#include <cstdlib>
#include <fstream>
#include <sstream>

#ifdef _WIN32
#include <windows.h>
#include <winsvc.h>
#endif

/* =====================================================================
 * Built-in questionnaire (plain-language usage questions)
 * ===================================================================== */

HardeningSurvey::HardeningSurvey() {}

const std::vector<SurveyQuestion>& HardeningSurvey::questions() {
    static std::vector<SurveyQuestion>* qs = NULL;
    if (!qs) {
        qs = new std::vector<SurveyQuestion>;

        SurveyQuestion printer;
        printer.id = "printer";
        printer.question = "Do you use a printer with this computer?";
        printer.help = "A printer needs the Print Spooler to queue your print jobs.";
        printer.services.push_back(SurveyTarget("Spooler", "Print Spooler"));
        qs->push_back(printer);

        SurveyQuestion file_sharing;
        file_sharing.id = "file_sharing";
        file_sharing.question =
            "Do you share files or folders with other computers on a network?";
        file_sharing.help =
            "Windows shares files over SMB (ports 139/445). Not sharing? Turn it off "
            "to close the attack surface exploited by EternalBlue.";
        file_sharing.services.push_back(SurveyTarget("lanmanserver", "Server"));
        file_sharing.services.push_back(SurveyTarget("NetBT", "NetBios over Tcpip"));
        file_sharing.ports.push_back(139);
        file_sharing.ports.push_back(445);
        qs->push_back(file_sharing);

        SurveyQuestion remote_desktop;
        remote_desktop.id = "remote_desktop";
        remote_desktop.question =
            "Do you use Remote Desktop to control this computer from another PC?";
        remote_desktop.help =
            "Remote Desktop listens on port 3389. If you never connect to this "
            "computer remotely, it can be closed.";
        remote_desktop.services.push_back(SurveyTarget("TermService", "Terminal Services"));
        remote_desktop.ports.push_back(3389);
        qs->push_back(remote_desktop);

        SurveyQuestion netbios_browsing;
        netbios_browsing.id = "netbios_browsing";
        netbios_browsing.question =
            "Do you browse the Network Neighborhood to see other computers?";
        netbios_browsing.help =
            "The Computer Browser keeps a list of machines on your network. "
            "Modern Windows no longer needs it.";
        netbios_browsing.services.push_back(SurveyTarget("Browser", "Computer Browser"));
        qs->push_back(netbios_browsing);

        SurveyQuestion netmeeting;
        netmeeting.id = "netmeeting";
        netmeeting.question =
            "Do you use NetMeeting to share your screen or receive calls?";
        netmeeting.help =
            "NetMeeting Remote Desktop Sharing lets others view/control your screen. "
            "Unused NetMeeting is a classic XP takeover path.";
        netmeeting.services.push_back(SurveyTarget("mnmsrvc", "NetMeeting Remote Desktop Sharing"));
        qs->push_back(netmeeting);

        SurveyQuestion web_server;
        web_server.id = "web_server";
        web_server.question = "Do you host a website on this computer?";
        web_server.help = "Running a web server exposes this machine on ports 80/443.";
        web_server.services.push_back(SurveyTarget("W3SVC", "World Wide Web Publishing Service"));
        web_server.services.push_back(SurveyTarget("IISADMIN", "IIS Admin Service"));
        web_server.ports.push_back(80);
        web_server.ports.push_back(443);
        qs->push_back(web_server);

        SurveyQuestion ftp_server;
        ftp_server.id = "ftp_server";
        ftp_server.question =
            "Do you let other people download files from this computer (FTP)?";
        ftp_server.help = "The FTP Publishing Service listens on port 21.";
        ftp_server.services.push_back(SurveyTarget("MSFTPSVC", "FTP Publishing Service"));
        ftp_server.ports.push_back(21);
        qs->push_back(ftp_server);

        SurveyQuestion mail_server;
        mail_server.id = "mail_server";
        mail_server.question = "Do you run a mail server on this computer?";
        mail_server.help = "The built-in SMTP service listens on port 25.";
        mail_server.services.push_back(SurveyTarget("SMTPSVC", "Simple Mail Transfer Protocol (SMTP)"));
        mail_server.ports.push_back(25);
        qs->push_back(mail_server);

        SurveyQuestion telnet;
        telnet.id = "telnet";
        telnet.question = "Do you connect to this computer with Telnet commands?";
        telnet.help =
            "Windows Telnet sends everything in clear text and is a known XP "
            "attack surface. Almost nobody uses it anymore.";
        telnet.services.push_back(SurveyTarget("TlntSvr", "Telnet"));
        telnet.ports.push_back(23);
        qs->push_back(telnet);

        SurveyQuestion remote_registry;
        remote_registry.id = "remote_registry";
        remote_registry.question =
            "Do other programs or people edit this computer's registry over the "
            "network?";
        remote_registry.help =
            "Remote Registry lets a network user read and change your registry. "
            "Almost nothing legitimate needs it.";
        remote_registry.services.push_back(SurveyTarget("RemoteRegistry", "Remote Registry"));
        qs->push_back(remote_registry);

        SurveyQuestion upnp;
        upnp.id = "upnp";
        upnp.question =
            "Do you use Universal Plug-and-Play devices (smart appliances, game "
            "consoles, some routers)?";
        upnp.help =
            "XP's UPnP host had a famous remote vulnerability. If nothing on your "
            "network uses UPnP discovery, turn it off.";
        upnp.services.push_back(SurveyTarget("upnphost", "Universal Plug and Play Device Host"));
        upnp.services.push_back(SurveyTarget("SSDPSRV", "SSDP Discovery Service"));
        upnp.ports.push_back(2869);
        qs->push_back(upnp);

        SurveyQuestion messenger_service;
        messenger_service.id = "messenger_service";
        messenger_service.question =
            "Do you receive 'Windows Messenger' pop-up messages sent over the "
            "network?";
        messenger_service.help =
            "The Messenger service showed pop-up ads/spam on XP. It has no "
            "legitimate everyday use anymore.";
        messenger_service.services.push_back(SurveyTarget("Messenger", "Messenger"));
        messenger_service.services.push_back(SurveyTarget("Alerter", "Alerter"));
        qs->push_back(messenger_service);

        SurveyQuestion bluetooth;
        bluetooth.id = "bluetooth";
        bluetooth.question =
            "Do you connect Bluetooth devices (keyboard, mouse, headset) to this "
            "computer?";
        bluetooth.help =
            "Bluetooth Support Service only matters if you actually pair devices.";
        bluetooth.services.push_back(SurveyTarget("bthsvcs", "Bluetooth Support Service"));
        qs->push_back(bluetooth);

        SurveyQuestion wireless;
        wireless.id = "wireless";
        wireless.question =
            "Do you connect to Wi-Fi networks with this computer?";
        wireless.help =
            "Wireless Zero Configuration only matters for Wi-Fi. If this PC is "
            "wired only, the service is dead weight.";
        wireless.services.push_back(SurveyTarget("WZCSVC", "Wireless Zero Configuration"));
        qs->push_back(wireless);

        SurveyQuestion secondary_logon;
        secondary_logon.id = "secondary_logon";
        secondary_logon.question =
            "Do you use 'Run as...' or run programs as a different user?";
        secondary_logon.help =
            "Secondary Logon is abused to elevate rights. Only needed if you "
            "regularly run apps as another account.";
        secondary_logon.services.push_back(SurveyTarget("seclogon", "Secondary Logon"));
        qs->push_back(secondary_logon);
    }
    return *qs;
}

const SurveyQuestion* HardeningSurvey::find_question(const std::string& id) {
    const std::vector<SurveyQuestion>& qs = questions();
    for (size_t i = 0; i < qs.size(); i++)
        if (qs[i].id == id) return &qs[i];
    return NULL;
}

int HardeningSurvey::question_count() {
    return (int)questions().size();
}

/* =====================================================================
 * Critical-service protection
 * ===================================================================== */

bool HardeningSurvey::is_critical_service(const std::string& service_name) {
    /* Services whose loss breaks logon, plug-and-play, crypto or networking.
     * The engine NEVER auto-disables these, no matter what the survey says. */
    static const char* critical[] = {
        "RpcSs",        /* Remote Procedure Call */
        "EventLog",     /* Windows Event Log */
        "PlugPlay",     /* Plug and Play */
        "DcomLaunch",   /* DCOM Server Process Launcher (XP SP2+) */
        "CryptSvc",     /* Cryptographic Services */
        "SENS",         /* System Event Notification */
        "Winmgmt",      /* Windows Management Instrumentation */
        "Dhcp",         /* DHCP Client - needed for automatic IP addresses */
        "Dnscache",     /* DNS Client */
        "Netlogon",     /* domain authentication */
        "SamSs",        /* Security Accounts Manager */
        NULL
    };
    if (service_name.empty()) return false;
    for (int i = 0; critical[i]; i++) {
        if (Str::iequals(service_name, critical[i])) return true;
    }
    return false;
}

/* =====================================================================
 * Answers
 * ===================================================================== */

void HardeningSurvey::set_answer(const std::string& question_id, bool use_it) {
    if (!find_question(question_id)) return;   /* only known questions */
    answers_[question_id] = use_it ? 1 : 0;
}

void HardeningSurvey::clear_answers() {
    answers_.clear();
}

bool HardeningSurvey::get_answer(const std::string& question_id, bool& use_it) const {
    std::map<std::string, int>::const_iterator it = answers_.find(question_id);
    if (it == answers_.end()) return false;
    use_it = (it->second == 1);
    return true;
}

std::vector<std::string> HardeningSurvey::answered_ids() const {
    std::vector<std::string> out;
    for (std::map<std::string, int>::const_iterator it = answers_.begin();
         it != answers_.end(); ++it)
        out.push_back(it->first);
    return out;
}

bool HardeningSurvey::save_answers(const std::string& path) const {
    std::ofstream f(path.c_str(), std::ios::out | std::ios::trunc);
    if (!f.is_open()) return false;

    f << "# SentinelXP hardening survey answers\n";
    f << "# <question_id>=yes|no\n";
    f << "# Unanswered questions change nothing.\n\n";

    for (std::map<std::string, int>::const_iterator it = answers_.begin();
         it != answers_.end(); ++it) {
        f << it->first << "=" << (it->second == 1 ? "yes" : "no") << "\n";
    }
    f.close();
    return !f.fail();
}

bool HardeningSurvey::load_answers(const std::string& path) {
    std::ifstream f(path.c_str());
    if (!f.is_open()) return false;

    std::string line;
    while (std::getline(f, line)) {
        std::string s = Str::trim(line);
        if (s.empty() || s[0] == '#') continue;
        size_t eq = s.find('=');
        if (eq == std::string::npos) continue;
        std::string id = Str::trim(s.substr(0, eq));
        std::string val = Str::trim(s.substr(eq + 1));
        set_answer(id, (val == "1" || Str::iequals(val, "yes")));
    }
    f.close();
    return true;
}

/* =====================================================================
 * Analysis (pure data: no OS calls)
 * ===================================================================== */

HardeningReport HardeningSurvey::build_report() const {
    HardeningReport r;
    const std::vector<SurveyQuestion>& qs = questions();
    r.questions_total = (int)qs.size();

    int answered = 0;
    for (size_t i = 0; i < qs.size(); i++) {
        const SurveyQuestion& q = qs[i];
        if (answers_.find(q.id) == answers_.end()) continue;   /* safe default */
        answered++;

        if (answers_.find(q.id)->second == 1) continue;        /* "yes": keep */

        /* "no": recommend closing what this feature needs. */
        std::string why = "You said NO to: \"" + q.question + "\"";
        for (size_t s = 0; s < q.services.size(); s++) {
            ServiceRecommendation rec;
            rec.service_name = q.services[s].service_name;
            rec.display_name = q.services[s].display_name;
            rec.disable = true;
            rec.is_critical = is_critical_service(rec.service_name);
            rec.why = why;
            if (rec.is_critical)
                r.critical_refused.push_back(rec);
            else
                r.services.push_back(rec);
        }
        for (size_t p = 0; p < q.ports.size(); p++) {
            PortRule pr;
            pr.port = q.ports[p];
            pr.name = q.id;
            pr.description = why;
            pr.block = true;
            pr.enabled = true;
            r.ports_to_block.push_back(pr);
        }
    }
    r.questions_answered = answered;
    return r;
}

/* =====================================================================
 * Apply
 * ===================================================================== */

bool service_name_in_question(const std::string& name,
                              const SurveyQuestion& q) {
    for (size_t i = 0; i < q.services.size(); i++)
        if (q.services[i].service_name == name) return true;
    return false;
}

ApplyResult HardeningSurvey::apply(const HardeningReport& report,
                                   bool dry_run,
                                   Fortifier* fortifier) {
    ApplyResult result;

    for (size_t i = 0; i < report.services.size(); i++) {
        if (report.services[i].disable && !report.services[i].is_critical)
            result.services_would_disable++;
    }
    for (size_t i = 0; i < report.ports_to_block.size(); i++) {
        if (report.ports_to_block[i].block)
            result.ports_would_block++;
    }

    if (dry_run) return result;

#ifdef _WIN32
    SC_HANDLE hSCM = OpenSCManagerA(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    if (!hSCM) {
        result.requires_admin = true;
        result.failures++;
        result.errors.push_back(
            "cannot open the Service Control Manager - administrator rights "
            "are required to change services");
    }

    for (size_t i = 0; i < report.services.size(); i++) {
        const ServiceRecommendation& rec = report.services[i];
        if (!rec.disable || rec.is_critical) continue;

        if (!hSCM) continue;   /* reported once above */

        SC_HANDLE hSvc = OpenServiceA(hSCM, rec.service_name.c_str(),
                                      SERVICE_QUERY_CONFIG | SERVICE_CHANGE_CONFIG |
                                      SERVICE_STOP | SERVICE_QUERY_STATUS);
        if (!hSvc) {
            if (GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST) {
                /* Not present on this machine - nothing to disable. */
                result.services_disabled++;
                continue;
            }
            result.failures++;
            result.errors.push_back("cannot open service '" +
                                    rec.service_name + "'");
            continue;
        }

        BOOL ok = ChangeServiceConfigA(hSvc, SERVICE_NO_CHANGE,
                                       SERVICE_DISABLED, SERVICE_NO_CHANGE,
                                       NULL, NULL, NULL, NULL, NULL, NULL, NULL);
        SERVICE_STATUS ss;
        ControlService(hSvc, SERVICE_CONTROL_STOP, &ss);   /* best effort */
        CloseServiceHandle(hSvc);

        if (ok) {
            result.services_disabled++;
        } else {
            result.failures++;
            result.errors.push_back("cannot disable service '" +
                                    rec.service_name +
                                    "' (needs administrator rights)");
            result.requires_admin = true;
        }
    }
    if (hSCM) CloseServiceHandle(hSCM);
#else
    for (size_t i = 0; i < report.services.size(); i++) {
        const ServiceRecommendation& rec = report.services[i];
        if (!rec.disable || rec.is_critical) continue;
        result.failures++;
        result.errors.push_back(
            "service control is not supported on this platform: '" +
            rec.service_name + "'");
    }
#endif

    if (fortifier) {
        for (size_t i = 0; i < report.ports_to_block.size(); i++) {
            const PortRule& pr = report.ports_to_block[i];
            if (!pr.block) continue;
            if (fortifier->block_port(pr.port)) {
                result.ports_blocked++;
            } else {
                result.failures++;
                std::ostringstream os;
                os << "could not block port " << pr.port;
                result.errors.push_back(os.str());
            }
        }
    }

    return result;
}

/* =====================================================================
 * Live services the survey cares about (Windows only)
 * ===================================================================== */

std::vector<LocalServiceState> HardeningSurvey::survey_mapped_services() const {
    std::vector<LocalServiceState> out;
    const std::vector<SurveyQuestion>& qs = questions();

    /* Unique service names with their display names. */
    std::vector<std::string> names;
    std::vector<std::string> displays;
    for (size_t i = 0; i < qs.size(); i++) {
        for (size_t s = 0; s < qs[i].services.size(); s++) {
            const SurveyTarget& t = qs[i].services[s];
            bool seen = false;
            for (size_t n = 0; n < names.size(); n++)
                if (names[n] == t.service_name) { seen = true; break; }
            if (!seen) {
                names.push_back(t.service_name);
                displays.push_back(t.display_name);
            }
        }
    }

#ifdef _WIN32
    SC_HANDLE hSCM = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    if (!hSCM) return out;

    for (size_t i = 0; i < names.size(); i++) {
        LocalServiceState st;
        st.service_name = names[i];
        st.display_name = displays[i];
        st.critical = is_critical_service(names[i]);

        /* Questions that reference this service. */
        for (size_t q = 0; q < qs.size(); q++) {
            if (service_name_in_question(names[i], qs[q]))
                st.related_questions.push_back(qs[q].id);
        }

        SC_HANDLE hSvc = OpenServiceA(hSCM, names[i].c_str(), SERVICE_QUERY_STATUS);
        if (hSvc) {
            st.present = true;
            SERVICE_STATUS ss;
            if (QueryServiceStatus(hSvc, &ss)) {
                st.running =
                    (ss.dwCurrentState == SERVICE_RUNNING ||
                     ss.dwCurrentState == SERVICE_START_PENDING);
            }
            CloseServiceHandle(hSvc);
        }
        out.push_back(st);
    }
    CloseServiceHandle(hSCM);
#else
    (void)names; (void)displays;   /* available only on Windows */
#endif

    return out;
}