#include "sentinel/services.h"

#include "sentinel/hardening_survey.h"
#include "sentinel/util.h"

#ifdef _WIN32
#include <windows.h>
#endif

#ifdef _WIN32

/* Plain-language detail for a failed SCM call. */
static std::string win32_err(const char* action, DWORD code) {
    std::string e(action);
    e += " failed (error ";
    e += Str::itoa((long)code);
    if (code == ERROR_ACCESS_DENIED)
        e += " - administrator rights required";
    else if (code == ERROR_SERVICE_DOES_NOT_EXIST)
        e += " - service not found";
    e += ")";
    return e;
}

bool Services::set_enabled(const std::string& service_name, bool enable,
                           std::string& err) {
    err.clear();
    if (service_name.empty()) {
        err = "No service name given.";
        return false;
    }

    /* The same critical-service blocklist the hardening survey uses. */
    if (HardeningSurvey::is_critical_service(service_name)) {
        err = "Critical system service - SentinelXP never changes it.";
        return false;
    }

    SC_HANDLE scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) {
        err = win32_err("Cannot connect to the Service Control Manager",
                        GetLastError());
        return false;
    }

    bool ok = false;
    SC_HANDLE svc = OpenServiceA(scm, service_name.c_str(),
        SERVICE_CHANGE_CONFIG | SERVICE_START | SERVICE_STOP |
        SERVICE_QUERY_STATUS);
    if (!svc) {
        err = win32_err("Cannot open the service", GetLastError());
    } else {
        DWORD start_type = enable ? SERVICE_AUTO_START : SERVICE_DISABLED;
        /* 11 args: this mingw-w64 declares ChangeServiceConfigA with a
           trailing lpDisplayName parameter; same shape as the disable call
           in hardening_survey.cpp. */
        if (ChangeServiceConfigA(svc, SERVICE_NO_CHANGE, start_type,
                                 SERVICE_NO_CHANGE, NULL, NULL, NULL,
                                 NULL, NULL, NULL, NULL)) {
            if (enable) {
                /* Start it unless it is already running. */
                SERVICE_STATUS st;
                if (QueryServiceStatus(svc, &st) &&
                    (st.dwCurrentState == SERVICE_RUNNING ||
                     st.dwCurrentState == SERVICE_START_PENDING)) {
                    ok = true;   /* already running */
                } else if (StartServiceA(svc, 0, NULL)) {
                    ok = true;
                } else {
                    DWORD e2 = GetLastError();
                    if (e2 == ERROR_SERVICE_ALREADY_RUNNING) {
                        ok = true;
                    } else {
                        err = win32_err("Service is enabled but could not "
                                        "be started", e2);
                    }
                }
            } else {
                /* The DISABLED start type is in place; ask the service to
                   stop too.  A failed stop is not fatal - the service will
                   not come back after a reboot - but report it honestly. */
                SERVICE_STATUS st;
                if (QueryServiceStatus(svc, &st) &&
                    (st.dwCurrentState == SERVICE_RUNNING ||
                     st.dwCurrentState == SERVICE_START_PENDING)) {
                    if (ControlService(svc, SERVICE_CONTROL_STOP, &st)) {
                        ok = true;
                    } else {
                        DWORD e2 = GetLastError();
                        if (e2 == ERROR_SERVICE_NOT_ACTIVE) {
                            ok = true;   /* went away on its own */
                        } else {
                            err = win32_err("Service is disabled but could "
                                            "not be stopped now", e2);
                        }
                    }
                } else {
                    ok = true;   /* not running; nothing to stop */
                }
            }
        } else {
            err = win32_err("Cannot change the service start type",
                            GetLastError());
        }
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return ok;
}

#endif /* _WIN32 */