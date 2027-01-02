#include "sentinel/fortifier.h"
#include "sentinel/compat.h"
#include <fstream>
#include <sstream>
#include <cstdlib>

#ifdef _WIN32
#include <windows.h>
#include <netfw.h>
#include <comdef.h>
#ifdef _MSC_VER
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#endif
#else
#include <cstdlib>
#endif

Fortifier::Fortifier(AppState& state) : app_state(state) {
    load_default_rules();
}

void Fortifier::load_default_rules() {
    port_rules.clear();

    PortRule r1 = {135, "MSRPC", "Microsoft RPC - commonly exploited", true, true};
    PortRule r2 = {137, "NetBIOS", "NetBIOS Name Service - commonly exploited", true, true};
    PortRule r3 = {138, "NetBIOS", "NetBIOS Datagram Service", true, true};
    PortRule r4 = {139, "NetBIOS", "NetBIOS Session Service", true, true};
    PortRule r5 = {445, "SMB", "Server Message Block - EternalBlue target", true, true};
    PortRule r6 = {3389, "RDP", "Remote Desktop Protocol", false, false};
    PortRule r7 = {4444, "Backdoor", "Common backdoor port", true, true};
    PortRule r8 = {5555, "Backdoor", "Common backdoor port", true, true};
    PortRule r9 = {6666, "Backdoor", "Common backdoor port", true, true};
    PortRule r10 = {27374, "Backdoor", "Sub7/Trojan port", true, true};
    PortRule r11 = {12345, "Backdoor", "NetBus/Trojan port", true, true};
    PortRule r12 = {31337, "Backdoor", "Back Orifice port", true, true};

    port_rules.push_back(r1);
    port_rules.push_back(r2);
    port_rules.push_back(r3);
    port_rules.push_back(r4);
    port_rules.push_back(r5);
    port_rules.push_back(r6);
    port_rules.push_back(r7);
    port_rules.push_back(r8);
    port_rules.push_back(r9);
    port_rules.push_back(r10);
    port_rules.push_back(r11);
    port_rules.push_back(r12);

    exploit_rules.clear();
    ExploitRule e1 = {"MS08-067", "Windows Server Service Remote Code Execution", "CVE-2008-4250", 10, false};
    ExploitRule e2 = {"MS17-010", "EternalBlue - Windows SMB Remote Code Execution", "CVE-2017-0144", 10, false};
    ExploitRule e3 = {"MS06-040", "Windows Server Service Buffer Overrun", "CVE-2006-3439", 10, false};
    ExploitRule e4 = {"MS05-039", "Windows Plug and Play Service Buffer Overflow", "CVE-2005-1983", 10, false};
    ExploitRule e5 = {"MS04-011", "Windows LSASS Buffer Overrun", "CVE-2003-0533", 10, false};
    ExploitRule e6 = {"MS03-026", "Windows DCOM RPC Buffer Overflow", "CVE-2003-0352", 10, false};

    exploit_rules.push_back(e1);
    exploit_rules.push_back(e2);
    exploit_rules.push_back(e3);
    exploit_rules.push_back(e4);
    exploit_rules.push_back(e5);
    exploit_rules.push_back(e6);
}

#ifdef _WIN32

/* Rule names are generated internally as ASCII ("SentinelXP Block <port>").
   Convert the narrow name to a BSTR for the Windows Firewall COM API so that
   add and remove target the same per-port rule. */
static BSTR ascii_to_bstr(const std::string& s) {
    if (s.empty()) return ::SysAllocString(L"");
    int wlen = ::MultiByteToWideChar(CP_ACP, 0, s.c_str(), (int)s.size(), NULL, 0);
    if (wlen <= 0) return ::SysAllocString(L"");
    BSTR b = ::SysAllocStringLen(NULL, (UINT)wlen);
    if (!b) return NULL;
    ::MultiByteToWideChar(CP_ACP, 0, s.c_str(), (int)s.size(), b, wlen);
    b[wlen] = L'\0';
    return b;
}

bool Fortifier::add_firewall_rule(const std::string& name, unsigned short port) {
    if (!os_supports_firewall_api()) {
        char cmd[256];
        sprintf(cmd, "netsh firewall add portopening TCP %u \"%s\" DISABLE", port, name.c_str());
        return system(cmd) == 0;
    }

    HRESULT hr;
    INetFwPolicy2* pNetFwPolicy2 = NULL;
    INetFwRules* pFwRules = NULL;
    INetFwRule* pFwRule = NULL;

    hr = CoCreateInstance(__uuidof(NetFwPolicy2), NULL, CLSCTX_INPROC_SERVER,
                          __uuidof(INetFwPolicy2), (void**)&pNetFwPolicy2);
    if (FAILED(hr)) return false;

    hr = pNetFwPolicy2->get_Rules(&pFwRules);
    if (FAILED(hr)) {
        pNetFwPolicy2->Release();
        return false;
    }

    hr = CoCreateInstance(__uuidof(NetFwRule), NULL, CLSCTX_INPROC_SERVER,
                          __uuidof(INetFwRule), (void**)&pFwRule);
    if (FAILED(hr)) {
        pFwRules->Release();
        pNetFwPolicy2->Release();
        return false;
    }

    BSTR bName = ascii_to_bstr(name);
    BSTR bDesc = SysAllocString(L"Blocked by SentinelXP Fortifier");
    BSTR bPorts = SysAllocString(L"");
    wchar_t portStr[16];
    swprintf(portStr, 16, L"%d", port);
    SysFreeString(bPorts);
    bPorts = SysAllocString(portStr);

    pFwRule->put_Name(bName);
    pFwRule->put_Description(bDesc);
    pFwRule->put_Action(NET_FW_ACTION_BLOCK);
    pFwRule->put_Protocol(NET_FW_IP_PROTOCOL_TCP);
    pFwRule->put_Direction(NET_FW_RULE_DIR_IN);
    pFwRule->put_Enabled(VARIANT_TRUE);
    pFwRule->put_LocalPorts(bPorts);

    hr = pFwRules->Add(pFwRule);

    SysFreeString(bName);
    SysFreeString(bDesc);
    SysFreeString(bPorts);
    pFwRule->Release();
    pFwRules->Release();
    pNetFwPolicy2->Release();

    return SUCCEEDED(hr);
}

bool Fortifier::remove_firewall_rule(const std::string& name) {
    if (!os_supports_firewall_api()) {
        char cmd[256];
        sprintf(cmd, "netsh firewall delete portopening TCP \"%s\"", name.c_str());
        return system(cmd) == 0;
    }

    HRESULT hr;
    INetFwPolicy2* pNetFwPolicy2 = NULL;
    INetFwRules* pFwRules = NULL;

    hr = CoCreateInstance(__uuidof(NetFwPolicy2), NULL, CLSCTX_INPROC_SERVER,
                          __uuidof(INetFwPolicy2), (void**)&pNetFwPolicy2);
    if (FAILED(hr)) return false;

    hr = pNetFwPolicy2->get_Rules(&pFwRules);
    if (FAILED(hr)) {
        pNetFwPolicy2->Release();
        return false;
    }

    BSTR bName = ascii_to_bstr(name);
    hr = pFwRules->Remove(bName);
    SysFreeString(bName);

    pFwRules->Release();
    pNetFwPolicy2->Release();
    return SUCCEEDED(hr);
}

#else

bool Fortifier::add_iptables_rule(unsigned short port) {
    std::string cmd = "iptables -A INPUT -p tcp --dport " + std::string(1, '0' + port / 1000) +
                      " -j DROP 2>/dev/null";
    char port_buf[16];
    snprintf(port_buf, sizeof(port_buf), "%u", port);
    cmd = "iptables -A INPUT -p tcp --dport " + std::string(port_buf) + " -j DROP 2>/dev/null";
    return system(cmd.c_str()) == 0;
}

bool Fortifier::remove_iptables_rule(unsigned short port) {
    char port_buf[16];
    snprintf(port_buf, sizeof(port_buf), "%u", port);
    std::string cmd = "iptables -D INPUT -p tcp --dport " + std::string(port_buf) + " -j DROP 2>/dev/null";
    return system(cmd.c_str()) == 0;
}

#endif

bool Fortifier::block_port(unsigned short port) {
#ifdef _WIN32
    char name[64];
    sprintf(name, "SentinelXP Block %u", port);
    return add_firewall_rule(name, port);
#else
    return add_iptables_rule(port);
#endif
}

bool Fortifier::unblock_port(unsigned short port) {
#ifdef _WIN32
    char name[64];
    sprintf(name, "SentinelXP Block %u", port);
    return remove_firewall_rule(name);
#else
    return remove_iptables_rule(port);
#endif
}

bool Fortifier::is_port_blocked(unsigned short port) const {
    for (size_t i = 0; i < port_rules.size(); i++) {
        if (port_rules[i].port == port && port_rules[i].block && port_rules[i].enabled)
            return true;
    }
    return false;
}

std::vector<PortRule> Fortifier::get_rules() const {
    return port_rules;
}

std::vector<ExploitRule> Fortifier::get_exploit_status() const {
    return exploit_rules;
}

bool Fortifier::apply_all_rules() {
    bool all_ok = true;
    for (size_t i = 0; i < port_rules.size(); i++) {
        if (port_rules[i].block && port_rules[i].enabled) {
            if (!block_port(port_rules[i].port))
                all_ok = false;
        }
    }
    return all_ok;
}

bool Fortifier::restore_all_rules() {
    bool all_ok = true;
    for (size_t i = 0; i < port_rules.size(); i++) {
        if (port_rules[i].block) {
            if (!unblock_port(port_rules[i].port))
                all_ok = false;
        }
    }
    return all_ok;
}

bool Fortifier::load_rules(const std::string& path) {
    std::ifstream f(path.c_str());
    if (!f.is_open()) return false;

    port_rules.clear();
    std::string line;
    while (std::getline(f, line)) {
        if (line.empty() || line[0] == '#') continue;

        std::istringstream iss(line);
        PortRule rule;
        std::string block_str, enabled_str;
        if (std::getline(iss, block_str, '|') &&
            std::getline(iss, rule.name, '|') &&
            std::getline(iss, rule.description, '|') &&
            std::getline(iss, block_str, '|') &&
            std::getline(iss, enabled_str)) {
            rule.port = (unsigned short)std::atoi(block_str.c_str());
            rule.block = (block_str == "1");
            rule.enabled = (enabled_str == "1");
            port_rules.push_back(rule);
        }
    }
    f.close();
    return true;
}

bool Fortifier::save_rules(const std::string& path) {
    std::ofstream f(path.c_str());
    if (!f.is_open()) return false;

    f << "# SentinelXP Fortifier Rules\n";
    f << "# port|name|description|block|enabled\n";

    for (size_t i = 0; i < port_rules.size(); i++) {
        f << port_rules[i].port << "|"
          << port_rules[i].name << "|"
          << port_rules[i].description << "|"
          << (port_rules[i].block ? "1" : "0") << "|"
          << (port_rules[i].enabled ? "1" : "0") << "\n";
    }
    f.close();
    return true;
}
