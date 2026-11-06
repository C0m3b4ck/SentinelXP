#include "sentinel/util.h"
#include <cctype>
#include <cstdlib>
#include <sstream>
#include <ctime>
#include <cstdio>

std::string Str::trim(const std::string& s) {
    size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return "";
    size_t b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}

std::string Str::lower(const std::string& s) {
    std::string r = s;
    for (size_t i = 0; i < r.size(); i++) r[i] = (char)tolower((unsigned char)r[i]);
    return r;
}

std::string Str::upper(const std::string& s) {
    std::string r = s;
    for (size_t i = 0; i < r.size(); i++) r[i] = (char)toupper((unsigned char)r[i]);
    return r;
}

bool Str::iequals(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++)
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) return false;
    return true;
}

bool Str::starts_with(const std::string& s, const std::string& prefix) {
    return s.size() >= prefix.size() && s.compare(0, prefix.size(), prefix) == 0;
}

bool Str::ends_with(const std::string& s, const std::string& suffix) {
    return s.size() >= suffix.size() &&
           s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

bool Str::contains(const std::string& s, const std::string& needle) {
    return s.find(needle) != std::string::npos;
}

std::vector<std::string> Str::split(const std::string& s, char delim) {
    std::vector<std::string> out;
    std::string cur;
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] == delim) { out.push_back(cur); cur.clear(); }
        else cur += s[i];
    }
    out.push_back(cur);
    return out;
}

std::vector<std::string> Str::split_ws(const std::string& s) {
    std::vector<std::string> out;
    std::istringstream iss(s);
    std::string tok;
    while (iss >> tok) out.push_back(tok);
    return out;
}

std::string Str::join(const std::vector<std::string>& parts, const std::string& sep) {
    std::string out;
    for (size_t i = 0; i < parts.size(); i++) {
        if (i) out += sep;
        out += parts[i];
    }
    return out;
}

std::string Str::replace_all(const std::string& s, const std::string& from, const std::string& to) {
    if (from.empty()) return s;
    std::string out;
    size_t pos = 0, prev = 0;
    while ((pos = s.find(from, prev)) != std::string::npos) {
        out += s.substr(prev, pos - prev);
        out += to;
        prev = pos + from.size();
    }
    out += s.substr(prev);
    return out;
}

std::string Str::itoa(long n) {
    char buf[32];
    sprintf(buf, "%ld", n);
    return std::string(buf);
}

std::string Str::utoa(unsigned long n) {
    char buf[32];
    sprintf(buf, "%lu", n);
    return std::string(buf);
}

long Str::atol_(const std::string& s) { return atol(s.c_str()); }

std::string Str::hex_encode(const unsigned char* data, size_t len) {
    static const char* hx = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; i++) {
        out += hx[(data[i] >> 4) & 0xF];
        out += hx[data[i] & 0xF];
    }
    return out;
}

std::string Str::random_hex(int bytes) {
    static bool seeded = false;
    if (!seeded) { srand((unsigned int)time(NULL)); seeded = true; }
    std::string out;
    static const char* hx = "0123456789abcdef";
    for (int i = 0; i < bytes; i++) {
        int v = rand() & 0xFF;
        out += hx[(v >> 4) & 0xF];
        out += hx[v & 0xF];
    }
    return out;
}

int Str::edit_distance(const std::string& a, const std::string& b) {
    size_t n = a.size(), m = b.size();
    if (n == 0) return (int)m;
    if (m == 0) return (int)n;
    std::vector<int> prev(m + 1), cur(m + 1);
    for (size_t j = 0; j <= m; j++) prev[j] = (int)j;
    for (size_t i = 1; i <= n; i++) {
        cur[0] = (int)i;
        for (size_t j = 1; j <= m; j++) {
            int cost = (a[i - 1] == b[j - 1]) ? 0 : 1;
            int v = prev[j] + 1;
            if (cur[j - 1] + 1 < v) v = cur[j - 1] + 1;
            if (prev[j - 1] + cost < v) v = prev[j - 1] + cost;
            cur[j] = v;
        }
        prev.swap(cur);
    }
    return prev[m];
}

int Str::similarity(const std::string& a, const std::string& b) {
    if (a.empty() && b.empty()) return 100;
    size_t m = a.size() > b.size() ? a.size() : b.size();
    if (m == 0) return 100;
    int d = edit_distance(a, b);
    int score = 100 - (d * 100) / (int)m;
    return score < 0 ? 0 : score;
}
