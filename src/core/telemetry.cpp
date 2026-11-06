#include "sentinel/telemetry.h"

#include "sentinel/util.h"
#include "sentinel/hash_algos.h"
#include "sentinel/logger.h"
#include "sentinel/platform.h"

#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <sstream>

#ifdef _WIN32
#include <windows.h>
#else
#include <pthread.h>
#endif

/* =====================================================================
 * Internal helpers
 * ===================================================================== */

namespace {

const char* TELEMETRY_HEADER = "# SentinelXP local telemetry v1";

long long now_seconds() {
    return (long long)time(NULL);
}

/* Escape so one event is exactly one line: backslash, tab, CR, LF. */
std::string esc(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (size_t i = 0; i < s.size(); i++) {
        switch (s[i]) {
            case '\\': out += "\\\\"; break;
            case '\t': out += "\\t";  break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            default:   out += s[i];   break;
        }
    }
    return out;
}

std::string unesc(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] == '\\' && i + 1 < s.size()) {
            char n = s[i + 1];
            if (n == 't')      { out += '\t'; i++; continue; }
            if (n == 'n')      { out += '\n'; i++; continue; }
            if (n == 'r')      { out += '\r'; i++; continue; }
            if (n == '\\')     { out += '\\'; i++; continue; }
        }
        out += s[i];
    }
    return out;
}

std::string num_to_str(long long n) {
    std::ostringstream os;
    os << n;
    return os.str();
}

long long str_to_num(const std::string& s) {
    /* Manual parse: avoids %lld / atoll portability issues on old MinGW and
     * keeps behaviour identical on Windows and POSIX. */
    size_t i = 0;
    bool neg = false;
    if (i < s.size() && (s[i] == '-' || s[i] == '+')) { neg = (s[i] == '-'); i++; }
    long long v = 0;
    for (; i < s.size() && s[i] >= '0' && s[i] <= '9'; i++)
        v = v * 10 + (s[i] - '0');
    return neg ? -v : v;
}

std::string fmt_time(long long ts) {
    if (ts <= 0) return "-";
    time_t t = (time_t)ts;
    struct tm* lt = localtime(&t);
    if (!lt) return "-";
    char buf[40];
    strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", lt);
    return std::string(buf);
}

} /* anonymous namespace */

/* =====================================================================
 * Data types
 * ===================================================================== */

TelemetryEvent::TelemetryEvent()
    : timestamp(0), severity(0), anonymized(false) {}

TelemetryCounters::TelemetryCounters()
    : total_events(0), sessions(0), first_event_time(0), last_event_time(0) {}

/* =====================================================================
 * Construction / locking
 * ===================================================================== */

Telemetry::Telemetry()
    : mutex_(NULL),
      enabled_(true),
      anonymize_(false),
      max_events_(500),
      max_file_events_(5000),
      file_events_(0),
      append_failed_(false),
      sessions_(0),
      total_events_(0),
      first_time_(0),
      last_time_(0),
      callback_(NULL),
      callback_user_(NULL)
{
#ifdef _WIN32
    CRITICAL_SECTION* cs = new CRITICAL_SECTION;
    InitializeCriticalSection(cs);
    mutex_ = cs;
#else
    pthread_mutex_t* m = new pthread_mutex_t;
    pthread_mutex_init(m, NULL);
    mutex_ = m;
#endif
}

Telemetry::~Telemetry() {
#ifdef _WIN32
    CRITICAL_SECTION* cs = (CRITICAL_SECTION*)mutex_;
    if (cs) { DeleteCriticalSection(cs); delete cs; }
#else
    pthread_mutex_t* m = (pthread_mutex_t*)mutex_;
    if (m) { pthread_mutex_destroy(m); delete m; }
#endif
    mutex_ = NULL;
}

void Telemetry::lock() const {
#ifdef _WIN32
    if (mutex_) EnterCriticalSection((CRITICAL_SECTION*)mutex_);
#else
    if (mutex_) pthread_mutex_lock((pthread_mutex_t*)mutex_);
#endif
}

void Telemetry::unlock() const {
#ifdef _WIN32
    if (mutex_) LeaveCriticalSection((CRITICAL_SECTION*)mutex_);
#else
    if (mutex_) pthread_mutex_unlock((pthread_mutex_t*)mutex_);
#endif
}

/* =====================================================================
 * Configuration
 * ===================================================================== */

void Telemetry::set_enabled(bool on) { lock(); enabled_ = on; unlock(); }
bool Telemetry::enabled() const { lock(); bool r = enabled_; unlock(); return r; }

void Telemetry::set_anonymize(bool on) { lock(); anonymize_ = on; unlock(); }
bool Telemetry::anonymize() const { lock(); bool r = anonymize_; unlock(); return r; }

void Telemetry::set_path(const std::string& path) {
    lock(); path_ = path; append_failed_ = false; unlock();
}
std::string Telemetry::path() const { lock(); std::string r = path_; unlock(); return r; }

void Telemetry::set_max_events(int n) {
    lock();
    if (n > 0) {
        max_events_ = n;
        while ((int)ring_.size() > max_events_) ring_.erase(ring_.begin());
    }
    unlock();
}
int Telemetry::max_events() const { lock(); int r = max_events_; unlock(); return r; }

void Telemetry::set_max_file_events(int n) { lock(); if (n > 0) max_file_events_ = n; unlock(); }
int Telemetry::max_file_events() const { lock(); int r = max_file_events_; unlock(); return r; }

/* =====================================================================
 * Anonymization
 * ===================================================================== */

std::string Telemetry::anonymize_subject(const std::string& subject) {
    std::string digest = Sha256::hex(subject);
    if (digest.size() < 16) return "anon:";
    return "anon:" + digest.substr(0, 16);
}

/* =====================================================================
 * Persistence
 * ===================================================================== */

bool Telemetry::write_all_locked(const std::string& path) const {
    std::ofstream f(path.c_str(), std::ios::out | std::ios::trunc);
    if (!f.is_open()) return false;

    f << TELEMETRY_HEADER << "\n";
    f << "# sessions=" << sessions_ << "\n";
    for (size_t i = 0; i < ring_.size(); i++) {
        const TelemetryEvent& e = ring_[i];
        f << e.timestamp << '\t'
          << e.severity << '\t'
          << (e.anonymized ? 1 : 0) << '\t'
          << esc(e.module) << '\t'
          << esc(e.category) << '\t'
          << esc(e.subject) << '\t'
          << esc(e.detail) << '\n';
    }
    f.close();
    return !f.fail();
}

bool Telemetry::save(const std::string& path) {
    lock();
    bool ok = write_all_locked(path);
    if (ok && path_ == path) file_events_ = (int)ring_.size();
    unlock();
    return ok;
}

bool Telemetry::load(const std::string& path) {
    std::ifstream f(path.c_str());
    if (!f.is_open()) return false;

    std::vector<TelemetryEvent> loaded;
    long long sessions = 0;
    std::string line;

    while (std::getline(f, line)) {
        if (line.empty()) continue;
        if (line[0] == '#') {
            if (line.compare(0, 11, "# sessions=") == 0)
                sessions = str_to_num(line.substr(11));
            continue;
        }

        std::vector<std::string> parts = Str::split(line, '\t');
        if (parts.size() < 4) continue;

        TelemetryEvent e;
        e.timestamp  = str_to_num(parts[0]);
        e.severity   = (int)str_to_num(parts[1]);
        e.anonymized = (parts[2] == "1");
        e.module     = unesc(parts[3]);
        e.category   = (parts.size() > 4) ? unesc(parts[4]) : std::string();
        e.subject    = (parts.size() > 5) ? unesc(parts[5]) : std::string();
        e.detail     = (parts.size() > 6) ? unesc(parts[6]) : std::string();
        loaded.push_back(e);
    }
    f.close();

    lock();
    path_ = path;
    ring_.clear();
    by_module_.clear();
    by_category_.clear();

    /* Count everything in the file (historical), keep only the tail in ring. */
    for (size_t i = 0; i < loaded.size(); i++) {
        const TelemetryEvent& e = loaded[i];
        by_module_[e.module]++;
        by_category_[e.category]++;
        if (first_time_ == 0 || e.timestamp < first_time_) first_time_ = e.timestamp;
        if (e.timestamp > last_time_) last_time_ = e.timestamp;
    }
    total_events_ = (long long)loaded.size();

    size_t from = (loaded.size() > (size_t)max_events_)
                ? loaded.size() - (size_t)max_events_
                : 0;
    for (size_t i = from; i < loaded.size(); i++) ring_.push_back(loaded[i]);

    sessions_ = sessions;
    file_events_ = (int)loaded.size();
    append_failed_ = false;
    unlock();
    return true;
}

void Telemetry::clear() {
    lock();
    ring_.clear();
    by_module_.clear();
    by_category_.clear();
    total_events_ = 0;
    first_time_ = 0;
    last_time_ = 0;
    file_events_ = 0;
    /* Keep session count: it is a lifetime statistic. */
    if (!path_.empty() && Platform::exists(path_))
        write_all_locked(path_);
    unlock();
}

void Telemetry::begin_session() {
    if (!enabled()) return;
    lock();
    sessions_++;
    if (first_time_ == 0) first_time_ = now_seconds();
    unlock();
    SLOG_INFO("session started");
}

long long Telemetry::sessions() const { lock(); long long s = sessions_; unlock(); return s; }

/* =====================================================================
 * Recording
 * ===================================================================== */

void Telemetry::append_locked(const TelemetryEvent& event) {
    if (path_.empty() || append_failed_) return;

    std::ofstream f(path_.c_str(), std::ios::out | std::ios::app);
    if (!f.is_open()) {
        append_failed_ = true;
        SLOG_WARN("telemetry: cannot append to log, keeping history in memory only");
        return;
    }
    f << event.timestamp << '\t'
      << event.severity << '\t'
      << (event.anonymized ? 1 : 0) << '\t'
      << esc(event.module) << '\t'
      << esc(event.category) << '\t'
      << esc(event.subject) << '\t'
      << esc(event.detail) << '\n';
    f.close();

    if (!f.fail()) {
        file_events_++;
        if (file_events_ > max_file_events_) rotate_locked();
    }
}

void Telemetry::rotate_locked() {
    if (path_.empty()) return;
    if (write_all_locked(path_)) file_events_ = (int)ring_.size();
}

void Telemetry::record(const TelemetryEvent& raw) {
    if (!enabled()) return;

    TelemetryEvent event = raw;
    if (event.timestamp == 0) event.timestamp = now_seconds();

    Callback cb = NULL;
    void* user = NULL;

    lock();
    if (anonymize_ && !event.subject.empty()) {
        event.subject = anonymize_subject(event.subject);
        event.anonymized = true;
    }

    ring_.push_back(event);
    if ((int)ring_.size() > max_events_) ring_.erase(ring_.begin());

    total_events_++;
    by_module_[event.module]++;
    by_category_[event.category]++;
    if (first_time_ == 0 || event.timestamp < first_time_) first_time_ = event.timestamp;
    if (event.timestamp > last_time_) last_time_ = event.timestamp;

    append_locked(event);
    cb = callback_;
    user = callback_user_;
    unlock();

    if (cb) cb(event, user);
}

void Telemetry::record(const std::string& module, const std::string& category,
                       const std::string& subject, const std::string& detail,
                       int severity) {
    TelemetryEvent e;
    e.module = module;
    e.category = category;
    e.subject = subject;
    e.detail = detail;
    e.severity = severity;
    record(e);
}

void Telemetry::record_scan(const std::string& target, int files, int threats) {
    std::string detail = "files=" + num_to_str(files) + ", threats=" + num_to_str(threats);
    record("scanner", "scan", target, detail, threats > 0 ? (threats > 5 ? 8 : 5) : 0);
}

void Telemetry::record_detection(const std::string& threat, const std::string& subject,
                                 const std::string& hash, int severity) {
    if (severity <= 0) severity = 5;
    std::string detail = threat;
    if (!hash.empty()) detail += " [" + hash.substr(0, 12) + "...]";
    record("scanner", "detection", subject, detail, severity);
}

void Telemetry::record_quarantine(const std::string& threat, const std::string& subject,
                                  const std::string& quarantine_path) {
    std::string detail = threat;
    if (!quarantine_path.empty()) detail += " -> " + quarantine_path;
    record("quarantine", "quarantine", subject, detail, 7);
}

void Telemetry::record_block(const std::string& module, const std::string& subject,
                             const std::string& reason) {
    record(module, "block", subject, reason, 6);
}

void Telemetry::record_error(const std::string& module, const std::string& message) {
    record(module, "error", std::string(), message, 9);
}

/* =====================================================================
 * Reading
 * ===================================================================== */

void Telemetry::copy_snapshot_locked(TelemetrySnapshot& out) const {
    out.counters.total_events = total_events_;
    out.counters.sessions = sessions_;
    out.counters.first_event_time = first_time_;
    out.counters.last_event_time = last_time_;
    out.counters.by_module = by_module_;
    out.counters.by_category = by_category_;
    out.recent = ring_;
}

TelemetrySnapshot Telemetry::snapshot() const {
    TelemetrySnapshot out;
    lock();
    copy_snapshot_locked(out);
    unlock();
    return out;
}

TelemetryCounters Telemetry::counters() const {
    TelemetrySnapshot s = snapshot();
    return s.counters;
}

std::vector<TelemetryEvent> Telemetry::recent(int max_count) const {
    lock();
    std::vector<TelemetryEvent> out = ring_;
    unlock();
    if (max_count > 0 && (int)out.size() > max_count)
        out.erase(out.begin(), out.begin() + (out.size() - (size_t)max_count));
    return out;
}

long long Telemetry::count_category(const std::string& category) const {
    lock();
    std::map<std::string, long long>::const_iterator it = by_category_.find(category);
    long long r = (it != by_category_.end()) ? it->second : 0;
    unlock();
    return r;
}

long long Telemetry::count_module(const std::string& module) const {
    lock();
    std::map<std::string, long long>::const_iterator it = by_module_.find(module);
    long long r = (it != by_module_.end()) ? it->second : 0;
    unlock();
    return r;
}

bool Telemetry::last_event(TelemetryEvent& out) const {
    lock();
    bool ok = !ring_.empty();
    if (ok) out = ring_.back();
    unlock();
    return ok;
}

/* =====================================================================
 * Reporting
 * ===================================================================== */

std::string Telemetry::format_report() const {
    TelemetrySnapshot s = snapshot();

    std::ostringstream os;
    os << "==================================================\n";
    os << " SentinelXP - local telemetry report (on-device)\n";
    os << "==================================================\n";
    os << "total events : " << s.counters.total_events << "\n";
    os << "sessions     : " << s.counters.sessions << "\n";
    os << "first event  : " << fmt_time(s.counters.first_event_time) << "\n";
    os << "last event   : " << fmt_time(s.counters.last_event_time) << "\n\n";

    os << "by category:\n";
    for (std::map<std::string, long long>::const_iterator it = s.counters.by_category.begin();
         it != s.counters.by_category.end(); ++it)
        os << "  " << it->first << " = " << it->second << "\n";

    os << "\nby module:\n";
    for (std::map<std::string, long long>::const_iterator it = s.counters.by_module.begin();
         it != s.counters.by_module.end(); ++it)
        os << "  " << it->first << " = " << it->second << "\n";

    os << "\nrecent events (newest last):\n";
    size_t from = s.recent.size() > 20 ? s.recent.size() - 20 : 0;
    for (size_t i = from; i < s.recent.size(); i++) {
        const TelemetryEvent& e = s.recent[i];
        os << "  [" << fmt_time(e.timestamp) << "] "
           << e.module << "/" << e.category << " "
           << (e.anonymized ? "(anon) " : "")
           << e.subject << (e.detail.empty() ? "" : " - " + e.detail) << "\n";
    }
    os << "==================================================\n";
    return os.str();
}

bool Telemetry::export_report(const std::string& path) const {
    std::ofstream f(path.c_str(), std::ios::out | std::ios::trunc);
    if (!f.is_open()) return false;
    f << format_report();
    f.close();
    return !f.fail();
}

void Telemetry::set_callback(Callback cb, void* user_data) {
    lock();
    callback_ = cb;
    callback_user_ = user_data;
    unlock();
}