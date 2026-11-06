#include "sentinel/logger.h"
#include <ctime>
#include <cstring>

static std::string lg_timestamp() {
    time_t now = time(NULL);
    char buf[32];
    struct tm* t = localtime(&now);
    strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", t);
    return std::string(buf);
}

Logger::Logger()
    : file_(NULL), level_(LEVEL_INFO), callback_(NULL), callback_user_(NULL), echo_(false) {}

Logger::~Logger() { close(); }

Logger& Logger::instance() {
    static Logger inst;
    return inst;
}

const char* Logger::level_name(Level l) {
    switch (l) {
        case LEVEL_DEBUG: return "DEBUG";
        case LEVEL_INFO:  return "INFO";
        case LEVEL_WARN:  return "WARN";
        case LEVEL_ERROR: return "ERROR";
    }
    return "?";
}

void Logger::open(const std::string& path) {
    close();
    path_ = path;
    if (path.empty()) return;
    file_ = fopen(path.c_str(), "a");
}

void Logger::close() {
    if (file_) { fclose(file_); file_ = NULL; }
}

void Logger::set_level(Level l) { level_ = l; }
Logger::Level Logger::level() const { return level_; }
void Logger::set_callback(Callback cb, void* user) { callback_ = cb; callback_user_ = user; }
void Logger::set_echo(bool on) { echo_ = on; }

void Logger::log(Level l, const std::string& msg) {
    if (l < level_) return;

    std::string line = "[" + lg_timestamp() + "] [" + std::string(level_name(l)) + "] " + msg;

    if (file_) {
        fputs(line.c_str(), file_);
        fputc('\n', file_);
        fflush(file_);
    }
    if (echo_) {
        fputs(line.c_str(), l >= LEVEL_WARN ? stderr : stdout);
        fputc('\n', l >= LEVEL_WARN ? stderr : stdout);
    }

    ring_.push_back(line);
    if (ring_.size() > 500) ring_.erase(ring_.begin());

    if (callback_) callback_((int)l, line.c_str(), callback_user_);
}

void Logger::debug(const std::string& msg) { log(LEVEL_DEBUG, msg); }
void Logger::info(const std::string& msg)  { log(LEVEL_INFO, msg); }
void Logger::warn(const std::string& msg)  { log(LEVEL_WARN, msg); }
void Logger::error(const std::string& msg) { log(LEVEL_ERROR, msg); }

std::string Logger::recent(int max_lines) const {
    std::string out;
    int start = (int)ring_.size() - max_lines;
    if (start < 0) start = 0;
    for (size_t i = (size_t)start; i < ring_.size(); i++) {
        out += ring_[i];
        out += "\n";
    }
    return out;
}

void Logger::clear_recent() { ring_.clear(); }
