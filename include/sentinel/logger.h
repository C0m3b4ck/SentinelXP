#ifndef SENTINEL_LOGGER_H
#define SENTINEL_LOGGER_H

#include <string>
#include <vector>
#include <cstdio>

/*
 * Central logger.
 *
 * Every module writes through Logger so that a GUI can display a live feed by
 * installing a callback, and the CLI can simply print.  The logger keeps a small
 * in-memory ring buffer (recent()) so a front-end can show the tail without
 * touching the file.
 */

class Logger {
public:
    enum Level { LEVEL_DEBUG = 0, LEVEL_INFO, LEVEL_WARN, LEVEL_ERROR };

    typedef void (*Callback)(int level, const char* message, void* user_data);

    static Logger& instance();

    void open(const std::string& path);   /* "" disables file output */
    void close();
    void set_level(Level l);
    Level level() const;
    void set_callback(Callback cb, void* user);
    void set_echo(bool on);               /* map to stderr/stdout (CLI) */

    void log(Level l, const std::string& msg);
    void debug(const std::string& msg);
    void info(const std::string& msg);
    void warn(const std::string& msg);
    void error(const std::string& msg);

    std::string recent(int max_lines) const;
    void clear_recent();

private:
    Logger();
    ~Logger();
    Logger(const Logger&);
    Logger& operator=(const Logger&);

    static const char* level_name(Level l);

    std::string path_;
    FILE* file_;
    Level level_;
    Callback callback_;
    void* callback_user_;
    bool echo_;
    std::vector<std::string> ring_;
};

#define SLOG_DEBUG(msg) Logger::instance().debug(msg)
#define SLOG_INFO(msg)  Logger::instance().info(msg)
#define SLOG_WARN(msg)  Logger::instance().warn(msg)
#define SLOG_ERROR(msg) Logger::instance().error(msg)

#endif /* SENTINEL_LOGGER_H */
