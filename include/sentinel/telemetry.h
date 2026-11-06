#ifndef SENTINEL_TELEMETRY_H
#define SENTINEL_TELEMETRY_H

#include <string>
#include <vector>
#include <map>

/*
 * Local telemetry.
 *
 * An on-device statistics and event recorder. It exists so the engine, the CLI
 * and a future GUI share one picture of what SentinelXP has been doing (scans,
 * detections, quarantines, blocked connections, errors) and so the learning
 * modules have real local data to work with.
 *
 * This is deliberately the OPPOSITE of cloud telemetry:
 *
 *   - It contains no network code and cannot transmit anything.
 *   - Recording is opt-in; clear() wipes memory *and* the on-disk log.
 *   - When `anonymize` is on, the sensitive `subject` field (a path/URL/process)
 *     is replaced by a stable one-way "anon:<sha256-prefix>" token before it is
 *     stored or returned. Counters and threat names are not sensitive.
 *   - Storage is bounded: a fixed-size in-memory ring plus a rotating file.
 *
 * Thread-safe: monitors may record from their own threads. The optional
 * callback is invoked WITHOUT the internal lock held, so it is safe to call
 * back into the module.
 *
 * Persistence format: tab-separated, one event per line, with a small "#"
 * header. Tabs/newlines/backslashes in fields are escaped so a line is always
 * a single record.
 */

struct TelemetryEvent {
    long long   timestamp;   /* Unix seconds */
    std::string module;      /* "scanner", "network", ... */
    std::string category;    /* "scan", "detection", "quarantine", "block", ... */
    std::string subject;     /* path / URL / process (anonymized if enabled) */
    std::string detail;      /* short note, e.g. the threat name */
    int         severity;    /* 0..10 */
    bool        anonymized;  /* subject was replaced by a hashed token */

    TelemetryEvent();
};

struct TelemetryCounters {
    long long total_events;
    long long sessions;
    long long first_event_time;   /* 0 when empty */
    long long last_event_time;    /* 0 when empty */
    std::map<std::string, long long> by_module;
    std::map<std::string, long long> by_category;

    TelemetryCounters();
};

struct TelemetrySnapshot {
    TelemetryCounters counters;
    std::vector<TelemetryEvent> recent;   /* oldest first, newest last */
    TelemetrySnapshot() {}
};

class Telemetry {
public:
    typedef void (*Callback)(const TelemetryEvent& event, void* user_data);

    Telemetry();
    ~Telemetry();

    /* ---- configuration ---- */
    void set_enabled(bool on);
    bool enabled() const;

    void set_anonymize(bool on);
    bool anonymize() const;

    void set_path(const std::string& path);   /* "" = keep in memory only */
    std::string path() const;

    void set_max_events(int max_events);       /* in-memory ring capacity */
    int  max_events() const;

    void set_max_file_events(int max);         /* rotate the log past N lines */
    int  max_file_events() const;

    /* ---- lifecycle ---- */
    bool load(const std::string& path);
    bool save(const std::string& path);         /* full rewrite of current ring */
    void begin_session();
    long long sessions() const;
    void clear();                               /* wipe memory + truncate file */

    /* ---- recording (no-op while disabled) ---- */
    void record(const TelemetryEvent& event);
    void record(const std::string& module, const std::string& category,
                const std::string& subject = std::string(),
                const std::string& detail = std::string(),
                int severity = 0);

    /* Convenience wrappers for the events every module produces. */
    void record_scan(const std::string& target, int files_scanned, int threats_found);
    void record_detection(const std::string& threat, const std::string& subject,
                          const std::string& hash, int severity);
    void record_quarantine(const std::string& threat, const std::string& subject,
                           const std::string& quarantine_path);
    void record_block(const std::string& module, const std::string& subject,
                      const std::string& reason);
    void record_error(const std::string& module, const std::string& message);

    /* ---- reading ---- */
    TelemetrySnapshot snapshot() const;
    TelemetryCounters counters() const;
    std::vector<TelemetryEvent> recent(int max_count) const;
    long long count_category(const std::string& category) const;
    long long count_module(const std::string& module) const;
    bool last_event(TelemetryEvent& out) const;

    /* ---- reporting (local, user-facing) ---- */
    std::string format_report() const;
    bool export_report(const std::string& path) const;

    void set_callback(Callback cb, void* user_data);

    /* Stable one-way token for a path/URL/process. Exposed for the GUI to
     * preview what will be stored and for tests. */
    static std::string anonymize_subject(const std::string& subject);

private:
    Telemetry(const Telemetry&);
    Telemetry& operator=(const Telemetry&);

    void lock() const;
    void unlock() const;
    void append_locked(const TelemetryEvent& event);
    void rotate_locked();
    bool write_all_locked(const std::string& path) const;
    void copy_snapshot_locked(TelemetrySnapshot& out) const;

    void* mutex_;              /* opaque native lock (CRITICAL_SECTION / pthread) */
    bool enabled_;
    bool anonymize_;
    std::string path_;
    int max_events_;
    int max_file_events_;
    int file_events_;          /* event lines currently in path_ */
    bool append_failed_;       /* avoid spamming warnings on a dead path */
    long long sessions_;
    long long total_events_;
    long long first_time_;
    long long last_time_;
    std::map<std::string, long long> by_module_;
    std::map<std::string, long long> by_category_;
    std::vector<TelemetryEvent> ring_;

    Callback callback_;
    void* callback_user_;
};

#endif /* SENTINEL_TELEMETRY_H */
