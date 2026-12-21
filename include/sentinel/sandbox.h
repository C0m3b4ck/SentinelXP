#ifndef SENTINEL_SANDBOX_H
#define SENTINEL_SANDBOX_H

#include <string>
#include <vector>

/*
 * SentinelXP active-analysis Sandbox.
 *
 * WHAT THIS IS
 *   A user-mode "behavioural" sandbox.  A target is COPIED into an isolated
 *   working directory and launched with that directory as its CWD.  The
 *   filesystem (sandbox dir + temp dir + user watch dirs) and, on NT-based
 *   Windows, a capped set of registry keys are snapshotted before and after,
 *   and the diff is turned into a behaviour report + a 0..100 risk score.
 *
 * WHAT THIS IS NOT  (read carefully)
 *   This is NOT a security boundary.  It is a convenience/visibility tool, not
 *   a jail.  A malicious sample running under the same user account can still
 *   read/write anything that user can, escape the working directory, and touch
 *   the real registry.  Never rely on it to contain malware; run untrusted
 *   samples on a throwaway VM.  The module only guarantees that *this code*
 *   never executes the original file in place.
 *
 * SAFETY
 *   The original file is never started directly: it is copied into the sandbox
 *   working dir first and the copy is executed there.  On Windows the child is
 *   created suspended, confined to a Job Object with KILL_ON_JOB_CLOSE and a
 *   process-memory cap, then terminated with the job on timeout/exit.
 *
 *   Dry-run is the DEFAULT.  A caller must explicitly call set_dry_run(false)
 *   before anything is launched.  In dry-run mode the target is not copied and
 *   nothing is executed; run() only validates the target and returns a report.
 *   Every launch uses a fresh, uniquely named work directory below the base
 *   directory, and that directory is removed again afterwards.
 */

struct SandboxEvent {
    std::string type;   /* "file_created","file_modified","file_deleted",
                           "registry_write","process","error" */
    std::string path;
    std::string detail;
};

struct SandboxReport {
    std::string filepath;
    bool executed;
    bool timed_out;
    int exit_code;
    unsigned long duration_ms;
    std::vector<std::string> files_created;
    std::vector<std::string> files_modified;
    std::vector<std::string> files_deleted;
    std::vector<std::string> registry_writes;
    std::vector<std::string> processes_spawned;
    int risk_score;              /* 0..100 */
    std::string verdict;         /* "clean","suspicious","malicious","unsupported","error" */
    std::string error;
    std::vector<SandboxEvent> events;
};

class Sandbox {
public:
    Sandbox();
    ~Sandbox();

    /* Prepare the isolated area.  Safe no-op where the platform is unsupported. */
    bool init(const std::string& base_dir);

    SandboxReport run(const std::string& filepath, int timeout_ms);

    /* Snapshot diff only, no execution (used by tests and by Install Check). */
    struct Snapshot {
        std::vector<std::string> files;
        std::vector<long long> sizes;
    };
    Snapshot snapshot(const std::string& dir);
    std::vector<std::string> diff_paths(const Snapshot& before, const Snapshot& after,
                                        const std::string& mode /* "created","modified","deleted" */);

    bool is_supported() const;
    void set_timeout_ms(int ms);
    int timeout_ms() const;
    /* Default true: validate + report only, never copy or launch the target. */
    void set_dry_run(bool on);
    bool dry_run() const;
    void set_watch_dirs(const std::vector<std::string>& dirs);

private:
    std::string base_dir_;
    int timeout_ms_;
    bool dry_run_;
    std::vector<std::string> watch_dirs_;
    /* helpers */
    void score_report(SandboxReport& r) const;
};

#endif /* SENTINEL_SANDBOX_H */
