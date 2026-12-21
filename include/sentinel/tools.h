#ifndef TOOLS_H
#define TOOLS_H

#include "app_state.h"
#include <string>
#include <vector>

struct MetadataResult {
    std::string filepath;
    bool success;
    std::string message;
};

class MetadataWiper {
public:
    MetadataWiper(AppState& state);
    MetadataResult wipe_file(const std::string& filepath);
    std::vector<MetadataResult> wipe_directory(const std::string& dirpath, bool recursive);
    void stop();
    bool is_running() const;

    /* Default true: report what would change without writing anything. */
    void set_dry_run(bool on);
    bool dry_run() const;

private:
    AppState& app_state;
    bool running;
    bool cancelled;
    bool dry_run_;
    std::string last_message_;

    bool wipe_jpeg_metadata(const std::string& filepath);
    void wipe_directory_impl(const std::string& dirpath, bool recursive,
                             int depth, std::vector<MetadataResult>& results);
};

class TempCleaner {
public:
    TempCleaner(AppState& state);
    int clean_temp_files();
    int clean_browser_cache();
    int clean_recent_files();
    std::vector<std::string> get_temp_files() const;
    std::string get_last_report() const;

    /* Preview/cleanup tuning. Defaults: OS temp dirs, 24h minimum age. */
    void set_min_age_seconds(long long seconds);
    long long min_age_seconds() const;
    void set_scan_dirs(const std::vector<std::string>& dirs);  /* empty = defaults */

    /* get_temp_files() is a preview for humans/GUIs, so it never returns an
       unbounded list.  Default 5000; 0 means "no extra limit" (the walk is
       still depth/entry bounded).  preview_truncated() reports whether more
       candidates existed than were returned. */
    void set_max_preview_files(size_t max_files);
    size_t max_preview_files() const;
    bool preview_truncated() const;

private:
    AppState& app_state;
    std::string last_report;
    long long min_age_seconds_;
    size_t max_preview_files_;
    mutable bool preview_truncated_;
    std::vector<std::string> scan_dirs_;

    bool remove_file(const std::string& path);
    bool is_old_enough(const std::string& path, long long now) const;
    void resolve_dirs(std::vector<std::string>& dirs) const;
    void scan_directory(const std::string& dir, std::vector<std::string>& files,
                        size_t max_files, bool* truncated) const;
    void collect_candidates(std::vector<std::string>& files, size_t max_files,
                            bool* truncated) const;
};

class ExeInspector {
public:
    ExeInspector(AppState& state);

    struct ExeInfo {
        std::string filepath;
        bool is_valid_pe;
        bool is_valid_elf;
        std::string file_type;
        size_t file_size;
        std::string md5;
        std::string sha256;
        bool suspicious;
        std::string suspicion_reason;
    };

    ExeInfo inspect(const std::string& filepath);

private:
    AppState& app_state;
    bool check_obfuscation(const std::string& filepath);
    bool check_packing(const std::string& filepath);
};

class ActivityWiper {
public:
    ActivityWiper(AppState& state);
    bool clear_recent_documents();
    bool clear_prefetch();
    bool clear_windows_history();
    bool clear_all();
    std::string get_last_report() const;

private:
    AppState& app_state;
    std::string last_report;
};

class RootkitScanner {
public:
    RootkitScanner(AppState& state);

    struct RootkitResult {
        std::string name;
        std::string description;
        bool detected;
        int severity;
    };

    std::vector<RootkitResult> scan();
    bool is_running() const;
    void stop();

private:
    AppState& app_state;
    bool running;

    bool check_hidden_processes();
    bool check_ssdt_hook();
    bool check_inline_hook();
    bool check_idt_hook();
};

class PUPScanner {
public:
    PUPScanner(AppState& state);

    struct PUPResult {
        std::string name;
        std::string filepath;
        std::string category;
        int confidence;
    };

    std::vector<PUPResult> scan();
    bool is_running() const;

private:
    AppState& app_state;
    bool running;

    bool check_known_pup(const std::string& filepath);
};

#endif
