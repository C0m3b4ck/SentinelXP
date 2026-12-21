#include "test_framework.h"
#include "../include/sentinel/sandbox.h"
#include "../include/sentinel/platform.h"
#include "../include/sentinel/util.h"

#include <fstream>
#include <cstdio>
#include <string>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#include <sys/stat.h>
#endif

/* ------------------------------------------------------------------ */
/* helpers                                                             */
/* ------------------------------------------------------------------ */

static std::string make_tmpdir(const std::string& tag) {
    std::string d = Platform::join(Platform::temp_dir(),
                                   "sentinel_sb_" + tag + "_" + Str::random_hex(4));
    Platform::make_dir(d);
    return d;
}

static void write_file(const std::string& path, const std::string& content) {
    std::ofstream f(path.c_str(), std::ios::binary);
    f.write(content.data(), (std::streamsize)content.size());
    f.close();
}

static void rmrf(const std::string& path) {
    if (Platform::is_dir(path)) {
        std::vector<std::string> items = Platform::list_dir(path);
        for (size_t i = 0; i < items.size(); i++) rmrf(items[i]);
#ifdef _WIN32
        RemoveDirectoryA(path.c_str());
#else
        rmdir(path.c_str());
#endif
    } else {
        Platform::delete_file(path);
    }
}

static bool vec_contains(const std::vector<std::string>& v, const std::string& s) {
    for (size_t i = 0; i < v.size(); i++) if (v[i] == s) return true;
    return false;
}

static bool vec_contains_suffix(const std::vector<std::string>& v, const std::string& suffix) {
    for (size_t i = 0; i < v.size(); i++)
        if (Str::ends_with(v[i], suffix)) return true;
    return false;
}

/* ------------------------------------------------------------------ */
/* tests                                                               */
/* ------------------------------------------------------------------ */

TEST(sandbox_defaults) {
    Sandbox sb;
    ASSERT_TRUE(sb.dry_run());          /* safe default: never launches */
    ASSERT_TRUE(sb.timeout_ms() > 0);
    ASSERT_TRUE(sb.is_supported());

    sb.set_dry_run(false);
    ASSERT_FALSE(sb.dry_run());
    sb.set_dry_run(true);
    ASSERT_TRUE(sb.dry_run());
    sb.set_timeout_ms(1234);
    ASSERT_EQ(sb.timeout_ms(), 1234);

    std::vector<std::string> dirs;
    dirs.push_back("/nonexistent_watch");
    sb.set_watch_dirs(dirs);
}

TEST(sandbox_snapshot_diff) {
    Sandbox sb;
    std::string d = make_tmpdir("diff");

    std::string pa = Platform::join(d, "a.txt");
    std::string pc = Platform::join(d, "c.txt");
    write_file(pa, "hello");
    write_file(pc, "going away");

    Sandbox::Snapshot before = sb.snapshot(d);

    write_file(pa, "hello world");          /* size changes -> modified */
    write_file(Platform::join(d, "b.txt"), "brand new");  /* -> created */
    Platform::delete_file(pc);              /* -> deleted */

    Sandbox::Snapshot after = sb.snapshot(d);

    std::vector<std::string> created = sb.diff_paths(before, after, "created");
    std::vector<std::string> modified = sb.diff_paths(before, after, "modified");
    std::vector<std::string> deleted = sb.diff_paths(before, after, "deleted");

    ASSERT_TRUE(vec_contains(created, Platform::join(d, "b.txt")));
    ASSERT_TRUE(vec_contains(modified, pa));
    ASSERT_TRUE(vec_contains(deleted, pc));

    /* a.txt must not show up as created/deleted */
    ASSERT_FALSE(vec_contains(created, pa));
    ASSERT_FALSE(vec_contains(deleted, pa));

    /* snapshot sizes are parallel arrays */
    ASSERT_EQ(after.files.size(), after.sizes.size());

    rmrf(d);
}

TEST(sandbox_dry_run_report) {
    Sandbox sb;
    std::string base = make_tmpdir("dry");
    ASSERT_TRUE(sb.init(base));
    ASSERT_TRUE(Platform::is_dir(base));

    /* Use a real regular file: /bin/true is usually a symlink (usrmerge),
       and the sandbox deliberately refuses symlink targets. */
    std::string target = Platform::join(Platform::temp_dir(),
                                        "sentinel_sb_true_" + Str::random_hex(4) + ".sh");
    write_file(target, "#!/bin/sh\nexit 0\n");
#ifndef _WIN32
    chmod(target.c_str(), 0755);
#endif

    sb.set_dry_run(true);
    SandboxReport r = sb.run(target, 3000);

    ASSERT_STREQ(r.filepath.c_str(), target.c_str());
    ASSERT_FALSE(r.executed);           /* dry run never launches */
    ASSERT_FALSE(r.timed_out);
    ASSERT_EQ(r.exit_code, -1);
    ASSERT_TRUE(r.risk_score >= 0 && r.risk_score <= 100);
    ASSERT_TRUE(!r.verdict.empty());
    ASSERT_TRUE(r.error.empty());

    /* verdict must be one of the documented values */
    ASSERT_TRUE(r.verdict == "clean" || r.verdict == "suspicious" ||
                r.verdict == "malicious" || r.verdict == "unsupported" ||
                r.verdict == "error");

    Platform::delete_file(target);
    rmrf(base);
}

TEST(sandbox_dry_run_copies_nothing) {
    Sandbox sb;
    std::string base = make_tmpdir("dry_nocopy");
    ASSERT_TRUE(sb.init(base));

    std::string target = Platform::join(Platform::temp_dir(),
                                        "sentinel_sb_target_" + Str::random_hex(4) + ".sh");
    write_file(target, "#!/bin/sh\ntouch should_not_exist\n");
#ifndef _WIN32
    chmod(target.c_str(), 0755);
#endif

    /* No set_dry_run(false): must stay a preview. */
    SandboxReport r = sb.run(target, 1000);
    ASSERT_FALSE(r.executed);

    /* The target is untouched and the sandbox holds no copied file. */
    ASSERT_TRUE(Platform::exists(target));
    ASSERT_TRUE(Platform::list_dir_recursive(base).empty());

    Platform::delete_file(target);
    rmrf(base);
}

#ifndef _WIN32
TEST(sandbox_rejects_symlink_target) {
    Sandbox sb;
    std::string base = make_tmpdir("link");
    ASSERT_TRUE(sb.init(base));

    std::string real = Platform::join(Platform::temp_dir(),
                                      "sentinel_sb_real_" + Str::random_hex(4) + ".sh");
    std::string link = Platform::join(Platform::temp_dir(),
                                      "sentinel_sb_link_" + Str::random_hex(4) + ".sh");
    write_file(real, "#!/bin/sh\ntrue\n");
    ASSERT_EQ(0, symlink(real.c_str(), link.c_str()));

    SandboxReport r = sb.run(link, 1000);
    ASSERT_FALSE(r.executed);
    ASSERT_STREQ(r.verdict.c_str(), "error");

    Platform::delete_file(link);
    Platform::delete_file(real);
    rmrf(base);
}
#endif

TEST(sandbox_missing_target) {
    Sandbox sb;
    std::string base = make_tmpdir("missing");
    sb.init(base);
    SandboxReport r = sb.run("/definitely/not/here_12345.exe", 1000);
    ASSERT_FALSE(r.executed);
    ASSERT_STREQ(r.verdict.c_str(), "error");
    ASSERT_TRUE(!r.error.empty());
    rmrf(base);
}

TEST(sandbox_risk_scoring_created_executable) {
    Sandbox sb;
    std::string base = make_tmpdir("risk");
    ASSERT_TRUE(sb.init(base));

    /* A harmless script that drops an executable-looking file in its CWD. */
    std::string script = Platform::join(Platform::temp_dir(),
                                        "sentinel_sb_script_" + Str::random_hex(4) + ".sh");
    write_file(script, "#!/bin/sh\ntouch evil.exe\n");
#ifndef _WIN32
    chmod(script.c_str(), 0755);
#endif

    sb.set_dry_run(false);
    SandboxReport r = sb.run(script, 5000);

    ASSERT_TRUE(r.executed);
    ASSERT_FALSE(r.timed_out);

    /* The dropped "executable" must be observed and push the score up. */
    ASSERT_TRUE(vec_contains_suffix(r.files_created, "evil.exe"));
    ASSERT_GE(r.risk_score, 30);
    ASSERT_TRUE(r.verdict == "suspicious" || r.verdict == "malicious");

    /* events should reflect the discovery */
    bool saw_event = false;
    for (size_t i = 0; i < r.events.size(); i++)
        if (r.events[i].type == "file_created") saw_event = true;
    ASSERT_TRUE(saw_event);

    Platform::delete_file(script);
    rmrf(base);
}

TEST(sandbox_timeout_kills_child) {
    Sandbox sb;
    std::string base = make_tmpdir("timeout");
    ASSERT_TRUE(sb.init(base));

    std::string script = Platform::join(Platform::temp_dir(),
                                        "sentinel_sb_sleep_" + Str::random_hex(4) + ".sh");
    write_file(script, "#!/bin/sh\nsleep 5\n");
#ifndef _WIN32
    chmod(script.c_str(), 0755);
#endif

    sb.set_dry_run(false);
    SandboxReport r = sb.run(script, 200);

    ASSERT_TRUE(r.executed);
    ASSERT_TRUE(r.timed_out);
    ASSERT_EQ(r.exit_code, -1);
    ASSERT_TRUE(r.duration_ms < 3000);

    Platform::delete_file(script);
    rmrf(base);
}

TEST(sandbox_init_empty_fails) {
    Sandbox sb;
    ASSERT_FALSE(sb.init(""));
}

RUN_ALL_TESTS()
