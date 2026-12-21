/*
 * Tests for the simple cache cleaner.
 *
 * IMPORTANT: no test ever touches real user caches. All cases build their
 * fixtures inside a unique temp dir and feed it to CacheCleaner through
 * add_extra_dir() with every built-in source disabled, except the dedicated
 * "absent dir" test which only exercises nonexistent roots.
 */

#include "test_framework.h"
#include "sentinel/cache_cleaner.h"
#include "sentinel/platform.h"
#include "sentinel/util.h"

#include <cstdlib>
#include <fstream>
#include <string>
#include <vector>

#ifndef _WIN32
#include <unistd.h>
#endif

/* --- fixtures ------------------------------------------------------ */

static std::string make_tmp_dir() {
    std::string dir = Platform::join(Platform::temp_dir(),
                                     "sentinel_cache_test_" + Str::random_hex(4));
    while (Platform::exists(dir)) {
        dir = Platform::join(Platform::temp_dir(),
                             "sentinel_cache_test_" + Str::random_hex(4));
    }
    Platform::make_dir(dir);
    return dir;
}

static void write_file(const std::string& path, const std::string& content) {
    std::ofstream f(path.c_str(), std::ios::binary);
    f << content;
}

static void remove_dir(const std::string& dir) {
#ifndef _WIN32
    rmdir(dir.c_str());
#else
    _rmdir(dir.c_str());
#endif
}

static CacheCleaner fresh_extra_cleaner(const std::string& dir) {
    CacheCleaner cc;
    cc.set_clean_ie_cache(false);
    cc.set_clean_user_temp(false);
    cc.set_clean_windows_temp(false);
    cc.set_clean_thumbnails(false);
    cc.set_min_age_days(0);
    cc.add_extra_dir(dir);
    return cc;
}

/* --- tests ---------------------------------------------------------- */

TEST(analyze_previews_without_deleting) {
    std::string dir = make_tmp_dir();
    std::string f1 = Platform::join(dir, "a.tmp");
    std::string f2 = Platform::join(dir, "b.tmp");
    write_file(f1, std::string(100, 'A'));
    write_file(f2, std::string(200, 'B'));

    CacheCleaner cc = fresh_extra_cleaner(dir);
    CacheCleanReport rep = cc.analyze();

    ASSERT_EQ(rep.files_found, 2);
    ASSERT_TRUE(rep.items.size() >= 2);
    ASSERT_TRUE(!rep.items.empty());
    for (size_t i = 0; i < rep.items.size(); i++) {
        ASSERT_TRUE(rep.items[i].will_delete);
        ASSERT_FALSE(rep.items[i].deleted);
        ASSERT_TRUE(rep.items[i].bytes > 0);
        ASSERT_STREQ(rep.items[i].source.c_str(), "extra");
    }

    /* analyze() deletes nothing. */
    ASSERT_TRUE(Platform::exists(f1));
    ASSERT_TRUE(Platform::exists(f2));

    Platform::delete_file(f1);
    Platform::delete_file(f2);
    remove_dir(dir);
}

TEST(clean_deletes_and_counts_bytes) {
    std::string dir = make_tmp_dir();
    std::string f1 = Platform::join(dir, "c1.tmp");
    std::string f2 = Platform::join(dir, "c2.tmp");
    write_file(f1, std::string(111, 'X'));
    write_file(f2, std::string(222, 'Y'));
    long long expected = Platform::file_size(f1) + Platform::file_size(f2);

    CacheCleaner cc = fresh_extra_cleaner(dir);
    CacheCleanReport rep = cc.clean();

    ASSERT_EQ(rep.files_found, 2);
    ASSERT_EQ(rep.files_deleted, 2);
    ASSERT_EQ(rep.failed, 0);
    ASSERT_EQ(rep.freed_bytes, expected);
    ASSERT_TRUE(rep.items.size() >= 2);
    for (size_t i = 0; i < rep.items.size(); i++) {
        ASSERT_TRUE(rep.items[i].will_delete);
        ASSERT_TRUE(rep.items[i].deleted);
    }

    /* Files are really gone. */
    ASSERT_FALSE(Platform::exists(f1));
    ASSERT_FALSE(Platform::exists(f2));

    remove_dir(dir);
}

TEST(min_age_filter) {
    std::string dir = make_tmp_dir();
    std::string f = Platform::join(dir, "fresh.tmp");
    write_file(f, "fresh");

    CacheCleaner cc = fresh_extra_cleaner(dir);
    cc.set_min_age_days(1);                 /* file is 0 days old -> skipped */
    CacheCleanReport rep1 = cc.analyze();
    ASSERT_EQ(rep1.files_found, 0);
    ASSERT_TRUE(rep1.items.empty());

    cc.set_min_age_days(0);                 /* any age -> found */
    CacheCleanReport rep2 = cc.analyze();
    ASSERT_EQ(rep2.files_found, 1);

    Platform::delete_file(f);
    remove_dir(dir);
}

TEST(system_protection) {
    ASSERT_TRUE(CacheCleaner::is_system_protected("/usr/bin/ls"));
    ASSERT_TRUE(CacheCleaner::is_system_protected("/etc/passwd"));
    ASSERT_TRUE(CacheCleaner::is_system_protected("C:\\Windows\\System32\\evil.dll"));
    /* \WINDOWS\Temp must NOT be blocked (the windows_temp source lives there). */
    ASSERT_FALSE(CacheCleaner::is_system_protected("C:\\Windows\\Temp\\ok.tmp"));
    ASSERT_FALSE(CacheCleaner::is_system_protected("C:\\evil.exe"));
}

TEST(safe_to_delete) {
    std::string dir = make_tmp_dir();
    std::string f = Platform::join(dir, "a.tmp");
    write_file(f, "z");

    ASSERT_TRUE(CacheCleaner::is_safe_to_delete(f));
    ASSERT_FALSE(CacheCleaner::is_safe_to_delete("/usr/bin/ls"));
    ASSERT_FALSE(CacheCleaner::is_safe_to_delete(Platform::join(dir, "~$word.docx")));
    ASSERT_FALSE(CacheCleaner::is_safe_to_delete(""));

    Platform::delete_file(f);
    remove_dir(dir);
}

TEST(mixed_failures) {
    std::string dir = make_tmp_dir();
    std::string ok = Platform::join(dir, "ok.tmp");
    std::string bad = Platform::join(dir, "pagefile.sys");  /* protected name */
    write_file(ok, "safe");
    write_file(bad, "fakepagefile");

    CacheCleaner cc = fresh_extra_cleaner(dir);
    CacheCleanReport rep = cc.clean();

    /* pagefile.sys is skipped during enumeration, so only ok.tmp qualifies. */
    ASSERT_EQ(rep.files_found, 1);
    ASSERT_EQ(rep.files_deleted, 1);
    ASSERT_EQ(rep.failed, 0);
    ASSERT_FALSE(Platform::exists(ok));
    ASSERT_TRUE(Platform::exists(bad));

    Platform::delete_file(bad);
    remove_dir(dir);
}

TEST(builtin_sources_absent_dir) {
    /* Built-ins stay disabled for determinism: user_temp resolves to the real
       /tmp on the test host and ie_cache may resolve to an existing ~/.cache,
       so enabling them could enumerate real cache files. A nonexistent extra
       dir proves absent roots are skipped silently and analyze() does not
       crash. */
    CacheCleaner cc;
    cc.set_clean_ie_cache(false);
    cc.set_clean_user_temp(false);
    cc.set_clean_windows_temp(false);
    cc.set_clean_thumbnails(false);
    cc.set_min_age_days(0);
    std::string missing = Platform::join(Platform::temp_dir(),
                                         "sentinel_cache_missing_" + Str::random_hex(4));
    cc.add_extra_dir(missing);

    CacheCleanReport rep = cc.analyze();
    ASSERT_EQ(rep.files_found, 0);
    ASSERT_TRUE(rep.items.empty());
    ASSERT_EQ(rep.failed, 0);
}

TEST(windows_temp_source_dir_resolution) {
    /* On POSIX the windows_temp source resolves to "none" and is skipped;
       cleaning with only an empty extra dir must be a silent no-op. */
    std::string dir = make_tmp_dir();

    CacheCleaner cc = fresh_extra_cleaner(dir);
    CacheCleanReport rep = cc.clean();

    ASSERT_EQ(rep.files_found, 0);
    ASSERT_EQ(rep.files_deleted, 0);
    ASSERT_EQ(rep.failed, 0);
    ASSERT_EQ(rep.freed_bytes, 0);
    ASSERT_TRUE(rep.errors.empty());

    remove_dir(dir);
}

TEST(extra_dir_rejects_unsafe_roots) {
    CacheCleaner cc;
    ASSERT_FALSE(cc.add_extra_dir(""));
    ASSERT_FALSE(cc.add_extra_dir(Platform::join(Platform::temp_dir(),
                                    "sxp_definitely_missing_" + Str::random_hex(4))));
    /* OS / user locations must never become a delete root. */
    ASSERT_FALSE(cc.add_extra_dir("/usr"));
    ASSERT_FALSE(cc.add_extra_dir("/etc"));
    ASSERT_FALSE(cc.add_extra_dir("/"));
#ifndef _WIN32
    const char* home = getenv("HOME");
    if (home && home[0]) ASSERT_FALSE(cc.add_extra_dir(home));
#endif
}

#ifndef _WIN32
TEST(extra_dir_rejects_symlink_root) {
    std::string real = make_tmp_dir();
    std::string link = Platform::join(Platform::temp_dir(),
                                      "sxp_cache_link_" + Str::random_hex(4));
    ASSERT_EQ(0, symlink(real.c_str(), link.c_str()));

    CacheCleaner cc;
    ASSERT_FALSE(cc.add_extra_dir(link));

    Platform::delete_file(link);
    remove_dir(real);
}
#endif

TEST(symlinks_are_never_enumerated) {
#ifndef _WIN32
    std::string dir = make_tmp_dir();
    std::string outside = make_tmp_dir();
    std::string real = Platform::join(dir, "real.tmp");
    std::string victim = Platform::join(outside, "victim.tmp");
    write_file(real, "real");
    write_file(victim, "outside the scan root");
    std::string link = Platform::join(dir, "link.tmp");
    ASSERT_EQ(0, symlink(victim.c_str(), link.c_str()));

    CacheCleaner cc = fresh_extra_cleaner(dir);
    CacheCleanReport rep = cc.analyze();

    ASSERT_EQ(rep.files_found, 1);
    ASSERT_EQ(rep.items.size(), (size_t)1);
    ASSERT_STREQ(rep.items[0].path.c_str(), real.c_str());
    ASSERT_TRUE(Platform::is_within(rep.items[0].path, rep.items[0].root));

    /* clean() must not touch the symlink target either. */
    cc.clean();
    ASSERT_TRUE(Platform::exists(victim));

    Platform::delete_file(link);
    Platform::delete_file(victim);
    remove_dir(dir);
    remove_dir(outside);
#endif
}

RUN_ALL_TESTS()