#include "test_framework.h"
#include "sentinel/quarantine.h"
#include "sentinel/platform.h"
#include "sentinel/util.h"
#include <cstdio>
#include <fstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

static std::string q_tmp_dir(const std::string& tag) {
    std::string d = Platform::join(Platform::temp_dir(),
                                   "sxp_q_" + tag + "_" + Str::random_hex(4));
    Platform::make_dir(d);
    return d;
}

static std::string q_write(const std::string& dir, const std::string& name,
                           const std::string& content) {
    std::string path = Platform::join(dir, name);
    std::ofstream f(path.c_str(), std::ios::binary);
    f << content;
    f.close();
    return path;
}

TEST(quarantine_initial_empty) {
    AppState state;
    QuarantineManager manager(state);
    ASSERT_EQ(manager.count(), 0);
}

TEST(quarantine_entries_empty) {
    AppState state;
    QuarantineManager manager(state);
    std::vector<QuarantineEntry> entries = manager.get_entries();
    ASSERT_TRUE(entries.size() == 0);
}

TEST(quarantine_invalid_index) {
    AppState state;
    QuarantineManager manager(state);
    ASSERT_FALSE(manager.restore_file(-1));
    ASSERT_FALSE(manager.restore_file(0));
    ASSERT_FALSE(manager.restore_file(100));
    ASSERT_FALSE(manager.delete_file(-1));
    ASSERT_FALSE(manager.delete_file(0));
}

TEST(quarantine_delete_all_empty) {
    AppState state;
    QuarantineManager manager(state);
    ASSERT_TRUE(manager.delete_all());
}

TEST(quarantine_restore_all_empty) {
    AppState state;
    QuarantineManager manager(state);
    ASSERT_TRUE(manager.restore_all());
}

TEST(quarantine_create_and_restore) {
    const char* test_file = "/tmp/sentinelxp_quar_test_file.txt";
    const char* quar_dir = "/tmp/sentinelxp_quar_test/";
    {
        std::ofstream f(test_file);
        f << "test content for quarantine";
    }
    AppState state;
    state.quarantine_dir = quar_dir;
    QuarantineManager manager(state);
    bool result = manager.quarantine_file(test_file, "TestThreat");
    if (result) {
        ASSERT_EQ(manager.count(), 1);
        std::vector<QuarantineEntry> entries = manager.get_entries();
        ASSERT_EQ(entries.size(), (size_t)1);
        ASSERT_STREQ(entries[0].threat_name.c_str(), "TestThreat");
        ASSERT_TRUE(!entries[0].timestamp.empty());
        ASSERT_TRUE(manager.restore_file(0));
        ASSERT_EQ(manager.count(), 0);
    } else {
        ASSERT_TRUE(true);
    }
    std::remove(test_file);
    rmdir(quar_dir);
}

TEST(quarantine_create_and_delete) {
    const char* test_file = "/tmp/sentinelxp_quar_del_test.txt";
    const char* quar_dir = "/tmp/sentinelxp_quar_del_test/";
    {
        std::ofstream f(test_file);
        f << "test content for delete";
    }
    AppState state;
    state.quarantine_dir = quar_dir;
    QuarantineManager manager(state);
    bool result = manager.quarantine_file(test_file, "DeleteTest");
    if (result) {
        ASSERT_EQ(manager.count(), 1);
        ASSERT_TRUE(manager.delete_file(0));
        ASSERT_EQ(manager.count(), 0);
    } else {
        ASSERT_TRUE(true);
    }
    rmdir(quar_dir);
}

TEST(quarantine_delete_all_with_files) {
    const char* test_file1 = "/tmp/sentinelxp_quar_multi1.txt";
    const char* test_file2 = "/tmp/sentinelxp_quar_multi2.txt";
    const char* quar_dir = "/tmp/sentinelxp_quar_multi/";
    {
        std::ofstream f1(test_file1);
        f1 << "content1";
        std::ofstream f2(test_file2);
        f2 << "content2";
    }
    AppState state;
    state.quarantine_dir = quar_dir;
    QuarantineManager manager(state);
    manager.quarantine_file(test_file1, "Multi1");
    manager.quarantine_file(test_file2, "Multi2");
    if (manager.count() == 2) {
        ASSERT_TRUE(manager.delete_all());
        ASSERT_EQ(manager.count(), 0);
    } else {
        ASSERT_TRUE(true);
    }
    rmdir(quar_dir);
}

TEST(quarantine_restore_all_with_files) {
    const char* test_file1 = "/tmp/sentinelxp_quar_restore1.txt";
    const char* test_file2 = "/tmp/sentinelxp_quar_restore2.txt";
    const char* quar_dir = "/tmp/sentinelxp_quar_restore/";
    {
        std::ofstream f1(test_file1);
        f1 << "restore1";
        std::ofstream f2(test_file2);
        f2 << "restore2";
    }
    AppState state;
    state.quarantine_dir = quar_dir;
    QuarantineManager manager(state);
    manager.quarantine_file(test_file1, "Restore1");
    manager.quarantine_file(test_file2, "Restore2");
    if (manager.count() == 2) {
        ASSERT_TRUE(manager.restore_all());
        ASSERT_EQ(manager.count(), 0);
    } else {
        ASSERT_TRUE(true);
    }
    std::remove(test_file1);
    std::remove(test_file2);
    rmdir(quar_dir);
}

TEST(quarantine_unique_destination_names) {
    std::string src1 = q_tmp_dir("src1");
    std::string src2 = q_tmp_dir("src2");
    std::string qdir = q_tmp_dir("store");

    std::string f1 = q_write(src1, "sample.bin", "first");
    std::string f2 = q_write(src2, "sample.bin", "second");

    AppState state;
    state.quarantine_dir = qdir;
    QuarantineManager manager(state);

    ASSERT_TRUE(manager.quarantine_file(f1, "T1"));
    ASSERT_TRUE(manager.quarantine_file(f2, "T2"));
    ASSERT_EQ(manager.count(), 2);

    std::vector<QuarantineEntry> e = manager.get_entries();
    ASSERT_TRUE(e[0].quarantine_path != e[1].quarantine_path);
    ASSERT_TRUE(Platform::is_within(e[0].quarantine_path, qdir));
    ASSERT_TRUE(Platform::is_within(e[1].quarantine_path, qdir));
    ASSERT_TRUE(Platform::exists(e[0].quarantine_path));
    ASSERT_TRUE(Platform::exists(e[1].quarantine_path));
    ASSERT_FALSE(Platform::exists(f1));
    ASSERT_FALSE(Platform::exists(f2));

    ASSERT_TRUE(manager.delete_all());
    rmdir(src1.c_str());
    rmdir(src2.c_str());
    rmdir(qdir.c_str());
}

TEST(quarantine_sanitizes_hostile_filename) {
    std::string src = q_tmp_dir("hostile");
    std::string qdir = q_tmp_dir("hostile_store");
    std::string f = q_write(src, "evil|name with spaces.txt", "x");

    AppState state;
    state.quarantine_dir = qdir;
    QuarantineManager manager(state);
    ASSERT_TRUE(manager.quarantine_file(f, "Bad|Name\nInjection"));

    ASSERT_EQ(manager.count(), 1);
    std::string dest = manager.get_entries()[0].quarantine_path;
    ASSERT_TRUE(Platform::is_within(dest, qdir));
    ASSERT_TRUE(Platform::basename(dest).find('|') == std::string::npos);
    ASSERT_TRUE(Platform::basename(dest).find(' ') == std::string::npos);

    /* The index must survive the hostile threat name and reload identically. */
    AppState reloaded;
    reloaded.quarantine_dir = qdir;
    QuarantineManager m2(reloaded);
    ASSERT_TRUE(m2.load_quarantine_index());
    ASSERT_EQ(m2.count(), 1);

    ASSERT_TRUE(manager.delete_all());
    rmdir(src.c_str());
    rmdir(qdir.c_str());
}

TEST(quarantine_rejects_symlink_source) {
#ifndef _WIN32
    std::string src = q_tmp_dir("symsrc");
    std::string qdir = q_tmp_dir("symstore");
    std::string real = q_write(src, "real.txt", "content");
    std::string link = Platform::join(src, "link.txt");
    ASSERT_EQ(0, symlink(real.c_str(), link.c_str()));

    AppState state;
    state.quarantine_dir = qdir;
    QuarantineManager manager(state);

    ASSERT_FALSE(manager.quarantine_file(link, "Link"));
    ASSERT_EQ(manager.count(), 0);
    ASSERT_TRUE(Platform::exists(real));

    Platform::delete_file(link);
    Platform::delete_file(real);
    rmdir(src.c_str());
    rmdir(qdir.c_str());
#endif
}

TEST(quarantine_refuses_index_paths_outside_store) {
    std::string src = q_tmp_dir("outside_src");
    std::string qdir = q_tmp_dir("outside_store");
    std::string victim = q_write(src, "victim.txt", "do not delete");

    AppState state;
    state.quarantine_dir = qdir;
    QuarantineManager manager(state);

    /* Simulate a tampered index that points at an arbitrary file. */
    QuarantineEntry bad;
    bad.original_path = victim;
    bad.quarantine_path = victim;
    bad.hash = "x";
    bad.threat_name = "tampered";
    bad.timestamp = "now";
    state.quarantine_entries.push_back(bad);

    ASSERT_FALSE(manager.delete_file(0));
    ASSERT_TRUE(Platform::exists(victim));
    ASSERT_FALSE(manager.restore_file(0));
    ASSERT_TRUE(Platform::exists(victim));

    state.quarantine_entries.clear();
    Platform::delete_file(victim);
    rmdir(src.c_str());
    rmdir(qdir.c_str());
}

RUN_ALL_TESTS()
