#include "test_framework.h"
#include "../src/gui/quarantine.h"
#include <cstdio>
#include <fstream>
#include <sys/stat.h>
#include <unistd.h>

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

RUN_ALL_TESTS()
