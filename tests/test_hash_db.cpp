#include "test_framework.h"
#include "sentinel/hash_db.h"
#include <fstream>
#include <cstdio>

TEST(hash_database_default_entry_count) {
    HashDatabase db;
    db.load_builtin_hashes();
    ASSERT_EQ(db.count(), 1);
}

TEST(hash_database_sha256_lookup) {
    HashDatabase db;
    db.load_builtin_hashes();
    HashEntry entry;
    bool found = db.lookup_sha256("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", entry);
    ASSERT_TRUE(found);
    ASSERT_STREQ(entry.name.c_str(), "EICAR-Test-File");
    ASSERT_STREQ(entry.category.c_str(), "test");
    ASSERT_EQ(entry.severity, 1);
}

TEST(hash_database_md5_lookup) {
    HashDatabase db;
    db.load_builtin_hashes();
    HashEntry entry;
    bool found = db.lookup_md5("44d88612fea8a8f36de82e1278abb02f", entry);
    ASSERT_TRUE(found);
    ASSERT_STREQ(entry.name.c_str(), "EICAR-Test-File");
}

TEST(hash_database_sha256_not_found) {
    HashDatabase db;
    db.load_builtin_hashes();
    HashEntry entry;
    bool found = db.lookup_sha256("0000000000000000000000000000000000000000000000000000000000000000", entry);
    ASSERT_FALSE(found);
}

TEST(hash_database_md5_not_found) {
    HashDatabase db;
    db.load_builtin_hashes();
    HashEntry entry;
    bool found = db.lookup_md5("00000000000000000000000000000000", entry);
    ASSERT_FALSE(found);
}

TEST(hash_database_add_entry) {
    HashDatabase db;
    db.load_builtin_hashes();
    HashEntry entry;
    entry.sha256 = "aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff6666aaaabbbbccccddddeeee";
    entry.md5 = "1111222233334444";
    entry.name = "TestMalware.Generic";
    entry.category = "generic";
    entry.severity = 5;
    db.add_entry(entry);
    ASSERT_EQ(db.count(), 2);
    HashEntry result;
    ASSERT_TRUE(db.lookup_sha256(entry.sha256, result));
    ASSERT_STREQ(result.name.c_str(), "TestMalware.Generic");
}

TEST(hash_database_remove_entry) {
    HashDatabase db;
    db.load_builtin_hashes();
    db.remove_entry("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f");
    ASSERT_EQ(db.count(), 0);
    HashEntry entry;
    ASSERT_FALSE(db.lookup_sha256("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", entry));
}

TEST(hash_database_fuzzy_match) {
    HashDatabase db;
    db.load_builtin_hashes();
    std::vector<HashEntry> results;
    std::string hash1 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
    std::string hash2 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0e";
    bool found = db.fuzzy_match(hash2, results, 2);
    ASSERT_TRUE(found);
    ASSERT_TRUE(results.size() > 0);
}

TEST(hash_database_fuzzy_no_match) {
    HashDatabase db;
    db.load_builtin_hashes();
    std::vector<HashEntry> results;
    std::string hash = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    bool found = db.fuzzy_match(hash, results, 1);
    ASSERT_FALSE(found);
}

TEST(hash_database_save_and_load) {
    const char* path = "/tmp/sentinelxp_test_hash.db";
    {
        HashDatabase db;
        HashEntry entry;
        entry.sha256 = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
        entry.md5 = "abcdef1234567890";
        entry.name = "SavedTest.Malware";
        entry.category = "saved";
        entry.severity = 7;
        db.add_entry(entry);
        ASSERT_TRUE(db.save(path));
    }
    {
        HashDatabase db;
        ASSERT_TRUE(db.load(path));
        HashEntry entry;
        ASSERT_TRUE(db.lookup_sha256("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef", entry));
        ASSERT_STREQ(entry.name.c_str(), "SavedTest.Malware");
    }
    std::remove(path);
}

TEST(hash_database_load_nonexistent) {
    HashDatabase db;
    bool loaded = db.load("/nonexistent/path/file.db");
    ASSERT_FALSE(loaded);
}

TEST(hash_database_save_empty) {
    const char* path = "/tmp/sentinelxp_test_empty.db";
    HashDatabase db;
    ASSERT_TRUE(db.save(path));
    std::remove(path);
}

/* Regression guard: the hash of an empty (0-byte) file must never be seeded
   as a built-in threat -- every 0-byte file on a real system (Windows shell
   placeholders in SendTo, empty logs, ...) would then be "detected". */
TEST(hash_database_empty_file_not_seeded) {
    HashDatabase db;
    db.load_builtin_hashes();
    HashEntry entry;
    ASSERT_FALSE(db.lookup_sha256("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", entry));
    ASSERT_FALSE(db.lookup_md5("d41d8cd98f00b204e9800998ecf8427e", entry));
}

TEST(hash_database_remove_nonexistent) {
    HashDatabase db;
    db.load_builtin_hashes();
    db.remove_entry("nonexistent_hash");
    ASSERT_EQ(db.count(), 1);
}

TEST(hash_database_add_duplicate_sha256) {
    HashDatabase db;
    db.load_builtin_hashes();
    HashEntry entry;
    entry.sha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
    entry.md5 = "newmd5value00000";
    entry.name = "Duplicate";
    entry.category = "dup";
    entry.severity = 2;
    db.add_entry(entry);
    HashEntry result;
    ASSERT_TRUE(db.lookup_sha256(entry.sha256, result));
    ASSERT_STREQ(result.name.c_str(), "Duplicate");
}

RUN_ALL_TESTS()
