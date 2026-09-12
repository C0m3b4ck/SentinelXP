#include "test_framework.h"
#include "../src/gui/integrity.h"
#include <cstdio>
#include <fstream>

TEST(integrity_checker_default_checklist) {
    AppState state;
    IntegrityChecker checker(state);
    std::vector<IntegrityResult> results;
    ASSERT_TRUE(checker.run_check());
    results = checker.get_results();
    ASSERT_TRUE(results.size() > 0);
}

TEST(integrity_checker_score_calculation) {
    AppState state;
    IntegrityChecker checker(state);
    checker.run_check();
    double score = checker.get_score();
    ASSERT_TRUE(score >= 0.0);
    ASSERT_TRUE(score <= 100.0);
}

TEST(integrity_checker_pass_fail_counts) {
    AppState state;
    IntegrityChecker checker(state);
    checker.run_check();
    int pass = checker.get_pass_count();
    int fail = checker.get_fail_count();
    ASSERT_TRUE(pass >= 0);
    ASSERT_TRUE(fail >= 0);
    ASSERT_EQ(pass + fail, (int)checker.get_results().size());
}

TEST(integrity_checker_run_twice) {
    AppState state;
    IntegrityChecker checker(state);
    ASSERT_TRUE(checker.run_check());
    ASSERT_TRUE(checker.run_check());
}

TEST(integrity_checker_not_running_initially) {
    AppState state;
    IntegrityChecker checker(state);
    ASSERT_FALSE(checker.is_running());
}

TEST(integrity_checker_stop) {
    AppState state;
    IntegrityChecker checker(state);
    checker.stop_check();
    ASSERT_TRUE(checker.is_running() == false);
}

TEST(integrity_checker_custom_checklist) {
    const char* path = "/tmp/sentinelxp_test_checklist.txt";
    {
        std::ofstream f(path);
        f << "# Test checklist\n";
        f << "/bin/ls||1|List command\n";
        f << "/nonexistent/file.xyz||1|Missing file\n";
    }
    AppState state;
    IntegrityChecker checker(state);
    ASSERT_TRUE(checker.run_check_custom(path));
    std::vector<IntegrityResult> results = checker.get_results();
    ASSERT_EQ((int)results.size(), 2);
    std::remove(path);
}

TEST(integrity_checker_save_checklist) {
    const char* path = "/tmp/sentinelxp_test_save_checklist.txt";
    AppState state;
    IntegrityChecker checker(state);
    ASSERT_TRUE(checker.save_checklist(path));
    std::ifstream f(path);
    ASSERT_TRUE(f.is_open());
    std::string line;
    bool found_header = false;
    while (std::getline(f, line)) {
        if (line.find("# SentinelXP Integrity Checklist") != std::string::npos)
            found_header = true;
    }
    ASSERT_TRUE(found_header);
    std::remove(path);
}

RUN_ALL_TESTS()
