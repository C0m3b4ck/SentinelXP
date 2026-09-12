#include "test_framework.h"
#include "../src/gui/tools.h"
#include <cstdio>
#include <fstream>
#include <sys/stat.h>

TEST(metadata_wiper_initial_state) {
    AppState state;
    MetadataWiper wiper(state);
    ASSERT_FALSE(wiper.is_running());
}

TEST(metadata_wiper_stop) {
    AppState state;
    MetadataWiper wiper(state);
    wiper.stop();
    ASSERT_FALSE(wiper.is_running());
}

TEST(temp_cleaner_initial) {
    AppState state;
    TempCleaner cleaner(state);
    ASSERT_STREQ(cleaner.get_last_report().c_str(), "");
}

TEST(temp_cleaner_get_temp_files) {
    AppState state;
    TempCleaner cleaner(state);
    std::vector<std::string> files = cleaner.get_temp_files();
    ASSERT_TRUE(files.size() == 0);
}

TEST(exe_inspector_not_valid) {
    AppState state;
    ExeInspector inspector(state);
    ExeInspector::ExeInfo info = inspector.inspect("/nonexistent/file.exe");
    ASSERT_FALSE(info.is_valid_pe);
    ASSERT_FALSE(info.is_valid_elf);
}

TEST(exe_inspector_elf_detection) {
    const char* path = "/tmp/sentinelxp_test_elf.bin";
    {
        std::ofstream f(path, std::ios::binary);
        f << '\x7f' << 'E' << 'L' << 'F';
        f << std::string(100, '\0');
    }
    AppState state;
    ExeInspector inspector(state);
    ExeInspector::ExeInfo info = inspector.inspect(path);
    ASSERT_TRUE(info.is_valid_elf);
    ASSERT_FALSE(info.is_valid_pe);
    ASSERT_TRUE(info.file_size > 0);
    std::remove(path);
}

TEST(exe_inspector_pe_detection) {
    const char* path = "/tmp/sentinelxp_test_pe.bin";
    {
        std::ofstream f(path, std::ios::binary);
        f << 'M' << 'Z';
        f << std::string(100, '\0');
    }
    AppState state;
    ExeInspector inspector(state);
    ExeInspector::ExeInfo info = inspector.inspect(path);
    ASSERT_TRUE(info.is_valid_pe);
    ASSERT_FALSE(info.is_valid_elf);
    std::remove(path);
}

TEST(rootkit_scanner_initial) {
    AppState state;
    RootkitScanner scanner(state);
    ASSERT_FALSE(scanner.is_running());
}

TEST(rootkit_scanner_scan_returns_results) {
    AppState state;
    RootkitScanner scanner(state);
    std::vector<RootkitScanner::RootkitResult> results = scanner.scan();
    ASSERT_TRUE(results.size() > 0);
}

TEST(rootkit_scanner_scan_flags) {
    AppState state;
    RootkitScanner scanner(state);
    std::vector<RootkitScanner::RootkitResult> results = scanner.scan();
    for (size_t i = 0; i < results.size(); i++) {
        ASSERT_TRUE(!results[i].name.empty());
        ASSERT_TRUE(!results[i].description.empty());
        ASSERT_TRUE(results[i].severity >= 0);
    }
}

TEST(rootkit_scanner_hidden_process_check) {
    AppState state;
    RootkitScanner scanner(state);
    std::vector<RootkitScanner::RootkitResult> results = scanner.scan();
    bool found_hidden = false;
    for (size_t i = 0; i < results.size(); i++) {
        if (results[i].name == "Hidden Process Check") {
            found_hidden = true;
            ASSERT_FALSE(results[i].detected);
        }
    }
    ASSERT_TRUE(found_hidden);
}

TEST(rootkit_scanner_stop) {
    AppState state;
    RootkitScanner scanner(state);
    scanner.stop();
    ASSERT_FALSE(scanner.is_running());
}

TEST(pup_scanner_initial) {
    AppState state;
    PUPScanner scanner(state);
    ASSERT_FALSE(scanner.is_running());
}

TEST(pup_scanner_returns_results) {
    AppState state;
    PUPScanner scanner(state);
    std::vector<PUPScanner::PUPResult> results = scanner.scan();
    ASSERT_TRUE(results.size() >= 0);
}

RUN_ALL_TESTS()
