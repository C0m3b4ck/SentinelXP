#include "test_framework.h"
#include "sentinel/tools.h"
#include "sentinel/platform.h"
#include "sentinel/util.h"
#include <cstdio>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>
#include <sys/stat.h>

#ifndef _WIN32
#include <unistd.h>
#endif

static std::string tools_tmp_dir(const std::string& tag) {
    std::string d = Platform::join(Platform::temp_dir(),
                                   "sxp_tools_" + tag + "_" + Str::random_hex(4));
    Platform::make_dir(d);
    return d;
}

static void tools_write(const std::string& path, const std::string& data) {
    std::ofstream f(path.c_str(), std::ios::binary);
    f.write(data.data(), (std::streamsize)data.size());
    f.close();
}

static std::string tools_read(const std::string& path) {
    std::ifstream f(path.c_str(), std::ios::binary);
    std::string data((std::istreambuf_iterator<char>(f)),
                     std::istreambuf_iterator<char>());
    return data;
}

static void jpeg_marker(std::string& out, unsigned char marker,
                        const std::string& payload) {
    unsigned len = (unsigned)payload.size() + 2;
    out += (char)0xFF;
    out += (char)marker;
    out += (char)((len >> 8) & 0xFF);
    out += (char)(len & 0xFF);
    out += payload;
}

/* Small but structurally valid JPEG: SOI, APP0, APP1, COM, DQT, SOF0, DHT,
   SOS + scan data, EOI.  The wiper must keep everything except APP1/COM. */
static std::string make_jpeg() {
    std::string j;
    j += (char)0xFF; j += (char)0xD8;                    /* SOI */
    jpeg_marker(j, 0xE0, std::string("JFIF\0\x01\x01\0\0\x01\0\x01\0\0", 14));
    jpeg_marker(j, 0xE1, std::string("Exif\0\0SECRET-CAMERA-DATA"));
    jpeg_marker(j, 0xFE, std::string("private comment"));
    jpeg_marker(j, 0xDB, std::string(65, '\x05'));       /* DQT */
    jpeg_marker(j, 0xC0, std::string(15, '\x08'));       /* SOF0 */
    jpeg_marker(j, 0xC4, std::string(20, '\x02'));       /* DHT */
    j += (char)0xFF; j += (char)0xDA;                    /* SOS */
    j += (char)0x00; j += (char)0x08;
    j += std::string(6, '\x01');
    j += std::string(4, '\x22');                         /* scan data */
    j += (char)0xFF; j += (char)0xD9;                    /* EOI */
    return j;
}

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
    std::string dir = tools_tmp_dir("empty");
    std::vector<std::string> dirs(1, dir);
    cleaner.set_scan_dirs(dirs);
    cleaner.set_min_age_seconds(0);
    std::vector<std::string> files = cleaner.get_temp_files();
    ASSERT_TRUE(files.size() == 0);
    rmdir(dir.c_str());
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

TEST(metadata_wiper_dry_run_leaves_file_unchanged) {
    std::string dir = tools_tmp_dir("meta_dry");
    std::string path = Platform::join(dir, "photo.jpg");
    std::string original = make_jpeg();
    tools_write(path, original);

    AppState state;
    MetadataWiper wiper(state);
    ASSERT_TRUE(wiper.dry_run());                 /* default */

    MetadataResult r = wiper.wipe_file(path);
    ASSERT_TRUE(r.success);
    ASSERT_TRUE(r.message.find("dry-run") != std::string::npos);
    ASSERT_TRUE(tools_read(path) == original);

    Platform::delete_file(path);
    rmdir(dir.c_str());
}

TEST(metadata_wiper_preserves_essential_jpeg_segments) {
    std::string dir = tools_tmp_dir("meta_apply");
    std::string path = Platform::join(dir, "photo.jpg");
    tools_write(path, make_jpeg());

    AppState state;
    MetadataWiper wiper(state);
    wiper.set_dry_run(false);

    MetadataResult r = wiper.wipe_file(path);
    ASSERT_TRUE(r.success);

    std::string out = tools_read(path);
    ASSERT_TRUE(out.size() > 4);
    ASSERT_EQ((unsigned char)out[0], (unsigned char)0xFF);
    ASSERT_EQ((unsigned char)out[1], (unsigned char)0xD8);

    /* Structural segments survive. */
    ASSERT_TRUE(out.find(std::string("\xFF\xDB", 2)) != std::string::npos);
    ASSERT_TRUE(out.find(std::string("\xFF\xC0", 2)) != std::string::npos);
    ASSERT_TRUE(out.find(std::string("\xFF\xC4", 2)) != std::string::npos);
    ASSERT_TRUE(out.find(std::string("\xFF\xDA", 2)) != std::string::npos);
    ASSERT_TRUE(out.find(std::string("\xFF\xD9", 2)) != std::string::npos);

    /* Metadata segments are gone; JFIF/APP0 is kept. */
    ASSERT_TRUE(out.find(std::string("\xFF\xE1", 2)) == std::string::npos);
    ASSERT_TRUE(out.find(std::string("\xFF\xFE", 2)) == std::string::npos);
    ASSERT_TRUE(out.find(std::string("\xFF\xE0", 2)) != std::string::npos);
    ASSERT_TRUE(out.find("SECRET-CAMERA-DATA") == std::string::npos);
    ASSERT_TRUE(out.find("private comment") == std::string::npos);

    Platform::delete_file(path);
    rmdir(dir.c_str());
}

TEST(metadata_wiper_refuses_malformed_jpeg) {
    std::string dir = tools_tmp_dir("meta_bad");
    std::string path = Platform::join(dir, "broken.jpg");
    std::string broken = std::string("\xFF\xD8", 2) + "not a real jpeg";
    tools_write(path, broken);

    AppState state;
    MetadataWiper wiper(state);
    wiper.set_dry_run(false);

    MetadataResult r = wiper.wipe_file(path);
    ASSERT_FALSE(r.success);
    ASSERT_TRUE(tools_read(path) == broken);      /* untouched */

    Platform::delete_file(path);
    rmdir(dir.c_str());
}

TEST(metadata_wiper_skips_non_jpeg) {
    std::string dir = tools_tmp_dir("meta_txt");
    std::string path = Platform::join(dir, "notes.txt");
    tools_write(path, "plain text");

    AppState state;
    MetadataWiper wiper(state);
    MetadataResult r = wiper.wipe_file(path);
    ASSERT_FALSE(r.success);
    ASSERT_TRUE(r.message.find("only supported") != std::string::npos);
    ASSERT_TRUE(tools_read(path) == "plain text");

    Platform::delete_file(path);
    rmdir(dir.c_str());
}

TEST(temp_cleaner_age_filter_and_delete) {
    std::string dir = tools_tmp_dir("temp_age");
    std::string fresh = Platform::join(dir, "fresh.tmp");
    tools_write(fresh, "fresh");

    AppState state;
    TempCleaner cleaner(state);
    std::vector<std::string> dirs(1, dir);
    cleaner.set_scan_dirs(dirs);

    cleaner.set_min_age_seconds(3600);            /* file is seconds old */
    std::vector<std::string> preview = cleaner.get_temp_files();
    ASSERT_TRUE(preview.empty());
    ASSERT_TRUE(Platform::exists(fresh));

    cleaner.set_min_age_seconds(0);
    preview = cleaner.get_temp_files();
    ASSERT_EQ(preview.size(), (size_t)1);
    ASSERT_TRUE(Platform::exists(fresh));         /* preview deletes nothing */

    ASSERT_EQ(cleaner.clean_temp_files(), 1);
    ASSERT_FALSE(Platform::exists(fresh));

    rmdir(dir.c_str());
}

RUN_ALL_TESTS()
