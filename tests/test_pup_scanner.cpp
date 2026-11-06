#include "sentinel/pup_scanner.h"
#include "sentinel/platform.h"
#include "sentinel/util.h"
#include "test_framework.h"

#include <cstdio>
#include <fstream>

#ifndef _WIN32
#include <unistd.h>
#endif

static std::string make_tmpdir(const char* tag) {
    std::string d = Platform::join(Platform::temp_dir(),
                                   std::string("sxp_pup_") + tag + "_" +
                                   Str::random_hex(4));
    Platform::make_dir(d);
    return d;
}

static void write_file(const std::string& path, const std::string& content) {
    std::ofstream f(path.c_str(), std::ios::binary);
    f << content;
    f.close();
}

static void remove_tree(const std::string& dir) {
    std::vector<std::string> items = Platform::list_dir(dir);
    for (size_t i = 0; i < items.size(); i++) {
        if (Platform::is_dir(items[i])) {
            remove_tree(items[i]);
        } else {
            Platform::delete_file(items[i]);
        }
    }
#ifndef _WIN32
    rmdir(dir.c_str());
#endif
}

/* ------------------------------------------------------------------ */

TEST(classify_name_detects_pup_patterns) {
    std::string kind;
    int conf = 0;

    ASSERT_TRUE(PupScanner::classify_name("SpeedUpMyPCToolbar.exe", kind, conf));
    ASSERT_TRUE(!kind.empty());
    ASSERT_GE(conf, 50);

    ASSERT_TRUE(PupScanner::classify_name("FreeGiftsCoupon.exe", kind, conf));
    ASSERT_EQ(std::string("adware"), kind);
    ASSERT_GE(conf, 50);

    ASSERT_TRUE(PupScanner::classify_name("SearchProtect_Setup.exe", kind, conf));
    ASSERT_EQ(std::string("browser_hijack"), kind);
    ASSERT_GE(conf, 80);

    ASSERT_FALSE(PupScanner::classify_name("notepad.exe", kind, conf));
    ASSERT_FALSE(PupScanner::classify_name("chrome.exe", kind, conf));
    ASSERT_FALSE(PupScanner::classify_name("", kind, conf));
}

TEST(is_known_pup_name_blacklist) {
    ASSERT_TRUE(PupScanner::is_known_pup_name("searchprotect"));
    ASSERT_TRUE(PupScanner::is_known_pup_name("ConduitSoftware"));
    ASSERT_TRUE(PupScanner::is_known_pup_name("toolbar"));
    ASSERT_FALSE(PupScanner::is_known_pup_name("explorer"));
    ASSERT_FALSE(PupScanner::is_known_pup_name(""));
}

TEST(looks_like_fake_security) {
    ASSERT_TRUE(PupScanner::looks_like_fake_security("XP Antivirus 2012"));
    ASSERT_TRUE(PupScanner::looks_like_fake_security("Windows Security Tool"));
    ASSERT_FALSE(PupScanner::looks_like_fake_security("Windows Defender"));
    ASSERT_FALSE(PupScanner::looks_like_fake_security("Avast Antivirus"));
    ASSERT_FALSE(PupScanner::looks_like_fake_security("notepad.exe"));
}

TEST(looks_like_adware) {
    ASSERT_TRUE(PupScanner::looks_like_adware("TopSitesDeals.exe"));
    ASSERT_TRUE(PupScanner::looks_like_adware("CouponPrinter.exe"));
    ASSERT_FALSE(PupScanner::looks_like_adware("photo_editor.exe"));
    ASSERT_FALSE(PupScanner::looks_like_adware(""));
}

TEST(suspicious_homepage) {
    ASSERT_TRUE(PupScanner::is_suspicious_homepage("http://search.conduit.com/?x=1"));
    ASSERT_TRUE(PupScanner::is_suspicious_homepage("http://www.funmoods.com/hf/"));
    ASSERT_FALSE(PupScanner::is_suspicious_homepage("https://www.google.com/search?q=hi"));
    ASSERT_FALSE(PupScanner::is_suspicious_homepage("https://duckduckgo.com/"));
    ASSERT_FALSE(PupScanner::is_suspicious_homepage("https://www.bing.com/search?q=x"));
}

TEST(rules_file_roundtrip) {
    std::string dir = make_tmpdir("rules");
    std::string path = Platform::join(dir, "pup_rules.conf");

    write_file(path, "mycoolsave|adware|90\n");
    PupScanner s;
    ASSERT_TRUE(s.load_rules(path));

    std::string kind;
    int conf = 0;
    ASSERT_TRUE(PupScanner::classify_name("mycoolsave_pro.exe", kind, conf));
    ASSERT_EQ(std::string("adware"), kind);
    ASSERT_EQ(90, conf);

    std::string path2 = Platform::join(dir, "pup_rules2.conf");
    ASSERT_TRUE(s.save_rules(path2));
    PupScanner t;
    ASSERT_TRUE(t.load_rules(path2));
    ASSERT_TRUE(PupScanner::classify_name("mycoolsave_setup.exe", kind, conf));
    ASSERT_EQ(90, conf);

    remove_tree(dir);
}

TEST(scan_dir_finds_pup_files) {
    std::string dir = make_tmpdir("scan");
    write_file(Platform::join(dir, "FreeCouponPrinterSetup.exe"), "x");
    write_file(Platform::join(dir, "clean_app.exe"), "x");
    write_file(Platform::join(dir, "BogusToolbar_install.exe"), "x");

    PupScanner s;
    s.set_threshold(50);
    s.set_scan_startup(false);
    s.add_scan_dir(dir);
    PupScanReport rep = s.scan();

    bool found_coupon = false;
    bool found_toolbar = false;
    bool found_clean = false;
    for (size_t i = 0; i < rep.findings.size(); i++) {
        std::string base = Platform::basename(rep.findings[i].location);
        if (Str::contains(Str::lower(base), "coupon")) {
            found_coupon = true;
            ASSERT_GE(rep.findings[i].confidence, 50);
        }
        if (Str::contains(Str::lower(base), "toolbar")) {
            found_toolbar = true;
            ASSERT_GE(rep.findings[i].confidence, 50);
        }
        if (Str::contains(Str::lower(base), "clean_app")) found_clean = true;
    }
    ASSERT_TRUE(found_coupon);
    ASSERT_TRUE(found_toolbar);
    ASSERT_FALSE(found_clean);
    ASSERT_GE(rep.dirs_scanned, 1);
    ASSERT_GE(rep.files_scanned, 3);

    remove_tree(dir);
}

TEST(threshold_filters_low_confidence) {
    std::string dir = make_tmpdir("thresh");
    write_file(Platform::join(dir, "FreeCouponPrinterSetup.exe"), "x");
    write_file(Platform::join(dir, "BogusToolbar_install.exe"), "x");

    PupScanner s;
    s.set_scan_startup(false);
    s.add_scan_dir(dir);

    s.set_threshold(50);
    PupScanReport low = s.scan();
    ASSERT_GE(low.findings.size(), 2u);

    s.set_threshold(90);
    PupScanReport high = s.scan();
    ASSERT_EQ(0u, high.findings.size());   /* all built-in hits are < 90 */

    remove_tree(dir);
}

TEST(load_rules_missing_and_garbage) {
    std::string dir = make_tmpdir("badrules");
    std::string missing = Platform::join(dir, "does_not_exist.conf");
    PupScanner s;
    ASSERT_FALSE(s.load_rules(missing));

    std::string garbage = Platform::join(dir, "garbage.conf");
    write_file(garbage, "no pipes at all\n# comment\n\nbad|line|with|four|parts\n"
                        "|emptypattern|90\nok|adware|999\ncoolapp|bundleware|60\n");
    ASSERT_TRUE(s.load_rules(garbage));

    std::string kind;
    int conf = 0;
    ASSERT_FALSE(PupScanner::classify_name("ok_setup.exe", kind, conf));  /* 999 was rejected */
    ASSERT_TRUE(PupScanner::classify_name("coolapp_install.exe", kind, conf));
    ASSERT_EQ(60, conf);
    ASSERT_EQ(std::string("bundleware"), kind);

    remove_tree(dir);
}

TEST(startup_dir_marks_auto_start) {
    std::string dir = make_tmpdir("startup");
    std::string startup = Platform::join(dir, "Startup");
    Platform::make_dir(startup);

    write_file(Platform::join(dir, "DealPlyHelper.desktop"), "x");
    write_file(Platform::join(startup, "BogusToolbar_install.exe"), "x");

    PupScanner s;
    s.set_threshold(50);
    s.set_scan_startup(false);
    s.add_scan_dir(dir);
    PupScanReport rep = s.scan();

    bool toolbar_autostart = false;
    bool dealply_autostart = false;
    bool dealply_seen = false;
    for (size_t i = 0; i < rep.findings.size(); i++) {
        std::string base = Str::lower(Platform::basename(rep.findings[i].location));
        if (Str::contains(base, "toolbar")) {
            toolbar_autostart = rep.findings[i].auto_start;
        }
        if (Str::contains(base, "dealply")) {
            dealply_seen = true;
            dealply_autostart = rep.findings[i].auto_start;
        }
    }
    ASSERT_TRUE(toolbar_autostart);   /* inside a "Startup" folder */
    ASSERT_TRUE(dealply_seen);
    ASSERT_FALSE(dealply_autostart);  /* plain file in the scan root */

    remove_tree(dir);
}

RUN_ALL_TESTS()