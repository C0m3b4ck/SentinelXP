#include "test_framework.h"
#include "../include/sentinel/yara.h"
#include "../include/sentinel/platform.h"

#include <fstream>
#include <cstdio>
#include <string>
#include <vector>

/* Helper: run a buffer through a rule set. */
static std::vector<YaraEngine::Match> scan_text(const YaraEngine& e,
                                                const std::string& s) {
    return e.scan_buffer((const unsigned char*)s.data(), s.size(), "buffer");
}

TEST(yara_parse_single_rule) {
    const char* rule =
        "rule TestLit {\n"
        "    meta:\n"
        "        description = \"A literal test\"\n"
        "        author = \"tester\"\n"
        "        severity = 7\n"
        "    strings:\n"
        "        $a = \"malware\"\n"
        "    condition:\n"
        "        $a\n"
        "}\n";
    YaraEngine e;
    ASSERT_TRUE(e.load_string(rule, "inline"));
    ASSERT_EQ(e.rule_count(), 1);
}

TEST(yara_literal_match) {
    const char* rule =
        "rule TestLit {\n"
        "    meta:\n"
        "        description = \"A literal test\"\n"
        "        author = \"tester\"\n"
        "        severity = 7\n"
        "    strings:\n"
        "        $a = \"malware\"\n"
        "    condition:\n"
        "        $a\n"
        "}\n";
    YaraEngine e;
    ASSERT_TRUE(e.load_string(rule, "inline"));

    std::vector<YaraEngine::Match> m = scan_text(e, "this contains malware here");
    ASSERT_EQ((int)m.size(), 1);
    ASSERT_STREQ(m[0].rule.c_str(), "TestLit");
    ASSERT_STREQ(m[0].description.c_str(), "A literal test");
    ASSERT_STREQ(m[0].author.c_str(), "tester");
    ASSERT_EQ(m[0].severity, 7);
    ASSERT_EQ((int)m[0].matched_strings.size(), 1);
    ASSERT_STREQ(m[0].matched_strings[0].c_str(), "$a");
}

TEST(yara_nocase_match) {
    const char* rule =
        "rule NoCase {\n"
        "    strings:\n"
        "        $a = \"MALWARE\" nocase\n"
        "    condition:\n"
        "        $a\n"
        "}\n";
    YaraEngine e;
    ASSERT_TRUE(e.load_string(rule, "inline"));
    ASSERT_EQ((int)scan_text(e, "contains malware here").size(), 1);
    ASSERT_EQ((int)scan_text(e, "CONTAINS MALWARE HERE").size(), 1);
    ASSERT_EQ((int)scan_text(e, "nothing to find").size(), 0);
}

TEST(yara_case_sensitive_default) {
    const char* rule =
        "rule CaseSens {\n"
        "    strings:\n"
        "        $a = \"Malware\"\n"
        "    condition:\n"
        "        $a\n"
        "}\n";
    YaraEngine e;
    ASSERT_TRUE(e.load_string(rule, "inline"));
    ASSERT_EQ((int)scan_text(e, "here is Malware").size(), 1);
    ASSERT_EQ((int)scan_text(e, "here is malware").size(), 0);
}

TEST(yara_hex_wildcard) {
    const char* rule =
        "rule HexRule {\n"
        "    strings:\n"
        "        $hex = { 4D 5A ?? 00 [4-6] }\n"
        "    condition:\n"
        "        $hex\n"
        "}\n";
    YaraEngine e;
    ASSERT_TRUE(e.load_string(rule, "inline"));

    std::string data;
    data += 'M';      /* 4D */
    data += 'Z';      /* 5A */
    data += (char)0xAA; /* matches ?? */
    data += (char)0x00;
    data += (char)0x11;
    data += (char)0x22;
    data += (char)0x33;
    data += (char)0x44;
    data += 'x';
    ASSERT_EQ((int)scan_text(e, data).size(), 1);

    /* Wrong byte before the 00 wildcard slot: should not match. */
    std::string bad = data;
    bad[2] = (char)0x55;
    bad[3] = (char)0x55;
    ASSERT_EQ((int)scan_text(e, bad).size(), 0);
}

TEST(yara_hex_exact_byte) {
    const char* rule =
        "rule HexExact {\n"
        "    strings:\n"
        "        $h = { DE AD BE EF }\n"
        "    condition:\n"
        "        $h\n"
        "}\n";
    YaraEngine e;
    ASSERT_TRUE(e.load_string(rule, "inline"));
    std::string data;
    data += (char)0x00;
    data += (char)0xDE;
    data += (char)0xAD;
    data += (char)0xBE;
    data += (char)0xEF;
    ASSERT_EQ((int)scan_text(e, data).size(), 1);
}

TEST(yara_any_of_them) {
    const char* rule =
        "rule AnyRule {\n"
        "    strings:\n"
        "        $a = \"aaaa\"\n"
        "        $b = \"bbbb\"\n"
        "        $c = \"cccc\"\n"
        "    condition:\n"
        "        any of them\n"
        "}\n";
    YaraEngine e;
    ASSERT_TRUE(e.load_string(rule, "inline"));

    std::vector<YaraEngine::Match> m = scan_text(e, "xx bbbb xx");
    ASSERT_EQ((int)m.size(), 1);
    ASSERT_EQ((int)m[0].matched_strings.size(), 1);
    ASSERT_STREQ(m[0].matched_strings[0].c_str(), "$b");
    ASSERT_EQ((int)scan_text(e, "zzzz").size(), 0);
}

TEST(yara_all_of_them) {
    const char* rule =
        "rule AllRule {\n"
        "    strings:\n"
        "        $a = \"aaaa\"\n"
        "        $b = \"bbbb\"\n"
        "    condition:\n"
        "        all of them\n"
        "}\n";
    YaraEngine e;
    ASSERT_TRUE(e.load_string(rule, "inline"));
    ASSERT_EQ((int)scan_text(e, "aaaa and bbbb").size(), 1);
    ASSERT_EQ((int)scan_text(e, "only aaaa").size(), 0);
}

TEST(yara_n_of_them) {
    const char* rule =
        "rule TwoOf {\n"
        "    strings:\n"
        "        $a = \"aaaa\"\n"
        "        $b = \"bbbb\"\n"
        "        $c = \"cccc\"\n"
        "    condition:\n"
        "        2 of them\n"
        "}\n";
    YaraEngine e;
    ASSERT_TRUE(e.load_string(rule, "inline"));
    ASSERT_EQ((int)scan_text(e, "aaaa bbbb").size(), 1);
    ASSERT_EQ((int)scan_text(e, "aaaa bbbb cccc").size(), 1);
    ASSERT_EQ((int)scan_text(e, "aaaa").size(), 0);
}

TEST(yara_boolean_expression) {
    const char* rule =
        "rule BoolRule {\n"
        "    strings:\n"
        "        $a = \"Alpha\"\n"
        "        $b = \"Beta\"\n"
        "    condition:\n"
        "        $a and $b\n"
        "}\n"
        "rule OrRule {\n"
        "    strings:\n"
        "        $a = \"Gamma\"\n"
        "        $b = \"Delta\"\n"
        "    condition:\n"
        "        $a or not $b\n"
        "}\n";
    YaraEngine e;
    ASSERT_TRUE(e.load_string(rule, "inline"));
    ASSERT_EQ(e.rule_count(), 2);
    ASSERT_EQ((int)scan_text(e, "Alpha Beta").size(), 2);
    ASSERT_EQ((int)scan_text(e, "Alpha only").size(), 1); /* OrRule: not $b */
}

TEST(yara_filesize_condition) {
    const char* rule =
        "rule SizeSmall {\n"
        "    strings:\n"
        "        $a = \"ABCDEFGH\"\n"
        "    condition:\n"
        "        $a and filesize < 64\n"
        "}\n"
        "rule SizeBig {\n"
        "    condition:\n"
        "        filesize > 100\n"
        "}\n";
    YaraEngine e;
    ASSERT_TRUE(e.load_string(rule, "inline"));
    ASSERT_EQ(e.rule_count(), 2);

    std::string small = "ABCDEFGH";
    std::vector<YaraEngine::Match> m = scan_text(e, small);
    ASSERT_EQ((int)m.size(), 1);
    ASSERT_STREQ(m[0].rule.c_str(), "SizeSmall");

    std::string big(200, 'A');
    m = scan_text(e, big);
    ASSERT_EQ((int)m.size(), 1);
    ASSERT_STREQ(m[0].rule.c_str(), "SizeBig");
}

TEST(yara_no_match) {
    const char* rule =
        "rule Never {\n"
        "    strings:\n"
        "        $a = \"this-will-not-appear\"\n"
        "    condition:\n"
        "        $a\n"
        "}\n";
    YaraEngine e;
    ASSERT_TRUE(e.load_string(rule, "inline"));
    ASSERT_EQ((int)scan_text(e, "hello world").size(), 0);
}

TEST(yara_malformed_no_crash) {
    YaraEngine e;

    /* Missing condition section: rule skipped. */
    ASSERT_FALSE(e.load_string("rule Broken { strings: $a = \"x\" }", "bad1"));
    ASSERT_EQ(e.rule_count(), 0);
    ASSERT_EQ((int)scan_text(e, "x").size(), 0);

    /* Unbalanced braces. */
    ASSERT_FALSE(e.load_string("rule Broken2 { strings: $a = \"x\" condition: $a", "bad2"));
    ASSERT_EQ(e.rule_count(), 0);

    /* Garbage / no rule keyword. */
    ASSERT_FALSE(e.load_string("this is not { a rule at all }", "bad3"));
    ASSERT_EQ(e.rule_count(), 0);
    ASSERT_EQ((int)scan_text(e, "anything").size(), 0);

    /* Bad condition syntax. */
    ASSERT_FALSE(e.load_string(
        "rule BadCond { strings: $a = \"x\" condition: $a and }", "bad4"));
    ASSERT_EQ(e.rule_count(), 0);

    /* A good rule after a bad one still loads. */
    ASSERT_TRUE(e.load_string(
        "rule Good { strings: $a = \"good\" condition: $a }", "good"));
    ASSERT_EQ(e.rule_count(), 1);
    ASSERT_EQ((int)scan_text(e, "a good value").size(), 1);
}

TEST(yara_wide_string) {
    const char* rule =
        "rule WideRule {\n"
        "    strings:\n"
        "        $a = \"test\" wide\n"
        "    condition:\n"
        "        $a\n"
        "}\n";
    YaraEngine e;
    ASSERT_TRUE(e.load_string(rule, "inline"));

    std::string wide;
    const char* t = "test";
    for (int i = 0; t[i]; i++) { wide += t[i]; wide += '\0'; }
    ASSERT_EQ((int)scan_text(e, wide).size(), 1);
    ASSERT_EQ((int)scan_text(e, "plain ascii test").size(), 0);
}

TEST(yara_regex_treated_as_literal) {
    const char* rule =
        "rule Rx {\n"
        "    strings:\n"
        "        $a = /Payload/i\n"
        "    condition:\n"
        "        $a\n"
        "}\n";
    YaraEngine e;
    ASSERT_TRUE(e.load_string(rule, "inline"));
    ASSERT_EQ((int)scan_text(e, "contains payload here").size(), 1);
    ASSERT_EQ((int)scan_text(e, "contains PayLoad here").size(), 1);
    ASSERT_EQ((int)scan_text(e, "nothing").size(), 0);
}

TEST(yara_default_meta) {
    const char* rule =
        "rule NoMeta {\n"
        "    strings:\n"
        "        $a = \"hit\"\n"
        "    condition:\n"
        "        $a\n"
        "}\n";
    YaraEngine e;
    ASSERT_TRUE(e.load_string(rule, "inline"));
    std::vector<YaraEngine::Match> m = scan_text(e, "a hit");
    ASSERT_EQ((int)m.size(), 1);
    ASSERT_EQ(m[0].severity, 5);
    ASSERT_STREQ(m[0].description.c_str(), "NoMeta");
}

TEST(yara_comments) {
    const char* rule =
        "// a leading line comment\n"
        "rule Commented { /* block\n"
        "                     comment */\n"
        "    strings:\n"
        "        $a = \"commented\"   // trailing comment\n"
        "    condition:\n"
        "        $a\n"
        "}\n";
    YaraEngine e;
    ASSERT_TRUE(e.load_string(rule, "inline"));
    ASSERT_EQ(e.rule_count(), 1);
    ASSERT_EQ((int)scan_text(e, "this is commented").size(), 1);
}

TEST(yara_tags) {
    const char* rule =
        "rule Tagged : apt loader {\n"
        "    strings:\n"
        "        $a = \"tagged\"\n"
        "    condition:\n"
        "        $a\n"
        "}\n";
    YaraEngine e;
    ASSERT_TRUE(e.load_string(rule, "inline"));
    std::vector<YaraEngine::Match> m = scan_text(e, "tagged");
    ASSERT_EQ((int)m.size(), 1);
    ASSERT_STREQ(m[0].tag.c_str(), "apt loader");
}

TEST(yara_clear) {
    YaraEngine e;
    ASSERT_TRUE(e.load_string(
        "rule ClearMe { strings: $a = \"x\" condition: $a }", "clear"));
    ASSERT_EQ(e.rule_count(), 1);
    e.clear();
    ASSERT_EQ(e.rule_count(), 0);
    ASSERT_EQ((int)scan_text(e, "x").size(), 0);
}

TEST(yara_load_file_and_directory) {
    const char* dir = "/tmp/sentinelxp_yara_test";
    Platform::make_dir(dir);

    const char* fa = "/tmp/sentinelxp_yara_test/a.yar";
    const char* fb = "/tmp/sentinelxp_yara_test/b.yara";
    const char* fc = "/tmp/sentinelxp_yara_test/c.txt";
    {
        std::ofstream o(fa);
        o << "rule FromA { strings: $a = \"fileA\" condition: $a }\n";
    }
    {
        std::ofstream o(fb);
        o << "rule FromB { strings: $b = \"fileB\" condition: $b }\n";
    }
    {
        std::ofstream o(fc);
        o << "rule FromC { strings: $c = \"fileC\" condition: $c }\n";
    }

    YaraEngine e;
    ASSERT_TRUE(e.load_directory(dir));
    ASSERT_EQ(e.rule_count(), 2);   /* .txt ignored */
    ASSERT_EQ((int)scan_text(e, "fileA").size(), 1);
    ASSERT_EQ((int)scan_text(e, "fileC").size(), 0);

    /* scan_file() reads from disk. */
    const char* target = "/tmp/sentinelxp_yara_test/target.bin";
    {
        std::ofstream o(target, std::ios::binary);
        o << "prefix fileA suffix";
    }
    ASSERT_EQ((int)e.scan_file(target).size(), 1);

    YaraEngine single;
    ASSERT_TRUE(single.load_file(fa));
    ASSERT_EQ(single.rule_count(), 1);

    YaraEngine missing;
    ASSERT_FALSE(missing.load_file("/nonexistent/rules.yar"));
    ASSERT_EQ((int)missing.scan_file("/nonexistent/target.bin").size(), 0);

    std::remove(fa);
    std::remove(fb);
    std::remove(fc);
    std::remove(target);
}

RUN_ALL_TESTS()
