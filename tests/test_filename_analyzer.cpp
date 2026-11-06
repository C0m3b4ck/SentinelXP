#include "test_framework.h"
#include "../include/sentinel/filename_analyzer.h"

#include <string>

TEST(fn_mp4_exe_suspicious) {
    FilenameAnalyzer a;
    FilenameAnalysis r = a.analyze("movie.mp4.exe");
    ASSERT_TRUE(r.suspicious);
    ASSERT_GE(r.risk, 30);
    ASSERT_STREQ(r.real_extension, ".exe");
    ASSERT_STREQ(r.displayed_extension, ".mp4");
    ASSERT_FALSE(r.reasons.empty());
}

TEST(fn_dot_mp4_exe_suspicious) {
    FilenameAnalyzer a;
    FilenameAnalysis r = a.analyze(".mp4.exe");
    ASSERT_TRUE(r.suspicious);
    ASSERT_STREQ(r.real_extension, ".exe");
    ASSERT_STREQ(r.displayed_extension, ".mp4");
}

TEST(fn_photo_jpg_clean) {
    FilenameAnalyzer a;
    FilenameAnalysis r = a.analyze("photo.jpg");
    ASSERT_FALSE(r.suspicious);
    ASSERT_EQ(r.risk, 0);
    ASSERT_STREQ(r.real_extension, ".jpg");
}

TEST(fn_movie_mp4_clean) {
    FilenameAnalyzer a;
    FilenameAnalysis r = a.analyze("movie.mp4");
    ASSERT_FALSE(r.suspicious);
    ASSERT_EQ(r.risk, 0);
    ASSERT_STREQ(r.displayed_extension, ".mp4");
}

TEST(fn_rtl_override_suspicious) {
    FilenameAnalyzer a;
    const std::string name = "photo.pdf\xE2\x80\xAE" "gpj.exe";
    ASSERT_TRUE(FilenameAnalyzer::contains_rtl_override(name));
    ASSERT_TRUE(FilenameAnalyzer::contains_bidi_controls(name));
    FilenameAnalysis r = a.analyze(name);
    ASSERT_TRUE(r.suspicious);
}

TEST(fn_homoglyph_exe_suspicious) {
    FilenameAnalyzer a;
    const std::string name = ".\xD0\xB5" "xe";   /* Cyrillic 'e' = U+0435 */
    FilenameAnalysis r = a.analyze(name);
    ASSERT_TRUE(r.suspicious);
    ASSERT_EQ(FilenameAnalyzer::utf8_length(name), 4);
}

TEST(fn_trailing_spaces_suspicious) {
    FilenameAnalyzer a;
    FilenameAnalysis r = a.analyze(
        "homework_movie_2024_first_semester_final_part_1   .exe");
    ASSERT_TRUE(r.suspicious);
    ASSERT_STREQ(r.real_extension, ".exe");
}

TEST(fn_plain_exe_warns) {
    FilenameAnalyzer a;
    FilenameAnalysis r = a.analyze("update.exe");
    ASSERT_TRUE(r.suspicious);
    ASSERT_STREQ(r.real_extension, ".exe");
}

TEST(fn_braille_padding_suspicious) {
    FilenameAnalyzer a;
    /* U+2800 braille blank before the real extension (the ideas.txt case). */
    const std::string name = "IamNotMalware.mp4\xE2\xA0\x80" ".exe";
    FilenameAnalysis r = a.analyze(name);
    ASSERT_TRUE(r.suspicious);
    ASSERT_GE(r.risk, 80);
}

TEST(fn_double_extension_helper) {
    std::string inner, outer;
    ASSERT_TRUE(FilenameAnalyzer::is_double_extension("movie.mp4.exe", inner, outer));
    ASSERT_STREQ(inner, ".mp4");
    ASSERT_STREQ(outer, ".exe");

    ASSERT_TRUE(FilenameAnalyzer::is_double_extension("a.b.c", inner, outer));
    ASSERT_STREQ(inner, ".b");
    ASSERT_STREQ(outer, ".c");

    ASSERT_FALSE(FilenameAnalyzer::is_double_extension("photo.jpg", inner, outer));
    ASSERT_FALSE(FilenameAnalyzer::is_double_extension("no_ext", inner, outer));
    ASSERT_FALSE(FilenameAnalyzer::is_double_extension("trailing.", inner, outer));
}

TEST(fn_bidi_and_zero_width_helpers) {
    ASSERT_TRUE(FilenameAnalyzer::contains_rtl_override("a\xE2\x80\xAE" "b"));
    ASSERT_FALSE(FilenameAnalyzer::contains_rtl_override("ab"));

    ASSERT_TRUE(FilenameAnalyzer::contains_bidi_controls("a\xE2\x80\x8E" "b"));
    ASSERT_FALSE(FilenameAnalyzer::contains_bidi_controls("ab"));

    ASSERT_TRUE(FilenameAnalyzer::contains_zero_width("a\xE2\x80\x8B" "b"));
    ASSERT_TRUE(FilenameAnalyzer::contains_zero_width("a\xEF\xBB\xBF" "b"));
    ASSERT_FALSE(FilenameAnalyzer::contains_zero_width("ab"));
}

TEST(fn_utf8_length) {
    ASSERT_EQ(FilenameAnalyzer::utf8_length("hello"), 5);
    ASSERT_EQ(FilenameAnalyzer::utf8_length("h\xC3\xA9llo"), 5);       /* é */
    ASSERT_EQ(FilenameAnalyzer::utf8_length("\xE2\x80\xAE" "x"), 2);
    ASSERT_EQ(FilenameAnalyzer::utf8_length(""), 0);
}

TEST(fn_full_path_uses_basename) {
    FilenameAnalyzer a;
    FilenameAnalysis r = a.analyze("/home/user/Downloads/invoice.pdf.scr");
    ASSERT_STREQ(r.filename, "invoice.pdf.scr");
    ASSERT_TRUE(r.suspicious);
    ASSERT_STREQ(r.real_extension, ".scr");
    ASSERT_STREQ(r.displayed_extension, ".pdf");
}

RUN_ALL_TESTS()