#ifndef SENTINEL_FILENAME_ANALYZER_H
#define SENTINEL_FILENAME_ANALYZER_H

#include <string>
#include <vector>

/*
 * Deceptive-filename detector backing the "Executable warning" module.
 *
 * Windows hides known extensions by default, so attackers craft names that
 * look harmless while the real type is an executable:
 *     IamNotMalware.mp4<braille padding>.exe
 *     invoice.pdf.exe
 *     photo.jpg<U+202E>gpj.exe          (RTL override flips the tail)
 *     doc.txt.exe
 * This module scores the name and explains every red flag it found.
 */

struct FilenameAnalysis {
    std::string filename;
    bool suspicious;
    int risk;                        /* 0..100 */
    std::string real_extension;      /* e.g. ".exe" */
    std::string displayed_extension; /* e.g. ".mp4" */
    std::vector<std::string> reasons;

    FilenameAnalysis() : suspicious(false), risk(0) {}
};

class FilenameAnalyzer {
public:
    FilenameAnalysis analyze(const std::string& path_or_name) const;

    /* Unicode tricks (UTF-8 aware, byte based). */
    static bool contains_rtl_override(const std::string& s);   /* U+202E */
    static bool contains_bidi_controls(const std::string& s);  /* U+202A..202E, U+2066..2069, U+200E/200F */
    static bool contains_zero_width(const std::string& s);     /* U+200B..200D, U+FEFF, U+2060 */

    /* True when there are >= 2 extensions ("a.b.c"); fills earlier/later. */
    static bool is_double_extension(const std::string& name,
                                    std::string& inner, std::string& outer);

    /* Number of UTF-8 code points (continuation bytes not counted). */
    static int utf8_length(const std::string& s);
};

#endif /* SENTINEL_FILENAME_ANALYZER_H */
