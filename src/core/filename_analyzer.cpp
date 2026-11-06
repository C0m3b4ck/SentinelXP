#include "sentinel/filename_analyzer.h"
#include "sentinel/util.h"
#include "sentinel/platform.h"

#include <cctype>
#include <cstring>

/* ------------------------------------------------------------------ */
/* UTF-8 / byte helpers (no locale, no external dependency)             */
/* ------------------------------------------------------------------ */

static bool fa_has_seq(const std::string& s, const char* seq) {
    return s.find(seq) != std::string::npos;
}

/* Known executable extensions (final extension wins). */
static bool fa_is_exec_ext(const std::string& ext_lower) {
    static const char* exts[] = {
        ".exe", ".dll", ".com", ".scr", ".pif", ".sys", ".ocx", ".cpl",
        ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".ws", ".wsf",
        ".wsh", ".ps1", ".msi", ".msp", ".hta", ".jar", ".reg", ".lnk", 0
    };
    for (int i = 0; exts[i]; i++)
        if (ext_lower == exts[i]) return true;
    return false;
}

/* Extensions that look harmless (media / documents) and are abused to
   disguise an executable. */
static bool fa_is_media_doc_ext(const std::string& ext_lower) {
    static const char* exts[] = {
        ".mp4", ".avi", ".mkv", ".mov", ".wmv", ".flv", ".webm", ".mpg",
        ".mpeg", ".m4v", ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif",
        ".tiff", ".webp", ".pdf", ".txt", ".doc", ".docx", ".xls", ".xlsx",
        ".ppt", ".pptx", ".rtf", ".odt", ".csv", ".mp3", ".wav", ".flac",
        ".ogg", ".m4a", ".html", ".htm", ".xml", ".json", ".zip", ".rar",
        ".7z", ".tar", ".gz", 0
    };
    for (int i = 0; exts[i]; i++)
        if (ext_lower == exts[i]) return true;
    return false;
}

/* Pull the leading ".ext"-shaped token out of an inner double-extension
   chunk.  ".mp4<braille padding>" -> ".mp4". */
static std::string fa_leading_ext_token(const std::string& inner) {
    if (inner.empty() || inner[0] != '.') return Str::lower(inner);
    std::string token = ".";
    for (size_t i = 1; i < inner.size(); i++) {
        unsigned char c = (unsigned char)inner[i];
        if (isalnum(c)) token += (char)c;
        else break;
    }
    return Str::lower(token);
}

static bool fa_ext_has_non_ascii(const std::string& ext) {
    for (size_t i = 0; i < ext.size(); i++)
        if ((unsigned char)ext[i] >= 0x80) return true;
    return false;
}

/* U+2800..U+28FF braille patterns encode as E2 A0 80 .. E2 A3 BF. */
static bool fa_has_braille_padding(const std::string& s) {
    for (size_t i = 0; i + 1 < s.size(); i++) {
        if ((unsigned char)s[i] == 0xE2 &&
            (unsigned char)s[i + 1] >= 0xA0 &&
            (unsigned char)s[i + 1] <= 0xA3)
            return true;
    }
    return false;
}

/* ------------------------------------------------------------------ */
/* public static helpers                                               */
/* ------------------------------------------------------------------ */

bool FilenameAnalyzer::contains_rtl_override(const std::string& s) {
    return fa_has_seq(s, "\xE2\x80\xAE");   /* U+202E */
}

bool FilenameAnalyzer::contains_bidi_controls(const std::string& s) {
    static const char* seqs[] = {
        "\xE2\x80\x8E",   /* U+200E LRM */
        "\xE2\x80\x8F",   /* U+200F RLM */
        "\xE2\x80\xAA",   /* U+202A LRE */
        "\xE2\x80\xAB",   /* U+202B RLE */
        "\xE2\x80\xAC",   /* U+202C PDF */
        "\xE2\x80\xAD",   /* U+202D LRO */
        "\xE2\x80\xAE",   /* U+202E RLO */
        "\xE2\x81\xA6",   /* U+2066 LRI */
        "\xE2\x81\xA7",   /* U+2067 RLI */
        "\xE2\x81\xA8",   /* U+2068 FSI */
        "\xE2\x81\xA9",   /* U+2069 PDI */
        "\xD8\x9C",       /* U+061C ALM */
        0
    };
    for (int i = 0; seqs[i]; i++)
        if (fa_has_seq(s, seqs[i])) return true;
    return false;
}

bool FilenameAnalyzer::contains_zero_width(const std::string& s) {
    static const char* seqs[] = {
        "\xE2\x80\x8B",   /* U+200B ZWSP */
        "\xE2\x80\x8C",   /* U+200C ZWNJ */
        "\xE2\x80\x8D",   /* U+200D ZWJ */
        "\xEF\xBB\xBF",   /* U+FEFF BOM / ZWNBSP */
        "\xE2\x81\xA0",   /* U+2060 word joiner */
        0
    };
    for (int i = 0; seqs[i]; i++)
        if (fa_has_seq(s, seqs[i])) return true;
    return false;
}

bool FilenameAnalyzer::is_double_extension(const std::string& name,
                                           std::string& inner,
                                           std::string& outer) {
    inner.clear();
    outer.clear();

    size_t last = name.find_last_of('.');
    if (last == std::string::npos) return false;
    if (last + 1 >= name.size()) return false;   /* trailing dot, no ext */

    size_t prev = name.find_last_of('.', last - 1);
    if (prev == std::string::npos) return false;

    std::string in  = name.substr(prev, last - prev);
    std::string out = name.substr(last);
    if (in.size() < 2 || out.size() < 2) return false;

    inner = in;
    outer = out;
    return true;
}

int FilenameAnalyzer::utf8_length(const std::string& s) {
    int n = 0;
    for (size_t i = 0; i < s.size(); i++)
        if (((unsigned char)s[i] & 0xC0) != 0x80) n++;
    return n;
}

/* ------------------------------------------------------------------ */
/* analysis                                                            */
/* ------------------------------------------------------------------ */

FilenameAnalysis FilenameAnalyzer::analyze(const std::string& path_or_name) const {
    FilenameAnalysis r;
    r.filename = Platform::basename(path_or_name);
    const std::string& name = r.filename;

    int risk = 0;

    std::string inner, outer;
    bool dbl = is_double_extension(name, inner, outer);

    r.real_extension = Platform::extension(name);   /* lowercased, with dot */
    if (dbl) r.displayed_extension = Str::lower(inner);
    else     r.displayed_extension = r.real_extension;

    bool exec_ext = fa_is_exec_ext(r.real_extension);

    /* 1. the real type is an executable -------------------------------- */
    if (exec_ext) {
        risk += 30;
        r.reasons.push_back("File has an executable extension (" +
                            r.real_extension + ")");
    }

    /* 2. disguised double extension ------------------------------------ */
    if (dbl && exec_ext) {
        std::string inner_ext = fa_leading_ext_token(inner);
        if (fa_is_media_doc_ext(inner_ext)) {
            risk += 35;
            r.reasons.push_back("Double extension disguises an executable as '" +
                                inner + "' but it is really '" + outer + "'");
        } else {
            risk += 15;
            r.reasons.push_back("Double extension ending in executable '" +
                                outer + "'");
        }
    }

    /* 3. Unicode direction / invisibility tricks ----------------------- */
    if (contains_rtl_override(name)) {
        risk += 55;
        r.reasons.push_back("Contains a right-to-left override (U+202E), "
                            "which reverses the displayed name");
    } else if (contains_bidi_controls(name)) {
        risk += 40;
        r.reasons.push_back("Contains Unicode bidirectional control characters");
    }

    if (contains_zero_width(name)) {
        risk += 25;
        r.reasons.push_back("Contains zero-width or invisible characters");
    }

    if (fa_has_braille_padding(name)) {
        risk += 30;
        r.reasons.push_back("Contains Braille pattern characters used as padding");
    }

    /* 4. whitespace abuse ---------------------------------------------- */
    size_t last = name.find_last_of('.');
    int spaces_before_ext = 0;
    if (last != std::string::npos) {
        size_t i = last;
        while (i > 0 && name[i - 1] == ' ') { spaces_before_ext++; i--; }
    }
    if (spaces_before_ext >= 2) {
        risk += 20;
        r.reasons.push_back("Multiple spaces before the extension hide its real type");
    }

    if (!name.empty() &&
        (name[0] == ' ' || name[0] == '\t' || name[0] == '\r' || name[0] == '\n' ||
         name[name.size() - 1] == ' ' || name[name.size() - 1] == '\t' ||
         name[name.size() - 1] == '\r' || name[name.size() - 1] == '\n')) {
        risk += 10;
        r.reasons.push_back("Leading or trailing whitespace in the file name");
    }

    /* 5. control characters / NUL spoofing ----------------------------- */
    bool has_control = false;
    for (size_t i = 0; i < name.size(); i++) {
        unsigned char c = (unsigned char)name[i];
        if (c < 0x20 || c == 0x7F) { has_control = true; break; }
    }
    if (has_control) {
        risk += 30;
        r.reasons.push_back("Contains control characters");
    }

    if (name.find("%00") != std::string::npos) {
        risk += 40;
        r.reasons.push_back("Contains a %00 NUL-byte spoofing sequence");
    }

    /* 6. homoglyphs in the extension ----------------------------------- */
    if (!r.real_extension.empty() && fa_ext_has_non_ascii(r.real_extension)) {
        risk += 40;
        r.reasons.push_back("Extension contains non-ASCII / homoglyph characters");
    }

    /* 7. length abuse -------------------------------------------------- */
    if (r.real_extension.size() > 12) {
        risk += 20;
        r.reasons.push_back("Unusually long extension (" +
                            Str::itoa((long)r.real_extension.size()) + " characters)");
    }
    if (utf8_length(name) > 200) {
        risk += 10;
        r.reasons.push_back("Unusually long file name");
    }

    if (risk > 100) risk = 100;
    r.risk = risk;
    r.suspicious = (risk >= 30);
    return r;
}
