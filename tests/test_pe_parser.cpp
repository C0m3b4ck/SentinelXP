#include "test_framework.h"
#include "../include/sentinel/pe_parser.h"

#include <vector>
#include <string>
#include <cstdio>

/* ------------------------------------------------------------------ */
/* helpers to synthesise a minimal (but valid) PE image in memory       */
/* ------------------------------------------------------------------ */

static void pput16(std::vector<unsigned char>& b, size_t off, unsigned int v) {
    b[off]     = (unsigned char)(v & 0xFF);
    b[off + 1] = (unsigned char)((v >> 8) & 0xFF);
}

static void pput32(std::vector<unsigned char>& b, size_t off, unsigned long v) {
    b[off]     = (unsigned char)(v & 0xFF);
    b[off + 1] = (unsigned char)((v >> 8) & 0xFF);
    b[off + 2] = (unsigned char)((v >> 16) & 0xFF);
    b[off + 3] = (unsigned char)((v >> 24) & 0xFF);
}

/* pattern: 0 = 0..255 repeated (max entropy), 1 = single repeated byte */
static std::vector<unsigned char> build_pe(const std::string& sec_name,
                                           unsigned long entry,
                                           int pattern) {
    std::vector<unsigned char> b(0x400, 0);

    /* DOS header */
    b[0] = 'M'; b[1] = 'Z';
    pput32(b, 0x3C, 0x40);            /* e_lfanew */

    /* PE signature */
    b[0x40] = 'P'; b[0x41] = 'E'; b[0x42] = 0; b[0x43] = 0;

    /* IMAGE_FILE_HEADER @ 0x44 */
    pput16(b, 0x44, 0x014c);          /* Machine = i386 */
    pput16(b, 0x46, 1);               /* NumberOfSections */
    pput32(b, 0x48, 0);               /* TimeDateStamp */
    pput16(b, 0x54, 0x00E0);          /* SizeOfOptionalHeader */
    pput16(b, 0x56, 0x0102);          /* Characteristics */

    /* IMAGE_OPTIONAL_HEADER @ 0x58 */
    pput16(b, 0x58, 0x010b);          /* Magic = PE32 */
    pput32(b, 0x68, entry);           /* AddressOfEntryPoint */
    pput32(b, 0x74, 0x00400000);      /* ImageBase */
    pput32(b, 0x90, 0x2000);          /* SizeOfImage */
    pput32(b, 0x94, 0x200);           /* SizeOfHeaders */
    pput16(b, 0x9C, 2);               /* Subsystem = GUI */
    pput32(b, 0xB4, 16);              /* NumberOfRvaAndSizes */

    /* Section table @ 0x138 */
    size_t so = 0x138;
    for (size_t i = 0; i < sec_name.size() && i < 8; i++)
        b[so + i] = (unsigned char)sec_name[i];
    pput32(b, so + 8,  0x1000);       /* VirtualSize */
    pput32(b, so + 12, 0x1000);       /* VirtualAddress */
    pput32(b, so + 16, 0x200);        /* SizeOfRawData */
    pput32(b, so + 20, 0x200);        /* PointerToRawData */
    pput32(b, so + 36, 0x60000020);   /* CODE | EXECUTE | READ */

    /* Raw section bytes */
    for (size_t i = 0; i < 0x200; i++) {
        if (pattern == 0)      b[0x200 + i] = (unsigned char)(i & 0xFF);
        else if (pattern == 1) b[0x200 + i] = 0x41;
        else                   b[0x200 + i] = 0;
    }
    return b;
}

/* ------------------------------------------------------------------ */

TEST(pe_minimal_valid) {
    std::vector<unsigned char> b = build_pe(".text", 0x1000, 2);
    PeInfo info = PeParser::parse_buffer(&b[0], b.size());
    ASSERT_TRUE(info.valid);
    ASSERT_TRUE(info.is_pe);
    ASSERT_FALSE(info.is_elf);
    ASSERT_EQ(info.num_sections, 1);
    ASSERT_EQ(info.machine, 0x014c);
    ASSERT_EQ(info.subsystem, 2);
    ASSERT_EQ(info.entry_point, 0x1000UL);
    ASSERT_EQ(info.sections.size(), 1u);
    ASSERT_TRUE(info.sections[0].is_executable);
    ASSERT_FALSE(info.sections[0].is_writable);
    ASSERT_STREQ(info.sections[0].name, ".text");
}

TEST(pe_section_entropy_uniform) {
    std::vector<unsigned char> b = build_pe(".text", 0x1000, 0);
    PeInfo info = PeParser::parse_buffer(&b[0], b.size());
    ASSERT_TRUE(info.valid);
    ASSERT_EQ(info.sections.size(), 1u);
    /* 0..255 repeated twice -> uniform distribution -> ~8 bits/byte */
    ASSERT_TRUE(info.sections[0].entropy > 7.99);
    ASSERT_LE(info.sections[0].entropy, 8.0);
}

TEST(pe_section_entropy_zero) {
    std::vector<unsigned char> b = build_pe(".data", 0x1000, 1);
    PeInfo info = PeParser::parse_buffer(&b[0], b.size());
    ASSERT_TRUE(info.valid);
    ASSERT_EQ(info.sections.size(), 1u);
    ASSERT_TRUE(info.sections[0].entropy < 0.01);
    /* overall includes the low-entropy headers too */
    ASSERT_TRUE(info.overall_entropy < 4.0);
}

TEST(pe_packer_name_detected) {
    std::vector<unsigned char> b = build_pe("UPX0", 0x1000, 0);
    PeInfo info = PeParser::parse_buffer(&b[0], b.size());
    ASSERT_TRUE(info.valid);
    ASSERT_GE(info.packer_score, 30);
    bool found = false;
    for (size_t i = 0; i < info.suspicious_reasons.size(); i++)
        if (info.suspicious_reasons[i].find("packer") != std::string::npos)
            found = true;
    ASSERT_TRUE(found);
}

TEST(pe_entry_point_outside_section) {
    std::vector<unsigned char> b = build_pe(".text", 0x9000, 2);
    PeInfo info = PeParser::parse_buffer(&b[0], b.size());
    ASSERT_TRUE(info.valid);
    bool found = false;
    for (size_t i = 0; i < info.suspicious_reasons.size(); i++)
        if (info.suspicious_reasons[i].find("Entry point") != std::string::npos)
            found = true;
    ASSERT_TRUE(found);
}

TEST(pe_elf_detection) {
    std::vector<unsigned char> b(64, 0);
    b[0] = 0x7F; b[1] = 'E'; b[2] = 'L'; b[3] = 'F';
    b[4] = 1;    /* 32-bit */
    pput16(b, 18, 3);  /* e_machine = EM_386 */
    PeInfo info = PeParser::parse_buffer(&b[0], b.size());
    ASSERT_TRUE(info.valid);
    ASSERT_TRUE(info.is_elf);
    ASSERT_FALSE(info.is_pe);
    ASSERT_EQ(info.machine, 0x014c);
}

TEST(pe_executable_extension) {
    ASSERT_TRUE(PeParser::is_executable_extension("malware.exe"));
    ASSERT_TRUE(PeParser::is_executable_extension("C:\\temp\\A.DLL"));
    ASSERT_TRUE(PeParser::is_executable_extension("run.SCR"));
    ASSERT_TRUE(PeParser::is_executable_extension("driver.sys"));
    ASSERT_TRUE(PeParser::is_executable_extension("thing.ocx"));
    ASSERT_TRUE(PeParser::is_executable_extension("panel.cpl"));
    ASSERT_TRUE(PeParser::is_executable_extension("old.com"));
    ASSERT_TRUE(PeParser::is_executable_extension("legacy.pif"));
    ASSERT_TRUE(PeParser::is_executable_extension("archive.tar.exe"));
    ASSERT_FALSE(PeParser::is_executable_extension("photo.jpg"));
    ASSERT_FALSE(PeParser::is_executable_extension("notes.txt"));
    ASSERT_FALSE(PeParser::is_executable_extension("manual.pdf"));
    ASSERT_FALSE(PeParser::is_executable_extension("noextension"));
}

TEST(pe_malformed_does_not_crash) {
    PeInfo a = PeParser::parse_buffer((const unsigned char*)0, 0);
    ASSERT_FALSE(a.valid);
    ASSERT_FALSE(a.is_pe);

    unsigned char tiny[] = { 'M', 'Z' };
    PeInfo b = PeParser::parse_buffer(tiny, sizeof(tiny));
    ASSERT_FALSE(b.valid);

    /* MZ with e_lfanew wildly out of range */
    std::vector<unsigned char> c(64, 0);
    c[0] = 'M'; c[1] = 'Z';
    pput32(c, 0x3C, 0x7FFFFFFF);
    PeInfo ci = PeParser::parse_buffer(&c[0], c.size());
    ASSERT_FALSE(ci.valid);

    /* MZ but no PE signature at e_lfanew */
    std::vector<unsigned char> d(0x80, 0);
    d[0] = 'M'; d[1] = 'Z';
    pput32(d, 0x3C, 0x40);
    PeInfo di = PeParser::parse_buffer(&d[0], d.size());
    ASSERT_FALSE(di.valid);

    /* random junk */
    std::vector<unsigned char> e(128, 0xAB);
    PeInfo ei = PeParser::parse_buffer(&e[0], e.size());
    ASSERT_FALSE(ei.valid);
    ASSERT_FALSE(ei.is_pe);

    /* truncated PE: claims a section table that is not fully present.
       Must not crash; header is still recognisable as a PE. */
    std::vector<unsigned char> f = build_pe(".text", 0x1000, 0);
    PeInfo fi = PeParser::parse_buffer(&f[0], 0x140);
    ASSERT_TRUE(fi.is_pe);
    ASSERT_LE(fi.num_sections, 1);
}

TEST(pe_missing_file_and_dll_list) {
    PeInfo info = PeParser::parse_file("/nonexistent/definitely/missing.exe");
    ASSERT_FALSE(info.valid);

    std::vector<std::string> dlls =
        PeParser::list_imported_dlls("/nonexistent/definitely/missing.exe");
    ASSERT_EQ(dlls.size(), 0u);
}

RUN_ALL_TESTS()
