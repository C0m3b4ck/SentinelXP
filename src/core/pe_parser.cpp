#include "sentinel/pe_parser.h"
#include "sentinel/util.h"
#include "sentinel/platform.h"
#include "sentinel/logger.h"

#include <fstream>
#include <sstream>
#include <cmath>
#include <cstring>

/* ------------------------------------------------------------------ */
/* bounds-checked little-endian readers                                 */
/*                                                                      */
/* All of these return 0 when the requested bytes run past the end of   */
/* the buffer, which is what makes the parser safe on malformed input.  */
/* ------------------------------------------------------------------ */

static bool pp_in_bounds(size_t len, size_t off, size_t n) {
    return off <= len && n <= (len - off);
}

static unsigned short pp_u16(const unsigned char* d, size_t len, size_t off) {
    if (!pp_in_bounds(len, off, 2)) return 0;
    return (unsigned short)(((unsigned int)d[off]) |
                            (((unsigned int)d[off + 1]) << 8));
}

static unsigned long pp_u32(const unsigned char* d, size_t len, size_t off) {
    if (!pp_in_bounds(len, off, 4)) return 0;
    return ((unsigned long)d[off]) |
           (((unsigned long)d[off + 1]) << 8) |
           (((unsigned long)d[off + 2]) << 16) |
           (((unsigned long)d[off + 3]) << 24);
}

static unsigned long long pp_u64(const unsigned char* d, size_t len, size_t off) {
    if (!pp_in_bounds(len, off, 8)) return 0;
    unsigned long long v = 0;
    for (int i = 0; i < 8; i++)
        v |= ((unsigned long long)d[off + i]) << (8 * i);
    return v;
}

/* Read a NUL-terminated ASCII string, capped to keep hostile files sane. */
static std::string pp_cstr(const unsigned char* d, size_t len, size_t off) {
    std::string out;
    if (!pp_in_bounds(len, off, 1)) return out;
    for (size_t i = off; i < len && out.size() < 512; i++) {
        if (d[i] == 0) break;
        out += (char)d[i];
    }
    return out;
}

/* Shannon entropy in bits/byte, 0..8. */
static double pp_entropy(const unsigned char* data, size_t len) {
    if (!data || len == 0) return 0.0;
    unsigned long counts[256];
    for (int i = 0; i < 256; i++) counts[i] = 0;
    for (size_t i = 0; i < len; i++) counts[data[i]]++;
    double ent = 0.0;
    double log2 = std::log(2.0);
    for (int i = 0; i < 256; i++) {
        if (counts[i] == 0) continue;
        double p = (double)counts[i] / (double)len;
        ent -= p * (std::log(p) / log2);
    }
    return ent;
}

/* Map a relative virtual address to a file offset using the section table. */
static bool pp_rva_to_offset(const PeInfo& info, unsigned long size_of_headers,
                             unsigned long rva, unsigned long& out_off) {
    for (size_t i = 0; i < info.sections.size(); i++) {
        const PeSection& s = info.sections[i];
        unsigned long vsize = s.virtual_size ? s.virtual_size : s.raw_size;
        unsigned long long start = s.virtual_address;
        unsigned long long end = start + vsize;
        if ((unsigned long long)rva >= start && (unsigned long long)rva < end) {
            out_off = s.raw_offset + (rva - s.virtual_address);
            return true;
        }
    }
    /* Headers themselves are mapped 1:1. */
    if (rva < size_of_headers) {
        out_off = rva;
        return true;
    }
    return false;
}

/* Section-name based packer fingerprints. */
static bool pp_is_packer_name(const std::string& raw_name, std::string& matched) {
    static const char* markers[] = {
        "upx", "themida", "winlicense", ".aspack", "aspack", ".packed",
        ".enigma", "enigma", ".mpress", "mpress", ".petite", "petite",
        ".fsg", ".nspack", "nspack", ".pecompact", "pecompact", ".armadillo",
        ".upack", "upack", ".pklite", ".wwpack", ".y0da",
        ".obsidium", ".mew", ".rlpack"
    };
    if (raw_name.empty()) return false;
    std::string n = Str::lower(raw_name);
    for (size_t i = 0; i < sizeof(markers) / sizeof(markers[0]); i++) {
        if (n.find(markers[i]) != std::string::npos) {
            matched = raw_name;
            return true;
        }
    }
    return false;
}

/* ------------------------------------------------------------------ */
/* construction                                                        */
/* ------------------------------------------------------------------ */

PeInfo PeParser::parse_buffer(const unsigned char* data, size_t len) {
    PeInfo info;

    if (!data || len < 4) return info;

    /* ---- ELF (minimal sanity so callers can say "not a PE") ---- */
    if (data[0] == 0x7F && data[1] == 'E' && data[2] == 'L' && data[3] == 'F') {
        info.is_elf = true;
        info.valid = true;
        unsigned short em = pp_u16(data, len, 18);
        if (em == 3)        info.machine = 0x14c;   /* EM_386  */
        else if (em == 62)  info.machine = 0x8664;  /* EM_X86_64 */
        else                info.machine = em;
        return info;
    }

    /* ---- DOS stub ---- */
    if (!(data[0] == 'M' && data[1] == 'Z')) return info;
    if (!pp_in_bounds(len, 0x3C, 4)) return info;

    unsigned long e_lfanew = pp_u32(data, len, 0x3C);
    if (!pp_in_bounds(len, (size_t)e_lfanew, 24)) return info;
    if (!(data[e_lfanew] == 'P' && data[e_lfanew + 1] == 'E' &&
          data[e_lfanew + 2] == 0 && data[e_lfanew + 3] == 0))
        return info;

    info.is_pe = true;

    /* ---- IMAGE_FILE_HEADER ---- */
    size_t fh = (size_t)e_lfanew + 4;
    info.machine    = pp_u16(data, len, fh + 0);
    unsigned short nsec = pp_u16(data, len, fh + 2);
    info.timestamp  = pp_u32(data, len, fh + 4);
    unsigned short opt_size = pp_u16(data, len, fh + 16);

    size_t opt = fh + 20;   /* IMAGE_OPTIONAL_HEADER */

    /* ---- Optional header ---- */
    unsigned short magic = pp_u16(data, len, opt);
    bool is64 = (magic == 0x20b);
    info.entry_point  = pp_u32(data, len, opt + 0x10);
    if (is64) {
        info.image_base = (unsigned long)pp_u64(data, len, opt + 0x18);
    } else {
        info.image_base = pp_u32(data, len, opt + 0x1C);
    }
    info.size_of_image = pp_u32(data, len, opt + 0x38);
    unsigned long size_of_headers = pp_u32(data, len, opt + 0x3C);
    info.subsystem = pp_u16(data, len, opt + 0x44);

    unsigned long num_dirs = pp_u32(data, len, opt + (is64 ? 0x6C : 0x5C));
    size_t dir_base = opt + (is64 ? 0x70 : 0x60);
    unsigned long dir_rva[16];
    unsigned long dir_count = num_dirs > 16 ? 16 : num_dirs;
    for (unsigned long i = 0; i < 16; i++) dir_rva[i] = 0;
    for (unsigned long i = 0; i < dir_count; i++) {
        size_t d = dir_base + (size_t)i * 8;
        if (!pp_in_bounds(len, d, 8)) break;
        dir_rva[i] = pp_u32(data, len, d + 0);
    }

    /* ---- Section table ---- */
    size_t sec_off = opt + opt_size;
    if (nsec > 96) nsec = 96;   /* defensive cap */
    for (unsigned short i = 0; i < nsec; i++) {
        size_t so = sec_off + (size_t)i * 40;
        if (!pp_in_bounds(len, so, 40)) break;

        PeSection s;
        std::string name;
        for (int j = 0; j < 8; j++) {
            unsigned char c = data[so + j];
            if (c == 0) break;
            name += (char)c;
        }
        s.name              = name;
        s.virtual_size      = pp_u32(data, len, so + 8);
        s.virtual_address   = pp_u32(data, len, so + 12);
        s.raw_size          = pp_u32(data, len, so + 16);
        s.raw_offset        = pp_u32(data, len, so + 20);
        s.characteristics   = pp_u32(data, len, so + 36);
        s.is_executable     = (s.characteristics & 0x20000000UL) != 0;
        s.is_writable       = (s.characteristics & 0x80000000UL) != 0;

        if (s.raw_size > 0 && (size_t)s.raw_offset < len) {
            size_t avail = len - (size_t)s.raw_offset;
            size_t n = ((size_t)s.raw_size < avail) ? (size_t)s.raw_size : avail;
            s.entropy = pp_entropy(data + s.raw_offset, n);
        }
        info.sections.push_back(s);
    }
    info.num_sections = (unsigned short)info.sections.size();
    info.valid = true;

    /* ---- Import directory (ILT + IAT) ---- */
    if (dir_rva[1] != 0) {
        unsigned long imp_off = 0;
        if (pp_rva_to_offset(info, size_of_headers, dir_rva[1], imp_off)) {
            for (int k = 0; k < 4096; k++) {
                size_t d = (size_t)imp_off + (size_t)k * 20;
                if (!pp_in_bounds(len, d, 20)) break;
                unsigned long oft        = pp_u32(data, len, d + 0);
                unsigned long name_rva   = pp_u32(data, len, d + 12);
                unsigned long first_thunk= pp_u32(data, len, d + 16);
                if (oft == 0 && name_rva == 0 && first_thunk == 0) break;

                PeImport imp;
                unsigned long noff = 0;
                if (name_rva && pp_rva_to_offset(info, size_of_headers, name_rva, noff))
                    imp.dll = pp_cstr(data, len, noff);

                unsigned long thunk_rva = oft ? oft : first_thunk;
                unsigned long toff = 0;
                if (thunk_rva && pp_rva_to_offset(info, size_of_headers, thunk_rva, toff)) {
                    unsigned int step = is64 ? 8 : 4;
                    for (int m = 0; m < 8192; m++) {
                        size_t t = (size_t)toff + (size_t)m * step;
                        if (!pp_in_bounds(len, t, step)) break;
                        unsigned long long val = is64 ? pp_u64(data, len, t)
                                                      : (unsigned long long)pp_u32(data, len, t);
                        if (val == 0) break;
                        bool by_ordinal = is64
                            ? ((val & 0x8000000000000000ULL) != 0)
                            : ((val & 0x80000000UL) != 0);
                        if (by_ordinal) {
                            imp.functions.push_back("Ordinal_" +
                                Str::utoa((unsigned long)(val & 0xFFFF)));
                        } else {
                            unsigned long n_off = 0;
                            if (pp_rva_to_offset(info, size_of_headers, (unsigned long)val, n_off))
                                imp.functions.push_back(pp_cstr(data, len, n_off + 2));
                        }
                    }
                }
                info.imports.push_back(imp);
            }
        }
    }
    info.num_imports = (unsigned short)info.imports.size();

    /* ---- Directory-derived feature flags ---- */
    info.has_resources = (dir_rva[2] != 0);
    info.has_debug     = (dir_rva[6] != 0);
    info.has_tls       = (dir_rva[9] != 0);
    info.is_dotnet     = (dir_rva[14] != 0);

    /* ---- Entropy ---- */
    info.overall_entropy = pp_entropy(data, len);

    /* ---- Packer / obfuscation heuristics ---- */
    bool ep_in_section = false;
    for (size_t i = 0; i < info.sections.size(); i++) {
        const PeSection& s = info.sections[i];
        unsigned long vsize = s.virtual_size ? s.virtual_size : s.raw_size;
        unsigned long long start = s.virtual_address;
        unsigned long long end = start + vsize;
        if ((unsigned long long)info.entry_point >= start &&
            (unsigned long long)info.entry_point < end)
            ep_in_section = true;
    }

    int score = 0;
    if (!info.sections.empty() && !ep_in_section) {
        score += 25;
        info.suspicious_reasons.push_back("Entry point is outside of any section");
    }
    if (info.imports.empty()) {
        score += 15;
        info.suspicious_reasons.push_back("No import table (statically linked or packed)");
    } else if (info.imports.size() < 5) {
        score += 10;
        info.suspicious_reasons.push_back("Very few imported DLLs (possible packing)");
    }
    for (size_t i = 0; i < info.sections.size(); i++) {
        if (info.sections[i].is_executable && info.sections[i].entropy > 7.2) {
            score += 30;
            info.suspicious_reasons.push_back(
                "High-entropy executable section '" + info.sections[i].name +
                "' (packed or encrypted)");
            break;
        }
    }
    if (info.overall_entropy > 7.2) {
        score += 10;
        info.suspicious_reasons.push_back("Unusually high overall file entropy");
    }
    for (size_t i = 0; i < info.sections.size(); i++) {
        std::string matched;
        if (pp_is_packer_name(info.sections[i].name, matched)) {
            score += 30;
            info.suspicious_reasons.push_back(
                "Section name matches a known packer ('" + matched + "')");
            break;
        }
    }
    for (size_t i = 0; i < info.sections.size(); i++) {
        if (info.sections[i].is_executable && info.sections[i].is_writable) {
            score += 20;
            info.suspicious_reasons.push_back(
                "Writable and executable section '" + info.sections[i].name + "'");
            break;
        }
    }
    if (info.size_of_image == 0) {
        score += 10;
        info.suspicious_reasons.push_back("Invalid SizeOfImage (zero)");
    }
    if (score > 100) score = 100;
    info.packer_score = score;

    return info;
}

PeInfo PeParser::parse_file(const std::string& path) {
    std::ifstream f(path.c_str(), std::ios::binary);
    if (!f) return parse_buffer((const unsigned char*)0, 0);

    f.seekg(0, std::ios::end);
    std::streamoff sz = f.tellg();
    if (sz <= 0) return parse_buffer((const unsigned char*)0, 0);
    f.seekg(0, std::ios::beg);

    std::vector<unsigned char> buf((size_t)sz);
    f.read((char*)&buf[0], (std::streamsize)sz);
    std::streamsize got = f.gcount();
    if (got <= 0) return parse_buffer((const unsigned char*)0, 0);

    return parse_buffer(&buf[0], (size_t)got);
}

bool PeParser::is_executable_extension(const std::string& path) {
    std::string ext = Platform::extension(path);
    if (ext.empty()) return false;
    static const char* exts[] = {
        ".exe", ".dll", ".com", ".scr", ".pif", ".sys", ".ocx", ".cpl", 0
    };
    for (int i = 0; exts[i]; i++)
        if (ext == exts[i]) return true;
    return false;
}

std::vector<std::string> PeParser::list_imported_dlls(const std::string& path) {
    std::vector<std::string> out;
    PeInfo info = parse_file(path);
    for (size_t i = 0; i < info.imports.size(); i++)
        if (!info.imports[i].dll.empty())
            out.push_back(info.imports[i].dll);
    return out;
}
