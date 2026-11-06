#ifndef SENTINEL_PE_PARSER_H
#define SENTINEL_PE_PARSER_H

#include <string>
#include <vector>
#include <cstddef>

/*
 * Dependency-free Portable Executable (PE) / ELF inspector.
 *
 * Backs the "Opening .exe and inspecting contents" module: it walks the DOS
 * stub, NT headers, optional header, section table, data directories and the
 * import directory (ILT/IAT) so a caller can list sections, imports, entropy
 * and heuristics that hint at runtime packing / obfuscation.
 *
 * Every read is bounds checked, so malformed or hostile files simply yield an
 * invalid (but never crashing) PeInfo.  ELF files are recognised minimally so
 * the UI can report "not a PE" sanely.
 */

struct PeSection {
    std::string name;
    unsigned long virtual_address;
    unsigned long virtual_size;
    unsigned long raw_size;
    unsigned long raw_offset;
    unsigned long characteristics;
    double entropy;          /* 0..8 measured over raw bytes */
    bool is_executable;
    bool is_writable;

    PeSection()
        : virtual_address(0), virtual_size(0), raw_size(0), raw_offset(0),
          characteristics(0), entropy(0.0), is_executable(false),
          is_writable(false) {}
};

struct PeImport {
    std::string dll;
    std::vector<std::string> functions;

    PeImport() {}
};

struct PeInfo {
    bool valid;
    bool is_pe;
    bool is_elf;
    bool is_dotnet;                 /* has COM descriptor directory */
    unsigned short machine;         /* 0x14c x86, 0x8664 x64 */
    unsigned short subsystem;
    unsigned long timestamp;
    unsigned long entry_point;
    unsigned long image_base;
    unsigned long size_of_image;
    unsigned short num_sections;
    unsigned short num_imports;     /* number of imported DLLs */
    std::vector<PeSection> sections;
    std::vector<PeImport> imports;
    double overall_entropy;
    bool has_tls;
    bool has_debug;
    bool has_resources;
    std::vector<std::string> suspicious_reasons;
    int packer_score;               /* 0..100 heuristic */

    PeInfo()
        : valid(false), is_pe(false), is_elf(false), is_dotnet(false),
          machine(0), subsystem(0), timestamp(0), entry_point(0),
          image_base(0), size_of_image(0), num_sections(0), num_imports(0),
          overall_entropy(0.0), has_tls(false), has_debug(false),
          has_resources(false), packer_score(0) {}
};

class PeParser {
public:
    static PeInfo parse_file(const std::string& path);
    static PeInfo parse_buffer(const unsigned char* data, size_t len);
    static bool is_executable_extension(const std::string& path);

    /* Convenience: distinct DLL names referenced by the import directory. */
    static std::vector<std::string> list_imported_dlls(const std::string& path);
};

#endif /* SENTINEL_PE_PARSER_H */
