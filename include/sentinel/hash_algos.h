#ifndef SENTINEL_HASH_ALGOS_H
#define SENTINEL_HASH_ALGOS_H

#include <string>
#include <cstddef>

/*
 * Bundled, dependency-free SHA-256 and MD5.
 *
 * Why not the OS crypto API?  Windows XP ships a CryptoAPI that has no
 * CALG_SHA_256 (SHA-256 appeared with Vista).  Using SHA-1 as a fallback would
 * make hashes incompatible with MalwareBazaar / VirusTotal.  These pure C++98
 * implementations behave identically on Windows 95..11 and on POSIX, so a hash
 * computed by SentinelXP always matches the hash an external database expects.
 *
 * Both classes are streaming: update() as many times as you like, then call
 * final_hex() once.  Calling final_hex() finalises the context (do not reuse
 * without reset()).
 */

class Sha256 {
public:
    Sha256();
    void reset();
    void update(const unsigned char* data, size_t len);
    std::string final_hex();          /* 64 lowercase hex chars */

    static std::string hex(const std::string& data);
    static std::string file(const std::string& path);

private:
    unsigned int state_[8];
    unsigned long long bitlen_;
    unsigned char buffer_[64];
    unsigned int buffer_len_;
    void transform(const unsigned char* block);
};

class Md5 {
public:
    Md5();
    void reset();
    void update(const unsigned char* data, size_t len);
    std::string final_hex();          /* 32 lowercase hex chars */

    static std::string hex(const std::string& data);
    static std::string file(const std::string& path);

private:
    unsigned int state_[4];
    unsigned long long bitlen_;
    unsigned char buffer_[64];
    unsigned int buffer_len_;
    void transform(const unsigned char* block);
};

/* Legacy short aliases used by older code paths. */
std::string sentinel_sha256_file(const std::string& path);
std::string sentinel_md5_file(const std::string& path);
std::string sentinel_sha256_buffer(const unsigned char* data, size_t len);
std::string sentinel_md5_buffer(const unsigned char* data, size_t len);

#endif /* SENTINEL_HASH_ALGOS_H */
