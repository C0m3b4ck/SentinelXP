#include "sentinel/hash_algos.h"
#include <cstdio>
#include <cstring>

/* =====================================================================
 * SHA-256 (FIPS 180-4)
 * ===================================================================== */

namespace {

inline unsigned int rotr32(unsigned int x, unsigned int n) {
    return (x >> n) | (x << (32 - n));
}

const unsigned int K256[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u,
    0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u,
    0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
    0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
    0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au,
    0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

void sha256_bytes_to_hex(const unsigned char* d, int n, char* out) {
    static const char* hx = "0123456789abcdef";
    for (int i = 0; i < n; i++) {
        out[i * 2]     = hx[(d[i] >> 4) & 0xF];
        out[i * 2 + 1] = hx[d[i] & 0xF];
    }
    out[n * 2] = '\0';
}

} /* anonymous namespace */

Sha256::Sha256() { reset(); }

void Sha256::reset() {
    state_[0] = 0x6a09e667u; state_[1] = 0xbb67ae85u;
    state_[2] = 0x3c6ef372u; state_[3] = 0xa54ff53au;
    state_[4] = 0x510e527fu; state_[5] = 0x9b05688cu;
    state_[6] = 0x1f83d9abu; state_[7] = 0x5be0cd19u;
    bitlen_ = 0;
    buffer_len_ = 0;
}

void Sha256::transform(const unsigned char* block) {
    unsigned int w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((unsigned int)block[i * 4] << 24) |
               ((unsigned int)block[i * 4 + 1] << 16) |
               ((unsigned int)block[i * 4 + 2] << 8) |
               ((unsigned int)block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; i++) {
        unsigned int s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        unsigned int s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    unsigned int a = state_[0], b = state_[1], c = state_[2], d = state_[3];
    unsigned int e = state_[4], f = state_[5], g = state_[6], h = state_[7];

    for (int i = 0; i < 64; i++) {
        unsigned int S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        unsigned int ch = (e & f) ^ ((~e) & g);
        unsigned int t1 = h + S1 + ch + K256[i] + w[i];
        unsigned int S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        unsigned int maj = (a & b) ^ (a & c) ^ (b & c);
        unsigned int t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    state_[0] += a; state_[1] += b; state_[2] += c; state_[3] += d;
    state_[4] += e; state_[5] += f; state_[6] += g; state_[7] += h;
}

void Sha256::update(const unsigned char* data, size_t len) {
    if (!data || len == 0) return;
    for (size_t i = 0; i < len; i++) {
        buffer_[buffer_len_++] = data[i];
        if (buffer_len_ == 64) {
            transform(buffer_);
            bitlen_ += 512;
            buffer_len_ = 0;
        }
    }
}

std::string Sha256::final_hex() {
    unsigned long long bits = bitlen_ + (unsigned long long)buffer_len_ * 8;
    unsigned char pad = 0x80;
    update(&pad, 1);

    unsigned char zero = 0x00;
    while (buffer_len_ != 56) update(&zero, 1);

    unsigned char lenbuf[8];
    for (int i = 0; i < 8; i++) {
        lenbuf[i] = (unsigned char)((bits >> (56 - i * 8)) & 0xFF);
    }
    update(lenbuf, 8);

    unsigned char digest[32];
    for (int i = 0; i < 8; i++) {
        digest[i * 4]     = (unsigned char)((state_[i] >> 24) & 0xFF);
        digest[i * 4 + 1] = (unsigned char)((state_[i] >> 16) & 0xFF);
        digest[i * 4 + 2] = (unsigned char)((state_[i] >> 8) & 0xFF);
        digest[i * 4 + 3] = (unsigned char)(state_[i] & 0xFF);
    }
    char out[65];
    sha256_bytes_to_hex(digest, 32, out);
    return std::string(out);
}

std::string Sha256::hex(const std::string& data) {
    Sha256 h;
    h.update((const unsigned char*)data.data(), data.size());
    return h.final_hex();
}

std::string Sha256::file(const std::string& path) {
    FILE* f = fopen(path.c_str(), "rb");
    if (!f) return std::string();
    Sha256 h;
    unsigned char buf[65536];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) h.update(buf, n);
    fclose(f);
    return h.final_hex();
}

/* =====================================================================
 * MD5 (RFC 1321)
 * ===================================================================== */

namespace {

inline unsigned int rotl32(unsigned int x, unsigned int c) {
    return (x << c) | (x >> (32 - c));
}

const unsigned int MD5_T[64] = {
    0xd76aa478u,0xe8c7b756u,0x242070dbu,0xc1bdceeeu,0xf57c0fafu,0x4787c62au,
    0xa8304613u,0xfd469501u,0x698098d8u,0x8b44f7afu,0xffff5bb1u,0x895cd7beu,
    0x6b901122u,0xfd987193u,0xa679438eu,0x49b40821u,0xf61e2562u,0xc040b340u,
    0x265e5a51u,0xe9b6c7aau,0xd62f105du,0x02441453u,0xd8a1e681u,0xe7d3fbc8u,
    0x21e1cde6u,0xc33707d6u,0xf4d50d87u,0x455a14edu,0xa9e3e905u,0xfcefa3f8u,
    0x676f02d9u,0x8d2a4c8au,0xfffa3942u,0x8771f681u,0x6d9d6122u,0xfde5380cu,
    0xa4beea44u,0x4bdecfa9u,0xf6bb4b60u,0xbebfbc70u,0x289b7ec6u,0xeaa127fau,
    0xd4ef3085u,0x04881d05u,0xd9d4d039u,0xe6db99e5u,0x1fa27cf8u,0xc4ac5665u,
    0xf4292244u,0x432aff97u,0xab9423a7u,0xfc93a039u,0x655b59c3u,0x8f0ccc92u,
    0xffeff47du,0x85845dd1u,0x6fa87e4fu,0xfe2ce6e0u,0xa3014314u,0x4e0811a1u,
    0xf7537e82u,0xbd3af235u,0x2ad7d2bbu,0xeb86d391u
};

const unsigned int MD5_S[64] = {
    7,12,17,22, 7,12,17,22, 7,12,17,22, 7,12,17,22,
    5, 9,14,20, 5, 9,14,20, 5, 9,14,20, 5, 9,14,20,
    4,11,16,23, 4,11,16,23, 4,11,16,23, 4,11,16,23,
    6,10,15,21, 6,10,15,21, 6,10,15,21, 6,10,15,21
};

} /* anonymous namespace */

Md5::Md5() { reset(); }

void Md5::reset() {
    state_[0] = 0x67452301u;
    state_[1] = 0xefcdab89u;
    state_[2] = 0x98badcfeu;
    state_[3] = 0x10325476u;
    bitlen_ = 0;
    buffer_len_ = 0;
}

void Md5::transform(const unsigned char* block) {
    unsigned int m[16];
    for (int i = 0; i < 16; i++) {
        m[i] = ((unsigned int)block[i * 4]) |
               ((unsigned int)block[i * 4 + 1] << 8) |
               ((unsigned int)block[i * 4 + 2] << 16) |
               ((unsigned int)block[i * 4 + 3] << 24);
    }

    unsigned int a = state_[0], b = state_[1], c = state_[2], d = state_[3];

    for (int i = 0; i < 64; i++) {
        unsigned int f, g;
        if (i < 16)      { f = (b & c) | ((~b) & d);       g = (unsigned int)i; }
        else if (i < 32) { f = (d & b) | ((~d) & c);       g = (5u * i + 1) % 16; }
        else if (i < 48) { f = b ^ c ^ d;                  g = (3u * i + 5) % 16; }
        else             { f = c ^ (b | (~d));             g = (7u * i) % 16; }

        unsigned int tmp = d;
        d = c;
        c = b;
        b = b + rotl32(a + f + MD5_T[i] + m[g], MD5_S[i]);
        a = tmp;
    }

    state_[0] += a; state_[1] += b; state_[2] += c; state_[3] += d;
}

void Md5::update(const unsigned char* data, size_t len) {
    if (!data || len == 0) return;
    for (size_t i = 0; i < len; i++) {
        buffer_[buffer_len_++] = data[i];
        if (buffer_len_ == 64) {
            transform(buffer_);
            bitlen_ += 512;
            buffer_len_ = 0;
        }
    }
}

std::string Md5::final_hex() {
    unsigned long long bits = bitlen_ + (unsigned long long)buffer_len_ * 8;
    unsigned char pad = 0x80;
    update(&pad, 1);

    unsigned char zero = 0x00;
    while (buffer_len_ != 56) update(&zero, 1);

    unsigned char lenbuf[8];
    for (int i = 0; i < 8; i++) {
        lenbuf[i] = (unsigned char)((bits >> (i * 8)) & 0xFF);
    }
    update(lenbuf, 8);

    unsigned char digest[16];
    for (int i = 0; i < 4; i++) {
        digest[i * 4]     = (unsigned char)(state_[i] & 0xFF);
        digest[i * 4 + 1] = (unsigned char)((state_[i] >> 8) & 0xFF);
        digest[i * 4 + 2] = (unsigned char)((state_[i] >> 16) & 0xFF);
        digest[i * 4 + 3] = (unsigned char)((state_[i] >> 24) & 0xFF);
    }
    char out[33];
    sha256_bytes_to_hex(digest, 16, out);
    return std::string(out);
}

std::string Md5::hex(const std::string& data) {
    Md5 h;
    h.update((const unsigned char*)data.data(), data.size());
    return h.final_hex();
}

std::string Md5::file(const std::string& path) {
    FILE* f = fopen(path.c_str(), "rb");
    if (!f) return std::string();
    Md5 h;
    unsigned char buf[65536];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) h.update(buf, n);
    fclose(f);
    return h.final_hex();
}

/* =====================================================================
 * Convenience wrappers
 * ===================================================================== */

std::string sentinel_sha256_file(const std::string& path) { return Sha256::file(path); }
std::string sentinel_md5_file(const std::string& path) { return Md5::file(path); }

std::string sentinel_sha256_buffer(const unsigned char* data, size_t len) {
    Sha256 h;
    h.update(data, len);
    return h.final_hex();
}

std::string sentinel_md5_buffer(const unsigned char* data, size_t len) {
    Md5 h;
    h.update(data, len);
    return h.final_hex();
}
