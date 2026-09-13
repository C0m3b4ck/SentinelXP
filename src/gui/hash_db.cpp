#include "hash_db.h"
#include "compat.h"
#include <fstream>
#include <sstream>
#include <cstring>
#include <cstdio>

#ifdef _WIN32
#include <wincrypt.h>
#pragma comment(lib, "advapi32.lib")
#else
#include <openssl/sha.h>
#include <openssl/md5.h>
#include <openssl/evp.h>
#include <cmath>
#endif

HashDatabase::HashDatabase() {}

bool HashDatabase::load(const std::string& path) {
    std::ifstream f(path.c_str());
    if (!f.is_open()) return false;

    entries.clear();
    sha256_index.clear();
    md5_index.clear();

    std::string line;
    while (std::getline(f, line)) {
        if (line.empty() || line[0] == '#') continue;

        std::istringstream iss(line);
        HashEntry entry;
        std::string severity_str;

        if (std::getline(iss, entry.sha256, '|') &&
            std::getline(iss, entry.md5, '|') &&
            std::getline(iss, entry.name, '|') &&
            std::getline(iss, entry.category, '|') &&
            std::getline(iss, severity_str)) {
            entry.severity = atoi(severity_str.c_str());
            add_entry(entry);
        }
    }
    f.close();
    return true;
}

bool HashDatabase::save(const std::string& path) {
    std::ofstream f(path.c_str());
    if (!f.is_open()) return false;

    f << "# SentinelXP Malware Hash Database\n";
    f << "# sha256|md5|name|category|severity\n";

    for (size_t i = 0; i < entries.size(); i++) {
        f << entries[i].sha256 << "|"
          << entries[i].md5 << "|"
          << entries[i].name << "|"
          << entries[i].category << "|"
          << entries[i].severity << "\n";
    }
    f.close();
    return true;
}

void HashDatabase::add_entry(const HashEntry& entry) {
    entries.push_back(entry);
    if (!entry.sha256.empty())
        sha256_index[entry.sha256] = entry;
    if (!entry.md5.empty())
        md5_index[entry.md5] = entry;
}

void HashDatabase::remove_entry(const std::string& sha256) {
    for (size_t i = 0; i < entries.size(); i++) {
        if (entries[i].sha256 == sha256) {
            md5_index.erase(entries[i].md5);
            entries.erase(entries.begin() + i);
            break;
        }
    }
    sha256_index.erase(sha256);
}

bool HashDatabase::lookup_sha256(const std::string& hash, HashEntry& result) const {
    std::map<std::string, HashEntry>::const_iterator it = sha256_index.find(hash);
    if (it != sha256_index.end()) {
        result = it->second;
        return true;
    }
    return false;
}

bool HashDatabase::lookup_md5(const std::string& hash, HashEntry& result) const {
    std::map<std::string, HashEntry>::const_iterator it = md5_index.find(hash);
    if (it != md5_index.end()) {
        result = it->second;
        return true;
    }
    return false;
}

int HashDatabase::hamming_distance(const std::string& a, const std::string& b) const {
    if (a.length() != b.length()) return (int)(a.length() > b.length() ? a.length() : b.length());
    int dist = 0;
    for (size_t i = 0; i < a.length(); i++) {
        if (a[i] != b[i]) dist++;
    }
    return dist;
}

bool HashDatabase::fuzzy_match(const std::string& hash, std::vector<HashEntry>& results, int threshold) const {
    results.clear();
    for (size_t i = 0; i < entries.size(); i++) {
        int dist = hamming_distance(hash, entries[i].sha256);
        if (dist <= threshold && dist > 0) {
            results.push_back(entries[i]);
        }
    }
    return !results.empty();
}

int HashDatabase::count() const {
    return (int)entries.size();
}

#ifdef _WIN32

static std::string bytes_to_hex(const unsigned char* bytes, int len) {
    char buf[65];
    for (int i = 0; i < len && i < 32; i++)
        sprintf(buf + i * 2, "%02x", bytes[i]);
    if (len >= 32) buf[64] = '\0';
    return std::string(buf);
}

static HCRYPTHASH win32_create_hash(HCRYPTPROV hProv, DWORD algo) {
    HCRYPTHASH hHash = 0;
    CryptCreateHash(hProv, algo, 0, 0, &hHash);
    return hHash;
}

std::string HashDatabase::compute_sha256_file(const std::string& filepath) {
    HCRYPTPROV hProv = 0;
    HCRYPTHASH hHash = 0;
    unsigned char buffer[4096];
    unsigned char hash_val[32];
    DWORD hash_len = 32;
    bool used_sha1_fallback = false;

    if (!CryptAcquireContext(&hProv, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
        if (!CryptAcquireContext(&hProv, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT))
            return "";
    }

    hHash = win32_create_hash(hProv, CALG_SHA_256);
    if (!hHash) {
        hHash = win32_create_hash(hProv, CALG_SHA1);
        if (!hHash) {
            CryptReleaseContext(hProv, 0);
            return "";
        }
        used_sha1_fallback = true;
        hash_len = 20;
    }

    FILE* f = fopen(filepath.c_str(), "rb");
    if (!f) {
        CryptDestroyHash(hHash);
        CryptReleaseContext(hProv, 0);
        return "";
    }

    size_t bytes_read;
    while ((bytes_read = fread(buffer, 1, sizeof(buffer), f)) > 0) {
        if (!CryptHashData(hHash, buffer, (DWORD)bytes_read, 0)) {
            fclose(f);
            CryptDestroyHash(hHash);
            CryptReleaseContext(hProv, 0);
            return "";
        }
    }
    fclose(f);

    if (!CryptGetHashParam(hHash, HP_HASHVAL, hash_val, &hash_len, 0)) {
        CryptDestroyHash(hHash);
        CryptReleaseContext(hProv, 0);
        return "";
    }

    std::string result = bytes_to_hex(hash_val, used_sha1_fallback ? 20 : 32);
    CryptDestroyHash(hHash);
    CryptReleaseContext(hProv, 0);
    return result;
}

std::string HashDatabase::compute_md5_file(const std::string& filepath) {
    HCRYPTPROV hProv = 0;
    HCRYPTHASH hHash = 0;
    unsigned char buffer[4096];
    unsigned char hash_val[16];
    DWORD hash_len = 16;

    if (!CryptAcquireContext(&hProv, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT))
        return "";

    if (!CryptCreateHash(hProv, CALG_MD5, 0, 0, &hHash)) {
        CryptReleaseContext(hProv, 0);
        return "";
    }

    FILE* f = fopen(filepath.c_str(), "rb");
    if (!f) {
        CryptDestroyHash(hHash);
        CryptReleaseContext(hProv, 0);
        return "";
    }

    size_t bytes_read;
    while ((bytes_read = fread(buffer, 1, sizeof(buffer), f)) > 0) {
        if (!CryptHashData(hHash, buffer, (DWORD)bytes_read, 0)) {
            fclose(f);
            CryptDestroyHash(hHash);
            CryptReleaseContext(hProv, 0);
            return "";
        }
    }
    fclose(f);

    if (!CryptGetHashParam(hHash, HP_HASHVAL, hash_val, &hash_len, 0)) {
        CryptDestroyHash(hHash);
        CryptReleaseContext(hProv, 0);
        return "";
    }

    std::string result = bytes_to_hex(hash_val, 16);
    CryptDestroyHash(hHash);
    CryptReleaseContext(hProv, 0);
    return result;
}

#else

static std::string bytes_to_hex(const unsigned char* bytes, int len) {
    char buf[65];
    for (int i = 0; i < len && i < 32; i++)
        sprintf(buf + i * 2, "%02x", bytes[i]);
    if (len >= 32) buf[64] = '\0';
    return std::string(buf);
}

std::string HashDatabase::compute_sha256_file(const std::string& filepath) {
    unsigned char buffer[4096];
    unsigned char hash_val[EVP_MAX_MD_SIZE];
    unsigned int hash_len = 0;

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return "";
    EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);

    FILE* f = fopen(filepath.c_str(), "rb");
    if (!f) { EVP_MD_CTX_free(ctx); return ""; }

    size_t bytes_read;
    while ((bytes_read = fread(buffer, 1, sizeof(buffer), f)) > 0) {
        EVP_DigestUpdate(ctx, buffer, bytes_read);
    }
    fclose(f);

    EVP_DigestFinal_ex(ctx, hash_val, &hash_len);
    EVP_MD_CTX_free(ctx);
    return bytes_to_hex(hash_val, hash_len);
}

std::string HashDatabase::compute_md5_file(const std::string& filepath) {
    unsigned char buffer[4096];
    unsigned char hash_val[EVP_MAX_MD_SIZE];
    unsigned int hash_len = 0;

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return "";
    EVP_DigestInit_ex(ctx, EVP_md5(), NULL);

    FILE* f = fopen(filepath.c_str(), "rb");
    if (!f) { EVP_MD_CTX_free(ctx); return ""; }

    size_t bytes_read;
    while ((bytes_read = fread(buffer, 1, sizeof(buffer), f)) > 0) {
        EVP_DigestUpdate(ctx, buffer, bytes_read);
    }
    fclose(f);

    EVP_DigestFinal_ex(ctx, hash_val, &hash_len);
    EVP_MD_CTX_free(ctx);
    return bytes_to_hex(hash_val, hash_len);
}

#endif

std::string HashDatabase::compute_sha256_buffer(const unsigned char* data, size_t len) {
#ifdef _WIN32
    HCRYPTPROV hProv = 0;
    HCRYPTHASH hHash = 0;
    unsigned char hash_val[32];
    DWORD hash_len = 32;
    bool used_sha1_fallback = false;

    if (!CryptAcquireContext(&hProv, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
        if (!CryptAcquireContext(&hProv, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT))
            return "";
    }

    hHash = win32_create_hash(hProv, CALG_SHA_256);
    if (!hHash) {
        hHash = win32_create_hash(hProv, CALG_SHA1);
        if (!hHash) {
            CryptReleaseContext(hProv, 0);
            return "";
        }
        used_sha1_fallback = true;
        hash_len = 20;
    }

    if (!CryptHashData(hHash, (const BYTE*)data, (DWORD)len, 0)) {
        CryptDestroyHash(hHash);
        CryptReleaseContext(hProv, 0);
        return "";
    }
    if (!CryptGetHashParam(hHash, HP_HASHVAL, hash_val, &hash_len, 0)) {
        CryptDestroyHash(hHash);
        CryptReleaseContext(hProv, 0);
        return "";
    }
    std::string result = bytes_to_hex(hash_val, used_sha1_fallback ? 20 : 32);
    CryptDestroyHash(hHash);
    CryptReleaseContext(hProv, 0);
    return result;
#else
    unsigned char hash_val[EVP_MAX_MD_SIZE];
    unsigned int hash_len = 0;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return "";
    EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);
    EVP_DigestUpdate(ctx, data, len);
    EVP_DigestFinal_ex(ctx, hash_val, &hash_len);
    EVP_MD_CTX_free(ctx);
    return bytes_to_hex(hash_val, hash_len);
#endif
}

std::string HashDatabase::compute_md5_buffer(const unsigned char* data, size_t len) {
#ifdef _WIN32
    HCRYPTPROV hProv = 0;
    HCRYPTHASH hHash = 0;
    unsigned char hash_val[16];
    DWORD hash_len = 16;

    if (!CryptAcquireContext(&hProv, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT))
        return "";
    if (!CryptCreateHash(hProv, CALG_MD5, 0, 0, &hHash)) {
        CryptReleaseContext(hProv, 0);
        return "";
    }
    if (!CryptHashData(hHash, (const BYTE*)data, (DWORD)len, 0)) {
        CryptDestroyHash(hHash);
        CryptReleaseContext(hProv, 0);
        return "";
    }
    if (!CryptGetHashParam(hHash, HP_HASHVAL, hash_val, &hash_len, 0)) {
        CryptDestroyHash(hHash);
        CryptReleaseContext(hProv, 0);
        return "";
    }
    std::string result = bytes_to_hex(hash_val, 16);
    CryptDestroyHash(hHash);
    CryptReleaseContext(hProv, 0);
    return result;
#else
    unsigned char hash_val[EVP_MAX_MD_SIZE];
    unsigned int hash_len = 0;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return "";
    EVP_DigestInit_ex(ctx, EVP_md5(), NULL);
    EVP_DigestUpdate(ctx, data, len);
    EVP_DigestFinal_ex(ctx, hash_val, &hash_len);
    EVP_MD_CTX_free(ctx);
    return bytes_to_hex(hash_val, hash_len);
#endif
}

void HashDatabase::load_builtin_hashes() {
    HashEntry e1;
    e1.sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    e1.md5 = "d41d8cd98f00b204e9800998ecf8427e";
    e1.name = "Test.EICAR";
    e1.category = "test";
    e1.severity = 1;
    add_entry(e1);

    HashEntry e2;
    e2.sha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
    e2.md5 = "44d88612fea8a8f36de82e1278abb02f";
    e2.name = "EICAR-Test-File";
    e2.category = "test";
    e2.severity = 1;
    add_entry(e2);
}
