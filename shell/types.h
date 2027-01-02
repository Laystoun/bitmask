/*  Copyright (c) 2020-2026 Bitmask developers
 *  Distributed under the GNU General Public License v3.0,
 *  see the accompanying file COPYING or
 *  https://www.gnu.org/licenses/gpl-3.0.html
 */

#pragma once

#include <string>
#include <cstdint>
#include <variant>

#include "crypto/chacha20/chacha20avx512.hpp"
#include "crypto/utils/cpu/cpu_features.hpp"
#include "crypto/chacha20/chacha20avx2.hpp"
#include "crypto/chacha20/chacha20.hpp"
#include "crypto/kuz/kyznechik.h"
#include "crypto/aes/aes.h"

using std::string;

#define CURRENT_FORMAT_VERSION 1

#pragma pack(push, 1)
struct EncryptFileHeader {
    char magic[7] = { 'B', 'I', 'T', 'M', 'A', 'S', 'K' };
    uint8_t version = CURRENT_FORMAT_VERSION;
    uint8_t algorithm_mode;
    uint8_t salt[16];
    uint8_t iv[16];
    uint32_t kdf_iterations;
};
#pragma pack(pop)

enum CryptoAlgorithms {
    KYZ_ECB,
    KYZ_CBC,
    CHACHA20,
    AES256_ECB,
    AES192_ECB,
    AES128_ECB,

    COUNT
};

struct CryptoFlags {
    bool verbose;
    bool pbdkf2;
    bool emergency; // then
    bool is_encrypt = false;
    bool is_decrypt = false;
    bool no_simd = false;
    bool hide_name = false;
};

struct CryptoValues {
    CryptoAlgorithms algorithm;
    std::variant<std::monostate, Kyznechik, ChaCha20,
                ChaCha20AVX, ChaCha20AVX512, AES> cipher;
    string in;
    string out;
    uint32_t kdf_iterations = 500000;
};

struct CryptoEntry {
    CryptoValues crypto_values {};
    CryptoFlags crypto_flags {};
};

enum NetworkProtocolListen {
    ARP,
    DNS,
    ALL_ON
};

enum NetworkStartType {
    EMERGENCY,
    STANDARD
};

struct NetworkFlags {
    bool verbose;
    NetworkProtocolListen type;
    NetworkStartType launch_type;
};

struct NetworkEntry {
    NetworkProtocolListen network_protocol {};
    NetworkStartType network_start_type {};
    NetworkFlags network_flags {};
};

inline SimdLevel simd_level_from_flags(const CryptoFlags& flags) {
    if(flags.no_simd) { return SimdLevel::BASE; };
    return resolve_simd_level(SimdLevel::AVX512);
}