/*  Copyright (c) 2020-2026 Bitmask developers
 *  Distributed under the GNU General Public License v3.0,
 *  see the accompanying file COPYING or
 *  https://www.gnu.org/licenses/gpl-3.0.html
 */

#pragma once

#include <cstdint>
#include <cstddef>
#include "../../shell/types.h"

inline constexpr size_t MAX_TAG_SIZE = 32;

struct AlgoInfo {
  const char* name;
    
  bool is_aead;
  bool is_stream;
  size_t tag_size;
  size_t iv_size;
};

inline const AlgoInfo* algo_info(uint8_t mode) {
    switch (mode) {
        case CryptoAlgorithms::KYZ_ECB: {
            static const AlgoInfo info = {
                "kyz-ecb", 0, 0, 32, 0
            };
            return &info;
        }
        case CryptoAlgorithms::KYZ_CBC: {
            static const AlgoInfo info = {
                "kyz-cbc", 0, 0, 32, 16
            };
            return &info;
        }
        case CryptoAlgorithms::CHACHA20: {
            static const AlgoInfo info = {
                "chacha20", 0, 1, 16, 12
            };
            return &info;
        }
        case CryptoAlgorithms::AES256_ECB: {
            static const AlgoInfo info = {
                "aes256-ecb", 0, 0, 32, 0
            };
            return &info;
        }
        default:
            return nullptr;
    }
}