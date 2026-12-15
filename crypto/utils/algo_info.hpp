#include <cstdint>
#include <cstddef>
#include "../../shell/types.h"

struct AlgoInfo {
  bool is_aead;
  bool is_stream;
  size_t tag_size;
  size_t iv_size;
};

inline const AlgoInfo* algo_info(uint8_t mode) {
    switch (mode) {
        case CryptoAlgorithms::KYZ_ECB: {
            static const AlgoInfo info = {
                0, 0, 32, 0
            };
            return &info;
        }
        case CryptoAlgorithms::KYZ_CBC: {
            static const AlgoInfo info = {
                0, 0, 32, 16
            };
            return &info;
        }
        case CryptoAlgorithms::CHACHA20: {
            static const AlgoInfo info = {
                1, 1, 16, 96
            };
            return &info;
        }
        case CryptoAlgorithms::AES256_ECB: {
            static const AlgoInfo info = {
                0, 0, 32, 0
            };
            return &info;
        }
        default:
            return nullptr;
    }
}