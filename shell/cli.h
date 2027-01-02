/*  Copyright (c) 2020-2026 Bitmask developers
 *  Distributed under the GNU General Public License v3.0,
 *  see the accompanying file COPYING or
 *  https://www.gnu.org/licenses/gpl-3.0.html
 */

#include "crypto/chacha20/chacha20avx512.hpp"
#include "crypto/kuz/kyznechik.h"
#include "crypto/utils/cpu/cpu_features.hpp"
#include "crypto/utils/crypto_io.h"
#include "crypto/utils/key_utils.h"
#include "crypto/chacha20/chacha20.hpp"
#include "crypto/chacha20/chacha20avx2.hpp"
#include "crypto/aes/aes.h"

#include "shell.h"
#include "shell/types.h"

#include <variant>

void crypto_cli(CryptoEntry& crypto_entry) {
    switch(crypto_entry.crypto_values.algorithm) {
        case CryptoAlgorithms::CHACHA20: {
            if (simd_level_from_flags(crypto_entry.crypto_flags) == SimdLevel::AVX2){
                crypto_entry.crypto_values.cipher = ChaCha20AVX{};
                break;
            }
            if (simd_level_from_flags(crypto_entry.crypto_flags) == SimdLevel::AVX512) {
                crypto_entry.crypto_values.cipher = ChaCha20AVX512{};
                break;
            }
            else {
                crypto_entry.crypto_values.cipher = ChaCha20{};
                break;
            }
            break;
        }
        case CryptoAlgorithms::KYZ_CBC:
        case CryptoAlgorithms::KYZ_ECB:
            crypto_entry.crypto_values.cipher.emplace<Kyznechik>();
            break;
        case CryptoAlgorithms::AES128_ECB:
        case CryptoAlgorithms::AES192_ECB:
        case CryptoAlgorithms::AES256_ECB: {
            crypto_entry.crypto_values.cipher = AES {};
        }
        default:
            break;
    }

    if (crypto_entry.crypto_flags.is_encrypt) {
        encrypt_something(crypto_entry);
    }
    if (crypto_entry.crypto_flags.is_decrypt) { 
        decrypt_something(crypto_entry);
    }
}

void network_cli(NetworkEntry& network_entry) {
    /*
    if (network_entry.network_protocol == NetworkProtocolListen::DNS)
    {
        NetworkCore core(network_entry);
    }
    */
}