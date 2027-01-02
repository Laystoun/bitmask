/*  Copyright (c) 2020-2026 Bitmask developers
 *  Distributed under the GNU General Public License v2.0,
 *  see the accompanying file COPYING or
 *  https://www.gnu.org/licenses/old-licenses/gpl-2.0.html
 */

////////////////////////
// A module for parallelizing AES block computations evenly across all processor threads.
// A single uniform data chunk of 0x600 (1536b) is used, which is evenly divided among
// each processor thread. `aes_parallel` takes the calling object as its last parameter,
// which is assumed to be the implementation of the encryption algorithm. Externally,
// the program determines which algorithm to call—the scalar implementation, AVX2, or
// AVX512—depending on the processor’s capabilities.
////////////////////////

#pragma once

#include "aes.h"
#include "../utils/cpu/cpu_features.hpp"

#include <algorithm>

inline constexpr const size_t AES_CHUNK_SIZE = 0x600;

template<class F>
void aes_parallel(const uint8_t* in, uint8_t* out, size_t blocks, F&& fn) {
    if (blocks <= AES_CHUNK_SIZE) {
        fn(in, out, blocks);
        return;
    }
    #pragma omp parallel for schedule(static)
    for (size_t i = 0; i < blocks; i += AES_CHUNK_SIZE) {
        fn(in + i * 16, out + i * 16, std::min(blocks - i, AES_CHUNK_SIZE));
    }
}

inline void aes_encrypt_mt(const AES& aes, uint8_t* in, uint8_t* out, size_t blocks, SimdLevel level) {
    if(!cpu_features().vaes) level=SimdLevel::BASE;
    aes_parallel(in, out, blocks, [&](const uint8_t* p_in, uint8_t* p_out, size_t n) {
        switch(level) {
            case SimdLevel::AVX512: {
                aes.encrypt_blocks_avx512x6r(p_in, p_out, n);
                break;
            }
            case SimdLevel::AVX2: {
                aes.encrypt_blocks_avx256x8r(p_in, p_out, n);
                break;
            }
            default:
                for(int i=0;i<n;i++)aes.encrypt_block_base(p_in+i*16,p_out+i*16);
        }
    });
}

inline void aes_decrypt_mt(const AES& aes, uint8_t* in, uint8_t* out, size_t blocks, SimdLevel level) {
    if(!cpu_features().vaes)level=SimdLevel::BASE;
    aes_parallel(in, out, blocks, [&](const uint8_t* p_in, uint8_t* p_out, size_t n) {
        switch(level) {
            case SimdLevel::AVX512: {aes.decrypt_blocks_avx512x6r(p_in,p_out,n); break;}
            case SimdLevel::AVX2:   {aes.decrypt_blocks_avx256x8r(p_in,p_out,n); break;}
            default:
                for(int i = 0; i < n;i++)aes.decrypt_block_base(p_in+i*16,p_out+i*16);
        }
    });
}