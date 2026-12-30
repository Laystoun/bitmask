/*  Copyright (c) 2020-2026 Bitmask developers
 *  Distributed under the GNU General Public License v2.0,
 *  see the accompanying file COPYING or
 *  https://www.gnu.org/licenses/old-licenses/gpl-2.0.html
 */

// AES (Advanced Encryption Standard) Implementation
// AVX2 (256mm) acceleration

#include <immintrin.h>
#include <mmintrin.h>

#include "aes.h"

void AES::encrypt_blocks_avx256x8r(const uint8_t* in, uint8_t* out, size_t n) const {
    __m256i rk[15];
    for(int r = 0; r <= this->rounds; r++) {
        __m128i k = _mm_loadu_si128((const __m128i*)round_keys[r]);
        rk[r] = _mm256_broadcastsi128_si256(k);
    }

    while(n >= 16) {
        __m256i b[8];
        #pragma GCC unroll 8
        for(int j = 0; j < 8; j++)
            b[j] = _mm256_xor_si256(_mm256_loadu_si256((const __m256i*)in + j), rk[0]);
        #pragma GCC unroll 8
        for(int r = 1; r < this->rounds; r++) {
            #pragma GCC unroll 8
            for(int j = 0; j < 8; j++)
                b[j] = _mm256_aesenc_epi128(b[j], rk[r]);
        }
        #pragma GCC unroll 8
        for(int i = 0; i < 8; i++)
            _mm256_storeu_si256((__m256i*)(out + 32 * i), _mm256_aesenclast_epi128(b[i], rk[rounds]));
        in += 256;
        out += 256;
        n -= 16;
    }
    while (n > 0) {
        encrypt_block_base(in, out);
        in += 16;
        out += 16;
        n--;
    }
}

void AES::decrypt_blocks_avx256x8r(const uint8_t* in, uint8_t* out, size_t n) const {
    __m256i rk[15];
    #pragma GCC unroll 6
    for(int r=0;r<=this->rounds;r++) {
        __m128i k = _mm_loadu_si128((const __m128i*)this->round_keys[rounds - r]);
        if(r != 0 && r != this->rounds)
            k = _mm_aesimc_si128(k);
        rk[r] = _mm256_broadcastsi128_si256(k);
    }
    while (n >= 16) {
        __m256i b[8];
        #pragma GCC unroll 8
        for (int j = 0; j < 8; j++)
            b[j] = _mm256_xor_si256(_mm256_loadu_si256((const __m256i*)in + j), rk[0]);
        #pragma GCC unroll 6
        for (int r = 1; r < rounds; r++)
            #pragma GCC unroll 8 
            for (int j = 0; j < 8; j++) b[j] = _mm256_aesdec_epi128(b[j], rk[r]);
        #pragma GCC unroll 8
        for (int j = 0; j < 8; j++)
            _mm256_storeu_si256((__m256i*)out + j, _mm256_aesdeclast_epi128(b[j], rk[rounds]));

        in += 256; out += 256; n -= 16;
    }
    while (n > 0) {
        this->decrypt_block_base(in, out);
        in += 16;
        out += 16;
        n--;
    }
}