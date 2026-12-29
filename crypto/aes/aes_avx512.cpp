/*  Copyright (c) 2020-2026 Bitmask developers
 *  Distributed under the GNU General Public License v2.0,
 *  see the accompanying file COPYING or
 *  https://www.gnu.org/licenses/old-licenses/gpl-2.0.html
 */

// AES (Advanced Encryption Standard) Implementation
// extreme avx512 acceleration

#include "aes.h"

#include <immintrin.h>
#include <cstddef>
#include <cstdint>

#include <vector>
#include <iostream>
#include <iomanip>

void AES::encrypt_blocks_avx512x6r(const uint8_t* in, uint8_t* out, size_t n) const {
    __m512i rk[15];
    for (int r = 0; r <= rounds; r++) {
        __m128i k = _mm_loadu_si128((const __m128i*)round_keys[r]);
        rk[r] = _mm512_broadcast_i32x4(k);
    }

    while (n >= 24) {
        __m512i b[6];
        #pragma GCC unroll 6
        for (int j = 0; j < 6; j++)
            b[j] = _mm512_xor_si512(_mm512_loadu_si512(in + 64 * j), rk[0]);
        #pragma GCC unroll 6
        for (int i = 1; i < rounds; i++)
            #pragma GCC unroll 6
            for (int j = 0; j < 6; j++)
                b[j] = _mm512_aesenc_epi128(b[j], rk[i]);
        #pragma GCC unroll 6
        for (int j = 0; j < 6; j++)
            _mm512_storeu_si512(out + 64 * j, _mm512_aesenclast_epi128(b[j], rk[this->rounds]));
        in += 384;
        out += 384;
        n -= 24;
    }

    while (n >= 4) {
        __m512i b = _mm512_xor_si512(_mm512_loadu_si512(in), rk[0]);
        for (int i = 1; i < rounds; i++)
            b = _mm512_aesenc_epi128(b, rk[i]);
        _mm512_storeu_si512(out, _mm512_aesenclast_epi128(b, rk[this->rounds]));
        in += 64;
        out += 64;
        n -= 4;
    }

    while (n > 0) {
        encrypt_block_base(in, out);
        in += 16;
        out += 16;
        n--;
    }
}

void AES::decrypt_blocks_avx512x6r(const uint8_t* in, uint8_t* out, size_t n) const {
    __m512i rk[15];
    for(int r = 0; r <= this->rounds; r++) {
        __m128i k = _mm_loadu_si128((const __m128i*)this->round_keys[rounds - r]);
        if(r != 0 && r != this->rounds)
            k = _mm_aesimc_si128(k);
        rk[r]=_mm512_broadcast_i32x4(k);
    }
    while(n >= 24) {
        __m512i b[6];
        #pragma GCC unroll 6
        for(int bk=0;bk<6;bk++)
            b[bk]=_mm512_xor_si512(_mm512_loadu_si512(in + 64 * bk), rk[0]);
        #pragma GCC unroll 6
        for(int i=1;i<this->rounds;i++)
            #pragma GCC unroll 6
            for(int j=0;j<6;j++)
                b[j]=_mm512_aesdec_epi128(b[j], rk[i]);
        #pragma GCC unroll 6
        for(int l=0;l<6;l++) {
            b[l]=_mm512_aesdeclast_epi128(b[l], rk[this->rounds]);
            _mm512_storeu_si512(out+64*l, b[l]);
        }
        in += 384;
        out += 384;
        n -= 24;
    }
    while(n >= 4) {
        __m512i b = _mm512_xor_si512(_mm512_loadu_si512(in), rk[0]);
        #pragma GCC unroll 6
        for(int r=1;r<this->rounds;r++)
            b=_mm512_aesdec_epi128(b, rk[r]);
        b=_mm512_aesdeclast_epi128(b, rk[this->rounds]);
        _mm512_storeu_si512(out, b);
        in += 64;
        out += 64;
        n -= 4;
    }
    while(n > 0) {
        this->decrypt_block_base(in, out);
        in += 16;
        out += 16;
        n--;
    }
}