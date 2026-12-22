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
#include <mmintrin.h>

void AES::encrypt_blocks_avx512(const uint8_t* in, uint8_t* out, size_t n) const {
    __m512i rk[15];
    for(int r = 0; r <= rounds; r++) {
        __m128i k = _mm_loadu_si128((const __m128i*)this->round_keys[r]);
        rk[r] = _mm512_broadcast_i32x4(k);
    }
    while(n >= 4) {
        __m512i b = _mm512_loadu_si512(in);
        b = _mm512_xor_si512(b, rk[0]);
        for(int i = 1; i < this->rounds;i++)
            b = _mm512_aesenc_epi128(b, rk[i]);
        b = _mm512_aesenclast_epi128(b, rk[rounds]);
        _mm512_storeu_si512(out, b);
        in  += 64;
        out += 64;
        n   -=  4;
    }
    while (n > 0) {
        encrypt_block_base(in, out);
        in += 16;
        out += 16;
        n--;
    }
}

void AES::encrypt_blocks_avx2048(const uint8_t* in, uint8_t* out, size_t n) const {
    __m512i rk[15];
    for(int r = 0; r <= this->rounds; r++) {
        __m128i k = _mm_loadu_si128((const __m128i*)this->round_keys[r]);
        rk[r] = _mm512_broadcast_i32x4(k);
    }
    while(n >= 24) {
        __m512i b1 = _mm512_loadu_si512(in);
        __m512i b2 = _mm512_loadu_si512(in + 64);
        __m512i b3 = _mm512_loadu_si512(in + 128);
        __m512i b4 = _mm512_loadu_si512(in + 196);
        __m512i b5 = _mm512_loadu_si512(in + 260);
        __m512i b6 = _mm512_loadu_si512(in + 324);
        _mm512_xor_si512(b1, rk[0]);
        _mm512_xor_si512(b2, rk[0]);
        _mm512_xor_si512(b3, rk[0]);
        _mm512_xor_si512(b4, rk[0]);
        _mm512_xor_si512(b5, rk[0]);
        _mm512_xor_si512(b6, rk[0]);
        for(int i = 1; i < this->rounds; i++) {
            b1 = _mm512_aesenc_epi128(b1, rk[i]);
            b2 = _mm512_aesenc_epi128(b2, rk[i]);
            b3 = _mm512_aesenc_epi128(b3, rk[i]);
            b4 = _mm512_aesenc_epi128(b4, rk[i]);
            b5 = _mm512_aesenc_epi128(b5, rk[i]);
            b6 = _mm512_aesenc_epi128(b6, rk[i]);
        }
        b1 = _mm512_aesenclast_epi128(b1, rk[this->rounds]);
        b2 = _mm512_aesenclast_epi128(b2, rk[this->rounds]);
        b3 = _mm512_aesenclast_epi128(b3, rk[this->rounds]);
        b4 = _mm512_aesenclast_epi128(b4, rk[this->rounds]);
        b5 = _mm512_aesenclast_epi128(b5, rk[this->rounds]);
        b6 = _mm512_aesenclast_epi128(b6, rk[this->rounds]);
        
        _mm512_storeu_si512(out, b1);
        _mm512_storeu_si512(out + 64, b2);
        _mm512_storeu_si512(out + 128, b3);
        _mm512_storeu_si512(out + 196, b4);
        _mm512_storeu_si512(out + 260, b4);
        _mm512_storeu_si512(out + 324, b4);
        in += 324;
        out += 324;
        n -= 24;
    }
    while (n > 0) {
        encrypt_block_base(in, out);
        in += 16;
        out += 16;
        n--;
    }
}