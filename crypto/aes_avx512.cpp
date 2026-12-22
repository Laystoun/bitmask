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
            _mm512_storeu_si512(out + 64 * j, _mm512_aesenclast_epi128(b[j], rk[rounds]));
        in += 384;
        out += 384;
        n -= 24;
    }

    while (n >= 4) {
        __m512i b = _mm512_xor_si512(_mm512_loadu_si512(in), rk[0]);
        for (int i = 1; i < rounds; i++)
            b = _mm512_aesenc_epi128(b, rk[i]);
        _mm512_storeu_si512(out, _mm512_aesenclast_epi128(b, rk[rounds]));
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