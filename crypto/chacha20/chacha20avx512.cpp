/*  Copyright (c) 2020-2026 Bitmask developers
 *  Distributed under the GNU General Public License v3.0,
 *  see the accompanying file COPYING or
 *  https://www.gnu.org/licenses/gpl-3.0.html
 */

#include "chacha20avx512.hpp"

void ChaCha20AVX512::init(uint8_t key[32], uint8_t nonce[3]) {
    state[0] = 0x61707865;
    state[1] = 0x3320646e;
    state[2] = 0x79622d32;
    state[3] = 0x6b206574;
    #pragma GCC unroll 4
    for(int i = 0; i < 8;i++) state[i + 4] = this->load32le(&key[i*4]);
    state[12]=0x01;
    for (int i = 0; i < 3; i++)
        state[i + 13] = load32le(&nonce[i * 4]);

    for (int i = 0; i < 4; i++) this->consts[i] = _mm512_set1_epi32(state[i]);
    for (int i = 0; i < 8; i++) this->key[i]    = _mm512_set1_epi32(state[i + 4]);
    for (int i = 0; i < 3; i++) this->nonce[i]  = _mm512_set1_epi32(state[i + 13]);
}

void ChaCha20AVX512::quarter_round(__m512i& a, __m512i& b, __m512i& c, __m512i& d) {
    a = _mm512_add_epi32(a, b); d = _mm512_xor_si512(d, a); d = _mm512_rol_epi32(d, 16);
    c = _mm512_add_epi32(c, d); b = _mm512_xor_si512(b, c); b = _mm512_rol_epi32(b, 12);
    a = _mm512_add_epi32(a, b); d = _mm512_xor_si512(d, a); d = _mm512_rol_epi32(d, 8);
    c = _mm512_add_epi32(c, d); b = _mm512_xor_si512(b, c); b = _mm512_rol_epi32(b, 7);
}

void ChaCha20AVX512::quarter_core(uint32_t* out, uint32_t counter){
    __m512i s[16];
    #pragma GCC unroll 4
    for(int i=0;i<4;i++)
        s[i]=this->consts[i];
    #pragma GCC unroll 8
    for(int i=0;i<8;i++)
        s[4+i]=this->key[i];
    __m512i s12 = _mm512_add_epi32(
        _mm512_set1_epi32(counter),
        _mm512_setr_epi32(
            0, 1, 2, 3, 4, 5, 6, 7,
            8, 9, 10, 11, 12, 13, 14, 15
        )
    );
    s[12]=s12;
    #pragma GCC unroll 3
    for(int i=0;i<3;i++)
        s[13+i]=this->nonce[i];
    __m512i orig[16];
    #pragma GCC unroll 16
    for(size_t i=0;i<16;i++)
        orig[i]=s[i];

    for (size_t r = 0; r < 10; r++) {
        /* COLUMN */
        quarter_round(s[0], s[4], s[8],  s[12]);
        quarter_round(s[1], s[5], s[9],  s[13]);
        quarter_round(s[2], s[6], s[10], s[14]);
        quarter_round(s[3], s[7], s[11], s[15]);

        /* DIAGONAL */
        quarter_round(s[0], s[5], s[10], s[15]);
        quarter_round(s[1], s[6], s[11], s[12]);
        quarter_round(s[2], s[7], s[8],  s[13]);
        quarter_round(s[3], s[4], s[9],  s[14]);
    }

    for (int i = 0; i < 16; i++)
        s[i] = _mm512_add_epi32(s[i], orig[i]);

    auto transpose16x16 = [](__m512i s[16]) {
        __m512i u[16];

        for (int g = 0; g < 16; g += 4) {
            __m512i t0 = _mm512_unpacklo_epi32(s[g],     s[g + 1]);
            __m512i t1 = _mm512_unpackhi_epi32(s[g],     s[g + 1]);
            __m512i t2 = _mm512_unpacklo_epi32(s[g + 2], s[g + 3]);
            __m512i t3 = _mm512_unpackhi_epi32(s[g + 2], s[g + 3]);

            u[g]     = _mm512_unpacklo_epi64(t0, t2);
            u[g + 1] = _mm512_unpackhi_epi64(t0, t2);
            u[g + 2] = _mm512_unpacklo_epi64(t1, t3);
            u[g + 3] = _mm512_unpackhi_epi64(t1, t3);
        }

        for (int m = 0; m < 4; m++) {
            __m512i v0 = _mm512_shuffle_i32x4(u[m],     u[m + 4],  0x88);
            __m512i v1 = _mm512_shuffle_i32x4(u[m],     u[m + 4],  0xDD);
            __m512i v2 = _mm512_shuffle_i32x4(u[m + 8], u[m + 12], 0x88);
            __m512i v3 = _mm512_shuffle_i32x4(u[m + 8], u[m + 12], 0xDD);

            s[m]      = _mm512_shuffle_i32x4(v0, v2, 0x88);
            s[m + 4]  = _mm512_shuffle_i32x4(v1, v3, 0x88);
            s[m + 8]  = _mm512_shuffle_i32x4(v0, v2, 0xDD);
            s[m + 12] = _mm512_shuffle_i32x4(v1, v3, 0xDD);
        }
    };

    transpose16x16(s);

    for (int i = 0; i < 16; i++)
        _mm512_storeu_si512(out + i * 16, s[i]); 
}

uint32_t ChaCha20AVX512::load32le(uint8_t key[4]) {
    return (
        key[0]       |
        key[1] << 8  |
        key[2] << 16 |
        key[3] << 24 
    );
}

void ChaCha20AVX512::crypto(uint8_t* input, int len) {
    const int chunks = len / 1024;
    const uint32_t b_counter = this->state[12];

    #pragma omp parallel for schedule(static) if(chunks >= 256)
    for (int c = 0; c < chunks; c++) {
        alignas(64) uint32_t keystream[256];
        quarter_core(keystream, b_counter + (uint32_t)c * 16);
    
        uint8_t* p = input + static_cast<size_t>(c) * 1024;
        for (int x = 0; x < 16; x++) {
            __m512i ks   = _mm512_load_si512(&keystream[x * 16]);
            __m512i data = _mm512_loadu_si512(p + x * 64);
            _mm512_storeu_si512(p + x * 64, _mm512_xor_si512(data, ks));
        }
    }
    this->state[12]=b_counter + (uint32_t)chunks * 16;
    int i = chunks * 1024;
    if (i < len) {
        alignas(64) uint32_t keystream[256];
        quarter_core(keystream, this->state[12]);
        const uint8_t* ks = reinterpret_cast<const uint8_t*>(keystream);
        for (int j = 0; i + j < len; j++)
            input[i + j] ^= ks[j];
        this->state[12] += static_cast<uint32_t>((len - i + 63) / 64);
    }
}