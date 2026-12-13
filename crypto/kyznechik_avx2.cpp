#include <immintrin.h>

#include "kyznechik.h"

void Kyznechik::encrypt_block_x8_avx2(uint8_t *p_inf) {
        __m256i b0 = _mm256_loadu_si256((__m256i*)(p_inf + 0));
        __m256i b1 = _mm256_loadu_si256((__m256i*)(p_inf + 32));
        __m256i b2 = _mm256_loadu_si256((__m256i*)(p_inf + 64));
        __m256i b3 = _mm256_loadu_si256((__m256i*)(p_inf + 96));

        for (int i = 0; i < 9; i++) {
            __m128i k128 = _mm_loadu_si128((__m128i*)ROUND_KEYS[i].data());
            __m256i key = _mm256_set_m128i(k128, k128);

            b0 = _mm256_xor_si256(b0, key);
            b1 = _mm256_xor_si256(b1, key);
            b2 = _mm256_xor_si256(key, b2);
            b3 = _mm256_xor_si256(key, b3);

            alignas(32) uint8_t t[8][16];
            _mm256_storeu_si256((__m256i*)t[0], b0);
            _mm256_storeu_si256((__m256i*)t[2], b1);
            _mm256_storeu_si256((__m256i*)t[4], b2);
            _mm256_storeu_si256((__m256i*)t[6], b3);

            b0 = _mm256_setzero_si256();
            b1 = _mm256_setzero_si256();
            b2 = _mm256_setzero_si256();
            b3 = _mm256_setzero_si256();

            for (int x = 0; x < 16; x++)
            {
                b0 = _mm256_xor_si256(b0, _mm256_set_m128i(
                    _mm_loadu_si128((__m128i*)LS_TABLE[x][t[1][x]].data()),
                    _mm_loadu_si128((__m128i*)LS_TABLE[x][t[0][x]].data())
                ));

                b1 = _mm256_xor_si256(b1, _mm256_set_m128i(
                    _mm_loadu_si128((__m128i*)LS_TABLE[x][t[3][x]].data()),
                    _mm_loadu_si128((__m128i*)LS_TABLE[x][t[2][x]].data())
                ));

                b2 = _mm256_xor_si256(b2, _mm256_set_m128i(
                    _mm_loadu_si128((__m128i*)LS_TABLE[x][t[5][x]].data()),
                    _mm_loadu_si128((__m128i*)LS_TABLE[x][t[4][x]].data())
                ));

                b3 = _mm256_xor_si256(b3, _mm256_set_m128i(
                    _mm_loadu_si128((__m128i*)LS_TABLE[x][t[7][x]].data()),
                    _mm_loadu_si128((__m128i*)LS_TABLE[x][t[6][x]].data())
                ));
            }
        }

        __m128i l_k128 = _mm_loadu_si128((__m128i *)ROUND_KEYS[9].data());
        __m256i l_k256 = _mm256_set_m128i(l_k128, l_k128);

        b0 = _mm256_xor_si256(b0, l_k256); _mm256_storeu_si256((__m256i*)(p_inf + 0), b0);
        b1 = _mm256_xor_si256(b1, l_k256); _mm256_storeu_si256((__m256i*)(p_inf + 32), b1);
        b2 = _mm256_xor_si256(b2, l_k256); _mm256_storeu_si256((__m256i*)(p_inf + 64), b2);
        b3 = _mm256_xor_si256(b3, l_k256); _mm256_storeu_si256((__m256i*)(p_inf + 96), b3);
}

void Kyznechik::decrypt_block_x8_avx2(uint8_t *p_inf) {
    __m256i b1 = _mm256_loadu_si256((__m256i*)(p_inf + 0));
    __m256i b2 = _mm256_loadu_si256((__m256i*)(p_inf + 32));
    __m256i b3 = _mm256_loadu_si256((__m256i*)(p_inf + 64));
    __m256i b4 = _mm256_loadu_si256((__m256i*)(p_inf + 96));

    __m128i k128 = _mm_loadu_si128((__m128i*)ROUND_KEYS[9].data());
    __m256i key = _mm256_set_m128i(k128, k128);

    b1 = _mm256_xor_si256(b1, key);
    b2 = _mm256_xor_si256(b2, key);
    b3 = _mm256_xor_si256(b3, key);
    b4 = _mm256_xor_si256(b4, key);

    _mm256_storeu_si256((__m256i*)p_inf, b1);
    _mm256_storeu_si256((__m256i*)(p_inf + 32), b2);
    _mm256_storeu_si256((__m256i*)(p_inf + 64), b3);
    _mm256_storeu_si256((__m256i*)(p_inf + 96), b4);

    for (int i = 8; i >= 0; i--) {
        for (int b = 0; b < 8; b++) {
            uint8_t *blk = p_inf + b * 16;
            L_tranformation_inv(blk);
            S_transformation_inv(blk);

            __m128i block = _mm_loadu_si128((__m128i*)blk);
            __m128i rkey = _mm_loadu_si128((__m128i*)ROUND_KEYS[i].data());
            block = _mm_xor_si128(block, rkey);
            _mm_storeu_si128((__m128i*)blk, block);
        }
    }
}