/*  Copyright (c) 2020-2026 Bitmask developers
 *  Distributed under the GNU General Public License v3.0,
 *  see the accompanying file COPYING or
 *  https://www.gnu.org/licenses/gpl-3.0.html
 */

#include <immintrin.h>

#include "kyznechik.h"

void Kyznechik::encrypt_block_x8_avx2(uint8_t *p_inf, uint8_t* out, size_t n) {
    while(n >= 16) {
        const size_t BLOCKS256MM=8;
        __m256i b[BLOCKS256MM];
        #pragma GCC unroll 8
        for(int i=0;i<BLOCKS256MM;i++)
            b[i]=_mm256_loadu_si256((const __m256i*)(p_inf+32*i));
        #pragma GCC unroll 9
        for(int r=0;r<9;r++) {
            __m128i k128=_mm_loadu_si128((const __m128i*)this->ROUND_KEYS[r].data());
            __m256i key=_mm256_set_m128i(k128, k128);
            #pragma GCC unroll 8
            for(int i=0;i<BLOCKS256MM;i++)
                b[i]=_mm256_xor_si256(b[i], key);   
            alignas(32) uint8_t t[16][16];
            #pragma GCC unroll 8
            for(int i=0;i<BLOCKS256MM;i++) {
                _mm256_storeu_si256((__m256i*)t[2*i], b[i]);
                b[i]=_mm256_setzero_si256();
            }
            for(int x=0;x<16;x++) {
                #pragma GCC unroll 8
                for(int i=0;i<BLOCKS256MM;i++) {
                    b[i]=_mm256_xor_si256(b[i], _mm256_set_m128i(
                        _mm_loadu_si128((const __m128i*)LS_TABLE[x][t[2*i+1][x]].data()),
                        _mm_loadu_si128((const __m128i*)LS_TABLE[x][t[2*i][x]].data())
                    ));
                }
            }
        }

        __m128i k128=_mm_loadu_si128((const __m128i*)this->ROUND_KEYS[9].data());
        __m256i key=_mm256_set_m128i(k128, k128);
        #pragma GCC unroll 8
        for(int i=0;i<BLOCKS256MM;i++)
            _mm256_storeu_si256((__m256i*)(out+i*32), _mm256_xor_si256(b[i], key));

        p_inf += 256;
        out += 256;
        n -= 16;
    }
    while(n > 0) {
        if(out != p_inf) std::memcpy(out, p_inf, 16);
        this->encrypt_block_single(out);
        p_inf += 16;
        out += 16;
        n--;
    }
}

void Kyznechik::decrypt_block_x8_avx2(uint8_t* p_inf, uint8_t* out, size_t n) {
    while (n >= 16)
    {
        const size_t BLOCKS256MM=8;
        __m256i b[BLOCKS256MM];
        #pragma GCC unroll 4
        for(int i = 0; i <BLOCKS256MM; i++)
            b[i]=_mm256_loadu_si256((const __m256i*)(p_inf + i * 32));
        __m128i k128 = _mm_loadu_si128((const __m128i*)ROUND_KEYS[9].data());
        __m256i key = _mm256_set_m128i(k128, k128);
        #pragma GCC unroll 4
        for(int i=0;i<BLOCKS256MM;i++)
            b[i]=_mm256_xor_si256(b[i], key);

        #pragma GCC unroll 8
        for (int i = 8; i >= 0; i--) {
            __m128i k128 = _mm_loadu_si128((const __m128i*)ROUND_KEYS[i].data());
            __m256i key = _mm256_set_m128i(k128, k128);
            #pragma GCC unroll 4
            for (int v = 0; v < BLOCKS256MM; v++) {
                uint8_t* blk = reinterpret_cast<uint8_t*>(&b[v]);
                L_tranformation_inv(blk);
                S_transformation_inv(blk);

                L_tranformation_inv(blk + 16);
                S_transformation_inv(blk + 16);
                b[v] = _mm256_xor_si256(b[v], key);
            }
        }
        #pragma GCC unroll 8
        for(int i=0;i<BLOCKS256MM;i++)
            _mm256_storeu_si256((__m256i*)(out + i * 32), b[i]);
        p_inf += 256;
        out += 256;
        n -= 16;
    }
    while(n > 0) {
        if(out != p_inf) std::memcpy(out, p_inf, 16);
        this->decrypt_block_single(out);
        p_inf += 16;
        out += 16;
        n--;
    }
}