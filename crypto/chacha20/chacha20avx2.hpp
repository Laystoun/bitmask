/*  Copyright (c) 2020-2026 Bitmask developers
 *  Distributed under the GNU General Public License v3.0,
 *  see the accompanying file COPYING or
 *  https://www.gnu.org/licenses/gpl-3.0.html
 */

#ifndef CHACHA_20
#define CHACHA_20

#include <cstdint>
#include <array>
#include <immintrin.h>

class ChaCha20AVX {
private:
    __m256i consts_avx2[4];
    __m256i nonce_avx2[3];
    __m256i key_avx2[8];

public:
    std::array<uint32_t, 16> state;

    void init(uint8_t key[32], uint8_t nonce[12]);
    
    __m256i rot32l(__m256i x, int n);
    uint32_t load32le(uint8_t *key);
    void quarter_round_avx2(__m256i& a, __m256i& b, __m256i& c, __m256i& d);
    void quarter_core_avx2(uint32_t* output, uint32_t counter);
    void crypto(uint8_t* input, int len);
    void set_counter(uint32_t counter) { state[12] = counter; }

    ~ChaCha20AVX() {
        volatile uint8_t* k = reinterpret_cast<uint8_t*>(key_avx2);
        for(int i=0;i<sizeof this->key_avx2;i++)
            k[i]=0x00;
        volatile uint8_t* s = reinterpret_cast<uint8_t*>(this->state.data());
        for(int i=0;i<sizeof this->state;i++)
            s[i]=0x00;
    }
};

#endif