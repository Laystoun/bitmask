/*  Copyright (c) 2020-2026 Bitmask developers
 *  Distributed under the GNU General Public License v3.0,
 *  see the accompanying file COPYING or
 *  https://www.gnu.org/licenses/gpl-3.0.html
 */

#pragma once

#include <cstdint>
#include <array>
#include <immintrin.h>

class ChaCha20AVX512 {
private:
    __m512i consts[4];
    __m512i key[8];
    __m512i nonce[3];
public:
    std::array<uint32_t, 16> state;

    void init(uint8_t key[32], uint8_t nonce[12]);
    
    __m256i rot32l(__m256i x, int n);
    uint32_t load32le(uint8_t *key);
    static inline void quarter_round(__m512i& a, __m512i& b, __m512i& c, __m512i& d);
    void quarter_core(uint32_t* output, uint32_t counter);
    void crypto(uint8_t* input, int len);
    void set_counter(uint32_t counter) { state[12] = counter; }

    ~ChaCha20AVX512() {
        volatile uint8_t* k = reinterpret_cast<uint8_t*>(key);
        for(int i=0;i<sizeof key;i++)
            k[i] = 0x00;
        volatile uint8_t* s = reinterpret_cast<uint8_t*>(this->state.data());
        for(int i=0;i<sizeof this->state;i++)
            s[i] = 0x00;
    }
};