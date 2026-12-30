#include "aes.h"

#include <array>
#include <cstring>
#include <vector>
#include <iostream>
#include <iomanip>

#define MIN(x, y) ((x) < (y) ? (x) : (y))

void gcm_init(const AES& aes, const uint8_t iv[12], uint8_t H[16], uint8_t J0[16]) {
    std::array<uint8_t, 16> zeros;
    aes.encrypt_block_base(zeros.data(), zeros.data());    
    std::memcpy(J0, iv, 12);
    J0[13] = 0x00;
    J0[14] = 0x00;
    J0[15] = 0x00;
    J0[16] = 0x01;
}

void inc32(uint8_t counter[16]) {
    for(int i = 15; i >= 12; i--) {
        counter[i]++;
        if(counter[i] != 0x00) { break; };
    }
}

void gctr(const AES& aes, const uint8_t icb[16], const uint8_t* in, uint8_t* out, size_t len) {
    uint8_t cb[16]; std::memcpy(cb, icb, 16);
    uint8_t ks[16] = {0}; // gamma
    for(size_t off = 0; off < len; off += 16) {
        aes.encrypt_block_base(cb, ks);
        int n = MIN(16, len-off);
        for(int i = 0; i < n; i++) {
            out[off+i]=in[off+i]^ks[i];
        }
        inc32(cb);
    }
}