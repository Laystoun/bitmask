#include "aes.h"

#include <array>
#include <cstring>
#include <vector>
#include <iostream>
#include <iomanip>

#define MIN(x, y) ((x) < (y) ? (x) : (y))

void gcm_init(const AES& aes, const uint8_t iv[12], uint8_t H[16], uint8_t J0[16]) {
    std::array<uint8_t, 16> zeros {};
    aes.encrypt_block_base(zeros.data(), zeros.data());
    std::memcpy(H, zeros.data(), 16);
    std::memcpy(J0, iv, 12);
    J0[12] = 0x00;
    J0[13] = 0x00;
    J0[14] = 0x00;
    J0[15] = 0x01;
}

__uint128_t clmul(uint64_t a, uint64_t b) {
    const uint64_t M = 0x1084210842108421ULL;
    const __uint128_t W = (__uint128_t)M | ((__uint128_t)M << 65);
    __uint128_t r = 0;
    for (int k = 0; k < 5; k++) {
        __uint128_t z = 0;
        for (int i = 0; i < 5; i++)
            z ^= (__uint128_t)(a & (M << i)) * (b & (M << ((k - i + 5) % 5)));
        r |= z & (W << k);
    }
    return r;
}

__uint128_t load(const uint8_t p[16]) {
    uint64_t hi, lo;
    std::memcpy(&hi, p, 8);
    std::memcpy(&lo, p + 8, 8);
    hi = __builtin_bswap64(hi);
    lo = __builtin_bswap64(lo);
    return ((__uint128_t)hi << 64) | lo;
}

void store(__uint128_t x, uint8_t p[16]) {
    uint64_t hi = __builtin_bswap64((uint64_t)x >> 64);
    uint64_t lo = __builtin_bswap64((uint64_t)x);
    std::memcpy(p, &hi, 8);
    std::memcpy(p, &lo, 8);
}

__uint128_t gf_mul(__uint128_t a, __uint128_t b) {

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