#include "aes.h"

#include <array>

void inc32(uint8_t counter[16]) {
    for(int i = 15; i >= 12; i--) {
        counter[i]++;
        if(counter[i] != 0x00) { break; };
    }
}

void gctr(const uint8_t icb[16], uint8_t* in, size_t len) {
    if (len == 0) { return; };

}

void AES::encrypt_blocks_base_gcm(const uint8_t* in, uint8_t* tag, size_t len, uint8_t iv[12]) const {
    std::array<uint8_t, 16> zeros;
    this->encrypt_block_base(zeros.data(), zeros.data());
    uint8_t _iv[16]; std::memcpy(iv, _iv, 12);
    std::memset(_iv+11, 0, 3); _iv[15] = 1;
}