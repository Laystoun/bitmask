/*  Copyright (c) 2020-2026 Bitmask developers
 *  Distributed under the GNU General Public License v3.0,
 *  see the accompanying file COPYING or
 *  https://www.gnu.org/licenses/gpl-3.0.html
 */

#pragma once

#include "utils/bignum.h"

#include <cstdint>
#include <cstring>
#include <vector>

#define CLAMPING(r) do { \
    (r)[3] &= 0x0F; (r)[4] &= 0xFC; \
    (r)[7] &= 0x0F; (r)[8] &= 0xFC; \
    (r)[11] &= 0x0F; (r)[12] &= 0xFC; \
    (r)[15] &= 0x0F; \
} while(0)

#define MIN(x, y) ((x) < (y) ? (x) : (y))

const std::vector<uint32_t> _zero {0};
const std::vector<uint32_t> _p {0xFFFFFFFB, 0xFFFFFFFF,
                                0xFFFFFFFF, 0xFFFFFFFF, 0x3};

inline constexpr size_t POLY1305_BLOCK_SIZE = 16;

/*Poly1305 authentication based implementation*/
struct Poly1305 {
    uint8_t buff[16];
    size_t buf_len;
    
    uint8_t r[16];
    uint8_t s[16];
    BigNum s_num, r_num, h, p;

    BigNum from_le_bytes(const uint8_t* b, size_t len) {
        std::vector<uint32_t> v ((len+3)/4, 0);
        for(size_t i = 0; i < len; i++) {
            v[i / 4] |= (uint32_t)b[i] << (8 * (i % 4));
        }
        return v;
    }

    void to_le_bytes(const BigNum& x, uint8_t* out, size_t len) {
        for(size_t i = 0; i < len; i++) {
            uint32_t limb = 0;
            if (i / 4 < x.limbs.size()) limb = x.limbs[i / 4];
            out[i] = 0xFF & (limb >> (8 * (i % 4)));
        }
    }

    Poly1305(const uint8_t* m_key) {
        std::memcpy(this->r, m_key, 16);
        std::memcpy(this->s, m_key + 16, 16);
        CLAMPING(r);

        this->s_num = from_le_bytes(this->s, 16);
        this->r_num = from_le_bytes(this->r, 16);
        
        this->h=BigNum{_zero};
        this->p=BigNum{_p};
        this->buf_len=0;
    }

    void proccess_block(const uint8_t* block, size_t len) {
        uint8_t buf[17]; std::memset(buf, 0, 17);
        std::memcpy(buf, block, len);
        buf[len] = 0x01;
        BigNum n = from_le_bytes(buf, len+1);
        h = h + n;
        h = h * r_num;
        h = h % p;
    }

    void poly1305_mac(const uint8_t* msg, size_t len, uint8_t tag[16]) {
        this->h=BigNum{_zero};
        size_t off = 0;
        for(;off < len; off += 16) {
            size_t n = MIN(16, len - off);
            proccess_block(msg + off, n);
        }
        this->h = this->h + s_num;
        this->to_le_bytes(this->h, tag, 16);
    }

    void update(const uint8_t* data, size_t len) {
        if(this->buf_len > 0) {
            size_t take = MIN((POLY1305_BLOCK_SIZE - buf_len), len);
            std::memcpy(buff + this->buf_len, data, take);
            buf_len += take;
            data += take;
            len  -= take;
            if(buf_len==POLY1305_BLOCK_SIZE) {
                proccess_block(buff, POLY1305_BLOCK_SIZE);
                buf_len = 0;
            }
        }
        while(len >= 16) {
            proccess_block(data, POLY1305_BLOCK_SIZE);
            data += POLY1305_BLOCK_SIZE;
            len  -= POLY1305_BLOCK_SIZE;
        }
        if(len > 0) {
            std::memcpy(buff, data, len);
            buf_len = len;
        }
    }

    void finish(uint8_t* tag) {
        if (buf_len > 0) {
            proccess_block(buff, buf_len);
            buf_len = 0;
        }
        this->h = h + s_num;
        to_le_bytes(this->h, tag, 16);
    }
};