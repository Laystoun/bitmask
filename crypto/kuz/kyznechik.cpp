/*  Copyright (c) 2020-2026 Bitmask developers
 *  Distributed under the GNU General Public License v3.0,
 *  see the accompanying file COPYING or
 *  https://www.gnu.org/licenses/gpl-3.0.html
 */

#include "kyznechik.h"
#include "crypto/utils/key_utils.h"

void Kyznechik::S_transformation(uint8_t *p_inf) {
    for (int i = 0; i < 16; i++) p_inf[i] = S[p_inf[i]];
}

void Kyznechik::S_transformation_inv(uint8_t *p_inf) {
    for (int i = 0; i < 16; i++) p_inf[i] = IS[p_inf[i]];
}

void Kyznechik::R_transformation(uint8_t *p_inf) {
    uint8_t x = 0;
    for (int i = 0; i < 16; i++)
        x ^= L_COEFFS[i][p_inf[i]];
    
    for (int i = 15; i > 0; i--) p_inf[i] = p_inf[i - 1];
    
    p_inf[0] = x;
}

void Kyznechik::L_transformation(uint8_t *p_inf) {
    for (int i = 0; i < 16; i++) R_transformation(p_inf);
}

void Kyznechik::expand_keys() {
    std::copy(master_key, master_key + 16, ROUND_KEYS[0].begin());
    std::copy(master_key + 16, master_key + 32, ROUND_KEYS[1].begin());

    r_key k1 = ROUND_KEYS[0];
    r_key k2 = ROUND_KEYS[1];
    for (int i = 0; i < 4; i++)
    {
        for (int j = 0; j < 8; j++)
        {
            r_key temp = k1;

            for (int k = 0; k < 16; k++) k1[k] ^= ITER_CONSTANTS[i * 8 + j][k];

            S_transformation(k1.data());
            L_transformation(k1.data());

            for (int k = 0; k < 16; k++) k1[k] ^= k2[k];

            k2 = temp;
        }
        ROUND_KEYS[2 * i + 2] = k1; ROUND_KEYS[2 * i + 3] = k2;
    }
}

void Kyznechik::encrypt_block_x8_base(uint8_t *p_inf, uint8_t* out) {
    uint8_t state[8][16];
    for (int b = 0; b < 8; b++)
        memcpy(state[b], p_inf + b * 16, 16);
    for (int i = 0; i < 9; i++) {
        const uint8_t* key = ROUND_KEYS[i].data();
        for (int b = 0; b < 8; b++)
            for (int j = 0; j < 16; j++)
                state[b][j] ^= key[j];
        uint8_t next[8][16] = {};
        for (int b = 0; b < 8; b++)
            for (int x = 0; x < 16; x++) {
                const uint8_t* ls = LS_TABLE[x][state[b][x]].data();
                for (int j = 0; j < 16; j++)
                    next[b][j] ^= ls[j];
            }
        memcpy(state, next, sizeof(state));
    }
    const uint8_t* last_key = ROUND_KEYS[9].data();
    for (int b = 0; b < 8; b++) {
        for (int j = 0; j < 16; j++)
            state[b][j] ^= last_key[j];
        memcpy(out + b * 16, state[b], 16);
    }
}

void Kyznechik::init() {
    for (int i = 0; i < 32; i++) {
        std::array<uint8_t, 16> temp_c{0};
        temp_c[15] = (uint8_t)(i + 1);
        L_transformation(temp_c.data());
        ITER_CONSTANTS[i] = temp_c;
    }

    expand_keys();
}

void Kyznechik::L_tranformation_inv(uint8_t *p_inf) {
    for (int i = 0; i < 16; i++) {
        R_transformation_inv(p_inf);
    }
}

void Kyznechik::R_transformation_inv(uint8_t *p_inf) {
    uint8_t x = p_inf[0];

    for (int i = 0; i < 15; i++) p_inf[i] = p_inf[i + 1];

    p_inf[15] = x;

    uint8_t sum = 0;
    for (int i = 0; i < 16; i++) sum ^= L_COEFFS[i][p_inf[i]];

    p_inf[15] = sum;
}

void Kyznechik::decrypt_block_x8_base(const uint8_t *p_inf, uint8_t* out) {
    const uint8_t* key9 = ROUND_KEYS[9].data();
    for (int b = 0; b < 8; b++)
        for (int j = 0; j < 16; j++)
            out[b * 16 + j] = p_inf[b * 16 + j] ^ key9[j];

    for (int i = 8; i >= 0; i--) {
        for (int b = 0; b < 8; b++) {
            uint8_t *blk = out + b * 16;
            L_tranformation_inv(blk);
            S_transformation_inv(blk);

            const uint8_t* rkey = ROUND_KEYS[i].data();
            for (int j = 0; j < 16; j++)
                blk[j] ^= rkey[j];
        }
    }
}


void Kyznechik::encrypt_block_single(uint8_t *blk) {
    for (int i = 0; i < 9; i++) {
        const uint8_t* key = ROUND_KEYS[i].data();

        for (int j = 0; j < 16; j++) {
            blk[j] ^= key[j];
        }

        uint8_t next[16] = {0};
        for (int x = 0; x < 16; x++) {
            const uint8_t* ls = LS_TABLE[x][blk[x]].data();
            for (int j = 0; j < 16; j++) {
                next[j] ^= ls[j];
            }
        }

        memcpy(blk, next, 16);
    }

    const uint8_t* last_key = ROUND_KEYS[9].data();
    for (int j = 0; j < 16; j++) {
        blk[j] ^= last_key[j];
    }
}

void Kyznechik::decrypt_block_single(uint8_t *blk) {
    const uint8_t* key9 = ROUND_KEYS[9].data();
    for (int j = 0; j < 16; j++)
        blk[j] ^= key9[j];
    for (int i = 8; i >= 0; i--) {
        L_tranformation_inv(blk);
        S_transformation_inv(blk);
        const uint8_t* rkey = ROUND_KEYS[i].data();
        for (int j = 0; j < 16; j++)
            blk[j] ^= rkey[j];
    }
}

void Kyznechik::encrypt_blocks(uint8_t* data, size_t len, SimdLevel level) {
    const size_t n = len / 16;
    const size_t CHUNK = 1536;
    #pragma omp parallel for
    for(int i = 0;i < n; i += CHUNK) {
        size_t cnt = (std::min)(CHUNK, n - i);
        uint8_t* p = data + i * 16;
        switch(level) {
            case SimdLevel::AVX512: {this->encrypt_block_x24_avx512(p, p, cnt); break; }
            case SimdLevel::AVX2:   {this->encrypt_block_x8_avx2(p, p, cnt); break; }
            case SimdLevel::BASE:   {for(int x=0;x<cnt;x++) this->encrypt_block_single(p + x * 16); }
        }
    }
}

void Kyznechik::decrypt_blocks(uint8_t* data, size_t len, SimdLevel level) {
    const size_t n = len / 16;
    const size_t CHUNK = 1536;
    #pragma parallel omp for
    for(int i = 0;i < n; i += CHUNK) {
        size_t cnt = (std::min)(CHUNK, n - i);
        uint8_t* p = data + i * 16;
        switch(level) {
            case SimdLevel::AVX512: {this->decrypt_block_x24_avx512(p, p, cnt); break; }
            case SimdLevel::AVX2:   {this->decrypt_block_x8_avx2(p, p, cnt); break; }
            case SimdLevel::BASE:   {for(int x=0;x<cnt;x++) this->decrypt_block_single(p + x * 16); }
        }
    }
}