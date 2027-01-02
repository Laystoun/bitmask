/*  Copyright (c) 2020-2026 Bitmask developers
 *  Distributed under the GNU General Public License v3.0,
 *  see the accompanying file COPYING or
 *  https://www.gnu.org/licenses/gpl-3.0.html
 */

#pragma once

#include <array>
#include <cstdint>
#include <cstring>
#include <memory.h>
#include <memory>
#include <sodium.h>
#include <cstddef>
#include <stdexcept>

#include <blake3.h>

#include "../../../shell/types.h"
#include "crypto/utils/key_utils.h"
#include "sodium/crypto_auth_hmacsha256.h"
#include "sodium/utils.h"

class Authenticator {
public:
    virtual ~Authenticator() = default;
    virtual void begin(const EncryptFileHeader& header) = 0;
    virtual void update(const uint8_t* data, size_t len) = 0;
    virtual void finish(uint8_t* tag_out) = 0;
    virtual size_t tag_size() const = 0;
};

class HmacSha256Auth : public Authenticator {
private:
    crypto_auth_hmacsha256_state state;
    std::array<uint8_t, crypto_auth_hmacsha256_KEYBYTES> mac_key;
    bool init = false;
public:
    HmacSha256Auth(const uint8_t* mac_key) {
        std::memcpy(this->mac_key.data(), mac_key, this->mac_key.size());
    }
    
    void begin(const EncryptFileHeader& header) override {
        crypto_auth_hmacsha256_init(&state,
            this->mac_key.data(), this->mac_key.size());

        crypto_auth_hmacsha256_update(
            &state,
            reinterpret_cast<const uint8_t*>(&header),
            sizeof(header));
        this->init=true;
    }

    void update(const uint8_t* data, size_t len) override { 
        if(!init) { throw std::runtime_error("HmacSha256Auth don't init;"); }
        crypto_auth_hmacsha256_update(&state,data,len);
    }

    void finish(uint8_t* tag_out) override {
        if(!init) { throw std::runtime_error("HmacSha256Auth don't init;"); }
        
        crypto_auth_hmacsha256_final(
            &state,
            tag_out
        );

        init=false;
    }

    size_t tag_size() const override {
        return crypto_auth_hmacsha256_BYTES;
    }

    ~HmacSha256Auth() {
        sodium_memzero(mac_key.data(), mac_key.size());
        sodium_memzero(&state, sizeof(state));
    }
};

class Blake2bAuth : public Authenticator {
    crypto_generichash_state state;
    std::array<uint8_t, 32> key;
public:
    Blake2bAuth(const uint8_t* k) { std::memcpy(key.data(), k, 32); }
    void begin(const EncryptFileHeader& h) override {
        crypto_generichash_init(&state, key.data(), key.size(), 32);
        update(reinterpret_cast<const uint8_t*>(&h), sizeof(h));
    }
    void update(const uint8_t* d, size_t n) override {
        crypto_generichash_update(&state, d, n);
    }
    void finish(uint8_t* tag) override {
        crypto_generichash_final(&state, tag, 32);
    }
    size_t tag_size() const override { return 32; }
    ~Blake2bAuth() {
        sodium_memzero(key.data(), key.size());
        sodium_memzero(&state, sizeof(state));
    }
};

class Blake3Auth : public Authenticator {
    blake3_hasher hasher;
    std::array<uint8_t, BLAKE3_KEY_LEN> key;
public:
    Blake3Auth(const uint8_t* k) {
        std::memcpy(key.data(), k, key.size());
    }

    void begin(const EncryptFileHeader& h) override {
        blake3_hasher_init_keyed(&hasher, key.data());
        update(reinterpret_cast<const uint8_t*>(&h), sizeof(h));
    }

    void update(const uint8_t* d, size_t n) override {
        blake3_hasher_update(&hasher, d, n);
    }

    void finish(uint8_t* tag) override {
        blake3_hasher_finalize(&hasher, tag, BLAKE3_OUT_LEN);
    }

    size_t tag_size() const override { return BLAKE3_OUT_LEN; }

    ~Blake3Auth() {
        sodium_memzero(key.data(), key.size());
        sodium_memzero(&hasher, sizeof(hasher));
    }
};

inline std::unique_ptr<Authenticator> make_authenticator(CryptoAlgorithms alg,const SecureKey& keys,const EncryptFileHeader& header) {
    auto auth = std::make_unique<Blake3Auth>(keys.mac_key);
    auth->begin(header);
    return auth;
}