#pragma once

#include "../../poly1305.hpp"

#include <cstdio>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

/* https://www.rfc-editor.org/info/rfc8439/ */

struct Poly1305Vector
{
    const char* name;
    const char* key_hex;   // 32 байта: r || s
    std::string msg;       // сообщение как сырые байты
    const char* tag_hex;   // 16 байт
};

static const Poly1305Vector kPoly1305Vectors[] = {
    // RFC 8439, Section 2.5.2
    { "RFC 8439 2.5.2",
      "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b",
      "Cryptographic Forum Research Group",
      "a8061dc1305136c6c22b8baf0c0127a9" },

    // RFC 8439, Appendix A.3, Test Vector #1: всё нули
    { "A.3 #1 zeros",
      "0000000000000000000000000000000000000000000000000000000000000000",
      std::string(64, '\0'),
      "00000000000000000000000000000000" },

    // RFC 8439, Appendix A.3, Test Vector #5: r = 2, s = 0, msg = 16 x 0xFF
    { "A.3 #5 r=2 s=0",
      "02000000000000000000000000000000"
      "00000000000000000000000000000000",
      std::string(16, '\xff'),
      "03000000000000000000000000000000" },

    // RFC 8439, Appendix A.3, Test Vector #6: r = 2, s = 2^128 - 1, msg = 0x02 00..00
    { "A.3 #6 r=2 s=ff",
      "02000000000000000000000000000000"
      "ffffffffffffffffffffffffffffffff",
      std::string(1, '\x02') + std::string(15, '\0'),
      "03000000000000000000000000000000" },

    // Частичный блок: одна байта 0x01 при r = 1, s = 0 (проверка дополнения 0x01)
    { "partial block 1 byte",
      "01000000000000000000000000000000"
      "00000000000000000000000000000000",
      std::string(1, '\x01'),
      "01010000000000000000000000000000" },

    // Пустое сообщение: тег равен s
    { "empty message",
      "00000000000000000000000000000000"
      "0102030405060708090a0b0c0d0e0f10",
      std::string(),
      "0102030405060708090a0b0c0d0e0f10" },
};

static std::vector<uint8_t> hexToBytes(const char* hex)
{
    auto nibble = [](char c) -> uint8_t {
        if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
        if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(c - 'A' + 10);
        return 0;
    };

    std::vector<uint8_t> out;
    for (const char* p = hex; p[0] && p[1]; p += 2)
        out.push_back(static_cast<uint8_t>((nibble(p[0]) << 4) | nibble(p[1])));
    return out;
}

static bool tagEquals(const uint8_t tag[16], const char* tag_hex)
{
    std::vector<uint8_t> expected = hexToBytes(tag_hex);
    return expected.size() == 16 && std::memcmp(tag, expected.data(), 16) == 0;
}

static const uint8_t* bytesOf(const std::string& s)
{
    return reinterpret_cast<const uint8_t*>(s.data());
}


struct Poly1305_RFC
{
    // =====================================
    // 1. MAC VECTORS (poly1305_mac)
    // RFC 8439, Section 2.5.2 и Appendix A.3
    // =====================================

    bool macVectorsTest()
    {
        for (const auto& v : kPoly1305Vectors) {
            std::vector<uint8_t> key = hexToBytes(v.key_hex);

            Poly1305 poly(key.data());

            uint8_t tag[16]{};
            poly.poly1305_mac(bytesOf(v.msg), v.msg.size(), tag);

            if (!tagEquals(tag, v.tag_hex))
                return false;
        }
        return true;
    }


    // =====================================
    // 2. STREAMING TEST (update + finish)
    // сообщение подаётся кусками по chunk байт
    // =====================================

    bool streamingTest(size_t chunk)
    {
        for (const auto& v : kPoly1305Vectors) {
            std::vector<uint8_t> key = hexToBytes(v.key_hex);

            Poly1305 poly(key.data());

            const uint8_t* msg = bytesOf(v.msg);
            const size_t len = v.msg.size();

            for (size_t off = 0; off < len; off += chunk) {
                size_t n = MIN(chunk, len - off);
                poly.update(msg + off, n);
            }

            uint8_t tag[16]{};
            poly.finish(tag);

            if (!tagEquals(tag, v.tag_hex))
                return false;
        }
        return true;
    }


    // =====================================
    // 3. ALL SPLIT POINTS
    // сообщение делится на две части в каждой позиции i
    // =====================================

    bool allSplitsTest()
    {
        for (const auto& v : kPoly1305Vectors) {
            std::vector<uint8_t> key = hexToBytes(v.key_hex);

            const uint8_t* msg = bytesOf(v.msg);
            const size_t len = v.msg.size();

            for (size_t i = 0; i <= len; ++i) {
                Poly1305 poly(key.data());

                poly.update(msg, i);
                poly.update(msg + i, len - i);

                uint8_t tag[16]{};
                poly.finish(tag);

                if (!tagEquals(tag, v.tag_hex))
                    return false;
            }
        }
        return true;
    }
};

void runPoly1305Tests()
{
    Poly1305_RFC rfc;

    std::ofstream log("poly1305-rfc.test", std::ios::app);

    auto report = [&](const char* name, bool ok, int& n) {
        std::printf("Log %d.. %s: %s\n", n, name, ok ? "PASS" : "FAIL");
        if (log)
            log << "Log " << n << ".. " << name << ": " << (ok ? "PASS" : "FAIL") << '\n';
        ++n;
    };

    std::printf("====== POLY1305 - RFC 8439 =======\n");
    if (log) log << "====== POLY1305 - RFC 8439 =======\n";
    int n = 1;
    report("mac vectors", rfc.macVectorsTest(), n);
    report("streaming chunk 1", rfc.streamingTest(1), n);
    report("streaming chunk 5", rfc.streamingTest(5), n);
    report("streaming chunk 17", rfc.streamingTest(17), n);
    report("all split points", rfc.allSplitsTest(), n);

    std::printf("\n");
    if (log) log << "\n";
}