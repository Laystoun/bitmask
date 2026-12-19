#include "../../poly1305.hpp"

#include <sodium.h>

#include <chrono>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <vector>

static constexpr size_t TOTAL_BYTES = 1ULL << 30;   // 1 GiB
static constexpr size_t CHUNK_BYTES = 16 * 1024;    // кусок для update/finish
static constexpr int    RUNS        = 3;            // берём минимум из RUNS

static double secondsSince(std::chrono::steady_clock::time_point t0)
{
    return std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
}

static void printResult(const char* name, double sec)
{
    double mbps = (TOTAL_BYTES / (1024.0 * 1024.0)) / sec;
    std::printf("%-28s %8.3f s   %10.1f MB/s\n", name, sec, mbps);
}

int main()
{
    if (sodium_init() < 0) {
        std::fprintf(stderr, "sodium_init failed\n");
        return 1;
    }

    // Данные: 1 ГБ в оперативке, заполнены псевдослучайно
    std::vector<uint8_t> data(TOTAL_BYTES);
    for (size_t i = 0; i < TOTAL_BYTES; ++i)
        data[i] = static_cast<uint8_t>(i * 2654435761u >> 24);

    uint8_t key[32];
    for (int i = 0; i < 32; ++i) key[i] = static_cast<uint8_t>(i * 7 + 3);
    // Ключ для Poly1305: r клэмпится внутри конструктора, s используется как есть.

    uint8_t tag[16]{};
    volatile uint8_t sink = 0;   // не даём оптимизатору выбросить вычисления

    // 1. poly1305_mac на всём буфере
    {
        double best = 1e18;
        for (int r = 0; r < RUNS; ++r) {
            Poly1305 poly(key);
            auto t0 = std::chrono::steady_clock::now();
            poly.poly1305_mac(data.data(), TOTAL_BYTES, tag);
            double sec = secondsSince(t0);
            if (sec < best) best = sec;
            sink = sink ^ tag[0];
        }
        printResult("poly1305_mac (own)", best);
    }

    // 2. update + finish кусками по CHUNK_BYTES
    {
        double best = 1e18;
        for (int r = 0; r < RUNS; ++r) {
            Poly1305 poly(key);
            auto t0 = std::chrono::steady_clock::now();
            for (size_t off = 0; off < TOTAL_BYTES; off += CHUNK_BYTES)
                poly.update(data.data() + off, CHUNK_BYTES);
            poly.finish(tag);
            double sec = secondsSince(t0);
            if (sec < best) best = sec;
            sink = sink ^ tag[0];
        }
        printResult("update+finish (own)", best);
    }

    // 3. эталон libsodium: crypto_onetimeauth (тот же Poly1305)
    {
        double best = 1e18;
        for (int r = 0; r < RUNS; ++r) {
            auto t0 = std::chrono::steady_clock::now();
            crypto_onetimeauth(tag, data.data(), TOTAL_BYTES, key);
            double sec = secondsSince(t0);
            if (sec < best) best = sec;
            sink = sink ^ tag[0];
        }
        printResult("crypto_onetimeauth (sodium)", best);
    }

    return 0;
}