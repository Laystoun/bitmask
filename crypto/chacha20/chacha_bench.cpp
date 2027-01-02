/*  Copyright (c) 2020-2026 Bitmask developers
 *  Distributed under the GNU General Public License v3.0,
 *  see the accompanying file COPYING or
 *  https://www.gnu.org/licenses/gpl-3.0.html
 */

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <vector>
#include <algorithm>
#include <omp.h>

#include "chacha20avx2.hpp"
#include "chacha20avx512.cpp"   // подключаем .cpp, в команде его не указываем

template <class Cipher>
void bench(const char* name, std::vector<uint8_t>& v) {
    uint8_t key[32] = {1, 2, 3}, nonce[12] = {4, 5, 6};
    Cipher c;
    double best = 0;

    for (int run = 0; run < 10; run++) {
        c.init(key, nonce);
        auto start = std::chrono::steady_clock::now();
        c.crypto(v.data(), static_cast<int>(v.size()));
        auto end = std::chrono::steady_clock::now();

        double s = std::chrono::duration<double>(end - start).count();
        double gbs = v.size() / 1e9 / s;
        if (gbs > best) best = gbs;
    }
    std::printf("%s: %.2f GB/s\n", name, best);
}

template <class Cipher>
void crypto_mt(uint8_t* data, size_t len, uint8_t key[32], uint8_t nonce[12]) {
    const size_t chunk = 64 * 1024;   // кратно 1024

    #pragma omp parallel
    {
        Cipher c;                     // у каждого потока свой объект
        c.init(key, nonce);

        #pragma omp for schedule(static)
        for (size_t off = 0; off < len; off += chunk) {
            c.set_counter(1 + static_cast<uint32_t>(off / 64));
            c.crypto(data + off, static_cast<int>(std::min(chunk, len - off)));
        }
    }
}

template <class Cipher>
void bench_mt(const char* name, std::vector<uint8_t>& v) {
    uint8_t key[32] = {1, 2, 3}, nonce[12] = {4, 5, 6};
    double best = 0;

    for (int run = 0; run < 10; run++) {
        auto start = std::chrono::steady_clock::now();
        crypto_mt<Cipher>(v.data(), v.size(), key, nonce);
        auto end = std::chrono::steady_clock::now();

        double s = std::chrono::duration<double>(end - start).count();
        best = std::max(best, v.size() / 1e9 / s);
    }
    std::printf("%s MT, %d threads: %.2f GB/s\n", name, omp_get_max_threads(), best);
}

int main() {
    std::vector<uint8_t> a(128 * 1024 * 1024 + 123, 0xAB), b = a;

    bench<ChaCha20AVX>("AVX2  ", a);
    bench<ChaCha20AVX512>("AVX512", b);

    // оба буфера зашифрованы одинаковое число раз и должны совпасть
    std::puts(a == b ? "output OK" : "MISMATCH");
    bench_mt<ChaCha20AVX>("AVX2  ", a);
    bench_mt<ChaCha20AVX512>("AVX512", b);
    std::puts(a == b ? "MT output OK" : "MT MISMATCH");
}