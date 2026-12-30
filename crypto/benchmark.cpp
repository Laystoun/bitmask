// main.cpp — объединённый бенчмарк: Kyznechik AVX2 + ChaCha20 (scalar & AVX2)
//
// Сборка (Windows, g++/MinGW, из папки, где лежат kyznechik.cpp, kyz_cbc.cpp, chacha20-avx.cpp):
//
//   g++ -O3 -mavx2 -fopenmp -DSODIUM_STATIC -I.. ^
//       -I"C:\Users\docer\Desktop\Files_Folders\libsodium\include" ^
//       main.cpp kyznechik.cpp kyz_cbc.cpp chacha20-avx.cpp ^
//       "C:\Users\docer\Desktop\Files_Folders\libsodium-win64\lib\libsodium.a" ^
//       -o bench_all
//
// Замечания:
//   * Если заголовок базового ChaCha20 называется иначе (не chacha20.hpp),
//     поправьте #include ниже.
//   * Файл с AVX2-реализацией должен называться chacha20-avx.cpp (по вашему
//     исходнику "chacha20-avx.hpp / .cpp").
//   * ChaCha20 AVX2::crypto принимает int len — 1 ГиБ влезает (1073741824 < INT_MAX).

#include <iostream>
#include <chrono>
#include <vector>
#include <cstdint>
#include <omp.h>

#include "kyznechik.h"
#include "chacha20.hpp"       // <-- базовый ChaCha20 (struct ChaCha20)
#include "chacha20-avx.hpp"   // <-- ChaCha20AVX
#include "chacha20avx512.hpp"
#include "aes/aes.h"
#include "sodium.h"

// ---------------------------------------------------------------
// 1. Кузнечик, ECB, AVX2 + OpenMP  (как в продакшене)
// ---------------------------------------------------------------
/*
static void bench_kyznechik_avx2() {
    std::cout << "\n=== Kuznyechik ECB (AVX2 + OMP) ===\n";

    const size_t N = 1024ull * 1024 * 1024;   // 1 GiB
    std::vector<uint8_t> v(N);
    randombytes_buf(v.data(), v.size());

    uint8_t key[32];
    randombytes_buf(key, sizeof(key));

    Kyznechik k;
    for (int i = 0; i < 32; ++i) k.master_key[i] = key[i];
    k.init();

    // прогрев
    #pragma omp parallel for
    for (size_t i = 0; i < 64ull * 1024 * 1024; i += 128)
        k.encrypt_block_x8_avx2(v.data() + i);

    for (int x = 0; x < 10; ++x) {
        auto start = std::chrono::steady_clock::now();
        #pragma omp parallel for
        for (size_t i = 0; i < v.size(); i += 128)
            k.encrypt_block_x8_avx2(v.data() + i);
        auto end = std::chrono::steady_clock::now();

        double seconds = std::chrono::duration<double>(end - start).count();
        double mb_s    = (v.size() / 1e6) / seconds;
        double gb_s    = (v.size() / 1e9) / seconds;

        std::cout << x << " | Time: " << seconds
                  << " s | " << mb_s << " MB/s ("
                  << gb_s << " GB/s)\n";
    }

    volatile uint8_t sink = v[0]; (void)sink;
}
    */

// ---------------------------------------------------------------
// 2. ChaCha20 базовый (scalar), один поток — как в продакшене
// ---------------------------------------------------------------
static void bench_chacha20_base() {
    std::cout << "\n=== ChaCha20 (scalar base) ===\n";

    const size_t N = 128ull * 1024 * 1024;   // 128 MiB
    std::vector<uint8_t> in(N), out(N);
    randombytes_buf(in.data(), in.size());

    uint8_t key[32], nonce[12];
    randombytes_buf(key,   sizeof(key));
    randombytes_buf(nonce, sizeof(nonce));

    ChaCha20 cc;

    // прогрев
    cc.encrypt(key, nonce, 1, in.data(), 16ull * 1024 * 1024, out.data());

    for (int x = 0; x < 10; ++x) {
        auto start = std::chrono::steady_clock::now();
        cc.encrypt(key, nonce, 1, in.data(), in.size(), out.data());
        auto end = std::chrono::steady_clock::now();

        double seconds = std::chrono::duration<double>(end - start).count();
        double mb_s    = (in.size() / 1e6) / seconds;
        double gb_s    = (in.size() / 1e9) / seconds;

        std::cout << x << " | Time: " << seconds
                  << " s | " << mb_s << " MB/s ("
                  << gb_s << " GB/s)\n";
    }

    volatile uint8_t sink = out[0]; (void)sink;
}

// ---------------------------------------------------------------
// 3. ChaCha20 AVX2, один поток (in-place, как в продакшене)
// ---------------------------------------------------------------
static void bench_chacha20_avx2() {
    std::cout << "\n=== ChaCha20 (AVX2) ===\n";

    const size_t N = 128ull * 1024 * 1024;   // 128 MiB (влезает в int)
    std::vector<uint8_t> v(N);
    randombytes_buf(v.data(), v.size());

    uint8_t key[32], nonce[12];
    randombytes_buf(key,   sizeof(key));
    randombytes_buf(nonce, sizeof(nonce));

    ChaCha20AVX cc;

    // прогрев
    cc.init(key, nonce);
    cc.crypto(v.data(), 16 * 1024 * 1024);

    for (int x = 0; x < 10; ++x) {
        cc.init(key, nonce);   // сброс counter обратно в 1
        auto start = std::chrono::steady_clock::now();
        cc.crypto(v.data(), static_cast<int>(v.size()));   // in-place XOR
        auto end = std::chrono::steady_clock::now();

        double seconds = std::chrono::duration<double>(end - start).count();
        double mb_s    = (v.size() / 1e6) / seconds;
        double gb_s    = (v.size() / 1e9) / seconds;

        std::cout << x << " | Time: " << seconds
                  << " s | " << mb_s << " MB/s ("
                  << gb_s << " GB/s)\n";
    }

    volatile uint8_t sink = v[0]; (void)sink;
}

static void bench_chacha20_avx512() {
    std::cout << "\n=== ChaCha20 (AVX512) ===\n";

    const size_t N = 128ull * 1024 * 1024;   // 128 MiB
    std::vector<uint8_t> v(N);
    randombytes_buf(v.data(), v.size());

    uint8_t key[32], nonce[12];
    randombytes_buf(key,   sizeof(key));
    randombytes_buf(nonce, sizeof(nonce));

    ChaCha20AVX512 cc;

    // сверка с AVX2 (длина не кратна 1024, чтобы проверить и хвост)
    std::vector<uint8_t> a(v.begin(), v.begin() + 1000003), b = a;
    ChaCha20AVX ref;
    ref.init(key, nonce);
    ref.crypto(a.data(), static_cast<int>(a.size()));
    cc.init(key, nonce);
    cc.crypto(b.data(), static_cast<int>(b.size()));
    if (a != b) {
        std::cout << "MISMATCH: AVX512 != AVX2\n";
        return;
    }
    std::cout << "output matches AVX2\n";

    // прогрев
    cc.init(key, nonce);
    cc.crypto(v.data(), 16 * 1024 * 1024);

    for (int x = 0; x < 10; ++x) {
        cc.init(key, nonce);
        auto start = std::chrono::steady_clock::now();
        cc.crypto(v.data(), static_cast<int>(v.size()));
        auto end = std::chrono::steady_clock::now();

        double seconds = std::chrono::duration<double>(end - start).count();
        std::cout << x << " | Time: " << seconds
                  << " s | " << (v.size() / 1e6) / seconds << " MB/s ("
                  << (v.size() / 1e9) / seconds << " GB/s)\n";
    }

    volatile uint8_t sink = v[0]; (void)sink;
}

static void bench_aes_avx512x6r() {
    std::cout << "\n=== AES AVX512 EXTREME MODE <16 BLOCKS> ===\n";
    uint8_t key[32];
    for(size_t i = 0; i < 32; i++) {
        key[i] = (uint8_t)i;
    }
    AES aes {key, 32};

    constexpr const size_t buff_size = 24*1024;
    constexpr const size_t blocks_size = buff_size / 16;
    std::vector<uint8_t> buff(buff_size); //1gb
    
    for(int x = 0; x < 10; x++) {
        auto start = std::chrono::steady_clock::now();
        aes.encrypt_blocks_avx512x6r(buff.data(), buff.data(), blocks_size);
        auto end = std::chrono::steady_clock::now();
        double seconds = std::chrono::duration<double>(end-start).count();
        double gb_s = buff.size() / 1e9 / seconds;
        double mb_s = buff.size() / 1e6 / seconds;
        std::cout << x << " | Time: " << seconds
                  << " s | " << mb_s << " MB/s ("
                  << gb_s << " GB/s)\n";
    }
}

static void bench_aes_cache_mt() {
    std::cout << "\nAES AVX512 EXTREME OPTIMISATION\n";
    uint8_t key[32];
    for (size_t i = 0; i < 32; i++) key[i] = (uint8_t)i;
    AES aes {key, 32};

    const int threads = omp_get_max_threads();
    std::vector<std::vector<uint8_t>> buffs(threads, std::vector<uint8_t>(24 * 1024));
    constexpr int iters = 100000;  // на каждый поток

    double best = 0;
    for (int x = 0; x < 10; x++) {
        auto start = std::chrono::steady_clock::now();
        #pragma omp parallel num_threads(threads)
        {
            auto& buff = buffs[omp_get_thread_num()];
            for (int i = 0; i < iters; i++)
                aes.encrypt_blocks_avx512x6r(buff.data(), buff.data(), buff.size() / 16);
        }
        auto end = std::chrono::steady_clock::now();
        double s = std::chrono::duration<double>(end - start).count();
        best = (std::max)(best, 24.0 * 1024 * iters * threads / 1e9 / s);
    }

    std::cout << "in cache, " << threads << " threads: " << best
              << " GB/s (" << int(buffs[0][0]) << ")\n";
}

template <class F>
static void bench(const char* name, F encrypt) {
    const int threads = omp_get_max_threads();
    std::vector<std::vector<uint8_t>> buffs(threads, std::vector<uint8_t>(24 * 1024));
    constexpr int iters = 10000;  // на каждый поток

    double best = 0;
    for (int x = 0; x < 10; x++) {
        auto start = std::chrono::steady_clock::now();
        #pragma omp parallel num_threads(threads)
        {
            auto& buff = buffs[omp_get_thread_num()];
            for (int i = 0; i < iters; i++)
                encrypt(buff.data(), buff.size() / 16);
        }
        auto end = std::chrono::steady_clock::now();
        double s = std::chrono::duration<double>(end - start).count();
        best = (std::max)(best, 24.0 * 1024 * iters * threads / 1e9 / s);
    }

    std::cout << name << ", in cache, " << threads << " threads: " << best
              << " GB/s (" << int(buffs[0][0]) << ")\n";
}

/*
static void bench_kuz_cache_mt() {
    uint8_t key[32];
    for (size_t i = 0; i < 32; i++) key[i] = (uint8_t)i;
    Kyznechik kz; 
    std::memcpy(kz.master_key, key, 32); kz.init();

    bench("Kuznyechik AVX512", [&](uint8_t* p, size_t n) {
        kz.encrypt_block_x24_avx512(p, p, n);
    });

    bench("Kuznyechik AVX2", [&](uint8_t* p, size_t n) {
        for (size_t i = 0; i < n; i += 8)
            kz.encrypt_block_x8_avx2(p + i * 16);
    });
}
    */

int main() {
    if (sodium_init() < 0) {
        std::cerr << "sodium_init() failed\n";
        return 1;
    }

    bench_aes_cache_mt();
    // bench_kuz_cache_mt();
    //bench_aes_avx512x6r();
    bench_chacha20_base();
    bench_chacha20_avx2();
    bench_chacha20_avx512();
    return 0;
}