/*  Copyright (c) 2020-2026 Bitmask developers
 *  Distributed under the GNU General Public License v3.0,
 *  see the accompanying file COPYING or
 *  https://www.gnu.org/licenses/gpl-3.0.html
 */

#include "cpu_features.hpp"

#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
    #include <intrin.h>
    #include <immintrin.h>
#endif

const CpuFeatures& cpu_features() {
    static const CpuFeatures features = []() {
        CpuFeatures f{};

#if !defined(__x86_64__) && !defined(_M_X64) && !defined(__i386__) && !defined(_M_IX86)

#elif defined(__GNUC__) || defined(__clang__)
        __builtin_cpu_init();
        f.avx2       = __builtin_cpu_supports("avx2");
        f.avx512f    = __builtin_cpu_supports("avx512f");
        f.avx512vbmi = __builtin_cpu_supports("avx512vbmi");
        f.gfni       = __builtin_cpu_supports("gfni");
        f.aes_ni     = __builtin_cpu_supports("aes");
        f.pclmul     = __builtin_cpu_supports("pclmul");
        f.vaes       = __builtin_cpu_supports("vaes");

#elif defined(_MSC_VER)
        int info[4] = {0};
        __cpuid(info, 0);
        int max_id = info[0];

        if (max_id >= 1) {
            __cpuid(info, 1);
            bool osxsave = (info[2] & (1 << 27)) != 0;
            bool avx     = (info[2] & (1 << 28)) != 0;
            f.aes_ni     = (info[2] & (1 << 25)) != 0;
            f.pclmul     = (info[2] & (1 << 1))  != 0;

            bool os_avx = false;
            bool os_avx512 = false;
            if (osxsave) {
                unsigned long long xcr0 = _xgetbv(0);
                os_avx    = (xcr0 & 0x06) == 0x06;
                os_avx512 = (xcr0 & 0xE6) == 0xE6;
            }

            if (max_id >= 7) {
                __cpuidex(info, 7, 0);
                bool has_avx2    = (info[1] & (1 << 5))  != 0;
                bool has_avx512f = (info[1] & (1 << 16)) != 0;
                bool has_vbmi    = (info[2] & (1 << 1))  != 0;
                bool has_gfni    = (info[2] & (1 << 8))  != 0;

                f.avx2       = avx && os_avx && has_avx2;
                f.avx512f    = os_avx512 && has_avx512f;
                f.avx512vbmi = f.avx512f && has_vbmi;
                f.gfni       = has_gfni;
            }
        }
#endif
        return f;
    }();

    return features;
}

SimdLevel resolve_simd_level(SimdLevel requested) {
    const CpuFeatures& cpu = cpu_features();   
    SimdLevel max_level = SimdLevel::BASE;
    if(cpu.avx2) {max_level=SimdLevel::AVX2; };
    if(cpu.avx512f && cpu.avx512vbmi && cpu.gfni) {
        max_level=SimdLevel::AVX512;
    }
    if (requested < max_level)
        return requested;
    return max_level;
}