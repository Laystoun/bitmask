#pragma once

enum class SimdLevel { BASE, AVX2, AVX512 };

struct CpuFeatures {
    bool avx2 = false;
    bool avx512f = false;
    bool avx512vbmi = false;
    bool gfni = false;
    bool aes_ni = false;
    bool pclmul = false;
    bool vaes = false;
};

const CpuFeatures& cpu_features();
SimdLevel resolve_simd_level(SimdLevel requested);