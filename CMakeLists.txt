cmake_minimum_required(VERSION 3.22)
project(
    bitmask
    DESCRIPTION "bitmask software"
)
find_package(OpenMP REQUIRED)
add_executable(bitmask
    crypto/utils/cpu/cpu_features.cpp
    crypto/kyznechik_avx512.cpp
    crypto/utils/key_utils.cpp
    crypto/aes/aes_avx512.cpp
    crypto/kyznechik_avx2.cpp
    crypto/chacha20-avx.cpp
    crypto/aes/aes_avx2.cpp
    crypto/kyznechik.cpp
    crypto/kyz_cbc.cpp
    crypto/SHA256.cpp
    crypto/pkcs.cpp
    shell/shell.cpp
    shell/main.cpp
    #[[
    network/arp_spoof.cpp
    network/dns_spoof.cpp
    ]]
)

set_source_files_properties(
    crypto/kyznechik_avx2.cpp
    crypto/chacha20-avx.cpp
    PROPERTIES COMPILE_OPTIONS "-mavx2"
)

set_source_files_properties(
    crypto/aes/aes_avx2.cpp
    PROPERTIES COMPILE_OPTIONS "-mavx2;-mvaes"
)

set_source_files_properties(
    crypto/aes/aes_avx512.cpp
    PROPERTIES COMPILE_OPTIONS "-mavx512f;-mvaes;-maes"
)

set_source_files_properties(
    crypto/kyznechik_avx512.cpp
    PROPERTIES COMPILE_OPTIONS "-mavx512f;-mavx512bw;-mavx512vbmi;-mgfni"
)

target_compile_options(bitmask PRIVATE
    -O3
)

#[[
target_compile_definitions(bitmask PRIVATE
    KYZ_DEBUG_FINGERPRINT
    KYZ_DEBUG_DESTRUCTOR
)
]]


if(WIN32)
    target_compile_options(bitmask PRIVATE -municode)
    target_link_options(bitmask PRIVATE -municode)
endif()

if(MINGW OR CMAKE_CXX_COMPILER_ID MATCHES "GNU")
    target_link_options(bitmask PRIVATE
        -static
        -static-libgcc
        -static-libstdc++
    )
endif()

set_target_properties(bitmask PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_SOURCE_DIR}/build"
    RUNTIME_OUTPUT_DIRECTORY_DEBUG "${CMAKE_SOURCE_DIR}/build"
    RUNTIME_OUTPUT_DIRECTORY_RELEASE "${CMAKE_SOURCE_DIR}/build"
)
target_include_directories(bitmask PRIVATE
    "${CMAKE_SOURCE_DIR}/Include/Windows/sodium/include"
    "${CMAKE_SOURCE_DIR}/Include/Windows/sodium/npcap/Include"
    "${CMAKE_SOURCE_DIR}"
    "${CMAKE_SOURCE_DIR}/crypto"
    "${CMAKE_SOURCE_DIR}/utils"
    "${CMAKE_SOURCE_DIR}/shell"
    "${CMAKE_SOURCE_DIR}/shell/log"
)
target_link_libraries(bitmask PRIVATE
    OpenMP::OpenMP_CXX
    "${CMAKE_SOURCE_DIR}/Include/Windows/sodium/lib/libsodium.a"
)