cmake_minimum_required(VERSION 3.22)
project(
    bitmask
    DESCRIPTION "bitmask software"
)
find_package(OpenMP REQUIRED)
include(FetchContent)

FetchContent_Declare(
    blake3
    GIT_REPOSITORY https://github.com/BLAKE3-team/BLAKE3.git
    GIT_TAG        1.8.9
    SOURCE_SUBDIR  c
)
set(CMAKE_CXX_STANDARD 20)

FetchContent_MakeAvailable(blake3)

add_executable(bitmask
    crypto/utils/cpu/cpu_features.cpp
    crypto/kuz/kyznechik_avx512.cpp
    crypto/utils/key_utils.cpp
    crypto/aes/aes_avx512.cpp
    crypto/kuz/kyznechik_avx2.cpp
    crypto/chacha20/chacha20avx2.cpp
    crypto/chacha20/chacha20avx512.cpp
    crypto/utils/name_hide.hpp
    crypto/aes/aes_avx2.cpp
    crypto/kuz/kyznechik.cpp
    crypto/kuz/kyz_cbc.cpp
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
    crypto/kuz/kyznechik_avx2.cpp
    crypto/chacha20/chacha20avx2.cpp
    PROPERTIES COMPILE_OPTIONS "-mavx2"
)

set_source_files_properties(
    crypto/aes/aes_avx2.cpp
    PROPERTIES COMPILE_OPTIONS "-mavx2;-maes;-mvaes"
)

set_source_files_properties(
    crypto/aes/aes_avx512.cpp
    PROPERTIES COMPILE_OPTIONS "-mavx512f;-mvaes;-maes"
)

set_source_files_properties(
    crypto/kuz/kyznechik_avx512.cpp
    PROPERTIES COMPILE_OPTIONS "-mavx512f;-mavx512bw;-mavx512vbmi;-mgfni"
)

set_source_files_properties(
    crypto/chacha20/chacha20avx512.cpp
    PROPERTIES COMPILE_OPTIONS "-mavx512f"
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
    BLAKE3::blake3
    "${CMAKE_SOURCE_DIR}/Include/Windows/sodium/lib/libsodium.a"
)
